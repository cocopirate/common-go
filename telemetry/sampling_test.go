package telemetry

import (
	"context"
	"sync"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.uber.org/zap"
)

// captureProcessor 收集到达导出层的 span，用来验证采样过滤结果。
type captureProcessor struct {
	mu    sync.Mutex
	spans []sdktrace.ReadOnlySpan
}

func (p *captureProcessor) OnStart(context.Context, sdktrace.ReadWriteSpan) {}

func (p *captureProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.spans = append(p.spans, s)
}

func (p *captureProcessor) Shutdown(context.Context) error   { return nil }
func (p *captureProcessor) ForceFlush(context.Context) error { return nil }

func (p *captureProcessor) snapshot() []sdktrace.ReadOnlySpan {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]sdktrace.ReadOnlySpan(nil), p.spans...)
}

func newTestProvider(ratio float64) (*sdktrace.TracerProvider, *captureProcessor) {
	cap := &captureProcessor{}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(newSamplingSpanProcessor(cap, ratio)),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	return tp, cap
}

func startSpan(t *testing.T, tp *sdktrace.TracerProvider, ctx context.Context, opts ...trace.SpanStartOption) {
	t.Helper()
	_, span := tp.Tracer("test").Start(ctx, "op", opts...)
	span.End()
}

func TestSamplingProcessorAlwaysExportsErrors(t *testing.T) {
	tp, cap := newTestProvider(0) // 正常请求全部丢弃，只留错误
	defer tp.Shutdown(context.Background())

	ctx := context.Background()
	// 正常请求：比例 0 时应被丢弃。
	startSpan(t, tp, ctx)

	// 带 200 状态码的正常请求同样丢弃。
	_, okSpan := tp.Tracer("test").Start(ctx, "ok",
		trace.WithAttributes(attribute.Int("http.response.status_code", 200)))
	okSpan.End()

	// span 状态为 Error。
	_, errSpan := tp.Tracer("test").Start(ctx, "err")
	errSpan.SetStatus(codes.Error, "boom")
	errSpan.End()

	// 仅靠 HTTP 状态码属性（otelgin 的字段名）也判为错误。
	_, httpErr := tp.Tracer("test").Start(ctx, "http-err",
		trace.WithAttributes(attribute.Int("http.response.status_code", 500)))
	httpErr.End()

	// 兼容旧 semconv 的属性名，并且 4xx 也算错误。
	_, http4xx := tp.Tracer("test").Start(ctx, "http-4xx",
		trace.WithAttributes(attribute.Int("http.status_code", 404)))
	http4xx.End()

	got := cap.snapshot()
	if len(got) != 3 {
		t.Fatalf("exported %d spans, want 3 error spans", len(got))
	}
	for _, s := range got {
		if s.Name() == "op" || s.Name() == "ok" {
			t.Fatalf("normal span %q should have been sampled away at ratio 0", s.Name())
		}
	}
}

func TestSamplingProcessorRatioOneKeepsEverything(t *testing.T) {
	tp, cap := newTestProvider(1)
	defer tp.Shutdown(context.Background())

	for i := 0; i < 5; i++ {
		startSpan(t, tp, context.Background())
	}
	if got := len(cap.snapshot()); got != 5 {
		t.Fatalf("exported %d spans, want 5", got)
	}
}

func TestSamplingProcessorDeterministicPerTrace(t *testing.T) {
	const ratio = 0.5
	tp, cap := newTestProvider(ratio)
	defer tp.Shutdown(context.Background())

	// 固定 trace ID，验证：同一 trace 的多条 span 同进同出，且与 SDK 的
	// TraceIDRatioBased 决策一致（跨服务一致性的基础）。
	ids := []string{
		"00000000000000000000000000000001",
		"00000000000000000000000000000002",
		"11111111111111111111111111111111",
		"22222222222222222222222222222222",
		"33333333333333333333333333333333",
		"44444444444444444444444444444444",
		"55555555555555555555555555555555",
		"66666666666666666666666666666666",
	}
	sampler := sdktrace.TraceIDRatioBased(ratio)

	for _, hexID := range ids {
		tid, err := trace.TraceIDFromHex(hexID)
		if err != nil {
			t.Fatalf("invalid trace id %q: %v", hexID, err)
		}
		parent := trace.NewSpanContext(trace.SpanContextConfig{
			TraceID:    tid,
			SpanID:     trace.SpanID{1},
			TraceFlags: trace.FlagsSampled,
			Remote:     true,
		})
		ctx := trace.ContextWithSpanContext(context.Background(), parent)

		before := len(cap.snapshot())
		startSpan(t, tp, ctx)
		startSpan(t, tp, ctx)
		got := len(cap.snapshot()) - before

		want := 0
		if sampler.ShouldSample(sdktrace.SamplingParameters{TraceID: tid}).Decision == sdktrace.RecordAndSample {
			want = 2
		}
		if got != want {
			t.Fatalf("trace %s exported %d/2 spans, want %d (same decision as TraceIDRatioBased)", hexID, got, want)
		}
	}
}

func TestSamplingProcessorDropsHealthyProbes(t *testing.T) {
	tp, cap := newTestProvider(1) // 全量比例下仍应丢掉健康探针
	defer tp.Shutdown(context.Background())

	ctx := context.Background()
	_, health := tp.Tracer("test").Start(ctx, "GET /health", trace.WithAttributes(
		attribute.String("http.route", "/health"),
		attribute.Int("http.response.status_code", 200),
	))
	health.End()

	_, metrics := tp.Tracer("test").Start(ctx, "GET /metrics", trace.WithAttributes(
		attribute.String("http.target", "/metrics?format=prometheus"),
	))
	metrics.End()

	// 探针失败（503）仍要保留，不能掩盖就绪检查故障。
	_, failed := tp.Tracer("test").Start(ctx, "GET /health/ready", trace.WithAttributes(
		attribute.String("http.route", "/health/ready"),
		attribute.Int("http.response.status_code", 503),
	))
	failed.End()

	// 业务路由不受影响。
	startSpan(t, tp, ctx, trace.WithAttributes(attribute.String("http.route", "/api/v1/orders")))

	got := cap.snapshot()
	if len(got) != 2 {
		t.Fatalf("exported %d spans, want 2 (failed probe + business route)", len(got))
	}
	if got[0].Name() != "GET /health/ready" || got[1].Name() != "op" {
		t.Fatalf("unexpected exported spans: %q, %q", got[0].Name(), got[1].Name())
	}
}

func TestParseSampleRatio(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want float64
	}{
		{name: "unset", raw: "", want: 0.1},
		{name: "valid", raw: "0.25", want: 0.25},
		{name: "spaces", raw: " 0.5 ", want: 0.5},
		{name: "invalid", raw: "abc", want: 0.1},
		{name: "nan", raw: "NaN", want: 0.1},
		{name: "negative", raw: "-1", want: 0},
		{name: "above one", raw: "2", want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(TraceSampleRatioEnv, tt.raw)
			if got := parseSampleRatio(zap.NewNop()); got != tt.want {
				t.Fatalf("parseSampleRatio(%q) = %v, want %v", tt.raw, got, tt.want)
			}
		})
	}
}

func TestDisabledTracerProviderDoesNotRecord(t *testing.T) {
	tp := disabledTracerProvider()
	defer tp.Shutdown(context.Background())

	_, span := tp.Tracer("test").Start(context.Background(), "op")
	defer span.End()
	if span.IsRecording() {
		t.Fatal("disabled provider must return non-recording spans (ginspan would otherwise capture bodies for nothing)")
	}
}
