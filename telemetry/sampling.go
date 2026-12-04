package telemetry

import (
	"context"
	"math"
	"os"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.uber.org/zap"
)

// TraceSampleRatioEnv 控制正常（非错误）请求链路的导出比例，取值 0..1，默认 0.1。
// 错误 span 不受它影响，恒为 100% 导出。
//
// 为什么不能直接用 head sampler（如 ParentBased(TraceIDRatioBased)）：head
// sampler 在请求开始时就决定了要不要记录，那时还不知道请求最终会不会失败；
// 一旦决定 Drop，span 不记录、也没有状态，错误就再也找不回来。所以这里 head
// 阶段始终 AlwaysSample，在 span 结束后、交给 BatchSpanProcessor 之前再过滤。
//
// 过滤决策按 trace_id 确定性计算（复用 SDK 的 TraceIDRatioBased），因此同一
// 条链路在网关和下游服务上的去留一致，不会出现半条正常链路。
const TraceSampleRatioEnv = "OTEL_TRACE_SAMPLE_RATIO"

// defaultTraceSampleRatio 是未配置（或配置非法）时的正常请求导出比例。
// 全量上报在高峰期写入成本过高；错误 span 仍然 100% 导出，所以默认保留 10%
// 的正常链路用于看整体耗时与调用关系。
const defaultTraceSampleRatio = 0.1

// parseSampleRatio 读取并校验采样比例。未设置或非法值回落到 0.1，越界值夹到
// [0,1]，不因为一个笔误把链路观测整体关掉。
func parseSampleRatio(log *zap.Logger) float64 {
	raw := strings.TrimSpace(os.Getenv(TraceSampleRatioEnv))
	if raw == "" {
		return defaultTraceSampleRatio
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		log.Warn("invalid OTEL_TRACE_SAMPLE_RATIO — falling back to 0.1",
			zap.String("value", raw), zap.Error(err))
		return defaultTraceSampleRatio
	}
	if v < 0 {
		log.Warn("OTEL_TRACE_SAMPLE_RATIO < 0 — clamped to 0 (errors are still exported)",
			zap.String("value", raw))
		return 0
	}
	if v > 1 {
		log.Warn("OTEL_TRACE_SAMPLE_RATIO > 1 — clamped to 1",
			zap.String("value", raw))
		return 1
	}
	return v
}

// samplingSpanProcessor 在 span 结束时决定是否交给下一级（BatchSpanProcessor）
// 导出：
//   - 错误 span 恒导出 —— 错误 100% 可观测；
//   - 正常 span 按 trace_id 比例导出 —— 同一条 trace 在各服务上决策一致。
//
// 注意：正常请求的 span 仍然被记录（ginspan 仍会抓 body），只是不进入导出队列。
// 这是“错误 100%”的固有代价；若只想省导出量，这层足够，若还要省记录开销，
// 需要另做 head 采样（会失去错误全量）。
type samplingSpanProcessor struct {
	next         sdktrace.SpanProcessor
	ratio        float64
	ratioSampler sdktrace.Sampler
}

func newSamplingSpanProcessor(next sdktrace.SpanProcessor, ratio float64) sdktrace.SpanProcessor {
	return &samplingSpanProcessor{
		next:         next,
		ratio:        ratio,
		ratioSampler: sdktrace.TraceIDRatioBased(ratio),
	}
}

func (p *samplingSpanProcessor) OnStart(parent context.Context, s sdktrace.ReadWriteSpan) {
	p.next.OnStart(parent, s)
}

func (p *samplingSpanProcessor) OnEnd(s sdktrace.ReadOnlySpan) {
	if p.keep(s) {
		p.next.OnEnd(s)
	}
}

func (p *samplingSpanProcessor) Shutdown(ctx context.Context) error {
	return p.next.Shutdown(ctx)
}

func (p *samplingSpanProcessor) ForceFlush(ctx context.Context) error {
	return p.next.ForceFlush(ctx)
}

func (p *samplingSpanProcessor) keep(s sdktrace.ReadOnlySpan) bool {
	if isErrorSpan(s) {
		return true
	}
	// 探针不打业务价值：K8s 每隔几秒探一次 /health，全量导出只会淹没 Tempo。
	// 探针失败时 isErrorSpan 已放行，所以不会掩盖就绪探针的 503。
	if isHealthCheckSpan(s) {
		return false
	}
	if p.ratio >= 1 {
		return true
	}
	// 与 head sampler 的 TraceIDRatioBased 使用同一算法，保证不同进程对同一
	// trace_id 的判定一致。
	res := p.ratioSampler.ShouldSample(sdktrace.SamplingParameters{
		TraceID: s.SpanContext().TraceID(),
	})
	return res.Decision == sdktrace.RecordAndSample
}

// isErrorSpan 判定错误 span。除了 span 状态，还要看 HTTP 状态码：otelgin 只把
// 5xx 标成 Error，4xx 保持 Unset（ginspan 会补标，但 body 为空时旧逻辑会漏掉），
// 而平台约定业务失败走 4xx，所以状态码 >=400 一律视为错误。
func isErrorSpan(s sdktrace.ReadOnlySpan) bool {
	if s.Status().Code == codes.Error {
		return true
	}
	for _, kv := range s.Attributes() {
		switch string(kv.Key) {
		case "http.response.status_code", "http.status_code":
			// 这两个键只会以 int 写入（otelgin / semconv）；非整数时 AsInt64
			// 返回 0，不会被误判成错误。
			if kv.Value.AsInt64() >= 400 {
				return true
			}
		}
	}
	return false
}

// isHealthCheckSpan 识别健康检查/指标抓取请求。otelgin 把 Gin 的 FullPath
// 写成 http.route；ginspan 另外写 http.target（含 query），两者取其一即可。
func isHealthCheckSpan(s sdktrace.ReadOnlySpan) bool {
	var route, target string
	for _, kv := range s.Attributes() {
		switch string(kv.Key) {
		case "http.route":
			route = kv.Value.AsString()
		case "http.target":
			target = kv.Value.AsString()
		}
	}
	if route == "" && target != "" {
		route = target
		if i := strings.IndexByte(route, '?'); i >= 0 {
			route = route[:i]
		}
	}
	switch route {
	case "/health", "/health/live", "/health/ready", "/metrics":
		return true
	}
	return false
}

// disabledTracerProvider 用于“端点未配置/初始化失败”的降级路径。
//
// 必须显式 NeverSample：sdktrace.NewTracerProvider() 的默认 sampler 是
// ParentBased(AlwaysSample)，即使没有 exporter 也会为每个请求创建 Recording
// span，ginspan 随之抓取最多 4KB 请求/响应体，全部白白丢弃。NeverSample 让
// span 直接变成 non-recording，ginspan 的 IsRecording 判断会跳过整段开销。
func disabledTracerProvider() *sdktrace.TracerProvider {
	return sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.NeverSample()))
}
