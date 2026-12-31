package middleware

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// captureLogs 用内存 writer 捕获 logger 输出。
type captureLogs struct{ buf bytes.Buffer }

func (c *captureLogs) Write(p []byte) (int, error) { return c.buf.Write(p) }

func newTestLogger() (*zap.Logger, *captureLogs) {
	c := &captureLogs{}
	log := zap.New(zapcoreWriter(c))
	return log, c
}

func zapcoreWriter(c *captureLogs) zapcore.Core {
	encCfg := zap.NewProductionEncoderConfig()
	return zapcore.NewCore(
		zapcore.NewJSONEncoder(encCfg),
		zapcore.AddSync(c),
		zap.NewAtomicLevelAt(zap.DebugLevel),
	)
}

// doRequest 走完整中间件链: 记录日志并返回状态码。
func doRequest(t *testing.T, log *zap.Logger, body string, handler func(c *gin.Context)) int {
	t.Helper()
	r := gin.New()
	r.Use(AccessLog(log))
	r.POST("/test", func(c *gin.Context) {
		c.String(200, `{"ok":true}`)
		if handler != nil {
			handler(c)
		}
	})
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/test?a=1", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w.Code
}

func lastLogEntry(t *testing.T, c *captureLogs) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(c.buf.String()), "\n")
	last := lines[len(lines)-1]
	var m map[string]any
	if err := json.Unmarshal([]byte(last), &m); err != nil {
		t.Fatalf("log line is not JSON: %v\n%s", err, last)
	}
	return m
}

func TestAccessLogNon200AlwaysRecordsBody(t *testing.T) {
	log, cap := newTestLogger()
	r := gin.New()
	r.Use(AccessLog(log))
	r.POST("/test", func(c *gin.Context) {
		c.String(400, `{"error":"bad request"}`)
	})
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"user_id":1}`))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)

	m := lastLogEntry(t, cap)
	if m["status"].(float64) != 400 {
		t.Fatalf("expected status 400, got %v", m["status"])
	}
	if m["req_body"] != `{"user_id":1}` {
		t.Errorf("non-200 must record full req_body, got %q", m["req_body"])
	}
	if m["resp_body"] != `{"error":"bad request"}` {
		t.Errorf("non-200 must record full resp_body, got %q", m["resp_body"])
	}
	if _, ok := m["_truncated"]; ok {
		t.Errorf("no truncation expected for small body, got _truncated")
	}
}

func TestAccessLog200BodySampled(t *testing.T) {
	t.Run("sample_rate=1 records body", func(t *testing.T) {
		os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "1")
		defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
		log, cap := newTestLogger()
		doRequest(t, log, `{"x":1}`, nil)
		m := lastLogEntry(t, cap)
		if _, ok := m["req_body"]; !ok {
			t.Errorf("sample_rate=1 should record req_body")
		}
		if _, ok := m["resp_body"]; !ok {
			t.Errorf("sample_rate=1 should record resp_body")
		}
	})

	t.Run("sample_rate=0 skips body", func(t *testing.T) {
		os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "0")
		defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
		log, cap := newTestLogger()
		doRequest(t, log, `{"x":1}`, nil)
		m := lastLogEntry(t, cap)
		if _, ok := m["req_body"]; ok {
			t.Errorf("sample_rate=0 should skip req_body, got %v", m["req_body"])
		}
		if _, ok := m["resp_body"]; ok {
			t.Errorf("sample_rate=0 should skip resp_body, got %v", m["resp_body"])
		}
		// 基本信息始终记录
		if m["status"].(float64) != 200 {
			t.Errorf("basic fields must always be logged, got %v", m)
		}
	})
}

func TestAccessLogSensitiveFieldsMasked(t *testing.T) {
	os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "1")
	defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
	log, cap := newTestLogger()
	doRequest(t, log, `{"username":"bob","password":"super-secret","authcode":"provider-secret","qrinfo":"qr-code-content","mobile":"13800138000","cellphone":"13900139000","verify_code":"123456","ticket":"sso-ticket-secret","mfa_token":"mfa-secret","setup_token":"setup-secret","object_key":"proof/secret.png","transaction_no":"20261013123456","ocr_raw_result":"{\\"amount\\":100}","payer_name":"工程师","payee_name":"客户","at_mobiles":["13800138000"],"to":["ops@example.com"]}`, nil)
	m := lastLogEntry(t, cap)
	body, _ := m["req_body"].(string)
	if strings.Contains(body, "super-secret") {
		t.Errorf("password must be masked, got %q", body)
	}
	if !strings.Contains(body, `"password":"***"`) {
		t.Errorf("password should be replaced with ***, got %q", body)
	}
	if strings.Contains(body, "provider-secret") || strings.Contains(body, "qr-code-content") ||
		!strings.Contains(body, `"authcode":"***"`) || !strings.Contains(body, `"qrinfo":"***"`) {
		t.Errorf("electronic license credentials and QR content must be masked, got %q", body)
	}
	if !strings.Contains(body, "bob") {
		t.Errorf("non-sensitive username should be preserved, got %q", body)
	}
	// The SMS chain carries a phone number in mobile and the code in
	// verify_code; both appear in bodies this middleware records in full on a
	// >=400 response.
	if strings.Contains(body, "13800138000") || strings.Contains(body, "13900139000") || strings.Contains(body, "123456") {
		t.Errorf("mobile, cellphone and verify_code must be masked, got %q", body)
	}
	if !strings.Contains(body, `"verify_code":"***"`) {
		t.Errorf("verify_code should be replaced with ***, got %q", body)
	}
	if strings.Contains(body, "sso-ticket-secret") || !strings.Contains(body, `"ticket":"***"`) {
		t.Errorf("SSO ticket must be masked, got %q", body)
	}
	if strings.Contains(body, "mfa-secret") || strings.Contains(body, "setup-secret") ||
		!strings.Contains(body, `"mfa_token":"***"`) || !strings.Contains(body, `"setup_token":"***"`) {
		t.Errorf("TOTP challenge tokens must be masked, got %q", body)
	}
	// Recipients are arrays on the notification API; the masker has to cover
	// array values too, not just strings.
	if sig := `"at_mobiles":"***"`; !strings.Contains(body, sig) {
		t.Errorf("at_mobiles array should be masked, got %q", body)
	}
	if strings.Contains(body, "ops@example.com") || !strings.Contains(body, `"to":"***"`) {
		t.Errorf("to array should be masked, got %q", body)
	}
	for _, value := range []string{"proof/secret.png", "20261013123456", "工程师", "客户", `\\"amount\\":100`} {
		if strings.Contains(body, value) {
			t.Errorf("new recycling sensitive value %q must be masked, got %q", value, body)
		}
	}
}

func TestAccessLogTruncation(t *testing.T) {
	os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "1")
	os.Setenv("HTTP_LOG_BODY_MAX_BYTES", "16")
	defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
	defer os.Unsetenv("HTTP_LOG_BODY_MAX_BYTES")
	log, cap := newTestLogger()
	doRequest(t, log, `{"long_body":"abcdefghijklmnopqrstuvwxyz"}`, nil)
	m := lastLogEntry(t, cap)
	body, _ := m["req_body"].(string)
	if len(body) > 16 {
		t.Errorf("body should be truncated to 16 bytes, got %d: %q", len(body), body)
	}
	if m["_truncated"] != true {
		t.Errorf("_truncated flag should be set, got %v", m["_truncated"])
	}
}

func TestAccessLogMultipartSkipped(t *testing.T) {
	os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "1")
	defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
	log, cap := newTestLogger()
	r := gin.New()
	r.Use(AccessLog(log))
	r.POST("/upload", func(c *gin.Context) {
		c.String(200, "ok")
	})
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/upload", strings.NewReader("some-binary"))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=xx")
	r.ServeHTTP(w, req)

	m := lastLogEntry(t, cap)
	if _, ok := m["req_body"]; ok {
		t.Errorf("multipart body should be skipped, got %v", m["req_body"])
	}
}

func TestAccessLogTargetFields(t *testing.T) {
	os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "0")
	defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
	log, cap := newTestLogger()
	r := gin.New()
	r.Use(AccessLog(log))
	r.POST("/proxy", func(c *gin.Context) {
		c.Set("target_system", "legacy-php")
		c.Set("target_url", "http://upstream/api/x")
		c.String(200, "ok")
	})
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/proxy", nil)
	r.ServeHTTP(w, req)

	m := lastLogEntry(t, cap)
	if m["target_system"] != "legacy-php" {
		t.Errorf("target_system not recorded, got %v", m["target_system"])
	}
	if m["target_url"] != "http://upstream/api/x" {
		t.Errorf("target_url not recorded, got %v", m["target_url"])
	}
}

// 大响应不能把整个 body 留在内存里：捕获按 HTTP_LOG_BODY_MAX_BYTES 封顶，
// 超出的部分丢弃并置 _truncated。网关会代理下载/导出产物，不封顶时并发几个
// 大响应就足以把堆顶起来。
func TestAccessLogResponseCaptureIsCapped(t *testing.T) {
	os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "1")
	os.Setenv("HTTP_LOG_BODY_MAX_BYTES", "16")
	defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
	defer os.Unsetenv("HTTP_LOG_BODY_MAX_BYTES")

	log, cap := newTestLogger()
	r := gin.New()
	r.Use(AccessLog(log))
	r.GET("/big", func(c *gin.Context) {
		c.String(200, strings.Repeat("x", 64*1024))
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/big", nil))

	// 客户端仍应拿到完整响应 —— 被封顶的只是日志缓冲，不是响应本身。
	if w.Body.Len() != 64*1024 {
		t.Fatalf("响应被改动了: %d 字节", w.Body.Len())
	}
	m := lastLogEntry(t, cap)
	body, _ := m["resp_body"].(string)
	if len(body) > 16 {
		t.Errorf("resp_body 应当封顶在 16 字节, 实际 %d: %q", len(body), body)
	}
	if m["_truncated"] != true {
		t.Errorf("超限时 _truncated 应当为 true, 实际 %v", m["_truncated"])
	}
}

// 未超限时不应打上 _truncated：封顶的缓冲长度恰好等于上限时最容易误判。
func TestAccessLogResponseExactlyAtCapIsNotTruncated(t *testing.T) {
	os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "1")
	os.Setenv("HTTP_LOG_BODY_MAX_BYTES", "16")
	defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
	defer os.Unsetenv("HTTP_LOG_BODY_MAX_BYTES")

	log, cap := newTestLogger()
	r := gin.New()
	r.Use(AccessLog(log))
	r.GET("/exact", func(c *gin.Context) {
		c.String(200, "0123456789abcdef") // 正好 16 字节，分两次写
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/exact", nil))

	m := lastLogEntry(t, cap)
	if m["resp_body"] != "0123456789abcdef" {
		t.Errorf("resp_body=%q", m["resp_body"])
	}
	if _, ok := m["_truncated"]; ok {
		t.Errorf("正好等于上限不应标记 _truncated")
	}
}

// The raw login IP is a JSON body key on dashboard's last-login callback and the
// metadata GeoIP query contract. "ip" must be masked exactly as a key, without
// touching unrelated keys that merely end in _ip (e.g. source_ip).
func TestAccessLogMasksIPField(t *testing.T) {
	os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "1")
	defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
	log, cap := newTestLogger()
	doRequest(t, log, `{"ip":"203.0.113.1","nested":{"ip":"203.0.113.2","IP":"203.0.113.3"},"source_ip":"203.0.113.4"}`, nil)
	m := lastLogEntry(t, cap)
	body, _ := m["req_body"].(string)
	for _, leaked := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		if strings.Contains(body, leaked) {
			t.Errorf("ip value %s must be masked, got %q", leaked, body)
		}
	}
	if !strings.Contains(body, `"source_ip":"203.0.113.4"`) {
		t.Errorf("source_ip must not be matched by the ip key rule, got %q", body)
	}
	if !strings.Contains(body, `"ip":"***"`) {
		t.Errorf("ip should be replaced with ***, got %q", body)
	}
}

func TestAccessLogMasksIPBeforeTruncation(t *testing.T) {
	os.Setenv("HTTP_LOG_BODY_SAMPLE_RATE", "1")
	defer os.Unsetenv("HTTP_LOG_BODY_SAMPLE_RATE")
	os.Setenv("HTTP_LOG_BODY_MAX_BYTES", "80")
	defer os.Unsetenv("HTTP_LOG_BODY_MAX_BYTES")
	log, cap := newTestLogger()
	doRequest(t, log, `{"ip":"203.0.113.9","pad":"`+strings.Repeat("x", 200)+`"}`, nil)
	m := lastLogEntry(t, cap)
	body, _ := m["req_body"].(string)
	if strings.Contains(body, "203.0.113.9") {
		t.Errorf("ip leaked into truncated body: %q", body)
	}
	if m["_truncated"] != true {
		t.Errorf("expected _truncated=true, got %v", m["_truncated"])
	}
}
