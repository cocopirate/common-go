package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cocopirate/common-go/authx"
	"github.com/gin-gonic/gin"
)

func TestInternalOnlyRequiresTokenOutsideDebug(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(InternalOnly("", false))
	r.GET("/internal/ping", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/internal/ping", nil)
	r.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestGatewayIdentitySetsContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(GatewayIdentity())
	r.GET("/api", func(c *gin.Context) {
		if c.GetString("user_id") != "42" {
			t.Fatalf("user_id=%q", c.GetString("user_id"))
		}
		if v, ok := c.Get("account_id"); !ok || v.(int64) != 42 {
			t.Fatalf("account_id=%v ok=%v", v, ok)
		}
		c.Status(http.StatusNoContent)
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Header.Set(authx.HeaderUserID, "42")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestCORSPreflightAllowsIdempotencyKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(CORS())
	r.POST("/api/v1/orders/quick", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/orders/quick", nil)
	req.Header.Set("Origin", "https://www.shanxiuxia.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type,idempotency-key")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("preflight status=%d", w.Code)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("Allow-Origin=%q", w.Header().Get("Access-Control-Allow-Origin"))
	}
	allowHeaders := w.Header().Get("Access-Control-Allow-Headers")
	if !strings.Contains(strings.ToLower(allowHeaders), "idempotency-key") {
		t.Fatalf("Allow-Headers=%q 未包含 idempotency-key", allowHeaders)
	}
}
