package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"

	"rauth/internal/core"
)

func TestErrorPageContext(t *testing.T) {
	cfg := &core.Config{AuthBypassHostHeader: "X-Forwarded-Host", TrustedProxies: []string{"10.0.0.1"}, AllowedHosts: []string{"app.example.com"}}
	for _, tc := range []struct {
		name, remote, query, wantHost, wantBack string
	}{
		{"trusted proxy shows host", "10.0.0.1:1", "", "app.example.com", ""},
		{"untrusted peer hides host", "203.0.113.9:1", "", "", ""},
		{"validated back", "203.0.113.9:1", "?rd=/rauthprofile", "", "/rauthprofile"},
		{"open redirect dropped", "203.0.113.9:1", "?rd=https://evil.test/", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := echo.New()
			e.Use(requestIDMiddleware)
			setupRenderer(e)
			setupErrorHandlers(e, cfg)
			e.GET("/x", func(c *echo.Context) error { return echo.NewHTTPError(http.StatusForbidden, "") })
			req := httptest.NewRequest(http.MethodGet, "/x"+tc.query, nil)
			req.RemoteAddr = tc.remote
			req.Header.Set("X-Forwarded-Host", "App.Example.com")
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			body := rec.Body.String()
			id := rec.Header().Get("X-Request-ID")
			assert.Len(t, id, 16)
			assert.Contains(t, body, id)
			assert.Contains(t, body, "403 - Access Forbidden")
			assert.Contains(t, body, `href="/rauthlogin"`) // switch account without CSRF
			if tc.wantHost != "" {
				assert.Contains(t, body, "not allowed to open "+tc.wantHost+".")
			} else {
				assert.Contains(t, body, "not allowed to open this page.")
			}
			if tc.wantBack != "" {
				assert.Contains(t, body, `href="`+tc.wantBack+`" class="btn btn-outline-secondary`)
			} else {
				assert.NotContains(t, body, "bi-arrow-left")
			}
		})
	}
}
