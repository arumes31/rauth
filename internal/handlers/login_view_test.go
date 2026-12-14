package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rauth/internal/core"

	"github.com/labstack/echo/v5"
	"github.com/pquerna/otp/totp"
)

func TestLoginTargetHost(t *testing.T) {
	cfg := &core.Config{AllowedHosts: []string{"grafana.example.net"}}
	cases := map[string]string{
		"https://grafana.example.net/d/x?a=1": "grafana.example.net",
		"https://evil.example.com/":           "",
		"javascript:alert(1)":                 "",
		"//grafana.example.net/":              "",
		"/rauthprofile":                       "",
		"":                                    "",
	}
	for rd, want := range cases {
		if got := loginTargetHost(rd, cfg); got != want {
			t.Errorf("loginTargetHost(%q) = %q, want %q", rd, got, want)
		}
	}
}

func TestPageLang(t *testing.T) {
	e := echo.New()
	cases := []struct{ cookie, accept, want string }{
		{"", "", "en"},
		{"", "de-AT,de;q=0.9,en;q=0.8", "de"},
		{"", "fr-FR,en;q=0.5", "en"},
		{"de", "en-US", "de"},
		{"xx", "de", "de"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/rauthlogin", nil)
		if tc.accept != "" {
			req.Header.Set("Accept-Language", tc.accept)
		}
		if tc.cookie != "" {
			req.AddCookie(&http.Cookie{Name: "rauth_lang", Value: tc.cookie})
		}
		c := e.NewContext(req, httptest.NewRecorder())
		if got := pageLang(c); got != tc.want {
			t.Errorf("pageLang(cookie=%q, accept=%q) = %q, want %q", tc.cookie, tc.accept, got, tc.want)
		}
	}
}

func TestTOTPRecentlyValid(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	old, err := totp.GenerateCode(secret, time.Now().Add(-90*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !totpRecentlyValid(old, secret) {
		t.Error("a code from 90 s ago should count as expired, not wrong")
	}
	ancient, _ := totp.GenerateCode(secret, time.Now().Add(-10*time.Minute))
	current, _ := totp.GenerateCode(secret, time.Now())
	if ancient != current && ancient != old && totpRecentlyValid(ancient, secret) {
		t.Error("a code from 10 min ago should count as wrong")
	}
}

func TestSetupKeyHelpers(t *testing.T) {
	if got := groupKey("JBSWY3DPEHPK3PXP"); got != "JBSW Y3DP EHPK 3PXP" {
		t.Errorf("groupKey = %q", got)
	}
	if got := totpIssuer(&core.Config{PublicURL: "https://auth.example.net/"}); got != "RAuth (auth.example.net)" {
		t.Errorf("totpIssuer = %q", got)
	}
	if qr := totpQR("RAuth (auth.example.net)", "dan", "JBSWY3DPEHPK3PXP"); !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Errorf("totpQR did not return a PNG data URI: %.40q", qr)
	}
}

func TestSetupPasskeyNeedsPendingSetup(t *testing.T) {
	e := echo.New()
	h := &AuthHandler{Cfg: &core.Config{}}
	c := e.NewContext(httptest.NewRequest(http.MethodPost, "/rauthsetup2fa/passkey/begin", nil), httptest.NewRecorder())
	var he *echo.HTTPError
	if _, _, _, _, err := h.setupEnrollee(c); !errors.As(err, &he) || he.Code != http.StatusUnauthorized {
		t.Errorf("without a setup cookie: got %v, want 401", err)
	}
	if setupBinding("a") == setupBinding("b") {
		t.Error("setup binding must depend on the setup token")
	}
}
