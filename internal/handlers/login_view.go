package handlers

import (
	"net/url"
	"rauth/internal/core"
	"strings"

	"github.com/labstack/echo/v5"
)

// loginPage renders login.html with the fields every variant needs: CSRF
// token, return URL, the validated target host and the page language.
func (h *AuthHandler) loginPage(c *echo.Context, status int, data map[string]interface{}) error {
	rd := getRD(c)
	data["csrf"] = c.Get("csrf")
	data["rd"] = rd
	if host := loginTargetHost(rd, h.Cfg); host != "" {
		data["rdHost"] = host
	}
	data["lang"] = pageLang(c)
	return c.Render(status, "login.html", data)
}

// loginTargetHost returns the host a login will return to, but only when the
// redirect would actually be followed (same check as ValidateRedirectURL), so
// the page never names a host it is not going to send the visitor to.
func loginTargetHost(rd string, cfg *core.Config) string {
	rd = strings.TrimSpace(rd)
	if rd == "" || core.ValidateRedirectURL(rd, "", "", cfg) != rd {
		return ""
	}
	u, err := url.Parse(rd)
	if err != nil || !u.IsAbs() {
		return ""
	}
	return u.Hostname()
}

// pageLang picks the sign-in page language: the rauth_lang cookie set by the
// footer switch, else the first supported Accept-Language entry, else English.
func pageLang(c *echo.Context) string {
	if ck, err := c.Cookie("rauth_lang"); err == nil && supportedLang(ck.Value) {
		return ck.Value
	}
	for _, part := range strings.Split(c.Request().Header.Get("Accept-Language"), ",") {
		tag, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		base, _, _ := strings.Cut(strings.ToLower(tag), "-")
		if supportedLang(base) {
			return base
		}
	}
	return "en"
}

func supportedLang(l string) bool { return l == "en" || l == "de" }

// attemptsLeftHint is the number of password tries left before the
// per-account lockout, shown only when two or fewer remain. The counter is
// reserved for unknown usernames too, so the hint does not reveal whether an
// account exists.
func (h *AuthHandler) attemptsLeftHint(c *echo.Context) int {
	used, _ := c.Get("loginAttempt").(int)
	left := h.Cfg.RateLimitLoginFailUserMax - used
	if used == 0 || left > 2 || left < 0 {
		return -1
	}
	return left
}

