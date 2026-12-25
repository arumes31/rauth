package handlers

import (
	"context"
	"net/http"
	"net/url"
	"rauth/internal/core"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resetBypassRules(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		core.SetEnvBypassRules(nil)
		_, _ = core.PG.Exec(core.Ctx, "DELETE FROM bypass_rules")
		_ = core.ReloadBypassRules()
	})
}

func bypassTestConfig() *core.Config {
	return &core.Config{
		ServerSecret:           "32byte-secret-key-for-testing-!!",
		CookieDomains:          []string{"example.com"},
		TokenValidityMinutes:   60,
		RateLimitValidateMax:   1000,
		RateLimitValidateDecay: 60,
		AuthBypassHostHeader:   "X-Forwarded-Host",
		AuthBypassURIHeader:    "X-Forwarded-Uri",
	}
}

func validateWith(t *testing.T, h *AuthHandler, host, uri, remote string, cookie *http.Cookie) (int, http.Header) {
	t.Helper()
	c, rec := createTestContext(echo.New(), http.MethodGet, "/rauthvalidate", nil)
	if host != "" {
		c.Request().Header.Set("X-Forwarded-Host", host)
	}
	if uri != "" {
		c.Request().Header.Set("X-Forwarded-Uri", uri)
	}
	if remote != "" {
		c.Request().RemoteAddr = remote
	}
	if cookie != nil {
		c.Request().AddCookie(cookie)
	}
	require.NoError(t, h.Validate(c))
	return rec.Code, rec.Header()
}

func TestValidate_BypassRules(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	core.SetEnvBypassRules([]string{"cloud.example.com", "web.example.com/webhook"})
	h := &AuthHandler{Cfg: bypassTestConfig()}

	t.Run("whole host is anonymous", func(t *testing.T) {
		code, hdr := validateWith(t, h, "cloud.example.com", "/index.php", "", nil)
		assert.Equal(t, http.StatusOK, code)
		assert.Equal(t, "1", hdr.Get("X-RAuth-Anonymous"))
		assert.Equal(t, "", hdr.Get("X-RAuth-User"))
		assert.Equal(t, "0", hdr.Get("X-RAuth-Admin"))
	})

	t.Run("whole host WebDAV semicolon filenames are anonymous", func(t *testing.T) {
		for _, uri := range []string{
			"/remote.php/dav/files/admin/BUILD/hackwerk/scripts/ops;C",
			"/remote.php/dav/files/admin/BUILD/hackwerk/scripts/ops%3BC",
			"/remote.php/dav/files/admin/BUILD/project/Understanding%252bThe%252bManifest.psd1",
		} {
			code, hdr := validateWith(t, h, "cloud.example.com", uri, "127.0.0.1:5000", nil)
			assert.Equal(t, http.StatusOK, code, uri)
			assert.Equal(t, "1", hdr.Get("X-RAuth-Anonymous"), uri)
			assert.Empty(t, hdr.Get("X-RAuth-User"), uri)
		}
	})

	t.Run("path prefix and subpaths are anonymous", func(t *testing.T) {
		for _, uri := range []string{"/webhook", "/webhook/github?x=1"} {
			code, _ := validateWith(t, h, "web.example.com", uri, "", nil)
			assert.Equal(t, http.StatusOK, code, uri)
		}
	})

	t.Run("other paths still require auth", func(t *testing.T) {
		for _, uri := range []string{"/", "/admin", "/webhooks", "/webhook/../admin", "/webhook%2f..%2fadmin", "/webhook/file;C", "/webhook/file%3BC", "/webhook/file%252b.txt", "//webhook/admin"} {
			code, _ := validateWith(t, h, "web.example.com", uri, "", nil)
			assert.Equal(t, http.StatusUnauthorized, code, uri)
		}
	})

	t.Run("only the exact host is public", func(t *testing.T) {
		for _, host := range []string{"cloud.example.com,x", "cloud.example.com,web.example.com", "cloud.example.com, web.example.com", "cloud.example.com.", "cloud.example.com\u00a0"} {
			code, _ := validateWith(t, h, host, "/", "", nil)
			assert.Equal(t, http.StatusUnauthorized, code, "%q", host)
		}
	})

	t.Run("missing headers require auth", func(t *testing.T) {
		code, _ := validateWith(t, h, "", "/webhook", "", nil)
		assert.Equal(t, http.StatusUnauthorized, code)
		code, _ = validateWith(t, h, "cloud.example.com", "", "", nil)
		assert.Equal(t, http.StatusUnauthorized, code)
	})

	t.Run("valid session keeps its identity", func(t *testing.T) {
		seedAccount(t, "testuser")
		token := "bypass-valid-token"
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, map[string]interface{}{
			"status": "valid", "username": "testuser", "ip": "127.0.0.1", "country": "unknown",
		})
		encrypted, _ := core.EncryptToken(token, h.Cfg.ServerSecret)
		code, hdr := validateWith(t, h, "cloud.example.com", "/", "", &http.Cookie{Name: "X-rauth-authtoken", Value: encrypted})
		assert.Equal(t, http.StatusOK, code)
		assert.Equal(t, "testuser", hdr.Get("X-RAuth-User"))
		assert.Empty(t, hdr.Get("X-RAuth-Anonymous"))
	})
}

func TestValidate_BypassTrustedProxies(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	core.SetEnvBypassRules([]string{"cloud.example.com"})
	cfg := bypassTestConfig()
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	h := &AuthHandler{Cfg: cfg}

	code, _ := validateWith(t, h, "cloud.example.com", "/", "10.1.2.3:5000", nil)
	assert.Equal(t, http.StatusOK, code, "trusted proxy")

	code, _ = validateWith(t, h, "cloud.example.com", "/", "203.0.113.7:5000", nil)
	assert.Equal(t, http.StatusUnauthorized, code, "untrusted peer must not be able to claim a bypassed host")
}

func TestValidate_TailscaleSourceBypass(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	cfg := bypassTestConfig()
	cfg.TrustedProxies = []string{"10.253.42.3"}
	cfg.AuthBypassTailscaleIPs = []string{"100.64.160.58"}
	h := &AuthHandler{Cfg: cfg}

	validateTarget := func(host, uri, clientIP, peer string) (int, http.Header) {
		e := echo.New()
		e.IPExtractor = func(r *http.Request) string { return r.Header.Get("X-Real-IP") }
		c, rec := createTestContext(e, http.MethodGet, "/rauthvalidate", nil)
		c.Request().Header.Set("X-Forwarded-Host", host)
		c.Request().Header.Set("X-Forwarded-Uri", uri)
		c.Request().Header.Set("X-Real-IP", clientIP)
		c.Request().RemoteAddr = peer
		require.NoError(t, h.Validate(c))
		return rec.Code, rec.Header()
	}
	validate := func(clientIP, peer string) (int, http.Header) {
		return validateTarget("private.example.com", "/", clientIP, peer)
	}

	code, _ := validateTarget("", "/", "100.64.160.58", "10.253.42.3:5000")
	assert.Equal(t, http.StatusUnauthorized, code, "no policy target")

	core.SetEnvBypassRules([]string{"!private.example.com/admin"})
	code, _ = validateTarget("private.example.com", "/admin/users", "100.64.160.58", "10.253.42.3:5000")
	assert.Equal(t, http.StatusUnauthorized, code, "Login required rule beats the Tailscale grant")
	code, _ = validateTarget("private.example.com", "/", "100.64.160.58", "10.253.42.3:5000")
	assert.Equal(t, http.StatusOK, code, "paths outside the deny rule still pass")
	code, _ = validateTarget("private.example.com", "//health", "100.64.160.58", "10.253.42.3:5000")
	assert.Equal(t, http.StatusUnauthorized, code, "an unclear path could be the one that needs a login")
	core.SetEnvBypassRules(nil)
	code, _ = validateTarget("private.example.com", "//health", "100.64.160.58", "10.253.42.3:5000")
	assert.Equal(t, http.StatusOK, code, "no path rule, so any path passes")

	code, hdr := validate("100.64.160.58", "10.253.42.3:5000")
	assert.Equal(t, http.StatusOK, code, "listed Tailscale host")
	assert.Equal(t, "1", hdr.Get("X-RAuth-Anonymous"))
	assert.Empty(t, hdr.Get("X-RAuth-User"))

	code, _ = validate("100.64.160.59", "10.253.42.3:5000")
	assert.Equal(t, http.StatusUnauthorized, code, "unlisted host")

	code, _ = validate("100.64.160.58", "192.168.3.50:5000")
	assert.Equal(t, http.StatusUnauthorized, code, "peer outside TRUSTED_PROXIES")
}

func TestValidate_BypassSmartModePeers(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	core.SetEnvBypassRules([]string{"cloud.example.com"})
	h := &AuthHandler{Cfg: bypassTestConfig()}

	for _, peer := range []string{"127.0.0.1:5000", "172.18.0.5:5000", "[::1]:5000"} {
		code, _ := validateWith(t, h, "cloud.example.com", "/", peer, nil)
		assert.Equal(t, http.StatusOK, code, peer)
	}
	code, _ := validateWith(t, h, "cloud.example.com", "/", "203.0.113.7:5000", nil)
	assert.Equal(t, http.StatusUnauthorized, code, "public peer without TRUSTED_PROXIES must not use bypass headers")
}

func TestAdminHandler_BypassRules(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	hash, _ := core.HashPassword("AdminPass1!")
	seedUserFields(t, "adminuser", map[string]interface{}{"username": "adminuser", "password": hash})
	cfg := &core.Config{RateLimitLoginFailUserMax: 1000, RateLimitLoginFailUserDecay: 60,
		ServerSecret: "12345678901234567890123456789012", CookieDomains: []string{"example.com"}, TokenValidityMinutes: 60}
	h := &AdminHandler{Cfg: cfg}
	e := echo.New()
	core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken=session-a", "status", "valid", "username", "adminuser", "ip", "127.0.0.1")
	core.TokenDB.Expire(core.Ctx, "X-rauth-authtoken=session-a", time.Hour)
	core.TokenDB.SAdd(core.Ctx, "user_sessions:adminuser", "session-a")
	current := "session-a"
	var lastCookies []*http.Cookie

	postAs := func(token string, fn func(*echo.Context) error, f url.Values) (int, string, error) {
		c, rec := createTestContext(e, http.MethodPost, "/rauthmgmt/bypass", f)
		c.Set("username", "adminuser")
		c.Set("token", token)
		err := fn(c)
		lastCookies = rec.Result().Cookies()
		if he, ok := err.(*echo.HTTPError); ok {
			return he.Code, "", nil
		}
		return rec.Code, rec.Header().Get("Location"), err
	}
	post := func(fn func(*echo.Context) error, f url.Values) (int, string, error) {
		return postAs(current, fn, f)
	}

	// Locked: every change is refused, even with a password in the form.
	code, _, err := post(h.AddBypassRule, url.Values{"rule": {"web.example.com/webhook"}, "current_password": {"AdminPass1!"}})
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, code, "locked")
	_, ok := core.MatchBypassForContext(context.Background(), "web.example.com", "/webhook")
	assert.False(t, ok)

	code, _, _ = post(h.UnlockBypass, url.Values{})
	assert.Equal(t, http.StatusBadRequest, code, "step-up required")
	code, _, _ = post(h.UnlockBypass, url.Values{"current_password": {"wrong"}})
	assert.Equal(t, http.StatusBadRequest, code, "wrong password")
	code, _, _ = postAs("", h.UnlockBypass, url.Values{"current_password": {"AdminPass1!"}})
	assert.Equal(t, http.StatusUnauthorized, code, "no session token")

	code, loc, err := post(h.UnlockBypass, url.Values{"current_password": {"AdminPass1!"}, "back": {"waf"}})
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, code)
	assert.Equal(t, "/rauthmgmt?success=bypass_unlocked#waf", loc, "the unlock returns to the page it was made on")
	// The unlock moved the session to a new token, delivered only in this
	// response. A copy of the old cookie is neither unlocked nor valid.
	require.Len(t, lastCookies, 1)
	current, err = core.DecryptToken(lastCookies[0].Value, cfg.ServerSecret)
	require.NoError(t, err)
	assert.NotEqual(t, "session-a", current)
	assert.Zero(t, core.TokenDB.Exists(core.Ctx, "X-rauth-authtoken=session-a", "bypass_unlock:session-a").Val())
	assert.Equal(t, "valid", core.TokenDB.HGet(core.Ctx, "X-rauth-authtoken="+current, "status").Val())
	members, _ := core.TokenDB.SMembers(core.Ctx, "user_sessions:adminuser").Result()
	assert.Equal(t, []string{current}, members)
	ttl := core.TokenDB.TTL(core.Ctx, "bypass_unlock:"+current).Val()
	assert.Greater(t, ttl, time.Duration(0))
	assert.LessOrEqual(t, ttl, bypassUnlockTTL)
	code, _, _ = postAs("session-a", h.AddBypassRule, url.Values{"rule": {"stolen.example.com"}})
	assert.Equal(t, http.StatusForbidden, code, "a cookie copied before the step-up must not be unlocked")

	// Unlocked: several changes without further step-up.
	code, _, _ = post(h.AddBypassRule, url.Values{"rule": {"https://bad"}})
	assert.Equal(t, http.StatusBadRequest, code, "invalid rule")

	for _, f := range []url.Values{
		{"rule": {"app.example.com/"}},
		{"rule": {"app.example.com/example"}, "action": {"deny"}},
		{"rule": {"app.example.com/*"}, "note": {"rest is public"}},
	} {
		code, loc, err = post(h.AddBypassRule, f)
		require.NoError(t, err)
		assert.Equal(t, http.StatusFound, code, f.Get("rule"))
		assert.Equal(t, "/rauthmgmt?success=bypass_added#bypass", loc)
	}
	for uri, want := range map[string]bool{"/": true, "/foo": true, "/example": false, "/example/x": false} {
		_, ok = core.MatchBypassForContext(context.Background(), "app.example.com", uri)
		assert.Equal(t, want, ok, uri)
	}

	code, _, _ = post(h.AddBypassRule, url.Values{"rule": {"app.example.com/example"}})
	assert.Equal(t, http.StatusConflict, code, "duplicate")

	// Another session of the same admin is not unlocked.
	code, _, _ = postAs("session-b", h.DeleteBypassRule, url.Values{"rule": {"app.example.com/example"}})
	assert.Equal(t, http.StatusForbidden, code)

	code, loc, err = post(h.UpdateBypassRule, url.Values{"original_rule": {"app.example.com/example"}, "rule": {"app.example.com/example"}, "action": {"allow"}})
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, code)
	assert.Equal(t, "/rauthmgmt?success=bypass_updated#bypass", loc)
	_, ok = core.MatchBypassForContext(context.Background(), "app.example.com", "/example")
	assert.True(t, ok)

	code, _, _ = post(h.UpdateBypassRule, url.Values{"original_rule": {"app.example.com/nope"}, "rule": {"app.example.com/x"}})
	assert.Equal(t, http.StatusNotFound, code)

	code, loc, err = post(h.DeleteBypassRule, url.Values{"rule": {"app.example.com/example"}})
	require.NoError(t, err)
	assert.Equal(t, http.StatusFound, code)
	assert.Equal(t, "/rauthmgmt?success=bypass_deleted#bypass", loc)

	code, _, _ = post(h.DeleteBypassRule, url.Values{"rule": {"app.example.com/example"}})
	assert.Equal(t, http.StatusNotFound, code)

	// Lock ends the unlock immediately.
	code, loc, _ = post(h.LockBypass, url.Values{})
	assert.Equal(t, http.StatusFound, code)
	assert.Equal(t, "/rauthmgmt?success=bypass_locked#bypass", loc)
	code, _, _ = post(h.DeleteBypassRule, url.Values{"rule": {"app.example.com"}})
	assert.Equal(t, http.StatusForbidden, code)
}

// bypassUnlockKey is the TokenDB key marking a session as unlocked for bypass
// rule changes. It is bound to the session token, so another session (or a
// stolen cookie from before the step-up) does not inherit it.
func bypassUnlockKey(token string) string { return "bypass_unlock:" + token }
