package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"rauth/internal/core"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/labstack/echo/v5"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetRD(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		formRD   string
		expected string
	}{
		{
			name:     "query redirect",
			target:   "/rauthlogin?rd=%2Fdashboard",
			expected: "/dashboard",
		},
		{
			name:     "form redirect is ignored",
			target:   "/rauthlogin",
			formRD:   "/from-form",
			expected: "",
		},
		{
			name:     "query redirect takes precedence",
			target:   "/rauthlogin?rd=%2Ffrom-query",
			formRD:   "/from-form",
			expected: "/from-query",
		},
		{
			name:     "encoded redirect keeps its query",
			target:   "/rauthlogin?rd=https%3A%2F%2Fapp.example.com%2Fx%3Fa%3D1%26b%3D2",
			expected: "https://app.example.com/x?a=1&b=2",
		},
		{
			name:     "unencoded proxy redirect keeps every parameter",
			target:   "/rauthlogin?rd=https://app.example.com/x?a=1&b=2",
			expected: "https://app.example.com/x?a=1&b=2",
		},
		{
			name:     "unencoded proxy redirect keeps its escapes",
			target:   "/rauthlogin?rd=https://app.example.com/a%20b?q=x%26y+z&n=1",
			expected: "https://app.example.com/a%20b?q=x%26y+z&n=1",
		},
		{
			name:     "unencoded redirect without query",
			target:   "/rauthlogin?rd=https://app.example.com/x",
			expected: "https://app.example.com/x",
		},
		{
			name:     "encoded redirect after another parameter",
			target:   "/webauthn/login/finish?username=alice&rd=%2Fdash%3Fa%3D1",
			expected: "/dash?a=1",
		},
		{
			name:     "literal ? in a later parameter is not part of rd",
			target:   "/rauthlogin?rd=%2Fdashboard&next=/help?x=1",
			expected: "/dashboard",
		},
		{
			name:     "unencoded redirect with its own query after another parameter",
			target:   "/webauthn/login/finish?username=alice&rd=https://app.example.com/x?a=1&b=2",
			expected: "https://app.example.com/x?a=1&b=2",
		},
		{
			name:     "duplicate encoded redirect takes the first",
			target:   "/rauthlogin?rd=%2Fa&rd=%2Fb",
			expected: "/a",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			form := url.Values{"rd": []string{tt.formRD}}
			req := httptest.NewRequest(http.MethodPost, tt.target, strings.NewReader(form.Encode()))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationForm)
			c := echo.New().NewContext(req, httptest.NewRecorder())

			assert.Equal(t, tt.expected, getRD(c))
			assert.Nil(t, req.PostForm, "getRD must not parse the request body")
		})
	}
}

func TestAuthHandler_Root(t *testing.T) {
	setupHandlersTest(t)
	cfg := &core.Config{ServerSecret: "32byte-secret-key-for-testing-!!"}
	h := &AuthHandler{Cfg: cfg}
	e := echo.New()

	t.Run("Redirect to login when no cookie", func(t *testing.T) {
		c, rec := createTestContext(e, http.MethodGet, "/", nil)

		err := h.Root(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/rauthlogin", rec.Header().Get("Location"))
	})
}

func TestAuthHandler_Login(t *testing.T) {
	setupHandlersTest(t)

	cfg := &core.Config{
		ServerSecret:              "32byte-secret-key-for-testing-!!",
		CookieDomains:             []string{"example.com"},
		TokenValidityMinutes:      60,
		RateLimitLoginMax:         1000,
		RateLimitLoginDecay:       300,
		RateLimitLoginAccessMax:   1000,
		RateLimitLoginFailUserMax: 1000,
		RateLimitLoginFailIPMax:   1000,
	}
	h := &AuthHandler{Cfg: cfg}
	e := echo.New()

	// Mock renderer
	e.Renderer = &mockRenderer{}

	// Create test user
	password := "testpass"
	hash, _ := core.HashPassword(password)
	seedUserFields(t, "testuser", map[string]interface{}{
		"username": "testuser",
		"password": hash,
	})

	t.Run("Successful login", func(t *testing.T) {
		f := make(url.Values)
		f.Set("username", "testuser")
		f.Set("password", "testpass")

		c, rec := createTestContext(e, http.MethodPost, "/rauthlogin", f)

		err := h.Login(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.NotEmpty(t, rec.Header().Get("Set-Cookie"))
	})

	t.Run("Passkey-only account never reaches 2FA setup with a password", func(t *testing.T) {
		seedUserFields(t, "keyonly", map[string]interface{}{"username": "keyonly", "password": hash})
		require.NoError(t, core.SaveWebAuthnCredential("keyonly", &webauthn.Credential{ID: []byte("key-only")}, mustGen(t, "keyonly")))
		f := make(url.Values)
		f.Set("username", "keyonly")
		f.Set("password", "testpass")
		c, rec := createTestContext(e, http.MethodPost, "/rauthlogin", f)
		assert.NoError(t, h.Login(c))
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.NotContains(t, rec.Header().Get("Location"), "/rauthsetup2fa")
		for _, ck := range rec.Result().Cookies() {
			assert.NotEqual(t, "rauth_setup_pending", ck.Name)
		}
	})

	t.Run("Failed login - wrong password", func(t *testing.T) {
		f := make(url.Values)
		f.Set("username", "testuser")
		f.Set("password", "wrongpass")

		c, rec := createTestContext(e, http.MethodPost, "/rauthlogin", f)

		err := h.Login(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("Rate limit exceeded", func(t *testing.T) {
		clientIP := "192.168.1.100"
		// Temporarily set limit low for this subtest
		oldMax := h.Cfg.RateLimitLoginMax
		h.Cfg.RateLimitLoginMax = 10
		defer func() { h.Cfg.RateLimitLoginMax = oldMax }()

		core.RateLimitDB.Set(core.Ctx, "rate_limit:login_post_ip:"+clientIP, 11, 0)

		f := make(url.Values)
		f.Set("username", "testuser")
		f.Set("password", "testpass")

		c, rec := createTestContext(e, http.MethodPost, "/rauthlogin", f)
		c.Request().Header.Set(echo.HeaderXRealIP, clientIP)

		err := h.Login(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	})

	t.Run("Login triggers 2FA session", func(t *testing.T) {
		// Create user with 2FA enabled
		password := "testpass"
		hash, _ := core.HashPassword(password)
		seedUserFields(t, "2fauser", map[string]interface{}{
			"username":   "2fauser",
			"password":   hash,
			"2fa_secret": "JBSWY3DPEHPK3PXP",
		})

		f := make(url.Values)
		f.Set("username", "2fauser")
		f.Set("password", "testpass")

		c, rec := createTestContext(e, http.MethodPost, "/rauthlogin", f)

		err := h.Login(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)

		// Should set rauth_2fa_pending cookie
		cookies := rec.Result().Cookies()
		found := false
		for _, ck := range cookies {
			if ck.Name == "rauth_2fa_pending" {
				found = true
				break
			}
		}
		assert.True(t, found)

		// Check renderer data
		renderer := e.Renderer.(*mockRenderer)
		data := renderer.LastData.(map[string]interface{})
		assert.True(t, data["display2fa"].(bool))
		assert.Equal(t, "2fauser", data["username"])
	})

	t.Run("Login triggers 2FA setup session with rd", func(t *testing.T) {
		// User with no 2FA
		password := "testpass"
		hash, _ := core.HashPassword(password)
		seedUserFields(t, "newuser", map[string]interface{}{
			"username": "newuser",
			"password": hash,
		})

		rd := "/after-setup"
		f := make(url.Values)
		f.Set("username", "newuser")
		f.Set("password", "testpass")

		c, rec := createTestContext(e, http.MethodPost, "/rauthlogin?rd="+url.QueryEscape(rd), f)

		err := h.Login(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Contains(t, rec.Header().Get("Location"), "/rauthsetup2fa")
		assert.Contains(t, rec.Header().Get("Location"), "rd="+url.QueryEscape(rd))
	})

}

func TestAuthHandler_Validate(t *testing.T) {
	setupHandlersTest(t)

	cfg := &core.Config{
		ServerSecret:              "32byte-secret-key-for-testing-!!",
		CookieDomains:             []string{"example.com"},
		TokenValidityMinutes:      60,
		RateLimitLoginMax:         1000,
		RateLimitLoginDecay:       60,
		RateLimitValidateMax:      1000,
		RateLimitValidateDecay:    60,
		RateLimitLoginAccessMax:   1000,
		RateLimitLoginFailUserMax: 1000,
		RateLimitLoginFailIPMax:   1000,
	}
	h := &AuthHandler{Cfg: cfg}
	seedAccount(t, "testuser")
	e := echo.New()

	t.Run("Valid token", func(t *testing.T) {
		token := "valid-token"
		encrypted, _ := core.EncryptToken(token, cfg.ServerSecret)

		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, map[string]interface{}{
			"status":   "valid",
			"username": "testuser",
			"ip":       "127.0.0.1",
			"country":  "unknown",
		})

		c, rec := createTestContext(e, http.MethodGet, "/rauthvalidate", nil)
		c.Request().AddCookie(&http.Cookie{Name: "X-rauth-authtoken", Value: encrypted})

		err := h.Validate(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "testuser", rec.Header().Get("X-RAuth-User"))
	})

	t.Run("Geo-check failure", func(t *testing.T) {
		token := "geo-token"
		encrypted, _ := core.EncryptToken(token, cfg.ServerSecret)

		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, map[string]interface{}{
			"status":   "valid",
			"username": "testuser",
			"ip":       "1.1.1.1",
			"country":  "DE",
		})

		clientIP := "8.8.8.8"
		core.GeoCache.Put(clientIP, "US")

		c, rec := createTestContext(e, http.MethodGet, "/rauthvalidate", nil)
		c.Request().Header.Set(echo.HeaderXRealIP, clientIP)
		c.Request().AddCookie(&http.Cookie{Name: "X-rauth-authtoken", Value: encrypted})

		err := h.Validate(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})

	t.Run("User-Agent mismatch invalidates session", func(t *testing.T) {
		token := "ua-token"
		encrypted, _ := core.EncryptToken(token, cfg.ServerSecret)

		redisKey := "X-rauth-authtoken=" + token
		core.TokenDB.HSet(core.Ctx, redisKey, map[string]interface{}{
			"status":     "valid",
			"username":   "testuser",
			"ip":         "127.0.0.1",
			"country":    "unknown",
			"user_agent": "Mozilla/5.0 (Original Browser)",
		})

		c, rec := createTestContext(e, http.MethodGet, "/rauthvalidate", nil)
		c.Request().Header.Set("User-Agent", "Mozilla/5.0 (Attacker Browser)")
		c.Request().AddCookie(&http.Cookie{Name: "X-rauth-authtoken", Value: encrypted})

		err := h.Validate(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)

		// Verify session was deleted from Redis
		exists, _ := core.TokenDB.Exists(core.Ctx, redisKey).Result()
		assert.Equal(t, int64(0), exists)
	})
}

func TestAuthHandler_Validate_GeoChangeMode(t *testing.T) {
	setupHandlersTest(t)
	seedAccount(t, "geouser")

	baseCfg := func(mode string) *core.Config {
		return &core.Config{
			ServerSecret:           "32byte-secret-key-for-testing-!!",
			CookieDomains:          []string{"example.com"},
			TokenValidityMinutes:   60,
			RateLimitValidateMax:   1000,
			RateLimitValidateDecay: 60,
			GeoChangeMode:          mode,
		}
	}
	e := echo.New()

	setupSession := func(token string) string {
		encrypted, _ := core.EncryptToken(token, "32byte-secret-key-for-testing-!!")
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, map[string]interface{}{
			"status":   "valid",
			"username": "geouser",
			"ip":       "1.1.1.1",
			"country":  "DE",
		})
		return encrypted
	}

	t.Run("strict mode invalidates on country change", func(t *testing.T) {
		h := &AuthHandler{Cfg: baseCfg("strict")}
		encrypted := setupSession("geo-strict-token")
		core.GeoCache.Put("8.8.4.4", "US")

		c, rec := createTestContext(e, http.MethodGet, "/rauthvalidate", nil)
		c.Request().Header.Set(echo.HeaderXRealIP, "8.8.4.4")
		c.Request().AddCookie(&http.Cookie{Name: "X-rauth-authtoken", Value: encrypted})

		err := h.Validate(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)

		exists, _ := core.TokenDB.Exists(core.Ctx, "X-rauth-authtoken=geo-strict-token").Result()
		assert.Equal(t, int64(0), exists)
	})

	t.Run("lenient mode tolerates and updates stored country", func(t *testing.T) {
		h := &AuthHandler{Cfg: baseCfg("lenient")}
		encrypted := setupSession("geo-lenient-token")
		core.GeoCache.Put("8.8.4.4", "US")

		c, rec := createTestContext(e, http.MethodGet, "/rauthvalidate", nil)
		c.Request().Header.Set(echo.HeaderXRealIP, "8.8.4.4")
		c.Request().AddCookie(&http.Cookie{Name: "X-rauth-authtoken", Value: encrypted})

		err := h.Validate(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)

		// Session survives and its stored country is updated to the new one.
		country, _ := core.TokenDB.HGet(core.Ctx, "X-rauth-authtoken=geo-lenient-token", "country").Result()
		assert.Equal(t, "US", country)
	})
}

func TestAuthHandler_CompleteSetup2FA(t *testing.T) {

	cfg := &core.Config{
		ServerSecret:              "32byte-secret-key-for-testing-!!",
		CookieDomains:             []string{"example.com"},
		TokenValidityMinutes:      60,
		RateLimitLoginMax:         1000,
		RateLimitLoginDecay:       60,
		RateLimitValidateMax:      1000,
		RateLimitValidateDecay:    60,
		RateLimitLoginAccessMax:   1000,
		RateLimitLoginAccessDecay: 60,
		RateLimitLoginFailUserMax: 1000,
		RateLimitLoginFailIPMax:   1000,
		RateLimitLoginFailIPDecay: 60,
	}
	h := &AuthHandler{Cfg: cfg}
	e := echo.New()
	e.Renderer = &mockRenderer{}

	// Helper to setup a valid pending session
	setupPending := func(username, setupToken, secret string) string {
		encryptedToken, _ := core.EncryptToken(setupToken, cfg.ServerSecret)
		// The account exists by the time setup completes (the user just passed the
		// password step); keep any record a test created itself.
		seedUserFields(t, username, nil)
		value := core.PendingTokenValue(username, mustGen(t, username))
		core.TokenDB.Set(core.Ctx, "pending_setup:"+setupToken, value, 10*time.Minute)
		core.TokenDB.Set(core.Ctx, "pending_setup_secret:"+setupToken, secret, 5*time.Minute)
		return encryptedToken
	}

	t.Run("login_access rate limit", func(t *testing.T) {
		setupHandlersTest(t)
		clientIP := "1.2.3.4"
		core.RateLimitDB.Set(core.Ctx, "rate_limit:login_access:"+clientIP, cfg.RateLimitLoginAccessMax+1, 0)

		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", nil)
		c.Request().Header.Set(echo.HeaderXRealIP, clientIP)

		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
		assert.Contains(t, e.Renderer.(*mockRenderer).LastData.(map[string]interface{})["error"], "Too many requests")
	})

	t.Run("login_post_ip rate limit", func(t *testing.T) {
		setupHandlersTest(t)
		clientIP := "1.2.3.4"
		core.RateLimitDB.Set(core.Ctx, "rate_limit:login_post_ip:"+clientIP, cfg.RateLimitLoginMax+1, 0)

		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", nil)
		c.Request().Header.Set(echo.HeaderXRealIP, clientIP)

		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
		assert.Contains(t, e.Renderer.(*mockRenderer).LastData.(map[string]interface{})["error"], "Too many attempts from this IP")
	})

	t.Run("Missing cookie", func(t *testing.T) {
		setupHandlersTest(t)
		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", nil)
		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/rauthlogin", rec.Header().Get("Location"))
	})

	t.Run("Invalid cookie decryption", func(t *testing.T) {
		setupHandlersTest(t)
		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", nil)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: "garbage"})
		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/rauthlogin", rec.Header().Get("Location"))
	})

	t.Run("Missing pending_setup in Redis", func(t *testing.T) {
		setupHandlersTest(t)
		setupToken := "valid-looking-token"
		encrypted, _ := core.EncryptToken(setupToken, cfg.ServerSecret)
		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", nil)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: encrypted})

		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/rauthlogin", rec.Header().Get("Location"))
	})

	t.Run("Missing pending_setup_secret in Redis", func(t *testing.T) {
		setupHandlersTest(t)
		username := "user1"
		setupToken := "token1"
		encrypted, _ := core.EncryptToken(setupToken, cfg.ServerSecret)
		core.TokenDB.Set(core.Ctx, "pending_setup:"+setupToken, username, 10*time.Minute)

		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", nil)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: encrypted})

		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/rauthsetup2fa", rec.Header().Get("Location"))
	})

	t.Run("2fa_fail_user rate limit", func(t *testing.T) {
		setupHandlersTest(t)
		username := "user1"
		setupToken := "token1"
		secret := "JBSWY3DPEHPK3PXP"
		encrypted := setupPending(username, setupToken, secret)

		core.RateLimitDB.Set(core.Ctx, "rate_limit:2fa_fail_user:"+username, cfg.RateLimitLoginFailUserMax+1, 0)

		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", nil)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: encrypted})

		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusTooManyRequests, rec.Code)
		assert.Contains(t, e.Renderer.(*mockRenderer).LastData.(map[string]interface{})["error"], "Too many failed attempts")
	})

	t.Run("Invalid TOTP code", func(t *testing.T) {
		setupHandlersTest(t)
		username := "user1"
		setupToken := "token1"
		secret := "JBSWY3DPEHPK3PXP"
		encrypted := setupPending(username, setupToken, secret)

		f := make(url.Values)
		f.Set("totp_code", "000000")
		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", f)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: encrypted})

		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, e.Renderer.(*mockRenderer).LastData.(map[string]interface{})["error"], "Invalid code")

		// Verify penalization (login_fail_ip should be incremented)
		clientIP := "127.0.0.1"
		count, _ := core.RateLimitDB.Get(core.Ctx, "rate_limit:login_fail_ip:"+clientIP).Int()
		assert.Equal(t, 1, count)
	})

	t.Run("Successful TOTP Setup", func(t *testing.T) {
		setupHandlersTest(t)
		username := "setupuser"
		setupToken := "setup-token-abc"
		secret := "JBSWY3DPEHPK3PXP"
		// The user always exists by the time setup completes (they authenticated
		// with a password first); create it so issueToken can stamp groups/admin.
		_ = core.CreateUser(username, "password123", "setup@example.com", false, "")
		encryptedToken := setupPending(username, setupToken, secret)

		code, _ := totp.GenerateCode(secret, time.Now())

		f := make(url.Values)
		f.Set("totp_code", code)

		c, rec := createTestContext(e, http.MethodPost, "/rauthsetup2fa", f)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: encryptedToken})

		err := h.CompleteSetup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)

		saved := userField(t, username, "2fa_secret")
		decrypted := core.Decrypt2FASecret(saved, cfg.ServerSecret, username)
		assert.Equal(t, secret, decrypted)

		// Verify cleanup
		exists, _ := core.TokenDB.Exists(core.Ctx, "pending_setup:"+setupToken).Result()
		assert.Equal(t, int64(0), exists)
	})
}

func TestAuthHandler_InvalidateSessionIntegration(t *testing.T) {
	setupHandlersTest(t)

	cfg := &core.Config{
		ServerSecret:              "32byte-secret-key-for-testing-!!",
		CookieDomains:             []string{"example.com"},
		TokenValidityMinutes:      60,
		RateLimitLoginMax:         1000,
		RateLimitLoginDecay:       60,
		RateLimitValidateMax:      1000,
		RateLimitValidateDecay:    60,
		RateLimitLoginAccessMax:   1000,
		RateLimitLoginFailUserMax: 1000,
		RateLimitLoginFailIPMax:   1000,
	}
	h := &AuthHandler{Cfg: cfg}
	adminH := &AdminHandler{Cfg: cfg}
	e := echo.New()

	username := "sessionuser"
	seedUserFields(t, username, map[string]interface{}{"is_admin": "0", "username": username})

	// 1. Issue token
	rawToken := "integration-token-xyz"
	encrypted, _ := core.EncryptToken(rawToken, cfg.ServerSecret)

	// REDIS KEY MUST BE: X-rauth-authtoken= + token
	redisKey := "X-rauth-authtoken=" + rawToken
	core.TokenDB.HSet(core.Ctx, redisKey, map[string]interface{}{
		"status":   "valid",
		"username": username,
		"ip":       "127.0.0.1",
		"country":  "unknown",
	})

	// 2. Verify it is valid
	c1, rec1 := createTestContext(e, http.MethodGet, "/rauthvalidate", nil)
	c1.Request().AddCookie(&http.Cookie{Name: "X-rauth-authtoken", Value: encrypted})

	err := h.Validate(c1)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec1.Code)

	// 3. Admin invalidates it
	f := make(url.Values)
	f.Set("token", rawToken)
	f.Set("username", username)
	c2, rec2 := createTestContext(e, http.MethodPost, "/rauthmgmt/session/invalidate", f)
	c2.Set("username", "admin")

	err = adminH.InvalidateSession(c2)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusFound, rec2.Code)

	// 4. Verify it is now invalid
	c3, rec3 := createTestContext(e, http.MethodGet, "/rauthvalidate", nil)
	c3.Request().AddCookie(&http.Cookie{Name: "X-rauth-authtoken", Value: encrypted})

	err = h.Validate(c3)
	assert.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, rec3.Code)
}

func TestAuthHandler_Setup2FA(t *testing.T) {
	setupHandlersTest(t)

	cfg := &core.Config{
		ServerSecret: "32byte-secret-key-for-testing-!!",
	}
	h := &AuthHandler{Cfg: cfg}
	e := echo.New()
	e.Renderer = &mockRenderer{}

	t.Run("Redirect to login when cookie is missing", func(t *testing.T) {
		c, rec := createTestContext(e, http.MethodGet, "/rauthsetup2fa", nil)

		err := h.Setup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/rauthlogin", rec.Header().Get("Location"))
	})

	t.Run("Redirect to login when cookie is invalid", func(t *testing.T) {
		c, rec := createTestContext(e, http.MethodGet, "/rauthsetup2fa", nil)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: "invalid-token"})

		err := h.Setup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/rauthlogin", rec.Header().Get("Location"))
	})

	t.Run("Redirect to login when token is not in DB", func(t *testing.T) {
		setupToken := "missing-token"
		encryptedToken, _ := core.EncryptToken(setupToken, cfg.ServerSecret)

		c, rec := createTestContext(e, http.MethodGet, "/rauthsetup2fa", nil)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: encryptedToken})

		err := h.Setup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/rauthlogin", rec.Header().Get("Location"))
	})

	t.Run("Successful 2FA Setup page rendering", func(t *testing.T) {
		username := "setupuser"
		setupToken := "valid-setup-token-0123456789abcdef"
		encryptedToken, _ := core.EncryptToken(setupToken, cfg.ServerSecret)
		core.TokenDB.Set(core.Ctx, "pending_setup:"+setupToken, username, 10*time.Minute)

		c, rec := createTestContext(e, http.MethodGet, "/rauthsetup2fa", nil)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: encryptedToken})

		err := h.Setup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)

		// Check if secret was generated and stored
		secret, err := core.TokenDB.Get(core.Ctx, "pending_setup_secret:"+setupToken).Result()
		assert.NoError(t, err)
		assert.NotEmpty(t, secret)

		// Check renderer data
		renderer := e.Renderer.(*mockRenderer)
		data := renderer.LastData.(map[string]interface{})
		assert.Equal(t, secret, data["secret"])
	})

	t.Run("Setup2FA handles rd parameter", func(t *testing.T) {
		username := "setupuser"
		setupToken := "valid-setup-token-rd-0123456789abcdef"
		encryptedToken, _ := core.EncryptToken(setupToken, cfg.ServerSecret)
		core.TokenDB.Set(core.Ctx, "pending_setup:"+setupToken, username, 10*time.Minute)

		rd := "/custom-redirect"
		c, rec := createTestContext(e, http.MethodGet, "/rauthsetup2fa?rd="+url.QueryEscape(rd), nil)
		c.Request().AddCookie(&http.Cookie{Name: "rauth_setup_pending", Value: encryptedToken})

		err := h.Setup2FA(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)

		renderer := e.Renderer.(*mockRenderer)
		data := renderer.LastData.(map[string]interface{})
		assert.Equal(t, rd, data["rd"])
	})

}
