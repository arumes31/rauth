package handlers

import (
	"encoding/json"
	"net/http"
	"net/url"
	"rauth/internal/core"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func TestProfileHandler_Show(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{}}
	e := echo.New()
	e.Renderer = &mockRenderer{}

	t.Run("View Profile", func(t *testing.T) {
		c, rec := createTestContext(e, http.MethodGet, "/rauthprofile", nil)
		c.Set("username", "profileuser")
		c.Set("token", "testtoken")

		err := h.Show(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("Logs are filtered by username", func(t *testing.T) {
		core.LogAudit("MY_ACTION", "profileuser", "1.1.1.1", nil)
		core.LogAudit("OTHER_ACTION", "otheruser", "2.2.2.2", nil)

		c, _ := createTestContext(e, http.MethodGet, "/rauthprofile", nil)
		c.Set("username", "profileuser")
		c.Set("token", "testtoken")

		renderer := &mockRenderer{}
		e.Renderer = renderer

		err := h.Show(c)
		assert.NoError(t, err)

		data := renderer.LastData.(map[string]interface{})
		logs := data["logs"].([]core.AuditLog)

		for _, log := range logs {
			assert.Equal(t, "profileuser", log.Username)
			assert.NotEqual(t, "OTHER_ACTION", log.Action)
		}
	})
}

func TestProfileHandler_TerminateSession(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{}}
	e := echo.New()

	t.Run("Successfully terminate own session", func(t *testing.T) {
		token := "my-session-token"
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, "username", "profileuser")

		f := make(url.Values)
		f.Set("token", token)

		c, rec := createTestContext(e, http.MethodPost, "/rauthprofile/session/terminate", f)
		c.Set("username", "profileuser")

		err := h.TerminateSession(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)

		// Verify session is gone
		exists, _ := core.TokenDB.Exists(core.Ctx, "X-rauth-authtoken="+token).Result()
		assert.Equal(t, int64(0), exists)
	})

	t.Run("Fail to terminate others session", func(t *testing.T) {
		token := "others-session-token"
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, "username", "otheruser")

		f := make(url.Values)
		f.Set("token", token)

		c, _ := createTestContext(e, http.MethodPost, "/rauthprofile/session/terminate", f)
		c.Set("username", "profileuser")

		err := h.TerminateSession(c)
		assert.Error(t, err)
		echoErr, ok := err.(*echo.HTTPError)
		assert.True(t, ok)
		assert.Equal(t, http.StatusForbidden, echoErr.Code)
	})
}

func TestProfileHandler_ChangePassword(t *testing.T) {
	setupHandlersTest(t)
	cfg := &core.Config{
		MinPasswordLength:           8,
		CookieDomains:               []string{"example.com"},
		RateLimitLoginFailUserMax:   10,
		RateLimitLoginFailUserDecay: 60,
	}
	h := &ProfileHandler{Cfg: cfg}
	e := echo.New()

	password := "oldpassword"
	hash, _ := core.HashPassword(password)
	seedUserFields(t, "passuser", map[string]interface{}{"password": hash})

	t.Run("Successful password change", func(t *testing.T) {
		f := make(url.Values)
		f.Set("current_password", password)
		f.Set("new_password", "NewSecure123!")
		f.Set("confirm_password", "NewSecure123!")

		c, rec := createTestContext(e, http.MethodPost, "/rauthprofile/password", f)
		c.Set("username", "passuser")

		err := h.ChangePassword(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)

		// Verify new password
		newData := userField(t, "passuser", "password")
		assert.True(t, core.CheckPasswordHash("NewSecure123!", newData))
	})

	t.Run("Incorrect current password", func(t *testing.T) {
		f := make(url.Values)
		f.Set("current_password", "wrong")
		f.Set("new_password", "NewSecure123!")
		f.Set("confirm_password", "NewSecure123!")

		c, rec := createTestContext(e, http.MethodPost, "/rauthprofile/password", f)
		c.Set("username", "passuser")

		err := h.ChangePassword(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		var resp map[string]string
		err = json.Unmarshal(rec.Body.Bytes(), &resp)
		assert.NoError(t, err)
		assert.Contains(t, resp["error"], "incorrect")
	})

	t.Run("Password mismatch", func(t *testing.T) {
		f := make(url.Values)
		f.Set("current_password", password)
		f.Set("new_password", "NewSecure123!")
		f.Set("confirm_password", "mismatch")

		c, rec := createTestContext(e, http.MethodPost, "/rauthprofile/password", f)
		c.Set("username", "passuser")

		err := h.ChangePassword(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("Keeps current session, invalidates others", func(t *testing.T) {
		hash, _ := core.HashPassword(password)
		seedUserFields(t, "passuser2", map[string]interface{}{"password": hash})
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken=cur", "status", "valid", "username", "passuser2")
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken=other", "status", "valid", "username", "passuser2")
		core.TokenDB.SAdd(core.Ctx, "user_sessions:passuser2", "cur")
		core.TokenDB.SAdd(core.Ctx, "user_sessions:passuser2", "other")

		f := make(url.Values)
		f.Set("current_password", password)
		f.Set("new_password", "NewSecure123!")
		f.Set("confirm_password", "NewSecure123!")

		c, rec := createTestContext(e, http.MethodPost, "/rauthprofile/password", f)
		c.Set("username", "passuser2")
		c.Set("token", "cur")

		err := h.ChangePassword(c)
		assert.NoError(t, err)
		assert.Equal(t, http.StatusFound, rec.Code)

		curExists, _ := core.TokenDB.Exists(core.Ctx, "X-rauth-authtoken=cur").Result()
		otherExists, _ := core.TokenDB.Exists(core.Ctx, "X-rauth-authtoken=other").Result()
		assert.EqualValues(t, 1, curExists, "current session must survive a password change")
		assert.EqualValues(t, 0, otherExists, "other sessions must be invalidated")
	})
}

func TestProfileHandler_GenerateRecoveryCodes(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{ServerSecret: "01234567890123456789012345678901"}}
	e := echo.New()

	t.Run("Generate recovery codes missing 2fa", func(t *testing.T) {
		removeUserRow(t, "profileuser")

		f := make(url.Values)
		f.Set("otp_code", "123456")

		c, _ := createTestContext(e, http.MethodPost, "/rauthprofile/recovery", f)
		c.Set("username", "profileuser")

		err := h.GenerateRecoveryCodes(c)
		assert.Error(t, err)
		he, ok := err.(*echo.HTTPError)
		assert.True(t, ok)
		assert.Equal(t, http.StatusBadRequest, he.Code)
	})
}

func TestProfileHandler_RenamePasskey(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{}}
	e := echo.New()

	t.Run("Rename passkey successfully", func(t *testing.T) {
		f := make(url.Values)
		f.Set("id", "dGVzdGlk")
		f.Set("nickname", "New Name")

		c, _ := createTestContext(e, http.MethodPost, "/rauthprofile/passkeys/rename", f)
		c.Set("username", "profileuser")
		seedAccount(t, "profileuser")

		// Pre-populate credential properly mapped
		seedPasskey(t, "profileuser", "dGVzdGlk", `{"id":"dGVzdGlk","publicKey":"","attestationType":"","authenticator":{"aaguid":"","signCount":0,"cloneWarning":false}}`)

		err := h.RenamePasskey(c)
		assert.NoError(t, err)
	})
}

func TestProfileHandler_RevokePasskey(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{RateLimitLoginFailUserMax: 10, RateLimitLoginFailUserDecay: 60}}
	e := echo.New()

	t.Run("Revoke passkey requires step-up", func(t *testing.T) {
		_ = core.CreateUser("profileuser", "password123", "", false, "")
		seedPasskey(t, "profileuser", "dGVzdGlk", `{"id":"dGVzdGlk","publicKey":"","attestationType":"","authenticator":{"aaguid":"","signCount":0,"cloneWarning":false}}`)

		f := make(url.Values)
		f.Set("id", "dGVzdGlk")
		f.Set("current_password", "wrongpassword")
		c, _ := createTestContext(e, http.MethodPost, "/rauthprofile/passkeys/revoke", f)
		c.Set("username", "profileuser")

		err := h.RevokePasskey(c)
		if assert.Error(t, err) {
			assert.Equal(t, http.StatusBadRequest, err.(*echo.HTTPError).Code)
		}
		exists := passkeyExists(t, "profileuser", "dGVzdGlk")
		assert.True(t, exists, "passkey must survive a revoke without step-up")
	})

	t.Run("Revoke passkey successfully", func(t *testing.T) {
		_ = core.CreateUser("profileuser", "password123", "", false, "")
		f := make(url.Values)
		f.Set("id", "dGVzdGlk")
		f.Set("current_password", "password123")

		c, _ := createTestContext(e, http.MethodPost, "/rauthprofile/passkeys/revoke", f)
		c.Set("username", "profileuser")

		seedPasskey(t, "profileuser", "dGVzdGlk", `{"id":"dGVzdGlk","publicKey":"","attestationType":"","authenticator":{"aaguid":"","signCount":0,"cloneWarning":false}}`)
		seedPasskey(t, "profileuser", "c3BhcmU", `{"id":"c3BhcmU","publicKey":"","attestationType":"","authenticator":{"aaguid":"","signCount":0,"cloneWarning":false}}`)

		err := h.RevokePasskey(c)
		assert.NoError(t, err)
	})

	t.Run("Last second factor cannot be removed", func(t *testing.T) {
		f := make(url.Values)
		f.Set("id", "c3BhcmU")
		f.Set("current_password", "password123")
		c, _ := createTestContext(e, http.MethodPost, "/rauthprofile/passkeys/revoke", f)
		c.Set("username", "profileuser")

		err := h.RevokePasskey(c)
		if assert.Error(t, err) {
			assert.Equal(t, http.StatusConflict, err.(*echo.HTTPError).Code)
		}
		assert.True(t, passkeyExists(t, "profileuser", "c3BhcmU"), "the last factor must survive")
	})
}

func TestProfileHandler_DisableTOTP(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{}}
	e := echo.New()

	t.Run("Disable TOTP missing secret", func(t *testing.T) {
		seedAccount(t, "profileuser")
		seedPasskey(t, "profileuser", "dGVzdGlk", `{"id":"dGVzdGlk","publicKey":"","attestationType":"","authenticator":{"aaguid":"","signCount":0,"cloneWarning":false}}`)

		f := make(url.Values)
		f.Set("otp_code", "123456")

		c, _ := createTestContext(e, http.MethodPost, "/rauthprofile/2fa/disable", f)
		c.Set("username", "profileuser")

		err := h.DisableTOTP(c)
		assert.NoError(t, err)
	})

	t.Run("Disable refused without another factor", func(t *testing.T) {
		seedAccount(t, "nofactor")
		c, rec := createTestContext(e, http.MethodPost, "/rauthprofile/2fa/disable", url.Values{})
		c.Set("username", "nofactor")

		// Without TOTP there is nothing to disable.
		require.NoError(t, h.DisableTOTP(c))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})
}

func TestProfileHandler_TerminateAllOtherSessions(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{}}
	e := echo.New()

	t.Run("Terminate other sessions successfully", func(t *testing.T) {
		pwd := "SecurePass123!"
		hashedPwd, _ := core.HashPassword(pwd)

		f := make(url.Values)
		f.Set("password", pwd)

		c, _ := createTestContext(e, http.MethodPost, "/rauthprofile/sessions/terminate", f)
		c.Set("username", "profileuser")
		c.Set("token", "currenttoken")

		seedUserFields(t, "profileuser", map[string]interface{}{"password": string(hashedPwd)})
		core.TokenDB.SAdd(core.Ctx, "user_sessions:profileuser", "currenttoken", "othertoken")
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken=othertoken", "status", "valid")
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken=currenttoken", "status", "valid", "username", "profileuser", "auth_gen", mustGen(t, "profileuser"))
		core.TokenDB.Expire(core.Ctx, "X-rauth-authtoken=currenttoken", time.Hour)

		err := h.TerminateAllOtherSessions(c)
		assert.NoError(t, err)

		assert.False(t, core.TokenDB.SIsMember(core.Ctx, "user_sessions:profileuser", "othertoken").Val())
		assert.True(t, core.TokenDB.SIsMember(core.Ctx, "user_sessions:profileuser", "currenttoken").Val())
	})
}

func TestProfileHandler_validateTOTP(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{}}

	t.Run("Missing OTP", func(t *testing.T) {
		err := h.validateTOTP("user", "", "secret")
		assert.Error(t, err)
	})
}

// The timing dummy must use the configured BCRYPT_COST, not a fixed cost.
func TestNewDummyHashUsesConfiguredCost(t *testing.T) {
	core.SetBcryptCost(5)
	t.Cleanup(func() { core.SetBcryptCost(bcrypt.MinCost) })
	cost, err := bcrypt.Cost([]byte(newDummyHash()))
	assert.NoError(t, err)
	assert.Equal(t, 5, cost)
}

// A successful login moves a hash made at an older BCRYPT_COST to the current
// cost, so real users and the timing dummy cost the same.
func TestVerifyCredentialsUpgradesHashCost(t *testing.T) {
	setupHandlersTest(t)
	t.Cleanup(func() { core.SetBcryptCost(bcrypt.MinCost) })
	require.NoError(t, core.CreateUser("rehash-user", "Password123!", "", false, ""))
	gen := mustGen(t, "rehash-user")
	core.SetBcryptCost(5)

	_, ok := (&AuthHandler{Cfg: &core.Config{}}).verifyCredentials("rehash-user", "Password123!")
	require.True(t, ok)
	stored := userField(t, "rehash-user", "password")
	cost, err := bcrypt.Cost([]byte(stored))
	require.NoError(t, err)
	assert.Equal(t, 5, cost)
	assert.True(t, core.CheckPasswordHash("Password123!", stored))
	assert.Equal(t, gen, mustGen(t, "rehash-user"), "a cost upgrade must not revoke sessions")
}

// Concurrent wrong passwords must not all pass the lockout check before the
// first failure is counted: at most RateLimitLoginFailUserMax reach bcrypt.
func TestVerifyStepUp_ConcurrentGuessesRespectLimit(t *testing.T) {
	setupHandlersTest(t)
	cfg := &core.Config{RateLimitLoginFailUserMax: 2, RateLimitLoginFailUserDecay: 60}
	// A slow hash keeps every guess inside the check-then-count window.
	hash, err := bcrypt.GenerateFromPassword([]byte("right-password"), 10)
	assert.NoError(t, err)
	seedUserFields(t, "stepupuser", map[string]interface{}{"password": string(hash)})

	var wg sync.WaitGroup
	var checked atomic.Int32
	for range 10 {
		wg.Go(func() {
			if herr := verifyStepUp(cfg, "stepupuser", "127.0.0.1", "", "wrong-password"); herr != nil && herr.Code != http.StatusTooManyRequests {
				checked.Add(1)
			}
		})
	}
	wg.Wait()
	assert.LessOrEqual(t, int(checked.Load()), cfg.RateLimitLoginFailUserMax)
}
