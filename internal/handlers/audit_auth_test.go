package handlers

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"rauth/internal/core"
)

func TestAdminUpdateUserEmailWithStepUp(t *testing.T) {
	setupHandlersTest(t)
	core.SetBcryptCost(4)
	t.Cleanup(func() { core.SetBcryptCost(12) })
	require.NoError(t, core.CreateUser("boss", "BossPassword1", "", true, ""))
	require.NoError(t, core.CreateUser("member", "MemberPass1", "old@example.com", false, ""))
	h := &AdminHandler{Cfg: &core.Config{RateLimitLoginFailUserMax: 10, RateLimitLoginFailUserDecay: 60}}
	c, rec := createTestContext(echo.New(), http.MethodPost, "/rauthmgmt/user/update-email",
		url.Values{"username": {"member"}, "new_email": {"new@example.com"}, "current_password": {"BossPassword1"}})
	c.Set("username", "boss")
	require.NoError(t, h.UpdateUserEmail(c))
	assert.Equal(t, http.StatusFound, rec.Code)
	u, err := core.GetUser("member")
	require.NoError(t, err)
	assert.Equal(t, "new@example.com", u.Email)
}

func TestValidateTOTPIgnoresSpaces(t *testing.T) {
	setupHandlersTest(t)
	h := &ProfileHandler{Cfg: &core.Config{RateLimitLoginFailUserMax: 10, RateLimitLoginFailUserDecay: 60}}
	const secret = "JBSWY3DPEHPK3PXP"
	encrypted, err := core.Encrypt2FASecret(secret, h.Cfg.ServerSecret)
	require.NoError(t, err)
	code, err := totp.GenerateCode(secret, time.Now())
	require.NoError(t, err)
	assert.Nil(t, h.validateTOTP("spaced", code[:3]+" "+code[3:], encrypted))
}
