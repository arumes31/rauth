package handlers

import (
	"net/http"
	"net/url"
	"rauth/internal/core"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Both ways to create an account answer 409 for a name taken in another letter case.
func TestNameTakenInOtherCaseIsConflict(t *testing.T) {
	setupHandlersTest(t)
	cfg := &core.Config{MinPasswordLength: 8, RateLimitLoginFailUserMax: 100, RateLimitLoginFailUserDecay: 60, RateLimitRegistrationMax: 10, RateLimitRegistrationDecay: 60}
	e := echo.New()
	e.Renderer = &mockRenderer{}
	seedAccount(t, "existing")

	f := url.Values{"new_username": {"Existing"}, "new_password": {"strongpassword123"}}
	withStepUp(t, f, "admin")
	c, _ := createTestContext(e, http.MethodPost, "/rauthmgmt/user/create", f)
	c.Set("username", "admin")
	var httpErr *echo.HTTPError
	require.ErrorAs(t, (&AdminHandler{Cfg: cfg}).CreateUser(c), &httpErr)
	assert.Equal(t, http.StatusConflict, httpErr.Code)

	require.NoError(t, core.InviteDB.Set(core.Ctx, "invite:case-token", "guest@example.com", time.Hour).Err())
	c, rec := createTestContext(e, http.MethodPost, "/rauthredeem", url.Values{"token": {"case-token"}, "username": {"EXISTING"}, "password": {"strongpassword123"}})
	require.NoError(t, (&InviteHandler{Cfg: cfg}).Redeem(c))
	assert.Equal(t, http.StatusConflict, rec.Code)
	_, err := core.GetAuthArtifact(core.Invitation, "case-token")
	assert.NoError(t, err, "the invitation stays usable")
}
