package handlers

import (
	"net/http"
	"net/url"
	"testing"

	"rauth/internal/core"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/require"
)

// Remind2FA is a plain form post: failures must return to the console with a
// message key, never a bare error page (a 502 looked like a broken proxy).
func TestRemind2FAErrorsRedirectToConsole(t *testing.T) {
	e := echo.New()
	h := &AdminHandler{Cfg: &core.Config{}}
	for form, want := range map[string]string{"": "reminder_no_user", "someone": "reminder_no_smtp"} {
		c, rec := createTestContext(e, http.MethodPost, "/rauthmgmt/user/remind-2fa", url.Values{"username": {form}})
		require.NoError(t, h.Remind2FA(c))
		require.Equal(t, http.StatusFound, rec.Code)
		require.Equal(t, "/rauthmgmt?error="+want+"#overview", rec.Header().Get("Location"))
	}
}
