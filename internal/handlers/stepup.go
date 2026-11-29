package handlers

import (
	"net/http"
	"rauth/internal/core"

	"github.com/labstack/echo/v5"
)

// verifyStepUp re-authenticates the signed-in user before a sensitive
// credential change (adding or revoking a passkey). Users with TOTP must
// provide a current code; users without TOTP must provide their password.
// A valid session cookie alone is never enough.
func verifyStepUp(cfg *core.Config, username, otpCode, password string) *echo.HTTPError {
	userRecord, err := core.GetUser(username)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "User not found")
	}

	if userRecord.TwoFactor != "" {
		p := &ProfileHandler{Cfg: cfg}
		return p.validateTOTP(username, otpCode, userRecord.TwoFactor)
	}

	if password == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "Current password required")
	}
	// Reserve before bcrypt so concurrent guesses cannot overshoot the budget;
	// a correct password refunds it (same pattern as validateTOTP).
	if exceeded, _, _ := core.ReserveRateLimitAttempt("login_fail_user:"+username, cfg.RateLimitLoginFailUserMax, cfg.RateLimitLoginFailUserDecay); exceeded {
		return echo.NewHTTPError(http.StatusTooManyRequests, "Too many failed attempts. Please try again later.")
	}
	if !core.CheckPasswordHash(password, userRecord.Password) {
		return echo.NewHTTPError(http.StatusBadRequest, "Current password incorrect")
	}
	core.ResetRateLimit("login_fail_user:" + username)
	return nil
}
