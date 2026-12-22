package handlers

import (
	"errors"
	"net/http"
	"rauth/internal/core"

	"github.com/labstack/echo/v5"
)

// userLookupError maps a failed user lookup: an unknown account gets status
// notFound with msg, an unavailable store 503 (never a misleading 404).
func userLookupError(err error, notFound int, msg string) *echo.HTTPError {
	if errors.Is(err, core.ErrUserNotFound) {
		return echo.NewHTTPError(notFound, msg)
	}
	return echo.NewHTTPError(http.StatusServiceUnavailable, "Account service is temporarily unavailable")
}

// rateLimitUnavailable is returned when a rate-limit reservation cannot be
// recorded; the check fails closed.
func rateLimitUnavailable() *echo.HTTPError {
	return echo.NewHTTPError(http.StatusServiceUnavailable, "Rate limiting is temporarily unavailable")
}

// verifyStepUp re-authenticates the signed-in user before a sensitive
// credential change (adding or revoking a passkey). Users with TOTP must
// provide a current code; users without TOTP must provide their password.
// A valid session cookie alone is never enough.
func verifyStepUp(cfg *core.Config, username, clientIP, otpCode, password string) *echo.HTTPError {
	userRecord, err := core.GetUser(username)
	if err != nil {
		return userLookupError(err, http.StatusUnauthorized, "User not found")
	}

	if userRecord.TwoFactor != "" {
		p := &ProfileHandler{Cfg: cfg}
		return p.validateTOTP(username, otpCode, userRecord.TwoFactor)
	}

	if password == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "Current password required")
	}
	// Reserve before bcrypt so concurrent guesses cannot overshoot the budget;
	// a correct password refunds it (same pattern as validateTOTP). The key is
	// the login lockout's, scoped to the client network.
	key := loginFailUserKey(username, clientIP)
	exceeded, _, err := core.ReserveRateLimitAttempt(key, cfg.RateLimitLoginFailUserMax, cfg.RateLimitLoginFailUserDecay)
	if err != nil {
		return rateLimitUnavailable()
	}
	if exceeded {
		return echo.NewHTTPError(http.StatusTooManyRequests, "Too many failed attempts. Please try again later.")
	}
	if !core.CheckPasswordHash(password, userRecord.Password) {
		return echo.NewHTTPError(http.StatusBadRequest, "Current password incorrect")
	}
	core.ResetRateLimit(key)
	return nil
}
