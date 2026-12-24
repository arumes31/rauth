package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"rauth/internal/core"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v5"
	"github.com/pquerna/otp/totp"
)

type ProfileHandler struct {
	Cfg *core.Config
}

func (h *ProfileHandler) Show(c *echo.Context) error {
	username := c.Get("username").(string)
	currentToken := c.Get("token").(string)
	userData, err := core.GetUser(username)
	if err != nil && !errors.Is(err, core.ErrUserNotFound) {
		slog.Error("Failed to fetch user data", "user", username, "error", err)
		return userLookupError(err, http.StatusNotFound, "User not found")
	}

	sessionPage, err := core.ListManagedSessions(c.Request().Context(), username, currentToken, c.QueryParam("session_cursor"), 200)
	if err != nil {
		return sessionManagementError(err)
	}
	sessions := sessionPage.Sessions
	prepareSessionViews(sessions)

	// Personal Logs
	logs, err := core.UserAuditLogs(username, 100)
	if err != nil {
		slog.Error("Failed to fetch audit logs", "error", err)
	}

	passkeys := core.GetStoredCredentials(username)
	trusted, err := core.ListTrustedDevices(username)
	if err != nil {
		slog.Error("Failed to list trusted devices", "user", username, "error", err)
	}
	recoveryCount := core.CountRecoveryCodes(username)

	return c.Render(http.StatusOK, "profile.html", map[string]interface{}{
		"username":       username,
		"email":          userData.Email,
		"groups":         userData.Groups,
		"isAdmin":        userData.IsAdmin == "1",
		"isRoot":         username == h.Cfg.InitialUser,
		"createdAt":      userData.CreatedAt,
		"has2FA":         userData.TwoFactor != "",
		"recoveryCount":  recoveryCount,
		"recoveryPct":    min(recoveryCount*10, 100),
		"securityScore":  securityScore(userData.TwoFactor != "", len(passkeys), recoveryCount),
		"loginNotify":    userData.LoginNotify,
		"sessions":       sessions,
		"session_next":   sessionPage.Next,
		"session_paged":  sessionPage.Next != "" || c.QueryParam("session_cursor") != "",
		"logs":           logs,
		"unusual":        unusualSignIns(logs),
		"passkeys":       passkeys,
		"trustedDevices": trusted,
		"csrf":           c.Get("csrf"),
	})
}

// securityScore rates the account 0-4: one point each for TOTP, a passkey, a
// spare passkey, and a healthy supply (3+) of recovery codes when TOTP is on.
func securityScore(hasTOTP bool, passkeys int, recoveryCodes int64) int {
	score := 0
	for _, ok := range []bool{hasTOTP, passkeys > 0, passkeys > 1, hasTOTP && recoveryCodes >= 3} {
		if ok {
			score++
		}
	}
	return score
}

// unusualSignIns marks successful sign-ins (logs newest first) whose country
// or device does not appear in any older event of the list. Network labels
// such as Tailscale or Private, and the oldest event, are never flagged.
func unusualSignIns(logs []core.AuditLog) []bool {
	flags := make([]bool, len(logs))
	countries, devices := map[string]bool{}, map[string]bool{}
	sawDevice := false // older events carry no device; judge devices only once one has
	for i := len(logs) - 1; i >= 0; i-- {
		country, _ := logs[i].Details["country"].(string)
		device, _ := logs[i].Details["device"].(string)
		if i < len(logs)-1 && strings.HasPrefix(logs[i].Action, "LOGIN_SUCCESS") {
			// Only two-letter ISO codes are places; labels are known networks.
			flags[i] = (len(country) == 2 && !countries[country]) || (sawDevice && device != "" && !devices[device])
		}
		countries[country], devices[device] = true, true
		sawDevice = sawDevice || device != ""
	}
	return flags
}

// ToggleLoginNotify turns the sign-in notification email on or off.
func (h *ProfileHandler) ToggleLoginNotify(c *echo.Context) error {
	username := c.Get("username").(string)
	on := c.FormValue("login_notify") == "1"
	if err := core.SetLoginNotify(username, on); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to save the setting")
	}
	core.LogAudit("USER_LOGIN_NOTIFY_CHANGED", username, c.RealIP(), map[string]interface{}{"enabled": on})
	return c.Redirect(http.StatusFound, "/rauthprofile?success=login_notify_saved")
}

// errLastFactor tells the user why the last second factor stays.
func errLastFactor() error {
	return echo.NewHTTPError(http.StatusConflict, "This is your last second factor. Add another passkey or an authenticator app first, then remove this one.")
}

// GenerateRecoveryCodes issues a fresh batch of single-use 2FA recovery codes
// after re-verifying the user's current TOTP code, and displays them once.
func (h *ProfileHandler) GenerateRecoveryCodes(c *echo.Context) error {
	username := c.Get("username").(string)

	rec, err := core.GetUser(username)
	if err != nil && !errors.Is(err, core.ErrUserNotFound) {
		return userLookupError(err, http.StatusNotFound, "User not found")
	}
	secret := rec.TwoFactor
	if secret == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "Enable TOTP before generating recovery codes")
	}

	otpCode := c.FormValue("otp_code")
	if herr := h.validateTOTP(username, otpCode, secret); herr != nil {
		return herr
	}

	codes, err := core.GenerateRecoveryCodes(username)
	if errors.Is(err, core.ErrTOTPNotEnabled) {
		return echo.NewHTTPError(http.StatusBadRequest, "Enable TOTP before generating recovery codes")
	}
	if err != nil {
		slog.Error("Failed to generate recovery codes", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to generate recovery codes")
	}

	core.LogAudit("2FA_RECOVERY_CODES_GENERATED", username, c.RealIP(), nil)
	// The freshly generated codes are sensitive; keep them out of any cache.
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Pragma", "no-cache")
	return c.Render(http.StatusOK, "recovery_codes.html", map[string]interface{}{
		"codes":     codes,
		"username":  username,
		"generated": time.Now().Format("2006-01-02"),
	})
}

func (h *ProfileHandler) RenamePasskey(c *echo.Context) error {
	username := c.Get("username").(string)
	credID := c.FormValue("id")
	nickname := strings.TrimSpace(c.FormValue("nickname"))

	if credID == "" || nickname == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "ID and Nickname are required")
	}
	// The name is stored and copied into the audit log; the browser prompt
	// has the same limit.
	if utf8.RuneCountInString(nickname) > 64 {
		return echo.NewHTTPError(http.StatusBadRequest, "Nickname must be at most 64 characters")
	}

	if err := core.UpdateWebAuthnNickname(username, credID, nickname); err != nil {
		if errors.Is(err, core.ErrCredentialGone) {
			return echo.NewHTTPError(http.StatusNotFound, "Passkey not found")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to rename passkey")
	}

	core.LogAudit("PASSKEY_RENAME", username, c.RealIP(), map[string]interface{}{"nickname": nickname})
	return c.Redirect(http.StatusFound, "/rauthprofile?success=passkey_renamed")
}

func (h *ProfileHandler) RevokePasskey(c *echo.Context) error {
	username := c.Get("username").(string)
	credID := c.FormValue("id")

	if credID == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "ID is required")
	}

	if herr := verifyStepUp(h.Cfg, username, c.RealIP(), c.FormValue("otp_code"), c.FormValue("current_password")); herr != nil {
		return herr
	}

	// A revoked passkey may be in someone else's hands, so the sessions it
	// opened end with it; only the session making the change is kept.
	gen, err := core.RevokeWebAuthnCredential(username, credID)
	if errors.Is(err, pgx.ErrNoRows) {
		return echo.NewHTTPError(http.StatusNotFound, "Passkey not found")
	}
	if errors.Is(err, core.ErrLastSecondFactor) {
		return errLastFactor()
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to revoke passkey")
	}
	currentToken, _ := c.Get("token").(string)
	keepErr := keepOnlySession(username, currentToken, gen)

	// Send notification email
	if rec, err := core.GetUser(username); err == nil && rec.Email != "" {
		email := rec.Email
		device := core.FormatDevice(c.Request().UserAgent(),
			c.Request().Header.Get("Sec-CH-UA-Platform"),
			c.Request().Header.Get("Sec-CH-UA-Mobile"),
			c.Request().Header.Get("Sec-CH-UA-Model"))
		go core.Send2FAModifiedNotification(core.TwoFactorNotificationOptions{Email: email, Username: username, Action: "Removed (Passkey)", IP: c.RealIP(), Device: device})
	}

	core.LogAudit("PASSKEY_REVOKE", username, c.RealIP(), nil)
	if keepErr != nil {
		return retainedSessionError(keepErr)
	}
	return c.Redirect(http.StatusFound, "/rauthprofile?success=passkey_revoked")
}

func (h *ProfileHandler) DisableTOTP(c *echo.Context) error {
	username := c.Get("username").(string)
	otpCode := c.FormValue("otp_code")

	rec, err := core.GetUser(username)
	if err != nil {
		return userLookupError(err, http.StatusNotFound, "User not found")
	}
	secret, email := rec.TwoFactor, rec.Email

	if secret == "" {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "TOTP is not enabled"})
	}
	if err := h.validateTOTP(username, otpCode, secret); err != nil {
		return c.JSON(err.Code, map[string]string{"error": err.Message})
	}

	// Recovery codes are tied to TOTP and go with it. Removing a factor is a
	// security-relevant change: every other session and pending login ends in
	// the same transaction, keeping only the one that made the change.
	gen, err := core.DisableTOTP(username)
	if errors.Is(err, core.ErrLastSecondFactor) {
		return errLastFactor()
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to disable TOTP")
	}
	currentToken, _ := c.Get("token").(string)
	keepErr := keepOnlySession(username, currentToken, gen)

	// Send notification email
	if email != "" {
		device := core.FormatDevice(c.Request().UserAgent(),
			c.Request().Header.Get("Sec-CH-UA-Platform"),
			c.Request().Header.Get("Sec-CH-UA-Mobile"),
			c.Request().Header.Get("Sec-CH-UA-Model"))
		go core.Send2FAModifiedNotification(core.TwoFactorNotificationOptions{Email: email, Username: username, Action: "Disabled (TOTP)", IP: c.RealIP(), Device: device})
	}

	core.LogAudit("USER_DISABLE_TOTP", username, c.RealIP(), nil)
	if keepErr != nil {
		return retainedSessionError(keepErr)
	}
	return c.Redirect(http.StatusFound, "/rauthprofile?success=totp_disabled")
}

func (h *ProfileHandler) TerminateSession(c *echo.Context) error {
	username := c.Get("username").(string)
	token := c.FormValue("token")
	if token == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "Token is required")
	}

	changed, err := core.RevokeManagedSession(c.Request().Context(), token, username)
	if err != nil {
		return sessionManagementError(err)
	}
	if !changed {
		return echo.NewHTTPError(http.StatusForbidden, "You can only terminate your own sessions")
	}
	core.LogAudit("USER_TERMINATE_SESSION", username, c.RealIP(), nil)

	return c.Redirect(http.StatusFound, "/rauthprofile?success=session_terminated")
}

func (h *ProfileHandler) TerminateAllOtherSessions(c *echo.Context) error {
	username := c.Get("username").(string)
	currentToken := c.Get("token").(string)

	gen, err := core.BumpAuthGeneration(username)
	if err != nil {
		return sessionManagementError(err)
	}
	keepErr := keepOnlySession(username, currentToken, gen)
	core.LogAudit("USER_TERMINATE_ALL_OTHER_SESSIONS", username, c.RealIP(), nil)
	if keepErr != nil {
		return retainedSessionError(keepErr)
	}

	return c.Redirect(http.StatusFound, "/rauthprofile?success=sessions_terminated")
}

func (h *ProfileHandler) ChangePassword(c *echo.Context) error {
	username := c.Get("username").(string)

	current := c.FormValue("current_password")
	newPass := c.FormValue("new_password")
	confirm := c.FormValue("confirm_password")
	otpCode := c.FormValue("otp_code")

	userData, err := core.GetUser(username)
	if err != nil && !errors.Is(err, core.ErrUserNotFound) {
		slog.Error("Failed to fetch user data for password change", "user", username, "error", err)
		return userLookupError(err, http.StatusNotFound, "User not found")
	}
	// Count the attempt before the bcrypt check so concurrent guesses cannot
	// overshoot the budget; a correct password refunds it (as validateTOTP).
	failKey := loginFailUserKey(username, c.RealIP())
	exceeded, _, err := core.ReserveRateLimitAttempt(failKey, h.Cfg.RateLimitLoginFailUserMax, h.Cfg.RateLimitLoginFailUserDecay)
	if err != nil {
		return rateLimitUnavailable()
	}
	if exceeded {
		return c.JSON(http.StatusTooManyRequests, map[string]string{"error": "Too many failed attempts. Please try again later."})
	}
	if !core.CheckPasswordHash(current, userData.Password) {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "Current password incorrect"})
	}
	core.ResetRateLimit(failKey)

	// 2FA Verification if enabled
	if userData.TwoFactor != "" {
		if err := h.validateTOTP(username, otpCode, userData.TwoFactor); err != nil {
			return c.JSON(err.Code, map[string]string{"error": err.Message})
		}
	}

	if newPass != confirm {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": "Passwords do not match"})
	}

	if err := core.ValidatePassword(newPass, h.Cfg); err != nil {
		return c.JSON(http.StatusBadRequest, map[string]string{"error": err.Error()})
	}

	hash, err := core.HashPassword(newPass)
	if err != nil {
		slog.Error("Failed to hash new password", "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to update password")
	}

	// Security Hardening: the new password commits together with revoking all
	// other sessions and pending logins, including a half-finished 2FA setup
	// started with the old password. The current session stays alive so the
	// success redirect to the profile page does not bounce the user straight
	// back to the login form.
	gen, err := core.SetPassword(username, hash)
	if err != nil {
		slog.Error("Failed to update user password", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to update password")
	}
	currentToken, _ := c.Get("token").(string)
	keepErr := keepOnlySession(username, currentToken, gen)

	// Send notification email
	if userData.Email != "" {
		device := core.FormatDevice(c.Request().UserAgent(),
			c.Request().Header.Get("Sec-CH-UA-Platform"),
			c.Request().Header.Get("Sec-CH-UA-Mobile"),
			c.Request().Header.Get("Sec-CH-UA-Model"))
		go core.SendPasswordChangeNotification(userData.Email, username, c.RealIP(), device)
	}

	slog.Info("Password changed by user", "user", username)
	core.LogAudit("USER_CHANGE_PASSWORD", username, c.RealIP(), nil)
	if keepErr != nil {
		return retainedSessionError(keepErr)
	}

	return c.Redirect(http.StatusFound, "/rauthprofile?success=password_changed")
}

func (h *ProfileHandler) validateTOTP(username, otpCode, encryptedSecret string) *echo.HTTPError {
	// Authenticator apps often show "123 456", as at login.
	otpCode = strings.Join(strings.Fields(otpCode), "")
	if otpCode == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "2FA code required")
	}
	// Count the attempt atomically before checking it so concurrent guesses
	// cannot overshoot the budget; a valid code refunds it below.
	exceeded, _, err := core.ReserveRateLimitAttempt("2fa_fail_user:"+username, h.Cfg.RateLimitLoginFailUserMax, h.Cfg.RateLimitLoginFailUserDecay)
	if err != nil {
		return rateLimitUnavailable()
	}
	if exceeded {
		return echo.NewHTTPError(http.StatusTooManyRequests, "Too many failed attempts. Please try again later.")
	}
	secret := core.Decrypt2FASecret(encryptedSecret, h.Cfg.ServerSecret, username)
	// An undecryptable secret must never validate: an empty TOTP key would
	// make codes trivially computable.
	if secret == "" {
		return echo.NewHTTPError(http.StatusInternalServerError, "2FA configuration error")
	}
	if !totp.Validate(otpCode, secret) {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid 2FA code")
	}
	// Enforce single-use of the TOTP code (same replay protection as the login
	// flow), so an intercepted code cannot be replayed to repeat or chain
	// sensitive profile actions within its validity window.
	if core.TOTPCodeReused(username, otpCode) {
		return echo.NewHTTPError(http.StatusBadRequest, "This code was already used. Please wait for a new code.")
	}
	core.ResetRateLimit("2fa_fail_user:" + username)
	return nil
}

// A committed generation bump has already invalidated old proofs. If keeping
// the caller fails, report it instead of presenting an incomplete revocation as
// success. No failed restamp may restore an expired or concurrently revoked token.
func keepOnlySession(username, currentToken, gen string) error {
	if gen == "" {
		return fmt.Errorf("missing committed auth generation")
	}
	if currentToken == "" {
		return core.InvalidateUserSessions(username)
	}
	if err := core.RestampSession(currentToken, gen); err != nil {
		return err
	}
	return core.InvalidateOtherUserSessions(username, currentToken)
}

// RevokeTrustedDevice stops one remembered browser from skipping the second
// factor. The browser keeps its current session.
func (h *ProfileHandler) RevokeTrustedDevice(c *echo.Context) error {
	username := c.Get("username").(string)
	ok, err := core.RevokeTrustedDevice(username, c.FormValue("id"))
	if err != nil {
		slog.Error("Failed to revoke trusted device", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to revoke device")
	}
	if !ok {
		return echo.NewHTTPError(http.StatusNotFound, "Device not found")
	}
	core.LogAudit("TRUSTED_DEVICE_REVOKED", username, c.RealIP(), nil)
	return c.Redirect(http.StatusFound, "/rauthprofile?success=trusted_device_revoked#sessions")
}
