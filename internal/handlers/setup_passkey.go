package handlers

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"rauth/internal/core"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/labstack/echo/v5"
)

// The setup page can enrol a passkey instead of TOTP. The pending setup token
// (password proven, no second factor yet) authorizes it, exactly as it
// authorizes a TOTP enrollment; the challenge is bound to that token.

func setupBinding(setupToken string) string {
	sum := sha256.Sum256([]byte("setup-passkey:" + setupToken))
	return hex.EncodeToString(sum[:])
}

// setupEnrollee returns the user of a valid pending setup that still has no
// second factor.
func (h *AuthHandler) setupEnrollee(c *echo.Context) (string, string, string, *core.User, error) {
	username, setupToken, authGen, err := h.validatePendingToken(c, "rauth_setup_pending", core.PendingEnrollment)
	if err != nil {
		return "", "", "", nil, echo.NewHTTPError(http.StatusUnauthorized, "Setup expired, sign in again")
	}
	userRecord, err := core.GetUser(username)
	if err != nil {
		return "", "", "", nil, userLookupError(err, http.StatusUnauthorized, "Setup expired, sign in again")
	}
	passkey, err := core.HasPasskey(username)
	if err != nil {
		return "", "", "", nil, userLookupError(err, http.StatusUnauthorized, "Setup expired, sign in again")
	}
	if userRecord.TwoFactor != "" || passkey {
		return "", "", "", nil, echo.NewHTTPError(http.StatusUnauthorized, "Setup expired, sign in again")
	}
	return username, setupToken, authGen, &userRecord, nil
}

func (h *AuthHandler) SetupPasskeyBegin(c *echo.Context) error {
	clientIP := c.RealIP()
	if !core.CheckRateLimit("reg_ip:"+core.RateLimitIP(clientIP), h.Cfg.RateLimitRegistrationMax, h.Cfg.RateLimitRegistrationDecay) {
		return echo.NewHTTPError(http.StatusTooManyRequests, "Too many registration attempts")
	}
	username, setupToken, authGen, userRecord, err := h.setupEnrollee(c)
	if err != nil {
		return err
	}
	user := core.NewWebAuthnUser(*userRecord)
	options, sessionData, err := core.WebAuthnInstance.BeginRegistration(user,
		webauthn.WithExclusions(webauthn.Credentials(user.WebAuthnCredentials()).CredentialDescriptors()))
	if err != nil {
		slog.Error("Setup passkey BeginRegistration failed", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to start passkey registration")
	}
	id := core.GenerateRandomString(32)
	if id == "" {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to generate registration challenge")
	}
	body, err := json.Marshal(registrationProof{Session: *sessionData, Username: username, Generation: authGen, BrowserBinding: setupBinding(setupToken)})
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to store registration challenge")
	}
	if err := core.StoreAuthArtifact(core.PasskeyRegistration, id, body, username, authGen, 5*time.Minute); err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Failed to store registration challenge")
	}
	c.SetCookie(&http.Cookie{Name: registrationCookie, Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, Expires: time.Now().Add(5 * time.Minute)})
	return c.JSON(http.StatusOK, options.Response)
}

func (h *AuthHandler) SetupPasskeyFinish(c *echo.Context) error {
	clientIP := c.RealIP()
	if !core.CheckRateLimit("reg_ip:"+core.RateLimitIP(clientIP), h.Cfg.RateLimitRegistrationMax, h.Cfg.RateLimitRegistrationDecay) {
		return echo.NewHTTPError(http.StatusTooManyRequests, "Too many registration attempts")
	}
	username, setupToken, authGen, userRecord, err := h.setupEnrollee(c)
	if err != nil {
		return err
	}
	cookie, err := c.Cookie(registrationCookie)
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	body, err := core.GetAuthArtifact(core.PasskeyRegistration, cookie.Value)
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	var proof registrationProof
	if err := json.Unmarshal(body, &proof); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	if proof.Username != username || proof.Generation != authGen ||
		!hmac.Equal([]byte(proof.BrowserBinding), []byte(setupBinding(setupToken))) {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	claimed, err := core.TakeAuthArtifact(core.PasskeyRegistration, cookie.Value)
	if err != nil || !bytes.Equal(claimed, body) {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	c.SetCookie(&http.Cookie{Name: registrationCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(0, 0)})

	credential, err := core.WebAuthnInstance.FinishRegistration(core.NewWebAuthnUser(*userRecord), proof.Session, c.Request())
	if err != nil {
		slog.Warn("Setup passkey FinishRegistration failed", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusBadRequest, "Passkey registration failed")
	}
	// Consumes the setup proof and stores the passkey only while the account
	// still has no second factor, so a concurrent TOTP setup cannot also win.
	stored, err := core.CompleteSetupPasskeyEnrollment(setupToken, username, authGen, credential)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to save credential")
	}
	if !stored {
		return echo.NewHTTPError(http.StatusUnauthorized, "Setup expired, sign in again")
	}
	c.SetCookie(&http.Cookie{Name: "rauth_setup_pending", MaxAge: -1, Expires: time.Unix(0, 0), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	core.LogAudit("PASSKEY_REGISTER_SETUP", username, clientIP, nil)
	if userRecord.Email != "" {
		device := core.FormatDevice(c.Request().UserAgent(),
			c.Request().Header.Get("Sec-CH-UA-Platform"),
			c.Request().Header.Get("Sec-CH-UA-Mobile"),
			c.Request().Header.Get("Sec-CH-UA-Model"))
		go core.Send2FAModifiedNotification(core.TwoFactorNotificationOptions{Email: userRecord.Email, Username: username, Action: "Added (Passkey)", IP: clientIP, Device: device})
	}

	redirect, err := h.issueSession(c, username, authGen, core.AuthMethodPasskey)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]string{"redirect": redirect})
}
