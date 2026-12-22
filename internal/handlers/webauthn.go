package handlers

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"rauth/internal/authstate"
	"rauth/internal/core"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/labstack/echo/v5"
)

type WebAuthnHandler struct {
	Cfg *core.Config
}

const registrationCookie = "rauth_webauthn_registration"

type registrationProof struct {
	Session        webauthn.SessionData
	Username       string
	Generation     string
	BrowserBinding string
}

func (h *WebAuthnHandler) BeginRegistration(c *echo.Context) error {
	clientIP := c.RealIP()
	if !core.CheckRateLimit("reg_ip:"+core.RateLimitIP(clientIP), h.Cfg.RateLimitRegistrationMax, h.Cfg.RateLimitRegistrationDecay) {
		return echo.NewHTTPError(http.StatusTooManyRequests, fmt.Sprintf("Too many registration attempts from this IP (%s)", clientIP))
	}

	username, ok := c.Get("username").(string)
	if !ok || username == "" {
		return echo.NewHTTPError(http.StatusUnauthorized, http.StatusText(http.StatusUnauthorized))
	}

	// Step-up: a session cookie alone must not be able to enrol a passkey,
	// since a passkey logs in without password or TOTP.
	if herr := verifyStepUp(h.Cfg, username, c.RealIP(), c.FormValue("otp_code"), c.FormValue("current_password")); herr != nil {
		return herr
	}

	userRecord, err := core.GetUser(username)
	if err != nil {
		return userLookupError(err, http.StatusUnauthorized, "User not found")
	}

	user := core.NewWebAuthnUser(userRecord)

	// Exclude already-registered authenticators so the same key is not enrolled twice.
	options, sessionData, err := core.WebAuthnInstance.BeginRegistration(user,
		webauthn.WithExclusions(webauthn.Credentials(user.WebAuthnCredentials()).CredentialDescriptors()))
	if err != nil {
		slog.Error("WebAuthn BeginRegistration failed", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to start passkey registration")
	}

	token, _ := c.Get("token").(string)
	gen, _ := c.Get("auth_gen").(string)
	if token == "" || gen == "" {
		return echo.NewHTTPError(http.StatusUnauthorized, "Authenticated session required")
	}
	id := core.GenerateRandomString(32)
	if id == "" {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to generate registration challenge")
	}
	binding, err := core.RegistrationSessionBinding(c.Request().Context(), token, h.Cfg.ServerSecret)
	if errors.Is(err, authstate.ErrNotFound) {
		return echo.NewHTTPError(http.StatusUnauthorized, "Authenticated session required")
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Session service is temporarily unavailable")
	}
	body, err := json.Marshal(registrationProof{Session: *sessionData, Username: username, Generation: gen, BrowserBinding: binding})
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to store registration challenge")
	}
	if err := core.StoreAuthArtifact(core.PasskeyRegistration, id, body, username, gen, 5*time.Minute); err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Failed to store registration challenge")
	}
	c.SetCookie(&http.Cookie{Name: registrationCookie, Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, Expires: time.Now().Add(5 * time.Minute)})

	return c.JSON(http.StatusOK, options.Response)
}

func (h *WebAuthnHandler) FinishRegistration(c *echo.Context) error {
	clientIP := c.RealIP()
	if !core.CheckRateLimit("reg_ip:"+core.RateLimitIP(clientIP), h.Cfg.RateLimitRegistrationMax, h.Cfg.RateLimitRegistrationDecay) {
		return echo.NewHTTPError(http.StatusTooManyRequests, fmt.Sprintf("Too many registration attempts from this IP (%s)", clientIP))
	}

	username, ok := c.Get("username").(string)
	if !ok || username == "" {
		return echo.NewHTTPError(http.StatusUnauthorized, http.StatusText(http.StatusUnauthorized))
	}

	userRecord, err := core.GetUser(username)
	if err != nil {
		return userLookupError(err, http.StatusUnauthorized, "User not found")
	}

	user := core.NewWebAuthnUser(userRecord)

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
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to parse session data")
	}
	token, _ := c.Get("token").(string)
	generation, _ := c.Get("auth_gen").(string)
	if token == "" || generation == "" || proof.Username != username || proof.Generation != generation {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	expected, err := core.RegistrationSessionBinding(c.Request().Context(), token, h.Cfg.ServerSecret)
	if errors.Is(err, authstate.ErrNotFound) {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Session service is temporarily unavailable")
	}
	if !hmac.Equal([]byte(proof.BrowserBinding), []byte(expected)) {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	claimed, err := core.TakeAuthArtifact(core.PasskeyRegistration, cookie.Value)
	if err != nil || !bytes.Equal(claimed, body) {
		return echo.NewHTTPError(http.StatusBadRequest, "Session expired")
	}
	c.SetCookie(&http.Cookie{Name: registrationCookie, Value: "", Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(0, 0)})
	sessionData := proof.Session

	credential, err := core.WebAuthnInstance.FinishRegistration(user, sessionData, c.Request())
	if err != nil {
		slog.Warn("WebAuthn FinishRegistration failed", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusBadRequest, "Passkey registration failed")
	}

	// Save only while the session that authorized this request is still
	// current: a 2FA reset or account deletion that overtook the request must
	// not get the passkey it removed back.
	if err := core.SaveWebAuthnCredential(username, credential, proof.Generation); err != nil {
		if errors.Is(err, core.ErrStaleGeneration) {
			slog.Warn("Passkey registration overtaken by a credential reset", "user", username)
			return echo.NewHTTPError(http.StatusUnauthorized, "Session revoked during registration")
		}
		if errors.Is(err, core.ErrPasskeyExists) {
			return echo.NewHTTPError(http.StatusConflict, "This passkey is already registered")
		}
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to save credential")
	}

	core.LogAudit("PASSKEY_REGISTER", username, clientIP, nil)
	if userRecord.Email != "" {
		device := core.FormatDevice(c.Request().UserAgent(),
			c.Request().Header.Get("Sec-CH-UA-Platform"),
			c.Request().Header.Get("Sec-CH-UA-Mobile"),
			c.Request().Header.Get("Sec-CH-UA-Model"))
		go core.Send2FAModifiedNotification(core.TwoFactorNotificationOptions{Email: userRecord.Email, Username: username, Action: "Added (Passkey)", IP: clientIP, Device: device})
	}

	return c.JSON(http.StatusOK, "Registration Success")
}

func (h *WebAuthnHandler) BeginLogin(c *echo.Context) error {
	clientIP := c.RealIP()
	if !core.CheckRateLimit("login_access:"+core.RateLimitIP(clientIP), h.Cfg.RateLimitLoginAccessMax, h.Cfg.RateLimitLoginAccessDecay) {
		return echo.NewHTTPError(http.StatusTooManyRequests, fmt.Sprintf("Too many login attempts from this IP (%s)", clientIP))
	}

	username := strings.TrimSpace(c.QueryParam("username"))
	if len(username) > maxUsernameBytes {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid username")
	}
	var options *protocol.CredentialAssertion
	var sessionData *webauthn.SessionData
	var err error

	if username != "" {
		// Unknown accounts and accounts without passkeys get a dummy
		// credential, so the response does not reveal which case applies.
		user := core.DummyWebAuthnUser(username)
		if userRecord, getErr := core.GetUser(username); getErr == nil {
			if real := core.NewWebAuthnUser(userRecord); len(real.Credentials) > 0 {
				user = real
			}
		}
		options, sessionData, err = core.WebAuthnInstance.BeginLogin(user)
	} else {
		// Nameless login
		options, sessionData, err = core.WebAuthnInstance.BeginDiscoverableLogin()
	}

	if err != nil {
		slog.Error("WebAuthn BeginLogin failed", "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to start passkey login")
	}

	sessionJSON, err := json.Marshal(sessionData)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to store passkey challenge")
	}

	sessionID := core.GenerateRandomString(32)
	if sessionID == "" {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to generate session")
	}
	if err := core.StoreAuthArtifact(core.PasskeyLogin, sessionID, sessionJSON, "", "", 5*time.Minute); err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Failed to store passkey challenge")
	}

	cookie := &http.Cookie{
		Name:     "rauth_webauthn_session",
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(5 * time.Minute),
	}
	c.SetCookie(cookie)

	return c.JSON(http.StatusOK, options.Response)
}

func (h *WebAuthnHandler) FinishLogin(c *echo.Context) error {
	clientIP := c.RealIP()
	if !core.CheckRateLimit("login_post_ip:"+core.RateLimitIP(clientIP), h.Cfg.RateLimitLoginMax, h.Cfg.RateLimitLoginDecay) {
		return echo.NewHTTPError(http.StatusTooManyRequests, fmt.Sprintf("Too many login attempts from this IP (%s)", clientIP))
	}

	sessionData, err := h.getWebAuthnLoginSession(c)
	if err != nil {
		return err
	}

	parsedResponse, err := protocol.ParseCredentialRequestResponse(c.Request())
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid assertion response")
	}

	username, userID, userRecord, err := h.identifyWebAuthnUser(c, parsedResponse)
	if err != nil {
		var he *echo.HTTPError
		if errors.As(err, &he) && he.Code == http.StatusUnauthorized {
			return h.passkeyLoginFailure(c)
		}
		return err
	}

	// Read the generation before the credentials and stamp exactly that into
	// the session: a 2FA reset that deletes this passkey while the login runs
	// leaves the session stale instead of granting it the post-reset value.
	authGen, err := core.AuthGeneration(username)
	if err != nil {
		slog.Error("Failed to read auth generation at passkey login", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to create session")
	}

	// Create user object for validation.
	// CRITICAL: The ID must match what the authenticator thinks it is (userID)
	user := &core.WebAuthnUser{
		ID:          userID,
		DisplayName: userRecord.Username,
		Credentials: core.GetWebAuthnCredentials(userRecord.Username),
	}

	// Sync sessionData.UserID with the identified userID to satisfy go-webauthn's internal checks.
	// This prevents "ID mismatch for User and Session".
	sessionData.UserID = userID

	// With WEBAUTHN_USER_VERIFICATION=required a passkey login must prove user
	// verification (PIN/biometric), not just presence. A ceremony begun under
	// an older "preferred" configuration is upgraded so the library enforces
	// it on this assertion.
	if h.Cfg.WebAuthnRequireUserVerification {
		sessionData.UserVerification = protocol.VerificationRequired
	}

	credential, err := core.WebAuthnInstance.ValidateLogin(user, *sessionData, parsedResponse)
	if err != nil {
		slog.Error("WebAuthn validation failed", "error", err, "username", username)
		return h.passkeyLoginFailure(c)
	}

	// Check the UV flag of this assertion's signed authenticator data, not
	// credential.Flags.UserVerified: the library latches that flag once any
	// earlier login verified the user.
	if h.Cfg.WebAuthnRequireUserVerification && !parsedResponse.Response.AuthenticatorData.Flags.HasUserVerified() {
		slog.Warn("WebAuthn assertion without user verification rejected", "username", username)
		core.LogAudit("PASSKEY_UV_MISSING", username, clientIP, nil)
		return echo.NewHTTPError(http.StatusUnauthorized, "Passkey validation failed: user verification (PIN or biometric) is required")
	}

	// A non-increasing signature counter means the authenticator may have been
	// cloned. Refuse the login and record it rather than silently accepting.
	if credential.Authenticator.CloneWarning {
		slog.Warn("WebAuthn clone warning, rejecting login", "username", username)
		core.LogAudit("PASSKEY_CLONE_WARNING", username, clientIP, map[string]interface{}{"sign_count": credential.Authenticator.SignCount})
		return echo.NewHTTPError(http.StatusUnauthorized, "Passkey validation failed: possible cloned authenticator")
	}

	// Update the sign count. A credential that vanished during the login (a
	// revocation or 2FA reset) fails the login, as does a write error: the
	// clone check above relies on the stored count.
	if err := core.UpdateWebAuthnSignCount(username, credential.ID, credential.Authenticator.SignCount, credential.Flags.BackupState); err != nil {
		if errors.Is(err, core.ErrCredentialGone) {
			slog.Warn("Passkey removed during login, rejecting", "username", username)
			core.LogAudit("PASSKEY_REVOKED_DURING_LOGIN", username, clientIP, nil)
			return echo.NewHTTPError(http.StatusUnauthorized, "Passkey validation failed")
		}
		slog.Error("Failed to update WebAuthn sign count", "error", err, "username", username)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to create session")
	}

	if err := h.issuePasskeyToken(c, username, userRecord, authGen); err != nil {
		return err
	}

	redirect := core.ValidateRedirectURL(getRD(c), "/rauthprofile", username, h.Cfg)

	return c.JSON(http.StatusOK, map[string]string{"redirect": redirect})
}

// passkeyLoginFailure counts a failed passkey assertion against the client's
// cross-account failure budget, like a wrong password.
func (h *WebAuthnHandler) passkeyLoginFailure(c *echo.Context) error {
	core.LoginFailedTotal.Inc()
	if !(&AuthHandler{Cfg: h.Cfg}).checkIPFailureLimit(c.RealIP()) {
		return echo.NewHTTPError(http.StatusTooManyRequests, "Too many failed attempts from your network. Please try again later.")
	}
	return echo.NewHTTPError(http.StatusUnauthorized, "Passkey validation failed")
}

func (h *WebAuthnHandler) getWebAuthnLoginSession(c *echo.Context) (*webauthn.SessionData, error) {
	cookie, err := c.Cookie("rauth_webauthn_session")
	if err != nil {
		return nil, echo.NewHTTPError(http.StatusBadRequest, "Session expired or invalid")
	}
	sessionID := cookie.Value
	sessionJSON, err := core.TakeAuthArtifact(core.PasskeyLogin, sessionID)
	if err != nil {
		return nil, echo.NewHTTPError(http.StatusBadRequest, "Session expired or invalid")
	}

	var sessionData webauthn.SessionData
	if err := json.Unmarshal(sessionJSON, &sessionData); err != nil {
		return nil, echo.NewHTTPError(http.StatusInternalServerError, "Failed to parse session data")
	}
	return &sessionData, nil
}

func (h *WebAuthnHandler) identifyWebAuthnUser(c *echo.Context, parsedResponse *protocol.ParsedCredentialAssertionData) (string, []byte, *core.User, error) {
	var username string
	var userID []byte
	usernameParam := c.QueryParam("username")

	slog.Debug("Identifying user from passkey", "userHandleLen", len(parsedResponse.Response.UserHandle), "usernameParam", usernameParam)

	// 1. Check UserHandle from authenticator (most reliable for passkeys)
	if len(parsedResponse.Response.UserHandle) > 0 {
		handle := string(parsedResponse.Response.UserHandle)
		slog.Debug("Checking UserHandle", "handleHex", fmt.Sprintf("%x", parsedResponse.Response.UserHandle))

		// Try multiple lookup methods for maximum compatibility

		// A. Try looking up by the string representation (UUID string or username)
		if u, err := core.GetUsernameByUID(handle); err == nil {
			username = u
			userID = parsedResponse.Response.UserHandle
			slog.Debug("Found username by string UID index", "username", username)
		} else if !errors.Is(err, core.ErrUserNotFound) {
			// An unavailable account store is not a failed assertion.
			return "", nil, nil, userLookupError(err, http.StatusUnauthorized, "Passkey validation failed")
		} else {
			// B. Try looking up handle as a username directly (legacy)
			if userRecord, err := core.GetUser(handle); err == nil {
				username = userRecord.Username
				userID = parsedResponse.Response.UserHandle
				slog.Debug("Found username by legacy username check", "username", username)
			} else if !errors.Is(err, core.ErrUserNotFound) {
				return "", nil, nil, userLookupError(err, http.StatusUnauthorized, "Passkey validation failed")
			}
		}
	}

	// 2. Fallback to query param if still not identified (common for non-discoverable keys)
	if username == "" && usernameParam != "" {
		slog.Debug("Fallback to usernameParam", "username", usernameParam)
		username = usernameParam
		if userRecord, err := core.GetUser(username); err == nil {
			// Use the record's UID as the userID if the authenticator didn't provide one
			userID = []byte(userRecord.UID)
		} else if !errors.Is(err, core.ErrUserNotFound) {
			return "", nil, nil, userLookupError(err, http.StatusUnauthorized, "Passkey validation failed")
		}
	}

	if username == "" {
		slog.Warn("Could not identify user from passkey", "userHandle", fmt.Sprintf("%x", parsedResponse.Response.UserHandle), "usernameParam", usernameParam)
		// Same answer as a failed assertion, so the response does not reveal
		// whether an account exists.
		return "", nil, nil, echo.NewHTTPError(http.StatusUnauthorized, "Passkey validation failed")
	}

	userRecord, err := core.GetUser(username)
	if err != nil {
		return "", nil, nil, userLookupError(err, http.StatusUnauthorized, "Passkey validation failed")
	}

	// If the authenticator didn't provide a handle, use the record's UID
	if len(userID) == 0 {
		userID = []byte(userRecord.UID)
	}

	return username, userID, &userRecord, nil
}

// issuePasskeyToken creates the session for a verified passkey login. authGen
// is the generation read before the credentials were loaded.
func (h *WebAuthnHandler) issuePasskeyToken(c *echo.Context, username string, userRecord *core.User, authGen string) error {
	clientIP := c.RealIP()
	ua := c.Request().UserAgent()
	token := core.GenerateRandomString(32)
	if token == "" {
		// RNG failure: never issue a session keyed on an empty token.
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to generate session token")
	}

	encryptedToken, encErr := core.EncryptToken(token, h.Cfg.ServerSecret)
	if encErr != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to encrypt token")
	}
	countryCode := core.CountryCodeForContext(c.Request().Context(), clientIP)

	if !h.Cfg.IsCountryAllowed(countryCode) {
		slog.Warn("Passkey login attempt from blocked country", "country", countryCode, "ip", clientIP, "user", username)
		core.LogAudit("BLOCKED_COUNTRY_PASSKEY_LOGIN_ATTEMPT", username, clientIP, map[string]interface{}{"country": countryCode})
		return echo.NewHTTPError(http.StatusForbidden, "Access from your location is restricted")
	}

	// Stamp groups/is_admin, the auth generation and Client Hints into the
	// session so the forward-auth path (/rauthvalidate) forwards
	// X-RAuth-Groups/X-RAuth-Admin and the device check behaves identically to a
	// password login (see issueToken). The write is atomic: a session missing
	// from the revocation index must never be issued.
	tokenValidity := time.Duration(h.Cfg.TokenValidityMinutes) * time.Minute
	if err := core.StoreSession(token, username, clientIP, map[string]interface{}{
		"status":         "valid",
		"ip":             clientIP,
		"username":       username,
		"country":        countryCode,
		"groups":         userRecord.Groups,
		"is_admin":       userRecord.IsAdmin,
		"auth_gen":       authGen,
		"auth_method":    core.AuthMethodPasskey,
		"user_agent":     ua,
		"ua_ch_platform": c.Request().Header.Get("Sec-CH-UA-Platform"),
		"ua_ch_mobile":   c.Request().Header.Get("Sec-CH-UA-Mobile"),
		"ua_ch_model":    c.Request().Header.Get("Sec-CH-UA-Model"),
		"created_at":     time.Now().Unix(),
	}, tokenValidity); err != nil {
		slog.Error("Failed to store passkey session", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to create session")
	}

	writeSessionCookie(c, h.Cfg, encryptedToken, tokenValidity)

	// Send Login Notification Email (Asynchronous)
	device := core.FormatDevice(c.Request().UserAgent(),
		c.Request().Header.Get("Sec-CH-UA-Platform"),
		c.Request().Header.Get("Sec-CH-UA-Mobile"),
		c.Request().Header.Get("Sec-CH-UA-Model"))
	if userRecord.Email != "" && userRecord.LoginNotify {
		go core.SendLoginNotification(userRecord.Email, username, clientIP, countryCode, device)
	}

	core.LogAudit("LOGIN_SUCCESS_PASSKEY", username, clientIP, map[string]interface{}{"country": countryCode, "device": device})
	core.LoginSuccessTotal.Inc()

	// Cleanup session cookie
	c.SetCookie(&http.Cookie{
		Name:     "rauth_webauthn_session",
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	return nil
}
