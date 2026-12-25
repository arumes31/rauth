package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"rauth/internal/authstate"
	"rauth/internal/core"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

type AuthHandler struct {
	Cfg *core.Config
}

// dummyBcryptHash returns a bcrypt hash used to perform a constant-time
// comparison when no real user/credential exists, mitigating
// username-enumeration timing attacks. It is built once, on first use (after
// main has applied BCRYPT_COST), so its cost matches real password hashes.
var dummyBcryptHash = sync.OnceValue(newDummyHash)

func newDummyHash() string {
	hash, err := core.HashPassword("rauth-timing-dummy")
	if err != nil {
		// Never compare against an empty hash: that returns instantly.
		return "$2a$12$WJlQ/t/NbjXzEfIi2P54vecljh4fSRxYOkWj5Kbs7hM0eZFmL/Nyq"
	}
	return hash
}

const (
	// pendingTokenBytes sizes the short-lived 2FA/setup pending tokens.
	pendingTokenBytes = 16
	// sessionTokenBytes sizes the long-lived authenticated session token.
	sessionTokenBytes = 32
)

// getRD returns the post-login redirect target from the URL. Login forms keep
// rd in their action query so rate-limit responses never need to parse a body.
// nginx and Caddy cannot percent-encode the original URI, so "?rd=https://app/x?a=1&b=2"
// would split at "&". An encoded value never holds a literal "?", so one before
// the first "&" means the rest of the raw query is the unencoded target.
func getRD(c *echo.Context) string {
	// rd may follow other parameters ("?b=2&rd=..."), so find it anywhere.
	if i := strings.Index("&"+c.Request().URL.RawQuery, "&rd="); i >= 0 {
		raw := c.Request().URL.RawQuery[i+3:]
		if first, _, _ := strings.Cut(raw, "&"); strings.Contains(first, "?") {
			return raw
		}
	}
	return c.QueryParam("rd")
}

// maxUsernameBytes bounds a submitted username before it is used in rate-limit
// keys; valid usernames are far shorter.
const maxUsernameBytes = 128

func (h *AuthHandler) Root(c *echo.Context) error {
	cookie, err := c.Cookie(h.Cfg.SessionCookieName())
	if err != nil {
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	token, err := core.DecryptToken(cookie.Value, h.Cfg.ServerSecret)
	if err != nil {
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	data, err := core.ReadAuthSession(c.Request().Context(), token)
	if err != nil && !errors.Is(err, authstate.ErrNotFound) {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Session service is temporarily unavailable")
	}
	if err != nil || data["status"] != "valid" || !core.SessionAudienceValid(data, "") {
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	return c.Redirect(http.StatusFound, "/rauthprofile")
}

func (h *AuthHandler) Validate(c *echo.Context) error {
	clientIP := c.RealIP()
	rateLimitKey := "validate:" + core.RateLimitIP(clientIP)

	// The WAF runs for every gated host, with or without a URL rule.
	if done, err := h.applyWAF(c, clientIP); done {
		return err
	}

	// URL restrictions apply equally to anonymous and authenticated requests.
	ctx, host := c.Request().Context(), c.Request().Header.Get(h.Cfg.AuthBypassHostHeader)
	// A name has at most 253 characters. Longer junk can hold thousands of
	// names, and each one is compared with every rule.
	if len(host) > 512 {
		return denyRequestPolicy(c, "policy_target_invalid")
	}
	if core.RestrictedBypassHostForContext(ctx, host) {
		if !h.Cfg.IsTrustedProxyPeer(c.Request().RemoteAddr) {
			return denyRequestPolicy(c, "untrusted_proxy")
		}
		rule, found, err := core.SelectBypassRuleForContext(ctx, host, c.Request().Header.Get(h.Cfg.AuthBypassURIHeader))
		if errors.Is(err, core.ErrOtherHost) {
			return denyRequestPolicy(c, "policy_target_invalid")
		}
		var rules []core.BypassRule
		if err != nil {
			// No single rule fits this target, so it must meet the restrictions
			// of them all. Refusing it would lock out signed-in users wherever
			// a public rule carries the default IP feed.
			rules = core.RestrictedBypassRulesForContext(ctx, host)
		} else if found {
			core.RecordRuleMatch(rule.Rule)
			rules = []core.BypassRule{rule}
		}
		for _, rule := range rules {
			c.Set("policy_rule", rule.Rule)
			decision := core.EvaluateRuleForContext(ctx, rule.RulePolicy, clientIP)
			if !decision.Allowed {
				c.Set("policy_feed_id", decision.FeedID)
				if decision.Denies(rule.DryRun) {
					return denyRequestPolicy(c, decision.Reason)
				}
				setWouldDeny(c, decision.Reason)
			}
			// A dry run must not soften what another rule enforces.
			if rule.RequirePasskey && c.Get(policyPasskeyKey) != policyPasskeyEnforce {
				mode := policyPasskeyEnforce
				if rule.DryRun {
					mode = policyPasskeyDryRun
				}
				c.Set(policyPasskeyKey, mode)
			}
		}
		if err != nil {
			// The live feed must not name a rule that was not selected, nor its feed.
			c.Set("policy_rule", "")
			c.Set("policy_feed_id", "")
		}
	}

	cookieName, audience, err := h.validationCookie(c)
	if err != nil {
		return h.denyOrBypass(c, rateLimitKey, true)
	}
	cookie, err := c.Cookie(cookieName)
	if err != nil {
		return h.denyOrBypass(c, rateLimitKey, true)
	}

	token, err := core.DecryptToken(cookie.Value, h.Cfg.ServerSecret)
	if err != nil || token == "" {
		return h.denyOrBypass(c, rateLimitKey, true)
	}

	redisKey := "X-rauth-authtoken=" + token
	data, err := core.ReadAuthorizedAuthSession(c.Request().Context(), token, audience)
	if err != nil && !errors.Is(err, authstate.ErrNotFound) {
		return h.sessionAuthorityUnavailable(c)
	}
	if err != nil {
		return h.denyOrBypass(c, rateLimitKey, true)
	}

	bound, bindingErr := core.SessionBindingAuthorization(h.Cfg, c.Request(), token, redisKey, data, clientIP)
	if bindingErr != nil {
		return h.sessionAuthorityUnavailable(c)
	}
	if !bound {
		core.ResetRateLimit(rateLimitKey)
		return h.denyOrBypass(c, rateLimitKey, false)
	}

	// A per-rule passkey requirement needs a session that was signed in with
	// a passkey; sessions without a recorded method count as not passkey.
	if mode, _ := c.Get(policyPasskeyKey).(string); mode != "" && data["auth_method"] != core.AuthMethodPasskey {
		if mode == policyPasskeyEnforce {
			return denyRequestPolicy(c, "passkey_required")
		}
		setWouldDeny(c, "passkey_required")
	}

	// Forward identity headers to upstreams via nginx auth_request. groups and
	// is_admin are stamped into the token at issue time (see issueToken).
	c.Response().Header().Set("X-RAuth-User", data["username"])
	c.Response().Header().Set("X-RAuth-Groups", data["groups"])
	isAdmin := data["is_admin"]
	if isAdmin == "" {
		isAdmin = "0"
	}
	c.Response().Header().Set("X-RAuth-Admin", isAdmin)

	// A token already rotated away is in its grace period: point the client at
	// its successor instead of refreshing or rotating it again, so a replayed
	// old cookie can neither keep itself alive nor fork new sessions.
	if successor := data["rotated_to"]; successor != "" {
		core.ResetRateLimit(rateLimitKey)
		if data["ip"] == clientIP {
			if encrypted, err := core.EncryptToken(successor, h.Cfg.ServerSecret); err == nil {
				h.setSessionCookie(c, encrypted, time.Duration(h.Cfg.TokenValidityMinutes)*time.Minute)
			}
		}
		return c.NoContent(http.StatusOK)
	}

	// Refresh the session/cookie expiry when the client IP is unchanged.
	if data["ip"] == clientIP {
		validity := time.Duration(h.Cfg.TokenValidityMinutes) * time.Minute

		// Optional: Automatic Token Rotation
		// If rotation is enabled and the token is older than the threshold,
		// issue a new token and retire the old one.
		now := time.Now().Unix()
		createdAt, _ := strconv.ParseInt(data["created_at"], 10, 64)
		if h.Cfg.TokenRotationMinutes > 0 && now-createdAt > int64(h.Cfg.TokenRotationMinutes)*60 {
			newToken, encrypted, ok := h.rotateSession(token, data["username"], clientIP, now, validity)
			if !ok {
				core.ResetRateLimit(rateLimitKey)
				// Another request rotated it first, it was terminated meanwhile,
				// or Redis failed: leave the old token as it is. Refreshing it
				// would undo a retirement that happened after the read above.
				return c.NoContent(http.StatusOK)
			}
			cookie.Value = encrypted
			token = newToken
			slog.Debug("Session token rotated", "user", data["username"], "ip", clientIP)
		}

		core.RefreshValidatedSession(c.Request().Context(), token, rateLimitKey, validity)
		h.setSessionCookie(c, cookie.Value, validity)
	} else {
		core.ResetRateLimit(rateLimitKey)
	}

	return c.NoContent(http.StatusOK)
}

// rotationGrace is how long a rotated-away token keeps resolving to its
// successor, covering concurrent auth_request subrequests at the rotation moment.
const rotationGrace = 30 * time.Second

// rotateSession copies the session to a new token and retires the old one: the
// old hash records its successor (so it is never rotated or refreshed again)
// and expires after rotationGrace. Both happen in one Redis script that also
// requires the old session to still exist and not be rotated yet. It reports
// the new token and its encrypted cookie value on success. The cookie value is
// made first: a rotation must never retire the old token without a successor
// the browser can receive.
func (h *AuthHandler) rotateSession(oldToken, username, clientIP string, now int64, validity time.Duration) (string, string, bool) {
	newTokenBytes := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(newTokenBytes); err != nil {
		return "", "", false
	}
	newToken := hex.EncodeToString(newTokenBytes)
	encrypted, err := core.EncryptToken(newToken, h.Cfg.ServerSecret)
	if err != nil {
		return "", "", false
	}

	rotated, err := core.RotateSession(oldToken, newToken, username, clientIP, now, validity, rotationGrace)
	if err != nil {
		slog.Error("Failed to rotate session", "user", username, "error", err)
		return "", "", false
	}
	return newToken, encrypted, rotated
}

// setSessionCookie writes the domain-wide session cookie.
func (h *AuthHandler) setSessionCookie(c *echo.Context, value string, validity time.Duration) {
	writeSessionCookie(c, h.Cfg, value, validity)
}

// writeSessionCookie preserves legacy scope, or uses host-only scope in SSO.
func writeSessionCookie(c *echo.Context, cfg *core.Config, value string, validity time.Duration) {
	if c.Get("session_cookie_name") == core.SSOAppCookie {
		writeAppSessionCookie(c, value, validity)
		return
	}
	if cfg.SSOCanonicalOrigin != "" && len(cfg.CookieDomains) > 0 {
		// Clear the old broad cookie before setting the prefixed, host-only
		// successor. SSO reads only the protected name, never a legacy fallback.
		c.SetCookie(&http.Cookie{Name: "X-rauth-authtoken", Value: "", Path: "/", Domain: cfg.CookieDomains[0], MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	c.SetCookie(&http.Cookie{
		Name:     cfg.SessionCookieName(),
		Value:    value,
		Path:     "/",
		Domain:   cfg.SessionCookieDomain(),
		Expires:  time.Now().Add(validity),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// denyOrBypass is used for every path where /rauthvalidate would reject the
// request. If an auth bypass rule matches the originally requested host and
// URI, or the client is a listed Tailscale host, the request is allowed
// anonymously instead (200 with empty identity headers); otherwise it is
// rejected, optionally through the validate rate limit.
func (h *AuthHandler) denyOrBypass(c *echo.Context, rateLimitKey string, rateLimit bool) error {
	if reason, ok := h.anonymousReason(c); ok {
		core.AuthBypassTotal.Inc()
		slog.Debug("Forward-auth request allowed anonymously", "rule", reason, "ip", c.RealIP())
		hdr := c.Response().Header()
		hdr.Set("X-RAuth-User", "")
		hdr.Set("X-RAuth-Groups", "")
		hdr.Set("X-RAuth-Admin", "0")
		hdr.Set("X-RAuth-Anonymous", "1")
		return c.NoContent(http.StatusOK)
	}
	if rateLimit {
		return h.rateLimitedUnauthorized(c, rateLimitKey)
	}
	return c.NoContent(http.StatusUnauthorized)
}

// A valid local public policy remains usable during an auth-state outage.
// Private URLs fail closed with an operational status, never a login redirect.
func (h *AuthHandler) sessionAuthorityUnavailable(c *echo.Context) error {
	if _, ok := h.anonymousReason(c); ok {
		return h.denyOrBypass(c, "", false)
	}
	for _, header := range []string{"X-RAuth-User", "X-RAuth-Groups", "X-RAuth-Admin", "X-RAuth-Anonymous"} {
		c.Response().Header().Del(header)
	}
	c.Response().Header().Set("Retry-After", "5")
	return c.NoContent(http.StatusServiceUnavailable)
}

// anonymousReason reports why a request without a valid session may pass:
// a listed Tailscale source host (AUTH_BYPASS_TAILSCALE_IPS) or a matching
// bypass rule. URL policies (countries, feeds) were already enforced. Like a
// host-wide Public rule, the Tailscale grant loses to a matching Login required
// rule.
func (h *AuthHandler) anonymousReason(c *echo.Context) (string, bool) {
	// Public rules cannot require a passkey (ValidateRuleAction); this keeps an
	// anonymous grant from ever satisfying the requirement regardless.
	if mode, _ := c.Get(policyPasskeyKey).(string); mode == policyPasskeyEnforce {
		return "", false
	}
	req := c.Request()
	host, uri := req.Header.Get(h.Cfg.AuthBypassHostHeader), req.Header.Get(h.Cfg.AuthBypassURIHeader)
	if h.Cfg.IsTailscaleBypassSource(c.RealIP(), req.RemoteAddr) && core.BypassTargetResolvable(host, uri) {
		rule, found, err := core.SelectBypassRuleForContext(req.Context(), host, uri)
		if err == nil && (!found || rule.Allows()) {
			return "tailscale-source", true
		}
	}
	rule, ok := h.matchBypass(c)
	return rule.Rule, ok
}

// matchBypass checks the auth bypass rules against the host and URI the
// reverse proxy reports for the original request. Those headers are only
// honoured from TRUSTED_PROXIES or, when that list is empty (legacy smart
// mode), from private/loopback peers, so a client reaching rauth directly
// over a public address cannot pick a bypassed host.
func (h *AuthHandler) matchBypass(c *echo.Context) (core.BypassRule, bool) {
	if !core.HasBypassRulesForContext(c.Request().Context()) {
		return core.BypassRule{}, false
	}
	req := c.Request()
	if !h.Cfg.IsTrustedProxyPeer(req.RemoteAddr) {
		return core.BypassRule{}, false
	}
	rule, ok := core.MatchBypassForContext(req.Context(), req.Header.Get(h.Cfg.AuthBypassHostHeader), req.Header.Get(h.Cfg.AuthBypassURIHeader))
	if ok {
		core.RecordRuleMatch(rule.Rule)
	}
	return rule, ok
}

// rateLimitedUnauthorized applies the validate rate limit and returns 429 once
// it is exceeded, otherwise 401. Used for every pre-authentication failure path.
func (h *AuthHandler) rateLimitedUnauthorized(c *echo.Context, rateLimitKey string) error {
	exceeded, _, err := core.ReserveRateLimitAttempt(rateLimitKey, h.Cfg.RateLimitValidateMax, h.Cfg.RateLimitValidateDecay)
	if err != nil {
		return h.sessionAuthorityUnavailable(c)
	}
	if exceeded {
		return c.NoContent(http.StatusTooManyRequests)
	}
	return c.NoContent(http.StatusUnauthorized)
}

func (h *AuthHandler) Login(c *echo.Context) error {
	clientIP := c.RealIP()
	ipBucket := core.RateLimitIP(clientIP)
	slog.Debug("Login attempt", "ip", clientIP, "method", c.Request().Method)

	// 1. Basic IP Throttling for ALL requests (GET/POST)
	// Fast-path read-only check to prevent large payload parsing if already throttled.
	if core.IsRateLimitExceeded("login_access:"+ipBucket, h.Cfg.RateLimitLoginAccessMax) {
		slog.Warn("General login access rate limit exceeded (fast-path)", "ip", clientIP)
		return h.loginPage(c, http.StatusTooManyRequests, map[string]interface{}{"error": "Too many requests. Please wait a minute.", "retryAfter": h.Cfg.RateLimitLoginAccessDecay, "csrf": c.Get("csrf"), "rd": getRD(c)})
	}

	// Delegate 2FA verification before consuming this handler's rate-limit
	// budget: Verify2FA applies the same IP throttles itself, so checking here
	// too would double-count every 2FA attempt submitted via the login form.
	if c.Request().Method == http.MethodPost && c.FormValue("action") == "verify_2fa" {
		return h.Verify2FA(c)
	}

	if !core.CheckRateLimit("login_access:"+ipBucket, h.Cfg.RateLimitLoginAccessMax, h.Cfg.RateLimitLoginAccessDecay) {
		slog.Warn("General login access rate limit exceeded", "ip", clientIP)
		return h.loginPage(c, http.StatusTooManyRequests, map[string]interface{}{"error": "Too many requests. Please wait a minute.", "retryAfter": h.Cfg.RateLimitLoginAccessDecay, "csrf": c.Get("csrf"), "rd": getRD(c)})
	}

	if c.Request().Method == http.MethodGet {
		// Return straight to the app after the challenge: a signed-in or
		// public visitor would otherwise be left on the sign-in form.
		back := c.Request().URL.RequestURI()
		if rd := getRD(c); rd != "" && core.ValidateRedirectURL(rd, "", "", h.Cfg) == rd {
			back = rd
		}
		if redirected, err := h.wafChallengeRedirect(c, back); redirected {
			return err
		}
		return h.loginPage(c, http.StatusOK, map[string]interface{}{"csrf": c.Get("csrf"), "rd": getRD(c)})
	}

	// 2. Strict Throttling for POST (Authentication Attempts)
	if !core.CheckRateLimit("login_post_ip:"+ipBucket, h.Cfg.RateLimitLoginMax, h.Cfg.RateLimitLoginDecay) {
		slog.Warn("Login POST rate limit exceeded", "ip", clientIP)
		return h.loginPage(c, http.StatusTooManyRequests, map[string]interface{}{"error": fmt.Sprintf("Too many login attempts from this IP (%s).", clientIP), "retryAfter": h.Cfg.RateLimitLoginDecay, "csrf": c.Get("csrf"), "rd": getRD(c)})
	}

	username := strings.TrimSpace(c.FormValue("username"))
	if len(username) > maxUsernameBytes {
		return h.handleAuthFailure(c, "")
	}

	// Proof of work: costs a bot CPU per password guess, before any lookup.
	if !h.checkLoginPow(c) {
		return h.loginPage(c, http.StatusBadRequest, map[string]interface{}{"error": "The browser security check did not finish. Wait a moment and try again.", "username": username})
	}

	// Read the generation before the credentials and carry it through the
	// pending token into the session: a password reset or 2FA reset that
	// commits in between leaves everything this login issues stale (see
	// core.RevokeAuth), instead of re-stamping old proof with the new value.
	authGen, err := core.AuthGeneration(username)
	if err != nil {
		slog.Error("Failed to read auth generation at login", "user", username, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Internal Server Error")
	}

	// 3. Per-User Throttling. It reserves an attempt, so it runs directly
	// before the password check: an earlier error must not use up the budget.
	if throttled, err := h.checkUserThrottling(c, username); throttled {
		return err
	}

	password := c.FormValue("password")
	userRecord, valid := h.verifyCredentials(username, password)

	if !valid {
		return h.handleAuthFailure(c, username)
	}

	// Success! Reset the per-user penalty for this account only. IP-scoped
	// counters are deliberately left alone: resetting them on success would let
	// an attacker holding any valid account clear their own throttle.
	core.ResetRateLimit(loginFailUserKey(username, clientIP))

	// Check if 2FA is enabled
	if userRecord.TwoFactor != "" {
		// A browser the user chose to remember after a full sign-in skips the
		// second factor until it expires or the user's auth generation moves.
		if ck, err := c.Cookie(core.TrustedDeviceCookie); err == nil && core.TrustedDeviceValid(ck.Value, username) {
			core.LogAudit("LOGIN_TRUSTED_DEVICE", username, clientIP, nil)
			return h.issueToken(c, username, authGen)
		}
		return h.initiate2FASession(c, username, authGen)
	}

	// A passkey is this account's second factor: the password alone must not
	// open a setup page that would let its holder enroll a factor of their own.
	passkey, err := core.HasPasskey(username)
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Account service is temporarily unavailable")
	}
	if passkey {
		core.LogAudit("LOGIN_PASSKEY_REQUIRED", username, clientIP, nil)
		return h.loginPage(c, http.StatusUnauthorized, map[string]interface{}{"error": "This account signs in with a passkey. Use the security key button.", "csrf": c.Get("csrf"), "rd": getRD(c)})
	}

	// Force 2FA Setup for new users (or users without 2FA)
	return h.initiate2FASetupSession(c, username, authGen)
}

// loginFailUserKey scopes the per-account password lockout to the client's IP
// bucket. A global per-username lock let any anonymous client keep a named
// account (including the root admin) locked out indefinitely; scoping it to
// the source means failures only lock out the network producing them, while
// the per-IP failure budget and bcrypt+2FA bound distributed guessing.
func loginFailUserKey(username, clientIP string) string {
	return "login_fail_user:" + username + "@" + core.RateLimitIP(clientIP)
}

func (h *AuthHandler) checkUserThrottling(c *echo.Context, username string) (bool, error) {
	clientIP := c.RealIP()
	if username == "" {
		return false, nil
	}
	// Reserve the attempt before bcrypt so parallel guesses cannot all pass a
	// read-only check; a correct password resets the counter.
	exceeded, used, err := core.ReserveRateLimitAttempt(loginFailUserKey(username, clientIP), h.Cfg.RateLimitLoginFailUserMax, h.Cfg.RateLimitLoginFailUserDecay)
	if err != nil {
		return true, rateLimitUnavailable()
	}
	c.Set("loginAttempt", used)
	if exceeded {
		slog.Warn("Login user rate limit exceeded", "username", username, "ip", clientIP)
		// We still do the password check work to prevent timing attacks, but we will return 429
		core.CheckPasswordHash("dummy", dummyBcryptHash())
		return true, h.loginPage(c, http.StatusTooManyRequests, map[string]interface{}{"error": "This account is temporarily locked due to too many failed attempts.", "retryAfter": h.Cfg.RateLimitLoginFailUserDecay, "csrf": c.Get("csrf"), "rd": getRD(c)})
	}
	return false, nil
}

// natFailureToleranceFactor raises the cross-user IP failure limit for IPs
// that already hold a valid session (e.g. an office behind one NAT address),
// instead of exempting them entirely.
const natFailureToleranceFactor = 4

// checkIPFailureLimit records a failed authentication attempt against the
// client IP and reports whether the IP is still within its failure budget.
func (h *AuthHandler) checkIPFailureLimit(clientIP string) bool {
	limit := h.Cfg.RateLimitLoginFailIPMax
	if core.HasActiveSessions(clientIP) {
		limit *= natFailureToleranceFactor
	}
	return core.CheckRateLimit("login_fail_ip:"+core.RateLimitIP(clientIP), limit, h.Cfg.RateLimitLoginFailIPDecay)
}

func (h *AuthHandler) verifyCredentials(username, password string) (*core.User, bool) {
	userRecord, err := core.GetUser(username)

	// Constant time password check to prevent username enumeration
	var valid bool
	if err == nil {
		valid = core.CheckPasswordHash(password, userRecord.Password)
	} else {
		// Dummy hash to simulate work
		core.CheckPasswordHash(password, dummyBcryptHash())
		valid = false
	}

	if !valid {
		return nil, false
	}
	core.UpgradePasswordHash(username, password, userRecord.Password)
	return &userRecord, true
}

func (h *AuthHandler) handleAuthFailure(c *echo.Context, username string) error {
	clientIP := c.RealIP()
	h.logLoginFailed(username, clientIP)
	core.LoginFailedTotal.Inc()

	// The per-account failure was already counted by checkUserThrottling.

	// 4. Track FAILED attempts from IP across different users
	if !h.checkIPFailureLimit(clientIP) {
		slog.Warn("Global IP failure rate limit exceeded", "ip", clientIP)
		return h.loginPage(c, http.StatusTooManyRequests, map[string]interface{}{"error": "Too many failed attempts from your network. Please try again later.", "retryAfter": h.Cfg.RateLimitLoginFailIPDecay, "csrf": c.Get("csrf"), "rd": getRD(c)})
	}

	return h.loginPage(c, http.StatusOK, map[string]interface{}{"error": "Invalid credentials", "errorField": "password", "attemptsLeft": h.attemptsLeftHint(c), "csrf": c.Get("csrf"), "rd": getRD(c)})
}

// logLoginFailed audits a failed password login. The submitted username is
// attacker-controlled, so it is only used as the audit owner (which creates a
// per-user audit list) when it names an existing account; otherwise the entry
// goes to the global log only, without the typed value: people type passwords
// into the username field, and the audit log is kept for a long time.
func (h *AuthHandler) logLoginFailed(username, clientIP string) {
	if core.ValidateUsername(username) != nil {
		core.LogAudit("LOGIN_FAILED", "", clientIP, map[string]interface{}{"attempted_username": "(invalid)"})
		return
	}
	if exists, err := core.UserExists(username); err != nil || !exists {
		core.LogAudit("LOGIN_FAILED", "", clientIP, map[string]interface{}{"attempted_username": "(unknown)"})
		return
	}
	core.LogAudit("LOGIN_FAILED", username, clientIP, nil)
}

func (h *AuthHandler) initiate2FASession(c *echo.Context, username, authGen string) error {
	tempToken := h.issueTempToken(username, authGen)
	if tempToken == "" {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Failed to create login challenge")
	}
	encrypted, err := core.EncryptToken(tempToken, h.Cfg.ServerSecret)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to create login challenge")
	}
	cookie := &http.Cookie{
		Name:     "rauth_2fa_pending",
		Value:    encrypted,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(5 * time.Minute),
	}
	c.SetCookie(cookie)
	return h.loginPage(c, http.StatusOK, map[string]interface{}{
		"display2fa": true,
		"username":   username,
		"csrf":       c.Get("csrf"),
		"rd":         getRD(c),
	})
}

func (h *AuthHandler) initiate2FASetupSession(c *echo.Context, username, authGen string) error {
	setupToken := h.issueSetupToken(username, authGen)
	if setupToken == "" {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Failed to create login challenge")
	}
	encrypted, err := core.EncryptToken(setupToken, h.Cfg.ServerSecret)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to create login challenge")
	}
	c.SetCookie(&http.Cookie{
		Name:     "rauth_setup_pending",
		Value:    encrypted,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(core.EnrollmentTTL),
	})

	redirectURL := "/rauthsetup2fa"
	if rd := getRD(c); rd != "" {
		redirectURL += "?rd=" + url.QueryEscape(rd)
	}
	return c.Redirect(http.StatusFound, redirectURL)
}

func (h *AuthHandler) checkLoginIPRateLimits(c *echo.Context, clientIP, template string, extraContext map[string]interface{}) error {
	render := func(ctx map[string]interface{}) error {
		if template == "login.html" {
			return h.loginPage(c, http.StatusTooManyRequests, ctx)
		}
		return c.Render(http.StatusTooManyRequests, template, ctx)
	}
	ipBucket := core.RateLimitIP(clientIP)
	if core.IsRateLimitExceeded("login_access:"+ipBucket, h.Cfg.RateLimitLoginAccessMax) {
		ctx := map[string]interface{}{"error": "Too many requests. Please wait a minute.", "retryAfter": h.Cfg.RateLimitLoginAccessDecay, "csrf": c.Get("csrf"), "rd": getRD(c)}
		for k, v := range extraContext {
			ctx[k] = v
		}
		return render(ctx)
	}
	if !core.CheckRateLimit("login_access:"+ipBucket, h.Cfg.RateLimitLoginAccessMax, h.Cfg.RateLimitLoginAccessDecay) {
		ctx := map[string]interface{}{"error": "Too many requests. Please wait a minute.", "retryAfter": h.Cfg.RateLimitLoginAccessDecay, "csrf": c.Get("csrf"), "rd": getRD(c)}
		for k, v := range extraContext {
			ctx[k] = v
		}
		return render(ctx)
	}
	if !core.CheckRateLimit("login_post_ip:"+ipBucket, h.Cfg.RateLimitLoginMax, h.Cfg.RateLimitLoginDecay) {
		ctx := map[string]interface{}{"error": fmt.Sprintf("Too many attempts from this IP (%s). Please try again later.", clientIP), "retryAfter": h.Cfg.RateLimitLoginDecay, "csrf": c.Get("csrf"), "rd": getRD(c)}
		for k, v := range extraContext {
			ctx[k] = v
		}
		return render(ctx)
	}
	return nil
}

// validatePendingToken resolves a pending 2FA/setup cookie to its username,
// token and the auth generation the first factor was checked under.
func (h *AuthHandler) validatePendingToken(c *echo.Context, cookieName string, kind core.AuthArtifactKind) (string, string, string, error) {
	cookie, err := c.Cookie(cookieName)
	if err != nil {
		return "", "", "", err
	}
	token, err := core.DecryptToken(cookie.Value, h.Cfg.ServerSecret)
	if err != nil {
		return "", "", "", err
	}
	valueBytes, err := core.GetAuthArtifact(kind, token)
	value := string(valueBytes)
	if err != nil {
		return "", "", "", err
	}
	// A pending token issued before the user's last credential change (password
	// change, 2FA reset, deletion) is dead even if its TTL has not run out.
	username, gen, current := core.ResolvePendingToken(value)
	if !current {
		_ = core.DeleteAuthArtifact(kind, token)
		_ = core.DeleteAuthArtifact(core.EnrollmentSecret, token)
		return "", "", "", errStalePendingToken
	}
	return username, token, gen, nil
}

var errStalePendingToken = errors.New("pending token predates a credential change")

func (h *AuthHandler) handle2FASuccess(c *echo.Context, username, clientIP, pendingToken, authGen string, usedRecovery bool, userRecord *core.User) error {
	data, err := core.TakeAuthArtifact(core.PendingSecondFactor, pendingToken)
	if err != nil || !core.PendingArtifactMatches(data, username, authGen) {
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}
	c.SetCookie(&http.Cookie{
		Name:     "rauth_2fa_pending",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	// Only a session that was actually issued (country checks passed) counts
	// as a success and may remember the device.
	redirect, err := h.issueSession(c, username, authGen, core.AuthMethodPassword)
	if err != nil {
		return err
	}
	core.ResetRateLimit(loginFailUserKey(username, clientIP))
	core.ResetRateLimit("2fa_fail_user:" + username)
	core.SecondFactorTotal.WithLabelValues("success").Inc()

	if c.FormValue("remember_device") == "1" {
		h.rememberDevice(c, username, authGen, clientIP)
	}

	if usedRecovery {
		core.RecoveryCodeUsedTotal.Inc()
		remaining := core.CountRecoveryCodes(username)
		core.LogAudit("2FA_RECOVERY_CODE_USED", username, clientIP, map[string]interface{}{"remaining": remaining})
		if userRecord.Email != "" {
			device := core.FormatDevice(c.Request().UserAgent(),
				c.Request().Header.Get("Sec-CH-UA-Platform"),
				c.Request().Header.Get("Sec-CH-UA-Mobile"),
				c.Request().Header.Get("Sec-CH-UA-Model"))
			go core.Send2FAModifiedNotification(core.TwoFactorNotificationOptions{Email: userRecord.Email, Username: username, Action: fmt.Sprintf("Recovery code used (%d remaining)", remaining), IP: clientIP, Device: device})
		}
	}

	return c.Redirect(http.StatusFound, redirect)
}

// reserve2FAAttempt atomically counts a second-factor attempt against the
// user's budget before the code is checked, so concurrent guesses cannot
// overshoot it (a check-then-increment window could). Success resets it.
func (h *AuthHandler) reserve2FAAttempt(username string) (bool, error) {
	exceeded, _, err := core.ReserveRateLimitAttempt("2fa_fail_user:"+username, h.Cfg.RateLimitLoginFailUserMax, h.Cfg.RateLimitLoginFailUserDecay)
	if err != nil {
		return false, rateLimitUnavailable()
	}
	return !exceeded, nil
}

func (h *AuthHandler) handle2FAFailure(c *echo.Context, username, clientIP, message string) error {
	core.SecondFactorTotal.WithLabelValues("failed").Inc()
	core.LogAudit("2FA_FAILED", username, clientIP, nil)

	if !h.checkIPFailureLimit(clientIP) {
		return h.loginPage(c, http.StatusTooManyRequests, map[string]interface{}{"error": "Too many failed attempts. Please try again later.", "retryAfter": h.Cfg.RateLimitLoginFailIPDecay, "csrf": c.Get("csrf"), "display2fa": true, "username": username, "rd": getRD(c)})
	}

	return h.loginPage(c, http.StatusOK, map[string]interface{}{
		"display2fa": true,
		"username":   username,
		"error":      message,
		"csrf":       c.Get("csrf"),
		"rd":         getRD(c),
	})
}

func (h *AuthHandler) Verify2FA(c *echo.Context) error {
	clientIP := c.RealIP()
	if err := h.checkLoginIPRateLimits(c, clientIP, "login.html", map[string]interface{}{"display2fa": true}); err != nil {
		return err
	}

	// Authenticator apps often show "123 456"; recovery codes ignore spaces too.
	code := strings.Join(strings.Fields(c.FormValue("totp_code")), "")
	username, pendingToken, authGen, err := h.validatePendingToken(c, "rauth_2fa_pending", core.PendingSecondFactor)
	if err != nil {
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	userRecord, err := core.GetUser(username)
	if err != nil && !errors.Is(err, core.ErrUserNotFound) {
		return userLookupError(err, http.StatusUnauthorized, "User not found")
	}
	if userRecord.TwoFactor == "" {
		_ = core.DeleteAuthArtifact(core.PendingSecondFactor, pendingToken)
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	if ok, err := h.reserve2FAAttempt(username); err != nil {
		return err
	} else if !ok {
		return h.loginPage(c, http.StatusTooManyRequests, map[string]interface{}{"error": "Too many failed attempts. Please try again later.", "retryAfter": h.Cfg.RateLimitLoginFailUserDecay, "csrf": c.Get("csrf"), "display2fa": true, "username": username, "rd": getRD(c)})
	}

	// An unreadable stored secret disables TOTP validation (fail closed) but
	// still lets the independent recovery-code check below run.
	secret := core.Decrypt2FASecret(userRecord.TwoFactor, h.Cfg.ServerSecret, username)
	totpOK := secret != "" && totp.Validate(code, secret)
	if totpOK && core.TOTPCodeReused(username, code) {
		core.LogAudit("2FA_REPLAY_BLOCKED", username, clientIP, nil)
		core.SecondFactorTotal.WithLabelValues("failed").Inc()
		h.checkIPFailureLimit(clientIP)
		return h.loginPage(c, http.StatusUnauthorized, map[string]interface{}{
			"display2fa": true,
			"username":   username,
			"error":      "That code was already used. Wait for the next one.",
			"csrf":       c.Get("csrf"),
			"rd":         getRD(c),
		})
	}

	usedRecovery := false
	if !totpOK {
		usedRecovery = core.ConsumeRecoveryCode(username, code)
	}

	if totpOK || usedRecovery {
		return h.handle2FASuccess(c, username, clientIP, pendingToken, authGen, usedRecovery, &userRecord)
	}

	if secret != "" && totpRecentlyValid(code, secret) {
		return h.handle2FAFailure(c, username, clientIP, "That code has expired. Enter the one your app shows now.")
	}

	return h.handle2FAFailure(c, username, clientIP, "Invalid 2FA code")
}

func (h *AuthHandler) Setup2FA(c *echo.Context) error {
	username, setupToken, authGen, err := h.validatePendingToken(c, "rauth_setup_pending", core.PendingEnrollment)
	if err != nil {
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	// Generate a new 2FA key
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      totpIssuer(h.Cfg),
		AccountName: username,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		slog.Error("Failed to generate 2FA key", "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Internal Server Error")
	}

	secret, err := core.EnrollmentSecretValue(setupToken, username, authGen, key.Secret())
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Failed to store enrollment challenge")
	}

	return h.setupPage(c, http.StatusOK, username, secret, map[string]interface{}{})
}

func (h *AuthHandler) CompleteSetup2FA(c *echo.Context) error {
	clientIP := c.RealIP()
	if err := h.checkLoginIPRateLimits(c, clientIP, "setup_2fa.html", map[string]interface{}{}); err != nil {
		return err
	}

	username, setupToken, authGen, err := h.validatePendingToken(c, "rauth_setup_pending", core.PendingEnrollment)
	if err != nil {
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	secretBytes, err := core.GetAuthArtifact(core.EnrollmentSecret, setupToken)
	secret := string(secretBytes)
	if err != nil {
		return c.Redirect(http.StatusFound, "/rauthsetup2fa")
	}

	// Enrollment eligibility was decided when the setup token was issued; re-check
	// it now. The account must still exist and still have no second factor, so a
	// stale setup token can never replace a TOTP enrolled in the meantime or
	// write into a deleted (or recreated) account.
	userRecord, err := core.GetUser(username)
	if err != nil && !errors.Is(err, core.ErrUserNotFound) {
		return userLookupError(err, http.StatusUnauthorized, "User not found")
	}
	passkey := false
	if err == nil {
		if passkey, err = core.HasPasskey(username); err != nil {
			return userLookupError(err, http.StatusUnauthorized, "User not found")
		}
	}
	if err != nil || userRecord.TwoFactor != "" || passkey {
		_ = core.DeleteAuthArtifact(core.PendingEnrollment, setupToken)
		_ = core.DeleteAuthArtifact(core.EnrollmentSecret, setupToken)
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	if ok, err := h.reserve2FAAttempt(username); err != nil {
		return err
	} else if !ok {
		return h.setupPage(c, http.StatusTooManyRequests, username, secret, map[string]interface{}{"error": "Too many failed attempts. Please try again later."})
	}

	code := strings.Join(strings.Fields(c.FormValue("totp_code")), "")
	// Verify the code against the temporary secret, and burn it so the
	// enrollment code cannot be replayed on /verify-2fa within its window.
	if totp.Validate(code, secret) && !core.TOTPCodeReused(username, code) {
		// Save to user profile (encrypted)
		encryptedSecret, err := core.Encrypt2FASecret(secret, h.Cfg.ServerSecret, username)
		if err != nil {
			slog.Error("Failed to encrypt 2FA secret", "error", err)
			return echo.NewHTTPError(http.StatusInternalServerError, "Internal Server Error")
		}
		stored, err := core.CompleteSecondFactorEnrollment(setupToken, username, authGen, encryptedSecret)
		if err != nil {
			slog.Error("Failed to save 2FA secret", "error", err)
			return echo.NewHTTPError(http.StatusInternalServerError, "Database Error")
		}
		if !stored {
			// Lost a race with another enrollment, the account vanished, or a
			// credential reset revoked this enrollment while it ran.
			_ = core.DeleteAuthArtifact(core.PendingEnrollment, setupToken)
			_ = core.DeleteAuthArtifact(core.EnrollmentSecret, setupToken)
			return c.Redirect(http.StatusFound, "/rauthlogin")
		}

		// Cleanup
		_ = core.DeleteAuthArtifact(core.PendingEnrollment, setupToken)
		_ = core.DeleteAuthArtifact(core.EnrollmentSecret, setupToken)
		c.SetCookie(&http.Cookie{
			Name:     "rauth_setup_pending",
			MaxAge:   -1,
			Expires:  time.Unix(0, 0),
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		})

		// Send notification email
		if userRecord.Email != "" {
			device := core.FormatDevice(c.Request().UserAgent(),
				c.Request().Header.Get("Sec-CH-UA-Platform"),
				c.Request().Header.Get("Sec-CH-UA-Mobile"),
				c.Request().Header.Get("Sec-CH-UA-Model"))
			go core.Send2FAModifiedNotification(core.TwoFactorNotificationOptions{Email: userRecord.Email, Username: username, Action: "Enabled", IP: clientIP, Device: device})
		}

		core.ResetRateLimit(loginFailUserKey(username, clientIP))
		core.ResetRateLimit("2fa_fail_user:" + username)
		core.LogAudit("2FA_SETUP_SUCCESS", username, clientIP, nil)
		return h.issueToken(c, username, authGen)
	}

	// The failed attempt was already counted by reserve2FAAttempt.
	if !h.checkIPFailureLimit(clientIP) {
		return h.setupPage(c, http.StatusTooManyRequests, username, secret, map[string]interface{}{"error": "Too many failed attempts. Please try again later."})
	}

	return h.setupPage(c, http.StatusOK, username, secret, map[string]interface{}{"error": "Invalid code. Please try again."})
}

func (h *AuthHandler) issueTempToken(username, authGen string) string {
	b := make([]byte, pendingTokenBytes)
	if _, err := rand.Read(b); err != nil {
		slog.Error("Failed to generate random temp token", "error", err)
		return ""
	}
	token := hex.EncodeToString(b)
	if err := core.StoreAuthArtifact(core.PendingSecondFactor, token, []byte(core.PendingTokenValue(username, authGen)), username, authGen, 5*time.Minute); err != nil {
		slog.Error("Failed to store login challenge", "error", err)
		return ""
	}
	return token
}

func (h *AuthHandler) issueSetupToken(username, authGen string) string {
	b := make([]byte, pendingTokenBytes)
	if _, err := rand.Read(b); err != nil {
		slog.Error("Failed to generate random setup token", "error", err)
		return ""
	}
	token := hex.EncodeToString(b)
	if err := core.StoreAuthArtifact(core.PendingEnrollment, token, []byte(core.PendingTokenValue(username, authGen)), username, authGen, core.EnrollmentTTL); err != nil {
		slog.Error("Failed to store login challenge", "error", err)
		return ""
	}
	return token
}

// issueToken creates the authenticated session at the end of a login. authGen
// is the generation the login's first factor was checked under; it is stamped
// as is, so a revocation during the login leaves the session invalid.
// issueSession creates the session and its cookie and returns the validated
// post-login redirect target.
func (h *AuthHandler) issueSession(c *echo.Context, username, authGen, authMethod string) (string, error) {
	tokenBytes := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(tokenBytes); err != nil {
		slog.Error("Failed to generate random token", "error", err)
		return "", echo.NewHTTPError(http.StatusInternalServerError, "Internal Server Error")
	}
	token := hex.EncodeToString(tokenBytes)

	encrypted, err := core.EncryptToken(token, h.Cfg.ServerSecret)
	if err != nil {
		slog.Error("Token encryption failed", "error", err)
		return "", echo.NewHTTPError(http.StatusInternalServerError, "Internal Server Error")
	}
	clientIP := c.RealIP()
	country := core.CountryCodeForContext(c.Request().Context(), clientIP)

	if !h.Cfg.IsCountryAllowed(country) {
		slog.Warn("Login attempt from blocked country", "country", country, "ip", clientIP, "user", username)
		core.LogAudit("BLOCKED_COUNTRY_LOGIN_ATTEMPT", username, clientIP, map[string]interface{}{"country": country})
		return "", echo.NewHTTPError(http.StatusForbidden, "Access from your location is restricted")
	}

	// Fetch the user up-front so groups/admin status are stamped into the
	// session token. The forward-auth (/rauthvalidate) and AuthMiddleware then
	// forward X-RAuth-Groups / X-RAuth-Admin without an extra Redis lookup.
	userRecord, err := core.GetUser(username)
	if err != nil {
		// Don't issue a session with empty groups/is_admin on a transient read
		// failure: that would silently downgrade the user's authorization. The
		// caller has already authenticated, so fail closed.
		slog.Error("Failed to load user record at token issue", "user", username, "error", err)
		return "", echo.NewHTTPError(http.StatusInternalServerError, "Internal Server Error")
	}

	validity := time.Duration(h.Cfg.TokenValidityMinutes) * time.Minute
	err = core.StoreSession(token, username, clientIP, map[string]interface{}{
		"status":         "valid",
		"ip":             clientIP,
		"username":       username,
		"country":        country,
		"groups":         userRecord.Groups,
		"is_admin":       userRecord.IsAdmin,
		"auth_gen":       authGen,
		"auth_method":    authMethod,
		"user_agent":     c.Request().UserAgent(),
		"ua_ch_platform": c.Request().Header.Get("Sec-CH-UA-Platform"),
		"ua_ch_mobile":   c.Request().Header.Get("Sec-CH-UA-Mobile"),
		"ua_ch_model":    c.Request().Header.Get("Sec-CH-UA-Model"),
		"created_at":     time.Now().Unix(),
	}, validity)
	if err != nil {
		slog.Error("Failed to store token in Redis", "error", err)
		return "", echo.NewHTTPError(http.StatusInternalServerError, "Internal Server Error")
	}

	// Send Login Notification Email (Asynchronous)
	device := core.FormatDevice(c.Request().UserAgent(),
		c.Request().Header.Get("Sec-CH-UA-Platform"),
		c.Request().Header.Get("Sec-CH-UA-Mobile"),
		c.Request().Header.Get("Sec-CH-UA-Model"))
	if userRecord.Email != "" && userRecord.LoginNotify {
		go core.SendLoginNotification(userRecord.Email, username, clientIP, country, device)
	}

	h.setSessionCookie(c, encrypted, validity)

	action := "LOGIN_SUCCESS"
	if authMethod == core.AuthMethodPasskey {
		action = "LOGIN_SUCCESS_PASSKEY"
	}
	core.LogAudit(action, username, clientIP, map[string]interface{}{"country": country, "device": device})
	core.LoginSuccessTotal.Inc()

	// Reset the per-user penalty on success. IP-scoped counters are not reset
	// so a successful login cannot be used to clear an IP's failure budget.
	core.ResetRateLimit(loginFailUserKey(username, clientIP))

	redirect := core.ValidateRedirectURL(getRD(c), "/rauthprofile", username, h.Cfg)
	return redirect, nil
}

func (h *AuthHandler) issueToken(c *echo.Context, username, authGen string) error {
	redirect, err := h.issueSession(c, username, authGen, core.AuthMethodPassword)
	if err != nil {
		return err
	}
	return c.Redirect(http.StatusFound, redirect)
}

const (
	policyPasskeyKey     = "policy_passkey"
	policyPasskeyEnforce = "enforce"
	policyPasskeyDryRun  = "dry_run"
)

// setWouldDeny records what a dry-run rule would have denied. The request
// event keeps its real action; the reason carries the would-deny marker.
func setWouldDeny(c *echo.Context, reason string) {
	if existing, _ := c.Get("policy_reason").(string); existing == "" {
		c.Set("policy_reason", "would_deny_"+reason)
	}
}

func denyRequestPolicy(c *echo.Context, reason string) error {
	c.Set("policy_reason", reason)
	for _, name := range []string{"X-RAuth-User", "X-RAuth-Groups", "X-RAuth-Anonymous"} {
		c.Response().Header().Set(name, "")
	}
	c.Response().Header().Set("X-RAuth-Admin", "0")
	return c.NoContent(http.StatusForbidden)
}

// totpRecentlyValid reports whether code was valid within the last two
// minutes, to tell a stale code apart from a wrong one. It never grants access.
func totpRecentlyValid(code, secret string) bool {
	for back := 2; back <= 4; back++ {
		ok, err := totp.ValidateCustom(code, secret, time.Now().Add(-time.Duration(back)*30*time.Second), totp.ValidateOpts{
			Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1,
		})
		if err == nil && ok {
			return true
		}
	}
	return false
}
