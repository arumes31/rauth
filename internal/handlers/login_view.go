package handlers

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html/template"
	"image/png"
	"log/slog"
	"net/http"
	"net/url"
	"rauth/internal/core"
	"strings"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/pquerna/otp"
)

// loginPage renders login.html with the fields every variant needs: CSRF
// token, return URL, the validated target host and the page language.
func (h *AuthHandler) loginPage(c *echo.Context, status int, data map[string]interface{}) error {
	rd := getRD(c)
	data["csrf"] = c.Get("csrf")
	data["rd"] = rd
	if host := loginTargetHost(rd, h.Cfg); host != "" {
		data["rdHost"] = host
	}
	data["lang"] = pageLang(c)
	// Invitation redemption lands here; confirm the new account.
	if c.Request().Method == http.MethodGet && c.QueryParam("success") == "account_created" {
		data["accountCreated"] = true
	}
	if h.Cfg.LoginPowDifficulty > 0 && data["display2fa"] != true {
		data["pow"] = core.NewPowChallenge(h.Cfg.ServerSecret, h.powDifficulty(c.RealIP()), time.Now())
	}
	return c.Render(status, "login.html", data)
}

// powDifficulty raises the base difficulty by one bit for every two failed
// sign-ins from the client's network, up to two extra bits (4x the work), so
// a shared NAT with a few typos stays usable on phones.
func (h *AuthHandler) powDifficulty(clientIP string) int {
	fails := core.RateLimitCount("login_fail_ip:" + core.RateLimitIP(clientIP))
	if fails < 0 {
		fails = 12 // unreadable counter: assume the worst
	}
	return h.Cfg.LoginPowDifficulty + min(fails/2, 2)
}

// checkLoginPow verifies the proof of work posted with a password sign-in and
// marks its challenge as used. It returns false when the sign-in must stop.
func (h *AuthHandler) checkLoginPow(c *echo.Context) bool {
	if h.Cfg.LoginPowDifficulty <= 0 {
		return true
	}
	nonce, difficulty, err := core.VerifyPow(h.Cfg.ServerSecret, c.FormValue("pow_challenge"), c.FormValue("pow_solution"), time.Now())
	// An easy challenge fetched earlier must not dodge the current difficulty.
	if err == nil && difficulty < h.powDifficulty(c.RealIP()) {
		err = errors.New("challenge easier than current difficulty")
	}
	if err != nil {
		slog.Warn("Login proof of work rejected", "ip", c.RealIP(), "error", err)
		return false
	}
	if !core.CheckRateLimit("pow_used:"+nonce, 1, int(core.PowTTL.Seconds())+60) {
		slog.Warn("Login proof of work replayed", "ip", c.RealIP())
		return false
	}
	return true
}

// loginTargetHost returns the host a login will return to, but only when the
// redirect would actually be followed (same check as ValidateRedirectURL), so
// the page never names a host it is not going to send the visitor to.
func loginTargetHost(rd string, cfg *core.Config) string {
	rd = strings.TrimSpace(rd)
	if rd == "" || core.ValidateRedirectURL(rd, "", "", cfg) != rd {
		return ""
	}
	u, err := url.Parse(rd)
	if err != nil || !u.IsAbs() {
		return ""
	}
	return u.Hostname()
}

// pageLang picks the sign-in page language: the rauth_lang cookie set by the
// footer switch, else the first supported Accept-Language entry, else English.
func pageLang(c *echo.Context) string {
	if ck, err := c.Cookie("rauth_lang"); err == nil && supportedLang(ck.Value) {
		return ck.Value
	}
	for _, part := range strings.Split(c.Request().Header.Get("Accept-Language"), ",") {
		tag, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		base, _, _ := strings.Cut(strings.ToLower(tag), "-")
		if supportedLang(base) {
			return base
		}
	}
	return "en"
}

func supportedLang(l string) bool { return l == "en" || l == "de" }

// attemptsLeftHint is the number of password tries left before the
// per-account lockout, shown only when two or fewer remain. The counter is
// reserved for unknown usernames too, so the hint does not reveal whether an
// account exists.
func (h *AuthHandler) attemptsLeftHint(c *echo.Context) int {
	used, _ := c.Get("loginAttempt").(int)
	left := h.Cfg.RateLimitLoginFailUserMax - used
	if used == 0 || left > 2 || left < 0 {
		return -1
	}
	return left
}

// setupPage renders setup_2fa.html. With a secret it adds the key in groups
// of four and a QR code of the otpauth URI, drawn locally as a PNG data URI
// (no external QR service sees the secret).
func (h *AuthHandler) setupPage(c *echo.Context, status int, username, secret string, data map[string]interface{}) error {
	data["csrf"] = c.Get("csrf")
	data["rd"] = getRD(c)
	if secret != "" {
		data["secret"] = secret
		data["secretGroups"] = groupKey(secret)
		data["issuer"] = totpIssuer(h.Cfg)
		if qr := totpQR(totpIssuer(h.Cfg), username, secret); qr != "" {
			data["qr"] = template.URL(qr) // #nosec G203 -- base64 PNG built here, never user input
		}
	}
	return c.Render(status, "setup_2fa.html", data)
}

// totpIssuer names the RAuth instance in authenticator apps, e.g.
// "RAuth (auth.example.net)", so entries from several installs stay apart.
func totpIssuer(cfg *core.Config) string {
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
		return "RAuth (" + u.Hostname() + ")"
	}
	return "RAuth"
}

func groupKey(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func totpQR(issuer, username, secret string) string {
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("period", "30")
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + username, RawQuery: v.Encode()}
	key, err := otp.NewKeyFromURL(u.String())
	if err != nil {
		return ""
	}
	img, err := key.Image(220, 220)
	if err != nil {
		return ""
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
}

// rememberDevice stores a trusted-device token for this browser after a full
// sign-in. Failure only means the next sign-in asks for the code again.
func (h *AuthHandler) rememberDevice(c *echo.Context, username, authGen, clientIP string) {
	label := core.FormatDevice(c.Request().UserAgent(),
		c.Request().Header.Get("Sec-CH-UA-Platform"),
		c.Request().Header.Get("Sec-CH-UA-Mobile"),
		c.Request().Header.Get("Sec-CH-UA-Model"))
	token, err := core.CreateTrustedDevice(username, authGen, label, clientIP)
	if err != nil {
		slog.Error("Failed to remember device", "user", username, "error", err)
		return
	}
	c.SetCookie(&http.Cookie{
		Name:     core.TrustedDeviceCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(core.TrustedDeviceTTL.Seconds()),
	})
	core.LogAudit("TRUSTED_DEVICE_ADDED", username, clientIP, map[string]interface{}{"device": label})
}
