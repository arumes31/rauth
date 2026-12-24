package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"rauth/internal/core"
	"time"

	"strings"

	"github.com/labstack/echo/v5"
)

type InviteHandler struct {
	Cfg *core.Config
}

func (h *InviteHandler) Create(c *echo.Context) error {
	email := strings.TrimSpace(c.FormValue("email"))
	if err := core.ValidateEmail(email); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	// An invitation becomes an account; see AdminHandler.requireAdminStepUp.
	if herr := verifyStepUp(h.Cfg, c.Get("username").(string), c.RealIP(), c.FormValue("otp_code"), c.FormValue("current_password")); herr != nil {
		return herr
	}

	// Generate token
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to generate invitation token")
	}
	token := hex.EncodeToString(b)

	// Store token with email (24h expiry)
	if err := core.StoreAuthArtifact(core.Invitation, token, []byte(email), "", "", 24*time.Hour); err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "Failed to create invitation")
	}

	inviteURL := strings.TrimRight(h.Cfg.PublicURL, "/") + "/rauthredeem?token=" + token
	// The token is a credential; the audit entry records only who was invited.
	core.LogAudit("ADMIN_CREATE_INVITE", c.Get("username").(string), c.RealIP(), map[string]interface{}{"email": email})

	// The token/URL is returned to the (admin-only) caller to share manually;
	// delivery is intentionally out of band rather than emailed by this endpoint.
	return c.JSON(http.StatusOK, map[string]string{
		"token": token,
		"url":   inviteURL,
	})
}

func (h *InviteHandler) RedeemPage(c *echo.Context) error {
	token := c.QueryParam("token")
	if token == "" {
		return c.Redirect(http.StatusFound, "/rauthlogin")
	}

	emailBytes, err := core.GetAuthArtifact(core.Invitation, token)
	email := string(emailBytes)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, "Invalid or expired invitation")
	}

	return c.Render(http.StatusOK, "redeem.html", map[string]interface{}{
		"token": token,
		"email": email,
		"csrf":  c.Get("csrf"),
	})
}

func (h *InviteHandler) Redeem(c *echo.Context) error {
	clientIP := c.RealIP()
	if core.IsRateLimitExceeded("reg_ip:"+core.RateLimitIP(clientIP), h.Cfg.RateLimitRegistrationMax) {
		return echo.NewHTTPError(http.StatusTooManyRequests, fmt.Sprintf("Too many registration attempts from this IP (%s)", clientIP))
	}
	if !core.CheckRateLimit("reg_ip:"+core.RateLimitIP(clientIP), h.Cfg.RateLimitRegistrationMax, h.Cfg.RateLimitRegistrationDecay) {
		return echo.NewHTTPError(http.StatusTooManyRequests, fmt.Sprintf("Too many registration attempts from this IP (%s)", clientIP))
	}

	token := c.FormValue("token")
	username := strings.TrimSpace(c.FormValue("username"))
	password := c.FormValue("password")

	emailBytes, err := core.GetAuthArtifact(core.Invitation, token)
	email := string(emailBytes)
	if err != nil {
		return echo.NewHTTPError(http.StatusNotFound, "Invalid or expired invitation")
	}

	if err := core.ValidateUsername(username); err != nil {
		return h.renderRedeemError(c, http.StatusBadRequest, token, email, err.Error())
	}
	if err := core.ValidatePassword(password, h.Cfg); err != nil {
		return h.renderRedeemError(c, http.StatusBadRequest, token, email, err.Error())
	}

	err = core.RedeemInvitation(token, username, password)
	if err != nil {
		if errors.Is(err, core.ErrUserExists) {
			return h.renderRedeemError(c, http.StatusConflict, token, email, "Username already taken")
		}
		if errors.Is(err, core.ErrAuthArtifactMissing) {
			return echo.NewHTTPError(http.StatusNotFound, "Invalid or expired invitation")
		}
		return h.renderRedeemError(c, http.StatusInternalServerError, token, email, "Failed to create account. Please try again.")
	}

	core.LogAudit("USER_INVITE_REDEEMED", username, c.RealIP(), map[string]interface{}{"email": email})

	return c.Redirect(http.StatusFound, "/rauthlogin?success=account_created")
}

// renderRedeemError re-renders the redemption form with an error message. The
// form is a plain HTML POST, so a JSON body here would replace the page with
// raw JSON and strand the user.
func (h *InviteHandler) renderRedeemError(c *echo.Context, status int, token, email, msg string) error {
	return c.Render(status, "redeem.html", map[string]interface{}{
		"token": token,
		"email": email,
		"error": msg,
		"csrf":  c.Get("csrf"),
	})
}
