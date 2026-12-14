package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"

	"github.com/labstack/echo/v5"

	"rauth/internal/core"
)

// requestIDMiddleware tags every request with a fresh ID. Client-supplied IDs
// are ignored so a caller cannot forge or collide entries in the logs.
func requestIDMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var b [8]byte
		_, _ = rand.Read(b[:])
		id := hex.EncodeToString(b[:])
		c.Set("request_id", id)
		c.Response().Header().Set("X-Request-ID", id)
		return next(c)
	}
}

func requestID(c *echo.Context) string {
	id, _ := c.Get("request_id").(string)
	return id
}

// addErrorContext adds the plain-language detail, ways forward and request ID
// to the HTML error page. Untrusted input never reaches it unvalidated.
func addErrorContext(c *echo.Context, cfg *core.Config, code int, data map[string]interface{}) {
	data["RequestID"] = requestID(c)
	if cfg == nil {
		return
	}
	req := c.Request()
	// The forwarded host is only trustworthy from a trusted proxy peer.
	host := ""
	if cfg.IsTrustedProxyPeer(req.RemoteAddr) {
		header := cfg.AuthBypassHostHeader
		if header == "" {
			header = "X-Forwarded-Host"
		}
		host = core.NormalizeRequestHost(req.Header.Get(header))
	}
	switch code {
	case http.StatusForbidden:
		if host != "" {
			data["Detail"] = "Your account is signed in but is not allowed to open " + host + "."
		} else {
			data["Detail"] = "Your account is signed in but is not allowed to open this page."
		}
	case http.StatusNotFound:
		data["Detail"] = "Check the address, or go back to where you came from."
	}
	if rd := c.QueryParam("rd"); rd != "" {
		if back := core.ValidateRedirectURL(rd, "", "", cfg); back != "" {
			data["Back"] = back
		}
	}
	if code == http.StatusForbidden {
		data["SwitchAccount"] = true
		if csrf, ok := c.Get("csrf").(string); ok && csrf != "" {
			data["csrf"] = csrf
		}
	}
}
