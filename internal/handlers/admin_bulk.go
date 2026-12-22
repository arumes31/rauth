package handlers

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"rauth/internal/core"
	"strings"

	"github.com/labstack/echo/v5"
)

// maxBulkUsers bounds one bulk request; the directory lists every user, so
// this only stops oversized forms.
const maxBulkUsers = 500

// bulkTargets de-duplicates the selected usernames and drops invalid names,
// the acting admin and accounts guardRootAdmin protects.
func (h *AdminHandler) bulkTargets(names []string, admin string) (targets []string, skipped int) {
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		if core.ValidateUsername(n) != nil || n == admin || h.guardRootAdmin(n, admin) != nil {
			skipped++
			continue
		}
		targets = append(targets, n)
	}
	return targets, skipped
}

// BulkUsers revokes the sessions of, or resets the second factors of, several
// users after one step-up. Disabling accounts is not offered: rauth has no
// disabled-user state.
func (h *AdminHandler) BulkUsers(c *echo.Context) error {
	if err := c.Request().ParseForm(); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "Invalid form")
	}
	action := c.Request().PostForm.Get("action")
	if action != "revoke_sessions" && action != "reset_2fa" {
		return echo.NewHTTPError(http.StatusBadRequest, "Unknown bulk action")
	}
	names := c.Request().PostForm["username"]
	if len(names) == 0 || len(names) > maxBulkUsers {
		return echo.NewHTTPError(http.StatusBadRequest, "Select between 1 and 500 users")
	}
	admin := c.Get("username").(string)
	targets, skipped := h.bulkTargets(names, admin)
	if len(targets) == 0 {
		return echo.NewHTTPError(http.StatusBadRequest, "None of the selected users can be changed")
	}
	if herr := h.requireAdminStepUp(c); herr != nil {
		return herr
	}

	done, failed := 0, 0
	for _, target := range targets {
		if _, err := core.GetUser(target); errors.Is(err, core.ErrUserNotFound) {
			skipped++
			continue
		} else if err != nil {
			slog.Error("Bulk user lookup failed", "action", action, "user", target, "error", err)
			failed++
			continue
		}
		var err error
		auditAction := "ADMIN_BULK_REVOKE_SESSIONS"
		if action == "reset_2fa" {
			auditAction = "ADMIN_BULK_RESET_2FA"
			_, err = core.ResetSecondFactors(target)
		} else {
			_, err = core.RevokeAuth(target, nil)
		}
		if err != nil {
			slog.Error("Bulk user action failed", "action", action, "user", target, "error", err)
			failed++
			continue
		}
		done++
		sweepUserSessions(target)
		core.LogAudit(auditAction, admin, c.RealIP(), map[string]interface{}{"target": target})
	}
	key := "bulk_done"
	if failed > 0 {
		key = "bulk_partial"
	}
	return c.Redirect(http.StatusFound, fmt.Sprintf("/rauthmgmt?success=%s&done=%d&failed=%d&skipped=%d", key, done, failed, skipped))
}
