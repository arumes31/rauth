package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"rauth/internal/core"
	"strings"
	"time"

	"github.com/labstack/echo/v5"
)

// bypassUnlockTTL is how long one step-up keeps the Public Access tab
// unlocked for the admin session that performed it.
const bypassUnlockTTL = 15 * time.Minute

// bypassUnlockKey is the TokenDB key marking a session as unlocked for bypass
// rule changes. It is bound to the session token, so another session (or a
// stolen cookie from before the step-up) does not inherit it.
func bypassUnlockKey(token string) string { return "bypass_unlock:" + token }

// BypassRuleView is what the admin dashboard renders for a bypass rule.
type BypassRuleView struct {
	core.BypassRule
	Scope string
	// LastMatch is the Unix time this node last matched the rule (0: never
	// since it started).
	LastMatch int64
}

func bypassRuleViews() []BypassRuleView {
	rules := core.ListBypassRules()
	views := make([]BypassRuleView, len(rules))
	for i, r := range rules {
		views[i] = BypassRuleView{BypassRule: r, Scope: core.DescribeBypassRule(r), LastMatch: core.LastRuleMatch(r.Rule)}
	}
	return views
}

// policySchemaV2Ready reports whether the passkey, time window and dry run
// rule settings can be saved (every cluster node supports policy schema 2).
func policySchemaV2Ready(c *echo.Context) bool {
	if core.PolicySchemaV2Ready == nil {
		return true
	}
	ready, err := core.PolicySchemaV2Ready(c.Request().Context())
	return err == nil && ready
}

// bypassUnlockRemaining returns how long the current session stays unlocked
// for bypass rule changes (0 when locked).
func bypassUnlockRemaining(c *echo.Context) time.Duration {
	token, _ := c.Get("token").(string)
	if token == "" {
		return 0
	}
	user, _ := c.Get("username").(string)
	ttl, err := core.PublicAccessGrantRemaining(c.Request().Context(), token, user)
	if err != nil || ttl <= 0 {
		return 0
	}
	return ttl
}

// bypassUnlockMinutes is the remaining unlock time rounded up to whole
// minutes for the dashboard (0 when locked).
func bypassUnlockMinutes(c *echo.Context) int {
	ttl := bypassUnlockRemaining(c)
	if ttl <= 0 {
		return 0
	}
	return int((ttl + time.Minute - 1) / time.Minute)
}

// requireBypassUnlock rejects bypass rule changes unless this session passed
// the step-up recently. Opening an application to anonymous access is high
// impact, so a hijacked admin session alone cannot do it.
func requireBypassUnlock(c *echo.Context) *echo.HTTPError {
	if bypassUnlockRemaining(c) <= 0 {
		return echo.NewHTTPError(http.StatusForbidden, "Public access management is locked. Unlock it with your 2FA code (or password) first.")
	}
	return nil
}

// UnlockBypass verifies a step-up (TOTP code, or current password for admins
// without TOTP) once and unlocks bypass rule changes for this session.
func (h *AdminHandler) UnlockBypass(c *echo.Context) error {
	admin := c.Get("username").(string)
	token, _ := c.Get("token").(string)
	if token == "" {
		return echo.NewHTTPError(http.StatusUnauthorized, "Session required")
	}
	if herr := verifyStepUp(h.Cfg, admin, c.FormValue("otp_code"), c.FormValue("current_password")); herr != nil {
		return herr
	}

	// Bind the unlock to a fresh session token that only this browser
	// receives. Marking the existing token would elevate every copy of the
	// cookie taken before the step-up as well.
	newToken := core.GenerateRandomString(sessionTokenBytes)
	if newToken == "" {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to unlock")
	}
	encrypted, err := core.EncryptToken(newToken, h.Cfg.ServerSecret)
	if err != nil {
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to unlock")
	}
	generation, _ := c.Get("auth_gen").(string)
	replaced, err := core.ReplaceSessionWithPublicAccessGrant(c.Request().Context(), token, newToken, admin, generation, bypassUnlockTTL)
	if err != nil || !replaced {
		slog.Error("Failed to replace session for bypass unlock", "admin", admin, "error", err)
		return echo.NewHTTPError(http.StatusInternalServerError, "Failed to unlock")
	}
	writeSessionCookie(c, h.Cfg, encrypted, time.Duration(h.Cfg.TokenValidityMinutes)*time.Minute)

	core.LogAudit("ADMIN_BYPASS_UNLOCK", admin, c.RealIP(), map[string]interface{}{"minutes": int(bypassUnlockTTL.Minutes())})
	back := "bypass" // the page the unlock form was on; anything else is ignored
	if b := c.FormValue("back"); b == "waf" || b == "ip-feeds" {
		back = b
	}
	return c.Redirect(http.StatusFound, "/rauthmgmt?success=bypass_unlocked#"+back)
}

// LockBypass ends the unlock early.
func (h *AdminHandler) LockBypass(c *echo.Context) error {
	if token, _ := c.Get("token").(string); token != "" {
		if err := core.LockPublicAccessGrant(c.Request().Context(), token); err != nil {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "Failed to lock public access management")
		}
	}
	return c.Redirect(http.StatusFound, "/rauthmgmt?success=bypass_locked#bypass")
}

// AddBypassRule creates a UI-managed auth bypass rule (unlock required,
// audit-logged).
func (h *AdminHandler) AddBypassRule(c *echo.Context) error {
	admin := c.Get("username").(string)
	if herr := requireBypassUnlock(c); herr != nil {
		return herr
	}

	policies, err := bypassPolicyForm(c)
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	rule, err := core.AddBypassRule(c.FormValue("rule"), c.FormValue("action"), c.FormValue("note"), admin, policies...)
	if err != nil {
		return adminFormError(err)
	}

	slog.Warn("Auth bypass rule added", "admin", admin, "rule", rule.Rule, "action", rule.Action)
	core.LogAudit("ADMIN_BYPASS_RULE_ADD", admin, c.RealIP(), map[string]interface{}{"rule": rule.Rule, "action": rule.Action, "scope": core.DescribeBypassRule(rule), "policy": rule.RulePolicy,
		"before": nil, "after": bypassAuditState(rule)})
	return c.Redirect(http.StatusFound, "/rauthmgmt?success=bypass_added#bypass")
}

// UpdateBypassRule edits a UI-managed auth bypass rule (unlock required,
// audit-logged with the before and after state).
func (h *AdminHandler) UpdateBypassRule(c *echo.Context) error {
	admin := c.Get("username").(string)
	if herr := requireBypassUnlock(c); herr != nil {
		return herr
	}

	policies, err := bypassPolicyForm(c)
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	old, rule, err := core.UpdateBypassRule(c.FormValue("original_rule"), c.FormValue("rule"), c.FormValue("action"), c.FormValue("note"), admin, policies...)
	if errors.Is(err, core.ErrBypassNotFound) {
		return echo.NewHTTPError(http.StatusNotFound, err.Error())
	} else if err != nil {
		return adminFormError(err)
	}

	slog.Warn("Auth bypass rule updated", "admin", admin, "old_rule", old.Rule, "old_action", old.Action, "rule", rule.Rule, "action", rule.Action)
	core.LogAudit("ADMIN_BYPASS_RULE_UPDATE", admin, c.RealIP(), map[string]interface{}{
		"old_rule": old.Rule, "old_action": old.Action,
		"rule": rule.Rule, "action": rule.Action, "scope": core.DescribeBypassRule(rule), "old_policy": old.RulePolicy, "policy": rule.RulePolicy,
	})
	return c.Redirect(http.StatusFound, "/rauthmgmt?success=bypass_updated#bypass")
}

// DeleteBypassRule removes a UI-managed auth bypass rule (also unlock gated,
// so a hijacked admin session cannot silently reshape access either way).
func (h *AdminHandler) DeleteBypassRule(c *echo.Context) error {
	admin := c.Get("username").(string)
	if herr := requireBypassUnlock(c); herr != nil {
		return herr
	}

	raw := strings.TrimSpace(c.FormValue("rule"))
	removed, existed, err := core.RemoveBypassRule(raw)
	if err != nil {
		return adminFormError(err)
	}
	if !existed {
		return echo.NewHTTPError(http.StatusNotFound, core.ErrBypassNotFound.Error())
	}

	slog.Warn("Auth bypass rule removed", "admin", admin, "rule", removed.Rule)
	core.LogAudit("ADMIN_BYPASS_RULE_DELETE", admin, c.RealIP(), map[string]interface{}{"rule": removed.Rule, "before": bypassAuditState(removed), "after": nil})
	if strings.Contains(c.Request().Header.Get("Accept"), "application/json") {
		undo, err := core.SealRuleUndo(removed, admin, time.Now())
		if err != nil {
			undo = ""
		}
		return c.JSON(http.StatusOK, map[string]any{"rule": removed.Rule, "undo": undo, "undo_seconds": 8})
	}
	return c.Redirect(http.StatusFound, "/rauthmgmt?success=bypass_deleted#bypass")
}

// bypassAuditState is a rule's state as recorded in the audit log.
func bypassAuditState(r core.BypassRule) map[string]interface{} {
	return map[string]interface{}{"rule": r.Rule, "action": r.Action, "scope": core.DescribeBypassRule(r), "policy": r.RulePolicy, "note": r.Note}
}

// RestoreBypassRule re-adds a rule deleted moments ago (the Undo toast). The
// token is server-signed and bound to the deleting admin; the rule goes
// through the normal add path, so every validation and the unlock apply.
func (h *AdminHandler) RestoreBypassRule(c *echo.Context) error {
	admin := c.Get("username").(string)
	if herr := requireBypassUnlock(c); herr != nil {
		return herr
	}
	stored, err := core.OpenRuleUndo(c.FormValue("undo"), admin, time.Now())
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	rule, err := core.AddBypassRule(stored.Rule, stored.Action, stored.Note, admin, stored.RulePolicy)
	if err != nil {
		return adminFormError(err)
	}
	slog.Warn("Auth bypass rule restored", "admin", admin, "rule", rule.Rule, "action", rule.Action)
	core.LogAudit("ADMIN_BYPASS_RULE_RESTORE", admin, c.RealIP(), map[string]interface{}{"rule": rule.Rule, "before": nil, "after": bypassAuditState(rule)})
	return c.JSON(http.StatusOK, map[string]any{"rule": rule.Rule})
}

func bypassPolicyForm(c *echo.Context) ([]core.RulePolicy, error) {
	if c.FormValue("policy_fields") == "" {
		return nil, nil
	}
	if c.FormValue("policy_fields") != "1" {
		return nil, errors.New("invalid policy form")
	}
	if v := c.FormValue("default_feed_present"); v != "" && v != "1" {
		return nil, errors.New("invalid default feed selection marker")
	}
	private := c.FormValue("allow_private_networks")
	if private != "" && private != "on" {
		return nil, errors.New("invalid private network option")
	}
	if err := c.Request().ParseForm(); err != nil {
		return nil, err
	}
	passkey, dryRun := c.FormValue("require_passkey"), c.FormValue("dry_run")
	if (passkey != "" && passkey != "on") || (dryRun != "" && dryRun != "on") {
		return nil, errors.New("invalid policy option")
	}
	start, end, zone := strings.TrimSpace(c.FormValue("window_start")), strings.TrimSpace(c.FormValue("window_end")), strings.TrimSpace(c.FormValue("window_zone"))
	if (start != "" || end != "") && zone == "" {
		zone = core.DefaultWindowZone()
	}
	policy, err := core.NormalizeRulePolicy(core.RulePolicy{
		DefaultFeedConfigured: c.FormValue("default_feed_present") == "1",
		CountryMode:           c.FormValue("country_mode"),
		AllowedCountries:      c.Request().PostForm["allowed_countries"],
		BlockedFeedIDs:        c.Request().PostForm["blocked_feed_ids"],
		AllowPrivateNetworks:  private == "on",
		RequirePasskey:        passkey == "on",
		WindowStart:           start,
		WindowEnd:             end,
		WindowZone:            zone,
		DryRun:                dryRun == "on",
	})
	if err != nil {
		return nil, err
	}
	return []core.RulePolicy{policy}, nil
}
