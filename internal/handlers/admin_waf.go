package handlers

import (
	"errors"
	"net"
	"net/http"
	"rauth/internal/core"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/labstack/echo/v5"
)

// splitList reads a comma- or newline-separated admin field.
func splitList(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
}

var wafSlug = regexp.MustCompile(`[^a-z0-9]+`)

func wafCustomID(name string, rules []core.WAFRule) string {
	base := strings.Trim(wafSlug.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(base) > 36 { // "custom-" + 36 + "-99" stays within the 48-character id
		base = strings.Trim(base[:36], "-")
	}
	if base == "" {
		base = "rule"
	}
	taken := func(id string) bool {
		return slices.ContainsFunc(rules, func(r core.WAFRule) bool { return r.ID == id })
	}
	id := "custom-" + base
	for n := 2; taken(id) && n < 100; n++ {
		id = "custom-" + base + "-" + strconv.Itoa(n)
	}
	return id
}

// saveWAF applies change to the current config, stores it and audits it.
func (h *AdminHandler) saveWAF(c *echo.Context, event string, detail map[string]any, change func(*core.WAFConfig) error) error {
	if err := requireBypassUnlock(c); err != nil {
		return err
	}
	if _, err := core.UpdateWAFConfig(c.Request().Context(), c.Get("username").(string), change); err != nil {
		var refused core.WAFChangeError
		switch {
		case errors.Is(err, errWAFHostNotFound):
			return echo.NewHTTPError(http.StatusNotFound, errWAFHostNotFound.Error())
		case errors.Is(err, core.ErrPolicySchemaV3):
			return echo.NewHTTPError(http.StatusConflict, err.Error())
		case errors.As(err, &refused):
			return echo.NewHTTPError(http.StatusBadRequest, refused.Error())
		}
		return adminFormError(err)
	}
	core.LogAudit(event, c.Get("username").(string), c.RealIP(), detail)
	return c.Redirect(http.StatusSeeOther, "/rauthmgmt?success=waf_saved#waf")
}

// wafPoints reads the optional points field (0 = default for score rules).
func wafPoints(c *echo.Context) (int, error) {
	raw := strings.TrimSpace(c.FormValue("points"))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 100 {
		return 0, echo.NewHTTPError(http.StatusBadRequest, "points must be a number from 0 to 100")
	}
	return n, nil
}

func findWAFRule(cfg *core.WAFConfig, id string) (*core.WAFRule, error) {
	for i := range cfg.Rules {
		if cfg.Rules[i].ID == id {
			return &cfg.Rules[i], nil
		}
	}
	return nil, errors.New("unknown WAF rule")
}

// WAFSettings turns the whole WAF on or off.
func (h *AdminHandler) WAFSettings(c *echo.Context) error {
	on := c.FormValue("enabled") == "on"
	return h.saveWAF(c, "ADMIN_WAF_SETTINGS", map[string]any{"enabled": on}, func(cfg *core.WAFConfig) error {
		cfg.Enabled = on
		return nil
	})
}

// WAFRuleUpdate changes a rule's state, mode, action and host scope.
func (h *AdminHandler) WAFRuleUpdate(c *echo.Context) error {
	id := c.FormValue("rule_id")
	points, err := wafPoints(c)
	if err != nil {
		return err
	}
	_, setPoints := c.Request().PostForm["points"]
	detail := map[string]any{"rule": id, "enabled": c.FormValue("enabled") == "on", "mode": c.FormValue("mode"),
		"action": c.FormValue("action"), "hosts": splitList(c.FormValue("hosts"))}
	if setPoints {
		detail["points"] = points
	}
	return h.saveWAF(c, "ADMIN_WAF_RULE_UPDATE", detail, func(cfg *core.WAFConfig) error {
		r, err := findWAFRule(cfg, id)
		if err != nil {
			return err
		}
		r.Enabled = c.FormValue("enabled") == "on"
		r.Mode = c.FormValue("mode")
		r.Action = c.FormValue("action")
		r.Hosts = splitList(c.FormValue("hosts"))
		if setPoints {
			r.Points = points
		}
		return nil
	})
}

// WAFRuleAdd creates a custom rule from the condition fields.
func (h *AdminHandler) WAFRuleAdd(c *echo.Context) error {
	name := strings.TrimSpace(c.FormValue("name"))
	points, err := wafPoints(c)
	if err != nil {
		return err
	}
	detail := map[string]any{"name": name, "mode": c.FormValue("mode"), "action": c.FormValue("action"), "points": points}
	return h.saveWAF(c, "ADMIN_WAF_RULE_ADD", detail, func(cfg *core.WAFConfig) error {
		id := wafCustomID(name, cfg.Rules)
		detail["rule"] = id // saveWAF audits after the change ran
		cfg.Rules = append(cfg.Rules, core.WAFRule{
			ID: id, Name: name, Enabled: true, Mode: c.FormValue("mode"), Action: c.FormValue("action"),
			Hosts: splitList(c.FormValue("hosts")), Points: points,
			Match: core.WAFMatch{
				PathPrefixes:      splitList(c.FormValue("path_prefixes")),
				Extensions:        splitList(c.FormValue("extensions")),
				URIContains:       splitList(c.FormValue("uri_contains")),
				Methods:           splitList(c.FormValue("methods")),
				UserAgentContains: splitList(c.FormValue("user_agent_contains")),
				UserAgentEmpty:    c.FormValue("user_agent_empty") == "on",
				HeadersMissing:    splitList(c.FormValue("headers_missing")),
				HostIsIP:          c.FormValue("host_is_ip") == "on",
			},
		})
		return nil
	})
}

// WAFRuleDelete removes a custom rule; templates can only be disabled.
func (h *AdminHandler) WAFRuleDelete(c *echo.Context) error {
	id := c.FormValue("rule_id")
	return h.saveWAF(c, "ADMIN_WAF_RULE_DELETE", map[string]any{"rule": id}, func(cfg *core.WAFConfig) error {
		r, err := findWAFRule(cfg, id)
		if err != nil {
			return err
		}
		if r.Builtin {
			return errors.New("built-in rules can be disabled but not deleted")
		}
		cfg.Rules = slices.DeleteFunc(cfg.Rules, func(x core.WAFRule) bool { return x.ID == id })
		for i := range cfg.Hosts {
			cfg.Hosts[i].DisabledRules = slices.DeleteFunc(cfg.Hosts[i].DisabledRules, func(x string) bool { return x == id })
		}
		return nil
	})
}

// WAFHostSave creates or replaces one host's WAF settings.
func (h *AdminHandler) WAFHostSave(c *echo.Context) error {
	host := strings.ToLower(strings.TrimSpace(c.FormValue("host"))) // FormValue parses the form first
	setting := core.WAFHost{
		Host:          host,
		Disabled:      c.FormValue("disabled") == "on",
		FailClosed:    c.FormValue("fail_closed") == "on",
		DisabledRules: c.Request().PostForm["disabled_rules"],
	}
	detail := map[string]any{"host": host, "disabled": setting.Disabled, "fail_closed": setting.FailClosed, "disabled_rules": setting.DisabledRules}
	return h.saveWAF(c, "ADMIN_WAF_HOST_SAVE", detail, func(cfg *core.WAFConfig) error {
		cfg.Hosts = slices.DeleteFunc(cfg.Hosts, func(x core.WAFHost) bool { return x.Host == host })
		cfg.Hosts = append(cfg.Hosts, setting)
		return nil
	})
}

// WAFHostDelete returns a host to the global rules.
func (h *AdminHandler) WAFHostDelete(c *echo.Context) error {
	host := strings.ToLower(strings.TrimSpace(c.FormValue("host")))
	return h.saveWAF(c, "ADMIN_WAF_HOST_DELETE", map[string]any{"host": host}, func(cfg *core.WAFConfig) error {
		before := len(cfg.Hosts)
		cfg.Hosts = slices.DeleteFunc(cfg.Hosts, func(x core.WAFHost) bool { return x.Host == host })
		if len(cfg.Hosts) == before {
			return errWAFHostNotFound
		}
		return nil
	})
}

var errWAFHostNotFound = errors.New("no WAF settings for this host")

func policySchemaReady(c *echo.Context, schema int) bool {
	if core.PolicySchemaReady == nil {
		return true
	}
	ready, err := core.PolicySchemaReady(c.Request().Context(), schema)
	return err == nil && ready
}

// wafFeedIndex maps feed IDs to feeds for the WAF rule list.
// Pointers, so a missing feed is nil in the template rather than a zero value.
func wafFeedIndex(feeds []core.IPFeed) map[string]*core.IPFeed {
	out := make(map[string]*core.IPFeed, len(feeds))
	for i := range feeds {
		out[feeds[i].ID] = &feeds[i]
	}
	return out
}

// WAFScoreSave changes the score thresholds.
func (h *AdminHandler) WAFScoreSave(c *echo.Context) error {
	challenge, err1 := strconv.Atoi(c.FormValue("challenge_at"))
	ban, err2 := strconv.Atoi(c.FormValue("ban_at"))
	if err1 != nil || err2 != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "thresholds must be numbers")
	}
	enabled := c.FormValue("enabled") == "on"
	return h.saveWAF(c, "ADMIN_WAF_SCORE_UPDATE", map[string]any{"enabled": enabled, "challenge_at": challenge, "ban_at": ban}, func(cfg *core.WAFConfig) error {
		cfg.Score = &core.WAFScore{Enabled: enabled, ChallengeAt: challenge, BanAt: ban}
		return nil
	})
}

// WAFUnban lifts a WAF ban for an address or IPv6 /64.
func (h *AdminHandler) WAFUnban(c *echo.Context) error {
	if err := requireBypassUnlock(c); err != nil {
		return err
	}
	// A plain IP, or an IPv6 network as the ban list shows it ("2001:db8::/64").
	ip := strings.TrimSpace(c.FormValue("ip"))
	if v6, ok := strings.CutSuffix(ip, "/64"); ok && strings.Contains(v6, ":") {
		ip = v6
	}
	if net.ParseIP(ip) == nil {
		return echo.NewHTTPError(http.StatusBadRequest, "enter an IP address")
	}
	if err := core.UnbanWAFClient(ip); err != nil {
		return adminFormError(err)
	}
	core.LogAudit("ADMIN_WAF_UNBAN", c.Get("username").(string), c.RealIP(), map[string]any{"network": core.RateLimitIP(ip)})
	return c.Redirect(http.StatusSeeOther, "/rauthmgmt?success=waf_saved#waf")
}
