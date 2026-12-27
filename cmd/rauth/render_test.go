package main

import (
	"bytes"
	"io/fs"
	"path"
	"rauth"
	"rauth/internal/core"
	"rauth/internal/handlers"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Templates are registered by base name, so two partials with the same file
// name would silently replace each other's top-level content.
func TestTemplatePartialNamesUnique(t *testing.T) {
	seen := map[string]string{}
	for _, pattern := range templatePatterns {
		matches, err := fs.Glob(rauth.Templates, pattern)
		require.NoError(t, err)
		for _, m := range matches {
			base := path.Base(m)
			if prev, ok := seen[base]; ok {
				t.Errorf("template file name %q used twice: %s and %s", base, prev, m)
			}
			seen[base] = m
		}
	}
	assert.Contains(t, seen, "admin_users.html")
	assert.Contains(t, seen, "profile_security.html")
}

func TestProfileTemplateRenders(t *testing.T) {
	e := echo.New()
	setupRenderer(e)
	for _, has2FA := range []bool{true, false} {
		var page bytes.Buffer
		err := e.Renderer.Render(nil, &page, "profile.html", map[string]interface{}{
			"username":      "alice",
			"email":         "alice@example.com",
			"groups":        "staff",
			"isAdmin":       true,
			"isRoot":        false,
			"createdAt":     "1700000000",
			"has2FA":        has2FA,
			"recoveryCount": int64(2),
			"recoveryPct":   20,
			"securityScore": 3,
			"loginNotify":   true,
			"unusual":       []bool{true},
			"sessions": []map[string]string{
				{"handle": "h1", "token": "PROFILE_BEARER_ONE", "is_current": "1", "friendly_ua": "Firefox", "device_icon": "bi-laptop", "ip": "10.0.0.1", "country": "AT", "created_at": "1700000000", "ttl": "3600"},
				{"handle": "h2", "token": "PROFILE_BEARER_TWO", "is_current": "0", "friendly_ua": "Safari", "device_icon": "bi-phone", "ip": "10.0.0.2", "country": "Tailscale", "created_at": "1700000100", "ttl": "60"},
			},
			"logs":     []core.AuditLog{{Timestamp: 1700000000, Action: "LOGIN_FAILED", Username: "alice", IP: "10.0.0.1", Details: map[string]interface{}{"country": "AT"}}},
			"passkeys": []core.StoredCredential{{Nickname: "YubiKey", CreatedAt: 1700000000}},
			"csrf":     "test-csrf",
		})
		require.NoError(t, err)
		body := page.String()
		assert.Contains(t, body, `<meta name="csrf-token" content="test-csrf">`)
		assert.Contains(t, body, `/static/js/profile.js`)
		assert.Contains(t, body, "New location or device")
		assert.Contains(t, body, "Device-bound")
		assert.Contains(t, body, `/rauthprofile/login-notify`)
		assert.Contains(t, body, "YubiKey")
		assert.Contains(t, body, "This device")
		assert.NotContains(t, body, "PROFILE_BEARER_")
		assert.Contains(t, body, `href="/rauthmgmt"`)
		// Only the other session can be signed out from the list.
		assert.Contains(t, body, `name="token" value="h2"`)
		assert.NotContains(t, body, `name="token" value="h1"`)
		if has2FA {
			assert.Contains(t, body, "/rauthprofile/disable-totp")
			assert.Contains(t, body, `name="otp_code"`)
		} else {
			assert.NotContains(t, body, "/rauthprofile/disable-totp")
			assert.Contains(t, body, `data-stepup-name="current_password"`)
		}
	}
}

func TestManagementTemplateNeverRendersSecrets(t *testing.T) {
	e := echo.New()
	setupRenderer(e)
	var page bytes.Buffer
	err := e.Renderer.Render(nil, &page, "management.html", map[string]interface{}{
		"username":            "boss",
		"root_user":           "boss",
		"csrf":                "test-csrf",
		"users":               []handlers.AdminUserView{{Username: "boss", IsAdmin: "1", Has2FA: true, Sessions: 2}},
		"stats":               handlers.AdminStats{Users: 1, Admins: 1, With2FA: 1, Sessions: 2, FailedLogins: 1},
		"sessions":            []map[string]string{{"username": "boss", "handle": "admin-handle", "token": "ADMIN_BEARER_SECRET", "ttl": "90000", "created_at": "1700000000", "is_current": "1"}, {"username": "alice", "handle": "alice-handle", "ttl": "60", "created_at": "1700000000", "is_current": "0"}},
		"session_max_minutes": 3000,
		"logs":                []core.AuditLog{{Action: "ADMIN_RESET_2FA", Username: "boss", Details: map[string]interface{}{"target": "x"}}},
		"audit_query":         handlers.AuditQuery{Actor: "boss", ActionChips: []handlers.AuditChip{{Label: "Admin", Href: "/rauthmgmt?audit_action=ADMIN_&audit_actor=boss#audit", Active: true}}},
		"audit_chain":         core.AuditChainStatus{Checked: 1},
		"bypass_rules": []handlers.BypassRuleView{
			{BypassRule: core.BypassRule{Rule: "app.example.com/", Action: core.BypassAllow, Source: "env"}, Scope: "Only the root page"},
		},
	})
	require.NoError(t, err)
	body := page.String()
	assert.Contains(t, body, "/static/js/management.js")
	assert.Contains(t, body, "1d 1h", "session TTL is humanised")
	assert.Contains(t, body, `aria-valuenow="50"`, "expiry bar")
	assert.Contains(t, body, "This device")
	assert.NotContains(t, body, `name="token" value="admin-handle"`, "own session has no end button")
	assert.Contains(t, body, `name="token" value="alice-handle"`)
	assert.Contains(t, body, `name="username" value="alice"`, "the end button names the account")
	assert.Contains(t, body, "Admin reset 2FA")
	assert.NotContains(t, body, "ADMIN_BEARER_SECRET")
	assert.Contains(t, body, `data-kind="admin"`)
	assert.Contains(t, body, "app.example.com/")
	assert.Contains(t, body, `href="/rauthmgmt?audit_action=ADMIN_&amp;audit_actor=boss#audit"`)
	assert.Contains(t, body, `name="audit_actor" value="boss"`)
	assert.Contains(t, body, "Chain verified")
}

func TestWAFListRulesLinkTheirSource(t *testing.T) {
	e := echo.New()
	setupRenderer(e)
	rules, lists := core.BuiltinWAFRules(), 0
	for _, r := range rules {
		if len(r.Match.Feeds)+len(r.Match.NotInFeeds) > 0 {
			lists++
		}
	}
	var page bytes.Buffer
	require.NoError(t, e.Renderer.Render(nil, &page, "management.html", map[string]interface{}{
		"username": "admin", "users": []handlers.AdminUserView{}, "sessions": []map[string]string{}, "stats": handlers.AdminStats{},
		"csrf": "test", "bypass_rules": []handlers.BypassRuleView{}, "logs": []core.AuditLog{},
		"waf": core.WAFConfig{Rules: rules, Score: &core.WAFScore{}}, "waf_feeds": map[string]*core.IPFeed{}, "waf_sources": core.WAFFeedSources(),
	}))
	// NetAPI's licence (CC BY 4.0) asks for this link wherever the list is used.
	assert.Contains(t, page.String(), `href="https://netapi.com/compromised-ips/" target="_blank" rel="noopener noreferrer"`)
	assert.Contains(t, page.String(), `href="https://vetter.sh/" target="_blank" rel="noopener noreferrer"`)
	assert.Equal(t, lists, strings.Count(page.String(), `href="https://`), "every list rule links its source, and nothing else links outside")
}

func TestEventClass(t *testing.T) {
	cases := map[string]string{
		"LOGIN_SUCCESS":                   "ok",
		"LOGIN_SUCCESS_PASSKEY":           "ok",
		"2FA_SETUP_SUCCESS":               "ok",
		"PASSKEY_REGISTER":                "ok",
		"LOGIN_FAILED":                    "bad",
		"2FA_FAILED":                      "bad",
		"BLOCKED_COUNTRY_LOGIN_ATTEMPT":   "bad",
		"PASSKEY_CLONE_WARNING":           "bad",
		"USER_AGENT_MISMATCH_INVALIDATED": "bad",
		"COUNTRY_CHANGE_DETECTED":         "bad",
		"ADMIN_DELETE_USER":               "admin",
		"ADMIN_BYPASS_UNLOCK":             "admin",
		"USER_CHANGE_PASSWORD":            "info",
		"COUNTRY_CHANGE_TOLERATED":        "info",
	}
	for action, want := range cases {
		assert.Equal(t, want, eventClass(action), action)
	}
}

func TestHumanAction(t *testing.T) {
	assert.Equal(t, "Admin reset 2FA", humanAction("ADMIN_RESET_2FA"))
	assert.Equal(t, "User disable TOTP", humanAction("USER_DISABLE_TOTP"))
	assert.Equal(t, "Login success", humanAction("LOGIN_SUCCESS"))
	assert.Equal(t, "", humanAction(""))
}

func TestFormatSeconds(t *testing.T) {
	assert.Equal(t, 0, ttlPercent("0", 60))
	assert.Equal(t, 0, ttlPercent("x", 60))
	assert.Equal(t, 0, ttlPercent("60", 0))
	assert.Equal(t, 50, ttlPercent("1800", 60))
	assert.Equal(t, 100, ttlPercent("99999", 60))
	assert.Equal(t, "expired", formatSeconds("0"))
	assert.Equal(t, "expired", formatSeconds("-2"))
	assert.Equal(t, "0m 59s", formatSeconds("59"))
	assert.Equal(t, "59m 59s", formatSeconds("3599"))
	assert.Equal(t, "1h 0m", formatSeconds("3600"))
	assert.Equal(t, "1d 1h", formatSeconds("90000"))
}

func TestIPFeedManagementRenderingAndSourceRedaction(t *testing.T) {
	e := echo.New()
	setupRenderer(e)
	var page bytes.Buffer
	err := e.Renderer.Render(nil, &page, "management.html", map[string]interface{}{
		"username": "admin", "users": []handlers.AdminUserView{}, "sessions": []map[string]string{}, "stats": handlers.AdminStats{},
		"csrf": "preview-csrf", "bypass_unlock_m": 5,
		"policy_countries": core.PolicyCountries(),
		"bypass_rules":     []handlers.BypassRuleView{},
		"logs":             []core.AuditLog{},
		"ip_feeds":         []core.IPFeed{{ID: "12345678-1234-1234-1234-123456789abc", Name: "<script>feed</script>", SourceURL: "https://example.org/list?token=DO_NOT_LEAK", Enabled: true, Version: 1, EntryCount: 10}},
	})
	require.NoError(t, err)
	body := page.String()
	assert.Contains(t, body, `data-panel="ip-feeds"`)
	assert.Contains(t, body, `name="blocked_feed_ids"`)
	assert.Contains(t, body, `id="policyPreviewForm"`)
	assert.NotContains(t, body, "DO_NOT_LEAK")
	assert.NotContains(t, body, "<script>feed</script>")
	assert.Contains(t, body, "&lt;script&gt;feed&lt;/script&gt;")
}

func TestDefaultFeedCheckboxIsSelectedForNewPublicRules(t *testing.T) {
	e := echo.New()
	setupRenderer(e)
	var page bytes.Buffer
	err := e.Renderer.Render(nil, &page, "management.html", map[string]interface{}{
		"username": "admin", "users": []handlers.AdminUserView{}, "sessions": []map[string]string{}, "stats": handlers.AdminStats{},
		"csrf": "test", "bypass_unlock_m": 5, "policy_countries": core.PolicyCountries(),
		"bypass_rules": []handlers.BypassRuleView{}, "logs": []core.AuditLog{},
		"ip_feeds": []core.IPFeed{{ID: core.DefaultIPFeedID, Name: "Eworx default blocklist", SourceURL: core.DefaultIPFeedURL, Enabled: true, Version: 1}},
	})
	require.NoError(t, err)
	assert.Contains(t, page.String(), "data-default-feed checked")
	assert.Contains(t, page.String(), "Public-access default")
	assert.Contains(t, page.String(), "Default feed stays enabled")
}
