package core

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBypassRule(t *testing.T) {
	valid := map[string]BypassRule{
		"cloud.example.com":        {Rule: "cloud.example.com", Host: "cloud.example.com"},
		" Cloud.Example.COM. ":     {Rule: "cloud.example.com", Host: "cloud.example.com"},
		"*.public.example.com":     {Rule: "*.public.example.com", Host: "public.example.com", Wildcard: true},
		"web.example.com/webhook":  {Rule: "web.example.com/webhook", Host: "web.example.com", Path: "/webhook"},
		"web.example.com/webhook/": {Rule: "web.example.com/webhook", Host: "web.example.com", Path: "/webhook"},
		"web.example.com/a//b":     {Rule: "web.example.com/a/b", Host: "web.example.com", Path: "/a/b"},
		"web.example.com/":         {Rule: "web.example.com/", Host: "web.example.com", Path: "/", Exact: true},
		"web.example.com/*":        {Rule: "web.example.com", Host: "web.example.com"},
		"web.example.com/api/*":    {Rule: "web.example.com/api", Host: "web.example.com", Path: "/api"},
		"web.example.com/api*":     {Rule: "web.example.com/api", Host: "web.example.com", Path: "/api"},
		"web.example.com//":        {Rule: "web.example.com", Host: "web.example.com"},
		"web.example.com//*":       {Rule: "web.example.com", Host: "web.example.com"},
		"!web.example.com/admin":   {Rule: "web.example.com/admin", Host: "web.example.com", Path: "/admin", Action: BypassDeny},
		"*.example.com/api/public": {Rule: "*.example.com/api/public", Host: "example.com", Wildcard: true, Path: "/api/public"},
	}
	for in, want := range valid {
		got, err := ParseBypassRule(in)
		require.NoError(t, err, in)
		assert.Equal(t, want.Rule, got.Rule, in)
		assert.Equal(t, want.Host, got.Host, in)
		assert.Equal(t, want.Wildcard, got.Wildcard, in)
		assert.Equal(t, want.Path, got.Path, in)
		assert.Equal(t, want.Exact, got.Exact, in)
		wantAction := want.Action
		if wantAction == "" {
			wantAction = BypassAllow
		}
		assert.Equal(t, wantAction, got.Action, in)
	}

	for _, in := range []string{
		"", "   ", "https://cloud.example.com", "cloud.example.com:8080", "*", "*.", "a.*.example.com",
		"foo_bar.example.com", "-bad.example.com", "web.example.com/../admin", "web.example.com/a/./b",
		"web.example.com/a%2fb", `web.example.com/a\b`, "web.example.com/a;b", "web.example.com/a?x=1",
		"10.0.0.1:80", "exa mple.com", "!", "web.example.com/a*b", "web.example.com/*/x", "web.example.com/**",
	} {
		_, err := ParseBypassRule(in)
		assert.Error(t, err, in)
	}
}

func TestSafeRequestPath(t *testing.T) {
	ok := map[string]string{
		"/":                         "/",
		"/webhook":                  "/webhook",
		"/webhook/":                 "/webhook",
		"/webhook/github?x=1&y=2":   "/webhook/github",
		"/webhook//github":          "/webhook/github",
		"/web%20hook":               "/web hook",
		"https://web.example.com/a": "/a",
		"http://host":               "/",
		"?only=query":               "/",
		"/admin?next=https://web.example.com/webhook": "/admin",
	}
	for in, want := range ok {
		got, valid := safeRequestPath(in)
		require.True(t, valid, in)
		assert.Equal(t, want, got, in)
	}

	for _, in := range []string{
		"", "webhook", "/webhook/../admin", "/webhook/./x", "/webhook/%2e%2e/admin", "/webhook%2f..%2fadmin",
		"/webhook%2Fadmin", `/webhook\..\admin`, "/webhook%5cadmin", "/webhook;jsessionid=1", "/webhook/%00",
		"/webhook/%zz", "/..", "/webhook/%2E", "/webhook/%252e%252e/admin", "/webhook%252f..%252fadmin",
		"/webhook/%25", "ftp://host/webhook", "//webhook/github", "https://web.example.com//webhook/github",
	} {
		_, valid := safeRequestPath(in)
		assert.False(t, valid, in)
	}
}

func TestMatchBypass(t *testing.T) {
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })
	SetEnvBypassRules([]string{"cloud.example.com", "web.example.com/webhook", "*.public.example.com", "not a rule"})

	cases := []struct {
		host, uri string
		want      bool
	}{
		{"cloud.example.com", "/", true},
		{"CLOUD.example.com:443", "/index.php/apps/files?dir=/", true},
		{"cloud.example.com.", "/x", false}, // Caddy serves this from its catch-all site
		// Over HTTP/2 a client can send a list itself.
		{"cloud.example.com, proxy.internal", "/x", false},
		{"evilcloud.example.com", "/", false},
		{"cloud.example.com.evil.com", "/", false},
		{"web.example.com", "/webhook", true},
		{"web.example.com", "/webhook/github/push?sig=1", true},
		{"web.example.com", "/webhooks", false},
		{"web.example.com", "/webhook-admin", false},
		{"web.example.com", "/admin", false},
		{"web.example.com", "/", false},
		{"web.example.com", "/webhook/../admin", false},
		{"web.example.com", "/webhook/%2e%2e/admin", false},
		{"web.example.com", "/webhook%2f..%2fadmin", false},
		{"web.example.com", "/webhook;x=1", false},
		{"web.example.com", "/WEBHOOK", false},
		{"web.example.com", "/webhook/%252e%252e/admin", false},
		{"web.example.com", "/admin?x=http://web.example.com/webhook", false},
		{"web.example.com", "/admin#https://h/webhook", false},
		{"web.example.com", "/webhook#/../admin", false},
		{"web.example.com", "/webhook/x#frag", false},
		{"web.example.com", "/webhook?target=https://example.com/callback", true},
		{"web.example.com", "HTTPS://web.example.com/webhook/x", true},
		{"a.public.example.com", "/anything", true},
		{"a.b.public.example.com", "/anything", true},
		{"my_app.public.example.com", "/", false},
		{"public.example.com", "/", false},
		{"", "/", false},
		{"cloud.example.com", "", false},
		{"bad_host", "/", false},
		{"cloud.example.com:0", "/", false},
		{"cloud.example.com:65536", "/", false},
		{"cloud.example.com:+80", "/", false},
		{"web.example.com", "https://evil.example.com/webhook/x", false},
		{"web.example.com", "http://web.example.com:8080/webhook", true},
	}
	for _, tc := range cases {
		_, got := MatchBypassForContext(context.Background(), tc.host, tc.uri)
		assert.Equal(t, tc.want, got, "host=%q uri=%q", tc.host, tc.uri)
	}
}

func TestBypassRuleStorage(t *testing.T) {
	newRegressionRedis(t)
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })

	_, err := AddBypassRule("not a host!", "", "", "admin")
	assert.Error(t, err)
	_, err = AddBypassRule("web.example.com", "maybe", "", "admin")
	assert.Error(t, err, "unknown action")

	r, err := AddBypassRule("Web.Example.com/webhook/", "allow", "GitHub hooks", "admin")
	require.NoError(t, err)
	assert.Equal(t, "web.example.com/webhook", r.Rule)
	_, ok := MatchBypassForContext(context.Background(), "web.example.com", "/webhook/x")
	assert.True(t, ok)

	rules := ListBypassRules()
	require.Len(t, rules, 1)
	assert.Equal(t, "ui", rules[0].Source)
	assert.Equal(t, "GitHub hooks", rules[0].Note)
	assert.Equal(t, "admin", rules[0].CreatedBy)

	// Another instance picks the rule up from Redis.
	activeBypass.Store(&bypassSet{})
	require.NoError(t, ReloadBypassRules())
	_, ok = MatchBypassForContext(context.Background(), "web.example.com", "/webhook")
	assert.True(t, ok)

	_, err = AddBypassRule("web.example.com/webhook", "deny", "", "admin")
	assert.Error(t, err, "duplicate host/path must not overwrite")
	_, ok = MatchBypassForContext(context.Background(), "web.example.com", "/webhook")
	assert.True(t, ok)

	// Edit: change action and path, keep creation metadata.
	_, _, err = UpdateBypassRule("web.example.com/missing", "web.example.com/x", "allow", "", "admin2")
	assert.ErrorIs(t, err, ErrBypassNotFound)
	old, upd, err := UpdateBypassRule("web.example.com/webhook", "web.example.com/hooks", "deny", "now private", "admin2")
	require.NoError(t, err)
	assert.Equal(t, "web.example.com/webhook", old.Rule)
	assert.Equal(t, BypassAllow, old.Action)
	assert.Equal(t, "web.example.com/hooks", upd.Rule)
	rules = ListBypassRules()
	require.Len(t, rules, 1)
	assert.Equal(t, "web.example.com/hooks", rules[0].Rule)
	assert.Equal(t, BypassDeny, rules[0].Action)
	assert.Equal(t, "now private", rules[0].Note)
	assert.Equal(t, "admin", rules[0].CreatedBy)
	assert.Equal(t, "admin2", rules[0].UpdatedBy)
	_, ok = MatchBypassForContext(context.Background(), "web.example.com", "/webhook")
	assert.False(t, ok)

	// Editing in place (same rule text) flips the action back.
	_, _, err = UpdateBypassRule("web.example.com/hooks", "web.example.com/hooks/", "allow", "", "admin2")
	require.NoError(t, err)
	_, ok = MatchBypassForContext(context.Background(), "web.example.com", "/hooks/a")
	assert.True(t, ok)

	// Renaming onto an existing rule is refused.
	_, err = AddBypassRule("web.example.com/other", "", "", "admin")
	require.NoError(t, err)
	_, _, err = UpdateBypassRule("web.example.com/other", "web.example.com/hooks", "allow", "", "admin2")
	assert.Error(t, err)
	_, err = DeleteBypassRule("web.example.com/other")
	require.NoError(t, err)

	existed, err := DeleteBypassRule("web.example.com/hooks")
	require.NoError(t, err)
	assert.True(t, existed)
	_, ok = MatchBypassForContext(context.Background(), "web.example.com", "/webhook")
	assert.False(t, ok)

	existed, err = DeleteBypassRule("web.example.com/hooks")
	require.NoError(t, err)
	assert.False(t, existed)
}

func TestMatchBypassPrecedence(t *testing.T) {
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })
	// The root page is public, /example requires login, everything else is public.
	SetEnvBypassRules([]string{
		"app.example.com/", "!app.example.com/example", "app.example.com/*",
		// Only the root page of shop is public.
		"shop.example.com/",
		// Wildcard opens all, but one host and one path stay private.
		"*.pub.example.com", "!secret.pub.example.com", "!*.pub.example.com/admin", "secret.pub.example.com/status",
		// Same rule as allow and deny: deny wins.
		"tie.example.com/x", "!tie.example.com/x",
	})

	cases := []struct {
		host, uri string
		want      bool
	}{
		{"app.example.com", "/", true},
		{"app.example.com", "/?q=1", true},
		{"app.example.com", "/index.html", true},
		{"app.example.com", "/example", false},
		{"app.example.com", "/example/", false},
		{"app.example.com", "/example/deep/x", false},
		{"app.example.com", "/examples", true},
		{"app.example.com", "/other/example", true},
		{"shop.example.com", "/", true},
		{"shop.example.com", "", false},
		{"shop.example.com", "/cart", false},
		{"a.pub.example.com", "/", true},
		{"a.pub.example.com", "/admin/x", false},
		{"secret.pub.example.com", "/", false},
		{"secret.pub.example.com", "/status", true},
		{"secret.pub.example.com", "/admin", false},
		{"tie.example.com", "/x", false},
		// Deny paths ignore case; allow paths stay exact.
		{"app.example.com", "/Example/settings", false},
		{"app.example.com", "/EXAMPLE", false},
		{"a.pub.example.com", "/Admin/x", false},
		{"secret.pub.example.com", "/Status", false},
	}
	for _, tc := range cases {
		_, got := MatchBypassForContext(context.Background(), tc.host, tc.uri)
		assert.Equal(t, tc.want, got, "host=%q uri=%q", tc.host, tc.uri)
	}

	SetEnvBypassRules([]string{"!only.example.com"})
	assert.False(t, HasBypassRules(), "deny rules alone open nothing")
}

func TestMatchBypassSemicolonFilenames(t *testing.T) {
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })
	const davPath = "/remote.php/dav/files/admin/BUILD/hackwerk/scripts/ops;C"
	cases := []struct {
		name      string
		rules     []string
		host, uri string
		want      bool
	}{
		{"whole host literal", []string{"cloud.example.com"}, "cloud.example.com", davPath, true},
		{"whole host literal percent filename", []string{"cloud.example.com"}, "cloud.example.com", "/files/Understanding%252bThe%252bManifest.psd1", true},
		{"whole host encoded percent itself", []string{"cloud.example.com"}, "cloud.example.com", "/files/report%25.txt", true},
		{"percent filename with path allow", []string{"cloud.example.com/files"}, "cloud.example.com", "/files/report%25.txt", false},
		{"percent encoding with path deny", []string{"cloud.example.com", "!cloud.example.com/admin"}, "cloud.example.com", "/public%252f..%252fadmin", false},
		{"percent encoding with wildcard path policy", []string{"cloud.example.com", "!*.example.com/admin"}, "cloud.example.com", "/public%252fadmin", false},
		{"whole host encoded", []string{"cloud.example.com"}, "cloud.example.com", "/remote.php/dav/files/admin/ops%3BC", true},
		{"whole host absolute target", []string{"cloud.example.com"}, "cloud.example.com", "https://cloud.example.com" + davPath, true},
		{"wildcard host", []string{"*.example.com"}, "cloud.example.com", davPath, true},
		{"unrelated path policy", []string{"cloud.example.com", "!other.example.com/admin"}, "cloud.example.com", davPath, true},
		{"unmatched host", []string{"cloud.example.com"}, "other.example.com", davPath, false},
		{"path allow stays strict", []string{"cloud.example.com/remote.php/dav"}, "cloud.example.com", davPath, false},
		{"whole host with path deny", []string{"cloud.example.com", "!cloud.example.com/admin"}, "cloud.example.com", "/admin;parameter/file", false},
		{"whole host with path allow", []string{"cloud.example.com", "cloud.example.com/remote.php/dav"}, "cloud.example.com", davPath, false},
		{"whole host with exact root", []string{"cloud.example.com", "cloud.example.com/"}, "cloud.example.com", davPath, false},
		{"wildcard path deny", []string{"cloud.example.com", "!*.example.com/admin"}, "cloud.example.com", davPath, false},
		{"specific host deny", []string{"*.example.com", "!cloud.example.com"}, "cloud.example.com", davPath, false},
		{"deny tie wins", []string{"cloud.example.com", "!cloud.example.com"}, "cloud.example.com", davPath, false},
		{"semicolon with traversal", []string{"cloud.example.com"}, "cloud.example.com", "/public;C/../admin", false},
		{"semicolon with encoded slash", []string{"cloud.example.com"}, "cloud.example.com", "/public%2fadmin;C", false},
		{"semicolon with encoded dot", []string{"cloud.example.com"}, "cloud.example.com", "/public/%2e%2e/admin;C", false},
		{"semicolon with backslash", []string{"cloud.example.com"}, "cloud.example.com", `/public\admin;C`, false},
		{"semicolon with encoded NUL", []string{"cloud.example.com"}, "cloud.example.com", "/public/%00;C", false},
		{"opaque names on whole host", []string{"cloud.example.com"}, "cloud.example.com", "/public%252fadmin;C", true},
		{"semicolon with bad escape", []string{"cloud.example.com"}, "cloud.example.com", "/public/%zz;C", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			SetEnvBypassRules(tc.rules)
			_, allowed := MatchBypassForContext(context.Background(), tc.host, tc.uri)
			assert.Equal(t, tc.want, allowed)
		})
	}
}

// DeleteBypassRule removes a UI-managed rule and reloads the active set. It
// reports whether the rule existed.
func DeleteBypassRule(raw string) (bool, error) {
	_, removed, err := RemoveBypassRule(raw)
	return removed, err
}

func PreviewURLPolicy(rawURL, clientIP string) (PolicyPreview, error) {
	return PreviewURLPolicyForContext(context.Background(), rawURL, clientIP)
}

func TestTrimNoteRuneBoundary(t *testing.T) {
	got := trimNote(strings.Repeat("a", maxBypassNote-1) + "é")
	assert.True(t, utf8.ValidString(got))
	assert.Len(t, got, maxBypassNote-1)
}

func TestParseEnvBypassRulesDenyWins(t *testing.T) {
	rules, errs := parseEnvBypassRules([]string{"a.example.com", "!a.example.com", "a.example.com", "bad host"})
	require.Len(t, errs, 1)
	require.Len(t, rules, 1)
	assert.Equal(t, BypassDeny, rules[0].Action)
}

func TestLegacyStoredBypassKey(t *testing.T) {
	newRegressionRedis(t)
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })
	_, err := PG.Exec(Ctx, `INSERT INTO bypass_rules(rule,meta) VALUES('Legacy.Example.com/api/','{"action":"deny"}')`)
	require.NoError(t, err)
	require.NoError(t, ReloadBypassRules())
	rules := ListBypassRules()
	require.Len(t, rules, 1)
	assert.Equal(t, "legacy.example.com/api", rules[0].Rule)
	assert.Equal(t, BypassDeny, rules[0].Action)

	_, removed, err := RemoveBypassRule("Legacy.Example.com/api/")
	require.NoError(t, err)
	assert.True(t, removed)
	assert.Empty(t, ListBypassRules())
}
