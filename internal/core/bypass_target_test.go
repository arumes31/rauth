package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Proxies route a host with an unusable port to the site without it, so the
// rules of that site must still apply.
func TestUnusablePortKeepsHostRules(t *testing.T) {
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })
	set := &bypassSet{}
	for _, raw := range []string{"!policy.example.com", "!desk.example.com", "!*.wild.example.com"} {
		rule, err := ParseBypassRule(raw)
		require.NoError(t, err)
		rule.RulePolicy = RulePolicy{CountryMode: CountrySelected, AllowedCountries: []string{"AT"}}
		if rule.Wildcard {
			set.env = append(set.env, rule)
		} else {
			set.ui = append(set.ui, rule)
		}
	}
	activeBypass.Store(set)

	for host, want := range map[string]string{
		"policy.example.com": "policy.example.com", "policy.example.com:80": "policy.example.com", "POLICY.example.com:443": "policy.example.com",
		"a.wild.example.com": "*.wild.example.com", "a-b.wild.example.com:443": "*.wild.example.com",
	} {
		assert.True(t, HasRestrictedBypassRulesForHost(host), host)
		rule, found, err := SelectBypassRule(host, "/")
		require.NoError(t, err, host)
		assert.True(t, found, host)
		assert.Equal(t, want, rule.Rule, host)
	}
	for _, host := range []string{
		"policy.example.com:0", "policy.example.com:99999", "policy.example.com:", "policy.example.com:+80",
		"policy.example.com:0:0", "policy.example.com::", "policy.example.com:0]", "[policy.example.com]",
		"a.wild.example.com:0", "a_b.wild.example.com:0", "a_b.wild.example.com",
		// Traefik routes these over HTTP/2.
		"policy.example.com :443", "policy.example.com\t:443", "policy.example.com\u00a0:443", "de\u017f\u212a.example.com",
		"a.b:c:d.wild.example.com", "[a.b:c].wild.example.com",
	} {
		assert.True(t, HasRestrictedBypassRulesForHost(host), host)
		_, found, err := SelectBypassRule(host, "/")
		assert.ErrorIs(t, err, errBypassPath, host)
		assert.False(t, found, host)
	}
	for _, host := range []string{"other.example.com:0", "other.example.com:99999", "other.example.com:", "policy.example.com.evil.test:0", "my_policy.example.com", "wild.example.com:0", "[2001:db8::1]:0", ":0", ""} {
		assert.False(t, HasRestrictedBypassRulesForHost(host), host)
		_, found, err := SelectBypassRule(host, "/")
		assert.NoError(t, err, host)
		assert.False(t, found, host)
	}

	for raw, want := range map[string]string{
		"app.example.com:0:0": "app.example.com", "203.0.113.9:0:0": "203.0.113.9",
		"2001:db8::1": "2001:db8::1", "::ffff:203.0.113.9": "::ffff:203.0.113.9", ":x:y": ":x:y", ",app.example.com": ",app.example.com", "": "",
	} {
		assert.Equal(t, want, wafHost(raw), raw)
	}
}

// Proxies send a host they do not know to their default site. RAuth must not take
// such a value for the known host it resembles.
func TestRulesNeedTheExactForwardedHost(t *testing.T) {
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })
	set := &bypassSet{}
	for _, raw := range []string{"public.example.com", "!policy.example.com", "!*.wild.example.com"} {
		rule, err := ParseBypassRule(raw)
		require.NoError(t, err)
		if !rule.Allows() {
			rule.RulePolicy = RulePolicy{CountryMode: CountrySelected, AllowedCountries: []string{"AT"}}
		}
		set.ui = append(set.ui, rule)
	}
	activeBypass.Store(set)

	for _, host := range []string{"public.example.com", "PUBLIC.example.com:443"} {
		_, ok := MatchBypassForContext(context.Background(), host, "/")
		assert.True(t, ok, host)
	}
	for _, host := range []string{
		"public.example.com,x", "public.example.com,", "x,public.example.com", "public.example.com:443,x",
		"public.example.com,b.wild.example.com", "public.example.com.", "public.example.com.:443",
		"public.example.com, x", "public.example.com, b.wild.example.com", "public.example.com, public.example.com",
		"[public.example.com]:443", "public.example.com\u00a0", "\u0085public.example.com", "publ\u0130c.example.com",
	} {
		_, ok := MatchBypassForContext(context.Background(), host, "/")
		assert.False(t, ok, "%q", host)
		assert.False(t, BypassTargetResolvable(host, "/"), "%q", host)
	}

	for _, host := range []string{
		"a,b.wild.example.com", ",b.wild.example.com", "public.example.com,b.wild.example.com",
		"policy.example.com,proxy.internal", "policy.example.com, proxy.internal", "policy.example.com.", "[policy.example.com]:443",
	} {
		assert.True(t, HasRestrictedBypassRulesForHost(host), host)
		_, _, err := SelectBypassRule(host, "/")
		assert.ErrorIs(t, err, errBypassPath, host)
	}
}

// URL parsers read a leading "//" as a host name, so a backend may serve
// another path than the one a path rule matched.
func TestLeadingDoubleSlashNeverMeetsPathRules(t *testing.T) {
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })
	SetEnvBypassRules([]string{"web.example.com/webhook", "open.example.com", "!open.example.com/admin", "cloud.example.com"})
	for _, tc := range []struct {
		host, uri string
		want      bool
	}{
		{"web.example.com", "/webhook//github", true},
		{"web.example.com", "//webhook/github", false},
		{"web.example.com", "///webhook/github", false},
		{"web.example.com", "https://web.example.com//webhook/github", false},
		{"open.example.com", "/files//report", true},
		{"open.example.com", "//files/report", false},
		// No path rule decides here, so there is nothing to dodge.
		{"cloud.example.com", "//files/report", true},
	} {
		_, got := MatchBypassForContext(context.Background(), tc.host, tc.uri)
		assert.Equal(t, tc.want, got, "host=%q uri=%q", tc.host, tc.uri)
	}
}
