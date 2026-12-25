package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Proxies route a host with an unusable port to the site without it, so the
// rules of that site must still apply.
func TestUnusablePortKeepsHostRules(t *testing.T) {
	t.Cleanup(func() { activeBypass.Store(&bypassSet{}) })
	set := &bypassSet{}
	for _, raw := range []string{"!policy.example.com", "!*.wild.example.com"} {
		rule, err := ParseBypassRule(raw)
		require.NoError(t, err)
		rule.RulePolicy = RulePolicy{CountryMode: CountrySelected, AllowedCountries: []string{"AT"}}
		set.ui = append(set.ui, rule)
	}
	activeBypass.Store(set)

	for host, want := range map[string]string{
		"policy.example.com": "policy.example.com", "policy.example.com:80": "policy.example.com", "POLICY.example.com:443": "policy.example.com",
		"a_b.wild.example.com": "*.wild.example.com", "a_b.wild.example.com:443": "*.wild.example.com",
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
		"a.wild.example.com:0", "a_b.wild.example.com:0",
	} {
		assert.True(t, HasRestrictedBypassRulesForHost(host), host)
		_, found, err := SelectBypassRule(host, "/")
		assert.ErrorIs(t, err, errBypassPath, host)
		assert.False(t, found, host)
	}
	for _, host := range []string{"other.example.com:0", "other.example.com:99999", "other.example.com:", "policy.example.com.evil.test:0", "[2001:db8::1]:0", ":0", ""} {
		assert.False(t, HasRestrictedBypassRulesForHost(host), host)
		_, found, err := SelectBypassRule(host, "/")
		assert.NoError(t, err, host)
		assert.False(t, found, host)
	}

	for raw, want := range map[string]string{
		"app.example.com:0:0": "app.example.com", "203.0.113.9:0:0": "203.0.113.9",
		"2001:db8::1": "2001:db8::1", "::ffff:203.0.113.9": "::ffff:203.0.113.9", ":x:y": ":x:y",
	} {
		assert.Equal(t, want, wafHost(raw), raw)
	}
}
