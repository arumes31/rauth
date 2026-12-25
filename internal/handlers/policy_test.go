package handlers

import (
	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/url"
	"rauth/internal/core"
	"testing"
)

func TestValidatePolicyAppliesBeforeAuthenticatedSession(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	cfg := bypassTestConfig()
	h := &AuthHandler{Cfg: cfg}
	policy := core.RulePolicy{CountryMode: core.CountrySelected, AllowedCountries: []string{"AT"}}
	_, err := core.AddBypassRule("policy.example.com", "allow", "", "admin", policy)
	require.NoError(t, err)
	seedAccount(t, "alice")
	token := "policy-valid-token"
	core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, map[string]interface{}{"status": "valid", "username": "alice", "ip": "127.0.0.1", "country": "unknown"})
	encrypted, err := core.EncryptToken(token, cfg.ServerSecret)
	require.NoError(t, err)
	cookie := &http.Cookie{Name: "X-rauth-authtoken", Value: encrypted}
	for _, c := range []*http.Cookie{nil, cookie} {
		status, headers := validateWith(t, h, "policy.example.com", "/", "127.0.0.1:5000", c)
		assert.Equal(t, http.StatusForbidden, status)
		assert.Empty(t, headers.Get("X-RAuth-User"))
		assert.Empty(t, headers.Get("X-RAuth-Anonymous"))
	}
	policy.AllowPrivateNetworks = true
	_, _, err = core.UpdateBypassRule("policy.example.com", "policy.example.com", "allow", "", "admin", policy)
	require.NoError(t, err)
	status, headers := validateWith(t, h, "policy.example.com", "/", "127.0.0.1:5000", cookie)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "alice", headers.Get("X-RAuth-User"))
	status, _ = validateWith(t, h, "policy.example.com", "/", "203.0.113.2:5000", cookie)
	assert.Equal(t, http.StatusForbidden, status, "untrusted peers cannot select public policy")
	status, _ = validateWith(t, h, "policy.example.com", "/x%2f..", "127.0.0.1:5000", cookie)
	assert.Equal(t, http.StatusForbidden, status, "ambiguous target cannot skip policy using a cookie")
}

func TestBypassPolicyFormValidation(t *testing.T) {
	for _, fields := range []url.Values{
		{"policy_fields": {"1"}, "country_mode": {"selected"}},
		{"policy_fields": {"1"}, "country_mode": {"all"}, "allow_private_networks": {"forged"}},
		{"policy_fields": {"1"}, "country_mode": {"selected"}, "allowed_countries": {"XX"}},
	} {
		c, _ := createTestContext(echo.New(), http.MethodPost, "/", fields)
		_, err := bypassPolicyForm(c)
		assert.Error(t, err)
	}
	c, _ := createTestContext(echo.New(), http.MethodPost, "/", url.Values{"policy_fields": {"1"}, "country_mode": {"selected"}, "allowed_countries": {"AT", "DE"}})
	p, err := bypassPolicyForm(c)
	require.NoError(t, err)
	require.Len(t, p, 1)
	assert.Equal(t, []string{"AT", "DE"}, p[0].AllowedCountries)
}

func TestValidateRestrictedPolicyDoesNotLockOutOtherApplications(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	_, err := core.AddBypassRule("policy.example.com", "allow", "", "admin", core.RulePolicy{CountryMode: core.CountrySelected, AllowedCountries: []string{"AT"}})
	require.NoError(t, err)
	seedAccount(t, "alice")
	cfg := bypassTestConfig()
	h := &AuthHandler{Cfg: cfg}
	token := "unrelated-policy-session"
	core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, map[string]interface{}{"status": "valid", "username": "alice", "ip": "127.0.0.1", "country": "unknown"})
	encrypted, err := core.EncryptToken(token, cfg.ServerSecret)
	require.NoError(t, err)
	cookie := &http.Cookie{Name: "X-rauth-authtoken", Value: encrypted}
	for _, tc := range []struct{ host, uri, peer string }{
		{"other.example.com", "/file%2f..", "127.0.0.1:5000"},
		{"", "", "127.0.0.1:5000"},
		{"other.example.com", "/", "203.0.113.7:5000"},
	} {
		status, headers := validateWith(t, h, tc.host, tc.uri, tc.peer, cookie)
		assert.Equal(t, http.StatusOK, status, tc.host+" "+tc.uri)
		assert.Equal(t, "alice", headers.Get("X-RAuth-User"))
	}
	status, _ := validateWith(t, h, "other.example.com", "/", "127.0.0.1:5000", nil)
	assert.Equal(t, http.StatusUnauthorized, status, "a restriction on another host must not open private applications")
}

func TestValidateUnusablePortKeepsHostRestrictions(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	cfg := bypassTestConfig()
	h := &AuthHandler{Cfg: cfg}
	blocked := core.RulePolicy{CountryMode: core.CountrySelected, AllowedCountries: []string{"AT"}}
	_, err := core.AddBypassRule("blocked.example.com", "deny", "", "admin", blocked)
	require.NoError(t, err)
	allowed := blocked
	allowed.AllowPrivateNetworks = true
	_, err = core.AddBypassRule("allowed.example.com", "deny", "", "admin", allowed)
	require.NoError(t, err)
	seedAccount(t, "alice")
	token := "unusable-port-session"
	core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, map[string]interface{}{"status": "valid", "username": "alice", "ip": "127.0.0.1", "country": "unknown"})
	encrypted, err := core.EncryptToken(token, cfg.ServerSecret)
	require.NoError(t, err)
	cookie := &http.Cookie{Name: "X-rauth-authtoken", Value: encrypted}
	for host, want := range map[string]int{
		"allowed.example.com":       http.StatusOK,
		"allowed.example.com:443":   http.StatusOK,
		"allowed.example.com:0":     http.StatusForbidden,
		"blocked.example.com":       http.StatusForbidden,
		"blocked.example.com:443":   http.StatusForbidden,
		"blocked.example.com:0":     http.StatusForbidden,
		"blocked.example.com:99999": http.StatusForbidden,
		"blocked.example.com:":      http.StatusForbidden,
		"blocked.example.com:0:0":   http.StatusForbidden,
		"other.example.com:0":       http.StatusOK,
	} {
		status, headers := validateWith(t, h, host, "/", "127.0.0.1:5000", cookie)
		assert.Equal(t, want, status, host)
		assert.Equal(t, want == http.StatusOK, headers.Get("X-RAuth-User") == "alice", host)
	}
}

func TestValidatePasskeyAndDryRunRules(t *testing.T) {
	setupHandlersTest(t)
	resetBypassRules(t)
	cfg := bypassTestConfig()
	h := &AuthHandler{Cfg: cfg}
	_, err := core.AddBypassRule("passkey.example.com", "allow", "", "admin", core.RulePolicy{RequirePasskey: true})
	require.Error(t, err, "a Public rule cannot require a passkey")
	_, err = core.AddBypassRule("passkey.example.com", "deny", "", "admin", core.RulePolicy{RequirePasskey: true})
	require.NoError(t, err)
	_, err = core.AddBypassRule("dry.example.com", "deny", "", "admin", core.RulePolicy{RequirePasskey: true, DryRun: true, CountryMode: core.CountrySelected, AllowedCountries: []string{"AT"}})
	require.NoError(t, err)
	seedAccount(t, "alice")
	cookieFor := func(token, method string) *http.Cookie {
		fields := map[string]interface{}{"status": "valid", "username": "alice", "ip": "127.0.0.1", "country": "unknown"}
		if method != "" {
			fields["auth_method"] = method
		}
		core.TokenDB.HSet(core.Ctx, "X-rauth-authtoken="+token, fields)
		encrypted, err := core.EncryptToken(token, cfg.ServerSecret)
		require.NoError(t, err)
		return &http.Cookie{Name: "X-rauth-authtoken", Value: encrypted}
	}
	password, legacy, passkey := cookieFor("pk-password", core.AuthMethodPassword), cookieFor("pk-legacy", ""), cookieFor("pk-passkey", core.AuthMethodPasskey)

	status, _ := validateWith(t, h, "passkey.example.com", "/", "127.0.0.1:5000", nil)
	assert.Equal(t, http.StatusUnauthorized, status, "anonymous requests must sign in")
	for _, cookie := range []*http.Cookie{password, legacy} {
		status, headers := validateWith(t, h, "passkey.example.com", "/", "127.0.0.1:5000", cookie)
		assert.Equal(t, http.StatusForbidden, status)
		assert.Empty(t, headers.Get("X-RAuth-User"))
	}
	status, headers := validateWith(t, h, "passkey.example.com", "/", "127.0.0.1:5000", passkey)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "alice", headers.Get("X-RAuth-User"))

	// Dry run: the country and passkey restrictions only log, the session decides.
	status, headers = validateWith(t, h, "dry.example.com", "/", "127.0.0.1:5000", password)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "alice", headers.Get("X-RAuth-User"))
	status, _ = validateWith(t, h, "dry.example.com", "/", "127.0.0.1:5000", nil)
	assert.Equal(t, http.StatusUnauthorized, status)
}

func TestBypassPolicyFormV2Fields(t *testing.T) {
	for _, fields := range []url.Values{
		{"policy_fields": {"1"}, "require_passkey": {"yes"}},
		{"policy_fields": {"1"}, "dry_run": {"1"}},
		{"policy_fields": {"1"}, "window_start": {"08:00"}},
		{"policy_fields": {"1"}, "window_start": {"08:00"}, "window_end": {"08:00"}},
		{"policy_fields": {"1"}, "window_start": {"08:00"}, "window_end": {"17:00"}, "window_zone": {"Mars/Base"}},
	} {
		c, _ := createTestContext(echo.New(), http.MethodPost, "/", fields)
		_, err := bypassPolicyForm(c)
		assert.Error(t, err, fields.Encode())
	}
	c, _ := createTestContext(echo.New(), http.MethodPost, "/", url.Values{"policy_fields": {"1"}, "require_passkey": {"on"}, "dry_run": {"on"}, "window_start": {"22:00"}, "window_end": {"06:00"}})
	p, err := bypassPolicyForm(c)
	require.NoError(t, err)
	require.Len(t, p, 1)
	assert.True(t, p[0].RequirePasskey)
	assert.True(t, p[0].DryRun)
	assert.Equal(t, core.DefaultWindowZone(), p[0].WindowZone, "an empty zone is pinned at save time")
}
