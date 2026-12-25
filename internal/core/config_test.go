package core

import (
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadConfig(t *testing.T) {
	t.Setenv("LISTEN_ADDR", "127.0.0.1:9090")
	_ = os.Setenv("SERVER_SECRET", "testsecret1234567890123456789012")
	_ = os.Setenv("INITIAL_USER", "tester")
	_ = os.Setenv("INITIAL_PASS", "TestPass123!")
	_ = os.Setenv("AUTH_DOMAIN", "example.com")
	_ = os.Setenv("REDIS_HOST", "localhost")

	cfg := LoadConfig()
	if cfg.ListenAddr != "127.0.0.1:9090" {
		t.Errorf("Expected LISTEN_ADDR 127.0.0.1:9090, got %s", cfg.ListenAddr)
	}

	if cfg.ServerSecret != "testsecret1234567890123456789012" {
		t.Errorf("Expected SERVER_SECRET to be testsecret1234567890123456789012, got %s", cfg.ServerSecret)
	}

	if cfg.InitialUser != "tester" {
		t.Errorf("Expected INITIAL_USER to be tester, got %s", cfg.InitialUser)
	}

	// Test fallback
	_ = os.Unsetenv("REDIS_PORT")
	cfg2 := LoadConfig()
	if cfg2.RedisPort != "6379" {
		t.Errorf("Expected default REDIS_PORT 6379, got %s", cfg2.RedisPort)
	}
}

func TestGetEnvHelpers(t *testing.T) {
	_ = os.Setenv("TEST_INT", "123")
	_ = os.Setenv("TEST_BOOL", "true")
	_ = os.Setenv("TEST_SLICE", "a,b,c")

	if v := getEnvInt("TEST_INT", 0); v != 123 {
		t.Errorf("getEnvInt failed, got %d", v)
	}
	if v := getEnvBool("TEST_BOOL", false); v != true {
		t.Errorf("getEnvBool failed")
	}
	vSlice := getEnvSlice("TEST_SLICE", []string{})
	if len(vSlice) != 3 || vSlice[0] != "a" {
		t.Errorf("getEnvSlice failed")
	}

	// Fallbacks
	if v := getEnvInt("NONEXISTENT", 456); v != 456 {
		t.Errorf("getEnvInt fallback failed")
	}
}

func TestIsAllowedHost(t *testing.T) {
	cfg := &Config{
		CookieDomains: []string{"example.com", "other.org", ".dotprefix.com"},
		AllowedHosts:  []string{"localhost", "127.0.0.1", "::1"},
	}

	tests := []struct {
		host     string
		expected bool
	}{
		{"example.com", true},
		{"app.example.com", true},
		{"sub.app.example.com", true},
		{"other.org", true},
		{"localhost", true},
		{"127.0.0.1", true},
		{"127.0.0.1:8080", true},
		{"::1", true},
		{"[::1]", true},
		{"[::1]:8080", true},
		{"dotprefix.com", true},
		{"app.dotprefix.com", true},
		{"evil.com", false},
		{"notexample.com", false},
		{"example.com.evil.com", false},
		{"example.com..", true},
		{"..example.com", true},
		{".example.com.", true},
		{"   example.com   ", true},
		{"", false},
		{"   ", false},
		{"example.com.", true},
		{".example.com", true},
		{"app.example.com.", true},
		{"evilexample.com", false},
		{"evil-example.com", false},
		{"not-other.org", false},
		{"app.not-other.org", false},
		{"http://example.com", false},
	}

	for _, tt := range tests {
		if got := cfg.IsAllowedHost(tt.host); got != tt.expected {
			t.Errorf("IsAllowedHost(%q) = %v; want %v", tt.host, got, tt.expected)
		}
	}
}

func TestCSPFormActionSources(t *testing.T) {
	cfg := &Config{
		AllowedHosts: []string{
			"home.example.com",
			"HOME.example.com:443",
			"localhost",
			"[::1]",
			"bücher.example",
			"evil.example; form-action *",
			"https://url.example",
		},
		CookieDomains: []string{
			".example.com",
			"other.org",
			"example.com",
			"com",
			"*.wild.example",
			"other.org/path",
		},
	}

	want := []string{
		"'self'",
		"https://home.example.com",
		"https://localhost",
		"https://[::1]",
		"https://xn--bcher-kva.example",
		"https://example.com",
		"https://*.example.com",
		"https://other.org",
		"https://*.other.org",
	}
	if got := cfg.CSPFormActionSources(); !slices.Equal(got, want) {
		t.Fatalf("CSPFormActionSources() = %q; want %q", got, want)
	}
}

func TestCSPFormActionSourcesDefaultsToSelf(t *testing.T) {
	cfg := &Config{
		AllowedHosts:  []string{"bad host", "example.com/path"},
		CookieDomains: []string{"com", "co.uk", ""},
	}

	want := []string{"'self'"}
	if got := cfg.CSPFormActionSources(); !slices.Equal(got, want) {
		t.Fatalf("CSPFormActionSources() = %q; want %q", got, want)
	}
}

func TestIsCountryAllowed(t *testing.T) {
	tests := []struct {
		name             string
		allowedCountries []string
		country          string
		want             bool
	}{
		{"Empty list allowed all", []string{}, "US", true},
		{"Exact match", []string{"US", "GB"}, "US", true},
		{"Case insensitive match", []string{"us", "gb"}, "US", true},
		{"Case insensitive match 2", []string{"US", "GB"}, "gb", true},
		{"No match", []string{"US", "GB"}, "FR", false},
		{"Empty country input", []string{"US", "GB"}, "", false},
		{"Internal access match", []string{"Internal", "US"}, "Internal", true},
		{"Internal access case insensitive", []string{"internal", "us"}, "Internal", true},
		{"Tailscale access match", []string{"Tailscale", "US"}, "Tailscale", true},
		{"Unknown country match", []string{"unknown", "US"}, "unknown", true},
		{"Whitespace in allowed list", []string{" US ", "GB"}, "US", true},
		{"Whitespace in input", []string{"US", "GB"}, " US ", true},
		{"Whitespace in both", []string{" US ", "GB"}, " US ", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{AllowedCountries: tt.allowedCountries}
			if got := cfg.IsCountryAllowed(tt.country); got != tt.want {
				t.Errorf("IsCountryAllowed(%s) with allowed %v = %v, want %v", tt.country, tt.allowedCountries, got, tt.want)
			}
		})
	}
}

func TestIsIPAllowed(t *testing.T) {
	cfg := &Config{}
	tests := []struct {
		name        string
		ipStr       string
		allowedList []string
		want        bool
	}{
		{"Invalid IP", "not-an-ip", []string{"127.0.0.1"}, false},
		{"Empty IP", "", []string{"127.0.0.1"}, false},
		{"Empty allowed list", "127.0.0.1", []string{}, false},
		{"Exact match IPv4", "127.0.0.1", []string{"127.0.0.1"}, true},
		{"Exact match IPv6", "::1", []string{"::1"}, true},
		{"CIDR match IPv4", "192.168.1.5", []string{"192.168.1.0/24"}, true},
		{"CIDR match IPv6", "2001:db8::1", []string{"2001:db8::/32"}, true},
		{"No match", "1.1.1.1", []string{"127.0.0.1", "192.168.1.0/24"}, false},
		{"Invalid CIDR in list", "127.0.0.1", []string{"invalid/cidr"}, false},
		{"Mixed list match", "192.168.1.5", []string{"127.0.0.1", "192.168.1.0/24"}, true},
		{"IPv4-mapped IPv6 match", "::ffff:127.0.0.1", []string{"127.0.0.1"}, true},
		{"IPv4-mapped IPv6 match reversed", "127.0.0.1", []string{"::ffff:127.0.0.1"}, true},
		{"Expanded IPv6 match", "0:0:0:0:0:0:0:1", []string{"::1"}, true},
		{"Compressed IPv6 match", "::1", []string{"0:0:0:0:0:0:0:1"}, true},
		{"CIDR IPv4-mapped IPv6 match", "::ffff:192.168.1.5", []string{"192.168.1.0/24"}, true},
		{"CIDR match with host bits set", "192.168.1.5", []string{"192.168.1.5/24"}, true},
		{"IPv4 in IPv6 range match", "2001:db8::1", []string{"2001:db8::/32"}, true},
		{"Mismatch IPv4 and IPv6", "127.0.0.1", []string{"::1"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cfg.IsIPAllowed(tt.ipStr, tt.allowedList); got != tt.want {
				t.Errorf("IsIPAllowed() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsClientAllowed(t *testing.T) {
	allowed := []string{"10.0.0.5"}
	legacy := &Config{}
	explicit := &Config{TrustedProxies: []string{"172.27.0.0/16"}}
	tests := []struct {
		name               string
		cfg                *Config
		clientIP, peerAddr string
		want               bool
	}{
		{"legacy: direct allowed client", legacy, "10.0.0.5", "10.0.0.5:4000", true},
		// A LAN client claims the allowed address through X-Forwarded-For.
		{"legacy: forged forwarded address", legacy, "10.0.0.5", "192.168.1.9:4000", false},
		{"legacy: disallowed client", legacy, "192.168.1.9", "192.168.1.9:4000", false},
		{"explicit: allowed client via trusted proxy", explicit, "10.0.0.5", "172.27.0.2:4000", true},
		{"explicit: disallowed client via trusted proxy", explicit, "203.0.113.7", "172.27.0.2:4000", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.IsClientAllowed(tt.clientIP, tt.peerAddr, allowed); got != tt.want {
				t.Errorf("IsClientAllowed() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNormalizeHostname(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"EXAMPLE.COM", "example.com"},
		{"  example.com  ", "example.com"},
		{"example.com:8080", "example.com"},
		{"127.0.0.1", "127.0.0.1"},
		{"127.0.0.1:80", "127.0.0.1"},
		{"::1", "::1"},
		{"[::1]", "::1"},
		{"[::1]:443", "::1"},
		{"example.com..", "example.com"},
		{"..example.com", "example.com"},
		{".example.com.", "example.com"},
		{"", ""},
		{".", ""},
		{"...", ""},
	}

	for _, tt := range tests {
		if got := normalizeHostname(tt.input); got != tt.expected {
			t.Errorf("normalizeHostname(%s) = %s; want %s", tt.input, got, tt.expected)
		}
	}
}

func TestValidateLimits(t *testing.T) {
	c := LoadConfig()
	require.NoError(t, c.ValidateLimits())
	bad := *c
	bad.RateLimitLoginDecay = 0
	assert.Error(t, bad.ValidateLimits())
	bad = *c
	bad.RateLimitValidateDecay = 604801
	assert.Error(t, bad.ValidateLimits())
	bad = *c
	bad.RateLimitLoginFailIPMax = 0
	assert.Error(t, bad.ValidateLimits())
	bad = *c
	bad.TokenValidityMinutes = 0
	assert.Error(t, bad.ValidateLimits())
}

func TestIsAllowedHostRejectsInvalidLabels(t *testing.T) {
	c := &Config{CookieDomains: []string{"example.com"}}
	assert.True(t, c.IsAllowedHost("app.example.com"))
	assert.False(t, c.IsAllowedHost("evil\\.example.com"))
	assert.False(t, c.IsAllowedHost("a;b.example.com"))
}
