package core

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTailscaleBypassAddrs(t *testing.T) {
	valid, invalid := TailscaleBypassAddrs([]string{
		"100.64.160.58", " 100.127.255.254/32 ", "fd7a:115c:a1e0::1", "fd7a:115c:a1e0::2/128",
		"100.64.0.0/10", "192.168.3.122", "100.128.0.1", "0.0.0.0/0", "fe80::1%eth0", "nonsense", "",
	})
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("100.64.160.58"), netip.MustParseAddr("100.127.255.254"),
		netip.MustParseAddr("fd7a:115c:a1e0::1"), netip.MustParseAddr("fd7a:115c:a1e0::2"),
	}, valid)
	assert.Equal(t, []string{"100.64.0.0/10", "192.168.3.122", "100.128.0.1", "0.0.0.0/0", "fe80::1%eth0", "nonsense", ""}, invalid)
}

func TestIsTailscaleBypassSource(t *testing.T) {
	cfg := &Config{AuthBypassTailscaleIPs: []string{"100.64.160.58"}, TrustedProxies: []string{"10.253.42.3"}}
	assert.True(t, cfg.IsTailscaleBypassSource("100.64.160.58", "10.253.42.3:41000"))
	assert.True(t, cfg.IsTailscaleBypassSource("::ffff:100.64.160.58", "10.253.42.3:41000"))
	assert.False(t, cfg.IsTailscaleBypassSource("100.64.160.59", "10.253.42.3:41000"), "unlisted host")
	assert.False(t, cfg.IsTailscaleBypassSource("100.64.160.58", "192.168.3.50:41000"), "peer is not a trusted proxy")
	assert.False(t, cfg.IsTailscaleBypassSource("garbage", "10.253.42.3:41000"))

	rangeOnly := &Config{AuthBypassTailscaleIPs: []string{"100.64.160.58"}, TrustedProxies: []string{"10.0.0.0/8"}}
	assert.False(t, rangeOnly.IsTailscaleBypassSource("100.64.160.58", "10.253.42.3:41000"), "peer trusted only via a range could be any host on it")
	mixed := &Config{AuthBypassTailscaleIPs: []string{"100.64.160.58"}, TrustedProxies: []string{"10.0.0.0/8", "10.253.42.3"}}
	assert.False(t, mixed.IsTailscaleBypassSource("100.64.160.58", "10.253.42.3:41000"), "a range in the list lets its hosts forge X-Forwarded-For hops")
	singleCIDR := &Config{AuthBypassTailscaleIPs: []string{"100.64.160.58"}, TrustedProxies: []string{"10.253.42.3/32", "10.253.43.3"}}
	assert.True(t, singleCIDR.IsTailscaleBypassSource("100.64.160.58", "10.253.42.3:41000"))

	proxyListed := &Config{AuthBypassTailscaleIPs: []string{"100.100.1.1"}, TrustedProxies: []string{"100.100.1.1"}}
	assert.False(t, proxyListed.IsTailscaleBypassSource("100.100.1.1", "100.100.1.1:41000"), "peer fallback without forwarded client must not qualify")
}

func TestBypassTargetResolvable(t *testing.T) {
	assert.True(t, BypassTargetResolvable("app.example.com", "/"))
	assert.True(t, BypassTargetResolvable("App.Example.com:443", "/api/health?x=1"))
	assert.True(t, BypassTargetResolvable("app.example.com", "//health"))
	assert.False(t, BypassTargetResolvable("", "/"), "missing host")
	assert.False(t, BypassTargetResolvable("bad host!", "/"), "unparseable host")
	assert.False(t, BypassTargetResolvable("app.example.com", ""), "missing URI")
	assert.False(t, BypassTargetResolvable("app.example.com", "/a/../admin"), "dot segments")
	assert.False(t, BypassTargetResolvable("app.example.com", "//a/../admin"), "dot segments")
	assert.False(t, BypassTargetResolvable("app.example.com", "/files/a;b"), "path parameters")
	assert.False(t, BypassTargetResolvable("app.example.com", "/files/a%252fb"), "double encoding")

	legacy := &Config{AuthBypassTailscaleIPs: []string{"100.64.160.58"}}
	assert.False(t, legacy.IsTailscaleBypassSource("100.64.160.58", "127.0.0.1:41000"), "legacy mode lets any private peer forge the client IP")

	var none *Config
	assert.False(t, none.IsTailscaleBypassSource("100.64.160.58", "10.253.42.3:41000"))
}
