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

	legacy := &Config{AuthBypassTailscaleIPs: []string{"100.64.160.58"}}
	assert.False(t, legacy.IsTailscaleBypassSource("100.64.160.58", "127.0.0.1:41000"), "legacy mode lets any private peer forge the client IP")

	var none *Config
	assert.False(t, none.IsTailscaleBypassSource("100.64.160.58", "10.253.42.3:41000"))
}
