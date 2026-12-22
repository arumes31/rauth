package core

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParsedProxyListMatchesIsIPAllowed(t *testing.T) {
	cfg := &Config{}
	list := []string{"10.0.0.0/8", "192.168.1.5", "2001:db8::1", "bad"}
	var cache parsedList[proxyList]
	for _, ip := range []string{"10.1.2.3", "11.0.0.1", "192.168.1.5", "::ffff:192.168.1.5", "2001:db8::1", "2001:db8::2", "nope"} {
		assert.Equal(t, cfg.IsIPAllowed(ip, list), cache.get(list, parseProxyList).contains(ip), ip)
	}
	mapped := []string{"::ffff:192.168.1.5/128", "::ffff:10.0.0.0/120"}
	for _, ip := range []string{"192.168.1.5", "::ffff:192.168.1.5", "10.0.0.7", "10.0.1.7"} {
		assert.Equal(t, cfg.IsIPAllowed(ip, mapped), parseProxyList(mapped).contains(ip), "mapped "+ip)
	}
	// Single-address classification and mapped-peer matching stay as before.
	for _, l := range [][]string{{"192.0.2.10/32"}, {"2001:db8::1/128"}, {"10.0.0.0/8"}} {
		assert.Equal(t, SingleAddressProxies(l), parseProxyList(l).singleAddr, l[0])
	}
	assert.True(t, (&Config{TrustedProxies: []string{"192.0.2.10/32"}}).IsTrustedProxyPeer("[::ffff:192.0.2.10]:443"))
	// A changed list with equal length must not reuse the cached parse.
	other := []string{"11.0.0.0/8", "192.168.1.5", "2001:db8::1", "bad"}
	assert.True(t, cache.get(other, parseProxyList).contains("11.0.0.1"))
	assert.False(t, cache.get(other, parseProxyList).contains("10.1.2.3"))
}

func TestBoundedFeedTextASCIIAndUTF8(t *testing.T) {
	assert.Equal(t, "abc", boundedFeedText("abcdef", 3))
	assert.Equal(t, "ab", boundedFeedText("ab", 3))
	assert.Equal(t, "äöü", boundedFeedText("äöüß", 3))
}
