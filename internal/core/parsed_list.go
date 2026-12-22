package core

import (
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
)

// parsedList memoizes the parse of one configuration list. Hot paths call it
// per request; the config rarely changes, so a single entry suffices.
type parsedList[T any] struct {
	last atomic.Pointer[parsedEntry[T]]
}

type parsedEntry[T any] struct {
	raw []string
	v   T
}

// get returns parse(raw), reusing the previous result while raw is equal.
func (p *parsedList[T]) get(raw []string, parse func([]string) T) T {
	if e := p.last.Load(); e != nil && slices.Equal(e.raw, raw) {
		return e.v
	}
	v := parse(raw)
	p.last.Store(&parsedEntry[T]{raw: slices.Clone(raw), v: v})
	return v
}

// proxyList is TRUSTED_PROXIES as prefixes (single addresses as /32, /128).
type proxyList struct {
	prefixes   []netip.Prefix
	singleAddr bool
}

var trustedProxyCache, tailscaleBypassCache = parsedList[proxyList]{}, parsedList[[]netip.Addr]{}

func parseProxyList(raw []string) proxyList {
	out := proxyList{singleAddr: SingleAddressProxies(raw)}
	for _, entry := range raw {
		// Same accepted forms as IsIPAllowed: a CIDR, or an exact address.
		if strings.Contains(entry, "/") {
			if prefix, err := netip.ParsePrefix(entry); err == nil {
				// Peers are unmapped, so an IPv4-mapped prefix must be too.
				if a := prefix.Addr(); a.Is4In6() && prefix.Bits() >= 96 {
					prefix = netip.PrefixFrom(a.Unmap(), prefix.Bits()-96)
				}
				out.prefixes = append(out.prefixes, prefix.Masked())
			}
		} else if addr, err := netip.ParseAddr(entry); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			out.prefixes = append(out.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

func (l proxyList) contains(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	return slices.ContainsFunc(l.prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func validTailscaleBypassAddrs(raw []string) []netip.Addr {
	valid, _ := TailscaleBypassAddrs(raw)
	return valid
}
