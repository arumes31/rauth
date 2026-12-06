package core

import (
	"net/netip"
	"slices"
	"strings"
)

// Tailscale assigns node addresses from these ranges only.
var tailscaleRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// TailscaleBypassAddrs parses AUTH_BYPASS_TAILSCALE_IPS. Only single addresses
// (optionally written as /32 or /128) inside the Tailscale ranges are valid, so
// a typo cannot open forward-auth to a network or the internet.
func TailscaleBypassAddrs(raw []string) (valid []netip.Addr, invalid []string) {
	for _, entry := range raw {
		text := strings.TrimSpace(entry)
		addr, err := netip.ParseAddr(text)
		if err != nil {
			prefix, perr := netip.ParsePrefix(text)
			if perr != nil || prefix.Bits() != prefix.Addr().BitLen() {
				invalid = append(invalid, entry)
				continue
			}
			addr = prefix.Addr()
		}
		addr = addr.Unmap()
		if addr.Zone() != "" || !slices.ContainsFunc(tailscaleRanges, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			invalid = append(invalid, entry)
			continue
		}
		valid = append(valid, addr)
	}
	return valid, invalid
}

// IsTailscaleBypassSource reports whether a forward-auth request comes from a
// Tailscale host listed in AUTH_BYPASS_TAILSCALE_IPS, such as an uptime
// monitor. clientIP must be the address the IP extractor resolved. The list is
// only honoured with TRUSTED_PROXIES set and the peer inside it: in legacy mode
// any private peer may set forwarding headers and so claim a listed address.
func (cfg *Config) IsTailscaleBypassSource(clientIP, remoteAddr string) bool {
	if cfg == nil || len(cfg.AuthBypassTailscaleIPs) == 0 || len(cfg.TrustedProxies) == 0 || !cfg.IsTrustedProxyPeer(remoteAddr) {
		return false
	}
	ip, err := netip.ParseAddr(clientIP)
	if err != nil {
		return false
	}
	valid, _ := TailscaleBypassAddrs(cfg.AuthBypassTailscaleIPs)
	return slices.Contains(valid, ip.Unmap())
}
