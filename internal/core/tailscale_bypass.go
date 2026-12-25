package core

import (
	"net"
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
// The client must be a forwarded address: when the extractor fell back to the
// proxy peer itself (no forwarding headers), the request never qualifies.
func (cfg *Config) IsTailscaleBypassSource(clientIP, remoteAddr string) bool {
	if cfg == nil || len(cfg.AuthBypassTailscaleIPs) == 0 || !trustedProxyCache.get(cfg.TrustedProxies, parseProxyList).singleAddr || !cfg.IsTrustedProxyPeer(remoteAddr) {
		return false
	}
	peer, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		peer = remoteAddr
	}
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(clientIP)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	if peerAddr.Unmap() == ip {
		return false
	}
	return slices.Contains(tailscaleBypassCache.get(cfg.AuthBypassTailscaleIPs, validTailscaleBypassAddrs), ip)
}

// SingleAddressProxies reports whether TRUSTED_PROXIES is non-empty and names
// only single addresses (optionally /32 or /128). With any network range in the
// list, a host inside it could reach rauth directly, or be skipped as a
// trusted X-Forwarded-For hop, and so forge the client address; the source
// bypass is then disabled.
func SingleAddressProxies(proxies []string) bool {
	for _, raw := range proxies {
		text := strings.TrimSpace(raw)
		if _, err := netip.ParseAddr(text); err == nil {
			continue
		}
		prefix, err := netip.ParsePrefix(text)
		if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
			return false
		}
	}
	return len(proxies) > 0
}

// BypassTargetResolvable reports whether the host and URI a proxy reported on
// the auth subrequest are usable policy targets, so URL policies were
// evaluated before any source-based anonymous grant.
func BypassTargetResolvable(rawHost, rawURI string) bool {
	if normalizeRequestHost(rawHost) == "" {
		return false
	}
	// Monitors may have a doubled slash. SelectBypassRule refuses it on a host with path rules.
	if strings.HasPrefix(rawURI, "//") {
		rawURI = "/" + strings.TrimLeft(rawURI, "/")
	}
	_, ok := safeRequestPath(rawURI)
	return ok
}
