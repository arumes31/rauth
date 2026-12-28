package core

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// validateFeedURL never resolves or fetches a URL. The dialer separately checks
// every DNS result and connects to those exact addresses, including redirects.
func validateFeedURL(raw string) (*url.URL, error) {
	if len(raw) > 2048 {
		return nil, userError("feed URL is too long")
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, userError("use an HTTPS feed URL without credentials or fragment")
	}
	if strings.ContainsAny(u.Host, "\\\r\n\t%") {
		return nil, userError("invalid feed host")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !publicFeedAddress(ip) {
		return nil, userError("feed destination is not public")
	}
	if port := u.Port(); port != "" {
		if _, err := net.LookupPort("tcp", port); err != nil {
			return nil, userError("invalid feed port")
		}
	}
	return u, nil
}

var disallowedFeedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("2001:10::/28"), netip.MustParsePrefix("2001:20::/28"),
}

func publicFeedAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Zone() != "" {
		return false
	}
	for _, prefix := range disallowedFeedNets {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

type feedResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type feedDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func dialPublicFeed(resolver feedResolver, dialer feedDialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, userError("invalid feed destination")
		}
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, userError("feed DNS lookup failed")
		}
		for _, ip := range ips {
			if !publicFeedAddress(ip) {
				return nil, userError("feed DNS includes a non-public destination")
			}
		}
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		return nil, userError("could not connect to feed destination")
	}
}
func newFeedClient() *http.Client {
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialPublicFeed(net.DefaultResolver, &net.Dialer{Timeout: 5 * time.Second}),
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
	}
	return &http.Client{
		Timeout: 2 * time.Minute, Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return userError("too many feed redirects")
			}
			_, err := validateFeedURL(req.URL.String())
			return err
		},
	}
}
func fetchIPFeed(ctx context.Context, client *http.Client, raw string) ([]byte, error) {
	u, err := validateFeedURL(raw)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, userError("invalid feed request")
	}
	request.Header.Set("Accept", "text/plain, application/json;q=0.9, application/octet-stream;q=0.8")
	response, err := client.Do(request)
	if err != nil {
		return nil, userError("feed HTTPS request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, userError("feed server did not return HTTP 200")
	}
	if strings.Contains(strings.ToLower(response.Header.Get("Content-Type")), "text/html") {
		return nil, userError("feed server returned HTML")
	}
	if response.ContentLength > int64(MaxFeedBytes) {
		return nil, userError("feed exceeds download size limit")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(MaxFeedBytes)+1))
	if err != nil {
		return nil, userError("failed reading feed response")
	}
	if len(body) > MaxFeedBytes {
		return nil, userError("feed exceeds download size limit")
	}
	return body, nil
}
