package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func enabledWAF(t *testing.T, ids ...string) *compiledWAF {
	t.Helper()
	c := DefaultWAFConfig()
	for i := range c.Rules {
		for _, id := range ids {
			if c.Rules[i].ID == id {
				c.Rules[i].Enabled = true
			}
		}
	}
	w, err := compileWAF(c)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func wafReq(uri string, headers ...string) WAFRequest {
	h := http.Header{}
	h.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
	h.Set("Accept-Language", "en")
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i+1] == "" {
			h.Del(headers[i])
		} else {
			h.Set(headers[i], headers[i+1])
		}
	}
	return WAFRequest{Host: "app.example.com", URI: uri, Method: h.Get("X-Forwarded-Method"), UserAgent: h.Get("User-Agent"), Header: h}
}

func TestBuiltinWAFRulesAreValidAndDisabled(t *testing.T) {
	c, err := NormalizeWAFConfig(DefaultWAFConfig())
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enabled || len(c.Rules) == 0 {
		t.Fatalf("default config: %+v", c)
	}
	for _, r := range c.Rules {
		if len(r.Match.Feeds)+len(r.Match.NotInFeeds) > 0 { // feed rules are checked in TestWAFFeedRules
			continue
		}
		if r.Enabled || !r.Builtin || r.Action != WAFActionChallenge || r.Mode != WAFModeEnforce {
			t.Errorf("template %s must ship disabled, enforce, challenge: %+v", r.ID, r)
		}
	}
	if v := enabledWAF(t).evaluate(wafReq("/.env")); v.Enforce || len(v.Logged) > 0 {
		t.Fatalf("defaults acted: %+v", v)
	}
}

func TestWAFTemplatesMatch(t *testing.T) {
	cases := []struct {
		rule    string
		req     WAFRequest
		matched bool
	}{
		{"scanner-paths", wafReq("/.env"), true},
		{"scanner-paths", wafReq("/.env.bak"), true},
		{"scanner-paths", wafReq("/.git/config"), true},
		{"scanner-paths", wafReq("/WP-ADMIN/install.php"), true},
		{"scanner-paths", wafReq("/%2egit/HEAD"), true},
		{"scanner-paths", wafReq("/%252e%2565nv"), true},
		{"scanner-paths", wafReq("/.environment"), false},
		{"scanner-paths", wafReq("/pmax"), false},
		{"scanner-paths", wafReq("/app/.env"), false},
		{"script-extensions", wafReq("/index.php?x=1"), true},
		{"script-extensions", wafReq("/index.phpx"), false},
		{"script-extensions", wafReq("/shell.php/extra"), true},
		{"script-extensions", wafReq("/x.php;jsessionid=1"), true},
		{"scanner-paths", wafReq("/.env;v=1"), true},
		{"scanner-paths", wafReq("https://app.example.com/.git/config"), true},
		{"scanner-paths", wafReq("/%2egit/config%zz"), true},
		{"uri-attacks", wafReq("/a?q=%3cscript%3e&x=%zz"), true},
		{"uri-attacks", wafReq("/?pad=" + strings.Repeat("A", 20000) + "&q=${jndi:ldap://x}"), true},
		{"uri-attacks", wafReq("/a?f=../../etc/passwd"), true},
		{"uri-attacks", wafReq("/a?f=%252e%252e%252fetc"), true},
		{"uri-attacks", wafReq("/a?f=%25252e%25252e%25252f"), false}, // triple encoding is not decoded
		{"uri-attacks", wafReq("/a?q=%24%7Bjndi%3Aldap%3A%2F%2Fx%7D"), true},
		{"uri-attacks", wafReq("/a?q=%2524%257Bjndi%253A"), true},
		{"uri-attacks", wafReq("/search?q=hello+world"), false},
		{"unusual-methods", wafReq("/", "X-Forwarded-Method", "TRACE"), true},
		{"unusual-methods", wafReq("/"), false},
		{"unusual-methods", wafReq("/", "X-Forwarded-Method", "GET"), false},
		{"scanner-agents", wafReq("/", "User-Agent", "sqlmap/1.8"), true},
		{"scanner-agents", wafReq("/"), false},
		{"empty-agent", wafReq("/", "User-Agent", ""), true},
		{"empty-agent", wafReq("/"), false},
		{"fake-browser", wafReq("/", "Accept-Language", ""), true},
		{"fake-browser", wafReq("/"), false},
		{"fake-browser", wafReq("/", "User-Agent", "curl/8", "Accept-Language", ""), false},
	}
	for _, tc := range cases {
		w := enabledWAF(t, tc.rule)
		v := w.evaluate(tc.req)
		if got := v.Enforce && v.Rule == tc.rule; got != tc.matched {
			t.Errorf("%s on %q: matched=%v want %v (%+v)", tc.rule, tc.req.URI, got, tc.matched, v)
		}
	}
	ipHost := wafReq("/")
	ipHost.Host = "203.0.113.9"
	if v := enabledWAF(t, "host-is-ip").evaluate(ipHost); !v.Enforce {
		t.Error("host-is-ip did not match an IP host")
	}
	if v := enabledWAF(t, "host-is-ip").evaluate(wafReq("/")); v.Enforce {
		t.Error("host-is-ip matched a name")
	}
}

func TestWAFModesHostsAndOverrides(t *testing.T) {
	c := DefaultWAFConfig()
	c.Rules = append(c.Rules,
		WAFRule{ID: "watch-admin", Name: "Watch admin", Enabled: true, Mode: WAFModeLog, Action: WAFActionDeny, Match: WAFMatch{PathPrefixes: []string{"/admin"}}},
		WAFRule{ID: "deny-admin", Name: "Deny admin", Enabled: true, Mode: WAFModeEnforce, Action: WAFActionDeny, Hosts: []string{"*.example.com"}, Match: WAFMatch{PathPrefixes: []string{"/admin"}}},
	)
	c.Hosts = []WAFHost{{Host: "php.example.com", DisabledRules: []string{"deny-admin"}, FailClosed: true}, {Host: "off.example.com", Disabled: true}}
	w, err := compileWAF(c)
	if err != nil {
		t.Fatal(err)
	}
	v := w.evaluate(wafReq("/admin"))
	if !v.Enforce || v.Rule != "deny-admin" || v.Action != WAFActionDeny || len(v.Logged) != 1 || v.Logged[0] != "watch-admin" {
		t.Fatalf("app host: %+v", v)
	}
	r := wafReq("/admin")
	r.Host = "php.example.com"
	if v := w.evaluate(r); v.Enforce || !v.FailClosed || len(v.Logged) != 1 {
		t.Fatalf("host override: %+v", v)
	}
	r.Host = "off.example.com"
	if v := w.evaluate(r); v.Enforce || len(v.Logged) != 0 {
		t.Fatalf("disabled host: %+v", v)
	}
	r.Host = "example.org"
	if v := w.evaluate(r); v.Enforce {
		t.Fatalf("rule outside its hosts: %+v", v)
	}
	c.Enabled = false
	off, _ := compileWAF(c)
	if v := off.evaluate(wafReq("/admin")); v.Enforce || len(v.Logged) != 0 {
		t.Fatalf("disabled WAF acted: %+v", v)
	}
}

func TestNormalizeWAFConfigRejects(t *testing.T) {
	base := func(m func(*WAFConfig)) WAFConfig {
		c := WAFConfig{Enabled: true, Rules: []WAFRule{{ID: "r1", Name: "R", Mode: WAFModeEnforce, Action: WAFActionDeny, Match: WAFMatch{PathPrefixes: []string{"/x"}}}}}
		m(&c)
		return c
	}
	bad := map[string]WAFConfig{
		"no condition":   base(func(c *WAFConfig) { c.Rules[0].Match = WAFMatch{} }),
		"bad id":         base(func(c *WAFConfig) { c.Rules[0].ID = "Bad ID" }),
		"duplicate id":   base(func(c *WAFConfig) { c.Rules = append(c.Rules, c.Rules[0]) }),
		"bad mode":       base(func(c *WAFConfig) { c.Rules[0].Mode = "block" }),
		"bad action":     base(func(c *WAFConfig) { c.Rules[0].Action = "ban" }),
		"relative path":  base(func(c *WAFConfig) { c.Rules[0].Match.PathPrefixes = []string{"x"} }),
		"bad method":     base(func(c *WAFConfig) { c.Rules[0].Match.Methods = []string{"GE T"} }),
		"bad header":     base(func(c *WAFConfig) { c.Rules[0].Match.HeadersMissing = []string{"x:y"} }),
		"bad host":       base(func(c *WAFConfig) { c.Rules[0].Hosts = []string{"bad host"} }),
		"long value":     base(func(c *WAFConfig) { c.Rules[0].Match.URIContains = []string{strings.Repeat("a", 200)} }),
		"unknown rule":   base(func(c *WAFConfig) { c.Hosts = []WAFHost{{Host: "a.example.com", DisabledRules: []string{"nope"}}} }),
		"duplicate host": base(func(c *WAFConfig) { c.Hosts = []WAFHost{{Host: "a.example.com"}, {Host: "A.example.com"}} }),
	}
	for name, c := range bad {
		if _, err := NormalizeWAFConfig(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	n, err := NormalizeWAFConfig(base(func(c *WAFConfig) {
		c.Rules[0].Match.Methods = []string{"delete", "DELETE", " "}
		c.Rules[0].Match.Extensions = []string{"PHP"}
		c.Rules[0].Match.HeadersMissing = []string{"accept-language"}
	}))
	if err != nil {
		t.Fatal(err)
	}
	m := n.Rules[0].Match
	if len(m.Methods) != 1 || m.Methods[0] != "DELETE" || m.Extensions[0] != ".php" || m.HeadersMissing[0] != "Accept-Language" {
		t.Fatalf("not canonical: %+v", m)
	}
}

func TestWAFExemptAndKillSwitch(t *testing.T) {
	cfg := &Config{TrustedProxies: []string{"198.51.100.7"}}
	for _, ip := range []string{"10.1.2.3", "192.168.1.1", "100.64.99.1", "127.0.0.1", "fd7a:115c:a1e0::1", "198.51.100.7", "not-an-ip"} {
		if !WAFExempt(cfg, ip) {
			t.Errorf("%s must be exempt", ip)
		}
	}
	if WAFExempt(cfg, "203.0.113.50") {
		t.Error("public client exempt")
	}
	prev := activeWAF.Load()
	t.Cleanup(func() { activeWAF.Store(prev); SetWAFKillSwitch(false) })
	activeWAF.Store(enabledWAF(t, "scanner-paths"))
	if v, err := EvaluateWAF(context.Background(), wafReq("/.env")); err != nil || !v.Enforce {
		t.Fatalf("enabled rule: %+v %v", v, err)
	}
	SetWAFKillSwitch(true)
	if v, _ := EvaluateWAF(context.Background(), wafReq("/.env")); v.Enforce {
		t.Fatal("kill switch ignored")
	}
}

func TestWAFHostsAndSkips(t *testing.T) {
	for raw, want := range map[string]string{"App.Example.com:443": "app.example.com", "[2001:db8::1]:8443": "2001:db8::1", "203.0.113.9": "203.0.113.9", "bad_host": "bad_host", "": ""} {
		if got := wafHost(raw); got != want {
			t.Errorf("wafHost(%q) = %q, want %q", raw, got, want)
		}
	}
	v6 := wafReq("/")
	v6.Host = wafHost("[2001:db8::1]")
	if v := enabledWAF(t, "host-is-ip").evaluate(v6); !v.Enforce {
		t.Error("IPv6 host not matched")
	}
	if !WAFSkipsPath("/_rauth/start?rd=/") || WAFSkipsPath("/_rauth/../.env") || WAFSkipsPath("/app/_rauth/x") || WAFSkipsPath("/_RAUTH/start") || WAFSkipsPath("/_rauth/private") ||
		WAFSkipsPath("/foo/../_rauth/start") || WAFSkipsPath("/_rauth/%73tart") || WAFSkipsPath("//_rauth/start") {
		t.Error("WAFSkipsPath must match only the exact raw route")
	}
	c := DefaultWAFConfig()
	c.Hosts = []WAFHost{{Host: "*.example.com"}, {Host: "*.sub.example.com", Disabled: true}}
	w, err := compileWAF(c)
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := w.hostSetting("a.sub.example.com"); !h.Disabled {
		t.Error("the most specific wildcard must win")
	}
	big := DefaultWAFConfig()
	vals := make([]string, 64)
	for j := range vals {
		vals[j] = strings.Repeat("x", 120) + string(rune('a'+j%26)) + string(rune('a'+j/26))
	}
	for i := range 20 { // 20 rules stay under the rule limit, so only the size cap can refuse
		big.Rules = append(big.Rules, WAFRule{ID: "big-" + string(rune('a'+i)), Name: "R", Mode: WAFModeLog, Action: WAFActionDeny, Match: WAFMatch{URIContains: vals}})
	}
	if _, err := NormalizeWAFConfig(big); err == nil {
		t.Error("an oversized policy was accepted")
	}
	cfg := &Config{CloudflareIPRanges: []string{"198.18.0.0/15"}}
	if !WAFExempt(cfg, "198.18.4.4") {
		t.Error("configured Cloudflare ranges must be exempt")
	}
}

func TestWAFFeedRules(t *testing.T) {
	on := map[string]bool{}
	for _, r := range BuiltinWAFRules() {
		if len(r.Match.Feeds) > 0 {
			on[r.ID] = r.Enabled
		}
	}
	if !on["feed-spamhaus-drop"] || !on["feed-firehol-l1"] || !on["feed-datacenter"] || on["feed-feodo"] || on["feed-ipsum-3"] || on["feed-tor-exits"] {
		t.Fatalf("default feed states wrong: %v", on)
	}
	if enabled, ok := on["feed-netapi"]; !ok || enabled {
		t.Fatalf("feed-netapi must exist and ship switched off: %v", on)
	}
	index, _, err := parseFeed([]byte("; Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n2001:db8::/32 ; SBL1\n"), false)
	if err != nil || index.count != 2 {
		t.Fatalf("semicolon comments: %v", err)
	}
	_, normalized, err := parseFeed([]byte("224.0.0.0/3\n0.0.0.0/8\n203.0.113.0/24\n::/8\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(withoutWideEntries(normalized)); got != "0.0.0.0/8\n203.0.113.0/24" {
		t.Fatalf("wide entries kept: %q", got)
	}
	w := enabledWAF(t)
	feedID := wafFeedRules[0].feeds[0].ID()
	snap := &feedSnapshot{indexes: map[string]*compiledIPFeed{feedID: index}}
	req := wafReq("/")
	req.feeds = snap
	req.ClientIP = netip.MustParseAddr("1.10.16.5")
	if v := w.evaluate(req); !v.Enforce || v.Rule != "feed-spamhaus-drop" || v.Action != WAFActionDeny {
		t.Fatalf("listed client not denied: %+v", v)
	}
	req.ClientIP = netip.MustParseAddr("198.51.100.1")
	if v := w.evaluate(req); v.Enforce {
		t.Fatalf("unlisted client matched: %+v", v)
	}
	req.feeds = &feedSnapshot{indexes: map[string]*compiledIPFeed{}}
	req.ClientIP = netip.MustParseAddr("1.10.16.5")
	if v := w.evaluate(req); v.Enforce {
		t.Fatal("a feed that is not loaded must not match")
	}
	if !wafFeedPreset(feedID) || wafFeedPreset(DefaultIPFeedID) {
		t.Fatal("preset detection")
	}
}

func TestVetterFeedOptIn(t *testing.T) {
	index, _, err := parseFeed([]byte("198.51.100.1\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	feed := WAFFeedPreset{URL: "https://vetter.sh/lists/vetter-all-7d.v4.txt"}
	req := wafReq("/")
	req.ClientIP = netip.MustParseAddr("198.51.100.1")
	req.feeds = &feedSnapshot{indexes: map[string]*compiledIPFeed{feed.ID(): index}}
	if v := enabledWAF(t).evaluate(req); v.Enforce {
		t.Fatalf("Vetter must be off by default: %+v", v)
	}
	if v := enabledWAF(t, "feed-vetter").evaluate(req); !v.Enforce || v.Rule != "feed-vetter" || v.Action != WAFActionChallenge {
		t.Fatalf("expected Vetter challenge: %+v", v)
	}
}

func TestVetterUpgradePreservesFullPolicy(t *testing.T) {
	c := DefaultWAFConfig()
	c.Rules = slices.DeleteFunc(c.Rules, func(r WAFRule) bool { return r.ID == "feed-vetter" })
	size := func() int {
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return len(raw)
	}
	// Fill the pre-upgrade policy to within one match value of the byte cap.
	values := make([]string, maxWAFValues)
	for j := range values {
		values[j] = fmt.Sprintf("%0*d", maxWAFValueLength, j)
	}
	for i := 0; size() <= maxWAFPolicyBytes; i++ {
		c.Rules = append(c.Rules, WAFRule{ID: fmt.Sprintf("custom-%d", i), Name: "R", Enabled: true, Mode: WAFModeEnforce, Action: WAFActionDeny, Match: WAFMatch{URIContains: values}})
	}
	last := &c.Rules[len(c.Rules)-1].Match
	for size() > maxWAFPolicyBytes {
		last.URIContains = last.URIContains[:len(last.URIContains)-1]
	}
	w, err := compileWAF(mergeBuiltinWAFRules(c))
	if err != nil {
		t.Fatal(err)
	}
	if v := w.evaluate(wafReq("/" + values[0])); !v.Enforce || v.Rule != "custom-0" {
		t.Fatalf("lost custom rule on upgrade: %+v", v)
	}
}

func TestWAFCapsCountCustomRulesOnly(t *testing.T) {
	c := DefaultWAFConfig()
	for i := range maxWAFRules {
		c.Rules = append(c.Rules, WAFRule{ID: fmt.Sprintf("custom-%d", i), Name: "R", Mode: WAFModeLog, Action: WAFActionDeny, Match: WAFMatch{Methods: []string{"TRACE"}}})
	}
	if _, err := NormalizeWAFConfig(c); err != nil {
		t.Fatalf("64 custom rules plus templates must stay valid: %v", err)
	}
	var w *WAFConfig
	if w.usesFeeds() || !c.usesFeeds() {
		t.Fatal("usesFeeds")
	}
}

func TestWAFScoreDecayAndTraits(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	wafNow = func() time.Time { return now }
	t.Cleanup(func() { wafNow = time.Now })
	wafScores.Lock()
	saved := wafScores.m
	wafScores.m = map[string]*wafScoreEntry{}
	wafScores.Unlock()
	t.Cleanup(func() { wafScores.Lock(); wafScores.m = saved; wafScores.Unlock() })
	ip := "198.51.100.77"
	if s := AddWAFScore(ip, 10, ""); s != 10 {
		t.Fatalf("score %v", s)
	}
	now = now.Add(10 * time.Minute)
	if s := WAFScoreOf(ip); s < 4.99 || s > 5.01 {
		t.Fatalf("score must halve in ten minutes: %v", s)
	}
	a := AddWAFScore(ip, WAFPointsDatacenter, "datacenter")
	if b := AddWAFScore(ip, WAFPointsDatacenter, "datacenter"); b != a {
		t.Fatal("a trait counts once per window")
	}
	if s := AddWAFScore("2001:db8:1:2::1", 3, ""); s != 3 || WAFScoreOf("2001:db8:1:2:ffff::9") != 3 {
		t.Fatal("IPv6 scores per /64")
	}
	c := DefaultWAFConfig()
	c.Score = &WAFScore{Enabled: true, ChallengeAt: 30, BanAt: 10}
	if _, err := NormalizeWAFConfig(c); err == nil {
		t.Fatal("challenge threshold above ban accepted")
	}
	c.Score = nil
	if n, err := NormalizeWAFConfig(c); err != nil || n.Score != nil || n.score().Enabled {
		t.Fatalf("a policy without score settings keeps scoring off: %+v %v", n.Score, err)
	}
}

func TestWAFScorePruneKeepsHighScores(t *testing.T) {
	wafScores.Lock()
	saved := wafScores.m
	wafScores.m = map[string]*wafScoreEntry{}
	now := time.Now()
	for i := range wafScoreMaxIPs {
		wafScores.m[fmt.Sprintf("k%d", i)] = &wafScoreEntry{score: 2, at: now}
	}
	wafScores.m["offender"] = &wafScoreEntry{score: 29, at: now}
	pruneWAFScores(now)
	n, kept := len(wafScores.m), wafScores.m["offender"] != nil
	wafScores.m = saved
	wafScores.Unlock()
	if !kept || n > wafScoreMaxIPs*3/4 {
		t.Fatalf("prune kept %d entries, offender kept %v", n, kept)
	}
}

func TestWAFScoreActionCollectsWithoutEnforcing(t *testing.T) {
	c := DefaultWAFConfig()
	c.Rules = append(c.Rules, WAFRule{ID: "dc", Name: "dc", Enabled: true, Mode: WAFModeEnforce, Action: WAFActionScore, Match: WAFMatch{Methods: []string{"GET"}}})
	w, err := compileWAF(c)
	if err != nil {
		t.Fatal(err)
	}
	req := wafReq("/")
	req.Method = "GET"
	if v := w.evaluate(req); v.Enforce || len(v.Scored) != 1 || v.Scored[0] != (WAFScoreHit{Rule: "dc", Points: 5}) {
		t.Fatalf("score rule: %+v", v)
	}
}

func TestWAFFakeCrawler(t *testing.T) {
	index, _, err := parseFeed([]byte(`{"creationTime":"x","prefixes":[{"ipv4Prefix":"66.249.64.0/27"},{"ipv6Prefix":"2001:4860:4801:10::/64"},{"ipv4Prefix":"66.249.65.0/27","ipv6Prefix":"2001:4860:4801:11::/64"}]}`), false)
	if err != nil || index.count != 4 {
		t.Fatalf("JSON feed: %v (%d entries)", err, index.count)
	}
	w := enabledWAF(t)
	var googleFeed string
	for _, f := range wafFeedRules {
		if f.id == "fake-googlebot" {
			googleFeed = f.feeds[0].ID()
		}
	}
	req := wafReq("/", "User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	req.feeds = &feedSnapshot{indexes: map[string]*compiledIPFeed{googleFeed: index}}
	req.ClientIP = netip.MustParseAddr("203.0.113.5")
	v := w.evaluate(req)
	if len(v.Scored) == 0 || v.Scored[0] != (WAFScoreHit{Rule: "fake-googlebot", Points: WAFPointsFakeCrawler}) {
		t.Fatalf("fake Googlebot not scored: %+v", v)
	}
	req.ClientIP = netip.MustParseAddr("66.249.64.10")
	if v := w.evaluate(req); len(v.Scored) != 0 {
		t.Fatalf("real Googlebot scored: %+v", v)
	}
	req.feeds = &feedSnapshot{indexes: map[string]*compiledIPFeed{}}
	req.ClientIP = netip.MustParseAddr("203.0.113.5")
	if v := w.evaluate(req); len(v.Scored) != 0 {
		t.Fatal("an unloaded crawler list must not flag anyone")
	}
}

func TestWAFVerifiedCrawlerIsNotChallenged(t *testing.T) {
	list, _, err := parseFeed([]byte(`{"prefixes":[{"ipv4Prefix":"66.249.64.0/27"}]}`), false)
	if err != nil {
		t.Fatal(err)
	}
	c := DefaultWAFConfig()
	c.Enabled = true
	indexes := map[string]*compiledIPFeed{}
	for i := range c.Rules {
		switch c.Rules[i].ID {
		case "fake-browser":
			c.Rules[i].Enabled = true
		case "fake-googlebot":
			indexes[c.Rules[i].Match.NotInFeeds[0]] = list
		case "feed-datacenter":
			indexes[c.Rules[i].Match.Feeds[0]] = list
		}
	}
	c.Rules = append(c.Rules, WAFRule{ID: "custom-deny", Name: "D", Enabled: true, Mode: WAFModeEnforce, Action: WAFActionDeny, Match: WAFMatch{PathPrefixes: []string{"/private"}}})
	w, err := compileWAF(c)
	if err != nil {
		t.Fatal(err)
	}
	const google, other = "66.249.64.10", "203.0.113.5"
	eval := func(ip, ua, uri string, feeds map[string]*compiledIPFeed) WAFVerdict {
		req := wafReq(uri, "User-Agent", ua, "Accept-Language", "")
		req.feeds, req.ClientIP = &feedSnapshot{indexes: feeds}, netip.MustParseAddr(ip)
		return w.evaluate(req)
	}
	const bot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	if v := eval(google, bot, "/", indexes); v.Enforce || len(v.Scored) != 0 {
		t.Fatalf("real Googlebot challenged or scored: %+v", v)
	}
	if v := eval(google, bot, "/private", indexes); v.Action != WAFActionDeny {
		t.Fatalf("a deny rule must still apply to a crawler: %+v", v)
	}
	for name, v := range map[string]WAFVerdict{
		"claimed from another address": eval(other, bot, "/", indexes),
		"browser from Google":          eval(google, "Mozilla/5.0 Chrome/143.0", "/", indexes),
		"list not loaded":              eval(google, bot, "/", map[string]*compiledIPFeed{}),
	} {
		if v.Action != WAFActionChallenge || !v.Enforce {
			t.Fatalf("%s: not challenged: %+v", name, v)
		}
	}
}

func TestWAFAuditEdgeCases(t *testing.T) {
	// A challenge match must not hide a later deny rule.
	c := WAFConfig{Enabled: true, Rules: []WAFRule{
		{ID: "a-challenge", Name: "C", Enabled: true, Mode: WAFModeEnforce, Action: WAFActionChallenge, Match: WAFMatch{PathPrefixes: []string{"/x"}}},
		{ID: "b-deny", Name: "D", Enabled: true, Mode: WAFModeEnforce, Action: WAFActionDeny, Match: WAFMatch{PathPrefixes: []string{"/x"}}},
		{ID: "c-dir", Name: "Dir", Enabled: true, Mode: WAFModeEnforce, Action: WAFActionChallenge, Match: WAFMatch{PathPrefixes: []string{"/api/"}}},
		{ID: "d-ext", Name: "Ext", Enabled: true, Mode: WAFModeEnforce, Action: WAFActionChallenge, Match: WAFMatch{Extensions: []string{".php"}}},
	}}
	w, err := compileWAF(c)
	if err != nil {
		t.Fatal(err)
	}
	if v := w.evaluate(wafReq("/x")); v.Rule != "b-deny" || v.Action != WAFActionDeny {
		t.Fatalf("deny must win over an earlier challenge: %+v", v)
	}
	for uri, want := range map[string]string{"/api": "c-dir", "/api/": "c-dir", "/api.bak": "", "/api/v1": "c-dir", "/index.php.": "d-ext", "/index.php%20": "d-ext", "/ok": ""} {
		if v := w.evaluate(wafReq(uri)); v.Rule != want {
			t.Errorf("%s: got %q want %q", uri, v.Rule, want)
		}
	}
	if h := wafHost("app.example.com.."); h != "app.example.com" {
		t.Errorf("wafHost kept dots: %q", h)
	}
	// Backward clock steps must not grow a score.
	e := &wafScoreEntry{score: 10, at: time.Unix(1000, 0)}
	if d := decayed(e, time.Unix(0, 0)); d != 10 {
		t.Errorf("decayed after a backward step: %v", d)
	}
	// A forged builtin flag does not escape the custom rule cap.
	c = DefaultWAFConfig()
	for i := range maxWAFRules + 1 {
		c.Rules = append(c.Rules, WAFRule{ID: fmt.Sprintf("custom-%d", i), Name: "R", Builtin: true, Mode: WAFModeLog, Action: WAFActionDeny, Match: WAFMatch{Methods: []string{"TRACE"}}})
	}
	if _, err := NormalizeWAFConfig(c); err == nil {
		t.Error("rules flagged builtin with custom ids must count toward the cap")
	}
	if _, _, err := parseFeed([]byte(`{"prefixes":[{"ipv4Prefix":""},{"ipv6Prefix":"2001:db8::/32"}]}`), false); err != nil {
		t.Errorf("JSON feed with empty fields: %v", err)
	}
}
