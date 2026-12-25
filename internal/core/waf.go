package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// WAF rule modes and actions. A rule in log mode only records its match.
const (
	WAFModeLog     = "log"
	WAFModeEnforce = "enforce"

	WAFActionChallenge = "challenge"
	WAFActionDeny      = "deny"
	// WAFActionScore only adds threat-score points (schema 5).
	WAFActionScore = "score"
)

// WAF limits keep the signed policy small and matching cheap.
const (
	maxWAFRules       = 64
	maxWAFHosts       = 128
	maxWAFValues      = 64
	maxWAFValueLength = 128
	maxWAFNameLength  = 120
	wafMethodHeader   = "X-Forwarded-Method"
	maxWAFPolicyBytes = 128 << 10
)

var wafRuleID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

// WAFMatch conditions are ANDed; the values inside one condition are ORed.
// Empty conditions are ignored. A rule needs at least one condition.
type WAFMatch struct {
	PathPrefixes      []string `json:"path_prefixes,omitempty"`
	Extensions        []string `json:"extensions,omitempty"`
	URIContains       []string `json:"uri_contains,omitempty"`
	Methods           []string `json:"methods,omitempty"`
	UserAgentContains []string `json:"user_agent_contains,omitempty"`
	UserAgentEmpty    bool     `json:"user_agent_empty,omitempty"`
	HeadersMissing    []string `json:"headers_missing,omitempty"`
	HostIsIP          bool     `json:"host_is_ip,omitempty"`
	// Feeds are IP feed IDs; the client address must be listed in one.
	Feeds []string `json:"feeds,omitempty"`
	// NotInFeeds requires the client in none of these feeds (all loaded).
	NotInFeeds []string `json:"not_in_feeds,omitempty"`
}

// WAFRule is one global rule. Hosts limits it to those hosts (exact or
// "*.example.com"); empty means every gated host.
type WAFRule struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Builtin bool     `json:"builtin,omitempty"`
	Enabled bool     `json:"enabled"`
	Mode    string   `json:"mode"`
	Action  string   `json:"action"`
	Hosts   []string `json:"hosts,omitempty"`
	Match   WAFMatch `json:"match"`
	// Points a score-only rule adds (1-100; 5 when unset). Schema 5.
	Points int `json:"points,omitempty"`
}

// WAFHost adjusts the global rules for one host.
type WAFHost struct {
	Host          string   `json:"host"`
	Disabled      bool     `json:"disabled,omitempty"`
	DisabledRules []string `json:"disabled_rules,omitempty"`
	FailClosed    bool     `json:"fail_closed,omitempty"`
}

// WAFConfig is the cluster-wide WAF policy. Enabled is the kill switch.
type WAFConfig struct {
	Enabled bool      `json:"enabled"`
	Rules   []WAFRule `json:"rules"`
	Hosts   []WAFHost `json:"hosts,omitempty"`
	Score   *WAFScore `json:"score,omitempty"` // schema 5; nil in older policies
}

// BuiltinWAFRules are templates: pattern rules ship disabled and challenge once
// enabled; the feed and scoring rules (builtinWAFFeedRules) ship enabled.
func BuiltinWAFRules() []WAFRule {
	rule := func(id, name string, m WAFMatch) WAFRule {
		return WAFRule{ID: id, Name: name, Builtin: true, Mode: WAFModeEnforce, Action: WAFActionChallenge, Match: m}
	}
	rules := []WAFRule{
		rule("scanner-paths", "Scanner trap paths (.env, .git, wp-admin, phpMyAdmin …)", WAFMatch{PathPrefixes: []string{
			"/.env", "/.git", "/.svn", "/.hg", "/.aws", "/.ssh", "/.ds_store", "/.htaccess", "/.htpasswd",
			"/wp-admin", "/wp-login.php", "/wp-content", "/wp-includes", "/xmlrpc.php", "/phpmyadmin", "/pma",
			"/cgi-bin", "/actuator", "/server-status", "/vendor/phpunit", "/boaform", "/hnap1", "/config.json",
		}}),
		rule("script-extensions", "Script file extensions (.php, .asp, .jsp, .cgi)", WAFMatch{Extensions: []string{".php", ".asp", ".aspx", ".jsp", ".cgi"}}),
		rule("uri-attacks", "Traversal and injection markers in the URL", WAFMatch{URIContains: []string{
			"../", "..\\", "/etc/passwd", "${jndi:", "<script", "javascript:", "union select", "' or '1'='1", "%00",
		}}),
		rule("unusual-methods", "Unusual HTTP methods (TRACE, TRACK, CONNECT)", WAFMatch{Methods: []string{"TRACE", "TRACK", "CONNECT"}}),
		rule("scanner-agents", "Known scanner User-Agents", WAFMatch{UserAgentContains: []string{
			"sqlmap", "nikto", "nuclei", "zgrab", "masscan", "nmap", "dirbuster", "gobuster", "wpscan", "ffuf", "acunetix", "netsparker", "openvas", "whatweb",
		}}),
		rule("empty-agent", "Missing User-Agent", WAFMatch{UserAgentEmpty: true}),
		rule("fake-browser", "Browser User-Agent without browser headers", WAFMatch{UserAgentContains: []string{"mozilla/"}, HeadersMissing: []string{"Accept-Language"}}),
		rule("host-is-ip", "Host header is a bare IP address", WAFMatch{HostIsIP: true}),
	}
	return append(rules, builtinWAFFeedRules()...)
}

// DefaultWAFConfig is the policy before an administrator saves one.
func DefaultWAFConfig() WAFConfig {
	return WAFConfig{Enabled: true, Rules: BuiltinWAFRules(), Score: new(DefaultWAFScore())}
}

func (m WAFMatch) empty() bool {
	return len(m.PathPrefixes) == 0 && len(m.Extensions) == 0 && len(m.URIContains) == 0 && len(m.Methods) == 0 &&
		len(m.UserAgentContains) == 0 && !m.UserAgentEmpty && len(m.HeadersMissing) == 0 && !m.HostIsIP && len(m.Feeds) == 0 && len(m.NotInFeeds) == 0
}

func normalizeWAFValues(field string, values []string, norm func(string) (string, error)) ([]string, error) {
	if len(values) > maxWAFValues {
		return nil, fmt.Errorf("%s: at most %d values", field, maxWAFValues)
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if len(v) > maxWAFValueLength {
			return nil, fmt.Errorf("%s: a value is longer than %d characters", field, maxWAFValueLength)
		}
		n, err := norm(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", field, err)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func wafLower(v string) (string, error) { return strings.ToLower(v), nil }

func normalizeWAFMatch(m WAFMatch) (WAFMatch, error) {
	var err error
	if m.PathPrefixes, err = normalizeWAFValues("path prefixes", m.PathPrefixes, func(v string) (string, error) {
		if !strings.HasPrefix(v, "/") {
			return "", errors.New("a path prefix must start with /")
		}
		return strings.ToLower(v), nil
	}); err != nil {
		return m, err
	}
	if m.Extensions, err = normalizeWAFValues("extensions", m.Extensions, func(v string) (string, error) {
		v = "." + strings.TrimPrefix(strings.ToLower(v), ".")
		if strings.ContainsAny(v[1:], "./") || len(v) < 2 {
			return "", errors.New("an extension is a name like .php")
		}
		return v, nil
	}); err != nil {
		return m, err
	}
	if m.URIContains, err = normalizeWAFValues("URL contains", m.URIContains, wafLower); err != nil {
		return m, err
	}
	if m.Methods, err = normalizeWAFValues("methods", m.Methods, func(v string) (string, error) {
		v = strings.ToUpper(v)
		for _, r := range v {
			if r < 'A' || r > 'Z' {
				return "", errors.New("a method is letters only")
			}
		}
		return v, nil
	}); err != nil {
		return m, err
	}
	if m.UserAgentContains, err = normalizeWAFValues("User-Agent contains", m.UserAgentContains, wafLower); err != nil {
		return m, err
	}
	if m.HeadersMissing, err = normalizeWAFValues("missing headers", m.HeadersMissing, func(v string) (string, error) {
		for _, r := range v {
			if r != '-' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
				return "", errors.New("a header name is letters, digits and dashes")
			}
		}
		return http.CanonicalHeaderKey(v), nil
	}); err != nil {
		return m, err
	}
	if m.Feeds, err = normalizeWAFValues("feeds", m.Feeds, func(v string) (string, error) {
		id, err := uuid.Parse(v)
		if err != nil {
			return "", errors.New("a feed is an IP feed id")
		}
		return id.String(), nil
	}); err != nil {
		return m, err
	}
	if m.NotInFeeds, err = normalizeWAFValues("not in feeds", m.NotInFeeds, func(v string) (string, error) {
		id, err := uuid.Parse(v)
		if err != nil {
			return "", errors.New("a feed is an IP feed id")
		}
		return id.String(), nil
	}); err != nil {
		return m, err
	}
	if m.empty() {
		return m, errors.New("a rule needs at least one condition")
	}
	return m, nil
}

func normalizeWAFHost(h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	name := strings.TrimPrefix(h, "*.")
	if !validHostname(name) {
		return "", fmt.Errorf("invalid host %q", h)
	}
	return h, nil
}

// NormalizeWAFConfig validates a config and returns it in canonical form, so
// the publisher and every worker agree on its bytes.
func NormalizeWAFConfig(c WAFConfig) (WAFConfig, error) {
	// Built-in templates are merged into stored policies and cannot be deleted,
	// so only custom rules count toward the rule limit. A rule is built-in only
	// when its id really is a shipped one, whatever its Builtin flag says.
	builtinIDs := map[string]bool{}
	for _, r := range BuiltinWAFRules() {
		builtinIDs[r.ID] = true
	}
	if custom := slices.DeleteFunc(slices.Clone(c.Rules), func(r WAFRule) bool { return builtinIDs[strings.TrimSpace(r.ID)] }); len(custom) > maxWAFRules {
		return c, fmt.Errorf("at most %d WAF rules", maxWAFRules)
	}
	if len(c.Hosts) > maxWAFHosts {
		return c, fmt.Errorf("at most %d WAF host settings", maxWAFHosts)
	}
	ids := map[string]bool{}
	for i := range c.Rules {
		r := &c.Rules[i]
		r.ID = strings.TrimSpace(r.ID)
		if !wafRuleID.MatchString(r.ID) {
			return c, fmt.Errorf("invalid WAF rule id %q", r.ID)
		}
		if ids[r.ID] {
			return c, fmt.Errorf("duplicate WAF rule id %q", r.ID)
		}
		ids[r.ID] = true
		r.Name = strings.TrimSpace(r.Name)
		if r.Name == "" || len(r.Name) > maxWAFNameLength {
			return c, fmt.Errorf("WAF rule %s needs a name of at most %d characters", r.ID, maxWAFNameLength)
		}
		if r.Mode != WAFModeLog && r.Mode != WAFModeEnforce {
			return c, fmt.Errorf("WAF rule %s: invalid mode", r.ID)
		}
		if r.Action != WAFActionChallenge && r.Action != WAFActionDeny && r.Action != WAFActionScore {
			return c, fmt.Errorf("WAF rule %s: invalid action", r.ID)
		}
		if r.Points < 0 || r.Points > 100 {
			return c, fmt.Errorf("WAF rule %s: points must be 0 to 100", r.ID)
		}
		if r.Action == WAFActionScore && r.Points == 0 {
			r.Points = 5
		}
		hosts, err := normalizeWAFValues("hosts", r.Hosts, normalizeWAFHost)
		if err != nil {
			return c, fmt.Errorf("WAF rule %s: %w", r.ID, err)
		}
		r.Hosts = hosts
		if r.Match, err = normalizeWAFMatch(r.Match); err != nil {
			return c, fmt.Errorf("WAF rule %s: %w", r.ID, err)
		}
	}
	seen := map[string]bool{}
	for i := range c.Hosts {
		h := &c.Hosts[i]
		host, err := normalizeWAFHost(h.Host)
		if err != nil {
			return c, err
		}
		if seen[host] {
			return c, fmt.Errorf("duplicate WAF host %q", host)
		}
		seen[host] = true
		h.Host = host
		for _, id := range h.DisabledRules {
			if !ids[id] {
				return c, fmt.Errorf("WAF host %s disables unknown rule %q", host, id)
			}
		}
		slices.Sort(h.DisabledRules)
		h.DisabledRules = slices.Compact(h.DisabledRules)
		if len(h.DisabledRules) == 0 {
			h.DisabledRules = nil
		}
	}
	if c.Rules == nil {
		c.Rules = []WAFRule{}
	}
	// A policy stored or signed before scoring existed keeps scoring off (and
	// its schema), so older workers and bundles never start banning.
	if c.Score != nil && (c.Score.ChallengeAt < 1 || c.Score.BanAt > 1000 || c.Score.ChallengeAt >= c.Score.BanAt) {
		return c, errors.New("the score thresholds need 1 <= challenge < ban <= 1000")
	}
	// The policy travels in the signed bundle, which has a hard size limit.
	if raw, err := json.Marshal(c); err != nil || len(raw) > maxWAFPolicyBytes {
		return c, fmt.Errorf("the WAF policy is larger than %d KiB; remove values or rules", maxWAFPolicyBytes/1024)
	}
	if len(c.Hosts) == 0 {
		c.Hosts = nil
	}
	return c, nil
}

// WAFRequest holds the parts of the original request the auth subrequest carries.
type WAFRequest struct {
	Host      string
	URI       string
	Method    string // empty when the proxy does not send X-Forwarded-Method
	UserAgent string
	Header    http.Header
	ClientIP  netip.Addr
	feeds     *feedSnapshot // set by EvaluateWAFForContext
}

// WAFRequestFrom reads a forward-auth subrequest. Host and URI come from the
// configured bypass headers, which only a trusted proxy may set.
func WAFRequestFrom(cfg *Config, r *http.Request) WAFRequest {
	return WAFRequest{
		Host:      wafHost(r.Header.Get(cfg.AuthBypassHostHeader)),
		URI:       r.Header.Get(cfg.AuthBypassURIHeader),
		Method:    strings.ToUpper(strings.TrimSpace(r.Header.Get(wafMethodHeader))),
		UserAgent: r.Header.Get("User-Agent"),
		Header:    r.Header,
	}
}

// wafHost keeps any non-empty forwarded host: a name, an IP literal or junk.
// Unlike bypass matching, an odd host must not skip the WAF.
func wafHost(raw string) string {
	if h := normalizeRequestHost(raw); h != "" {
		return h
	}
	h, _, _ := strings.Cut(strings.TrimSpace(raw), ",")
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if name, _, _ := strings.Cut(h, ":"); strings.Contains(name, ".") {
		// Some proxies route "example.com:0:0" too. An IPv6 literal has no dot here.
		h = name
	}
	if h = strings.TrimRight(strings.Trim(h, "[]"), "."); h == "" {
		return strings.TrimSpace(raw)
	}
	return h
}

// WAFScoreHit is a matched score-only rule and its points.
type WAFScoreHit struct {
	Rule   string
	Points int
}

// WAFVerdict is the outcome for one request. Rule is empty when nothing matched.
type WAFVerdict struct {
	Rule       string
	Action     string
	Enforce    bool
	FailClosed bool
	Crawler    bool          // a verified search engine crawler: only deny rules apply, no score
	Logged     []string      // log-mode rules that matched
	Scored     []WAFScoreHit // enforced score-only rules that matched
}

func wafHostMatches(pattern, host string) bool {
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		return strings.HasSuffix(host, "."+suffix)
	}
	return pattern == host
}

// wafURIVariants returns the lowercased raw URI and up to two decoded forms,
// so single and double percent-encoding cannot hide a marker.
func wafURIVariants(raw string) []string {
	out := []string{strings.ToLower(raw)}
	cur := raw
	for range 2 {
		next := wafUnescape(strings.ReplaceAll(cur, "+", " "))
		if next == cur {
			break
		}
		cur = next
		out = append(out, strings.ToLower(cur))
	}
	return out
}

// wafUnescape decodes valid %XX pairs and keeps malformed ones literally, as
// many backends do, so one bad escape cannot switch decoding off.
func wafUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := unhex(s[i+1]); ok1 {
				if lo, ok2 := unhex(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func wafPath(uri string) string {
	p, _, _ := strings.Cut(uri, "?")
	p, _, _ = strings.Cut(p, "#")
	// Absolute-form request targets carry scheme and authority before the path.
	if lower := strings.ToLower(p); strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		rest := p[strings.Index(p, "//")+2:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			p = rest[i:]
		} else {
			p = "/"
		}
	}
	for range 2 { // same depth as wafURIVariants, so %252e cannot hide a dot
		decoded := wafUnescape(p)
		if decoded == p {
			break
		}
		p = decoded
	}
	// Matrix parameters ("/.env;v=1", "/x.php;jsessionid=1") end a segment's name.
	segments := strings.Split(p, "/")
	for i, seg := range segments {
		segments[i], _, _ = strings.Cut(seg, ";")
	}
	p = strings.Join(segments, "/")
	// Windows-style servers ignore trailing dots and spaces: "/x.php." is "/x.php".
	segments = strings.Split(p, "/")
	for i, seg := range segments {
		if t := strings.TrimRight(seg, ". "); t != "" { // keeps "." and ".." for path.Clean
			segments[i] = t
		}
	}
	p = strings.Join(segments, "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.ToLower(path.Clean(strings.ReplaceAll(p, "\\", "/")))
}

// wafExtensions returns the extension of every path segment, so PATH_INFO
// style "/shell.php/extra" still shows ".php".
func wafExtensions(reqPath string) []string {
	var out []string
	for seg := range strings.SplitSeq(reqPath, "/") {
		if ext := path.Ext(seg); ext != "" {
			out = append(out, ext)
		}
	}
	return out
}

func containsAny(haystacks []string, needles []string) bool {
	for _, h := range haystacks {
		for _, n := range needles {
			if strings.Contains(h, n) {
				return true
			}
		}
	}
	return false
}

func (m WAFMatch) matches(req WAFRequest, reqPath string, uris []string) bool {
	if len(m.PathPrefixes) > 0 && !slices.ContainsFunc(m.PathPrefixes, func(p string) bool {
		// "/.env" covers "/.env", "/.env.bak" and "/.env/x", never "/.environment".
		// "/api/" is a directory prefix: "/api/x" only, not "/api" or "/api.bak".
		if p != "/" && strings.HasSuffix(p, "/") {
			// reqPath is cleaned, so "/api/" arrives as "/api": match the
			// directory itself and below it, never "/api.bak".
			return reqPath == strings.TrimSuffix(p, "/") || strings.HasPrefix(reqPath, p)
		}
		rest, ok := strings.CutPrefix(reqPath, strings.TrimSuffix(p, "/"))
		return ok && (rest == "" || rest[0] == '/' || rest[0] == '.')
	}) {
		return false
	}
	if len(m.Extensions) > 0 && !slices.ContainsFunc(wafExtensions(reqPath), func(e string) bool { return slices.Contains(m.Extensions, e) }) {
		return false
	}
	if len(m.URIContains) > 0 && !containsAny(uris, m.URIContains) {
		return false
	}
	// An absent method header never matches: the proxy may not send it.
	if len(m.Methods) > 0 && (req.Method == "" || !slices.Contains(m.Methods, req.Method)) {
		return false
	}
	ua := strings.ToLower(req.UserAgent)
	if len(m.UserAgentContains) > 0 && !containsAny([]string{ua}, m.UserAgentContains) {
		return false
	}
	if m.UserAgentEmpty && strings.TrimSpace(ua) != "" {
		return false
	}
	if len(m.HeadersMissing) > 0 && !slices.ContainsFunc(m.HeadersMissing, func(h string) bool { return strings.TrimSpace(req.Header.Get(h)) == "" }) {
		return false
	}
	if len(m.Feeds) > 0 && !wafFeedMatch(req.feeds, m.Feeds, req.ClientIP) {
		return false
	}
	if len(m.NotInFeeds) > 0 && !wafFeedNotListed(req.feeds, m.NotInFeeds, req.ClientIP) {
		return false
	}
	if m.HostIsIP {
		host := req.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil {
			return false
		}
	}
	return true
}

// WAFSkipsPath reports RAuth's own handoff routes, which the WAF never gates.
// Only the exact raw routes proxies delegate to RAuth are skipped,
// case-sensitively: no decoding or cleaning, so "/x/../_rauth/start" and
// "/_rauth/%73tart" are still inspected.
func WAFSkipsPath(uri string) bool {
	p, _, _ := strings.Cut(uri, "?")
	return slices.Contains(wafOwnRoutes, p)
}

var wafOwnRoutes = []string{"/_rauth/start", "/_rauth/authorize", "/_rauth/callback", "/_rauth/logout", "/_rauth/challenge", "/_rauth/challenge.js", "/_rauth/pow-worker.js"}

// compiledWAF is an immutable, validated WAF policy.
type compiledWAF struct {
	cfg   WAFConfig
	hosts map[string]WAFHost
}

func compileWAF(c WAFConfig) (*compiledWAF, error) {
	n, err := NormalizeWAFConfig(c)
	if err != nil {
		return nil, err
	}
	w := &compiledWAF{cfg: n, hosts: map[string]WAFHost{}}
	for _, h := range n.Hosts {
		w.hosts[h.Host] = h
	}
	return w, nil
}

func (w *compiledWAF) hostSetting(host string) (WAFHost, bool) {
	if h, ok := w.hosts[host]; ok {
		return h, true
	}
	var best WAFHost
	found := false
	for _, h := range w.cfg.Hosts {
		// The most specific wildcard wins, whatever order they were saved in.
		if strings.HasPrefix(h.Host, "*.") && wafHostMatches(h.Host, host) && len(h.Host) > len(best.Host) {
			best, found = h, true
		}
	}
	return best, found
}

// evaluate returns the first enforced deny, else the first enforced challenge,
// after recording log-mode and score matches. A challenge never hides a later
// deny, so a feed-listed client cannot pass a deny rule by solving a challenge.
func (w *compiledWAF) evaluate(req WAFRequest) WAFVerdict {
	var v WAFVerdict
	if w == nil || !w.cfg.Enabled {
		return v
	}
	setting, _ := w.hostSetting(req.Host)
	v.FailClosed = setting.FailClosed
	if setting.Disabled {
		return v
	}
	v.Crawler = verifiedCrawler(req)
	reqPath := wafPath(req.URI)
	uris := wafURIVariants(req.URI)
	var challenge string
	for _, r := range w.cfg.Rules {
		if !r.Enabled || slices.Contains(setting.DisabledRules, r.ID) {
			continue
		}
		if len(r.Hosts) > 0 && !slices.ContainsFunc(r.Hosts, func(p string) bool { return wafHostMatches(p, req.Host) }) {
			continue
		}
		if !r.Match.matches(req, reqPath, uris) {
			continue
		}
		// A crawler cannot solve a challenge, so it would drop the site.
		if v.Crawler && r.Action != WAFActionDeny {
			continue
		}
		if r.Mode == WAFModeLog {
			v.Logged = append(v.Logged, r.ID)
			continue
		}
		if r.Action == WAFActionScore {
			v.Scored = append(v.Scored, WAFScoreHit{Rule: r.ID, Points: r.Points})
			continue
		}
		if r.Action == WAFActionDeny {
			v.Rule, v.Action, v.Enforce = r.ID, r.Action, true
			return v
		}
		if challenge == "" {
			challenge = r.ID
		}
	}
	if challenge != "" {
		v.Rule, v.Action, v.Enforce = challenge, WAFActionChallenge, true
	}
	return v
}

// WAFExempt reports client addresses the WAF must never act on: private and
// Tailscale networks, trusted proxies and Cloudflare edges. A Cloudflare or
// proxy address as the client means IP resolution failed; acting on it would
// block every visitor at once.
func WAFExempt(cfg *Config, clientIP string) bool {
	parsed := net.ParseIP(clientIP)
	if parsed == nil {
		return true
	}
	if privateNetworkLabel(parsed) != "" || IsCloudflareIP(clientIP) {
		return true
	}
	if cfg != nil && len(cfg.CloudflareIPRanges) > 0 && cfg.IsIPAllowed(clientIP, cfg.CloudflareIPRanges) {
		return true
	}
	return cfg != nil && cfg.IsTrustedProxyPeer(net.JoinHostPort(clientIP, "0"))
}
