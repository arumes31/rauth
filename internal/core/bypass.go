package core

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// Auth bypass rules let selected hosts, or paths on a host, through the
// forward-auth check without a session (anonymous access). They are configured
// in the admin UI (stored in Postgres) and optionally via AUTH_BYPASS_RULES
// (read-only in the UI). Rule syntax:
//
//	cloud.example.com          every request to that host (same as cloud.example.com/*)
//	*.public.example.com       every request to any subdomain of public.example.com
//	web.example.com/           only the root page "/" of that host
//	web.example.com/webhook    /webhook and everything below it (same as /webhook/*)
//	!web.example.com/admin     deny: /admin and below always require login
//
// A rule either allows anonymous access ("allow") or explicitly requires login
// ("deny"). When several rules match a request, the most specific one wins:
// an exact host beats a wildcard (longer wildcard suffixes beat shorter ones),
// then an exact path ("/") beats a prefix, and a longer prefix beats a shorter
// one. On a tie, deny wins. So "host/", "!host/example" and "host/*" together
// open the whole host except /example and below.
//
// The requested host and URI come from headers the reverse proxy sets on the
// auth subrequest (AUTH_BYPASS_HOST_HEADER / AUTH_BYPASS_URI_HEADER). The proxy
// MUST overwrite those headers, otherwise a client could forge them. Matching
// fails closed: missing headers, unparseable values or paths that could be
// reinterpreted by a backend (dot segments, encoded slashes, backslashes)
// never bypass. Semicolons, encoded percent signs and a leading "//" are allowed only when every
// matching rule applies to the whole host, so no path-specific policy can be sidestepped.

// Bypass rule actions.
const (
	BypassAllow = "allow"
	BypassDeny  = "deny"
)

// BypassRule is one normalized bypass rule.
type BypassRule struct {
	RulePolicy
	// Rule is the canonical text form ("host", "host/" or "host/path"),
	// without the "!" deny marker.
	Rule string `json:"rule"`
	// Host is the lowercase host (without the "*." prefix for wildcards).
	Host string `json:"-"`
	// Wildcard matches subdomains of Host (not Host itself).
	Wildcard bool `json:"-"`
	// Path is the prefix ("" means the whole host); never ends with "/"
	// unless Exact is set, in which case it is "/".
	Path string `json:"-"`
	// Exact matches only the request path equal to Path (the root page).
	Exact bool `json:"-"`
	// Action is BypassAllow (anonymous access) or BypassDeny (login required).
	Action string `json:"action,omitempty"`
	// Source is "ui" (Redis, editable) or "env" (AUTH_BYPASS_RULES, read-only).
	Source    string `json:"source"`
	Note      string `json:"note,omitempty"`
	CreatedBy string `json:"created_by,omitempty"`
	CreatedAt int64  `json:"created_at,omitempty"`
	UpdatedBy string `json:"updated_by,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

// Allows reports whether the rule grants anonymous access.
func (r BypassRule) Allows() bool { return r.Action != BypassDeny }

// maxBypassRules bounds the rule set (it is scanned on every forward-auth call).
const maxBypassRules = 200

// maxBypassNote bounds the free-text note stored with a rule.
const maxBypassNote = 200

var (
	errBypassEmpty    = userError("rule is empty")
	errBypassHost     = userError("invalid host: use a hostname like app.example.com or *.example.com (no scheme or port)")
	errBypassPath     = userError("invalid path: must start with /, may only end in /*, and must not contain '..', '.', '%', '\\', ';', '?', '#' or other '*'")
	errBypassAction   = userError("invalid action: must be allow or deny")
	errBypassTooMany  = userErrorf("too many rules (maximum %d)", maxBypassRules)
	ErrBypassExists   = userError("a rule for this host and path already exists; edit it instead")
	ErrBypassNotFound = userError("rule not found (rules from AUTH_BYPASS_RULES can only be changed in the environment)")
	// ErrOtherHost marks a request target that names another host than the proxy reports.
	ErrOtherHost = userError("the request target names another host")
)

// ParseBypassRule validates and normalizes a rule such as "web.example.com/webhook".
// A leading "!" makes it a deny rule.
func ParseBypassRule(raw string) (BypassRule, error) {
	s := strings.TrimSpace(raw)
	r := BypassRule{Action: BypassAllow}
	if strings.HasPrefix(s, "!") {
		r.Action = BypassDeny
		s = strings.TrimSpace(s[1:])
	}
	if s == "" {
		return BypassRule{}, errBypassEmpty
	}
	if strings.Contains(s, "://") {
		return BypassRule{}, errBypassHost
	}
	hostPart, pathPart := s, ""
	if i := strings.Index(s, "/"); i >= 0 {
		hostPart, pathPart = s[:i], s[i:]
	}

	host := strings.TrimSuffix(strings.ToLower(hostPart), ".")
	if strings.HasPrefix(host, "*.") {
		r.Wildcard = true
		host = host[2:]
	}
	if !validHostname(host) {
		return BypassRule{}, errBypassHost
	}
	r.Host = host

	if pathPart != "" {
		p, exact, ok := normalizeRulePath(pathPart)
		if !ok {
			return BypassRule{}, errBypassPath
		}
		r.Path, r.Exact = p, exact
	}

	r.Rule = host
	if r.Wildcard {
		r.Rule = "*." + host
	}
	r.Rule += r.Path
	return r, nil
}

// normalizeAction maps a form value to a rule action; "" means allow.
func normalizeAction(a string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "", BypassAllow:
		return BypassAllow, nil
	case BypassDeny:
		return BypassDeny, nil
	}
	return "", errBypassAction
}

// validHostname accepts DNS hostnames (letters, digits, hyphens, dots); IP
// literals, ports and wildcards in other positions are rejected.
func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// normalizeRulePath validates a configured path. "/" alone means only the root
// page (exact=true). "/*" means the whole host (""), and a trailing "/*" or "/"
// on a longer path is dropped because prefixes already cover everything below.
func normalizeRulePath(p string) (string, bool, bool) {
	if p == "/" {
		return "/", true, true
	}
	p = strings.TrimSuffix(p, "*")
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "%\\;?#*") {
		return "", false, false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return "", false, false
		}
	}
	cleaned := path.Clean(p)
	if cleaned == "/" {
		return "", false, true
	}
	return cleaned, false, true
}

// safeRequestPath turns the URI reported by the proxy into a normalized path
// for matching. It refuses (ok=false) anything a backend might resolve
// differently from rauth: dot segments, encoded or literal backslashes,
// encoded slashes, NUL, ';' path parameters, double encoding ("%25", which a
// second decoding pass downstream could turn into "%2e"/"%2f"), a leading "//"
// (URL parsers read a host name there) and unparseable escapes.
func safeRequestPath(uri string) (string, bool) {
	return requestPath(uri, false)
}

// requestPath may accept semicolon and percent filenames and a leading "//" for whole-host
// policies. Callers must still reject them if any matching host rule makes a path decision.
func requestPath(uri string, allowOpaqueFilenames bool) (string, bool) {
	if uri == "" {
		return "", false
	}
	// Strip the query first so a URL inside it can never be mistaken for the
	// request target.
	if k := strings.IndexByte(uri, '?'); k >= 0 {
		uri = uri[:k]
	}
	// A raw '#' never reaches a server from a browser. Proxies forward it as
	// sent, and some backends keep it in the path and then resolve dot
	// segments behind it (/webhook#/../admin), so it is never bypassed.
	if strings.Contains(uri, "#") {
		return "", false
	}
	// Absolute-form request targets (http://host/path) carry the path after
	// the authority. Only a target that starts with the scheme counts.
	lowerURI := strings.ToLower(uri)
	for _, scheme := range []string{"http://", "https://"} {
		if strings.HasPrefix(lowerURI, scheme) {
			rest := uri[len(scheme):]
			if j := strings.Index(rest, "/"); j >= 0 {
				uri = rest[j:]
			} else {
				uri = "/"
			}
			break
		}
	}
	if uri == "" {
		uri = "/"
	}
	if !strings.HasPrefix(uri, "/") || strings.Contains(uri, "\\") || (!allowOpaqueFilenames && strings.Contains(uri, ";")) {
		return "", false
	}
	if !allowOpaqueFilenames && strings.HasPrefix(uri, "//") {
		return "", false
	}
	lower := strings.ToLower(uri)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") || strings.Contains(lower, "%2e") || (!allowOpaqueFilenames && strings.Contains(lower, "%25")) {
		return "", false
	}
	decoded, err := url.PathUnescape(uri)
	if err != nil || strings.ContainsAny(decoded, "\\\x00") || (!allowOpaqueFilenames && strings.Contains(decoded, ";")) {
		return "", false
	}
	for _, seg := range strings.Split(decoded, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	return path.Clean(decoded), true
}

// absoluteFormAuthority returns the authority of an http(s) absolute-form
// request target (http://host/path) and whether uri is one.
func absoluteFormAuthority(uri string) (string, bool) {
	lower := strings.ToLower(uri)
	for _, scheme := range []string{"http://", "https://"} {
		if strings.HasPrefix(lower, scheme) {
			rest := uri[len(scheme):]
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				rest = rest[:j]
			}
			return rest, true
		}
	}
	return "", false
}

// normalizeRequestHost lowercases the reported host and strips its port. It
// returns "" for anything that is not exactly a hostname. Never repair a value
// here: a proxy serves a host it does not know from its default site, and the
// rules of a similar name do not apply to that site. The same goes for a list
// of names, because a client can send one itself over HTTP/2.
func normalizeRequestHost(h string) string {
	// ToLower and TrimSpace turn some other characters into a valid name.
	if strings.ContainsFunc(h, func(c rune) bool { return c > unicode.MaxASCII }) {
		return ""
	}
	h = strings.TrimSpace(h)
	if host, port, found := strings.Cut(h, ":"); found {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strings.Trim(port, "0123456789") != "" {
			return ""
		}
		h = host
	}
	h = strings.ToLower(h)
	if !validHostname(h) {
		return ""
	}
	return h
}

// namedHosts lists the hosts a forwarded value can stand for: one, or every
// name in a malformed value. Proxies route values such as "example.com:0",
// "x,example.com" or "example.com :443" to a site too, so they must not skip
// the rules of that host.
func namedHosts(raw string) []string {
	if h := normalizeRequestHost(raw); h != "" {
		return []string{h}
	}
	// Upper then lower case also folds U+017F to "s" and U+212A to "k", as Go proxies do.
	names := strings.FieldsFunc(strings.ToLower(strings.ToUpper(raw)), func(c rune) bool {
		return c != '.' && c != '-' && c != '_' && (c < '0' || c > '9') && (c < 'a' || c > 'z')
	})
	for i, name := range names {
		names[i] = strings.TrimRight(name, ".")
	}
	return names
}

func (r BypassRule) matchesHost(host string) bool {
	if r.Wildcard {
		if !strings.HasSuffix(host, "."+r.Host) {
			return false
		}
	} else if host != r.Host {
		return false
	}
	return true
}

func (r BypassRule) matches(host, reqPath string) bool {
	if !r.matchesHost(host) {
		return false
	}
	rulePath := r.Path
	if !r.Allows() {
		// Deny rules ignore case so /Admin cannot dodge !host/admin on a
		// case-insensitive upstream; allow rules stay exact.
		rulePath, reqPath = strings.ToLower(rulePath), strings.ToLower(reqPath)
	}
	if r.Exact {
		return reqPath == rulePath
	}
	if rulePath == "" {
		return true
	}
	return reqPath == rulePath || strings.HasPrefix(reqPath, rulePath+"/")
}

// moreSpecific reports whether r should win over other when both match.
func (r BypassRule) moreSpecific(other BypassRule) bool {
	if r.Wildcard != other.Wildcard {
		return !r.Wildcard
	}
	if r.Wildcard && len(r.Host) != len(other.Host) {
		return len(r.Host) > len(other.Host)
	}
	if r.Exact != other.Exact {
		return r.Exact
	}
	if len(r.Path) != len(other.Path) {
		return len(r.Path) > len(other.Path)
	}
	return !r.Allows() && other.Allows()
}

// --- rule set cache -------------------------------------------------------

type bypassSet struct {
	env []BypassRule
	ui  []BypassRule
}

var activeBypass atomic.Pointer[bypassSet]

func init() {
	activeBypass.Store(&bypassSet{})
}

// SelectBypassRule selects the winning rule, including login-required rules.
// An ambiguous target returns an error so restrictions cannot be skipped by
// authenticating with a valid cookie.
func SelectBypassRule(rawHost, rawURI string) (BypassRule, bool, error) {
	return selectBypassRule(activeBypass.Load(), rawHost, rawURI)
}

func selectBypassRule(set *bypassSet, rawHost, rawURI string) (BypassRule, bool, error) {
	if len(set.env) == 0 && len(set.ui) == 0 {
		return BypassRule{}, false, nil
	}
	names := namedHosts(rawHost)
	matchingHost := false
	for _, list := range [][]BypassRule{set.env, set.ui} {
		for _, rule := range list {
			if slices.ContainsFunc(names, rule.matchesHost) {
				matchingHost = true
				break
			}
		}
	}
	if !matchingHost {
		return BypassRule{}, false, nil
	}
	host := normalizeRequestHost(rawHost)
	// An absolute-form target naming another host is not a request for this one.
	if authority, abs := absoluteFormAuthority(rawURI); abs && (host == "" || normalizeRequestHost(authority) != host) {
		return BypassRule{}, false, ErrOtherHost
	}
	if host == "" {
		return BypassRule{}, false, errBypassPath
	}
	reqPath, ok := safeRequestPath(rawURI)
	opaquePath := !ok
	if !ok {
		reqPath, ok = requestPath(rawURI, true)
		if !ok {
			return BypassRule{}, false, errBypassPath
		}
	}
	var best BypassRule
	found := false
	for _, list := range [][]BypassRule{set.env, set.ui} {
		for _, r := range list {
			// Semicolon parameters and encoded percent signs may be interpreted
			// differently upstream.
			// Keep failing closed whenever this host has any path-scoped policy,
			// even if the literal path would not match that rule.
			if opaquePath && r.Path != "" && r.matchesHost(host) {
				return BypassRule{}, false, errBypassPath
			}
			if r.matches(host, reqPath) && (!found || r.moreSpecific(best)) {
				best, found = r, true
			}
		}
	}
	if !found {
		return BypassRule{}, false, nil
	}
	return best, true, nil
}

// HasBypassRules reports whether any allow rule is active (deny rules alone
// never open anything).
func HasBypassRules() bool { return activeBypass.Load().hasAllowRules() }

func (s *bypassSet) hasAllowRules() bool {
	for _, list := range [][]BypassRule{s.env, s.ui} {
		for _, r := range list {
			if r.Allows() {
				return true
			}
		}
	}
	return false
}

// ListBypassRules returns all active rules: env rules first, then UI rules
// sorted by rule text.
func ListBypassRules() []BypassRule {
	set := activeBypass.Load()
	out := make([]BypassRule, 0, len(set.env)+len(set.ui))
	out = append(out, set.env...)
	out = append(out, set.ui...)
	return out
}

// SetEnvBypassRules parses AUTH_BYPASS_RULES; invalid entries are logged and
// skipped (fail closed).
func SetEnvBypassRules(raw []string) {
	rules, errs := parseEnvBypassRules(raw)
	for _, err := range errs {
		slog.Error("Ignoring invalid AUTH_BYPASS_RULES entry", "error", err)
	}
	for i := range rules {
		rules[i].Source = "env"
		if rules[i].Allows() && defaultFeedRequired() {
			rules[i].DefaultFeedConfigured = true
			rules[i].BlockedFeedIDs = appendFeedID(rules[i].BlockedFeedIDs, DefaultIPFeedID)
		}
	}
	cur := activeBypass.Load()
	activeBypass.Store(&bypassSet{env: rules, ui: cur.ui})
	if len(rules) > 0 {
		slog.Warn("Auth bypass rules from AUTH_BYPASS_RULES are active; matching requests skip authentication", "rules", ruleTexts(rules))
	}
}

// parseEnvBypassRules parses AUTH_BYPASS_RULES for both the standalone set
// and the cluster policy capture. Duplicate rule texts collapse to one rule,
// deny winning, in first-seen order. Invalid entries are returned as errors.
func parseEnvBypassRules(raw []string) ([]BypassRule, []error) {
	var rules []BypassRule
	var errs []error
	index := map[string]int{}
	for _, s := range raw {
		r, err := ParseBypassRule(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", s, err))
			continue
		}
		if i, ok := index[r.Rule]; ok {
			if r.Action == BypassDeny {
				rules[i] = r
			}
			continue
		}
		index[r.Rule] = len(rules)
		rules = append(rules, r)
	}
	return rules, errs
}

// parseStoredRuleText parses a bypass_rules key. Stored keys are canonical
// rule texts without a "!" prefix (the action lives in meta); anything else
// is corrupt, in standalone and cluster mode alike.
func parseStoredRuleText(text string) (BypassRule, error) {
	r, err := ParseBypassRule(text)
	if err != nil {
		return BypassRule{}, err
	}
	if r.Rule != text {
		return BypassRule{}, fmt.Errorf("stored rule %q is not canonical", text)
	}
	return r, nil
}

// decodeStoredRuleMeta returns a stored rule's metadata with a normalized
// action and policy. A corrupt row must not drop the other rules (losing a
// deny rule would open its path), so it fails closed alone: an unknown action
// requires login and keeps its policy; an unreadable policy blocks every client.
func decodeStoredRuleMeta(rule string, meta []byte) BypassRule {
	var m BypassRule
	if err := json.Unmarshal(meta, &m); err != nil {
		slog.Error("Stored bypass rule has unreadable metadata; blocking it", "rule", rule, "error", err)
		return BypassRule{Action: BypassDeny, RulePolicy: invalidRulePolicy}
	}
	if action, err := normalizeAction(m.Action); err != nil {
		slog.Error("Stored bypass rule has an unknown action; requiring login", "rule", rule, "error", err)
		m.Action = BypassDeny
	} else {
		m.Action = action
	}
	policy, err := NormalizeRulePolicy(m.RulePolicy)
	if err != nil {
		slog.Error("Stored bypass rule has an invalid policy; blocking it", "rule", rule, "error", err)
		m.Action, policy = BypassDeny, invalidRulePolicy
	}
	m.RulePolicy = policy
	return m
}

// ReloadBypassRules refreshes the UI-managed rules from the database. A
// database error keeps the previous set; a corrupt row fails closed alone.
func ReloadBypassRules() error {
	// bypass_rules holds the canonical rule text and its JSON metadata
	// (action, note, audit fields).
	rows, err := PG.Query(Ctx, "SELECT rule, meta FROM bypass_rules")
	if err != nil {
		return err
	}
	vals := map[string][]byte{}
	for rows.Next() {
		var rule string
		var meta []byte
		if err := rows.Scan(&rule, &meta); err != nil {
			rows.Close()
			return err
		}
		vals[rule] = meta
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rules := make([]BypassRule, 0, len(vals))
	for field, meta := range vals {
		r, err := ParseBypassRule(field)
		if err != nil || strings.HasPrefix(strings.TrimSpace(field), "!") {
			slog.Error("Ignoring invalid stored bypass rule", "rule", field, "error", err)
			continue
		}
		if r.Rule != field {
			// Legacy key: keep enforcing it (a deny rule must not lapse) under its canonical form.
			slog.Warn("Stored bypass rule key is not canonical; loading it as its canonical form", "rule", field, "canonical", r.Rule)
		}
		m := decodeStoredRuleMeta(field, meta)
		r.Action = m.Action
		r.RulePolicy = m.RulePolicy
		r.Source = "ui"
		r.Note, r.CreatedBy, r.CreatedAt = m.Note, m.CreatedBy, m.CreatedAt
		r.UpdatedBy, r.UpdatedAt = m.UpdatedBy, m.UpdatedAt
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Rule < rules[j].Rule })
	cur := activeBypass.Load()
	activeBypass.Store(&bypassSet{env: cur.env, ui: rules})
	// The WAF policy follows the same refresh cycle; an error keeps the last one.
	if err := ReloadWAF(Ctx); err != nil {
		slog.Error("Failed to refresh WAF policy, keeping previous", "error", err)
	}
	return nil
}

// StartBypassRefresher loads the UI rules now and every interval, so all
// instances pick up changes made on another one.
func StartBypassRefresher(ctx context.Context, interval time.Duration) {
	if err := ReloadBypassRules(); err != nil {
		slog.Error("Failed to load auth bypass rules", "error", err)
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := ReloadBypassRules(); err != nil {
					slog.Error("Failed to refresh auth bypass rules, keeping previous set", "error", err)
				}
			}
		}
	}()
}

// parseRuleInput parses the rule text and action from the admin UI. The
// action field wins over a "!" prefix in the rule text only when it says deny.
func parseRuleInput(raw, action string) (BypassRule, error) {
	r, err := ParseBypassRule(raw)
	if err != nil {
		return BypassRule{}, err
	}
	a, err := normalizeAction(action)
	if err != nil {
		return BypassRule{}, err
	}
	if a == BypassDeny {
		r.Action = BypassDeny
	}
	return r, nil
}

func trimNote(note string) string {
	note = strings.TrimSpace(note)
	if len(note) > maxBypassNote {
		note = strings.ToValidUTF8(note[:maxBypassNote], "")
	}
	return note
}

func reloadAfter(op string) {
	if err := ReloadBypassRules(); err != nil {
		slog.Error("Failed to reload auth bypass rules after "+op, "error", err)
	}
}

// AddBypassRule stores a new UI-managed rule and reloads the active set. An
// existing rule for the same host and path is not overwritten.
func AddBypassRule(raw, action, note, createdBy string, policies ...RulePolicy) (BypassRule, error) {
	r, err := parseRuleInput(raw, action)
	if err != nil {
		return BypassRule{}, err
	}
	policy, err := optionalRulePolicy(policies, RulePolicy{})
	if err != nil {
		return BypassRule{}, err
	}
	if err = ValidateRuleAction(r.Action, policy); err != nil {
		return BypassRule{}, err
	}
	if err = requireSchemaV2(Ctx, policy); err != nil {
		return BypassRule{}, err
	}
	r.RulePolicy = policy
	err = policyMutation(Ctx, func(tx pgx.Tx) error {
		var err error
		policy, err = applyDefaultRulePolicy(Ctx, tx, r, policy)
		if err != nil {
			return err
		}
		r.RulePolicy = policy
		var count int
		if err := tx.QueryRow(Ctx, "SELECT count(*) FROM bypass_rules").Scan(&count); err != nil {
			return err
		}
		// Env rules share the limit: both end up in every active set.
		if count+len(activeBypass.Load().env) >= maxBypassRules {
			return errBypassTooMany
		}
		meta, _ := json.Marshal(BypassRule{RulePolicy: policy, Action: r.Action, Note: trimNote(note), CreatedBy: createdBy, CreatedAt: time.Now().Unix()})
		tag, err := tx.Exec(Ctx, "INSERT INTO bypass_rules(rule,meta) VALUES($1,$2) ON CONFLICT(rule) DO NOTHING", r.Rule, meta)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrBypassExists
		}
		return syncRuleFeedReferences(Ctx, tx, r.Rule, policy.BlockedFeedIDs)
	})
	if err != nil {
		return BypassRule{}, err
	}
	reloadAfter("add")
	return r, nil
}

// UpdateBypassRule changes the rule text, action and note of a UI-managed
// rule, keeping its creation metadata. It returns the old and new rule.
func UpdateBypassRule(oldRaw, newRaw, action, note, updatedBy string, policies ...RulePolicy) (BypassRule, BypassRule, error) {
	old, err := ParseBypassRule(oldRaw)
	if err != nil {
		return BypassRule{}, BypassRule{}, err
	}
	r, err := parseRuleInput(newRaw, action)
	if err != nil {
		return BypassRule{}, BypassRule{}, err
	}
	err = policyMutation(Ctx, func(tx pgx.Tx) error {
		var prevMeta []byte
		err := tx.QueryRow(Ctx, "SELECT meta FROM bypass_rules WHERE rule = $1 FOR UPDATE", old.Rule).Scan(&prevMeta)
		if isNoRows(err) {
			return ErrBypassNotFound
		} else if err != nil {
			return err
		}
		var prev BypassRule
		if err := json.Unmarshal(prevMeta, &prev); err != nil {
			return err
		}
		old.RulePolicy = prev.RulePolicy
		policy, err := optionalRulePolicy(policies, prev.RulePolicy)
		if err != nil {
			return err
		}
		if err := ValidateRuleAction(r.Action, policy); err != nil {
			return err
		}
		// A closed gate also blocks edits of v2 rules: the disabled form
		// fields would otherwise silently drop their restrictions.
		if prev.NeedsSchemaV2() {
			if err := requireSchemaV2(Ctx, prev.RulePolicy); err != nil {
				return err
			}
		} else if err := requireSchemaV2(Ctx, policy); err != nil {
			return err
		}
		previousAction, _ := normalizeAction(prev.Action)
		if len(policies) == 0 && previousAction == BypassDeny && r.Allows() {
			policy.DefaultFeedConfigured = false
		}
		policy, err = applyDefaultRulePolicy(Ctx, tx, r, policy)
		if err != nil {
			return err
		}
		r.RulePolicy = policy
		old.Action, _ = normalizeAction(prev.Action)

		meta, _ := json.Marshal(BypassRule{
			RulePolicy: policy,
			Action:     r.Action, Note: trimNote(note),
			CreatedBy: prev.CreatedBy, CreatedAt: prev.CreatedAt,
			UpdatedBy: updatedBy, UpdatedAt: time.Now().Unix(),
		})
		if r.Rule == old.Rule {
			if _, err := tx.Exec(Ctx, "UPDATE bypass_rules SET meta=$2 WHERE rule=$1", r.Rule, meta); err != nil {
				return err
			}
			return syncRuleFeedReferences(Ctx, tx, r.Rule, policy.BlockedFeedIDs)
		}
		tag, err := tx.Exec(Ctx, "INSERT INTO bypass_rules (rule, meta) VALUES ($1, $2) ON CONFLICT (rule) DO NOTHING", r.Rule, meta)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrBypassExists
		}
		if err := syncRuleFeedReferences(Ctx, tx, r.Rule, policy.BlockedFeedIDs); err != nil {
			return err
		}
		_, err = tx.Exec(Ctx, "DELETE FROM bypass_rules WHERE rule=$1", old.Rule)
		return err
	})
	if err != nil {
		return BypassRule{}, BypassRule{}, err
	}
	reloadAfter("update")
	return old, r, nil
}

// RemoveBypassRule deletes a UI-managed rule and returns its stored state, so
// the caller can offer an undo.
func RemoveBypassRule(raw string) (BypassRule, bool, error) {
	r, parseErr := ParseBypassRule(raw)
	// Legacy or corrupt stored keys are matched by their exact text when the
	// canonical form finds nothing, so the admin can always remove them.
	keys := []string{raw}
	if parseErr == nil && r.Rule != raw {
		keys = []string{r.Rule, raw}
	}
	removed := false
	err := policyMutation(Ctx, func(tx pgx.Tx) error {
		for _, key := range keys {
			var meta []byte
			err := tx.QueryRow(Ctx, "DELETE FROM bypass_rules WHERE rule=$1 RETURNING meta", key).Scan(&meta)
			if isNoRows(err) {
				continue
			}
			if err != nil {
				return err
			}
			removed = true
			if parseErr != nil {
				r = BypassRule{Rule: key}
			}
			stored := decodeStoredRuleMeta(key, meta)
			r.Action, r.Note, r.RulePolicy = stored.Action, stored.Note, stored.RulePolicy
			return syncRuleFeedReferences(Ctx, tx, key, nil)
		}
		return nil
	})
	if err != nil {
		return BypassRule{}, false, err
	}
	if !removed && parseErr != nil {
		return BypassRule{}, false, parseErr
	}
	reloadAfter("delete")
	return r, removed, nil
}

// PolicySchemaV2Ready reports whether every cluster node can enforce schema 2
// rule fields. Nil (single node, no cluster) means the local node can.
var PolicySchemaV2Ready func(context.Context) (bool, error)

var ErrPolicySchemaV2 = userError("passkey, time window and dry run settings are disabled until every cluster node reports it supports policy schema 2")

func requireSchemaV2(ctx context.Context, p RulePolicy) error {
	if !p.NeedsSchemaV2() || PolicySchemaV2Ready == nil {
		return nil
	}
	ready, err := PolicySchemaV2Ready(ctx)
	if err != nil || !ready {
		return ErrPolicySchemaV2
	}
	return nil
}

// DescribeBypassRule renders the rule scope for the admin UI.
func DescribeBypassRule(r BypassRule) string {
	target := r.Host
	if r.Wildcard {
		target = "any subdomain of " + r.Host
	}
	var scope string
	switch {
	case r.Exact:
		scope = "Only the root page / of " + target
	case r.Path == "":
		scope = "All requests to " + target
	default:
		scope = r.Path + " and below on " + target
	}
	if r.Allows() {
		return scope + ": public"
	}
	return scope + ": login required"
}

func ruleTexts(rules []BypassRule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		if r.Allows() {
			out[i] = r.Rule
		} else {
			out[i] = "!" + r.Rule
		}
	}
	return out
}

// Legacy non-policy callers preserve existing restrictions when editing.
func optionalRulePolicy(policies []RulePolicy, fallback RulePolicy) (RulePolicy, error) {
	if len(policies) > 1 {
		return RulePolicy{}, userError("expected at most one policy")
	}
	if len(policies) == 1 {
		fallback = policies[0]
	}
	return NormalizeRulePolicy(fallback)
}

// NormalizeRequestHost exposes normalizeRequestHost for display callers.
func NormalizeRequestHost(h string) string { return normalizeRequestHost(h) }
