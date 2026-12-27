package core

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// WAFPolicySchema is the worker policy schema the WAF needs: the default
// policy carries feed conditions (schema 4), so WAF saves wait for it.
const WAFPolicySchema = 5 // 4: feed conditions, 5: score settings

// usesFeeds reports a rule with a feed condition; nil-safe.
func (c *WAFConfig) usesFeeds() bool {
	return c != nil && slices.ContainsFunc(c.Rules, func(r WAFRule) bool { return len(r.Match.Feeds)+len(r.Match.NotInFeeds) > 0 })
}

// wafFeedNotListed reports a client listed in none of the feeds. It needs
// every feed loaded: an unknown answer does not match (fail open).
func wafFeedNotListed(feeds *feedSnapshot, ids []string, client netip.Addr) bool {
	if feeds == nil || !client.IsValid() {
		return false
	}
	for _, id := range ids {
		index, ok := feeds.indexes[id]
		if !ok || index.contains(client) {
			return false
		}
	}
	return true
}

// WAFFeedPreset is a public IP list a built-in WAF rule matches clients against.
// Its IP feed row is created and switched with the rule.
type WAFFeedPreset struct {
	Name           string
	URL            string
	RefreshMinutes int
}

// ID is stable per URL, so every node and release agrees on it.
func (p WAFFeedPreset) ID() string { return uuid.NewSHA1(uuid.NameSpaceURL, []byte(p.URL)).String() }

// wafFeedRules are the R3 feed templates. Spamhaus DROP and FireHOL level 1
// list hijacked, bogon and criminal networks and are on by default; the rest
// are opt-in. Lists that may include ordinary users default to challenge.
var wafFeedRules = []struct {
	id, name, action string
	on               bool
	feeds            []WAFFeedPreset
	crawler          string // set: a fake crawler rule (UA claims it, address not listed)
	source           string // the publisher's page, linked in the console
}{
	{"feed-spamhaus-drop", "Spamhaus DROP (hijacked networks)", WAFActionDeny, true, []WAFFeedPreset{
		{"WAF: Spamhaus DROP IPv4", "https://www.spamhaus.org/drop/drop.txt", 720},
		{"WAF: Spamhaus DROP IPv6", "https://www.spamhaus.org/drop/dropv6.txt", 720},
	}, "", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/"},
	{"feed-firehol-l1", "FireHOL level 1 (attacks, malware, bogons)", WAFActionDeny, true, []WAFFeedPreset{
		{"WAF: FireHOL level 1", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", 360},
	}, "", "https://iplists.firehol.org/?ipset=firehol_level1"},
	{"feed-datacenter", "Datacenter and hosting networks (X4BNet), score only", WAFActionScore, true, []WAFFeedPreset{
		{"WAF: Datacenter IPv4 (X4BNet)", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt", 1440},
		{"WAF: Datacenter IPv6 (X4BNet)", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt", 1440},
	}, "", "https://github.com/X4BNet/lists_vpn"},
	// R8: a User-Agent claiming a search engine from an address outside that
	// engine's published list is a fake crawler (+20 points).
	{"fake-googlebot", "Fake Googlebot", WAFActionScore, true, []WAFFeedPreset{
		{"WAF: Googlebot addresses", "https://developers.google.com/static/search/apis/ipranges/googlebot.json", 360},
	}, "googlebot", "https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests"},
	{"fake-bingbot", "Fake Bingbot", WAFActionScore, true, []WAFFeedPreset{
		{"WAF: Bingbot addresses", "https://www.bing.com/toolbox/bingbot.json", 360},
	}, "bingbot", "https://www.bing.com/webmasters/help/how-to-verify-bingbot-3905dc26"},
	{"fake-applebot", "Fake Applebot", WAFActionScore, true, []WAFFeedPreset{
		{"WAF: Applebot addresses", "https://search.developer.apple.com/applebot.json", 360},
	}, "applebot", "https://support.apple.com/en-us/119829"},
	{"fake-duckduckbot", "Fake DuckDuckBot", WAFActionScore, true, []WAFFeedPreset{
		{"WAF: DuckDuckBot addresses", "https://duckduckgo.com/duckduckbot.json", 360},
	}, "duckduckbot", "https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot"},
	{"feed-feodo", "abuse.ch Feodo Tracker (botnet C2)", WAFActionDeny, false, []WAFFeedPreset{
		{"WAF: Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", 60},
	}, "", "https://feodotracker.abuse.ch/blocklist/"},
	{"feed-ipsum-3", "IPsum level 3 (on 3+ blocklists)", WAFActionChallenge, false, []WAFFeedPreset{
		{"WAF: IPsum level 3", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", 1440},
	}, "", "https://github.com/stamparm/ipsum"},
	{"feed-netapi", "NetAPI compromised IPs (attacked its sensors in the last 48 hours)", WAFActionChallenge, false, []WAFFeedPreset{
		{"WAF: NetAPI compromised IPs", "https://netapi.com/api2/netapi-compromised-ips.txt", 60},
	}, "", "https://netapi.com/compromised-ips/"},
	{"feed-vetter", "Vetter attackers (last 7 days, IPv4)", WAFActionChallenge, false, []WAFFeedPreset{
		{"WAF: Vetter attackers", "https://vetter.sh/lists/vetter-all-7d.v4.txt", 60},
	}, "", "https://vetter.sh/"},
	{"feed-tor-exits", "Tor exit nodes", WAFActionChallenge, false, []WAFFeedPreset{
		{"WAF: Tor exit nodes", "https://check.torproject.org/torbulkexitlist", 60},
	}, "", "https://blog.torproject.org/changes-tor-exit-list-service/"},
}

// WAFFeedSources maps each list rule to its publisher's page.
func WAFFeedSources() map[string]string {
	out := make(map[string]string, len(wafFeedRules))
	for _, f := range wafFeedRules {
		out[f.id] = f.source
	}
	return out
}

func builtinWAFFeedRules() []WAFRule {
	out := make([]WAFRule, 0, len(wafFeedRules))
	for _, f := range wafFeedRules {
		ids := make([]string, len(f.feeds))
		for i, p := range f.feeds {
			ids[i] = p.ID()
		}
		r := WAFRule{ID: f.id, Name: f.name, Builtin: true, Enabled: f.on, Mode: WAFModeEnforce, Action: f.action, Match: WAFMatch{Feeds: ids}}
		if f.action == WAFActionScore {
			r.Points = WAFPointsDatacenter
		}
		if f.crawler != "" {
			r.Points = WAFPointsFakeCrawler
			r.Match = WAFMatch{UserAgentContains: []string{f.crawler}, NotInFeeds: ids}
		}
		out = append(out, r)
	}
	return out
}

// A bypass rule using a preset keeps it downloading: switching the WAF off must
// not leave that rule pointing at a missing feed.
var errWAFPresetFeed = userError("this list belongs to a WAF feed rule; switch the rule in the WAF section instead")

// wafFeedPreset reports whether id is a preset feed; refresh then drops
// entries wider than the safety limit (FireHOL lists 224.0.0.0/3) instead of
// refusing the whole list.
func wafFeedPreset(id string) bool {
	for _, f := range wafFeedRules {
		if slices.ContainsFunc(f.feeds, func(p WAFFeedPreset) bool { return p.ID() == id }) {
			return true
		}
	}
	return false
}

// syncWAFFeeds creates the preset feed rows and switches each one on only
// while a rule using it is on, so disabled lists are not downloaded.
func syncWAFFeeds(ctx context.Context, tx pgx.Tx, c WAFConfig) error {
	on := func(id string) bool {
		return c.Enabled && slices.ContainsFunc(c.Rules, func(r WAFRule) bool { return r.ID == id && r.Enabled })
	}
	// Preset rows count toward the feed limit. Only rules that are on need
	// theirs: refuse before inserting any. The others take slots that are left.
	var total, needed int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM ip_feeds").Scan(&total); err != nil {
		return err
	}
	missing := map[string]bool{}
	for _, f := range wafFeedRules {
		for _, p := range f.feeds {
			var exists bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM ip_feeds WHERE id=$1)", p.ID()).Scan(&exists); err != nil {
				return err
			}
			missing[p.ID()] = !exists
			if !exists && on(f.id) {
				needed++
			}
		}
	}
	spare := MaxIPFeeds - total - needed
	if needed > 0 && spare < 0 {
		return WAFChangeError{fmt.Errorf("the WAF feed rules need %d IP feed slots; remove custom feeds to stay within %d", needed, MaxIPFeeds)}
	}
	for _, f := range wafFeedRules {
		for _, p := range f.feeds {
			if missing[p.ID()] && !on(f.id) {
				if spare <= 0 {
					continue
				}
				spare--
			}
			_, err := tx.Exec(ctx, `INSERT INTO ip_feeds(id,name,source_url,refresh_minutes,enabled,created_by,created_at,updated_by,updated_at)
VALUES($1,$2,$3,$4,$5,'system',extract(epoch from now())::bigint,'system',extract(epoch from now())::bigint)
ON CONFLICT(id) DO UPDATE SET enabled=EXCLUDED.enabled OR EXISTS(SELECT 1 FROM bypass_rule_feeds b WHERE b.feed_id=ip_feeds.id)
WHERE ip_feeds.enabled IS DISTINCT FROM (EXCLUDED.enabled OR EXISTS(SELECT 1 FROM bypass_rule_feeds b WHERE b.feed_id=ip_feeds.id))`, p.ID(), p.Name, p.URL, p.RefreshMinutes, on(f.id))
			if err != nil {
				return fmt.Errorf("WAF feed %s: %w", p.Name, err)
			}
		}
	}
	var entries int64
	if err := tx.QueryRow(ctx, "SELECT coalesce(sum(entry_count),0) FROM ip_feeds WHERE enabled").Scan(&entries); err != nil {
		return err
	}
	if entries > MaxWorkerFeedPrefixes {
		return WAFChangeError{fmt.Errorf("enabled IP feeds would hold %d prefixes, over the %d limit; switch a feed off first", entries, MaxWorkerFeedPrefixes)}
	}
	return nil
}

// EnsureWAFDefaults stores the WAF policy (the defaults when none is stored)
// and syncs the preset feed rows, so default-on feed rules reach workers and
// templates added by an upgrade get their feeds. It waits for policy schema 3.
func EnsureWAFDefaults(ctx context.Context) (done bool, err error) {
	if PolicySchemaReady != nil {
		if ready, err := PolicySchemaReady(ctx, WAFPolicySchema); err != nil || !ready {
			return false, err
		}
	}
	_, err = UpdateWAFConfig(ctx, "system", func(*WAFConfig) error { return nil })
	return err == nil, err
}

// StartWAFDefaults retries EnsureWAFDefaults until it has stored the policy.
func StartWAFDefaults(ctx context.Context) {
	go func() {
		for {
			done, err := EnsureWAFDefaults(ctx)
			if err != nil {
				slog.Warn("WAF default policy not stored yet", "error", err)
			}
			if done {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
		}
	}()
}

// withoutWideEntries drops prefixes wider than the feed safety limit from a
// normalized feed body.
func withoutWideEntries(normalized []byte) []byte {
	var kept [][]byte
	for line := range bytes.SplitSeq(normalized, []byte("\n")) {
		p, err := netip.ParsePrefix(strings.TrimSpace(string(line)))
		if err != nil {
			continue
		}
		minBits := 16
		if p.Addr().Is4() {
			minBits = 8
		}
		if p.Bits() >= minBits {
			kept = append(kept, line)
		}
	}
	return bytes.Join(kept, []byte("\n"))
}

// wafFeedMatch reports whether the client is listed in any of the feeds. A
// feed that is not loaded yet does not match: the WAF fails open.
func wafFeedMatch(feeds *feedSnapshot, ids []string, client netip.Addr) bool {
	if feeds == nil || !client.IsValid() {
		return false
	}
	for _, id := range ids {
		if index, ok := feeds.indexes[id]; ok && index.contains(client) {
			return true
		}
	}
	return false
}

// verifiedCrawler reports a search engine crawler whose address is in the list
// that engine publishes. The User-Agent alone proves nothing, and without a
// loaded list nobody is verified.
func verifiedCrawler(req WAFRequest) bool {
	ua := strings.ToLower(req.UserAgent)
	for _, f := range wafFeedRules {
		if f.crawler == "" || !strings.Contains(ua, f.crawler) {
			continue
		}
		for _, p := range f.feeds {
			if wafFeedMatch(req.feeds, []string{p.ID()}, req.ClientIP) {
				return true
			}
		}
	}
	return false
}
