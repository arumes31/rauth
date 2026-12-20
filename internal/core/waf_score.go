package core

import (
	"cmp"
	"log/slog"
	"math"
	"slices"
	"sync"
	"time"
)

// WAFScore configures the per-client threat score (R5) and bans (R6). Scores
// are kept per node in memory and halve every ten minutes; bans are shared
// through the security counters so they hold on every node.
type WAFScore struct {
	Enabled     bool `json:"enabled"`
	ChallengeAt int  `json:"challenge_at"`
	BanAt       int  `json:"ban_at"`
}

// DefaultWAFScore challenges at 10 points and bans at 30.
func DefaultWAFScore() WAFScore { return WAFScore{Enabled: true, ChallengeAt: 10, BanAt: 30} }

// Points a client earns. Static traits (a datacenter network) count once per
// window; behaviour counts every time.
const (
	WAFPointsChallengeRule = 5
	WAFPointsDenyRule      = 10
	WAFPointsDatacenter    = 5
	WAFPointsFakeCrawler   = 20
	WAFPointsTrap          = 30

	wafScoreHalfLife  = 10 * time.Minute
	wafScoreMaxIPs    = 50000
	wafBanCacheTTL    = 15 * time.Second
	wafStrikeTTL      = 7 * 24 * time.Hour
	wafRecentBanLimit = 50
)

// wafBanDurations escalate with each ban inside the strike window.
var wafBanDurations = []time.Duration{time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}

type wafScoreEntry struct {
	score  float64
	at     time.Time
	traits map[string]time.Time // trait -> when it last counted
}

type wafBanCacheEntry struct {
	banned bool
	until  time.Time
}

// WAFBan is a ban this node issued, for the admin list.
type WAFBan struct {
	IP       string
	Until    time.Time
	Strike   int
	Reason   string
	IssuedAt time.Time
}

var wafScores = struct {
	sync.Mutex
	m      map[string]*wafScoreEntry
	bans   map[string]wafBanCacheEntry
	recent []WAFBan
}{m: map[string]*wafScoreEntry{}, bans: map[string]wafBanCacheEntry{}}

var wafNow = time.Now

func decayed(e *wafScoreEntry, now time.Time) float64 {
	// A backward clock step must not grow the score.
	if now.Sub(e.at) <= 0 {
		return e.score
	}
	return e.score * math.Exp2(-now.Sub(e.at).Hours()/wafScoreHalfLife.Hours())
}

// AddWAFScore adds points for the client's network and returns its score. A
// non-empty trait counts at most once per half-life.
func AddWAFScore(ip string, points int, trait string) float64 {
	bucket := RateLimitIP(ip)
	now := wafNow()
	wafScores.Lock()
	defer wafScores.Unlock()
	e := wafScores.m[bucket]
	if e == nil {
		if len(wafScores.m) >= wafScoreMaxIPs {
			pruneWAFScores(now)
		}
		e = &wafScoreEntry{at: now}
		wafScores.m[bucket] = e
	}
	e.score, e.at = decayed(e, now), now
	if trait != "" {
		if last, ok := e.traits[trait]; ok && now.Sub(last) < wafScoreHalfLife {
			return e.score
		}
		if e.traits == nil {
			e.traits = map[string]time.Time{}
		}
		e.traits[trait] = now
	}
	e.score += float64(points)
	return e.score
}

// WAFScoreOf returns the client's current score on this node.
func WAFScoreOf(ip string) float64 {
	wafScores.Lock()
	defer wafScores.Unlock()
	if e := wafScores.m[RateLimitIP(ip)]; e != nil {
		return decayed(e, wafNow())
	}
	return 0
}

// pruneWAFScores drops faded entries, then the lowest scores, keeping three
// quarters of the cap: a flood of fresh networks cannot wipe real offenders.
// The caller holds the lock.
func pruneWAFScores(now time.Time) {
	for k, e := range wafScores.m {
		if decayed(e, now) < 1 {
			delete(wafScores.m, k)
		}
	}
	if excess := len(wafScores.m) - wafScoreMaxIPs*3/4; excess > 0 {
		keys := make([]string, 0, len(wafScores.m))
		for k := range wafScores.m {
			keys = append(keys, k)
		}
		scores := make(map[string]float64, len(keys))
		for _, k := range keys {
			scores[k] = decayed(wafScores.m[k], now)
		}
		slices.SortFunc(keys, func(a, b string) int { return cmp.Compare(scores[a], scores[b]) })
		for _, k := range keys[:excess] {
			delete(wafScores.m, k)
		}
	}
}

// WAFBanned reports a shared ban for the client's network. The answer is
// cached briefly per node; an error means the counters are unavailable.
func WAFBanned(ip string) (bool, error) {
	bucket := RateLimitIP(ip)
	now := wafNow()
	wafScores.Lock()
	cached, ok := wafScores.bans[bucket]
	wafScores.Unlock()
	if ok && now.Before(cached.until) {
		return cached.banned, nil
	}
	n := RateLimitCount("waf_ban:" + bucket)
	if n < 0 {
		return false, errWAFState
	}
	wafScores.Lock()
	if len(wafScores.bans) >= wafScoreMaxIPs {
		wafScores.bans = map[string]wafBanCacheEntry{}
	}
	wafScores.bans[bucket] = wafBanCacheEntry{banned: n > 0, until: now.Add(wafBanCacheTTL)}
	wafScores.Unlock()
	return n > 0, nil
}

// BanWAFClient bans the client's network for the next duration in its strike
// ladder (1 h, 24 h, 7 d) and resets its score.
func BanWAFClient(ip, reason string) (time.Duration, error) {
	bucket := RateLimitIP(ip)
	// Another node or request already banned it: a second strike would claim a
	// longer ban than the existing key's expiry gives.
	banned := RateLimitCount("waf_ban:" + bucket)
	if banned < 0 {
		return 0, errWAFState
	}
	if banned > 0 {
		wafScores.Lock()
		delete(wafScores.m, bucket)
		wafScores.bans[bucket] = wafBanCacheEntry{banned: true, until: wafNow().Add(wafBanCacheTTL)}
		wafScores.Unlock()
		return 0, nil
	}
	// The ban is written before its strike, so a failed write never uses up
	// a strike. shortcut: two nodes banning at once can both count a strike;
	// make it an atomic set-if-absent if that ever shows in practice.
	strikes := RateLimitCount("waf_strikes:" + bucket)
	if strikes < 0 {
		return 0, errWAFState
	}
	strike := strikes + 1
	d := wafBanDurations[min(int(strike), len(wafBanDurations))-1]
	if _, err := incrAndExpire("rate_limit:waf_ban:"+bucket, int(d.Seconds())); err != nil {
		return 0, err
	}
	if _, err := incrAndExpire("rate_limit:waf_strikes:"+bucket, int(wafStrikeTTL.Seconds())); err != nil {
		slog.Warn("WAF ban strike was not recorded", "network", bucket, "error", err)
	}
	now := wafNow()
	wafScores.Lock()
	delete(wafScores.m, bucket)
	wafScores.bans[bucket] = wafBanCacheEntry{banned: true, until: now.Add(wafBanCacheTTL)}
	wafScores.recent = append(wafScores.recent, WAFBan{IP: bucket, Until: now.Add(d), Strike: int(strike), Reason: reason, IssuedAt: now})
	if len(wafScores.recent) > wafRecentBanLimit {
		wafScores.recent = wafScores.recent[len(wafScores.recent)-wafRecentBanLimit:]
	}
	wafScores.Unlock()
	WAFDecisionsTotal.WithLabelValues("score", "banned").Inc()
	slog.Warn("WAF banned a client network", "network", bucket, "duration", d, "strike", strike, "reason", reason)
	return d, nil
}

// UnbanWAFClient lifts a ban and its strikes and clears the score on this
// node. Other nodes see it once their short ban cache expires.
func UnbanWAFClient(ip string) error {
	bucket := RateLimitIP(ip)
	for _, key := range []string{"rate_limit:waf_ban:" + bucket, "rate_limit:waf_strikes:" + bucket} {
		if err := resetCounter(key); err != nil {
			return err
		}
	}
	wafScores.Lock()
	delete(wafScores.m, bucket)
	delete(wafScores.bans, bucket)
	wafScores.recent = slicesDeleteBan(wafScores.recent, bucket)
	wafScores.Unlock()
	return nil
}

// resetCounter deletes one security counter and reports a failure, unlike
// ResetRateLimit, so an unban is never claimed when it did not happen.
func resetCounter(fullKey string) error {
	if securityCounters != nil {
		return securityCounters.Reset(Ctx, fullKey)
	}
	return RateLimitDB.Del(Ctx, fullKey).Err()
}

func slicesDeleteBan(bans []WAFBan, bucket string) []WAFBan {
	out := bans[:0]
	for _, b := range bans {
		if b.IP != bucket {
			out = append(out, b)
		}
	}
	return out
}

// RecentWAFBans lists bans this node issued that have not expired.
func RecentWAFBans() []WAFBan {
	now := wafNow()
	wafScores.Lock()
	defer wafScores.Unlock()
	var out []WAFBan
	for i := len(wafScores.recent) - 1; i >= 0; i-- {
		if b := wafScores.recent[i]; b.Until.After(now) {
			out = append(out, b)
		}
	}
	return out
}
