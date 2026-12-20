package core

import (
	"context"
	"log/slog"
	"runtime/debug"
	"time"
)

// WAF challenge state lives in the shared security counters, keyed by the
// rate-limit IP bucket, so a pass earned on one node holds on every node and
// works with host-only cookies.
const (
	wafPendingTTL = 10 * time.Minute
	// WAFTimeBudget is the evaluation time above which a request is reported slow.
	WAFTimeBudget = 2 * time.Millisecond
)

func wafKey(kind, ip string) string { return "waf_" + kind + ":" + RateLimitIP(ip) }

// WAFPassed reports whether the client solved a challenge recently. An error
// means the counters are unavailable; callers apply the host's fail mode.
func WAFPassed(ip string) (bool, error) {
	n := RateLimitCount(wafKey("pass", ip))
	if n < 0 {
		return false, errWAFState
	}
	return n > 0, nil
}

// MarkWAFChallenge records that the client must solve a challenge.
func MarkWAFChallenge(ip string) error {
	_, err := incrAndExpire("rate_limit:"+wafKey("pending", ip), int(wafPendingTTL.Seconds()))
	return err
}

// WAFChallengePending reports an outstanding challenge without a pass. A read
// error reports false: the login flow must keep working during an outage.
func WAFChallengePending(ip string) bool {
	if RateLimitCount(wafKey("pending", ip)) <= 0 {
		return false
	}
	passed, err := WAFPassed(ip)
	return err == nil && !passed
}

// GrantWAFPass stores a solved challenge for ttl and clears the pending mark.
func GrantWAFPass(ip string, ttl time.Duration) error {
	ttl = max(ttl, time.Second) // int(ttl.Seconds()) of a sub-second TTL is 0
	if _, err := incrAndExpire("rate_limit:"+wafKey("pass", ip), int(ttl.Seconds())); err != nil {
		return err
	}
	ResetRateLimit(wafKey("pending", ip))
	return nil
}

// UseWAFNonce consumes a challenge nonce. fresh is false for a replay; err
// means the counters are unavailable, which is not a replay.
func UseWAFNonce(nonce string, ttl time.Duration) (fresh bool, err error) {
	ttl = max(ttl, time.Second)
	n, err := incrAndExpire("rate_limit:waf_pow_used:"+nonce, int(ttl.Seconds()))
	return err == nil && n == 1, err
}

type wafStateError struct{}

func (wafStateError) Error() string { return "WAF challenge state is unavailable" }

var errWAFState error = wafStateError{}

// EvaluateWAF runs the WAF for one request with the guardrails applied: the
// kill switch, a recovered panic (reported as an error, so the caller applies
// the fail mode), and latency accounting against WAFTimeBudget.
func EvaluateWAF(ctx context.Context, req WAFRequest) (v WAFVerdict, err error) {
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			slog.Error("WAF evaluation panicked", "panic", r, "stack", string(debug.Stack()))
			WAFDecisionsTotal.WithLabelValues("", "error").Inc()
			v, err = WAFVerdict{FailClosed: wafFailClosedForContext(ctx, req.Host)}, errWAFState
		}
		elapsed := time.Since(start)
		WAFEvalSeconds.Observe(elapsed.Seconds())
		if elapsed > WAFTimeBudget {
			WAFDecisionsTotal.WithLabelValues("", "slow").Inc()
			slog.Warn("WAF evaluation exceeded its time budget", "elapsed", elapsed)
		}
	}()
	return EvaluateWAFForContext(ctx, req), nil
}

func wafFailClosedForContext(ctx context.Context, host string) (closed bool) {
	defer func() { _ = recover() }()
	w := activeWAF.Load()
	if snapshot, ok := PolicySnapshotFromContext(ctx); ok {
		w = snapshot.waf
	}
	if w == nil {
		return false
	}
	h, _ := w.hostSetting(host)
	return h.FailClosed
}
