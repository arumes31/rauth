package core

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// activeWAF is the local policy for nodes without a signed policy snapshot.
var activeWAF atomic.Pointer[compiledWAF]

// wafKilled is the operator kill switch (WAF_DISABLED=true); it wins over policy.
var wafKilled atomic.Bool

// WAFActive reports whether the WAF is on here: not killed and enabled in the
// policy in force. Login and SSO use it so an off switch also stops redirects.
func WAFActive(ctx context.Context) bool {
	if wafKilled.Load() {
		return false
	}
	if snapshot, ok := PolicySnapshotFromContext(ctx); ok {
		return snapshot.waf != nil && snapshot.waf.cfg.Enabled
	}
	w := activeWAF.Load()
	return w != nil && w.cfg.Enabled
}

// SetWAFKillSwitch is set once at startup from the configuration.
func SetWAFKillSwitch(off bool) { wafKilled.Store(off) }

// ErrPolicySchemaV3 blocks WAF changes until every node can enforce them.
var ErrPolicySchemaV3 = errors.New("WAF settings are disabled until every cluster node reports it supports policy schema 5")

// PolicySchemaReady reports whether every cluster node can enforce the given
// policy schema. Nil (single node, no cluster) means the local node can.
var PolicySchemaReady func(context.Context, int) (bool, error)

func init() {
	w, _ := compileWAF(DefaultWAFConfig())
	activeWAF.Store(w)
}

// readWAFConfig returns the stored config; found is false when none was saved.
func readWAFConfig(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (WAFConfig, bool, error) {
	var raw []byte
	err := q.QueryRow(ctx, "SELECT config FROM waf_settings WHERE singleton").Scan(&raw)
	if isNoRows(err) {
		return DefaultWAFConfig(), false, nil
	}
	if err != nil {
		return WAFConfig{}, false, err
	}
	var c WAFConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return WAFConfig{}, false, err
	}
	return mergeBuiltinWAFRules(c), true, nil
}

// score is nil-safe: no settings means scoring off.
func (c WAFConfig) score() WAFScore {
	if c.Score == nil {
		return WAFScore{}
	}
	return *c.Score
}

// mergeBuiltinWAFRules keeps templates added in newer releases visible: a
// stored config gains any missing built-in rule, disabled.
func mergeBuiltinWAFRules(c WAFConfig) WAFConfig {
	have := map[string]bool{}
	for _, r := range c.Rules {
		have[r.ID] = true
	}
	if c.Score == nil {
		c.Score = new(DefaultWAFScore())
	}
	for _, r := range BuiltinWAFRules() {
		if !have[r.ID] {
			c.Rules = append(c.Rules, r)
		}
	}
	return c
}

// CurrentWAFConfig returns the stored config, or the defaults.
func CurrentWAFConfig(ctx context.Context) (WAFConfig, error) {
	c, _, err := readWAFConfig(ctx, PG)
	return c, err
}

// ReloadWAF refreshes the local policy. A database or decode error keeps the
// previous policy.
func ReloadWAF(ctx context.Context) error {
	c, _, err := readWAFConfig(ctx, PG)
	if err != nil {
		return err
	}
	w, err := compileWAF(c)
	if err != nil {
		return err
	}
	activeWAF.Store(w)
	return nil
}

// WAFChangeError is a refused change (bad input), not a storage failure.
type WAFChangeError struct{ Err error }

func (e WAFChangeError) Error() string { return e.Err.Error() }
func (e WAFChangeError) Unwrap() error { return e.Err }

// SaveWAFConfig replaces the stored config; see UpdateWAFConfig.
func SaveWAFConfig(ctx context.Context, c WAFConfig, by string) (WAFConfig, error) {
	return UpdateWAFConfig(ctx, by, func(cur *WAFConfig) error { *cur = c; return nil })
}

// UpdateWAFConfig reads, changes, validates and stores the config under the
// policy lock in one transaction, so concurrent edits cannot drop each other.
func UpdateWAFConfig(ctx context.Context, by string, change func(*WAFConfig) error) (WAFConfig, error) {
	if PolicySchemaReady != nil {
		ready, err := PolicySchemaReady(ctx, WAFPolicySchema)
		if err != nil || !ready {
			return WAFConfig{}, ErrPolicySchemaV3
		}
	}
	var n WAFConfig
	err := policyMutation(ctx, func(tx pgx.Tx) error {
		cur, _, err := readWAFConfig(ctx, tx)
		if err != nil {
			return err
		}
		if err := change(&cur); err != nil {
			return WAFChangeError{err}
		}
		if n, err = NormalizeWAFConfig(cur); err != nil {
			return WAFChangeError{err}
		}
		if err := syncWAFFeeds(ctx, tx, n); err != nil {
			return err
		}
		raw, err := json.Marshal(n)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO waf_settings(singleton,config,updated_by,updated_at) VALUES(true,$1,$2,$3)
ON CONFLICT(singleton) DO UPDATE SET config=EXCLUDED.config,updated_by=EXCLUDED.updated_by,updated_at=EXCLUDED.updated_at`, raw, by, time.Now().Unix())
		return err
	})
	if err != nil {
		return WAFConfig{}, err
	}
	if err := ReloadWAF(ctx); err != nil {
		slog.Error("WAF saved but local reload failed", "error", err)
	}
	return n, nil
}

// WAFScoreFor returns the scoring settings in force for host; off when the
// WAF is off globally or for that host.
func WAFScoreFor(ctx context.Context, host string) WAFScore {
	if !WAFActive(ctx) {
		return WAFScore{}
	}
	if snapshot, ok := PolicySnapshotFromContext(ctx); ok {
		if h, _ := snapshot.waf.hostSetting(host); h.Disabled {
			return WAFScore{}
		}
		return snapshot.waf.cfg.score()
	}
	if h, _ := activeWAF.Load().hostSetting(host); h.Disabled {
		return WAFScore{}
	}
	if snapshot, ok := PolicySnapshotFromContext(ctx); ok {
		return snapshot.waf.cfg.score()
	}
	return activeWAF.Load().cfg.score()
}

// EvaluateWAFForContext evaluates the request against the signed snapshot's
// WAF on workers, or the local policy otherwise.
func EvaluateWAFForContext(ctx context.Context, req WAFRequest) WAFVerdict {
	if wafKilled.Load() {
		return WAFVerdict{}
	}
	if snapshot, ok := PolicySnapshotFromContext(ctx); ok {
		req.feeds = &snapshot.feeds
		return snapshot.waf.evaluate(req)
	}
	req.feeds = activeFeeds.Load()
	return activeWAF.Load().evaluate(req)
}
