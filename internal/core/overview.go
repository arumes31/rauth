package core

import (
	"context"
	"errors"
	"time"
)

var errNoPG = errors.New("postgres not connected")

// CountUsersWithPasskeys returns how many accounts have at least one passkey.
func CountUsersWithPasskeys(ctx context.Context) (int, error) {
	if PG == nil {
		return 0, errNoPG
	}
	var n int
	err := PG.QueryRow(ctx, "SELECT COUNT(DISTINCT username) FROM webauthn_credentials").Scan(&n)
	return n, err
}

// DailyFailedLogins counts LOGIN_FAILED and 2FA_FAILED audit entries per UTC
// day for the last days days, oldest first. Days older than the audit
// retention simply read as zero.
func DailyFailedLogins(ctx context.Context, days int, now time.Time) ([]int, error) {
	if days <= 0 {
		return []int{}, nil
	}
	if PG == nil {
		return nil, errNoPG
	}
	y, m, d := now.UTC().Date()
	start := time.Date(y, m, d, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1)).Unix()
	rows, err := PG.Query(ctx, `SELECT (ts - $1) / 86400, COUNT(*) FROM audit_logs
		WHERE action IN ('LOGIN_FAILED', '2FA_FAILED') AND ts >= $1 GROUP BY 1`, start)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]int, days)
	for rows.Next() {
		var day int64
		var n int
		if err := rows.Scan(&day, &n); err != nil {
			return nil, err
		}
		if day >= 0 && day < int64(days) {
			out[day] = n
		}
	}
	return out, rows.Err()
}

// NodeExpiry is an enabled cluster node whose enrollment (pinned key) ends soon.
type NodeExpiry struct {
	NodeID    string
	Role      string
	ExpiresAt time.Time
}

// ExpiringClusterNodes lists enabled cluster nodes whose enrollment expires
// within the given window (already expired ones included).
func ExpiringClusterNodes(ctx context.Context, within time.Duration) ([]NodeExpiry, error) {
	if PG == nil {
		return nil, errNoPG
	}
	rows, err := PG.Query(ctx, `SELECT node_id::text, role, expires_at FROM cluster_nodes
		WHERE enabled AND expires_at < clock_timestamp() + make_interval(secs => $1) ORDER BY expires_at`, within.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeExpiry
	for rows.Next() {
		var n NodeExpiry
		if err := rows.Scan(&n.NodeID, &n.Role, &n.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
