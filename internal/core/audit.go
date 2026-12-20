package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type AuditLog struct {
	Timestamp int64                  `json:"timestamp"`
	Action    string                 `json:"action"`
	Username  string                 `json:"username"`
	IP        string                 `json:"ip"`
	Details   map[string]interface{} `json:"details"`
}

func LogAudit(action, username, ip string, details map[string]interface{}) {
	if details == nil {
		details = make(map[string]interface{})
	}

	// Automatically add country if not provided
	if _, ok := details["country"]; !ok {
		details["country"] = GetCountryCode(ip)
	}

	slog.Info("audit log", "action", action, "username", username, "ip", ip, "details", details)

	// Increment metrics
	AuditLogsTotal.WithLabelValues(action).Inc()

	entry := AuditLog{
		Timestamp: time.Now().Unix(),
		Action:    action,
		Username:  username,
		IP:        ip,
		Details:   details,
	}
	if PG == nil {
		return
	}
	if err := insertAuditLog(Ctx, PG, entry, true); err != nil {
		slog.Error("Failed to store audit log entry", "error", err)
	}
}

// auditChainLockID serializes chained inserts across nodes, so each entry
// links to the one inserted right before it.
const auditChainLockID = 0x72617564 // "raud"

// insertAuditLog stores one entry. Audit fields can carry attacker input, and
// Postgres text and jsonb values cannot hold NUL, so NULs are replaced with
// U+FFFD instead of failing the insert (which would drop the entry).
//
// With linkOwner the entry records the UID of the account currently holding
// the username, which UserAuditLogs selects by. The Redis import passes
// false: its entries may belong to an earlier account with the same name.
//
// The entry is hash-chained to the newest chained entry (see auditHash). The
// hash covers details as Postgres prints the stored jsonb, so a verifier can
// recompute it from the row alone.
func insertAuditLog(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, l AuditLog, linkOwner bool) error {
	action, username, ip := auditText(l.Action), auditText(l.Username), auditText(l.IP)
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", auditChainLockID); err != nil {
			return err
		}
		var prev []byte
		err := tx.QueryRow(ctx, "SELECT hash FROM audit_logs WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1").Scan(&prev)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var id int64
		var details string
		if err := tx.QueryRow(ctx, `INSERT INTO audit_logs (ts, action, username, ip, details, user_uid)
			VALUES ($1, $2, $3, $4, $5, CASE WHEN $6::boolean THEN (SELECT uid FROM users WHERE username = $3) END)
			RETURNING id, details::text`,
			l.Timestamp, action, username, ip, auditDetailsJSON(l.Details), linkOwner && l.Username != "").Scan(&id, &details); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE audit_logs SET prev_hash = $2, hash = $3 WHERE id = $1",
			id, prev, auditHash(prev, l.Timestamp, action, username, ip, details))
		return err
	})
}

// auditHash is SHA-256 over the previous hash and the row content, encoded as
// a JSON array so field boundaries are unambiguous.
func auditHash(prev []byte, ts int64, action, username, ip, details string) []byte {
	b, _ := json.Marshal([]any{hex.EncodeToString(prev), ts, action, username, ip, details})
	sum := sha256.Sum256(b)
	return sum[:]
}

func stripNUL(s string) string {
	return strings.ReplaceAll(s, "\x00", "�")
}

// auditText makes a text column value storable: Postgres rejects NUL and
// invalid UTF-8, either of which would drop the entry.
func auditText(s string) string {
	return strings.ToValidUTF8(stripNUL(s), "")
}

// auditDetailsJSON encodes details for the jsonb column, which rejects the
// \u0000 escape. Only payloads containing it take the slower rewrite path.
func auditDetailsJSON(details map[string]interface{}) []byte {
	if details == nil {
		return []byte("{}")
	}
	b, err := json.Marshal(details)
	if err != nil {
		slog.Warn("Audit details not encodable, stored as {}", "error", err)
		return []byte("{}")
	}
	if !bytes.Contains(b, []byte(`\u0000`)) {
		return b
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		slog.Warn("Audit details not decodable, stored as {}", "error", err)
		return []byte("{}")
	}
	b, _ = json.Marshal(stripNULDeep(v))
	return b
}

func stripNULDeep(v any) any {
	switch t := v.(type) {
	case string:
		return stripNUL(t)
	case []any:
		for i := range t {
			t[i] = stripNULDeep(t[i])
		}
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[stripNUL(k)] = stripNULDeep(x)
		}
		return m
	}
	return v
}

func queryAuditLogs(sql string, args ...any) ([]AuditLog, error) {
	rows, err := PG.Query(Ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := []AuditLog{}
	for rows.Next() {
		var l AuditLog
		var details []byte
		if err := rows.Scan(&l.Timestamp, &l.Action, &l.Username, &l.IP, &details); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(details, &l.Details)
		logs = append(logs, l)
	}
	return logs, rows.Err()
}

// RecentAuditLogs returns the newest entries of the global audit log.
func RecentAuditLogs(limit int) ([]AuditLog, error) {
	return FilterAuditLogs(AuditFilter{}, limit)
}

// AuditFilter narrows the global audit log. Zero fields match everything.
type AuditFilter struct {
	Actor        string // exact username
	ActionPrefix string // e.g. "ADMIN_BYPASS_"
	Since        int64  // unix seconds, inclusive
}

// FilterAuditLogs returns the newest entries matching f.
func FilterAuditLogs(f AuditFilter, limit int) ([]AuditLog, error) {
	return queryAuditLogs(`SELECT ts, action, username, ip, details FROM audit_logs
		WHERE ($1 = '' OR username = $1) AND ($2 = '' OR starts_with(action, $2)) AND ts >= $3
		ORDER BY id DESC LIMIT $4`, f.Actor, f.ActionPrefix, f.Since, limit)
}

// AuditChainStatus is the result of checking the hash chain.
type AuditChainStatus struct {
	Checked   int   // chained entries whose hash and link were checked
	Unchained int   // entries without a hash after the first chained one
	BrokenID  int64 // first entry whose hash or link does not match (0 = none)
}

// OK reports a fully intact chain. A window without chained entries is not
// OK: nothing was verified.
func (s AuditChainStatus) OK() bool { return s.Checked > 0 && s.BrokenID == 0 && s.Unchained == 0 }

type auditChainRow struct {
	id                            int64
	ts                            int64
	action, username, ip, details string
	prev, hash                    []byte
}

// VerifyAuditChain checks the newest window entries. The oldest chained entry
// in the window is the anchor: its link is trusted, since its predecessor may
// be pruned or outside the window. Entries from before the chain existed are
// skipped until the first chained one.
func VerifyAuditChain(ctx context.Context, window int) (AuditChainStatus, error) {
	if PG == nil {
		return AuditChainStatus{}, errors.New("audit chain: database not configured")
	}
	if window <= 0 {
		return AuditChainStatus{}, errors.New("audit chain: window must be positive")
	}
	rows, err := PG.Query(ctx, `SELECT id, ts, action, username, ip, details::text, prev_hash, hash FROM
		(SELECT * FROM audit_logs ORDER BY id DESC LIMIT $1) w ORDER BY id`, window)
	if err != nil {
		return AuditChainStatus{}, err
	}
	defer rows.Close()
	var v auditVerifier
	for rows.Next() {
		var r auditChainRow
		if err := rows.Scan(&r.id, &r.ts, &r.action, &r.username, &r.ip, &r.details, &r.prev, &r.hash); err != nil {
			return AuditChainStatus{}, err
		}
		if !v.add(r) {
			return v.st, nil
		}
	}
	return v.st, rows.Err()
}

// auditVerifier checks rows one at a time in ascending id order.
type auditVerifier struct {
	st   AuditChainStatus
	last []byte
}

// add checks one row and reports whether verification should continue.
func (v *auditVerifier) add(r auditChainRow) bool {
	if r.hash == nil {
		if v.last != nil {
			v.st.Unchained++
		}
		return true
	}
	if (v.last != nil && !bytes.Equal(r.prev, v.last)) ||
		!bytes.Equal(r.hash, auditHash(r.prev, r.ts, r.action, r.username, r.ip, r.details)) {
		v.st.BrokenID = r.id
		return false
	}
	v.last = r.hash
	v.st.Checked++
	return true
}

// verifyAuditRows checks rows in ascending id order.
func verifyAuditRows(rows []auditChainRow) AuditChainStatus {
	var v auditVerifier
	for _, r := range rows {
		if !v.add(r) {
			break
		}
	}
	return v.st
}

// UserAuditLogs returns the newest entries owned by the account currently
// named username, so a recreated account does not see the history of a
// deleted one with the same name. Entries carry the owner's UID; older ones
// without it are shown only when strictly newer than an account with a known
// creation time (timestamps have one-second precision, so the creation second
// itself is ambiguous, and created_at 0 gives no boundary at all).
func UserAuditLogs(username string, limit int) ([]AuditLog, error) {
	return queryAuditLogs(`SELECT a.ts, a.action, a.username, a.ip, a.details
		FROM audit_logs a LEFT JOIN users u ON u.username = $1
		WHERE a.username = $1
			AND (a.user_uid = u.uid OR (a.user_uid IS NULL AND u.created_at > 0 AND a.ts > u.created_at))
		ORDER BY a.id DESC LIMIT $2`, username, limit)
}

// PruneAuditLogs deletes entries older than retentionDays (0 keeps everything).
func PruneAuditLogs(retentionDays int) {
	if retentionDays <= 0 || PG == nil {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -retentionDays).Unix()
	// Delete only the id prefix before the first entry to keep, so a row with
	// an out-of-order timestamp cannot punch a hole into the hash chain.
	tag, err := PG.Exec(Ctx, `DELETE FROM audit_logs WHERE id <
		COALESCE((SELECT min(id) FROM audit_logs WHERE ts >= $1), (SELECT max(id) + 1 FROM audit_logs), 0)`, cutoff)
	if err != nil {
		slog.Error("Failed to prune audit log", "error", err)
		return
	}
	if n := tag.RowsAffected(); n > 0 {
		slog.Info("Pruned old audit log entries", "count", n, "retention_days", retentionDays)
	}
}
