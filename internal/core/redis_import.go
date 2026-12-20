package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

// redisImportMarker records in app_meta that the one-time import ran.
const redisImportMarker = "redis_import"

// ImportFromRedis copies the durable data that versions before the Postgres
// store kept in Redis (DB 0: accounts, passkeys, recovery codes, auth
// generations, bypass rules; DB 3: audit log) into Postgres. It runs once, in
// a single transaction, and only into an empty users table. Redis is left
// untouched so a rollback to the previous image keeps working.
func ImportFromRedis(cfg *Config) error {
	var done bool
	if err := PG.QueryRow(Ctx, "SELECT EXISTS (SELECT 1 FROM app_meta WHERE key = $1)", redisImportMarker).Scan(&done); err != nil {
		return err
	}
	if done {
		return nil
	}

	opts := redisOptions(cfg)
	userDB := redis.NewClient(copyOptions(opts, redisLegacyUserDB))
	defer func() { _ = userDB.Close() }()
	auditDB := redis.NewClient(copyOptions(opts, redisLegacyAuditDB))
	defer func() { _ = auditDB.Close() }()
	return importFromRedis(Ctx, userDB, auditDB)
}

// importStats counts what an import copied, for the log.
type importStats struct {
	Users, Passkeys, RecoveryCodes, AuthGenerations, BypassRules, AuditEntries int
}

func importFromRedis(ctx context.Context, userDB, auditDB *redis.Client) error {
	var stats importStats
	err := pgx.BeginFunc(ctx, PG, func(tx pgx.Tx) error {
		// Serialize concurrent starts; the loser sees the marker afterwards.
		if _, err := tx.Exec(ctx, "LOCK TABLE app_meta IN EXCLUSIVE MODE"); err != nil {
			return err
		}
		var done, hasUsers bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM app_meta WHERE key = $1),
			EXISTS (SELECT 1 FROM users)`, redisImportMarker).Scan(&done, &hasUsers); err != nil {
			return err
		}
		if done {
			return nil
		}
		if hasUsers {
			slog.Warn("Postgres already holds users; skipping Redis import")
		} else {
			var err error
			if stats, err = copyRedisData(ctx, tx, userDB, auditDB); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, "INSERT INTO app_meta (key, value) VALUES ($1, $2)", redisImportMarker,
			fmt.Sprintf("users=%d passkeys=%d recovery_codes=%d auth_generations=%d bypass_rules=%d audit_entries=%d",
				stats.Users, stats.Passkeys, stats.RecoveryCodes, stats.AuthGenerations, stats.BypassRules, stats.AuditEntries))
		return err
	})
	if err != nil {
		return fmt.Errorf("redis import failed: %w", err)
	}
	if stats != (importStats{}) {
		slog.Info("Imported data from Redis into Postgres",
			"users", stats.Users, "passkeys", stats.Passkeys, "recovery_codes", stats.RecoveryCodes,
			"auth_generations", stats.AuthGenerations, "bypass_rules", stats.BypassRules, "audit_entries", stats.AuditEntries)
	}
	return nil
}

// scanKeys returns the keys matching pattern in first-seen order. SCAN may
// report a key more than once, so duplicates are dropped.
func scanKeys(ctx context.Context, client *redis.Client, pattern string) ([]string, error) {
	var keys []string
	seen := map[string]struct{}{}
	iter := client.Scan(ctx, 0, pattern, 500).Iterator()
	for key := range iter.Vals(ctx) {
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	return keys, iter.Err()
}

func copyRedisData(ctx context.Context, tx pgx.Tx, userDB, auditDB *redis.Client) (importStats, error) {
	var stats importStats

	// Accounts: "user:<name>" hashes. Usernames cannot contain ':', which
	// separates them from the per-user satellite keys. Hashes without a
	// username field are stubs left by stale writes, not accounts.
	keys, err := scanKeys(ctx, userDB, "user:*")
	if err != nil {
		return stats, err
	}
	var usernames []string
	for _, key := range keys {
		name := strings.TrimPrefix(key, "user:")
		if strings.Contains(name, ":") {
			continue
		}
		// Redis errors abort the import so the transaction rolls back and the
		// next start retries; only keys of another type are skipped.
		t, err := userDB.Type(ctx, key).Result()
		if err != nil {
			return stats, err
		}
		if t != "hash" {
			continue
		}
		h, err := userDB.HGetAll(ctx, key).Result()
		if err != nil {
			return stats, err
		}
		if h["username"] == "" {
			continue
		}
		var uid any
		if parsed, err := uuid.Parse(h["uid"]); err == nil {
			uid = parsed
		}
		createdAt, _ := strconv.ParseInt(h["created_at"], 10, 64)
		groups := h["groups"]
		if groups == "" {
			groups = "default"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users (username, password, email, groups, is_admin, totp_secret, uid, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			name, h["password"], h["email"], groups, h["is_admin"] == "1", h["2fa_secret"], uid, createdAt); err != nil {
			return stats, fmt.Errorf("user %s: %w", name, err)
		}
		usernames = append(usernames, name)
		stats.Users++
	}

	for _, name := range usernames {
		// Passkeys: the v2 hash (field = hex credential ID), else the legacy list.
		creds := map[string]string{}
		hash, err := userDB.HGetAll(ctx, "user:"+name+":webauthn_creds_v2").Result()
		if err != nil {
			return stats, err
		}
		for id, data := range hash {
			creds[id] = data
		}
		if len(creds) == 0 {
			list, err := userDB.LRange(ctx, "user:"+name+":webauthn_creds", 0, -1).Result()
			if err != nil {
				return stats, err
			}
			for _, data := range list {
				var c StoredCredential
				if json.Unmarshal([]byte(data), &c) == nil && len(c.ID) > 0 {
					creds[fmt.Sprintf("%x", c.ID)] = data
				}
			}
		}
		for id, data := range creds {
			var c StoredCredential
			if err := json.Unmarshal([]byte(data), &c); err != nil || len(c.ID) == 0 {
				slog.Warn("Skipping unreadable passkey during import", "user", name, "credential", id)
				continue
			}
			if _, err := tx.Exec(ctx, "INSERT INTO webauthn_credentials (username, cred_id, data, created_at) VALUES ($1, $2, $3, $4)",
				name, id, jsonbSafe([]byte(data)), c.CreatedAt); err != nil {
				return stats, fmt.Errorf("passkey of %s: %w", name, err)
			}
			stats.Passkeys++
		}

		codes, err := userDB.SMembers(ctx, "user:"+name+":recovery_codes").Result()
		if err != nil {
			return stats, err
		}
		if len(codes) > 0 {
			if _, err := tx.Exec(ctx, "INSERT INTO recovery_codes (username, code_hash) SELECT $1, unnest($2::text[])", name, codes); err != nil {
				return stats, fmt.Errorf("recovery codes of %s: %w", name, err)
			}
			stats.RecoveryCodes += len(codes)
		}
	}

	// Auth generations, including those of deleted accounts.
	genKeys, err := scanKeys(ctx, userDB, "authgen:*")
	if err != nil {
		return stats, err
	}
	for _, key := range genKeys {
		v, err := userDB.Get(ctx, key).Result()
		if errors.Is(err, redis.Nil) {
			continue
		}
		if err != nil {
			return stats, err
		}
		gen, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			slog.Warn("Skipping unreadable auth generation during import", "key", key)
			continue
		}
		if _, err := tx.Exec(ctx, "INSERT INTO auth_generations (username, gen) VALUES ($1, $2)", strings.TrimPrefix(key, "authgen:"), gen); err != nil {
			return stats, err
		}
		stats.AuthGenerations++
	}

	// Bypass rules: field = rule, value = JSON metadata. Unreadable metadata
	// cannot go into a jsonb column; it is imported as a deny rule (fail closed).
	rules, err := userDB.HGetAll(ctx, "auth_bypass_rules").Result()
	if err != nil {
		return stats, err
	}
	for rule, meta := range rules {
		if !json.Valid([]byte(meta)) {
			slog.Warn("Bypass rule metadata unreadable; importing it as a deny rule", "rule", rule)
			meta = `{"action":"deny"}`
		}
		if _, err := tx.Exec(ctx, "INSERT INTO bypass_rules (rule, meta) VALUES ($1, $2)", rule, jsonbSafe([]byte(meta))); err != nil {
			return stats, err
		}
		stats.BypassRules++
	}

	// Audit log: the global list plus the per-user lists, which can reach
	// further back. Entries appear in both, so identical payloads are merged.
	raw := map[string]struct{}{}
	global, err := auditDB.LRange(ctx, "audit_logs", 0, -1).Result()
	if err != nil {
		return stats, err
	}
	for _, e := range global {
		raw[e] = struct{}{}
	}
	userLogKeys, err := scanKeys(ctx, auditDB, "user_audit_logs:*")
	if err != nil {
		return stats, err
	}
	for _, key := range userLogKeys {
		entries, err := auditDB.LRange(ctx, key, 0, -1).Result()
		if err != nil {
			return stats, err
		}
		for _, e := range entries {
			raw[e] = struct{}{}
		}
	}
	type rawEntry struct {
		log AuditLog
		raw string
	}
	var entries []rawEntry
	skipped := 0
	for e := range raw {
		var l AuditLog
		if json.Unmarshal([]byte(e), &l) == nil && l.Action != "" {
			entries = append(entries, rawEntry{l, e})
		} else {
			skipped++
		}
	}
	if skipped > 0 {
		slog.Warn("Skipping unreadable audit entries during import", "count", skipped)
	}
	// Same-second entries are ordered by payload so the hash chain is reproducible.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].log.Timestamp != entries[j].log.Timestamp {
			return entries[i].log.Timestamp < entries[j].log.Timestamp
		}
		return entries[i].raw < entries[j].raw
	})
	logs := make([]AuditLog, len(entries))
	for i, e := range entries {
		logs[i] = e.log
	}
	if err := importAuditChain(ctx, tx, logs); err != nil {
		return stats, err
	}
	stats.AuditEntries = len(entries)

	return stats, nil
}

// importAuditChain appends entries to the audit hash chain inside tx with one
// chain lock, instead of insertAuditLog's per-row savepoint and lock.
func importAuditChain(ctx context.Context, tx pgx.Tx, entries []AuditLog) error {
	if len(entries) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", auditChainLockID); err != nil {
		return err
	}
	var prev []byte
	err := tx.QueryRow(ctx, "SELECT hash FROM audit_logs WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1").Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	for _, l := range entries {
		action, username, ip := stripNUL(l.Action), stripNUL(l.Username), stripNUL(l.IP)
		var id int64
		var details string
		if err := tx.QueryRow(ctx, `INSERT INTO audit_logs (ts, action, username, ip, details)
			VALUES ($1, $2, $3, $4, $5) RETURNING id, details::text`,
			l.Timestamp, action, username, ip, auditDetailsJSON(l.Details)).Scan(&id, &details); err != nil {
			return err
		}
		hash := auditHash(prev, l.Timestamp, action, username, ip, details)
		if _, err := tx.Exec(ctx, "UPDATE audit_logs SET prev_hash = $2, hash = $3 WHERE id = $1", id, prev, hash); err != nil {
			return err
		}
		prev = hash
	}
	return nil
}

// jsonbSafe rewrites the \u0000 escape, which jsonb rejects, in valid JSON.
func jsonbSafe(b []byte) []byte {
	if !bytes.Contains(b, []byte(`\u0000`)) {
		return b
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return b
	}
	out, err := json.Marshal(stripNULDeep(v))
	if err != nil {
		return b
	}
	return out
}
