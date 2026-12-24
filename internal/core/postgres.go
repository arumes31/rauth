package core

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PG is the durable store: accounts, their credentials, auth generations,
// bypass rules and the audit log. Redis keeps only ephemeral state (sessions,
// rate limits, invites, in-flight ceremonies).
var PG *pgxpool.Pool

//go:embed migrations/*.sql
var migrationFS embed.FS

// postgresConnectTimeout bounds how long startup waits for the database, so a
// container started alongside Postgres survives its initialization.
const postgresConnectTimeout = 60 * time.Second

func InitPostgres(cfg *Config) error { return initPostgres(cfg, true) }

// InitPostgresWorker requires coordinated SQL authority and an already migrated
// compatible schema. A worker never receives a schema-creation capability.
func InitPostgresWorker(cfg *Config) error {
	if cfg == nil {
		return errors.New("worker startup requires configuration")
	}
	mode, err := configuredAuthStateMode(cfg)
	if err != nil || mode != "postgres" {
		return errors.New("worker startup requires PostgreSQL authentication authority")
	}
	return initPostgres(cfg, false)
}
func initPostgres(cfg *Config, migrate bool) error {
	poolCfg, err := postgresPoolConfig(cfg.PostgresURL)
	if err != nil {
		return fmt.Errorf("invalid Postgres connection settings: %w", err)
	}
	if err := configureAuthStateDatabase(cfg, poolCfg); err != nil {
		return err
	}
	poolCfg.ConnConfig.ConnectTimeout = 5 * time.Second

	pool, err := pgxpool.NewWithConfig(Ctx, poolCfg)
	if err != nil {
		return err
	}

	deadline := time.Now().Add(postgresConnectTimeout)
	for {
		err = pool.Ping(Ctx)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			pool.Close()
			return fmt.Errorf("failed to connect to Postgres: %w", err)
		}
		slog.Warn("Postgres not reachable yet, retrying", "error", err)
		time.Sleep(2 * time.Second)
	}

	check := VerifyWorkerSchema
	if migrate {
		check = Migrate
	}
	if err := check(Ctx, pool); err != nil {
		pool.Close()
		return fmt.Errorf("postgres schema initialization failed: %w", err)
	}
	PG = pool
	return nil
}

// postgresPoolConfig preserves the historical default while respecting an
// explicit pgx pool_max_conns in either URL or keyword connection syntax.
func postgresPoolConfig(connection string) (*pgxpool.Config, error) {
	// Use the driver's parser for option presence, including escaping and
	// keyword DSNs, before pgxpool consumes its own RuntimeParams.
	raw, err := pgx.ParseConfig(connection)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.ParseConfig(connection)
	if err != nil {
		return nil, err
	}
	if _, configured := raw.RuntimeParams["pool_max_conns"]; !configured {
		pool.MaxConns = 20
	}
	return pool, nil
}

// migrationLockID serializes schema migrations across instances starting at once.
const migrationLockID = 0x72617574 // "raut"

// Migrate applies every embedded migration not yet recorded in
// schema_migrations, each in its own transaction.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockID); err != nil {
		conn.Release()
		return err
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", migrationLockID); err != nil {
			// A session lock still held must not return to the pool.
			slog.Warn("Migration advisory unlock failed; closing connection", "error", err)
			_ = conn.Conn().Close(unlockCtx)
		}
		conn.Release()
	}()

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    integer PRIMARY KEY,
		applied_at timestamptz NOT NULL DEFAULT now()
	)`); err != nil {
		return err
	}

	files, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(files)

	for _, file := range files {
		name := strings.TrimPrefix(file, "migrations/")
		version, err := strconv.Atoi(strings.SplitN(name, "_", 2)[0])
		if err != nil {
			return fmt.Errorf("migration %s: name must start with a version number", name)
		}
		if version <= 0 {
			return fmt.Errorf("migration %s: version must be positive", name)
		}
		var applied bool
		if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)", version).Scan(&applied); err != nil {
			return err
		}
		if applied {
			continue
		}
		body, err := migrationFS.ReadFile(file)
		if err != nil {
			return err
		}
		err = pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", version)
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
		slog.Info("Applied database migration", "migration", name)
	}
	return nil
}

// isNoRows reports whether err means the queried row does not exist.
func isNoRows(err error) bool {
	return errors.Is(err, pgx.ErrNoRows)
}

// validateAuthStateDatabase checks only TLS verification and reports whether
// SQL auth state is active. pool.Config() returns a copy, so a built pool can
// be validated here but never gains AfterConnect afterwards.
func validateAuthStateDatabase(cfg *Config, poolCfg *pgxpool.Config) (bool, error) {
	mode, err := configuredAuthStateMode(cfg)
	if err != nil || mode != "postgres" {
		return false, err
	}
	verified := func(config *tls.Config) bool {
		return config != nil && !config.InsecureSkipVerify && config.ServerName != ""
	}
	if !verified(poolCfg.ConnConfig.TLSConfig) {
		return false, errors.New("SQL authentication requires PostgreSQL TLS hostname verification (sslmode=verify-full)")
	}
	for _, fallback := range poolCfg.ConnConfig.Fallbacks {
		if !verified(fallback.TLSConfig) {
			return false, errors.New("SQL authentication prohibits unverified PostgreSQL fallback connections")
		}
	}
	return true, nil
}

// SQL authentication may only use verified TLS and writable-primary connections.
// Deployment additionally routes through fenced, leader-aware endpoints that
// terminate existing connections when a leader is withdrawn.
func configureAuthStateDatabase(cfg *Config, poolCfg *pgxpool.Config) error {
	postgres, err := validateAuthStateDatabase(cfg, poolCfg)
	if err != nil || !postgres {
		return err
	}
	poolCfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		// Pool constructors outlive request cancellation; ConnectTimeout ends
		// before this callback, so its live primary check needs its own bound.
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		var writable bool
		if err := conn.QueryRow(ctx, "SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'").Scan(&writable); err != nil {
			return err
		}
		if !writable {
			return errors.New("SQL authentication connection is not a writable primary")
		}
		return nil
	}
	return nil
}

// dbQueryTimeout bounds request-path SQL calls that have no caller context.
const dbQueryTimeout = 10 * time.Second

// dbCtx derives a bounded context from Ctx for one SQL call or transaction.
func dbCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(Ctx, dbQueryTimeout)
}
