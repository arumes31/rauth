// Package pgtest gives tests a Postgres pool on a private schema.
//
// Tests need RAUTH_TEST_DATABASE_URL pointing at a server where the user may
// create schemas, e.g.
//
//	docker run -d --name rauth-test-pg -e POSTGRES_PASSWORD=test -p 55432:5432 --mount type=bind,source=/absolute/test-pg,target=/var/lib/postgresql postgres:18-alpine
//	RAUTH_TEST_DATABASE_URL=postgres://postgres:test@localhost:55432/postgres?sslmode=disable go test ./...
//
// Without it, tests that need the database are skipped locally and fail in CI.
package pgtest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// EnvURL names the variable holding the test server's connection string.
const EnvURL = "RAUTH_TEST_DATABASE_URL"

var (
	once    sync.Once
	pool    *pgxpool.Pool
	openErr error
	perTest atomic.Int32 // schemas handed out by OpenPerTest
	// slots keeps the parallel tests of a machine with many cores within the
	// server's connection limit.
	slots = make(chan struct{}, 8)
)

var nonIdent = regexp.MustCompile(`[^a-z0-9_]+`)

// schemaName derives a schema from the test binary, so packages tested in
// parallel by "go test ./..." never share tables.
func schemaName() string {
	base := strings.ToLower(filepath.Base(os.Args[0]))
	base = strings.TrimSuffix(strings.TrimSuffix(base, ".exe"), ".test")
	return "rauth_test_" + nonIdent.ReplaceAllString(base, "_")
}

// newPool returns a pool whose search_path is the given schema, recreated empty
// and migrated.
func newPool(url, schema string, migrate func(context.Context, *pgxpool.Pool) error) (*pgxpool.Pool, error) {
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		return nil, err
	}
	ident := pgx.Identifier{schema}.Sanitize()
	_, err = admin.Exec(ctx, fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE; CREATE SCHEMA %s", ident, ident))
	_ = admin.Close(ctx)
	if err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 8
	p, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return p, migrate(ctx, p)
}

func serverURL(t testing.TB) string {
	t.Helper()
	url := os.Getenv(EnvURL)
	if url == "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s must be set in CI", EnvURL)
		}
		t.Skipf("%s not set; skipping test that needs Postgres", EnvURL)
	}
	return url
}

// Open returns a pool whose search_path is a schema recreated empty on the
// first call in this process. migrate is run once to create the tables.
func Open(t testing.TB, migrate func(context.Context, *pgxpool.Pool) error) *pgxpool.Pool {
	t.Helper()
	url := serverURL(t)
	once.Do(func() { pool, openErr = newPool(url, schemaName(), migrate) })
	if openErr != nil {
		t.Fatalf("test Postgres: %v", openErr)
	}
	return pool
}

// OpenPerTest is Open with a new schema and pool on every call, so tests that
// use it may run in parallel.
func OpenPerTest(t testing.TB, migrate func(context.Context, *pgxpool.Pool) error) *pgxpool.Pool {
	t.Helper()
	url := serverURL(t)
	slots <- struct{}{}
	t.Cleanup(func() { <-slots })
	p, err := newPool(url, fmt.Sprintf("%s_%d", schemaName(), perTest.Add(1)), migrate)
	if p != nil {
		t.Cleanup(p.Close)
	}
	if err != nil {
		t.Fatalf("test Postgres: %v", err)
	}
	return p
}

var (
	truncateOnce     sync.Once
	truncateStmt     string
	policySourceSeed bool
)

// Reset empties application tables and restores required singleton seed rows.
func Reset(t testing.TB, p *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	truncateOnce.Do(func() {
		rows, err := p.Query(ctx, `SELECT tablename FROM pg_tables
			WHERE schemaname = current_schema() AND tablename <> 'schema_migrations'`)
		if err != nil {
			t.Fatalf("list tables: %v", err)
		}
		var tables []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err == nil {
				tables = append(tables, pgx.Identifier{name}.Sanitize())
				if name == "cluster_policy_source_state" {
					policySourceSeed = true
				}
			}
		}
		rows.Close()
		if len(tables) > 0 {
			truncateStmt = "TRUNCATE " + strings.Join(tables, ", ") + " RESTART IDENTITY CASCADE"
		}
	})
	if truncateStmt == "" {
		return
	}
	if _, err := p.Exec(ctx, truncateStmt); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	if policySourceSeed {
		if _, err := p.Exec(ctx, "INSERT INTO cluster_policy_source_state(singleton,revision) VALUES(true,0)"); err != nil {
			t.Fatalf("restore policy source seed: %v", err)
		}
	}
}
