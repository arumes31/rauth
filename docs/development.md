# Development

## Project structure

```text
cmd/rauth/                the program: HTTP server, routes, middleware chain, template rendering;
                          cluster_*.go is the wiring for the opt-in clustered mode
cmd/rauth-*/              helper binaries (rauth-feed-bootstrap, rauth-event-store, ...)
embed.go                  builds templates/ and static/ into the program
internal/core/            config, users, sessions, 2FA, WebAuthn, bypass rules, IP feeds, audit, rate limits
internal/handlers/        login, profile, admin console, invites, live feed, health
internal/middleware/      session and admin checks, request feed capture
internal/authstate/       PostgreSQL-backed auth state for clustered mode
internal/cluster*/        cluster config, transport (mTLS), policy, registry, status
internal/event*/          request-event spool, relay and store
templates/, static/       server-rendered pages and locally hosted JS, CSS and fonts;
                          static/js/rauth-bg.js is the sign-in background (docs/background.md)
deploy/ha/                design notes and tooling for clustered mode
tests/                    frontend regression tests (node --test)
.github/workflows/        CI: tests, linters, security scans, image build and release
```


## Development workflow

1. Branch from `main`. Nothing is committed to `main` directly; every change goes through a pull request ([`CODEOWNERS`](../.github/CODEOWNERS) review).
2. Enable the pre-push hook once. It runs `go mod tidy -diff`, `go vet` and, if installed, `golangci-lint`:
   ```bash
   git config core.hooksPath .githooks
   ```
3. Open the pull request. CI must be green before merge:

   | Workflow | Checks |
   |:---|:---|
   | [Go Tests](../.github/workflows/tests.yml) | `go test -race ./...` against PostgreSQL 18, frontend tests, `go mod verify` |
   | [Go security](../.github/workflows/go-security.yml) | `golangci-lint`, `govulncheck`, `gosec` |
   | [CodeQL](../.github/workflows/codeql.yml), [Gitleaks](../.github/workflows/gitleaks.yml) | static analysis, secret scanning |
   | [Dependency review](../.github/workflows/dependency-review.yml), [Licenses](../.github/workflows/licenses.yml) | new dependencies and their licenses |
   | [Build](../.github/workflows/build.yml), [Container scan](../.github/workflows/security.yml) | image build and vulnerability scan |

   The Go checks and the image build are skipped when a pull request only changes files they do not use, such as `docs/` or `deploy/`.

4. A merge to `main` publishes `ghcr.io/arumes31/rauth-auth` as `:latest`, `:edge`, `:main` and `:sha-<commit>`, unless it only changes documentation, `deploy/`, Compose files, `.gitignore` or `.gitleaksignore`. `:stable` moves only when the [promote workflow](../.github/workflows/promote-stable.yml) is run by hand from `main`. Version tags publish a [release](../.github/workflows/release.yml).

Local prerequisites: Go 1.27+, Docker, and for the tests Redis (the suite uses [miniredis](https://github.com/alicebob/miniredis)) and PostgreSQL (see [Testing](#testing)).


## Coding standards

- **Go**: `gofmt`, `go vet` and `golangci-lint` clean; `go.mod` tidy. Third-party GitHub Actions and base images are pinned by digest.
- **SQL**: `pgx` placeholders only; never build a query from input. Schema changes go in [`internal/core/migrations`](../internal/core/migrations).
- **Templates and JS**: `html/template` escaping, no inline scripts or handlers (the CSP forbids them), DOM text set with `textContent`. Assets are served from `static/`, never from a CDN.
- **Fail closed**: a missing header, an unreadable policy or a store error denies the request. It never falls back to "allow".
- **Secrets**: passwords, tokens, TOTP secrets and recovery codes are never logged or put in audit entries.
- **Admin changes** write an audit entry, and sensitive ones require the step-up unlock.
- **Security fixes** come with a regression test (see [`audit_regression_test.go`](../cmd/rauth/audit_regression_test.go)).


## Testing

Unit, integration and fuzz tests run with the Go toolchain; the admin console's JavaScript has `node --test` regressions.

```bash
docker run -d --name rauth-test-pg -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:18-alpine
export RAUTH_TEST_DATABASE_URL='postgres://postgres:test@localhost:55432/postgres?sslmode=disable'
go test -race ./...
node --test tests/*.test.mjs
```

Without `RAUTH_TEST_DATABASE_URL` the tests that touch the durable store are skipped locally (and fail in CI). A few clustered-mode tests also need PostgreSQL with verified TLS (`sslmode=verify-full`) and fail against the plain container above; CI sets that up with [`prepare-postgres-tls.sh`](../.github/scripts/prepare-postgres-tls.sh).

Run the opt-in real-source IP feed test with `RAUTH_TEST_DEFAULT_FEED_LIVE=1` and
`RAUTH_TEST_DATABASE_URL` set to an isolated test PostgreSQL instance:
`go test ./internal/core -run TestDefaultIPFeedLive -v -count=1`.
Ordinary CI tests use deterministic fixtures.
