# Contributing to RAuth

Thanks for helping. Bugs, fixes, docs and small features are all welcome.

## Before you start

- For anything larger than a bug fix, open an issue first so we can agree on the approach.
- Security problems go through [SECURITY.md](SECURITY.md), never a public issue.

## Development setup

```bash
git clone https://github.com/arumes31/rauth.git && cd rauth
cp example.env .env   # set the values from the README quick start
docker compose up -d --build
```

Go version and tooling are in [docs/development.md](../docs/development.md). Everything runs in Docker, so you don't need a local Go install:

```bash
docker run --rm -v "$PWD:/src" -w /src golang:1.27 go test ./...
docker run --rm -v "$PWD:/src" -w /src golangci/golangci-lint:v2.14.0 golangci-lint run
```

## Pull requests

- One change per pull request, on a branch off `main`.
- Add a test for new behaviour. Good models:
  - a handler with validation, rate limiting and audit logging: [`internal/handlers/invite.go`](../internal/handlers/invite.go)
  - a PostgreSQL-backed store: [`internal/core/user.go`](../internal/core/user.go)
  - a table-driven security test: [`audit_regression_test.go`](../cmd/rauth/audit_regression_test.go)
- Database changes are new files in `internal/core/migrations/`; never edit a merged migration.
- Pages may not use inline scripts (the CSP is `script-src 'self'`); put JavaScript in `static/js/`.
- Host assets locally, not on a CDN.
- Update the README or `docs/` when configuration or behaviour changes, and add a line to [CHANGELOG.md](../CHANGELOG.md) under *Unreleased*.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat(login): ...`, `fix(policy): ...`).

CI runs tests, golangci-lint, gosec, govulncheck, CodeQL, gitleaks and a container scan. All must pass before merge.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
