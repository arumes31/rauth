<div align="center"><a name="readme-top"></a>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="RAuth: one login in front of every self-hosted app" src=".github/assets/banner-light.svg" width="100%">
</picture>

**One login, with passkeys or TOTP, in front of every app behind your reverse proxy.**

[Docs](docs/README.md) · [Quick start](#quick-start) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

[![Go][go-badge]][go] [![Tests][tests-badge]][tests] [![Build][build-badge]][build] [![License][license-badge]][license] [![GHCR][ghcr-badge]][ghcr] [![Stars][stars-badge]][stars]

</div>

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset=".github/assets/demo-tour-still.webp">
  <img src=".github/assets/demo-tour.webp" width="100%" alt="Four demo screenshots: overview, live feed, public access rules and users">
</picture>

<sub>Walkthrough assembled from the project’s existing demo screenshots.</sub>

RAuth is a self-hosted forward-auth gate written in Go. For each request, nginx, Caddy or Traefik sends a short subrequest to RAuth. RAuth checks the session cookie and answers `200` to let the request through or `401` to send the visitor to its login page. Your apps need no auth code of their own.

<details>
<summary><b>Table of contents</b></summary>

- [Features](#features)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Configuration](#configuration)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Community and support](#community-and-support)
- [Star history](#star-history)
- [License](#license)

</details>

## Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img alt="RAuth features: passkeys and TOTP, works with any proxy, public access rules, live request feed, admin console, HA cluster" src=".github/assets/features-light.svg" width="100%">
</picture>

<table>
<tr>
<td width="50%"><img src="./assets/readme/screenshots/login.png" alt="RAuth login page with username, password and a Use Security Key button on a dark red animated background"><br><b>Sign-in</b><br>Password plus TOTP, or a passkey alone. New users set up a second factor on first sign-in.</td>
<td width="50%"><img src="./assets/readme/screenshots/live-feed.png" alt="Live feed of forward-auth decisions with URL, node, source IP, country, action and reason"><br><b>Live feed</b><br>Every allow and deny as it happens, with the rule or reason behind it.</td>
</tr>
<tr>
<td><img src="./assets/readme/screenshots/public-access.png" alt="Public Access rules for hosts, wildcard subdomains and paths with a policy checker"><br><b>Public access</b><br>Per-host and per-path rules for webhooks and apps with their own auth, with country, time-window and passkey limits.</td>
<td><img src="./assets/readme/screenshots/users.png" alt="User directory with roles, two-factor status, last seen and sessions"><br><b>Users and sessions</b><br>Bulk actions, last seen, passkey counts, and one click to end every session of a user.</td>
</tr>
<tr>
<td><img src="./assets/readme/screenshots/audit-log.png" alt="Audit log with filter chips and a hash chain status"><br><b>Audit log</b><br>Filter by user, action and time, copy as CSV, with a hash chain that shows gaps and edits.</td>
<td><img src="./assets/readme/screenshots/profile.png" alt="User profile with a security score, passkeys, recovery codes and remembered devices"><br><b>Profile</b><br>Each user's security score, passkeys, recovery codes, devices and sign-in alerts.</td>
</tr>
</table>

Also included: a basic WAF in front of every gated app (scanner paths, URL attack markers, bad User-Agents, with a proof-of-work challenge), token rotation, device binding with Client Hints, geo-fencing with MaxMind, IP blocklist feeds, denial-burst alerts by webhook or email, Prometheus metrics, an EN/DE login page, and an optional HA cluster mode. See [docs/screenshots.md](docs/screenshots.md) for more.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img alt="Flow: browser request, reverse proxy auth subrequest, RAuth answers 200 or 401, your app only sees signed-in users" src=".github/assets/how-it-works-light.svg" width="100%">
</picture>

1. Your proxy asks RAuth at `/rauthvalidate` before it forwards a request.
2. RAuth looks up the session in Redis and the account in PostgreSQL, then applies your public-access rules and country policy.
3. A `200` passes the request to your app with `X-RAuth-User` and group headers. A `401` sends the visitor to the login page and back afterwards.

Details are in [docs/architecture.md](docs/architecture.md).

## Quick start

You need Docker with Compose, a domain with HTTPS (passkeys need a secure context), and a free [MaxMind GeoLite2](https://www.maxmind.com/en/geolite2/signup) account ID and license key.

```bash
git clone https://github.com/arumes31/rauth.git && cd rauth
cp example.env .env   # set SERVER_SECRET, COOKIE_DOMAIN, PUBLIC_URL, MAXMIND_*, INITIAL_* (clear INITIAL_2FA_SECRET unless you set a real one), REDIS_PASSWORD, POSTGRES_PASSWORD
docker compose -f docker-compose.ghcr.yml up -d
```

If the image cannot write `./geoip-data`, see [the Docker permissions step](#installation).

Then route `auth.example.com` to RAuth as a plain reverse proxy, open `https://auth.example.com/rauthmgmt`, sign in with `INITIAL_USER` / `INITIAL_PASSWORD`, add a passkey or TOTP, and [protect your apps](docs/proxy-integration.md).

## Installation

<details open>
<summary><b>Docker (GHCR)</b></summary>

The image is `ghcr.io/arumes31/rauth-auth`, built for `linux/amd64` and `linux/arm64`. It runs as UID `10001` and listens on `8080`.

[`docker-compose.ghcr.yml`](docker-compose.ghcr.yml) runs RAuth with Redis and PostgreSQL. The important lines:

```yaml
services:                                       # simplified; see the full file
  rauth-auth-service:
    image: ghcr.io/arumes31/rauth-auth:latest   # pin a version tag in production
    restart: unless-stopped
    ports:
      # loopback only by default; set AUTH_BIND for a proxy on another host
      - "${AUTH_BIND:-127.0.0.1}:${AUTH_PORT:-5980}:8080"
    environment:
      - SERVER_SECRET=${SERVER_SECRET}          # 32+ characters; encrypts tokens and TOTP secrets
      - PUBLIC_URL=${PUBLIC_URL}                # e.g. https://auth.example.com
      - COOKIE_DOMAIN=${COOKIE_DOMAIN}          # e.g. example.com, shared by your apps
      # ... the rest is read from .env, see docs/configuration.md
    volumes:
      - ./geoip-data:/app/geoip                 # MaxMind databases, downloaded at start
    depends_on: [rauth-auth-redis, rauth-auth-postgres]
  rauth-auth-redis:                             # sessions and rate limits
    image: redis:7.4-alpine
  rauth-auth-postgres:                          # users, passkeys, audit log
    image: postgres:18-alpine
```

```bash
mkdir -p geoip-data && sudo chown -R 10001:10001 geoip-data   # Linux: the image runs as UID 10001
docker compose -f docker-compose.ghcr.yml up -d
```

`docker run` works too, but needs a reachable Redis and PostgreSQL (`REDIS_HOST`, `POSTGRES_HOST` in `.env`):

```bash
docker run -d --name rauth -p 127.0.0.1:5980:8080 -v "$PWD/geoip-data:/app/geoip" \
  --env-file .env --restart unless-stopped ghcr.io/arumes31/rauth-auth:latest
```

| Tag | Meaning |
|:---|:---|
| `X.Y.Z` | A tagged release (none yet). Pin one in production once they exist. |
| `X.Y` | The newest patch release of that minor version. |
| `stable` | The build promoted after it ran in production. |
| `latest` | The newest build of `main`, or the newest release. |
| `main` | The newest build of `main`. |
| `sha-<commit>` | One exact commit (full 40-character SHA). |

To update, back up the PostgreSQL volume, then run `docker compose -f docker-compose.ghcr.yml pull && docker compose -f docker-compose.ghcr.yml up -d`. Migrations run at start.

<details>
<summary>Troubleshooting</summary>

- **`denied` on pull:** the package must be public, or log in with `echo $CR_PAT | docker login ghcr.io -u USERNAME --password-stdin` using a token with `read:packages`.
- **Apple Silicon:** the `arm64` image is pulled automatically.
- **Permission denied on `geoip-data`:** the container runs as UID `10001`; `chown -R 10001:10001 geoip-data`.
- **Logs:** `docker logs -f rauth-auth-service` (or `docker logs -f rauth` for the `docker run` example).

More in [docs/troubleshooting.md](docs/troubleshooting.md).

</details>
</details>

<details>
<summary><b>From source</b></summary>

```bash
git clone https://github.com/arumes31/rauth.git && cd rauth
cp example.env .env
docker compose up -d --build
```

See [docs/development.md](docs/development.md) for tests and linting.

</details>

<details>
<summary><b>HA cluster</b></summary>

A controller and several workers share a signed policy. See [docs/deployment.md](docs/deployment.md#clustered-mode-in-progress) and [`deploy/ha`](deploy/ha).

</details>

## Configuration

RAuth reads environment variables. [`example.env`](example.env) lists every one with comments, and [docs/configuration.md](docs/configuration.md) has the full table.

| Variable | Default | Required | Description |
|:---|:---|:---:|:---|
| `SERVER_SECRET` | | yes | 32+ characters; encrypts tokens and TOTP secrets. |
| `PUBLIC_URL` | `http://localhost:5980` | yes | Where users reach RAuth; also the default passkey origin. |
| `COOKIE_DOMAIN` | | yes | Domain your apps share, e.g. `example.com`. |
| `INITIAL_USER` | `admin` | | First admin username, created on first start. |
| `INITIAL_PASSWORD` | | yes | First admin password. |
| `REDIS_PASSWORD`, `POSTGRES_PASSWORD` | | yes | Passwords for the bundled Redis and PostgreSQL. |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | | yes | Free GeoLite2 account for country lookups. |
| `TRUSTED_PROXIES` | | | Proxies allowed to set the client IP headers. |
| `ALLOWED_COUNTRIES` | all | | ISO codes allowed to sign in. |
| `TOKEN_VALIDITY_MINUTES` | `2880` | | Session lifetime. |
| `SMTP_HOST` and `SMTP_*` | | | Sign-in and security emails. |
| `ALERT_WEBHOOK_URL` | | | JSON POST on denial bursts from one IP. Literal loopback, link-local and metadata IP addresses, `localhost` and `metadata.google.internal` are rejected (hostnames are not resolved first); redirects are not followed. |
| `LOGIN_POW_DIFFICULTY` | `16` | | Invisible proof of work on password sign-in; `0` turns it off. |

## Documentation

- [Proxy integration](docs/proxy-integration.md): nginx, Caddy, Traefik, multiple domains
- [Public access rules and the live feed](docs/public-access.md)
- [WAF](docs/waf.md): rule templates, challenge, guardrails
- [Deployment guide](docs/deployment.md)
- [Configuration reference](docs/configuration.md)
- [Security design](docs/security.md) and [monitoring](docs/monitoring.md)
- [Development](docs/development.md) and [troubleshooting](docs/troubleshooting.md)

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first. Issues labelled [good first issue](https://github.com/arumes31/rauth/labels/good%20first%20issue) are a good start.

<a href="https://github.com/arumes31/rauth/graphs/contributors"><img src="https://contrib.rocks/image?repo=arumes31/rauth" alt="Contributors"></a>

## Community and support

- Questions and bugs: [GitHub Issues](https://github.com/arumes31/rauth/issues)
- Security issues: see [SECURITY.md](SECURITY.md); please don't open a public issue.

## Star history

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=arumes31/rauth&type=Date&theme=dark">
  <img alt="Star history chart" src="https://api.star-history.com/svg?repos=arumes31/rauth&type=Date" width="600">
</picture>

## License

[MIT](LICENSE) © arumes31

<p align="right"><a href="#readme-top">Back to top</a></p>

[go-badge]: https://img.shields.io/github/go-mod/go-version/arumes31/rauth?style=flat-square&labelColor=black&color=ef4444&logo=go
[go]: go.mod
[tests-badge]: https://img.shields.io/github/actions/workflow/status/arumes31/rauth/tests.yml?branch=main&style=flat-square&labelColor=black&logo=githubactions&label=tests
[tests]: https://github.com/arumes31/rauth/actions/workflows/tests.yml
[build-badge]: https://img.shields.io/github/actions/workflow/status/arumes31/rauth/build.yml?branch=main&style=flat-square&labelColor=black&logo=docker&label=build
[build]: https://github.com/arumes31/rauth/actions/workflows/build.yml
[license-badge]: https://img.shields.io/github/license/arumes31/rauth?style=flat-square&labelColor=black&color=ef4444
[license]: LICENSE
[ghcr-badge]: https://img.shields.io/badge/ghcr.io-rauth--auth-ef4444?style=flat-square&labelColor=black&logo=docker
[ghcr]: https://github.com/arumes31/rauth/pkgs/container/rauth-auth
[stars-badge]: https://img.shields.io/github/stars/arumes31/rauth?style=flat-square&labelColor=black&color=ef4444&logo=github
[stars]: https://github.com/arumes31/rauth/stargazers
