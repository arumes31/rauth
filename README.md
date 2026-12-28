<div align="center"><a name="readme-top"></a>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="RAuth: one login in front of every self-hosted app" src=".github/assets/banner-light.svg" width="100%">
</picture>

**One login, with passkeys or TOTP, in front of every self-hosted app.**

[Docs](docs/README.md) · [Quick start](#quick-start) · [Changelog](CHANGELOG.md) · [Security](.github/SECURITY.md)

[![Go][go-badge]][go] [![Tests][tests-badge]][tests] [![Build][build-badge]][build] [![License][license-badge]][license] [![GHCR][ghcr-badge]][ghcr] [![Stars][stars-badge]][stars]

</div>

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset=".github/assets/demo-tour-still.webp">
  <img src=".github/assets/demo-tour.webp" width="100%" alt="Four demo screenshots: overview, live feed, public access rules and users">
</picture>

<sub>The admin console with example data. More pictures are in [docs/screenshots.md](docs/screenshots.md).</sub>

RAuth is a self-hosted forward-auth gate written in Go. For each request, nginx, Caddy or Traefik sends a short subrequest to RAuth. RAuth checks the session and your rules, and answers `200` (let it through), `401` (sign in first) or `403` (blocked). Your apps need no auth code of their own.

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
<td width="50%"><img src="./assets/readme/screenshots/login.png" alt="RAuth login page: username, password, a Use Security Key button, help for a lost device and an English or German switch"><br><b>Sign-in</b><br>Password plus TOTP, or a passkey alone.</td>
<td width="50%"><img src="./assets/readme/screenshots/live-feed.png" alt="Live feed: requests with URL, source IP, country, an action such as Allowed, Bypass or Blocked, and the reason"><br><b>Live feed</b><br>Every allow and deny as it happens, with the reason.</td>
</tr>
<tr>
<td><img src="./assets/readme/screenshots/public-access.png" alt="Public Access rules for hosts and paths, one with a night-time window and one that needs a passkey"><br><b>Public access</b><br>Open a host or path without login, limited by country, time or IP blocklist.</td>
<td><img src="./assets/readme/screenshots/users.png" alt="User directory with role, two-factor status, passkeys, last seen and sessions per account"><br><b>Users and sessions</b><br>Bulk actions, last seen, and one click to end a user's sessions.</td>
</tr>
<tr>
<td><img src="./assets/readme/screenshots/audit-log.png" alt="Audit log with filters by event and time, a Chain verified badge and a Copy CSV button"><br><b>Audit log</b><br>Filters, CSV copy, and a hash chain that shows gaps and edits.</td>
<td><img src="./assets/readme/screenshots/profile.png" alt="User profile: account security rated Strong, a checklist of password, TOTP, passkeys and recovery codes, and recent activity"><br><b>Profile</b><br>Security score, passkeys, recovery codes, devices and sign-in alerts.</td>
</tr>
</table>

Also included:

- **WAF:** Spamhaus DROP, FireHOL level 1 and threat scoring are on by default. [Optional feeds](docs/waf.md#ip-reputation-feeds) such as [Vetter](https://vetter.sh/) and rules for paths, URLs and User-Agents start switched off.
- [IP feeds](docs/public-access.md#country-policies-and-ip-feeds) support up to 428 lists, 255 MiB per download and 6,076,974 active prefixes in total.
- **Sessions:** device binding, optional token rotation and an optional country allowlist.
- **Operations:** Prometheus metrics, webhook or email alerts on denial bursts, and an [HA cluster mode](docs/deployment.md#clustered-mode-in-progress) in progress ([`deploy/ha`](deploy/ha)).

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img alt="Flow: browser request, reverse proxy auth subrequest, RAuth answers 200 or 401, your app only sees signed-in users" src=".github/assets/how-it-works-light.svg" width="100%">
</picture>

1. Your proxy asks RAuth at `/rauthvalidate` before it forwards a request.
2. RAuth checks the session in Redis, the account in PostgreSQL, and your WAF, country and public-access rules.
3. With a `200` RAuth returns `X-RAuth-User`, `X-RAuth-Groups` and `X-RAuth-Admin` for your app; your proxy must overwrite these headers, as the [examples](docs/proxy-integration.md) do.

## Quick start

You need Docker with Compose and a domain with HTTPS (passkeys need a secure context).

```bash
git clone https://github.com/arumes31/rauth.git && cd rauth
cp example.env .env
```

Set these in `.env`. RAuth does not start with the example secret.

- `SERVER_SECRET`: the output of `openssl rand -hex 32`
- `PUBLIC_URL`, `COOKIE_DOMAIN`: for example `https://auth.example.com` and `example.com`
- `TRUSTED_PROXIES`: the exact, fixed IP of your reverse proxy as RAuth sees it ([how to find it](docs/deployment.md#step-3-configure-reverse-proxy-trust))
- `INITIAL_PASSWORD`: at least 8 characters and at most 72 bytes, with a capital letter (A–Z), a small letter (a–z), a digit and a symbol, and not a common one; otherwise RAuth creates no admin
- `REDIS_PASSWORD`, `POSTGRES_PASSWORD`: two new passwords
- `INITIAL_2FA_SECRET`, `SMTP_HOST`, `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY`: empty, or your own values; a free [GeoLite2 key](https://www.maxmind.com/en/geolite2/signup) adds country lookups

```bash
mkdir -p geoip-data && sudo chown -R 10001:10001 geoip-data   # Linux: the image runs as UID 10001
docker compose -f docker-compose.ghcr.yml up -d
```

Route `auth.example.com` to RAuth as a plain reverse proxy and open `https://auth.example.com/rauthmgmt`. Sign in with `INITIAL_USER` and `INITIAL_PASSWORD`, add a passkey or TOTP, and [protect your apps](docs/proxy-integration.md).

## Installation

<details open>
<summary><b>Docker (GHCR)</b></summary>

The image is `ghcr.io/arumes31/rauth-auth`, built for `linux/amd64` and `linux/arm64`. It runs as UID `10001` and listens on `8080`.

[`docker-compose.ghcr.yml`](docker-compose.ghcr.yml) runs RAuth with Redis and PostgreSQL. The important lines:

```yaml
services:                                       # shortened; see the full file
  rauth-auth-service:
    image: ghcr.io/arumes31/rauth-auth:latest   # pin sha-<commit> in production
    restart: unless-stopped
    ports:
      # loopback only by default; set AUTH_BIND for a proxy on another host
      - "${AUTH_BIND:-127.0.0.1}:${AUTH_PORT:-5980}:8080"
    environment:                                # read from .env, see docs/configuration.md
      - SERVER_SECRET=${SERVER_SECRET}          # 32+ characters; encrypts tokens and TOTP secrets
      - PUBLIC_URL=${PUBLIC_URL}                # e.g. https://auth.example.com
      - COOKIE_DOMAIN=${COOKIE_DOMAIN}          # e.g. example.com, shared by your apps
    volumes:
      - ./geoip-data:/app/geoip                 # MaxMind databases, downloaded at start
    depends_on: [rauth-auth-redis, rauth-auth-postgres]
  rauth-auth-redis:                             # sessions and rate limits, in ./redis-data
    image: redis:7.4-alpine
  rauth-auth-postgres:                          # users, passkeys, audit log, in ./postgres-data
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
| `latest` | The newest build of `main`. A release will move it too. |
| `edge`, `main` | Always the newest build of `main`. |
| `sha-<commit>` | One exact commit, with the full 40-character SHA. Pin this in production. |
| `stable` | A build promoted by hand after it ran in production (none yet). |
| `X.Y.Z`, `X.Y` | A release, and the newest patch of that minor version (none yet). |

**PostgreSQL compatibility before updating:** the pgx 5.14 driver no longer supports PostgreSQL 14. If your external database (configured through `DATABASE_URL`, or `POSTGRES_HOST` when `DATABASE_URL` is unset) still runs PostgreSQL 14, back up and migrate the database to a supported major version (for example 16 or 18) before pulling this image. For `sslmode=verify-ca` without a configured root certificate, pgx now checks the server hostname when using the system trust store. A certificate for a different hostname can cause startup to fail after retries. Use the database hostname covered by its certificate and configure the intended trusted CA (prefer `sslmode=verify-full` for remote databases); do not disable certificate checks to restore connectivity.

To update, dump PostgreSQL first, then pull. The command dumps the bundled database; if you use an external database (`DATABASE_URL` or `POSTGRES_HOST` when `DATABASE_URL` is unset), dump your own server instead. Keep `SERVER_SECRET` with the dump, stored separately: without it the TOTP secrets in the [backup](docs/deployment.md#backup-and-restore) cannot be read. Migrations run at start. With Traefik, set `--providers.docker.allowEmptyServices=true` first ([why](docs/proxy-integration.md#traefik)).

```bash
(umask 077; docker exec rauth-auth-postgres sh -c 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' > rauth.dump.new) &&
  mv rauth.dump.new rauth.dump &&
  docker compose -f docker-compose.ghcr.yml pull &&
  docker compose -f docker-compose.ghcr.yml up -d
```

<details>
<summary>Troubleshooting</summary>

- **`denied` on pull:** the image is public, so this is an expired login. Run `docker logout ghcr.io` and pull again.
- **Apple Silicon:** the `arm64` image is pulled automatically.
- **Permission denied on `geoip-data`:** the container runs as UID and GID `10001`; run the `chown` line above and restart RAuth.
- **Status and logs:** `docker ps` shows `healthy` once RAuth answers; `docker logs -f rauth-auth-service` (or `docker logs -f rauth`) shows why it does not.

More in [docs/troubleshooting.md](docs/troubleshooting.md).

</details>
</details>

<details>
<summary><b>From source</b></summary>

Prepare `.env` as in the [quick start](#quick-start), then build and start the image with `docker compose up -d --build`. Tests and linting are in [docs/development.md](docs/development.md).

</details>

## Configuration

RAuth reads environment variables. [`example.env`](example.env) is a commented template, and [docs/configuration.md](docs/configuration.md) lists them all.

| Variable | Default | Required | Description |
|:---|:---|:---:|:---|
| `SERVER_SECRET` | | yes | 32+&nbsp;characters;&nbsp;encrypts&nbsp;tokens&nbsp;and TOTP secrets. |
| `PUBLIC_URL` | `http://localhost:5980` | yes | Where users reach RAuth; also the default passkey origin. |
| `COOKIE_DOMAIN` | `example.com` | yes | Domain your apps share. |
| `TRUSTED_PROXIES` | | yes | Required behind a proxy: its exact IP as RAuth sees it. Without it, RAuth believes any private-network peer about the client address. |
| `INITIAL_USER` | `admin` | | First admin, created on the first start. |
| `INITIAL_PASSWORD` | | yes | Password of the first admin; must meet the password policy. |
| `REDIS_PASSWORD`, `POSTGRES_PASSWORD` | | yes | Passwords for the bundled Redis and PostgreSQL. |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | | | Free GeoLite2 account, downloads the country database. |
| `ALLOWED_COUNTRIES` | all | | ISO codes allowed to sign in; needs the country database. |
| `TOKEN_VALIDITY_MINUTES` | `2880` | | Session lifetime. |
| `SMTP_HOST` and `SMTP_*` | | | Sign-in and security emails. |
| `ALERT_WEBHOOK_URL` | | | Gets a JSON POST when one IP causes a burst of denials. |
| `LOGIN_POW_DIFFICULTY` | `16` | | Invisible proof of work on password sign-in; `0` turns it off. |

## Documentation

- [Proxy integration](docs/proxy-integration.md): nginx, Caddy, Traefik, multiple domains
- [Public access rules and the live feed](docs/public-access.md)
- [WAF](docs/waf.md): rule templates, challenge, guardrails
- [Deployment guide](docs/deployment.md)
- [Configuration reference](docs/configuration.md)
- [Architecture](docs/architecture.md), [security design](docs/security.md) and [monitoring](docs/monitoring.md)
- [Development](docs/development.md) and [troubleshooting](docs/troubleshooting.md)

## Contributing

Read [CONTRIBUTING.md](.github/CONTRIBUTING.md) first. Issues labelled [good first issue](https://github.com/arumes31/rauth/labels/good%20first%20issue) are a good start.

<a href="https://github.com/arumes31/rauth/graphs/contributors"><img src="https://contrib.rocks/image?repo=arumes31/rauth" alt="Contributors"></a>

## Community and support

- Questions, bugs and ideas: [open an issue](https://github.com/arumes31/rauth/issues/new/choose)
- Security issues: see [SECURITY.md](.github/SECURITY.md); please don't open a public issue.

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
[stars]: https://github.com/arumes31/rauth
