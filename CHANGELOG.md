# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). RAuth has no tagged releases yet; images are published from `main` (see the tags table in the [README](README.md#installation)).

## [Unreleased]

### Added
- Login: show-password toggle, retry countdown, tries-left hint, passkey autofill, EN/DE language switch, "Lost your device?" help, and the target host on the sign-in page.
- Login: "Remember this device for 30 days" after the second factor, with a list and revoke in Profile → Devices.
- Setup: a QR code, grouped key with copy, and the option to add a passkey instead of an authenticator app.
- Recovery codes: copy all, print, and a confirmation before continuing.
- Console: overview trends, user bulk actions and last seen, session city (GeoLite2-City), "this device" marker and end-all-sessions, live feed reasons and repeat counts.
- Alerts: webhook or email on denial bursts from one IP (`ALERT_WEBHOOK_URL`, `ALERT_BURST_THRESHOLD`), capped at 10 an hour.
- Policy: require-passkey rules, time windows, dry run, and a schema v2 gate for cluster workers.
- Audit log: filter chips, shareable links, CSV copy, before/after values, and a hash chain.
- Profile: security score, sign-in email opt-out and sign-out everywhere.
- Login: an invisible proof-of-work check on password sign-in (`LOGIN_POW_DIFFICULTY`) that makes each guessed password cost a bot CPU time.
- WAF: rules on path, URL, method, User-Agent and headers that log, challenge or deny a request before sign-in, managed in the console, with host settings and a kill switch (`WAF_DISABLED`). See [docs/waf.md](docs/waf.md).
- WAF: IP reputation feeds. Spamhaus DROP and FireHOL level 1 deny by default, also after an upgrade.
- WAF: an optional rule for addresses that attacked the sensors of NetAPI in the last 48 hours (`feed-netapi`), off by default.
- The optional [Vetter](https://vetter.sh/) WAF rule (`feed-vetter`) challenges IPv4 addresses listed for attacks in the last seven days. It ships disabled.
- IP feeds now support 428 slots, 255 MiB per download and 6,076,974 active prefixes in total. Upgrade all cluster nodes before using the higher limits.
- WAF: each list rule in the console links to the page of the list's publisher.
- WAF: a threat score per client network with bans of 1 hour, 24 hours and 7 days, detection of fake search-engine crawlers, and a trap link with a tarpit.
- HA: PostgreSQL images on Debian trixie with post-quantum TLS key exchange (X25519MLKEM768).
- Image: an `edge` tag that always follows `main`, a Docker health check and signed build provenance. Traefik's Docker provider ignores a container until it is healthy, so set `--providers.docker.allowEmptyServices=true` before you update.
- Docs: tested [backup and restore](docs/deployment.md#backup-and-restore) steps, and how to give the proxy a fixed address for `TRUSTED_PROXIES`.

### Changed
- Login: a new red animated background (`rauth-bg.js`), glowing veins over a dark nebula, replaces the falling letters. It lowers its own resolution and frame rate on slow machines and falls back to hex streams without a GPU. The animation switch and the reduced-motion setting still turn it off. See [docs/background.md](docs/background.md).
- README reworked into a short landing page; the full reference moved to [`docs/`](docs/README.md).
- Console: one unlock covers Public Access, IP Feeds and the WAF.
- Console: deleting a user or changing an email address needs the admin's step-up, and a change of groups or admin rights ends that user's sessions.
- Compose: the services restart unless you stop them, and `METRICS_ALLOWED_IPS` also allows Tailscale's IPv6 range by default, as RAuth itself does.
- Image: the download is about 44 % smaller. The GeoIP updater is geoipupdate 8, which stops at the first database that fails, so keep `GeoLite2-Country` first in `GEOIP_EDITION_IDS`.
- Image: building it yourself needs BuildKit, which Docker uses by default since version 23.
- Source: the program moved from the repository root to `cmd/rauth`, so build it with `go build ./cmd/rauth` if you do not use Docker. `nginx-proxy-example.conf` moved to `docs/`.
- Access rules match the exact host name only, in any letter case and with or without a port. Several names in `X-Forwarded-Host` are no longer public: if more than one proxy appends to it, let the last one replace it with one name.
- Users: a new account cannot take a name that exists in other letter case.
- Console: `POST /rauthmgmt/session/invalidate` needs `username` next to `token`.

### Fixed
- A passkey now always counts as the second factor; passkey-only accounts can't be sent to TOTP setup with a password alone.
- Console: a failed 2FA reminder shows a message instead of a 502 page.
- Stats: the page loads its data again.
- WAF: search engine crawlers from their published addresses are no longer challenged or scored. The "Browser User-Agent without browser headers" rule stopped Googlebot and Bingbot, which could drop public sites from the search results.
- WAF: on SSO app hosts, a visitor who solved the challenge returns to the page instead of the sign-in form.
- Compose: the first start no longer fails when creating the database takes more than a minute.
- Access rules: signed-in users no longer get a 403 for paths such as `/files/a;b` on a host that also has a public path. A request that fits no single rule needs a login and must meet the restrictions of every rule of that host. Visitors get the login page for it instead of a 403, so it no longer counts for the burst alert.

### Security
- PostgreSQL driver pgx 5.14 fixes CVE-2026-160082 and no longer supports PostgreSQL 14. External PostgreSQL 14 installations must migrate to a supported major version before updating. With `sslmode=verify-ca` and no configured root certificate, hostname mismatches against server certificates trusted by the system store now fail; use the matching database hostname and intended CA, preferably `sslmode=verify-full`. See the README update guidance; keep certificate verification enabled.
- Access rules: a forwarded host that is not a plain host name no longer gets the rules of a similar name. If one host was public, a request without a login could reach an app that your proxy also serves under unknown names. Update soon, and [let your proxy refuse unknown names](docs/proxy-integration.md#refuse-unknown-host-names); the nginx example now does.
- Proxy examples: each one now replaces the client address and identity headers on every request. Updating RAuth does not change your proxy, so compare its configuration with [docs/proxy-integration.md](docs/proxy-integration.md). Caddy needs 2.11.4 or newer. If you use Caddy with `trusted_proxies`, add the new `X-Forwarded-Host` line: without it, a client can name a public host to reach a protected app.
- Compose: PostgreSQL 18.7 and Redis 7.4.12, both security releases. Existing data directories keep working.
- HA: the PostgreSQL image moves to 18.7 too and is scanned before it is published. Running clusters pin it by digest, so roll it out yourself, standbys first.
- RAuth refuses the example `SERVER_SECRET` that docs/deployment.md used to show. It logs an error for the one that `docker-compose.yml` and `example.env` contained until January 2026. If you see one of these messages, set a new secret: [docs/troubleshooting.md](docs/troubleshooting.md#infrastructure--networking).
- Access rules: a forwarded host with an unusable port, an underscore or other odd characters no longer skips the restrictions of its host.
- Access rules: a path that starts with `//` needs a login on hosts with path rules. If a webhook URL has a doubled slash after the host, correct it.
- Console: only the root administrator can end a session of the root administrator, and the audit log names the account.
- Four indirect Go modules updated; govulncheck reports no known vulnerability.
- Fixes from an internal audit: WAF rule order and bans, second-factor enrolment, step-up checks, rate limits, session revocation, and outgoing requests for feeds, webhooks and email.
