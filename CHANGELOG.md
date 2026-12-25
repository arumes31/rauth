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
- WAF: a threat score per client network with bans of 1 hour, 24 hours and 7 days, detection of fake search-engine crawlers, and a trap link with a tarpit.
- HA: PostgreSQL images on Debian trixie with post-quantum TLS key exchange (X25519MLKEM768).
- Image: an `edge` tag that always follows `main`, a Docker health check and signed build provenance.

### Changed
- README reworked into a short landing page; the full reference moved to [`docs/`](docs/README.md).
- Console: one unlock covers Public Access, IP Feeds and the WAF.
- Console: deleting a user or changing an email address needs the admin's step-up, and a change of groups or admin rights ends that user's sessions.
- Compose: the services restart unless you stop them.

### Fixed
- A passkey now always counts as the second factor; passkey-only accounts can't be sent to TOTP setup with a password alone.
- Console: a failed 2FA reminder shows a message instead of a 502 page.
- Stats: the page loads its data again.

### Security
- Proxy examples: each one now replaces the client address and identity headers on every request. Updating RAuth does not change your proxy, so compare its configuration with [docs/proxy-integration.md](docs/proxy-integration.md).
- Compose: PostgreSQL 18.7 and Redis 7.4.12, both security releases. Existing data directories keep working.
- HA: the PostgreSQL image moves to 18.7 too. Running clusters pin it by digest, so roll it out yourself, standbys first.
- Fixes from an internal audit: WAF rule order and bans, second-factor enrolment, step-up checks, rate limits, session revocation, and outgoing requests for feeds, webhooks and email.
