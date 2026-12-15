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

### Changed
- README reworked into a short landing page; the full reference moved to [`docs/`](docs/README.md).

### Fixed
- A passkey now always counts as the second factor; passkey-only accounts can't be sent to TOTP setup with a password alone.
