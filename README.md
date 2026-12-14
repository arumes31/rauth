<p align="center">
  <img src="./assets/readme/hero.svg?v=2" width="100%" alt="RAuth: a self-hosted forward-auth gate. Your reverse proxy asks RAuth about each request; RAuth answers 200 to pass it to your app or 401 to send the visitor to the passkey and TOTP login.">
</p>

<p align="center">
  <a href="https://github.com/arumes31/rauth/actions/workflows/tests.yml"><img src="https://github.com/arumes31/rauth/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests"></a>
  <a href="https://github.com/arumes31/rauth/actions/workflows/build.yml"><img src="https://github.com/arumes31/rauth/actions/workflows/build.yml/badge.svg?branch=main" alt="Build"></a>
  <a href="https://github.com/arumes31/rauth/actions/workflows/go-security.yml"><img src="https://github.com/arumes31/rauth/actions/workflows/go-security.yml/badge.svg?branch=main" alt="Go security (gosec, govulncheck)"></a>
  <a href="https://github.com/arumes31/rauth/actions/workflows/security.yml"><img src="https://github.com/arumes31/rauth/actions/workflows/security.yml/badge.svg?branch=main" alt="Container scan"></a>
  <img src="https://img.shields.io/github/go-mod/go-version/arumes31/rauth?label=Go&logo=go&color=EA4335" alt="Go version">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/arumes31/rauth?label=License&color=EA4335" alt="MIT license"></a>
</p>

RAuth puts one login in front of all your self-hosted apps. Your reverse proxy (nginx, Caddy or Traefik) sends a small subrequest to RAuth for each incoming request. RAuth checks the session cookie and answers `200` to let the request through, or `401` to send the visitor to its login page. Your apps don't need any auth code of their own.

Users sign in with a password plus TOTP, or with a passkey alone. Admins manage users, sessions, public-access rules and IP blocklists from a web console. RAuth is written in Go and runs as a single container next to Redis and PostgreSQL.

<p align="center">
  <img src="./assets/readme/screenshots/overview.png" width="100%" alt="RAuth admin console overview on a demo instance: counts of users, active sessions, two-factor coverage, failed sign-ins and public access rules, a Needs attention list of users without TOTP, and recent audit activity">
</p>

## Contents

- [Why RAuth](#why-rauth)
- [How it works](#project-architecture)
- [Quick start](#getting-started)
- [Proxy integration](#proxy-integration): [nginx](#nginx) · [Caddy](#caddy) · [Traefik](#traefik)
- [Public access and bypass rules](#public-access-and-bypass-rules)
- [Live request feed](#live-request-feed)
- [Features](#key-features)
- [Security design](#security-design)
- [Technical stack](#technology-stack)
- [Monitoring](#monitoring)
- [Screenshots](#screenshots)
- [Configuration](#configuration)
- [Deployment guide](#deployment-guide)
- [Project structure](#project-structure)
- [Development workflow](#development-workflow)
- [Coding standards](#coding-standards)
- [Testing](#testing)
- [Contributing](#contributing)
- [Troubleshooting FAQ](#troubleshooting-faq)
- [License](#license)

## Why RAuth

- **Small.** A forward-auth gate rather than a full identity provider: no OIDC client setup per app, no realms. Point your proxy at `/rauthvalidate` and the app is protected.
- **Phishing-resistant login.** Passkeys (WebAuthn) via YubiKey, Touch ID, Windows Hello or Bitwarden, including username-less login. TOTP and recovery codes as the alternative. New users are walked through second-factor setup on first sign-in.
- **Sessions you can take back.** Every session carries a per-user auth generation. A password change, 2FA reset or account deletion bumps it and signs out every session at once, including ones issued in the same moment.
- **Rules for what stays public.** Per-host and per-path rules let webhooks or apps with their own auth through without a login, with country restrictions and IP blocklist feeds on top.
- **Built to be inspected.** Audit log, live feed of every forward-auth decision, Prometheus metrics.

## Project architecture

```mermaid
%%{init: {'theme': 'dark', 'themeVariables': { 'primaryColor': '#dc3545', 'primaryTextColor': '#fff', 'lineColor': '#ef4444', 'nodeBorder': '#dc3545', 'mainBkg': '#1f1f1f', 'actorBkg': '#1f1f1f' }}}%%
graph TD
    User((User)) -->|HTTPS Request| Nginx[Reverse Proxy]
    Nginx -->|1. auth subrequest| RAuth[RAuth Auth Service]
    RAuth <-->|2. Session Check| Redis[(Redis: sessions)]
    RAuth <-->|Accounts, passkeys, audit| Postgres[(PostgreSQL)]
    RAuth -->|3. Return 200/401| Nginx
    Nginx -->|4. If 200: Forward| Backend[Your App Backend]
    Nginx -->|5. If 401: Redirect| Login[RAuth Login UI]
```

The RAuth host itself (`/rauthlogin`, `/rauthmgmt`, static assets) is served as a plain reverse proxy, **not** behind the auth subrequest. See the [nginx](#nginx) section.

## Getting started

You need Docker with Compose, a domain with HTTPS (passkeys require a secure context), and a free [MaxMind GeoLite2](https://www.maxmind.com/en/geolite2/signup) account ID and license key.

```bash
git clone https://github.com/arumes31/rauth.git
cd rauth
cp example.env .env   # set SERVER_SECRET, COOKIE_DOMAIN, PUBLIC_URL, MAXMIND_*, INITIAL_* (clear INITIAL_2FA_SECRET unless you set a real one), REDIS_PASSWORD, POSTGRES_PASSWORD
mkdir -p geoip-data && sudo chown -R 10001:10001 geoip-data   # Linux only: the image runs as UID 10001
docker compose -f docker-compose.ghcr.yml up -d
```

Route `auth.example.com` to RAuth as a plain reverse proxy (no auth subrequest; see [nginx](#nginx)). The port is published on `127.0.0.1` only: a proxy on another host needs `AUTH_BIND`, and a proxy container joins the `auth-network` Docker network and uses `rauth-auth-service:8080`. Then open `https://auth.example.com/rauthmgmt`, sign in with `INITIAL_USER` / `INITIAL_PASSWORD`, enrol a passkey or TOTP, and [protect your apps](#proxy-integration). The full walkthrough is in the [deployment guide](#deployment-guide).

## Proxy integration

### nginx

RAuth acts as an "Authorizer" for Nginx. When a request hits your proxy, Nginx performs a lightweight subrequest to RAuth to verify the user's session.

```nginx
# 1. Define the RAuth validation endpoint
location = /rauth-verify {
    internal;
    proxy_pass http://rauth-auth-service:8080/rauthvalidate;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
    # Forward the real client IP on the subrequest so rauth logs/acts on it
    # instead of nginx's own address. Pair with TRUST_X_REAL_IP=true (or
    # TRUST_X_FORWARDED_FOR=true) on the rauth container.
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    # Needed for auth bypass rules (see "Public Access / Auth Bypass Rules")
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Uri $request_uri;
}

# 2. Protect your application
location / {
    auth_request /rauth-verify;
    
    # Propagate user identity to your backend
    auth_request_set $user $upstream_http_x_rauth_user;
    proxy_set_header X-User $user;

    # REQUIRED for Automatic Token Rotation:
    # Propagate Set-Cookie from RAuth back to the client
    auth_request_set $new_cookie $upstream_http_set_cookie;
    add_header Set-Cookie $new_cookie;

    # Handle unauthorized users
    error_page 401 = @error401;
    
    proxy_pass http://your-app-backend;
}

location @error401 {
    return 302 https://auth.yourdomain.com/rauthlogin?rd=$scheme://$http_host$request_uri;
}
```

> [!IMPORTANT]
> **The RAuth host must NOT be behind `auth_request`.** Serve `auth.yourdomain.com` (its `/rauthlogin`, `/rauthmgmt`, and static asset routes) as a plain `proxy_pass` to RAuth. If the login page itself requires authentication, every unauthenticated visit returns 401 and redirects back to the login page — an infinite loop the user can never escape. Only protect your *other* applications with the `auth_request` subrequest.

#### Real client IP (Cloudflare + direct access)

RAuth's only peer is your proxy (e.g. the Docker bridge `172.x.x.x`), so the real client IP must arrive in a header nginx sets. With neither `TRUSTED_PROXIES` nor a `TRUST_*` flag, RAuth uses legacy **smart mode**: any private peer is assumed to be the proxy, and RAuth uses the `X-Real-IP` it sets, or else only the **last** `X-Forwarded-For` hop (the one the proxy appended). Entries further left are written by the client and are never used. Prefer an explicit `TRUSTED_PROXIES` list.

If your service is reachable **both** through Cloudflare **and** directly (LAN/Tailscale bypassing Cloudflare), do **not** set `TRUST_CLOUDFLARE_IP` — RAuth can't distinguish the two paths (its peer is always nginx), so a direct client could spoof `CF-Connecting-IP`. Instead, let nginx resolve the visitor and forward a single authoritative `X-Real-IP`:

```nginx
# Scope realip to Cloudflare's ranges ONLY (https://www.cloudflare.com/ips/),
# so direct LAN/Tailscale connections keep their real $remote_addr while
# Cloudflare traffic is rewritten to the true visitor IP.
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 103.21.244.0/22;
# ... (full IPv4 + IPv6 list from cloudflare.com/ips) ...
set_real_ip_from 2c0f:f248::/32;
real_ip_header CF-Connecting-IP;
real_ip_recursive on;

# Forward the resolved client IP to RAuth on the auth subrequest:
#   proxy_set_header X-Real-IP $remote_addr;
```

Then set **`TRUSTED_PROXIES`** to nginx's exact address (e.g. `TRUSTED_PROXIES=172.18.0.10`; a whole Docker network CIDR would trust every container on it) and **`TRUST_X_REAL_IP=true`** on the RAuth container. This is safe because nginx overwrites `X-Real-IP` with `$remote_addr`, which a client cannot spoof through the proxy, and with `TRUSTED_PROXIES` set RAuth ignores forwarding headers from any other peer. The full annotated config is in [`nginx-proxy-example.conf`](nginx-proxy-example.conf).

> [!WARNING]
> Your proxy **must overwrite** `X-Real-IP` (nginx: `proxy_set_header X-Real-IP $remote_addr;`). Caddy and many Traefik/HAProxy setups pass a client-supplied `X-Real-IP` through unchanged; with those, leave `TRUST_X_REAL_IP` off and set `TRUSTED_PROXIES`: RAuth then ignores `X-Real-IP` and uses `X-Forwarded-For`, walked right-to-left and skipping `TRUSTED_PROXIES`. Without `TRUSTED_PROXIES` (legacy mode), an enabled `TRUST_*` flag is honoured from **every** peer.

### Caddy

Caddy's built-in `forward_auth` directive calls RAuth directly.

```caddy
# Protect app.example.com using RAuth
app.example.com {
    # 1. Forward validation request to RAuth's endpoint
    forward_auth http://rauth-auth-service:8080 {
        uri /rauthvalidate
        copy_headers X-RAuth-User

        # RAuth answers 401 without a redirect; send the visitor to the login page
        @unauthorized status 401
        handle_response @unauthorized {
            redir https://auth.example.com/rauthlogin?rd={scheme}://{host}{uri}
        }
    }

    # 2. Reverse proxy to your backend service if authorized
    reverse_proxy http://your-app-backend:8080
}
```

### Traefik

Traefik uses a `ForwardAuth` middleware layer. You define the middleware on the RAuth service and reference it on the router of the application you want to protect.

```yaml
services:
  # 1. Define the RAuth service and middleware labels
  rauth:
    image: ghcr.io/arumes31/rauth-auth:latest
    container_name: rauth-auth-service
    labels:
      - "traefik.http.middlewares.rauth-auth.forwardauth.address=http://rauth-auth-service:8080/rauthvalidate"
      - "traefik.http.middlewares.rauth-auth.forwardauth.authResponseHeaders=X-RAuth-User"

  # 2. Reference the middleware to protect your application
  your-app:
    image: your-app-image:latest
    labels:
      - "traefik.http.routers.your-app.rule=Host(`app.example.com`)"
      - "traefik.http.routers.your-app.middlewares=rauth-auth"
```

> [!NOTE]
> `/rauthvalidate` answers an unauthenticated request with a bare `401` and no redirect, and Traefik's `ForwardAuth` passes that response to the visitor unchanged. With Traefik alone, visitors without a session see a 401 instead of the login page; they need to sign in at `https://auth.example.com/rauthlogin` first. nginx (`error_page 401`) and Caddy (`handle_response`) can turn the 401 into a redirect, as shown above.

> [!WARNING]
> Leave `trustForwardHeader` off (the default). With it enabled, Traefik passes client-supplied `X-Forwarded-*` headers to RAuth, so a client could pick its own `X-Forwarded-Host` / `X-Forwarded-Uri` and match a [bypass rule](#public-access-and-bypass-rules). Real client IPs belong in the entrypoint's `forwardedHeaders.trustedIPs` instead.

### Multiple domains

RAuth can protect multiple apps across different subdomains using a single deployment. Set your `COOKIE_DOMAIN` to the root domain (e.g., `example.com`) to share session state between `app1.example.com` and `app2.example.com`.

## Public access and bypass rules

Some hosts or paths behind the shared forward-auth config have to stay reachable without a login, such as an app with its own auth or a webhook receiver. Bypass rules make `/rauthvalidate` answer `200` for matching requests that have no valid session, so they go through anonymously. Logged-in users keep their identity headers.

| Rule | Allows anonymously | Still requires login |
|------|--------------------|----------------------|
| `cloud.example.com` | every path on that host | — |
| `*.public.example.com` | every subdomain of `public.example.com` (not the apex) | `public.example.com` |
| `web.example.com/webhook` | `/webhook` and everything below it, e.g. `/webhook/github?x=1` | `/`, `/admin`, `/webhooks`, `/webhook-admin` |
| `web.example.com/` | only the root page `/` (any query string) | every other path |
| `web.example.com/*` | same as `web.example.com` | — |
| `!web.example.com/admin` | — (deny rule) | `/admin` and everything below it, even if a broader rule allows the host |

Each rule is either **Public** (allow) or **Login required** (deny; `!` prefix in `AUTH_BYPASS_RULES`). When several rules match, the most specific one wins: an exact host beats a wildcard (a longer wildcard suffix beats a shorter one), then `/` beats a prefix, then the longest path prefix wins. On a tie, Login required wins. For example, these three rules on one host make everything public except `/example` and below:

```
app.example.com/           Public
app.example.com/example    Login required
app.example.com/*          Public
```

Manage rules in **`/rauthmgmt` → Public Access**. Before you can add, edit or remove rules, you unlock the tab once with your TOTP code (or your current password if you have no TOTP). The unlock is bound to your session and lasts 15 minutes, or until you press **Lock now**. Every change writes an audit log entry. Rules are stored in PostgreSQL, and every instance picks up changes within about 15 seconds. You can also set fixed rules with `AUTH_BYPASS_RULES` (comma separated). Those appear in the UI as read-only.

How matching works:
- Hosts match exactly and ignore case and port. Path rules match on whole segments and are case-sensitive.
- The query string is ignored.
- A URI with dot segments (`.` or `..`), a backslash, a raw `#`, encoded `/`, `\`, `.` or NUL, or invalid escapes is never bypassed, so tricks like `/webhook/..%2fadmin` cannot reach other paths.
- Literal/encoded semicolons and encoded percent signs in filenames (for example WebDAV `/files/ops;C`, `/files/ops%3BC`, or `/files/Understanding%252bThe%252bManifest.psd1`) are accepted when **all rules matching the requested host apply to the whole host**. If any matching host rule is path-specific, semicolon and double-encoded paths still require authentication so differing backend decoding cannot sidestep that policy.
- Anonymous responses carry `X-RAuth-Anonymous: 1` and an empty `X-RAuth-User`. Backends must not treat an empty user as authenticated.

The host and URI come from `X-Forwarded-Host` and `X-Forwarded-Uri` on the auth subrequest. Caddy (`forward_auth`) and Traefik (`forwardAuth`) send these headers by default. With nginx, add `proxy_set_header X-Forwarded-Host $host;` and `proxy_set_header X-Forwarded-Uri $request_uri;` to the `/rauth-verify` location. Setups that only send `X-Original-URI` can set `AUTH_BYPASS_URI_HEADER=X-Original-URI` instead. If a request is missing either header, it is never bypassed.

> [!WARNING]
> These headers decide who skips authentication. Your proxy must overwrite them (Traefik: keep `trustForwardHeader` off), and RAuth must only be reachable through the proxy. Set `TRUSTED_PROXIES`: once it is set, RAuth honours the bypass headers only from those peers. Without it, they are honoured only from private or loopback addresses.

### Tailscale source hosts (uptime monitors)

`AUTH_BYPASS_TAILSCALE_IPS` lists Tailscale node addresses, such as an uptime monitor, whose requests pass forward-auth anonymously on every host and path, as if a host-wide Public rule matched (`X-RAuth-Anonymous: 1`). Logged-in users keep their identity, country and IP feed restrictions still apply first, and **Login required** rules still win.

```
AUTH_BYPASS_TAILSCALE_IPS=100.64.160.58,fd7a:115c:a1e0::1234
```

- Only single addresses inside Tailscale's ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) are accepted. Networks and other addresses are ignored and logged at startup.
- The list only works when `TRUSTED_PROXIES` is set and names every proxy as a single address. With any range in it (such as a Docker subnet), a host inside the range could forge the client address, so the list is ignored and an error is logged. The client IP comes from the proxy's forwarding headers (for example `X-Real-IP` with `TRUST_X_REAL_IP=true`). Without `TRUSTED_PROXIES`, any private peer could claim a listed address, so RAuth ignores the list and logs an error.
- The monitor must reach the proxy over Tailscale, so the proxy sees its Tailscale address. Over the LAN or the internet it sees another address and the bypass does not apply.
- A listed address stands for everything behind it: every user, process and container on that host, and, if the node is a Tailscale subnet router or exit node with source NAT, every device it routes. List only dedicated monitoring hosts.
- People browsing from a listed host are never sent to the login page: without a session they get the app's anonymous view.
- In an HA cluster the variable is part of the node security fingerprint: set the identical string on every node and update the desired profiles.

### Country policies and IP feeds

Public Access rules can restrict allowed countries and attach IPv4/IPv6 blocklists.
Restrictions apply before session authorization: logging in does not override a
country or feed block. The most specific matching rule supplies the policy;
a failed condition does not fall through to a broader public rule.

The **IP Feeds** admin section manages HTTPS text feeds, refresh status and URL
references. A feed must load before it can be attached. Failed, malformed,
oversized or suspiciously empty updates keep the previous valid version.
Disabling/deleting an attached feed requires removing its URL references first.
Use Public Access's existing password/2FA unlock for mutations.

The managed default is https://blocklist.eworx.at/api/v1/raw. Existing public
rules receive it once; new public rules select it by default. An administrator
may explicitly uncheck it for an individual rule. Existing login-required rules
are not automatically changed. The built-in source remains enabled and cannot
be deleted/repointed through feed CRUD.

Before activating this release, run the packaged **rauth-feed-bootstrap**
command with the intended PostgreSQL configuration while the prior RAuth/feed
route is still available. It creates the catalog, validates the real HTTPS
feed and stores its first version. This pre-cutover step avoids a startup loop
when the feed URL itself is behind RAuth. Do not activate routes until the
bootstrap reports ready. On a cluster node, run it with Control-role bootstrap
configuration; other roles exit before connecting. Missing default data denies affected public URLs;
it never silently permits unrestricted access.

With the bundled Compose files, start PostgreSQL first and run the bootstrap
in the application image (its entrypoint starts RAuth, so override it):

```bash
docker compose -f docker-compose.ghcr.yml up -d rauth-auth-postgres
docker compose -f docker-compose.ghcr.yml run --rm --no-deps --entrypoint /app/rauth-feed-bootstrap rauth-auth-service
```

It prints JSON with `"ready": true` once the feed is stored.

Downloads are bounded to 10 MiB decompressed / 500,000 prefixes per feed,
32 feeds and 2 million active prefixes per worker. Only HTTPS public
destinations are accepted, including after DNS resolution and redirects.
Private sources need a separately reviewed narrow egress policy; they are
not enabled by a generic private-address override.

## Live request feed

The administration console's **Live Feed** streams forward-auth decisions instantly over server-sent events. It shows the protected URL, original source IP, country, and labeled action colors for authenticated access, anonymous bypass, login required, blocked, rate limited, and errors. Search, action filters, pause/resume, reconnect state, and a mobile card layout are built in.

The latest 1,000 decisions are retained in memory per instance; the browser displays up to 300. Reconnects resume from an event cursor and report expired history or restarts. The feed is operational telemetry, not a durable replacement for the audit log. It sees requests reaching `/rauthvalidate`; nginx redirects or IP denials occurring before forward-auth are outside this feed.

The stream requires a current administrator session, rechecks session/account/admin status every five seconds, and closes on revocation or demotion. Per-admin/global stream limits and write deadlines prevent slow viewers from holding up authentication. URL userinfo, query strings, fragments, cookies, tokens and request bodies are not captured.

By default, source IP/country use RAuth's configured client-IP extraction. If the proxy can provide a more accurate address without changing authentication behavior, set `REQUEST_FEED_IP_HEADER` to a dedicated header such as `X-RAuth-Observed-IP`. **Every trusted proxy must overwrite that header**; never forward a client-supplied value. For Cloudflare, accept `CF-Connecting-IP` only from verified Cloudflare socket peers. This optional header affects only feed metadata, never auth, geo-fencing or session binding.

## Key features

**Sign-in**
- **Passkeys (WebAuthn)**: YubiKeys, Touch ID, Face ID, Windows Hello, or a password manager such as Bitwarden.
- **Username-less login**: discoverable credentials, so a hardware key can sign in without typing a username.
- **TOTP**: works with Google Authenticator, Authy and Bitwarden. Recovery codes as a fallback.
- **Enforced setup**: new users are guided through second-factor enrollment on first sign-in.

**Sessions**
- **Fast validation**: sessions in Redis, accounts in PostgreSQL, a Go handler on the hot path.
- **Token rotation**: optionally replaces session tokens during validation (`TOKEN_ROTATION_MINUTES`), limiting what a stolen token is worth.
- **Device binding**: optionally binds sessions to a device model using User-Agent Client Hints.
- **Geo-fencing**: local MaxMind lookups; sessions can be ended when the country changes (`GEO_CHANGE_MODE`) and `ALLOWED_COUNTRIES` is always enforced.
- **Global sign-out**: password changes, 2FA resets and passkey removal end every other session of the account.

**Administration**
- **Console** at `/rauthmgmt`: overview, users, sessions, invitations, Public Access rules, IP feeds, live feed, stats and audit log, with a command palette (<kbd>Ctrl</kbd>+<kbd>K</kbd>).
- **Profile** at `/rauthprofile`: each user's security checklist, passkeys, recovery codes, signed-in devices and activity.
- **Credential resets**: forced password rotation and 2FA resets.
- **Audit log**: structured, searchable record of authentication and admin events.
- **Security emails**: HTML notices for new logins, resets and credential changes.

The login page uses a red terminal look; the console and profile use a dark sidebar layout. Both are built on locally hosted Bootstrap 5 and work on phones, tablets and desktops.

> [!NOTE]
> **Browser & Device Support**: Passkeys are supported on Chrome 67+, Edge 79+, Firefox 60+, and Safari 13+. Hardware keys (YubiKey) work across all platforms, while platform authenticators (TouchID, Windows Hello) require OS-level support.

## Security design

1.  **Authenticated Encryption**: All session tokens stored in cookies are encrypted using **AES-256-GCM**.
2.  **At-Rest Secret Encryption**: User TOTP secrets are encrypted with the `SERVER_SECRET` before being stored in the database, protecting against database exposure.
3.  **Enumeration & Timing Attack Mitigation**: Uniform response times for login and session checks using fully valid, pre-computed 60-character dummy bcrypt hashes, completely neutralizing username enumeration timing attacks.
4.  **Brute-Force Protection & Rate Limiting**: Atomic Redis-backed rate limiting per IP and per username, protecting login pages, registration endpoints, and sensitive profile-level operations (e.g. 2FA verification, password change).
5.  **Hardened CSRF & CSP**: Strictly configured CSRF cookies (HTTPOnly, Secure, SameSite=Lax) and a Content Security Policy that only runs scripts served from RAuth's own `/static` path, so injected markup cannot execute. Pages are sent with `Cache-Control: no-store`.
6.  **Clone Detection**: WebAuthn signature counter persistence allows the detection of cloned or tampered hardware security keys.
7.  **Hardened Redirects**: Built-in protection against Open Redirects, including protocol-relative URL bypasses.
8.  **Injection-Safe Emails**: All automated emails are hardened against Header (CRLF) Injection and HTML/XSS attacks.
9.  **Custom Error Interception**: Branded 404, 403, and 500 error pages prevent technical leakage and provide a unified UX.
10. **Background Hardening**: Automatic daily Geo-IP database updates and session cleanup tasks.
11. **Generation-Based Revocation**: Every session and pending login is stamped with a per-user auth generation. Password changes, 2FA resets and account deletion bump it, so revocation also catches sessions minted concurrently, sessions missing from the session index, and half-finished logins started with an old password.
12. **Cross-Origin Protection**: State-changing requests are checked with Go's `http.CrossOriginProtection` (Sec-Fetch-Site / Origin) before the CSRF token, so sibling subdomains that share the session cookie cannot forge admin actions. The token cookie uses the `__Host-` prefix.
13. **Source-Scoped Lockout**: Failed-password lockouts apply per account *and* client network (IPv6 aggregated to /64), so an anonymous client cannot lock a named account — including the root admin — out for everyone else.
14. **Connection Limits**: Read, write and idle timeouts on the HTTP server stop slow clients from exhausting the forward-auth gate.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Technology stack

- **Runtime**: [Go 1.27](https://go.dev/)
- **Web framework**: [Echo v5](https://echo.labstack.com/)
- **Identity store**: [PostgreSQL 18](https://www.postgresql.org/) (accounts, passkeys, recovery codes, bypass rules, IP feeds, audit log)
- **Session store**: [Redis 7.4+](https://redis.io/) (sessions, rate limits, invites)
- **MFA**: [go-webauthn](https://github.com/go-webauthn/webauthn) and [pquerna/otp](https://github.com/pquerna/otp)
- **Geo-IP**: local MaxMind MMDB via [geoip2-golang](https://github.com/oschwald/geoip2-golang)
- **Metrics**: [Prometheus client](https://github.com/prometheus/client_golang)
- **Frontend**: Bootstrap 5, bundled with the app

## Monitoring

RAuth exposes Prometheus metrics at `/metrics`. Key series:

- `rauth_login_success_total` / `rauth_login_failed_total`: login outcomes.
- `rauth_second_factor_total`, `rauth_recovery_code_used_total`: second-factor use.
- `rauth_active_sessions`: current number of valid sessions in Redis.
- `rauth_forward_auth_decisions_total`, `rauth_forward_auth_processing_seconds`: forward-auth outcomes and latency.
- `rauth_auth_bypass_total`: requests let through by Public Access rules.
- `rauth_rate_limit_hits_total`: requests blocked by the throttler.
- `rauth_geoip_lookups_total`, `rauth_geoip_db_build_timestamp`: Geo-IP lookups and database age.
- `rauth_audit_logs_total`: audit events by action (e.g. `USER_CHANGE_PASSWORD`, `ADMIN_DELETE_USER`).

`/metrics` and the detailed `/health` are restricted by `METRICS_ALLOWED_IPS`, by default to localhost, private subnets (`10.0.0.0/8`, etc.) and the Tailscale range (`100.64.0.0/10`).

## Screenshots

Taken from a demo instance with example data.

**Login**: password plus TOTP, or a passkey via *Use Security Key*.

<img src="./assets/readme/screenshots/login.png" width="100%" alt="RAuth login page: username and password fields, an Access System button and a Use Security Key button for passkeys, on a dark red background">

<details>
  <summary><b>Admin console and profile</b> (6 more images)</summary>

**Live Feed**: every forward-auth decision as it happens.

<img src="./assets/readme/screenshots/live-feed.png" width="100%" alt="Live Feed: table of recent forward-auth decisions with time, URL, processing node, source IP, country and an action badge such as Allowed, Bypass or Login required">

**Public Access**: rules for what stays reachable without a login.

<img src="./assets/readme/screenshots/public-access.png" width="100%" alt="Public Access rules table: Public and Login required rules for hosts, wildcard subdomains and paths, each with its scope, note, attached IP feeds and edit and delete buttons, followed by a policy checker">

**IP Feeds**: blocklists that public rules can attach.

<img src="./assets/readme/screenshots/ip-feeds.png" width="100%" alt="IP Feeds page: form to add an HTTPS blocklist feed, and the default Eworx blocklist marked Ready with its entry count, refresh interval and the rules that use it">

**Users**: roles, second-factor status and sessions per account.

<img src="./assets/readme/screenshots/users.png" width="100%" alt="User directory: six demo accounts with role badges, two-factor status (Enabled or Not set up), active session count and edit and delete actions">

**Audit Log**: searchable record of sign-ins and admin changes.

<img src="./assets/readme/screenshots/audit-log.png" width="100%" alt="Audit log: events such as Login failed, Admin bypass rule add and Admin create user, each with time, user and source IP">

**Profile**: each user's own security checklist and activity.

<img src="./assets/readme/screenshots/profile.png" width="100%" alt="User profile overview: account security rating, a checklist for password, TOTP, passkeys and recovery codes, and the user's recent security activity">

</details>

## Configuration

RAuth is configured with environment variables. [`example.env`](example.env) lists them with comments.

<details>
  <summary><b>All environment variables</b></summary>

| Category | Variable | Description | Default |
|:---|:---|:---|:---|
| **Secret** | `SERVER_SECRET` | 32+ char key for AES encryption | **REQUIRED** |
| **Logging** | `LOG_LEVEL` | `debug`, `info`, `warn` or `error` | `info` |
| **Admin**  | `INITIAL_USER` | Initial (root) admin username; protected from deletion | `admin` |
| **Admin**  | `INITIAL_PASSWORD` | Initial admin password | (None) |
| **Admin**  | `INITIAL_EMAIL` | Initial admin email address | `admin@example.com` |
| **Admin**  | `INITIAL_2FA_SECRET` | Optional: Pre-set Base32 2FA secret | (None) |
| **Redis**  | `REDIS_HOST` | Hostname of the Redis instance | `rauth-auth-redis` |
| **Redis**  | `REDIS_PORT` | Port of the Redis instance | `6379` |
| **Redis**  | `REDIS_PASSWORD` | Password for Redis auth (required by the compose files) | (None) |
| **Postgres** | `POSTGRES_HOST` | Hostname of the PostgreSQL server | `rauth-auth-postgres` |
| **Postgres** | `POSTGRES_PORT` | Port of the PostgreSQL server | `5432` |
| **Postgres** | `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | Credentials and database (password required by the compose files) | `rauth` / (None) / `rauth` |
| **Postgres** | `POSTGRES_SSLMODE` | libpq `sslmode` | `disable` |
| **Postgres** | `DATABASE_URL` | Full connection string, including pgx pool options such as `pool_max_conns=4` (default: 20 per process); overrides the `POSTGRES_*` settings. The bundled compose files still require `POSTGRES_PASSWORD` for their own Postgres container | (None) |
| **Audit**  | `AUDIT_RETENTION_DAYS` | Days to keep audit log entries (`0` = forever) | `365` |
| **Auth**   | `COOKIE_DOMAIN` | Domain for the auth cookie | `example.com` |
| **Auth**   | `ALLOWED_HOSTS` | Redirect whitelist (Comma-separated) | `localhost,127.0.0.1` |
| **Auth**   | `TOKEN_VALIDITY_MINUTES`| Session duration in minutes | `2880` (2 days) |
| **Auth**   | `ALLOWED_COUNTRIES` | List of allowed country codes (e.g. `US,DE`) | (Any) |
| **Auth**   | `GEO_CHANGE_MODE` | `strict` logs the user out when the session's country changes; `lenient` audits the change but keeps the session (roaming, VPN, CGNAT). `ALLOWED_COUNTRIES` is enforced either way | `strict` |
| **WebAuthn**| `WEBAUTHN_ORIGINS`| Allowed origins for Passkeys (Comma-separated). A bare host means `https://host`; plain `http://` must be spelled out. List only RAuth's own login origin: a script on any listed origin can ask a user's passkey for a RAuth login | Origin of `PUBLIC_URL` |
| **WebAuthn**| `WEBAUTHN_USER_VERIFICATION` | `preferred` accepts any registered passkey (works with Bitwarden and PIN-less keys). `required` makes passkey logins prove a PIN/biometric, since a passkey replaces both password and TOTP | `preferred` |
| **Security**| `CSRF_TRUSTED_ORIGINS` | Extra origins (`https://host[:port]`) allowed to send state-changing requests to RAuth. Requests from any other origin — including sibling subdomains — are rejected | (Empty) |
| **URL**    | `PUBLIC_URL` | URL users reach RAuth on (e.g., `https://auth.example.com`): base of email links and, unless `SSO_CANONICAL_ORIGIN` is set, the default passkey origin | `http://localhost:5980` |
| **Session**| `TOKEN_ROTATION_MINUTES` | Frequency of automatic session token rotation (0 = disabled) | `0` |
| **Network**| `AUTH_PORT` | Port to expose the auth service | `5980` |
| **Network**| `AUTH_BIND` | Host address the compose files publish `AUTH_PORT` on. The loopback default only lets a proxy on the same host reach RAuth. For a proxy on another host, set the private address it connects to; a proxy container joins RAuth's Docker network instead. Keep it IPv4: Docker's IPv6 userland proxy would show every IPv6 client as the bridge gateway | `127.0.0.1` |
| **Network**| `LISTEN_ADDR` | Address used by the application binary; the image sets this to `:8080` | `:80` |
| **Proxy**  | `TRUSTED_PROXIES` | IPs/CIDRs of your reverse proxies. Forwarding headers are only honoured from these peers (`X-Real-IP`/`CF-Connecting-IP` additionally need their `TRUST_*` flag). Empty = legacy smart mode (any private peer is trusted; `TRUST_*` flags apply to every peer) | (Empty) |
| **Proxy**  | `TRUST_X_FORWARDED_FOR` | Trust `X-Forwarded-For` (walked right-to-left; the first hop that is not a trusted proxy is the client) | `false` |
| **Proxy**  | `TRUST_X_REAL_IP` | Trust IP in `X-Real-IP` | `false` |
| **Proxy**  | `TRUST_CLOUDFLARE_IP` | Trust IP in `CF-Connecting-IP` — only when the request arrived from a Cloudflare edge, so direct-to-origin clients cannot forge it. The edge is the direct peer or, behind a trusted proxy, the hop that proxy appended to `X-Forwarded-For` (its `X-Real-IP` with `TRUST_X_REAL_IP=true`) | `false` |
| **Proxy**  | `CLOUDFLARE_IP_RANGES` | Cloudflare edge CIDRs used for that check (comma separated) | Built-in list |
| **Proxy**  | `CLOUDFLARE_IP_AUTO_UPDATE` | Refresh the edge list from `cloudflare.com/ips-v4` / `ips-v6` at startup and daily (keeps the current list on failure). Only active with `TRUST_CLOUDFLARE_IP=true` | `true` |
| **Proxy**  | `AUTH_BYPASS_RULES` | Comma-separated hosts, `*.domain` wildcards or `host/path` prefixes that pass forward-auth without a login (see [Public access and bypass rules](#public-access-and-bypass-rules)). Additional rules can be managed in the admin UI | (Empty) |
| **Proxy**  | `AUTH_BYPASS_TAILSCALE_IPS` | Comma-separated Tailscale node addresses (e.g. uptime monitors) that pass forward-auth anonymously. Requires `TRUSTED_PROXIES` (see [Tailscale source hosts](#tailscale-source-hosts-uptime-monitors)) | (Empty) |
| **Proxy**  | `REQUEST_FEED_IP_HEADER` | Optional original-client-IP header for the admin live feed only; accepted exclusively from trusted proxy peers. The proxy must overwrite it on every request. Empty uses the normal resolved client IP; authentication/session binding are unaffected | (Empty) |
| **Proxy**  | `AUTH_BYPASS_HOST_HEADER` | Header carrying the original host on the auth subrequest | `X-Forwarded-Host` |
| **Proxy**  | `AUTH_BYPASS_URI_HEADER` | Header carrying the original request URI on the auth subrequest | `X-Forwarded-Uri` |
| **Policy** | `PWD_MIN_LENGTH` | Minimum required password length | `8` |
| **Policy** | `PWD_REQUIRE_UPPER` | Require uppercase in passwords | `true` |
| **Policy** | `PWD_REQUIRE_LOWER` | Require lowercase in passwords | `true` |
| **Policy** | `PWD_REQUIRE_NUMBER` | Require numbers in passwords | `true` |
| **Policy** | `PWD_REQUIRE_SPECIAL`| Require special chars in passwords | `true` |
| **Policy** | `PWD_CHECK_COMMON` | Reject passwords found in the built-in common/breached password list | `true` |
| **Policy** | `BCRYPT_COST` | bcrypt work factor for password hashing (4–31) | `12` |
| **Security**| `METRICS_ALLOWED_IPS`| CIDR list for `/metrics` and detailed `/health` access. Without `TRUSTED_PROXIES`, both the direct peer and the forwarded client address must match, so behind a proxy either set `TRUSTED_PROXIES` or list the proxy too | (Private + Tailscale) |
| **Geo-IP** | `MAXMIND_ACCOUNT_ID` | Your Account ID for Geo-IP updates | **REQUIRED** |
| **Geo-IP** | `MAXMIND_LICENSE_KEY` | Your License Key for Geo-IP updates | **REQUIRED** |
| **Geo-IP** | `GEOIP_EDITION_IDS` | Databases to download; GeoLite2-City (optional) adds the city to sessions | `GeoLite2-Country GeoLite2-City` |
| **Geo-IP** | `MAXMIND_DB_PATH` | Path to local MaxMind .mmdb file | `/app/geoip/GeoLite2-Country.mmdb` |
| **Email**  | `SMTP_HOST` | SMTP server hostname | (None) |
| **Email**  | `SMTP_PORT` | SMTP server port (e.g., 587) | `587` |
| **Email**  | `SMTP_USER` | SMTP username | (None) |
| **Email**  | `SMTP_PASS` | SMTP password | (None) |
| **Email**  | `SMTP_FROM` | Sender email address | (None) |
| **Email**  | `SMTP_TLS` | `tls` (implicit TLS), `starttls` (STARTTLS required; mail is not sent without it) or `none` (opportunistic, only for a trusted plain-text relay) | `tls` on port 465, otherwise `starttls` |
| **Alerts** | `ALERT_WEBHOOK_URL` | Optional http(s) URL that gets a JSON POST when one IP has more than `ALERT_BURST_THRESHOLD` denials (blocked or rate limited; login prompts do not count) in 5 minutes. Admins with an email are also mailed when SMTP is set. One alert per IP per 30 minutes; counted per node | (None) |
| **Alerts** | `ALERT_BURST_THRESHOLD` | Denials per IP in 5 minutes before an alert; `0` turns alerts off | `30` |
| **Throttle**| `RATE_LIMIT_LOGIN_MAX`| Max authentication attempts per IP | `30` |
| **Throttle**| `RATE_LIMIT_LOGIN_DECAY`| Reset window for auth (seconds) | `300` |
| **Throttle**| `RATE_LIMIT_REG_MAX`| Max registrations per IP | `10` |
| **Throttle**| `RATE_LIMIT_REG_DECAY`| Reset window for reg (seconds) | `300` |
| **Throttle**| `RATE_LIMIT_VALIDATE_MAX`| Max validation attempts per IP | `1000` |
| **Throttle**| `RATE_LIMIT_VALIDATE_DECAY`| Reset window for validation (seconds) | `60` |
| **Throttle**| `RATE_LIMIT_LOGIN_ACCESS_MAX`| Max GET/POST requests to login per IP | `300` |
| **Throttle**| `RATE_LIMIT_LOGIN_ACCESS_DECAY`| Reset window for login access (seconds) | `60` |
| **Throttle**| `RATE_LIMIT_LOGIN_FAIL_USER_MAX`| Max fails per account before lockout | `10` |
| **Throttle**| `RATE_LIMIT_LOGIN_FAIL_USER_DECAY`| Account lockout duration (seconds) | `300` |
| **Throttle**| `RATE_LIMIT_LOGIN_FAIL_IP_MAX`| Max global IP failures before block | `50` |
| **Throttle**| `RATE_LIMIT_LOGIN_FAIL_IP_DECAY`| Global IP block duration (seconds) | `600` |
| **Regional**| `TZ` | Container Timezone (e.g., `Europe/Berlin`) | `UTC` |

GeoIP lookups use the local MaxMind database only. No IP-geolocation API is queried, including when the database is missing or has no result. In a cluster, the master supplies the database and workers use its verified local copy.

</details>

## Deployment guide

### Prerequisites
- **Docker** and **Docker Compose** installed on your host system.
- A registered domain name (e.g. `example.com`) with DNS records pointing to your reverse proxy.
- An SSL Certificate (WebAuthn / Passkeys require a secure context).

### Step 1: Get a free Geo-IP license (required)
RAuth requires MaxMind GeoLite2 databases for advanced session geo-fencing and security logs.
1. Sign up for a free account at [MaxMind](https://www.maxmind.com/en/geolite2/signup).
2. Create and generate a **License Key** from the account panel.
3. Save your **Account ID** and **License Key** to use in the environment config.

### Step 2: Clone and configure
1. **Clone the repository**:
   ```bash
   git clone https://github.com/arumes31/rauth.git
   cd rauth
   ```
2. **Prepare the environment configuration file**:
   ```bash
   cp example.env .env
   ```
3. **Configure the `.env` settings**:
   Open `.env` in an editor and set these minimum required values:
   ```env
   # Cryptographic Security Key (generate a random 32+ character string)
   SERVER_SECRET=your_32char_secure_random_key_here

   # Domain & Cookie configurations
   COOKIE_DOMAIN=example.com
   ALLOWED_HOSTS=auth.example.com,app.example.com
   PUBLIC_URL=https://auth.example.com

   # Geo-IP credentials
   MAXMIND_ACCOUNT_ID=your_maxmind_account_id
   MAXMIND_LICENSE_KEY=your_maxmind_license_key

   # Seed Administrative User
   INITIAL_USER=admin
   INITIAL_PASSWORD=temporary_secure_password
   INITIAL_EMAIL=admin@example.com
   # Leave empty to enrol TOTP on first sign-in (example.env ships a placeholder)
   INITIAL_2FA_SECRET=

   # Datastore passwords (required by the compose files)
   REDIS_PASSWORD=change_me
   POSTGRES_PASSWORD=change_me
   ```

### Step 3: Configure reverse proxy trust (recommended)
Set `TRUSTED_PROXIES` to the exact IP of your reverse proxy (e.g. `TRUSTED_PROXIES=172.18.0.10`; a network CIDR would trust every host in it). RAuth then only honours forwarding headers from those peers (`X-Forwarded-For` always, `X-Real-IP`/`CF-Connecting-IP` only with their flag below), so another container or a LAN client cannot pick its own IP to dodge rate limits or the country allowlist. Without it, RAuth falls back to legacy **Smart IP Detection** (any private-network peer is trusted) and logs a warning at startup. Then choose which header to trust:
- `TRUST_X_FORWARDED_FOR=true`: If your proxy sends the standard `X-Forwarded-For` header.
- `TRUST_X_REAL_IP=true`: If your proxy sends a single IP in `X-Real-IP`.
- `TRUST_CLOUDFLARE_IP=true`: If you are using Cloudflare.

### Step 4: Choose a deployment mode and launch

#### Option A: Prebuilt image (recommended)
[`docker-compose.ghcr.yml`](docker-compose.ghcr.yml) runs the multi-architecture image from the GitHub Container Registry, with Redis and PostgreSQL alongside it. Nothing is compiled locally.

```bash
docker compose -f docker-compose.ghcr.yml up -d
```

The application container runs read-only, with all capabilities dropped and `no-new-privileges`. The image is published as `ghcr.io/arumes31/rauth-auth:latest`; `:stable` is promoted from `main` separately if you prefer to update less often.

The application image runs as UID/GID `10001`. On Linux hosts, make sure the
`geoip-data` directory is writable by that identity before starting the stack
(for example, `mkdir -p geoip-data && sudo chown -R 10001:10001 geoip-data`).

#### Option B: Build from source
If you are modifying the codebase, use [`docker-compose.yml`](docker-compose.yml), which builds the image locally. It inherits every service setting from `docker-compose.ghcr.yml`, so change services there; a change to the top-level `networks` block must be made in both files:

```bash
docker compose up -d --build
```

Either way, on first start RAuth downloads the Geo-IP database, connects to Redis and PostgreSQL, and seeds your initial admin user.

> **Upgrading from a Redis-only release:** add the `rauth-auth-postgres` service and `POSTGRES_PASSWORD`, keep Redis and its volume, run `rauth-feed-bootstrap` against the new PostgreSQL configuration (see [Country policies and IP feeds](#country-policies-and-ip-feeds)), then start the new image. On its first start RAuth copies accounts, passkeys, recovery codes, auth generations, bypass rules and the audit log from Redis DB 0/3 into PostgreSQL, once, in one transaction. Redis is left untouched, so rolling back to the previous image keeps working (changes made after the upgrade are not copied back). The import is skipped when PostgreSQL already holds a user, so first check in the admin console that your accounts and audit log are there. Once they are and you no longer need the rollback, delete the old copy: Redis DB 0 and DB 3 still hold password hashes, TOTP secrets (in plain text if they predate at-rest encryption), emails and the old audit log, and neither `AUDIT_RETENTION_DAYS` nor deleting a user reaches them.
>
> ```bash
> pw="$(docker exec rauth-auth-service printenv REDIS_PASSWORD)"
> docker exec -e REDISCLI_AUTH="$pw" rauth-auth-redis redis-cli -n 0 FLUSHDB
> docker exec -e REDISCLI_AUTH="$pw" rauth-auth-redis redis-cli -n 3 FLUSHDB
> ```

### Step 5: Sign in and secure the admin account
1. Open your browser and navigate to RAuth's administration portal at `https://auth.example.com/rauthmgmt` (or `http://localhost:5980/rauthmgmt` for local development).
2. Authenticate using your `INITIAL_USER` and `INITIAL_PASSWORD`.
3. Follow the secure prompt to register your Multi-Factor Authentication keys (Passkey / TOTP) to fully secure the admin account.

### Step 6: Configure your reverse proxy
To start protecting your applications, configure your reverse proxy to forward user verification requests to RAuth's `/rauthvalidate` endpoint:
- **Nginx**: See the [nginx](#nginx) section to set up the `auth_request` subrequest logic.
- **Caddy**: See the [Caddy](#caddy) section to configure Caddy's built-in `forward_auth` block.
- **Traefik**: See the [Traefik](#traefik) section to enable the `ForwardAuth` middleware layer.

### Clustered mode (in progress)
An opt-in multi-node mode is being built. It is not ready for production; the design notes and current status of each piece are in [`deploy/ha/`](deploy/ha/). Without `CLUSTER_CONFIG_FILE`, RAuth runs as the single instance described above.

## Project structure

```text
main.go, render.go        HTTP server, routes, middleware chain, template rendering
cluster_*.go              wiring for the opt-in clustered mode
cmd/                      helper binaries (rauth-feed-bootstrap, rauth-event-store, ...)
internal/core/            config, users, sessions, 2FA, WebAuthn, bypass rules, IP feeds, audit, rate limits
internal/handlers/        login, profile, admin console, invites, live feed, health
internal/middleware/      session and admin checks, request feed capture
internal/authstate/       PostgreSQL-backed auth state for clustered mode
internal/cluster*/        cluster config, transport (mTLS), policy, registry, status
internal/event*/          request-event spool, relay and store
templates/, static/       server-rendered pages and locally hosted JS, CSS and fonts
deploy/ha/                design notes and tooling for clustered mode
tests/                    frontend regression tests (node --test)
.github/workflows/        CI: tests, linters, security scans, image build and release
```

## Development workflow

1. Branch from `main`. Nothing is committed to `main` directly; every change goes through a pull request ([`CODEOWNERS`](.github/CODEOWNERS) review).
2. Enable the pre-push hook once. It runs `go mod tidy -diff`, `go vet` and, if installed, `golangci-lint`:
   ```bash
   git config core.hooksPath .githooks
   ```
3. Open the pull request. CI must be green before merge:

   | Workflow | Checks |
   |:---|:---|
   | [Go Tests](.github/workflows/tests.yml) | `go test -race ./...` against PostgreSQL 18, frontend tests, `go mod verify` |
   | [Go security](.github/workflows/go-security.yml) | `golangci-lint`, `govulncheck`, `gosec` |
   | [CodeQL](.github/workflows/codeql.yml), [Gitleaks](.github/workflows/gitleaks.yml) | static analysis, secret scanning |
   | [Dependency review](.github/workflows/dependency-review.yml), [Licenses](.github/workflows/licenses.yml) | new dependencies and their licenses |
   | [Build](.github/workflows/build.yml), [Container scan](.github/workflows/security.yml) | image build and vulnerability scan |

4. A merge to `main` publishes `ghcr.io/arumes31/rauth-auth:latest`. `:stable` moves only when the [promote workflow](.github/workflows/promote-stable.yml) is run by hand from `main`. Version tags publish a [release](.github/workflows/release.yml).

Local prerequisites: Go 1.27+, Docker, and for the tests Redis (the suite uses [miniredis](https://github.com/alicebob/miniredis)) and PostgreSQL (see [Testing](#testing)).

## Coding standards

- **Go**: `gofmt`, `go vet` and `golangci-lint` clean; `go.mod` tidy. Third-party GitHub Actions and base images are pinned by digest.
- **SQL**: `pgx` placeholders only; never build a query from input. Schema changes go in [`internal/core/migrations`](internal/core/migrations).
- **Templates and JS**: `html/template` escaping, no inline scripts or handlers (the CSP forbids them), DOM text set with `textContent`. Assets are served from `static/`, never from a CDN.
- **Fail closed**: a missing header, an unreadable policy or a store error denies the request. It never falls back to "allow".
- **Secrets**: passwords, tokens, TOTP secrets and recovery codes are never logged or put in audit entries.
- **Admin changes** write an audit entry, and sensitive ones require the step-up unlock.
- **Security fixes** come with a regression test (see [`audit_regression_test.go`](audit_regression_test.go)).

## Testing

Unit, integration and fuzz tests run with the Go toolchain; the admin console's JavaScript has `node --test` regressions.

```bash
docker run -d --name rauth-test-pg -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:18-alpine
export RAUTH_TEST_DATABASE_URL='postgres://postgres:test@localhost:55432/postgres?sslmode=disable'
go test -race ./...
node --test tests/*.test.mjs
```

Without `RAUTH_TEST_DATABASE_URL` the tests that touch the durable store are skipped locally (and fail in CI). A few clustered-mode tests also need PostgreSQL with verified TLS (`sslmode=verify-full`) and fail against the plain container above; CI sets that up with [`prepare-postgres-tls.sh`](.github/scripts/prepare-postgres-tls.sh).

Run the opt-in real-source IP feed test with `RAUTH_TEST_DEFAULT_FEED_LIVE=1` and
`RAUTH_TEST_DATABASE_URL` set to an isolated test PostgreSQL instance:
`go test ./internal/core -run TestDefaultIPFeedLive -v -count=1`.
Ordinary CI tests use deterministic fixtures.

## Contributing

Pull requests are welcome. Keep each one to a single change, add a test for new behaviour, and update this README when configuration or behaviour changes. Good files to model new code on:

- a handler with validation, rate limiting and audit logging: [`internal/handlers/invite.go`](internal/handlers/invite.go)
- a PostgreSQL-backed store: [`internal/core/user.go`](internal/core/user.go)
- a table-driven security test: [`audit_regression_test.go`](audit_regression_test.go)

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Troubleshooting FAQ

<details>
  <summary><b>Troubleshooting FAQ</b></summary>

### Session & cookie routing
**Q: Why am I stuck in a 401 Redirect Loop?**  
A: There are two common causes:

1. **Cookie domain mismatch** — the `COOKIE_DOMAIN` in RAuth doesn't match the domain of the application you are protecting. Ensure the cookie domain is set to a common root domain (e.g. `example.com`) to allow cookie sharing across subdomains (e.g. `app1.example.com` and `auth.example.com`).
2. **The login page itself is behind auth** — the RAuth host (e.g. `auth.yourdomain.com`) and its `/rauthlogin`, `/rauthmgmt`, and static asset routes **must be served directly and reachable WITHOUT an `auth_request`**. If you place the auth domain behind RAuth's own `auth_request`, every visit to the login page returns 401 and redirects back to the login page — an infinite loop, since the user can never reach the form to authenticate. Expose `auth.yourdomain.com` as a plain reverse-proxy `proxy_pass` to RAuth (no `auth_request`), and only protect your *other* applications with the subrequest.

**Q: Why does Chrome stay on the login page after a successful login?**

A: Check the browser console for a `form-action 'self'` CSP violation. RAuth derives the login redirect policy from `ALLOWED_HOSTS` and `COOKIE_DOMAIN`: exact HTTPS hosts in `ALLOWED_HOSTS` are accepted, while each registrable `COOKIE_DOMAIN` accepts its HTTPS apex and subdomains. For example, `COOKIE_DOMAIN=example.com` permits redirects to `https://app.example.com`. Restart RAuth after changing these environment variables.

**Q: Why is my session immediately invalidated when using a tablet or rotating my device?**  
A: Large tablets (like the Samsung Galaxy Tab series) default to requesting the "Desktop site" (spoofing a desktop Linux UA) but dynamically switch back to a mobile UA when rotated, resized in split-screen/pop-up views, or during background/Service-Worker requests. Using **User-Agent Client Hints (UA-CH)** under secure contexts (HTTPS) and the lenient browser-engine fallback for other browsers (like Safari/Firefox) and non-secure contexts reduce false invalidations but cannot eliminate them across all device mode, rotation, split-screen, or background/request context changes.

### Passkeys & WebAuthn
**Q: WebAuthn/Passkey registration fails or gets rejected?**  
A: WebAuthn requires a secure origin (HTTPS or `localhost` for development). Ensure your Nginx proxy is serving over SSL and forwarding the correct host headers (`proxy_set_header Host $host;`). Additionally, check that `WEBAUTHN_ORIGINS` is configured with the exact origin scheme and port (e.g., `https://auth.example.com`).

**Q: How do I resolve signature counter/verification mismatches?**  
A: This can happen if the hardware key was cloned or the local state fell out of sync. For security reasons, RAuth detects this as a potential clone attack. The user can revoke the passkey on their profile page and register it again; an administrator can use **Reset 2FA** in the dashboard, which removes the user's TOTP, recovery codes **and all passkeys** and signs out every session.

### Geo-IP & blocking policies
**Q: Why am I getting "403 Forbidden" geo-blocking errors for legitimate requests?**  
A: This happens if the user's IP address maps to an unlisted country, or the local MaxMind database is stale or missing. Verify that `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` are correct, check container logs for geo-download status, or adjust the `ALLOWED_COUNTRIES` environment variable.

**Q: Why are active sessions not displaying the correct client IP addresses in the admin audits?**  
A: Ensure your Nginx configuration passes `proxy_set_header X-Real-IP $remote_addr;` and `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` to RAuth. Set `TRUSTED_PROXIES` to your proxy's IP/CIDR so RAuth honours these headers only from it. Without `TRUSTED_PROXIES`, RAuth falls back to legacy **Smart IP Detection**, which trusts these headers from any private IP range (like a Docker network). For complex multi-hop setups or if your proxy is on a public IP, also enable `TRUST_X_FORWARDED_FOR=true` in your `.env`.

### Infrastructure & networking
**Q: How does Automatic Token Rotation work and what are the requirements?**  
A: When `TOKEN_ROTATION_MINUTES` is set, RAuth will automatically issue a new session token periodically during the background validation subrequest. This significantly reduces the risk of session hijacking. **Requirement:** Your reverse proxy (Nginx/Traefik) must be configured to forward the `Set-Cookie` header from the auth subrequest back to the client.

**Q: Why are users experiencing "Rate Limit Exceeded" blockages during normal dashboard use?**  
A: The default session validation threshold might be too aggressive for heavy single-page apps making hundreds of concurrent resource subrequests. Increase `RATE_LIMIT_VALIDATE_MAX` (e.g. to `5000`) or adjust the decay window `RATE_LIMIT_VALIDATE_DECAY` to accommodate high-volume internal reverse-proxied traffic.

**Q: "Redis connection refused" in Docker?**  
A: Ensure RAuth and Redis are on the same Docker network. If using the default Compose file, use `REDIS_HOST=rauth-auth-redis`.

**Q: How do I resolve "SMTP connection timed out" or authentication errors for security emails?**  
A: Ensure RAuth's container can reach the SMTP host (check DNS and outbound firewall rules). Common ports are `587` (StartTLS) or `465` (SSL). Verify `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, and `SMTP_PASS` are set correctly.

### Recovery, metrics & local testing
**Q: How do I recover if the administrator loses their 2FA / TOTP key or gets locked out?**  
A: Another administrator can use **Reset 2FA** on any non-root account. Creating a user or an invitation, and resetting a user's password or 2FA, asks for the acting admin's own 2FA code (or password without TOTP), so a stolen admin session cannot mint an account. The root administrator (`INITIAL_USER`) can only be changed by itself, so other admins cannot take it over. `INITIAL_USER`/`INITIAL_PASSWORD` only create the account when it does not exist yet; they never overwrite an existing one. With database access you can reset the root admin's second factors manually, then log in with the password and enroll a new TOTP. Replace `admin` with your configured `INITIAL_USER`:
```bash
docker exec -i rauth-auth-postgres sh -c 'psql -U "$POSTGRES_USER" "$POSTGRES_DB"' <<'SQL'
UPDATE users SET totp_secret = '' WHERE username = 'admin';
DELETE FROM recovery_codes WHERE username = 'admin';
DELETE FROM webauthn_credentials WHERE username = 'admin';
-- signs out every session of the account
INSERT INTO auth_generations (username, gen) VALUES ('admin', 1)
  ON CONFLICT (username) DO UPDATE SET gen = auth_generations.gen + 1;
SQL
```

**Q: Why is Prometheus unable to scrape metrics from the `/metrics` endpoint?**  
A: By default, RAuth restricts metrics access to localhost and private network CIDR blocks for security. If your Prometheus instance runs on an external network, add its IP address or subnet range to the `METRICS_ALLOWED_IPS` environment variable (e.g. `METRICS_ALLOWED_IPS=127.0.0.1,192.168.1.150`).

**Q: Why is the authentication cookie not saving when testing in local non-HTTPS development?**  
A: Modern browsers enforce the `Secure` attribute on cookies and block them over unencrypted HTTP links. However, browsers treat `localhost` and `127.0.0.1` as secure contexts even over plain HTTP. For local testing without SSL, ensure your browser URL points to `http://localhost:5980` instead of a custom local domain (e.g. `http://auth.local`) or configure an SSL reverse proxy.

</details>

## License

[MIT](LICENSE)
