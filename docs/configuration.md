# Configuration

## Configuration

RAuth is configured with environment variables. [`example.env`](../example.env) lists them with comments.

<details>
  <summary><b>All environment variables</b></summary>

| Category | Variable | Description | Default |
|:---|:---|:---|:---|
| **Secret** | `SERVER_SECRET` | 32+ char key for AES encryption | **REQUIRED** |
| **Logging** | `LOG_LEVEL` | `debug`, `info`, `warn` or `error` | `info` |
| **Admin**  | `INITIAL_USER` | Initial (root) admin username; protected from deletion | `admin` |
| **Admin**  | `INITIAL_PASSWORD` | Initial admin password | (None) |
| **Admin**  | `INITIAL_EMAIL` | Initial admin email address | `admin@local` (compose files: `admin@example.com`) |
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
| **Proxy**  | `AUTH_BYPASS_RULES` | Comma-separated hosts, `*.domain` wildcards or `host/path` prefixes that pass forward-auth without a login (see [Public access and bypass rules](public-access.md#public-access-and-bypass-rules)). Additional rules can be managed in the admin UI | (Empty) |
| **Proxy**  | `AUTH_BYPASS_TAILSCALE_IPS` | Comma-separated Tailscale node addresses (e.g. uptime monitors) that pass forward-auth anonymously. Requires `TRUSTED_PROXIES` (see [Tailscale source hosts](public-access.md#tailscale-source-hosts-uptime-monitors)) | (Empty) |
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
| **Geo-IP** | `MAXMIND_ACCOUNT_ID` | Account ID of a free MaxMind GeoLite2 account, needed to download the country database. Without a database RAuth runs, but the country of public addresses is `unknown`, so `ALLOWED_COUNTRIES` refuses them | (None) |
| **Geo-IP** | `MAXMIND_LICENSE_KEY` | License key of that account | (None) |
| **Geo-IP** | `GEOIP_EDITION_IDS` | Databases to download; GeoLite2-City (optional) adds the city to sessions. Keep GeoLite2-Country first, the download stops at the first error. Outside Compose, `MAXMIND_EDITION_IDS` does the same and wins | `GeoLite2-Country GeoLite2-City` |
| **Geo-IP** | `MAXMIND_DB_PATH` | Path to local MaxMind .mmdb file | `/app/geoip/GeoLite2-Country.mmdb` |
| **Email**  | `SMTP_HOST` | SMTP server hostname | (None) |
| **Email**  | `SMTP_PORT` | SMTP server port (e.g., 587) | `587` |
| **Email**  | `SMTP_USER` | SMTP username | (None) |
| **Email**  | `SMTP_PASS` | SMTP password | (None) |
| **Email**  | `SMTP_FROM` | Sender email address | (None) |
| **Email**  | `SMTP_TLS` | `tls` (implicit TLS), `starttls` (STARTTLS required; mail is not sent without it) or `none` (opportunistic, only for a trusted plain-text relay) | `tls` on port 465, otherwise `starttls` |
| **Alerts** | `ALERT_WEBHOOK_URL` | Optional http(s) URL that gets a JSON POST when one IP has more than `ALERT_BURST_THRESHOLD` denials (blocked or rate limited; login prompts do not count) in 5 minutes. Admins with an email are also mailed when SMTP is set. One alert per IP per 30 minutes and at most 10 an hour; counted per node. Literal loopback, link-local and metadata IP addresses, `localhost` and `metadata.google.internal` are rejected (hostnames are not resolved first); redirects are not followed | (None) |
| **Alerts** | `ALERT_BURST_THRESHOLD` | Denials per IP in 5 minutes before an alert; `0` turns alerts off | `30` |
| **WAF** | `WAF_DISABLED` | Kill switch: `true` stops every WAF rule on this node, whatever the admin settings say. See [WAF](waf.md) | `false` |
| **WAF** | `WAF_CHALLENGE_PASS_MINUTES` | How long a solved WAF challenge lets the client network through (5–1440) | `60` |
| **WAF** | `WAF_CHALLENGE_DIFFICULTY` | WAF challenge proof of work in leading zero bits (8–24); 18 is about a second on a desktop | `18` |
| **Login** | `LOGIN_POW_DIFFICULTY` | Invisible proof of work on password sign-in, in leading zero bits of SHA-256 (16 is about 0.2 s on a desktop, 1 s on a phone). Rises by one bit per two recent failures from the client network, up to two more. Set the same value on every cluster node; a page from a node with it off fails once on a node with it on. Browsers without JavaScript cannot sign in with a password while it is on; passkeys are unaffected. `0` turns it off | `16` |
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
| **Cluster** | `CLUSTER_CONFIG_FILE`, `AUTH_STATE_MODE`, `AUTH_STATE_KEY_FILE`, `AUTH_STATE_ABSOLUTE_MINUTES`, `SSO_CANONICAL_ORIGIN`, `SSO_APPLICATION_ORIGINS` | Opt-in multi-node mode only, see [`deploy/ha/`](../deploy/ha/); the compose files do not pass them | `AUTH_STATE_MODE`: `redis`, `AUTH_STATE_ABSOLUTE_MINUTES`: `43200`, others none |

GeoIP lookups use the local MaxMind database only. No IP-geolocation API is queried, including when the database is missing or has no result. In a cluster, the master supplies the database and workers use its verified local copy.

</details>
