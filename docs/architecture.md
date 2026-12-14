# Architecture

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

The RAuth host itself (`/rauthlogin`, `/rauthmgmt`, static assets) is served as a plain reverse proxy, **not** behind the auth subrequest. See the [nginx](proxy-integration.md#nginx) section.


## Technology stack

- **Runtime**: [Go 1.27](https://go.dev/)
- **Web framework**: [Echo v5](https://echo.labstack.com/)
- **Identity store**: [PostgreSQL 18](https://www.postgresql.org/) (accounts, passkeys, recovery codes, bypass rules, IP feeds, audit log)
- **Session store**: [Redis 7.4+](https://redis.io/) (sessions, rate limits, invites)
- **MFA**: [go-webauthn](https://github.com/go-webauthn/webauthn) and [pquerna/otp](https://github.com/pquerna/otp)
- **Geo-IP**: local MaxMind MMDB via [geoip2-golang](https://github.com/oschwald/geoip2-golang)
- **Metrics**: [Prometheus client](https://github.com/prometheus/client_golang)
- **Frontend**: Bootstrap 5, bundled with the app
