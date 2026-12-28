# Public access, bypass rules and the live feed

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
- A host in any other form is never bypassed, for example one with a trailing dot, an underscore or several names. If several proxies append to `X-Forwarded-Host`, let the last one replace it with the one host it serves.
- Rules belong to host names, not to apps. If your proxy serves an app under other names too, its rules do not apply there: [let the proxy refuse unknown names](proxy-integration.md#refuse-unknown-host-names).
- The query string is ignored.
- A URI with dot segments (`.` or `..`), a backslash, a raw `#`, encoded `/`, `\`, `.` or NUL, or invalid escapes is never bypassed, so tricks like `/webhook/..%2fadmin` cannot reach other paths.
- Literal/encoded semicolons and encoded percent signs in filenames (for example WebDAV `/files/ops;C`, `/files/ops%3BC`, or `/files/Understanding%252bThe%252bManifest.psd1`) are accepted when **all rules matching the requested host apply to the whole host**. If any matching host rule is path-specific, semicolon and double-encoded paths still require authentication so differing backend decoding cannot sidestep that policy. The same goes for a URI that starts with `//`, because some backends read the part after it as a host name.
- When no single rule fits a request for one of these reasons, it needs a login and must meet the restrictions of **every** rule of that host. A URI that names another host than the proxy reports never matches a rule, and gets a 403 if the reported host has restrictions.
- Anonymous responses carry `X-RAuth-Anonymous: 1` and an empty `X-RAuth-User`. Backends must not treat an empty user as authenticated.

The host and URI come from `X-Forwarded-Host` and `X-Forwarded-Uri` on the auth subrequest. Caddy (`forward_auth`) and Traefik (`forwardAuth`) send these headers by default. With nginx, add `proxy_set_header X-Forwarded-Host $host;` and `proxy_set_header X-Forwarded-Uri $request_uri;` to the `/rauth-verify` location. Setups that only send `X-Original-URI` can set `AUTH_BYPASS_URI_HEADER=X-Original-URI` instead. If a request is missing either header, it is never bypassed.

> [!WARNING]
> These headers decide who skips authentication. Your proxy must overwrite them (Caddy: keep the `X-Forwarded-Host` line of [the example](proxy-integration.md#caddy); Traefik: keep `trustForwardHeader` off), and RAuth must only be reachable through the proxy. Set `TRUSTED_PROXIES`: once it is set, RAuth honours the bypass headers only from those peers. Without it, they are honoured only from private or loopback addresses.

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

RAuth supports **428 feed slots**, including built-in feeds. Downloads can
reach **255 MiB** after decompression. All enabled feeds share a limit of
**6,076,974 prefixes**. A single feed can use the entire allowance. RAuth
counts identical prefixes once within each list. The limit leaves room for
full-length IPv6 prefixes, GeoIP and rules in the signed cluster bundle.

Large lists need extra memory during refresh and policy changes. Allow for
both the old and new indexes while a replacement loads. A refresh allows
two minutes for the download and five minutes overall. For very large
feeds, use scheduled refreshes or the controller directly. A proxy or
worker relaying a manual refresh can time out sooner.

Upgrade all cluster nodes before exceeding the previous limits of 32 feeds,
10 MiB or 500,000 prefixes per feed and 2 million active prefixes in total. Older workers
reject policies above those limits.

Only public HTTPS destinations are accepted, including after DNS resolution and redirects.
Private sources need a separately reviewed narrow egress policy; they are
not enabled by a generic private-address override.


## Live request feed

The administration console's **Live Feed** streams forward-auth decisions instantly over server-sent events. It shows the protected URL, original source IP, country, and labeled action colors for authenticated access, anonymous bypass, login required, blocked, rate limited, and errors. Search, action filters, pause/resume, reconnect state, and a mobile card layout are built in.

The latest 1,000 decisions are retained in memory per instance; the browser displays up to 300. Reconnects resume from an event cursor and report expired history or restarts. The feed is operational telemetry, not a durable replacement for the audit log. It sees requests reaching `/rauthvalidate`; nginx redirects or IP denials occurring before forward-auth are outside this feed.

The stream requires a current administrator session, rechecks session/account/admin status every five seconds, and closes on revocation or demotion. Per-admin/global stream limits and write deadlines prevent slow viewers from holding up authentication. URL userinfo, query strings, fragments, cookies, tokens and request bodies are not captured.

By default, source IP/country use RAuth's configured client-IP extraction. If the proxy can provide a more accurate address without changing authentication behavior, set `REQUEST_FEED_IP_HEADER` to a dedicated header such as `X-RAuth-Observed-IP`. **Every trusted proxy must overwrite that header**; never forward a client-supplied value. For Cloudflare, accept `CF-Connecting-IP` only from verified Cloudflare socket peers. This optional header affects only feed metadata, never auth, geo-fencing or session binding.
