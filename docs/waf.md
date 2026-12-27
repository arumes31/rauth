# WAF

RAuth includes a basic web application firewall. It runs inside the forward-auth check, so it sees every request to a gated host before sign-in. It checks the request line and headers, never the body: the proxy does not send the body to RAuth.

## What a rule can check

Every filled condition must match; the values inside one condition are alternatives.

| Condition | Matches when |
|---|---|
| Path prefixes | The decoded, cleaned path starts with a prefix. `/.env` covers `/.env`, `/.env.bak` and `/.env/x`, not `/.environment`. |
| Extensions | The path ends with one of the extensions (`.php`). |
| URL contains | The raw URL, or its once or twice percent-decoded form, contains a value. |
| Methods | The method is listed. Needs `X-Forwarded-Method` from the proxy; without it the condition never matches. |
| User-Agent contains / missing | The User-Agent contains a value, or is empty. |
| Header missing | Any listed request header is absent. |
| Host is an IP | The Host header is a bare IP address. |

A rule runs in **log** mode (it only records `would_deny_waf_<rule>` in the live feed and the `rauth_waf_decisions_total` metric) or **enforce** mode. Enforced rules either **challenge** or **deny** (403). The first enforced match decides.

## Templates

These ship disabled and challenge once enabled: scanner trap paths (`.env`, `.git`, `wp-admin` …), script extensions, traversal and injection markers in the URL, unusual methods, scanner User-Agents, a missing User-Agent, a browser User-Agent without `Accept-Language`, and an IP address as Host. Templates can be disabled but not deleted; custom rules can be added in the admin console under **WAF**.

## Challenge

A challenged request gets `401` with `X-RAuth-Challenge: 1`. The proxy's normal login redirect sends the browser to the login page or `/_rauth/start`, which forward a challenged client to `/_rauth/challenge` first. The page solves a short proof of work in the browser and returns to the page the visitor asked for. A pass is stored per client network (IPv4 address or IPv6 /64) in the shared security counters, so it holds on every cluster node, for `WAF_CHALLENGE_PASS_MINUTES`.

**Search engines.** Crawlers cannot solve the challenge, so challenge and score rules skip Googlebot, Bingbot, Applebot and DuckDuckBot when the address is in the list the engine publishes. Deny rules still apply, but add no points. The lists come with the `fake-…` rules below; an engine whose list is not loaded is treated like any other client.

## Host settings

A host can turn single rules off (script extensions on a PHP app), turn the WAF off, or **fail closed**: deny instead of allow when the WAF itself fails.

## Guardrails

- **Kill switch:** the WAF on/off setting in the console, and `WAF_DISABLED=true` per node, which wins over the console.
- **Fail open by default:** if evaluation panics or the challenge counters are unavailable, the request continues to the normal sign-in checks (it still needs a session unless a public rule applies), unless the host fails closed.
- **Never acted on:** private and Tailscale networks, trusted proxies, Cloudflare edges, `AUTH_BYPASS_TAILSCALE_IPS` sources, and requests from a peer that is not a trusted proxy. A proxy or Cloudflare address as the client means IP resolution failed; acting on it would block everyone.
- **Not on RAuth's own pages:** the login and management host is not behind the auth check, and `/_rauth/` paths are skipped, so a rule cannot lock administrators out.
- **Latency:** `rauth_waf_eval_seconds` records each evaluation; one over 2 ms is logged and counted as `slow`.
- **Cluster:** the WAF policy travels in the signed worker policy (schema 3; schema 4 once a rule uses a feed; schema 5 with score settings). Changes stay locked until every node reports schema 5 support.

## IP reputation feeds

Built-in feed rules match the client address against public lists. Each list is an IP feed that RAuth downloads on the controller and ships to workers in the signed policy. A list is downloaded only while its rule is enabled (or while a Public Access rule also blocks with it), and a list that is not downloaded yet never matches. In the console, **List source** opens the page of the list's publisher.

| Rule | List | Default | Action |
|---|---|---|---|
| `feed-spamhaus-drop` | Spamhaus DROP (IPv4 and IPv6) | on | deny |
| `feed-firehol-l1` | FireHOL level 1 | on | deny |
| `feed-datacenter` | X4BNet datacenter and hosting ranges (IPv4, IPv6) | on | score only (+5 once per window) |
| `fake-googlebot`, `fake-bingbot`, `fake-applebot`, `fake-duckduckbot` | the engine's published crawler address list (JSON) | on | score only (+20): the User-Agent claims the crawler, the address is not in its list |
| `feed-feodo` | abuse.ch Feodo Tracker | off | deny |
| `feed-ipsum-3` | IPsum level 3 (on 3+ lists) | off | challenge |
| `feed-netapi` | [NetAPI compromised IPs](https://netapi.com/compromised-ips/) (CC BY 4.0): IPv4 addresses that attacked its sensors in the last 48 hours | off | challenge |
| `feed-vetter` | [Vetter attackers](https://vetter.sh/) (IPv4, last 7 days, refreshed hourly) | off | challenge |
| `feed-tor-exits` | Tor exit nodes | off | challenge |

When enabled, RAuth downloads the Vetter list directly from vetter.sh. See [Vetter’s terms](https://vetter.sh/terms.html) for permitted uses.

FireHOL level 1 includes private and bogon ranges; private, Tailscale and proxy addresses are exempt from the WAF anyway, and entries wider than /8 (IPv4) or /16 (IPv6) are dropped from preset lists. Switch any feed rule to log mode first to see what it would block. The IPsum, NetAPI, Vetter and Tor lists can include ordinary users, for example behind an infected home router. These rules default to a challenge. Pick **Deny (403)** as the action in the console to block their addresses outright. Datacenter and cloud ranges only add score points (R4): one hosting address alone is never challenged, but it reaches the challenge threshold sooner when it also trips other rules. A rule with the **score only** action adds points without blocking.

**Upgrades use the defaults shown above for new rules.** Vetter stays off until you enable it. Spamhaus DROP and FireHOL level 1 deny by default, and the datacenter and fake-crawler rules score. Switch them off or to log mode in the WAF section if you do not want that. The pattern templates above still arrive disabled.

The default policy, with the default-on feeds, is stored once every cluster node supports policy schema 5, so workers enforce the same feeds as the controller.

## Threat score and bans

Each client network (IPv4 address or IPv6 /64) earns points on the node that sees it: 5 for an enforced challenge rule (not again once it solved the challenge), 10 for a deny rule, 5 once per window for a datacenter network, 20 for a fake search-engine crawler, 30 for a trap link. The score halves every 10 minutes.

- At **10** points (configurable) every request from that network is challenged.
- At **30** points the network is banned on every node: 1 hour, then 24 hours, then 7 days for repeat bans within 7 days. Bans are shared through the security counters; a counter outage skips the ban check (fail open).
- The WAF section lists bans this node issued and has an unban form that works for any node's ban. Other nodes notice an unban within 15 seconds.
- A challenge rule scores once per rule per window, so API clients and pages that cannot solve the challenge are challenged but not banned. Deny rules score every hit: one scanner behind a shared NAT or IPv6 /64 can get the whole network banned.
- Scoring is on by default for new installs (no WAF policy saved yet). A WAF policy stored before scoring existed keeps scoring off until you save the score settings once. Switch it off in the WAF section if you only want rule actions.
- Score settings ship as policy schema 5; WAF changes stay locked until every node supports it. A WAF policy saved before scoring existed keeps scoring off until you save the score settings once.

Rules are checked in order: a deny rule always wins, even after a challenge rule matched, and score-only rules after a challenge still add their points. When the security counters are unavailable, a solved challenge answers 503 instead of passing the client through.

## Trap link and tarpit

The login page carries a link hidden from people and assistive technology, and `/robots.txt` disallows `/_rauth/`. A client that still requests `/_rauth/t/…` earns 30 points (a ban at the default threshold) and is held for 20 seconds with a slow trickle. At most 32 tarpits run per node and 2 per client network; beyond that the trap answers 404 at once. Private, Tailscale, proxy and Cloudflare addresses are never scored. Security scanners and spiders (ZAP, Burp, katana) follow hidden links: run them from a private or Tailscale address, or unban your address afterwards.

## Proxy and upgrade notes

- **SSO app hosts.** If an app host forwards only exact RAuth routes, add `/_rauth/challenge`, `/_rauth/challenge.js` and `/_rauth/pow-worker.js` next to `/_rauth/start`, `/_rauth/authorize`, `/_rauth/callback` and `/_rauth/logout`. The WAF skips exactly these routes (case-sensitive) and nothing else under `/_rauth/`.
- **Challenge needs a login redirect on 401.** nginx/NPM `auth_request` with `error_page 401` works. A proxy that passes the 401 straight to the browser (for example Traefik ForwardAuth without an error middleware) shows the 401 instead of the challenge; use the deny action there.
- **Cluster.** Saving WAF settings is locked until every node runs a release that understands policy schema 5. Once an enabled WAF is published, a worker on an older release rejects the bundle: switch the WAF off in the console (it is then not published and the bundle drops back to the lower schema) before rolling a worker back. The controller's policy source role needs `SELECT` on `waf_settings` where grants are given table by table:

  ```sql
  GRANT SELECT ON waf_settings TO <policy source role>;
  ```
- A pass lasts `WAF_CHALLENGE_PASS_MINUTES` from the first solve; solving again while a pass is active does not extend it.
