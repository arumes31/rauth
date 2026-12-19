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

A challenged request gets `401` with `X-RAuth-Challenge: 1`. The proxy's normal login redirect sends the browser to the login page or `/_rauth/start`, which forward a challenged client to `/_rauth/challenge` first. The page solves a short proof of work in the browser and returns. A pass is stored per client network (IPv4 address or IPv6 /64) in the shared security counters, so it holds on every cluster node, for `WAF_CHALLENGE_PASS_MINUTES`.

## Host settings

A host can turn single rules off (script extensions on a PHP app), turn the WAF off, or **fail closed**: deny instead of allow when the WAF itself fails.

## Guardrails

- **Kill switch:** the WAF on/off setting in the console, and `WAF_DISABLED=true` per node, which wins over the console.
- **Fail open by default:** if evaluation panics or the challenge counters are unavailable, the request continues to the normal sign-in checks (it still needs a session unless a public rule applies), unless the host fails closed.
- **Never acted on:** private and Tailscale networks, trusted proxies, Cloudflare edges, `AUTH_BYPASS_TAILSCALE_IPS` sources, and requests from a peer that is not a trusted proxy. A proxy or Cloudflare address as the client means IP resolution failed; acting on it would block everyone.
- **Not on RAuth's own pages:** the login and management host is not behind the auth check, and `/_rauth/` paths are skipped, so a rule cannot lock administrators out.
- **Latency:** `rauth_waf_eval_seconds` records each evaluation; one over 2 ms is logged and counted as `slow`.
- **Cluster:** the WAF policy travels in the signed worker policy as schema 3. Changes stay locked until every node reports schema 3 support.
