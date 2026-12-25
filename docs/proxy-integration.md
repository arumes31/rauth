# Proxy integration

## Proxy integration

> [!IMPORTANT]
> Your proxy must replace two groups of headers on every request, whatever the client sent: the client address (`X-Real-IP`, `X-Forwarded-For`) on its way to RAuth, and the identity headers (`X-RAuth-User`, `X-RAuth-Groups`, `X-RAuth-Admin`, `X-RAuth-Anonymous`) on their way to your app. The examples below do both. Compare an existing setup with them: updating RAuth does not change your proxy configuration.

### Refuse unknown host names

RAuth finds the rules of an app by the host name your proxy reports. If the proxy serves the app under other names too, those rules do not apply there, and a public wildcard rule that covers such a name opens the app without a login. So give each app its own host name and refuse all others.

- **nginx** answers unknown names from its first `server` block, unless another block is the default. Add this one:

  ```nginx
  server {
      listen 80 default_server;
      listen 443 ssl default_server;   # only if nginx serves HTTPS
      server_name _;
      ssl_reject_handshake on;         # only if nginx serves HTTPS
      return 444;                      # close the connection without an answer
  }
  ```

- **Caddy and Traefik** serve no app under unknown names, as long as you do not protect one in a catch-all site or router.
- **An app on a wildcard name** needs its rules on the same wildcard, for example `*.app.example.com`.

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
    proxy_set_header X-Forwarded-For $remote_addr;
    # Needed for access rules. Keep $host: with $http_host a request can name
    # another site here than the one nginx serves
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Uri $request_uri;
    # Needed for WAF method rules (see docs/waf.md)
    proxy_set_header X-Forwarded-Method $request_method;
}

# 2. Protect your application
location / {
    auth_request /rauth-verify;
    
    # Propagate user identity to your backend
    auth_request_set $user $upstream_http_x_rauth_user;
    proxy_set_header X-User $user;

    # Never pass client-supplied identity headers through to your backend
    proxy_set_header X-RAuth-User "";
    proxy_set_header X-RAuth-Groups "";
    proxy_set_header X-RAuth-Admin "";
    proxy_set_header X-RAuth-Anonymous "";
    proxy_set_header X-RAuth-Challenge "";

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

Then set **`TRUSTED_PROXIES`** to nginx's exact address (e.g. `TRUSTED_PROXIES=172.18.0.10`; a whole Docker network CIDR would trust every container on it) and **`TRUST_X_REAL_IP=true`** on the RAuth container. This is safe because nginx overwrites `X-Real-IP` with `$remote_addr`, which a client cannot spoof through the proxy, and with `TRUSTED_PROXIES` set RAuth ignores forwarding headers from any other peer. The full annotated config is in [`nginx-proxy-example.conf`](../nginx-proxy-example.conf).

> [!WARNING]
> Your proxy **must overwrite** `X-Real-IP` (nginx: `proxy_set_header X-Real-IP $remote_addr;`, Caddy: `header_up X-Real-IP {client_ip}`). Without that line, Caddy and many Traefik/HAProxy setups pass a client-supplied `X-Real-IP` through unchanged; with those, leave `TRUST_X_REAL_IP` off and set `TRUSTED_PROXIES`: RAuth then ignores `X-Real-IP` and uses `X-Forwarded-For`, walked right-to-left and skipping `TRUSTED_PROXIES`. Without `TRUSTED_PROXIES` (legacy mode), an enabled `TRUST_*` flag is honoured from **every** peer.

### Caddy

Caddy's built-in `forward_auth` directive calls RAuth directly. Use Caddy 2.11.4 or newer: older versions can pass a client's own copy of an `X-RAuth-*` header to your app ([CVE-2026-30851](https://github.com/advisories/GHSA-7r4p-vjf4-gxv4), [CVE-2026-52845](https://github.com/advisories/GHSA-f59h-q822-g45g)).

```caddy
# RAuth itself: a plain reverse proxy, without forward_auth
auth.example.com {
    reverse_proxy http://rauth-auth-service:8080 {
        header_up X-Real-IP {client_ip}
    }
}

# Protect app.example.com using RAuth
app.example.com {
    # 1. Forward validation request to RAuth's endpoint
    forward_auth http://rauth-auth-service:8080 {
        uri /rauthvalidate
        # Must be inside this block: a request_header line runs after forward_auth
        header_up X-Real-IP {client_ip}
        # Access rules use this name. Keep the line although Caddy logs that it is unnecessary:
        # with trusted_proxies, Caddy would otherwise pass on a client's own value
        header_up X-Forwarded-Host {hostport}
        copy_headers X-RAuth-User X-RAuth-Groups X-RAuth-Admin X-RAuth-Anonymous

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

`{client_ip}` is the address that connects to Caddy. If a CDN or another proxy sits in front of Caddy, name it in the global options and set `TRUST_X_REAL_IP=true` for RAuth. That proxy must append its client's address to `X-Forwarded-For` or replace the header. Keep the strict line, and `X-Forwarded-Host` in the example above: without them, a client can choose its own address, or the host name RAuth checks.

```caddy
{
    servers {
        trusted_proxies static 203.0.113.10   # only addresses of the proxy in front
        trusted_proxies_strict
    }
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
      - "traefik.http.middlewares.rauth-auth.forwardauth.authResponseHeaders=X-RAuth-User,X-RAuth-Groups,X-RAuth-Admin,X-RAuth-Anonymous"

  # 2. Reference the middleware to protect your application
  your-app:
    image: your-app-image:latest
    labels:
      - "traefik.http.routers.your-app.rule=Host(`app.example.com`)"
      - "traefik.http.routers.your-app.middlewares=rauth-auth"
```

> [!NOTE]
> `/rauthvalidate` answers an unauthenticated request with a bare `401` and no redirect, and Traefik's `ForwardAuth` passes that response to the visitor unchanged. With Traefik alone, visitors without a session see a 401 instead of the login page; they need to sign in at `https://auth.example.com/rauthlogin` first. nginx (`error_page 401`) and Caddy (`handle_response`) can turn the 401 into a redirect, as shown above.

> [!NOTE]
> Traefik ignores a container until its [health check](monitoring.md) passes. Protected apps therefore answer `404` for about 5 seconds after RAuth starts (30 seconds on Docker before version 25) and while it is unhealthy. `--providers.docker.allowEmptyServices=true` keeps the middleware loaded during that time.

> [!WARNING]
> Traefik passes a client's own `X_RAuth_User` or `X_RAuth_Admin` header, written with underscores, on to your app. An app behind CGI, WSGI or PHP can take it for the real one. If such an app trusts these headers, drop the underscore forms in its web server; nginx and Caddy already do.

> [!WARNING]
> Leave `trustForwardHeader` off (the default). With it enabled, Traefik passes client-supplied `X-Forwarded-*` headers to RAuth, so a client could pick its own `X-Forwarded-Host` / `X-Forwarded-Uri` and match a [bypass rule](public-access.md#public-access-and-bypass-rules). Real client IPs belong in the entrypoint's `forwardedHeaders.trustedIPs` instead.

### Multiple domains

RAuth can protect multiple apps across different subdomains using a single deployment. Set your `COOKIE_DOMAIN` to the root domain (e.g., `example.com`) to share session state between `app1.example.com` and `app2.example.com`.
