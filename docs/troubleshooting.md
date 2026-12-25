# Troubleshooting FAQ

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
A: Ensure your Nginx configuration passes `proxy_set_header X-Real-IP $remote_addr;` and `proxy_set_header X-Forwarded-For $remote_addr;` to RAuth. Set `TRUSTED_PROXIES` to your proxy's exact IP so RAuth honours these headers only from it. Without `TRUSTED_PROXIES`, RAuth falls back to legacy **Smart IP Detection**, which trusts these headers from any private IP range (like a Docker network). If a CDN or another proxy sits in front of nginx, `$remote_addr` is that proxy until you [set up realip](proxy-integration.md#real-client-ip-cloudflare--direct-access).

### Infrastructure & networking
**Q: RAuth stops with "Invalid SERVER_SECRET ... is a documented placeholder value", or logs that everyone can read it. What now?**  
A: This project once published the secret in your `.env`, as an example or in an old `docker-compose.yml`, so anyone can read what it encrypts. Set `SERVER_SECRET` to the output of `openssl rand -hex 32` and start RAuth again. Everyone has to sign in again. Passkeys keep working, but authenticator apps and recovery codes do not: use **Reset 2FA** for each user who has them, and the [database commands](#recovery-metrics--local-testing) for the root administrator. Both also remove the passkeys of the account, so add those again afterwards. In a cluster the secret is in `cookie_secret_file`, and PostgreSQL refuses any other one until you [run the cutover again](../deploy/ha/AUTHSTATE.md#run-the-cutover-again).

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
