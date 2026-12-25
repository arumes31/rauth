# Security design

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
10. **Background Hardening**: Automatic Geo-IP database updates (every 72 hours) and session cleanup tasks.
11. **Generation-Based Revocation**: Every session and pending login is stamped with a per-user auth generation. Password changes, 2FA resets and account deletion bump it, so revocation also catches sessions minted concurrently, sessions missing from the session index, and half-finished logins started with an old password.
12. **Cross-Origin Protection**: State-changing requests are checked with Go's `http.CrossOriginProtection` (Sec-Fetch-Site / Origin) before the CSRF token, so sibling subdomains that share the session cookie cannot forge admin actions. The token cookie uses the `__Host-` prefix.
13. **Source-Scoped Lockout**: Failed-password lockouts apply per account *and* client network (IPv6 aggregated to /64), so an anonymous client cannot lock a named account — including the root admin — out for everyone else.
14. **Connection Limits**: Read, write and idle timeouts on the HTTP server stop slow clients from exhausting the forward-auth gate.

To report a vulnerability, see [SECURITY.md](../.github/SECURITY.md).

## Passkeys and browser support

Passkeys use discoverable credentials, so a hardware key can sign in without typing a username. They work in Chrome 67+, Edge 79+, Firefox 60+ and Safari 13+. Hardware keys (YubiKey) work on every platform; platform authenticators (Touch ID, Windows Hello) need OS support.

The admin console has a command palette (<kbd>Ctrl</kbd>+<kbd>K</kbd>) for jumping between pages and users.
