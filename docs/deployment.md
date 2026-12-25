# Deployment guide

## Deployment guide

### Prerequisites
- **Docker** and **Docker Compose** installed on your host system.
- A registered domain name (e.g. `example.com`) with DNS records pointing to your reverse proxy.
- An SSL Certificate (WebAuthn / Passkeys require a secure context).

### Step 1: Get a free Geo-IP license (optional)
With the MaxMind GeoLite2 databases RAuth knows the country of a visitor. Without them it runs, but `ALLOWED_COUNTRIES` then refuses every public address.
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
   # Paste the output of: openssl rand -hex 32
   SERVER_SECRET=

   # Domain & Cookie configurations
   COOKIE_DOMAIN=example.com
   ALLOWED_HOSTS=auth.example.com,app.example.com
   PUBLIC_URL=https://auth.example.com

   # Exact, fixed address of your reverse proxy as RAuth sees it (see step 3)
   TRUSTED_PROXIES=

   # Geo-IP credentials from step 1, or empty
   MAXMIND_ACCOUNT_ID=
   MAXMIND_LICENSE_KEY=

   # First administrator. The password needs 8 or more characters with upper case,
   # lower case, a number and a symbol; a weaker one creates no account
   INITIAL_USER=admin
   INITIAL_PASSWORD=
   INITIAL_EMAIL=admin@example.com
   # Leave empty to enrol TOTP on first sign-in (example.env ships a placeholder)
   INITIAL_2FA_SECRET=

   # Two new passwords for the datastores (required by the compose files)
   REDIS_PASSWORD=
   POSTGRES_PASSWORD=
   ```

### Step 3: Configure reverse proxy trust
Set `TRUSTED_PROXIES` to the exact IP of your reverse proxy (a network CIDR would trust every host in it). RAuth then only honours forwarding headers from those peers (`X-Forwarded-For` always, `X-Real-IP`/`CF-Connecting-IP` only with their flag below), so another container or a LAN client cannot pick its own IP to dodge rate limits or the country allowlist. Without it, RAuth falls back to legacy **Smart IP Detection** (any private-network peer is trusted) and logs a warning at startup. Then choose which header to trust:
- `TRUST_X_FORWARDED_FOR=true`: If your proxy sends the standard `X-Forwarded-For` header.
- `TRUST_X_REAL_IP=true`: If your proxy sends a single IP in `X-Real-IP`.
- `TRUST_CLOUDFLARE_IP=true`: If you are using Cloudflare.

The address must be right and stay the same. With a wrong one, RAuth takes your proxy for the visitor: the WAF and public access rules stop working, all visitors share one rate limit, and `ALLOWED_COUNTRIES` refuses every sign-in.

- **Proxy on the Docker host:** RAuth sees the gateway of its network. Look it up after the first `up -d`, set it in `.env` and run `up -d` again. `docker compose down` can change it.

  ```bash
  docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' rauth_auth-network
  ```

- **Proxy in a container:** Docker hands out addresses in start order, so a reboot can change them. Give the network a subnet and the proxy a fixed address in it, here `172.30.0.10`. Stop an existing stack with `docker compose down` first; your data stays.

  ```yaml
  # docker-compose.ghcr.yml
  networks:
    auth-network:
      driver: bridge
      ipam:
        config:
          - subnet: 172.30.0.0/24
            ip_range: 172.30.0.128/25   # for containers without a fixed address
  ```

  ```yaml
  # Compose file of the proxy
  services:
    proxy:
      networks:
        rauth_auth-network:
          ipv4_address: 172.30.0.10
  networks:
    rauth_auth-network:
      external: true
  ```

### Step 4: Choose a deployment mode and launch

#### Option A: Prebuilt image (recommended)
[`docker-compose.ghcr.yml`](../docker-compose.ghcr.yml) runs the multi-architecture image from the GitHub Container Registry, with Redis and PostgreSQL alongside it. Nothing is compiled locally.

```bash
docker compose -f docker-compose.ghcr.yml up -d
```

The application container runs read-only, with all capabilities dropped and `no-new-privileges`. The image is published as `ghcr.io/arumes31/rauth-auth:latest`; `:edge` is always the newest `main` build, and `:stable` is promoted by hand (no build has been yet). To check before the start that this repository's workflow built the image, pull it and verify its digest. `up` then starts the same image. Images built before 25 December 2026 fail this check, because they were not signed yet:

```bash
docker compose -f docker-compose.ghcr.yml pull
gh attestation verify "oci://$(docker image inspect -f '{{index .RepoDigests 0}}' ghcr.io/arumes31/rauth-auth:latest)" --repo arumes31/rauth
```

The application image runs as UID/GID `10001`. On Linux hosts, make sure the
`geoip-data` directory is writable by that identity before starting the stack
(for example, `mkdir -p geoip-data && sudo chown -R 10001:10001 geoip-data`).

#### Option B: Build from source
If you are modifying the codebase, use [`docker-compose.yml`](../docker-compose.yml), which builds the image locally. It inherits every service setting from `docker-compose.ghcr.yml`, so change services there; a change to the top-level `networks` block must be made in both files:

```bash
docker compose up -d --build
```

Either way, on first start RAuth downloads the Geo-IP database, connects to Redis and PostgreSQL, and seeds your initial admin user.

> **Upgrading from a Redis-only release:** add the `rauth-auth-postgres` service and `POSTGRES_PASSWORD`, keep Redis and its volume, run `rauth-feed-bootstrap` against the new PostgreSQL configuration (see [Country policies and IP feeds](public-access.md#country-policies-and-ip-feeds)), then start the new image. On its first start RAuth copies accounts, passkeys, recovery codes, auth generations, bypass rules and the audit log from Redis DB 0/3 into PostgreSQL, once, in one transaction. Redis is left untouched, so rolling back to the previous image keeps working (changes made after the upgrade are not copied back). The import is skipped when PostgreSQL already holds a user, so first check in the admin console that your accounts and audit log are there. Once they are and you no longer need the rollback, delete the old copy: Redis DB 0 and DB 3 still hold password hashes, TOTP secrets (in plain text if they predate at-rest encryption), emails and the old audit log, and neither `AUDIT_RETENTION_DAYS` nor deleting a user reaches them.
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
- **Nginx**: See the [nginx](proxy-integration.md#nginx) section to set up the `auth_request` subrequest logic.
- **Caddy**: See the [Caddy](proxy-integration.md#caddy) section to configure Caddy's built-in `forward_auth` block.
- **Traefik**: See the [Traefik](proxy-integration.md#traefik) section to enable the `ForwardAuth` middleware layer.

### Backup and restore
PostgreSQL holds everything that must survive: accounts, passkeys, recovery codes, bypass rules and the audit log. Dump it while RAuth is running (a copy of `postgres-data/` from a running server may be unusable). These commands are for the bundled database; with `DATABASE_URL`, use `pg_dump` and `pg_restore` with your own server:

```bash
(umask 077; docker exec rauth-auth-postgres sh -c 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' > rauth.dump.new) && mv rauth.dump.new rauth.dump
```

Keep `SERVER_SECRET` as well, but not next to the dump: the TOTP secrets in it are encrypted with that value and cannot be read without it.

With `AUTH_STATE_MODE=postgres`, as in a cluster, the dump also contains the sessions, so after a restore [run the cutover again](../deploy/ha/AUTHSTATE.md#run-the-cutover-again) before you start RAuth.

To restore the single instance of this guide, start the stack with the same `SERVER_SECRET`, then replace its data. This deletes the current database, so dump that first if you may still need it:

```bash
(
  set -e   # stop at the first error and leave RAuth off
  docker stop rauth-auth-service
  # Sign everyone out: sessions revoked after the backup would otherwise be valid again
  pw="$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' rauth-auth-service | sed -n 's/^REDIS_PASSWORD=//p')"
  for db in 1 2 4; do docker exec -e REDISCLI_AUTH="$pw" rauth-auth-redis redis-cli -e -n $db FLUSHDB; done
  docker exec -i rauth-auth-postgres sh -c 'dropdb -f -U "$POSTGRES_USER" "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB" && pg_restore --single-transaction --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < rauth.dump
  docker start rauth-auth-service
)
```

This also deletes open invitations, lockouts and WAF bans. Accounts, passkeys and trusted devices that were removed after the backup are back, so remove them again.

### Clustered mode (in progress)
An opt-in multi-node mode is being built. It is not ready for production; the design notes and current status of each piece are in [`deploy/ha/`](../deploy/ha/). Without `CLUSTER_CONFIG_FILE`, RAuth runs as the single instance described above.
