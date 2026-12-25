# Monitoring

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

`/metrics` and the detailed `/health` are restricted by `METRICS_ALLOWED_IPS`, by default to localhost, private subnets (`10.0.0.0/8`, etc.) and the Tailscale ranges (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`).

The image's Docker health check requests `/health` every 30 seconds. `docker ps` shows `unhealthy` after three failures in a row, for example while PostgreSQL or Redis is down (`503`). It follows `LISTEN_ADDR`, or `public_listen` on a cluster node.
