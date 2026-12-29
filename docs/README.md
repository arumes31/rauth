# RAuth documentation

| Guide | What's in it |
|:---|:---|
| [Deployment](deployment.md) | Prerequisites, GeoIP key, configuration, deployment modes, first sign-in, clustered mode |
| [Proxy integration](proxy-integration.md) | nginx, Caddy, Traefik, Cloudflare client IPs, multiple domains |
| [Public access and the live feed](public-access.md) | Bypass rules, Tailscale hosts, country policies, IP feeds, the live request feed |
| [Configuration](configuration.md) | Every environment variable with its default |
| [Architecture](architecture.md) | Request flow and technology stack |
| [Security design](security.md) | Sessions, auth generations, encryption, CSP |
| [Monitoring](monitoring.md) | Prometheus metrics and health checks |
| [Screenshots](screenshots.md) | The login page, console and profile |
| [Sign-in background](background.md) | The animated login background: presets, options, adding one |
| [Development](development.md) | Project structure, workflow, coding standards, tests |
| [Troubleshooting](troubleshooting.md) | Cookies, passkeys, GeoIP, networking, recovery |

HA cluster runbooks live in [`deploy/ha`](../deploy/ha).
