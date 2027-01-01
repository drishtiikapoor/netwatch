# NetWatch

NetWatch watches my network and my server, and messages me on Discord when something breaks.

It runs on one AWS EC2 server. Prometheus checks targets every 15 seconds, Grafana shows the results, and Alertmanager sends the alerts. In front of Grafana sits a login app I wrote in FastAPI, with passwords, 2FA codes and "Log in with GitHub". Every push to `main` is tested and deployed automatically.

![Server dashboard in Grafana](docs/screenshots/dashboard.png)

## What it checks

| Check | Targets | How |
|---|---|---|
| Ping | 8.8.8.8, 1.1.1.1, google.com, github.com | blackbox exporter, ICMP |
| Websites | google.com, github.com, cloudflare.com | blackbox exporter, HTTP status, response time and SSL expiry |
| Ports | github.com:22, google.com:443, 1.1.1.1:53, my own SSH port | blackbox exporter, TCP connect |
| The server itself | CPU, memory, disk, network | node exporter |

Ping alone isn't enough. A server can answer ping while its website is down, so I check the layers separately: ICMP, then TCP, then HTTP.

## Alerts

| Alert | Fires when |
|---|---|
| CheckFailing | any ping, HTTP or TCP check fails for 1 minute |
| ExporterDown | Prometheus can't reach one of its exporters for 1 minute |
| SSLExpiringSoon | a certificate expires in under 14 days |

Alerts go to a Discord channel, red when they fire and green when they resolve. The webhook URL only lives on the server and is never committed.

![Discord alert firing and resolving](docs/screenshots/discord-alerts.png)

## How it fits together

```mermaid
flowchart LR
    user([Me in a browser]) -->|HTTPS 443| caddy

    subgraph ec2 [EC2 server, Docker Compose]
        caddy[Caddy<br/>HTTPS + login gate]
        app[Login app<br/>FastAPI]
        db[(PostgreSQL)]
        grafana[Grafana]
        prom[Prometheus]
        bb[Blackbox exporter]
        node[Node exporter]
        am[Alertmanager]

        caddy -->|/account/*| app
        caddy -->|"logged in? (forward_auth)"| app
        caddy -->|everything else| grafana
        app --> db
        grafana --> prom
        prom --> bb
        prom --> node
        prom --> am
    end

    bb -->|ping, HTTP, TCP| internet([Targets on the internet])
    am -->|webhook| discord([Discord])
```

Only Caddy is open to the internet (ports 80 and 443). Everything else listens on `127.0.0.1` or the Docker network. I reach Prometheus and Alertmanager through an SSH tunnel.

## The login gate

Grafana's own login is just a password on the open internet, so I put my own login in front of it.

1. Caddy asks the login app `/verify` about every request for Grafana.
2. No valid session: the visitor is sent to the login page.
3. Valid session: Caddy passes the username to Grafana in a header, and Grafana logs them in through its auth proxy. No second login.

What the login app does:

- **Passwords** are hashed with argon2. The database never sees the real password.
- **Sessions** are random tokens stored in PostgreSQL. They're sent as `HttpOnly`, `Secure`, `SameSite=Lax` cookies and expire after 8 hours. Logout deletes the session on the server.
- **2FA** is TOTP (Google or Microsoft Authenticator). Setup shows a QR code, and 2FA only switches on after a correct code, so a bad scan can't lock you out.
- **Log in with GitHub** is OAuth. A random `state` cookie checks that the login was started on this site, and the client secret only lives on the server.
- **Rate limiting**: 5 wrong passwords or codes in 15 minutes locks that username for 15 minutes.
- **Sign up is closed** in production (`ALLOW_SIGNUP` is off), because anyone with an account can see Grafana.
- **SQL**: every query is parameterised, so typed text can never change a query.

## CI/CD

Every push runs three jobs in GitHub Actions:

1. **lint**: yamllint, `promtool check config`, `amtool check-config`, `caddy validate` and `docker compose config`
2. **smoke-test**: starts the whole stack, waits for every service, checks every exporter is `up`, checks Grafana loaded the dashboards, then runs the pytest tests against the login app (hashing, sessions, cookie flags, rate limiting, 2FA, the login gate)
3. **deploy** (only on `main`, only if the first two pass): GitHub gets short-lived AWS credentials through OIDC, so no AWS keys are stored anywhere. It then uses SSM Run Command to run `git pull` and `deploy.sh` on the server. SSH stays closed to everyone but me.

The IAM role for the deploy can only send commands to this one instance.

![Green pipeline](docs/screenshots/pipeline.png)

## Server security

- SSH: keys only, no password login, no root login, port 22 open to my IP only (AWS security group)
- ufw firewall: deny incoming except SSH, 80, 443, and node exporter from the Docker network
- fail2ban: bans an IP for an hour after 5 failed SSH logins
- HTTPS certificate from Let's Encrypt, renewed by Caddy automatically

Docker publishes container ports by writing its own iptables rules, and those skip ufw. So ufw alone doesn't protect a published port. That's why every internal service is bound to `127.0.0.1` and the security group is the real outer fence.

## Problems I hit

**Node exporter only saw its own container.** The network graphs showed one interface instead of the server's real ones, because the exporter ran inside its own container network. I moved it to `network_mode: host` with `pid: host` and mounted `/` read-only, so it measures the server itself. Prometheus reaches it through `host.docker.internal`.

**The deploy was "not authorized".** The trust policy, the identity provider and the repo name all looked right. CloudTrail showed the real reason: GitHub's OIDC token now puts the account and repo IDs in the subject (`repo:owner@id/repo@id:ref:...`), and my trust policy expected the old format. I updated the condition to the new subject.

**The first deploy couldn't find its own script.** The server was told to run `deploy.sh`, but that file only arrived with the same `git pull` that the script was supposed to run. The deploy command now pulls first, then runs the script.

## Run it yourself

You need a Linux server with Docker and a domain name pointing at it (a free DuckDNS name works).

```bash
git clone https://github.com/drishtiikapoor/netwatch.git
cd netwatch
cp .env.example .env                       # then fill in real values
echo "https://discord.com/api/webhooks/..." > alertmanager/discord_webhook
docker compose up -d --build
```

`.env.example` has `ALLOW_SIGNUP=true` so you can create your first account at `https://your-domain/account/docs`. Turn on 2FA, then remove that line and run `docker compose up -d` again to close sign-up.

For "Log in with GitHub", register an OAuth app with the callback `https://your-domain/account/auth/github/callback` and add its ID and secret to `.env`, together with `PUBLIC_URL=https://your-domain/account` and `ROOT_PATH=/account`.

## What's in the repo

| Path | What |
|---|---|
| `docker-compose.yml` | all eight services |
| `prometheus/` | scrape targets and alert rules |
| `blackbox/` | ping, HTTP and TCP check settings |
| `alertmanager/` | Discord routing |
| `grafana/` | data source and dashboards, loaded as code |
| `caddy/Caddyfile` | HTTPS and the login gate |
| `app/` | the FastAPI login app |
| `tests/` | pytest tests for the login app |
| `.github/workflows/ci.yml` | lint, smoke test and deploy |
| `deploy.sh` | what the server runs on every deploy |

## Cost

A t3.small and its public IPv4 address come to about US$19 a month. I stop the instance when I'm not using it, and a $10 AWS budget alert warns me before it gets expensive.

## Built with

AWS (EC2, IAM, OIDC, SSM, CloudTrail), Docker Compose, Prometheus, Grafana, Alertmanager, blackbox and node exporters, Caddy, FastAPI, PostgreSQL, GitHub Actions and pytest.
