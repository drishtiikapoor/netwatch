# NetWatch

A monitoring dashboard running on AWS. It watches servers, websites and network ports, shows everything in Grafana, and sends an alert when something breaks.

**Status:** in progress (started December 2026)

## Planned stack

- **AWS EC2** (Ubuntu) as the server
- **Docker Compose** to run the services
- **Prometheus + Grafana** for metrics and dashboards
- **Blackbox exporter** for ping, HTTP, SSL and port checks
- **Alertmanager** for alerts sent to Discord
- **Caddy** for automatic HTTPS
- **GitHub Actions** to check configs and deploy on every push
- **FastAPI + PostgreSQL** login app with two-factor sign-in (TOTP) in front of Grafana
