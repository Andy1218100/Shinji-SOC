# Shinji SOC

**Self-hosted monitoring and security operations center (SOC) for your own servers, with a local AI.**

[Español](README.md) · [Installation (Spanish)](docs/INSTALACION.md) · [Agent guide (Spanish)](docs/AGENTE.md) · [WAF (Spanish)](docs/WAF.md) · [MCP with Claude (Spanish)](docs/MCP.md) · [MFA guide (Spanish)](docs/MFA.md) · [Technical reference (Spanish)](docs/REFERENCIA.md)

Shinji SOC watches Linux servers (Debian, Ubuntu, Proxmox VE) from a web panel that runs on your own infrastructure. A lightweight agent on each server sends metrics, access logs, logins and the package inventory. The server detects attacks, looks for vulnerabilities and uses an AI that runs on the same machine to explain what happened and what to do. No data leaves your network unless you choose so.

> The panel and the detailed guides are in Spanish. This page summarizes them.

## Features

- **Monitoring and availability:** CPU, memory, disk and network for each server, with threshold alert rules. A server that stops reporting for 3 minutes raises a critical alert, and the panel shows its availability over the last 30 days.
- **Intrusion detection:** web path scans, HTTP floods, SSH and Proxmox web brute force, logins after repeated failures, suspicious processes under service accounts (possible webshells), new listening ports, unusual outbound connections (possible reverse shells) connections to known malicious networks (Spamhaus DROP) and requests to protected paths (such as iTop's `/setup` installer). It recognizes Cloudflare and tunnels: it uses the visitor's real IP and never suggests blocking a proxy's IP.
- **Optional WAF:** nginx with ModSecurity and the OWASP CRS rules between the Cloudflare tunnel and each application, set up with one command (`shinji-soc-waf`). It starts in detection-only mode and its findings reach the panel. See the [WAF guide](docs/WAF.md) (Spanish).
- **Response with approval:** each event comes with a suggested action (block the IP with fail2ban or kill the process) that an administrator approves. IP blocks have a duration (5 min to 1 week) and step up when the IP comes back. Clear attacks (brute force, scans, protected paths) are blocked automatically, for 5 minutes only.
- **Live attack map:** every attempt (failed SSH or Proxmox login, request flagged by the WAF, scanner path) with its country, colored by service, with 1-minute, 1-hour and 24-hour counters, top IPs and countries and a live feed, in the style of T-Pot's Attack Map. Uses MaxMind's free GeoLite2 database, locally.
- **Who opened each port:** for a new listening port or an unusual outbound connection, the agent reports the program, the systemd service or SSH session that started it, the logged-in user and the Debian package. The AI recommends with that, and the notification is sent after its analysis. A program that normally opens ports can be marked as a **known process**: its events stay as info in the history, without notifications.
- **Vulnerabilities:** matches installed packages against [OSV.dev](https://osv.dev) and separates what has a fix from what doesn't.
- **Local AI:** Ollama (`qwen2.5:3b`) explains events, alerts and vulnerabilities in plain language, with no GPU and no external service. Claude is optional.
- **AI audit with Claude (MCP):** an MCP server lets Claude Code or Claude Desktop review and correct the local AI's text using your Claude plan (no Anthropic API key), with minimized data. The repository includes a Claude skill, `/conectar-shinji-soc-mcp`, that sets up the connection step by step with multiple-choice questions. See the [MCP guide](docs/MCP.md).
- **SIEM:** collects events from web logs, the WAF, the systemd journal (`sudo`, `su`, new accounts, privileged groups, failed services), connections and metrics; normalizes them and correlates across sources (for example, an SSH login from an IP that attacked the web earlier, or a privileged account created right after a suspicious login).
- **Reports:** event lists as CSV or PDF, filtered by date, severity, host and status, with each server's availability; and a PDF report per incident with evidence, analysis, who responded and a timeline. See the [testing guide](docs/PRUEBAS.md) (Spanish).
- **Notifications:** Telegram, ntfy or email.
- **Accounts with mandatory MFA (TOTP):** second factor with an authenticator app (6-digit TOTP codes, RFC 6238, each usable once); super admin, admin and read-only roles; single-use recovery codes.
- **Secure from installation:** HTTPS from the first start with a CA of its own and automatic renewal; Content-Security-Policy with nonces, CSRF protection, HSTS, per-IP login throttling, logout on every device and hashed agent API keys ([details](docs/REFERENCIA.md#protecciones-del-panel-web), Spanish).
- **Operations:** the panel's own server is monitored from installation; publishing through Cloudflare Tunnel (no open ports), automatic updates from GitHub for the panel and the agents (agents follow the panel's version), automatic backups, data retention and configuration from the panel itself, with an optional Evangelion-inspired visual theme.

## Requirements

- **Server:** Ubuntu 22.04, 24.04, 26.04 or 26.10, or Debian 12 or 13, with `systemd`; 6 GB of free memory for Docker, 20 GB of disk and 4 cores. No GPU needed. The installer sets up Docker Engine and Docker Compose v2 (Podman does not work).
- **To publish it (optional):** a free Cloudflare account with a domain.
- **Monitored servers:** Debian, Ubuntu or derivatives with `systemd`, and root access.

## Quick start

As root (or with `sudo`), the panel goes in `/opt/shinji-soc`:

```bash
apt update && apt install -y git
git clone https://github.com/Andy1218100/Shinji-SOC.git /opt/shinji-soc
bash /opt/shinji-soc/scripts/install.sh
```

The installer (in Spanish) installs what is missing (Docker Engine and Docker Compose v2) and removes what conflicts with Docker, such as `podman-docker` or Compose v1, showing first what it will remove. It checks the requirements, asks for the database password (Enter generates a random one) and generates the session key. Then it creates the HTTPS certificate, starts the panel, downloads the AI model, installs the agent on the same server so it monitors itself, offers automatic updates and prints the installation code and the certificate fingerprint. Everything else is configured later in the panel. Details in [Instalar el servidor](docs/INSTALACION.md#3-instalar-el-servidor).

Open `https://SERVER_IP:8000` (the browser warns about the certificate until you import the installation's CA: [how](docs/INSTALACION.md#7-certificado-https), Spanish), enter the installation code, create the super admin account and enable MFA with your phone. Then add your servers from **Monitoreo > + Nuevo host**: the panel shows the exact command to run `agent/install.sh` on each server.

### Agent: install and uninstall

On each Linux server you want to monitor, as root (the panel shows the API key once, when you create the host):

```bash
curl -fsSL https://raw.githubusercontent.com/Andy1218100/Shinji-SOC/main/agent/install.sh -o /tmp/install.sh
sudo bash /tmp/install.sh https://panel.yourdomain.com THE_API_KEY
```

Without Cloudflare Tunnel, copy the command the panel shows: it downloads the installation's CA, checks its fingerprint and installs the agent with it. To remove the agent and everything it installed (service, user, sudoers, fail2ban jail, read permissions granted from the panel):

```bash
sudo shinji-soc-uninstall --dry-run   # shows what it would do
sudo shinji-soc-uninstall             # asks you to type QUITAR
```

Then delete the host from the panel (**Monitoreo** > the host > **Eliminar**). Details in the [agent guide](docs/AGENTE.md) (Spanish).

### WAF

On the server that runs the web application (with the agent installed):

```bash
sudo shinji-soc-waf instalar                                  # detection-only mode
sudo shinji-soc-waf agregar amp 8081 http://127.0.0.1:8080    # then point the Cloudflare route to http://127.0.0.1:8081
sudo shinji-soc-waf modo bloqueo                              # start blocking
sudo shinji-soc-waf modo deteccion                            # back to detection only
```

Admins can also switch the mode from the host page in the panel (asks for the MFA code).

Step by step, tests and false positives: [README.md](README.md#waf-paso-a-paso) and the [WAF guide](docs/WAF.md) (Spanish).

To publish it on your domain over HTTPS, create a tunnel in Cloudflare and put its token in `.env` (`COMPOSE_PROFILES=cloudflare` and `CLOUDFLARE_TUNNEL_TOKEN`). If you did not enable automatic updates during install: `sudo bash scripts/install_auto_update.sh`. If you already installed it in another folder, `sudo bash scripts/move_to_opt.sh` moves it to `/opt/shinji-soc` without losing the database. The full step-by-step guide (agents, backups, troubleshooting) is in the [installation manual](docs/INSTALACION.md), in Spanish.

## Limitations

- Detection is heuristic (rules and counters), not a machine learning model: it can produce false positives and does not catch sophisticated attacks.
- Web logs must use the nginx/apache *combined* format.
- The local AI is a small model: its text is validated, but vulnerability data always comes from OSV, never from the AI.
- It is meant for your own infrastructure. If you expose the panel to the internet, do it over HTTPS only.

## License

[MIT](LICENSE) © 2026 andy
