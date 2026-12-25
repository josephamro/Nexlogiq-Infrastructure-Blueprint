# Nexlogiq AI Infrastructure Blueprint — Unified Edition (v2.2.3)

A complete, Zero-Trust server setup, security hardening, two-factor login (MFA), and private monitoring toolkit for **Ubuntu 22.04 / 24.04 LTS** and **Debian 12** (AMD64 & ARM64).

> **New to Linux servers?** Jump straight to [What This Project Does (Plain English)](#what-this-project-does-plain-english) and the [Glossary](#glossary) below. Every script is interactive by default and walks you through any missing details.

---

## Table of Contents
1. [What This Project Does (Plain English)](#what-this-project-does-plain-english)
2. [Glossary](#glossary)
3. [Architecture Diagram](#architecture-diagram)
4. [Repository Layout](#repository-layout)
5. [Are the Scripts Interactive?](#are-the-scripts-interactive)
6. [Before You Start (Prerequisites)](#before-you-start-prerequisites)
7. [Step-by-Step Deployment Guide](#step-by-step-deployment-guide)
8. [Optional Add-Ons (Coolify & Cloudflare)](#optional-add-ons-coolify--cloudflare)
9. [Testing & Defensive Security Audits](#testing--defensive-security-audits)
10. [Key Security & Architecture Highlights (v2.2.3)](#key-security--architecture-highlights-v223)
11. [Environment Variables & Pinned Images](#environment-variables--pinned-images)
12. [Operations, Backups & Troubleshooting](#operations-backups--troubleshooting)
13. [Frequently Asked Questions (FAQ)](#frequently-asked-questions-faq)

---

## What This Project Does (Plain English)

When you rent a fresh cloud server (VPS), it starts with basic defaults: anyone on the internet can try to guess your SSH password, containers can accidentally expose private ports, and you have no built-in way to watch server health.

This blueprint turns **two fresh servers** into a hardened, private setup:

1. **Monitor Node ("The Watchtower"):** A separate watchdog server that privately tracks uptime, CPU, RAM, and disk usage for all your other servers using **Prometheus**, **Grafana**, and **Uptime Kuma**. None of its dashboards are open to the public internet—you only reach them over your private **Tailscale** network.
2. **Core Node ("The Fortress"):** Your main server for apps, websites, Docker containers, or self-hosted platforms (like Coolify). Only web traffic (`80`/`443`) faces the public internet; admin login (SSH) and health metrics stay locked inside Tailscale.

*(If you only have one server right now, you can still use `core-node/provision_core.sh` and `common/enable_mfa.sh` by themselves.)*

---

## Glossary

| Term | Plain-English Meaning |
| :--- | :--- |
| **VPS** | A rented cloud server (for example, on Hetzner, DigitalOcean, Oracle Cloud, or Contabo). |
| **SSH** | The encrypted command-line connection you use to control your server from your laptop. |
| **Tailscale** | A free, private encrypted network (VPN mesh) that connects only your approved devices and servers using `100.64.x.x` addresses. |
| **UFW** | Uncomplicated Firewall — the built-in Linux firewall that decides which ports are allowed or blocked. |
| **MFA / TOTP** | Two-factor login using a 6-digit code from an authenticator app (Google Authenticator, 1Password, Authy, etc.). |
| **CrowdSec** | An intrusion-prevention tool that spots repeated attack attempts in logs and blocks offending IPs automatically. |
| **node_exporter** | A lightweight agent that shares CPU/RAM/disk stats with your Monitor Node over Tailscale only (port `9100`). |
| **SHA-256** | A digital fingerprint of a file used to prove it was not tampered with or corrupted during download. |
| **`--dry-run`** | A safe preview mode that validates your inputs and prints what would happen **without changing anything** on the server. |

---

## Architecture Diagram

```text
  [ Operator Laptop / Admin Device ]
                  │
                  ▼ (Tailscale WireGuard Mesh: 100.64.0.0/10, UDP 41641)
   ┌──────────────────────────────────────────┐
   │  MONITOR NODE  ("The Watchtower")        │
   │  - SSH: <MONITOR_TS_IP>:<SSH_PORT>       │
   │  - Grafana     :3000  (UID 472, secret)  │
   │  - Uptime Kuma :3001  (cap_drop: ALL)    │
   │  - Prometheus  :9090  (UID 65534, 7d)    │
   │    bind-mount: ./prometheus/targets/     │
   └──────────────────┬───────────────────────┘
                      │ HTTP /metrics (TCP 9100, tailscale0 ONLY)
                      ▼
   ┌──────────────────────────────────────────┐
   │  CORE NODE     ("The Fortress")          │
   │  - Coolify / Docker / Traefik / Apps     │
   │  - Public Web: 80/443 (ufw route allow)  │
   │  - node_exporter: <CORE_TS_IP>:9100      │
   └──────────────────────────────────────────┘
```

---

## Repository Layout

```text
nexlogiq-infrastructure-blueprint/
├── .github/workflows/
│   ├── ci.yml                     # Automated CI on push/PR: SHA256SUMS, ShellCheck (-S warning) & test_suite.sh
│   └── security-scan.yml          # Standalone report-only scan: Gitleaks, strict ShellCheck, shfmt, Trivy (fs + images)
├── .gitattributes                 # Enforces LF line endings across Windows/macOS/Linux
├── .gitignore                     # Prevents committing local logs, backups, .env files & secrets
├── lib/
│   └── common.sh                  # Shared library (validation, APT, UFW, SSH/PAM, CrowdSec, auditd, Monit)
├── common/
│   └── enable_mfa.sh              # Phase-2 SSH TOTP MFA (works on both Core & Monitor nodes)
├── core-node/
│   ├── provision_core.sh          # Hardened Core Node Phase-1 provisioning ("The Fortress")
│   ├── enable_telemetry.sh        # Tailscale-locked node_exporter + exact UFW rule + boot ordering
│   ├── disable_telemetry.sh       # Clean purge + exact TCP UFW rule removal + listener verification
│   └── optional/                  # Optional template add-ons (not enforced on every deployment)
│       ├── coolify_firewall.sh    # Temporary Tailscale-only Coolify ports (8000/6001/6002)
│       └── cloudflare_origin_ufw.sh # Optional 80/443 origin lockdown to Cloudflare CIDRs (IPv4 + IPv6)
├── monitor-node/
│   ├── provision_monitor.sh       # Hardened Monitor Node + observability stack ("The Watchtower")
│   ├── add_target.sh              # Atomic jq + flock + mktemp target registration (zero restart)
│   └── remove_target.sh           # Interactive numbered menu or scripted atomic target removal
├── tests/
│   ├── test_suite.sh              # Syntax, security invariants, unit tests, CLI dry-runs, lifecycle & checksum suite
│   └── security_audit.sh          # Read-only defensive post-provisioning audit & optional Lynis wrapper
├── SHA256SUMS                     # Verified SHA-256 checksums for every file in this repository
└── README.md
```

---

## Are the Scripts Interactive?

**Yes — they are hybrid (interactive by default, scriptable when you pass flags).**

If you run a script without all flags, it prompts you for missing values, validates your input immediately, and asks for `[y/N]` confirmation before risky changes:

| Script | Interactive Prompts | Supports `--yes`? | Supports `--dry-run`? |
| :--- | :--- | :---: | :---: |
| `monitor-node/provision_monitor.sh` | Admin sudo password (x2) & Grafana password (x2), plus any missing flags | — | Yes |
| `core-node/provision_core.sh` | Admin sudo password (x2), plus any missing flags | — | Yes |
| `core-node/enable_telemetry.sh` | Monitor Node Tailscale IPv4 (`100.64.x.x`) if omitted | — | Yes |
| `core-node/disable_telemetry.sh` | `[y/N]` confirmation before purging `node_exporter` & UFW rules | Yes | Yes |
| `monitor-node/add_target.sh` | Target IPv4 & alias if omitted; `[y/N]` if initial probe fails | Yes | Yes |
| `monitor-node/remove_target.sh` | **Numbered interactive menu** + `[y/N]` confirmation | Yes | Yes |
| `common/enable_mfa.sh` | `[y/N]` confirmation before enforcing MFA (and TOTP setup) | Yes | Yes |
| `core-node/optional/coolify_firewall.sh` | `[y/N]` confirmation on `--disable` | Yes | Yes |
| `core-node/optional/cloudflare_origin_ufw.sh` | `[y/N]` confirmation on `--apply` and `--revert` | Yes | Yes |
| `tests/security_audit.sh` | Read-only (no prompts) | — | Yes |

*(Tip: Always run `bash <script> --help` to see every available flag for that script.)*

---

## Before You Start (Prerequisites)

1. **Fresh Server(s):** Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, or Debian 12 (AMD64 or ARM64) with `root` or `sudo` access.
2. **An SSH Key on Your Laptop:** Because these scripts disable password-only SSH login for safety, make sure your SSH public key works **before** locking down SSH.
3. **A Free Tailscale Account:** Create one at [tailscale.com](https://tailscale.com/) so your laptop and servers can join the same private mesh.
4. **Local Checksum Verification (run inside the cloned repo folder):**
   ```bash
   sha256sum -c SHA256SUMS
   bash ./tests/test_suite.sh
   ```
   *(Install `jq` via `sudo apt-get install -y jq` and optionally `shellcheck` to run the full test suite locally.)*
5. **Pin the `ufw-docker` SHA-256 Fingerprint (Recommended Supply-Chain Guard):**
   `provision_core.sh` and `provision_monitor.sh` refuse to run the remote `ufw-docker` script as `root` unless you provide its SHA-256 checksum (fail-closed protection):
   ```bash
   # Download, inspect, and compute its SHA-256 fingerprint:
   curl -fsSL https://raw.githubusercontent.com/chaifeng/ufw-docker/master/ufw-docker -o /tmp/ufw-docker
   sha256sum /tmp/ufw-docker
   # Review /tmp/ufw-docker if you wish, then export the hash:
   export UFW_DOCKER_SHA256="<paste-the-64-char-hash-here>"
   ```
   *(For air-gapped servers without internet, set `UFW_DOCKER_OFFLINE_FALLBACK=true`. Only use `ALLOW_UNPINNED_UFW_DOCKER=true` if you explicitly accept skipping checksum verification.)*

---

## Step-by-Step Deployment Guide

> **Safety Rule:** Never close your first SSH session until you have opened a **second terminal window** and confirmed you can log in with the new admin user, new SSH port, and Tailscale IP.

### Step 1: Provision the Monitor Node ("The Watchtower")
```bash
sudo UFW_DOCKER_SHA256="<sha256>" bash ./monitor-node/provision_monitor.sh \
  --user admin_ops \
  --ssh-port 2244
```
The script will ask you to set:
- A strong `sudo` password for `admin_ops` (minimum 12 characters, entered twice).
- A strong **Grafana** admin password (saved securely to `~/observability/secrets/grafana_admin_password` with `0400` permissions owned by `472:472`).

Connect Tailscale on the Monitor Node and note its `100.64.x.x` IP:
```bash
sudo tailscale up --ssh=false
tailscale ip -4
```
You can then access your private dashboards from any device on your Tailscale network:
- **Grafana:** `http://<MONITOR_TS_IP>:3000`
- **Uptime Kuma:** `http://<MONITOR_TS_IP>:3001`
- **Prometheus:** `http://<MONITOR_TS_IP>:9090`

### Step 2: Provision Each Core Node ("The Fortress")
```bash
sudo UFW_DOCKER_SHA256="<sha256>" bash ./core-node/provision_core.sh \
  --user admin_ops \
  --ssh-port 2222
```
Then connect Tailscale on the Core Node and verify login in a new terminal:
```bash
sudo tailscale up --ssh=false
tailscale ip -4
```
Once verified, you can restrict public SSH access in your cloud provider's firewall panel as an extra layer of defense.

### Step 3: Enable Private Telemetry on Each Core Node
Installs `node_exporter` bound strictly to the Core Node's Tailscale interface on port `9100`:
```bash
sudo bash ./core-node/enable_telemetry.sh --monitor-ip <MONITOR_TS_IP> --port 9100
```
*(In `--dry-run` mode without Tailscale running, also pass `--core-ip 100.64.x.x`.)*

### Step 4: Register Core Nodes on the Monitor Node
On your **Monitor Node**, add each Core Node atomically (Prometheus reloads within ~15 seconds with **zero restart**):
```bash
sudo bash ./monitor-node/add_target.sh \
  --ip <CORE_TS_IP> \
  --port 9100 \
  --alias fortress-01 \
  --role core \
  --env production
```
To update an existing target, pass `--update`. To remove a target interactively from a numbered menu:
```bash
sudo bash ./monitor-node/remove_target.sh
```

### Step 5: Enable Two-Factor SSH Login (MFA / TOTP)
Run on either Core Node or Monitor Node **after** confirming key-based SSH login works:

- **Default mode (SSH Key + 6-digit TOTP code):**
  ```bash
  sudo bash ./common/enable_mfa.sh --user admin_ops
  ```
- **Strict mode (SSH Key + System Password + 6-digit TOTP code):**
  ```bash
  sudo bash ./common/enable_mfa.sh --user admin_ops --require-password
  ```
- **Rollback anytime if needed:**
  ```bash
  sudo bash ./common/enable_mfa.sh --rollback
  ```

### Step 6: Remove Telemetry Cleanly (Optional)
If you ever retire or rebuild a Core Node's monitoring agent:
```bash
sudo bash ./core-node/disable_telemetry.sh --port 9100
```

---

## Optional Add-Ons (Coolify & Cloudflare)

These scripts live under `core-node/optional/` so the core provisioning engine stays generic for every user.

### Self-Hosted Coolify (Temporary Tailscale-Only Ports)
During initial Coolify setup (before assigning an HTTPS domain on port `443`), allow Coolify's direct-IP ports (`8000`, `6001`, `6002`) **strictly on `tailscale0`**:
```bash
sudo bash ./core-node/optional/coolify_firewall.sh --enable
# Check current rules:
sudo bash ./core-node/optional/coolify_firewall.sh --status
# After configuring your Coolify domain behind Traefik (HTTPS 443):
sudo bash ./core-node/optional/coolify_firewall.sh --disable
```

### Cloudflare Proxy Origin Lockdown (Ports 80/443)
If all your domains use Cloudflare's **Orange Cloud (Proxied)** mode, restrict inbound web traffic (`80`/`443`) exclusively to official Cloudflare edge IPs:
```bash
# IPv4 only:
sudo bash ./core-node/optional/cloudflare_origin_ufw.sh --apply
# IPv4 + IPv6:
sudo bash ./core-node/optional/cloudflare_origin_ufw.sh --apply --ipv6
# View active rules:
sudo bash ./core-node/optional/cloudflare_origin_ufw.sh --status
# Revert back to public 80/443 anytime:
sudo bash ./core-node/optional/cloudflare_origin_ufw.sh --revert
```
Re-running `--apply` later is **zero-downtime and idempotent**: it adds new Cloudflare ranges first, normalizes IPv4/IPv6 formats (including uncompressed IPv6 and host bits, with a safe fallback if `python3` is missing), and removes only obsolete or broad public web rules.

---

## Testing & Defensive Security Audits

### 1. Automated GitHub Actions Workflows
- **`ci.yml` (runs on every push/PR):** Verifies `SHA256SUMS`, runs `shellcheck -S warning`, and executes `bash ./tests/test_suite.sh`.
- **`security-scan.yml` (report-only, manual `Run workflow` or weekly):** Runs **Gitleaks** (full git history secret scan), strict **ShellCheck** (`-S info`), **shfmt** formatting diff, and **Trivy** (filesystem misconfigurations + container image CVEs for the pinned Monitor Node images).

### 2. Read-Only Post-Provisioning Server Audit
Run this on any provisioned server to get a `PASS / WARN / FAIL` posture report (it **never modifies** server settings):
```bash
# Install Lynis (optional but recommended for deeper system auditing):
sudo apt-get update -qq && sudo apt-get install -y lynis

# On Core Node:
sudo bash ./tests/security_audit.sh --profile core --user admin_ops --with-lynis
# On Monitor Node:
sudo bash ./tests/security_audit.sh --profile monitor --user admin_ops --with-lynis
```

### 3. Additional External Defensive Audits (Optional)
- **Check listening ports & firewall rules (on the server):**
  ```bash
  sudo ss -tlnp
  sudo ufw status numbered
  ```
- **Audit SSH encryption strength with `ssh-audit` (from your laptop over Tailscale):**
  ```bash
  ssh-audit -p <SSH_PORT> <TAILSCALE_IP>
  ```
- **Audit Docker daemon & containers against CIS Benchmark (`docker-bench-security`):**
  ```bash
  git clone https://github.com/docker/docker-bench-security.git /tmp/docker-bench
  sudo sh /tmp/docker-bench/docker-bench-security.sh
  rm -rf /tmp/docker-bench
  ```

---

## Key Security & Architecture Highlights (v2.2.3)

1. **Zero-Restart Prometheus (Directory Bind-Mount):** Mounts `./prometheus/targets:/etc/prometheus/targets:ro` so atomic `mktemp` + `mv -f` target updates reload dynamically without breaking inode tracking or `auditd` watches.
2. **Reboot Lockout Prevention:** Configures `After=network-online.target tailscaled.service`, `Wants=network-online.target tailscaled.service`, `FreeBind=yes` on `ssh.socket`, and a bounded `/usr/local/lib/nexlogiq/wait-for-tailscale.sh` helper on `ssh.service`, `docker.service`, and `prometheus-node-exporter.service`. Reboots are staggered (`03:00` Core / `04:00` Monitor).
3. **UFW + Docker Post-DNAT Isolation:** Uses `ufw route allow in on tailscale0 proto tcp to any port 3000/3001/9090` plus outbound bridge-to-tailnet scrape rules, and verifies `ufw-user-forward` in `/etc/ufw/after.rules`.
4. **Fail-Closed Supply-Chain Protection (`ufw-docker`):** `install_ufw_docker` requires `UFW_DOCKER_SHA256` before executing the downloaded script as `root` (explicit override only via `ALLOW_UNPINNED_UFW_DOCKER=true`). Docker, Tailscale, and CrowdSec install via official signed APT repositories.
5. **Pinned Observability Images:** Defaults to `prom/prometheus:v3.17.0`, `grafana/grafana:13.4` (migrated off the deprecated `grafana/grafana-oss` repository), and `louislam/uptime-kuma:1`. All images can be overridden or pinned by `@sha256` digest via environment variables.
6. **Least-Privilege Defaults & Compatibility:**
   - Admin user is **not** added to the `docker` group by default (`--allow-docker-group` opt-in).
   - Grafana admin password is written atomically (`0400`, `472:472`) to `~/observability/secrets/grafana_admin_password` and mounted via `GF_SECURITY_ADMIN_PASSWORD__FILE`.
   - Core Node keeps `DOCKER_NO_NEW_PRIVILEGES=false` for compatibility with Docker/Coolify containers using `su`/`gosu`/`setuid`, while Monitor Node sets it to `true`.
7. **Unified SSH & PAM Hardening:** Standardized `00-nexlogiq.conf` drop-in, `ssh_host_ed25519_key` verification, effective `sshd -T` validation, iterative `nullok` stripping strictly on `pam_google_authenticator.so` (handles consecutive duplicates), and full atomic rollback on any failure.
8. **Hardened Input Validation & Temp Handling:** `valid_label` blocks leading dashes/dots (`-evil`, `..`), `valid_port`/`valid_swap_gb`/`valid_ipv4` prevent octal zeros and integer overflow, and `sanitize_authorized_keys_file` reuses a single registered temporary file with `ssh-keygen` verification.
9. **Modular GitHub Template Add-Ons:** Coolify direct-IP ports and Cloudflare origin locking live separately under `core-node/optional/` so core provisioning stays generic.
10. **CI, Report-Only Security Scan & Defensive Audit:** Includes `.github/workflows/ci.yml`, `.github/workflows/security-scan.yml`, and `tests/security_audit.sh`.

---

## Environment Variables & Pinned Images

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `UFW_DOCKER_SHA256` | *(empty — required)* | SHA-256 checksum used to verify `ufw-docker` before running as `root` |
| `UFW_DOCKER_URL` | `https://raw.githubusercontent.com/chaifeng/ufw-docker/master/ufw-docker` | Source URL (can be pinned to a specific commit SHA) |
| `ALLOW_UNPINNED_UFW_DOCKER` | `false` | Set `true` only if you explicitly want to bypass checksum verification |
| `UFW_DOCKER_OFFLINE_FALLBACK` | `false` | Set `true` on air-gapped hosts to apply the built-in `DOCKER-USER` fallback |
| `PROMETHEUS_IMAGE` | `prom/prometheus:v3.17.0` | Prometheus container image tag or `@sha256` digest |
| `GRAFANA_IMAGE` | `grafana/grafana:13.4` | Grafana container image tag or `@sha256` digest |
| `UPTIME_KUMA_IMAGE` | `louislam/uptime-kuma:1` | Uptime Kuma container image tag or `@sha256` digest |
| `AUTO_REBOOT` | `true` | Enable scheduled unattended security-update reboots |
| `AUTO_REBOOT_TIME` | `03:00` (Core) / `04:00` (Monitor) | Staggered reboot window so nodes never restart simultaneously |
| `DISABLE_IPV6` | `false` | Optional IPv6 disable toggle (never disables loopback `lo`) |
| `MONIT_MAILSERVER` / `MONIT_ALERT_EMAIL` | *(empty)* | Optional SMTP alert settings for Monit |
| `MONIT_PORT` | `2812` | Local Monit HTTP interface port |

---

## Operations, Backups & Troubleshooting

- **Backups Created Automatically:** Before modifying SSH or PAM configs, scripts save timestamped backups under `/var/backups/nexlogiq-ssh-*` and `/var/backups/nexlogiq-mfa-*`. Prometheus target edits save `.targets.json.bak`.
- **Logs:** Every run logs to `/var/log/nexlogiq/` (mode `0600`).
- **Grafana Password Rotation:** `GF_SECURITY_ADMIN_PASSWORD__FILE` keeps the password out of `docker inspect`, `.env`, and `docker-compose.yml`. Once `grafana.db` is initialized, Grafana ignores changes to the secret file; rotate passwords via:
  ```bash
  sudo docker exec -it nexlogiq-grafana grafana cli admin reset-admin-password <new-password>
  ```
- **Uptime Kuma ICMP Ping:** HTTP/HTTPS/TCP/DNS checks work with `cap_drop: [ALL]`. Add `cap_add: [NET_RAW]` in `~/observability/docker-compose.yml` only if you need ICMP ping checks.
- **Monit Checksums:** Ubuntu 22.04/24.04 Monit packages reliably support `sha1` checksum monitoring (`if changed sha1 checksum`). Kernel-level tamper-evident auditing is handled concurrently by `auditd`.
- **Upgrading from v1:** Re-running v2 `monitor-node/provision_monitor.sh` automatically migrates `prometheus/targets.json` → `prometheus/targets/targets.json` and replaces `00-nexlogiq-hardening.conf` → `00-nexlogiq.conf` (keeping timestamped backups).

---

## Frequently Asked Questions (FAQ)

- **Can I test everything safely before touching my real server?**
  Yes. Run `bash ./tests/test_suite.sh` locally, and pass `--dry-run` to any provisioning or firewall script to preview what it would do without modifying your host.
- **Will running `provision_core.sh` lock me out of Docker or Coolify?**
  No. Core Node intentionally keeps `DOCKER_NO_NEW_PRIVILEGES=false` for container compatibility. If you run Coolify, use `core-node/optional/coolify_firewall.sh --enable` for temporary Tailscale-only access during initial setup, then `--disable` once your HTTPS domain is active.
- **Do I need both `ci.yml` and `security-scan.yml`?**
  `ci.yml` protects every push/PR with fast, strict checks (`SHA256SUMS`, `ShellCheck -S warning`, `test_suite.sh`). `security-scan.yml` is report-only (`continue-on-error: true`) so you can inspect extra security/style feedback without blocking commits.
- **Does `tests/security_audit.sh` attack or stress-test my server?**
  No. It is strictly read-only and defensive—it only inspects your local SSH, UFW, service, listener, and file permission settings.
