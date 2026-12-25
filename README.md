# Nexlogiq AI Infrastructure Blueprint — Unified Edition (v2.2.0)

Zero-Trust provisioning, hardening, MFA, and private observability stack for **Ubuntu 22.04 / 24.04 LTS** and **Debian 12** (AMD64 & ARM64).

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

## Repository Layout

```text
nexlogiq-infrastructure-blueprint/
├── .github/workflows/
│   └── ci.yml                     # Automated CI: SHA256SUMS, ShellCheck & test_suite.sh
├── .gitattributes                 # Enforces LF line endings across platforms
├── .gitignore                     # Prevents committing local logs, backups & secrets
├── lib/
│   └── common.sh                  # Unified shared library (validation, APT, UFW, SSH/PAM, CrowdSec, auditd, Monit)
├── common/
│   └── enable_mfa.sh              # Unified Phase-2 SSH TOTP MFA (works on both Core & Monitor nodes)
├── core-node/
│   ├── provision_core.sh          # Hardened Core Node Phase-1 provisioning ("The Fortress")
│   ├── enable_telemetry.sh        # Tailscale-locked node_exporter + exact UFW rule + boot ordering
│   ├── disable_telemetry.sh       # Clean purge + exact TCP UFW rule removal + listener verification
│   └── optional/                  # Optional template add-ons (not enforced on every deployment)
│       ├── coolify_firewall.sh    # Temporary Tailscale-only Coolify ports (8000/6001/6002)
│       └── cloudflare_origin_ufw.sh # Optional 80/443 origin lockdown to Cloudflare CIDRs
├── monitor-node/
│   ├── provision_monitor.sh       # Hardened Monitor Node + observability stack ("The Watchtower")
│   ├── add_target.sh              # Atomic jq + flock + mktemp target registration (zero restart)
│   └── remove_target.sh           # Interactive menu or scripted atomic target removal
├── tests/
│   ├── test_suite.sh              # Syntax, invariants, unit tests, CLI dry-runs, lifecycle & checksum suite
│   └── security_audit.sh          # Read-only defensive post-provisioning audit & Lynis wrapper
├── SHA256SUMS                     # Verified SHA-256 checksums for every file in this archive
└── README.md
```

## Key Security & Architecture Highlights (v2.2.0)

1. **Zero-Restart Prometheus (Directory Bind-Mount):** Mounts `./prometheus/targets:/etc/prometheus/targets:ro` so atomic `mktemp` + `mv -f` target updates reload dynamically without breaking inode tracking or `auditd` watches.
2. **Reboot Lockout Prevention:** Configures `After=network-online.target tailscaled.service`, `Wants=network-online.target tailscaled.service`, `FreeBind=yes` on `ssh.socket`, and a bounded `/usr/local/lib/nexlogiq/wait-for-tailscale.sh` helper on `ssh.service`, `docker.service`, and `prometheus-node-exporter.service`. Reboots are staggered (`03:00` Core / `04:00` Monitor).
3. **UFW + Docker Post-DNAT Isolation:** Uses `ufw route allow in on tailscale0 proto tcp to any port 3000/3001/9090` plus outbound bridge-to-tailnet scrape rules, and verifies `ufw-user-forward` in `/etc/ufw/after.rules`.
4. **Fail-Closed Supply-Chain Protection (`ufw-docker`):** `install_ufw_docker` in `lib/common.sh` requires `UFW_DOCKER_SHA256` before executing the downloaded script as `root` (explicit override only via `ALLOW_UNPINNED_UFW_DOCKER=true`). Docker, Tailscale, and CrowdSec install via official signed APT repositories.
5. **Pinned Observability Images:** Defaults to `prom/prometheus:v3.17.0` and `grafana/grafana:13.4` (migrated off the deprecated `grafana/grafana-oss` repository), and `louislam/uptime-kuma:1`. All images can be overridden or pinned by `@sha256` digest via environment variables.
6. **Least-Privilege Defaults & Compatibility:**
   - Admin user is **not** added to the `docker` group by default (`--allow-docker-group` opt-in).
   - Grafana admin password is written atomically (`0400`, `472:472`) to `~/observability/secrets/grafana_admin_password` and mounted via `GF_SECURITY_ADMIN_PASSWORD__FILE`.
   - Core Node keeps `DOCKER_NO_NEW_PRIVILEGES=false` for compatibility with Docker/Coolify containers using `su`/`gosu`/`setuid`, while Monitor Node sets it to `true`.
7. **Unified SSH & PAM Hardening:** Standardized `00-nexlogiq.conf` drop-in, `ssh_host_ed25519_key` verification, effective `sshd -T` validation, iterative `nullok` stripping strictly on `pam_google_authenticator.so` (handles consecutive duplicates), and full atomic rollback on any failure.
8. **Hardened Input Validation & Temp Handling:** `valid_label` blocks leading dashes/dots (`-evil`, `..`), `valid_port`/`valid_swap_gb`/`valid_ipv4` prevent octal zeros and integer overflow, and `sanitize_authorized_keys_file` reuses a single registered temporary file with `ssh-keygen` verification.
9. **Modular GitHub Template Add-ons:** Coolify direct-IP ports and Cloudflare origin locking live separately under `core-node/optional/` so core provisioning stays generic.
10. **CI & Post-Provisioning Audit:** Includes `.github/workflows/ci.yml` (`sha256sum`, `shellcheck`, `tests/test_suite.sh`) and a read-only defensive audit script (`tests/security_audit.sh` with `--with-lynis`).

## Quick Verification Before Deployment

```bash
sha256sum -c SHA256SUMS
bash ./tests/test_suite.sh
```

> Install `jq` (`sudo apt-get install -y jq`) and optionally `shellcheck` to run the full target lifecycle and static lint checks.

## Deployment Order

> **Note:** Export `UFW_DOCKER_SHA256="<sha256>"` (and optionally pin `UFW_DOCKER_URL` to a specific commit) before running `provision_monitor.sh` or `provision_core.sh`. For air-gapped environments, set `UFW_DOCKER_OFFLINE_FALLBACK=true`.

### 1. Provision Monitor Node ("The Watchtower")
```bash
sudo UFW_DOCKER_SHA256="<sha256>" bash ./monitor-node/provision_monitor.sh --user admin_ops --ssh-port 2244
```

### 2. Provision Core Node ("The Fortress")
```bash
sudo UFW_DOCKER_SHA256="<sha256>" bash ./core-node/provision_core.sh --user admin_ops --ssh-port 2222
```
Connect Tailscale (`sudo tailscale up --ssh=false`), verify SSH login in a new terminal, and restrict public SSH access in your cloud firewall.

### 3. Enable Zero-Trust Telemetry on Each Core Node
```bash
sudo bash ./core-node/enable_telemetry.sh --monitor-ip <MONITOR_TS_IP> --port 9100
```

### 4. Register Core Nodes Atomically on Monitor Node
```bash
sudo bash ./monitor-node/add_target.sh --ip <CORE_TS_IP> --port 9100 --alias fortress-arm-01 --role core --env production
```
Remove targets anytime with:
```bash
sudo bash ./monitor-node/remove_target.sh
```

### 5. Enable Phase-2 SSH TOTP MFA (Core or Monitor Node)
Default (**Key + TOTP** only):
```bash
sudo bash ./common/enable_mfa.sh --user admin_ops
```
Optional (**Key + System Password + TOTP**):
```bash
sudo bash ./common/enable_mfa.sh --user admin_ops --require-password
```
Rollback anytime:
```bash
sudo bash ./common/enable_mfa.sh --rollback
```

### 6. Optional Add-ons (Choose Only What You Need)

These scripts are intentionally separated from `provision_core.sh` so this repository stays a clean, reusable GitHub template:

- **Self-hosted Coolify (temporary Tailscale-only access for initial IP setup):**
  ```bash
  sudo bash ./core-node/optional/coolify_firewall.sh --enable
  # After configuring a domain + HTTPS (443) in Coolify:
  sudo bash ./core-node/optional/coolify_firewall.sh --disable
  ```
- **Cloudflare Proxy origin lockdown (restrict 80/443 strictly to Cloudflare IPs):**
  ```bash
  # Ensure Orange Cloud proxy is ON for your DNS records first:
  sudo bash ./core-node/optional/cloudflare_origin_ufw.sh --apply
  # Revert to public 80/443 anytime:
  sudo bash ./core-node/optional/cloudflare_origin_ufw.sh --revert
  ```

### 7. Run Read-Only Defensive Security Audit
```bash
sudo bash ./tests/security_audit.sh --profile core --user admin_ops --with-lynis
sudo bash ./tests/security_audit.sh --profile monitor --user admin_ops --with-lynis
```

### 8. Remove Telemetry Cleanly (Optional)
```bash
sudo bash ./core-node/disable_telemetry.sh --port 9100
```

## Notes & Operational Caveats
- **Grafana Secret File:** `GF_SECURITY_ADMIN_PASSWORD__FILE` keeps the password out of `docker inspect`, `.env`, and `docker-compose.yml`. Once `grafana.db` is initialized, Grafana ignores changes to the secret file; rotate passwords via `sudo docker exec -it nexlogiq-grafana grafana cli admin reset-admin-password <new>`.
- **Uptime Kuma ICMP Ping:** HTTP/HTTPS/TCP/DNS monitors work with `cap_drop: [ALL]`. Add `cap_add: [NET_RAW]` in `~/observability/docker-compose.yml` only if you need ICMP ping checks.
- **Monit Checksums:** Ubuntu 22.04/24.04 Monit packages reliably support `sha1` checksum monitoring (`if changed sha1 checksum`). Kernel-level tamper-evident auditing is handled concurrently by `auditd`.
- **v1 Migration:** Re-running v2 `monitor-node/provision_monitor.sh` automatically migrates `prometheus/targets.json` → `prometheus/targets/targets.json` and replaces `00-nexlogiq-hardening.conf` → `00-nexlogiq.conf` (keeping timestamped backups).
