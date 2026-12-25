#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Monitor Node Provisioning Engine
# File: monitor-node/provision_monitor.sh
# Version: 2.2.3
# Role: "The Watchtower" — Isolated observability & Zero-Trust bastion
#       (Prometheus + Grafana + Uptime Kuma) strictly over Tailscale mesh VPN.
#       Built on shared lib/common.sh with:
#         - Directory bind-mount for atomic zero-restart Prometheus reloads
#         - FreeBind=yes & tailscaled boot ordering (no 04:00 reboot lockout)
#         - Post-DNAT ufw route allow rules compatible with ufw-docker
#         - Official APT repos for Docker, Tailscale & CrowdSec (no curl|sh)
#         - Docker secret file for Grafana admin password (not in docker inspect)
#         - Unified 00-nexlogiq.conf SSH/PAM hardening + automatic full rollback
# Compatible with: Ubuntu 22.04 / 24.04 LTS & Debian 12 (AMD64 & ARM64)
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

TARGET_USER="${TARGET_USER:-}"
SSH_PORT="${SSH_PORT:-}"
MONITOR_TS_IP="${MONITOR_TS_IP:-}"
SWAP_GB="${SWAP_GB:-auto}"
GRAFANA_ADMIN_USER="${GRAFANA_ADMIN_USER:-nexlogiq-admin}"
DISABLE_IPV6="${NEXLOGIQ_DISABLE_IPV6}"
ADD_TO_DOCKER_GROUP="${NEXLOGIQ_ADD_TO_DOCKER_GROUP}"
REQUIRE_PASSWORD="false"
AUTO_REBOOT="${NEXLOGIQ_AUTO_REBOOT}"
AUTO_REBOOT_TIME="${AUTO_REBOOT_TIME:-04:00}"

ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
GRAFANA_PASSWORD=""
TAILSCALE_AUTHKEY="${TAILSCALE_AUTHKEY:-}"

# Pin release tags or @sha256 digests via env vars for strict immutability.
PROMETHEUS_IMAGE="${PROMETHEUS_IMAGE:-prom/prometheus:v3.17.0}"
GRAFANA_IMAGE="${GRAFANA_IMAGE:-grafana/grafana:13.4}"
UPTIME_KUMA_IMAGE="${UPTIME_KUMA_IMAGE:-louislam/uptime-kuma:1}"

SKIP_SSH_LOCKDOWN=0
SKIP_MFA_ENROLL=0
SKIP_STACK=0
SKIP_CROWDSEC=0
NON_INTERACTIVE=0
DRY_RUN=0

OBSERVABILITY_DIR=""
TARGETS_DIR=""
TARGETS_FILE=""
GRAFANA_SECRET_FILE=""

print_banner() {
    printf "%b" "${C_CYAN}"
    cat <<'EOF'
 _   _ _______   ___     ___   ____ ___ ___      _    ___
| \ | | ____\ \ / / |   / _ \ / ___|_ _/ _ \    / \  |_ _|
|  \| |  _|  \ V /| |  | | | | |  _ | | | | |  / _ \  | |
| |\  | |___  | | | |__| |_| | |_| || | |_| | / ___ \ | |
|_| \_|_____| |_| |_____\___/ \____|___\__\_\/_/   \_\___|

      THE WATCHTOWER // MONITOR NODE PROVISIONING ENGINE (v2.2.3)
EOF
    printf "%b\n" "${C_RESET}"
}

usage() {
    cat <<EOF
Usage: sudo bash ./monitor-node/provision_monitor.sh [OPTIONS]

Provisions and hardens an isolated Monitor Node ("The Watchtower") running
Prometheus, Grafana, and Uptime Kuma strictly behind Tailscale Zero-Trust.

Options:
  --user <NAME>            Non-root admin username (created if missing)
  --ssh-port <PORT>        Custom SSH port (forbids 80,443,2812,3000,3001,9090,9100)
  --tailscale-ip <IP>      Override/supply Monitor Node Tailscale IPv4 (100.64.0.0/10)
  --swap-gb <N|auto>       Swap size in GB (0 disables; auto tunes from RAM)
  --grafana-user <NAME>    Grafana admin username (default: ${GRAFANA_ADMIN_USER})
  --disable-ipv6           Disable IPv6 on non-loopback interfaces & sync UFW IPV6=no
  --allow-docker-group     Add admin user to docker group (root-equivalent privilege)
  --require-password       Keep @include common-auth when enabling MFA (Key+Pass+TOTP)
  --no-auto-reboot         Disable automatic security-update reboots
  --reboot-time <HH:MM>    Unattended-upgrades reboot time (default: 04:00)
  --skip-crowdsec          Skip CrowdSec IPS installation
  --skip-stack             Skip Docker observability stack deployment
  --skip-mfa-enroll        Defer TOTP enrollment (Phase-1 key-only SSH until enable_mfa.sh)
  --skip-ssh-lockdown      Do not harden sshd now (keeps current SSH port open in UFW)
  --non-interactive        Require all inputs via flags/env (fails if missing)
  --dry-run                Validate inputs & print planned phases without modifying host
  --version                Print version and exit
  -h, --help               Show this help message and exit

Optional environment variables:
  GF_SECURITY_ADMIN_PASSWORD   Grafana admin password (min 12 chars; written 0400 472:472 secret file)
  ADMIN_PASSWORD               Admin sudo user password (min 12 chars)
  TAILSCALE_AUTHKEY            Auth key for unattended Tailscale join
  PROMETHEUS_IMAGE / GRAFANA_IMAGE / UPTIME_KUMA_IMAGE
  UFW_DOCKER_URL / UFW_DOCKER_SHA256 / ALLOW_UNPINNED_UFW_DOCKER / UFW_DOCKER_OFFLINE_FALLBACK
  MONIT_MAILSERVER / MONIT_ALERT_EMAIL / AUDITD_IMMUTABLE
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --user)
                [[ $# -ge 2 ]] || { log_err "Missing value for --user"; exit 2; }
                TARGET_USER="$2"; shift 2 ;;
            --ssh-port)
                [[ $# -ge 2 ]] || { log_err "Missing value for --ssh-port"; exit 2; }
                SSH_PORT="$2"; shift 2 ;;
            --tailscale-ip)
                [[ $# -ge 2 ]] || { log_err "Missing value for --tailscale-ip"; exit 2; }
                MONITOR_TS_IP="$2"; shift 2 ;;
            --swap-gb)
                [[ $# -ge 2 ]] || { log_err "Missing value for --swap-gb"; exit 2; }
                SWAP_GB="$2"; shift 2 ;;
            --grafana-user)
                [[ $# -ge 2 ]] || { log_err "Missing value for --grafana-user"; exit 2; }
                GRAFANA_ADMIN_USER="$2"; shift 2 ;;
            --disable-ipv6)
                DISABLE_IPV6="true"; shift ;;
            --allow-docker-group)
                ADD_TO_DOCKER_GROUP="true"; shift ;;
            --require-password)
                REQUIRE_PASSWORD="true"; shift ;;
            --no-auto-reboot)
                AUTO_REBOOT="false"; shift ;;
            --reboot-time)
                [[ $# -ge 2 ]] || { log_err "Missing value for --reboot-time"; exit 2; }
                AUTO_REBOOT_TIME="$2"; shift 2 ;;
            --skip-crowdsec)
                SKIP_CROWDSEC=1; shift ;;
            --skip-stack)
                SKIP_STACK=1; shift ;;
            --skip-mfa-enroll)
                SKIP_MFA_ENROLL=1; shift ;;
            --skip-ssh-lockdown)
                SKIP_SSH_LOCKDOWN=1; shift ;;
            --non-interactive)
                NON_INTERACTIVE=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "provision_monitor.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
}

preflight_checks() {
    log_phase "0/12" "Pre-flight Checks & Input Validation"
    if (( ! DRY_RUN )); then
        require_root
        init_logging "provision-monitor"
    elif [[ "${EUID}" -ne 0 ]]; then
        log_warn "Running --dry-run without root (validation mode)."
    fi
    check_supported_os

    local -a forbidden_ports=(80 443 2812 3000 3001 9090 9100)

    if [[ -z "${TARGET_USER}" ]]; then
        (( NON_INTERACTIVE )) && { log_err "--user is required in --non-interactive mode."; exit 2; }
        prompt_username "Enter new/existing non-root admin username" TARGET_USER
    fi
    valid_username "${TARGET_USER}" || { log_err "Invalid or reserved username: ${TARGET_USER}"; exit 2; }

    if [[ -z "${SSH_PORT}" ]]; then
        (( NON_INTERACTIVE )) && { log_err "--ssh-port is required in --non-interactive mode."; exit 2; }
        prompt_port "Enter custom SSH port (e.g. 2244)" SSH_PORT "${forbidden_ports[@]}"
    fi
    valid_port "${SSH_PORT}" "${forbidden_ports[@]}" || \
        { log_err "Invalid or reserved SSH port '${SSH_PORT}' (cannot conflict with 80,443,2812,3000,3001,9090,9100 or have leading zeros)."; exit 2; }

    valid_label "${GRAFANA_ADMIN_USER}" || { log_err "Invalid --grafana-user '${GRAFANA_ADMIN_USER}'."; exit 2; }
    valid_reboot_time "${AUTO_REBOOT_TIME}" || { log_err "Invalid --reboot-time '${AUTO_REBOOT_TIME}' (expected HH:MM)."; exit 2; }
    detect_swap_and_vm_defaults "${SWAP_GB}"

    if [[ -n "${MONITOR_TS_IP}" ]] && ! valid_tailscale_ipv4 "${MONITOR_TS_IP}"; then
        log_err "Invalid Tailscale IPv4 '${MONITOR_TS_IP}' (expected 100.64.0.0/10)."
        exit 2
    fi

    if [[ -n "${ADMIN_PASSWORD}" ]]; then
        (( ${#ADMIN_PASSWORD} >= NEXLOGIQ_MIN_PASSWORD_LEN )) || \
            { log_err "ADMIN_PASSWORD must be >= ${NEXLOGIQ_MIN_PASSWORD_LEN} characters."; exit 2; }
    elif (( ! DRY_RUN )); then
        if id "${TARGET_USER}" >/dev/null 2>&1; then
            log_info "User '${TARGET_USER}' already exists; existing sudo password will be preserved."
        elif (( NON_INTERACTIVE )); then
            log_err "ADMIN_PASSWORD env var is required to create '${TARGET_USER}' in --non-interactive mode."
            exit 2
        else
            prompt_double_password "Admin sudo password for ${TARGET_USER}" ADMIN_PASSWORD
        fi
    fi

    # Resolve target user's home (may not exist yet in --dry-run)
    local user_home=""
    if id "${TARGET_USER}" >/dev/null 2>&1; then
        user_home="$(get_user_home "${TARGET_USER}")"
    else
        user_home="/home/${TARGET_USER}"
    fi
    OBSERVABILITY_DIR="${user_home}/observability"
    TARGETS_DIR="${OBSERVABILITY_DIR}/prometheus/targets"
    TARGETS_FILE="${TARGETS_DIR}/targets.json"
    GRAFANA_SECRET_FILE="${OBSERVABILITY_DIR}/secrets/grafana_admin_password"

    if (( ! SKIP_STACK )); then
        if [[ -n "${GF_SECURITY_ADMIN_PASSWORD:-}" ]]; then
            (( ${#GF_SECURITY_ADMIN_PASSWORD} >= NEXLOGIQ_MIN_PASSWORD_LEN )) || \
                { log_err "GF_SECURITY_ADMIN_PASSWORD must be >= ${NEXLOGIQ_MIN_PASSWORD_LEN} characters."; exit 2; }
            GRAFANA_PASSWORD="${GF_SECURITY_ADMIN_PASSWORD}"
        elif (( ! DRY_RUN )); then
            if [[ -s "${GRAFANA_SECRET_FILE}" ]]; then
                log_info "Existing Grafana secret file found; preserving it on re-run."
            elif (( NON_INTERACTIVE )); then
                log_err "GF_SECURITY_ADMIN_PASSWORD env var is required in --non-interactive mode (unless --skip-stack or secret already exists)."
                exit 2
            else
                prompt_double_password "Grafana admin password (saved 0400 472:472 Docker secret)" GRAFANA_PASSWORD
            fi
        fi

        local img=""
        for img in "${PROMETHEUS_IMAGE}" "${GRAFANA_IMAGE}" "${UPTIME_KUMA_IMAGE}"; do
            if [[ "${img}" == *:latest ]]; then
                log_warn "Image '${img}' uses mutable ':latest' tag. Pin a release tag or @sha256 digest for production reproducibility."
            fi
        done
    fi

    log_ok "Validated Monitor Node config: admin='${TARGET_USER}', ssh_port='${SSH_PORT}', targets='${TARGETS_FILE}', disable_ipv6='${DISABLE_IPV6}'."
}

configure_firewall_monitor() {
    log_phase "7/12" "UFW Default-Deny, ufw-docker Seal & Post-DNAT Route Rules"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install ufw-docker (verified), allow 41641/udp, allow SSH on tailscale0 (or active port if --skip-ssh-lockdown), and add post-DNAT 'ufw route allow' for 3000/3001/9090."
        return 0
    fi

    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw default deny routed >/dev/null

    # Direct WireGuard peering port
    ufw allow 41641/udp comment "tailscale-wireguard" >/dev/null

    # Host SSH ingress policy
    if (( ! SKIP_SSH_LOCKDOWN )); then
        ufw allow in on tailscale0 to "${MONITOR_TS_IP}" port "${SSH_PORT}" proto tcp \
            comment "nexlogiq-ssh-tailnet" >/dev/null
        log_warn "SSH will be restricted to tailscale0 (${MONITOR_TS_IP}:${SSH_PORT}). Verify in a NEW terminal before closing this session!"
    else
        # CRITICAL: when --skip-ssh-lockdown is set, sshd is still on its ACTIVE port (e.g. 22), NOT ${SSH_PORT}!
        local active_port=""
        while IFS= read -r active_port; do
            [[ -n "${active_port}" ]] || continue
            ufw allow "${active_port}/tcp" comment "temp-ssh-bootstrap" >/dev/null
            log_warn "Kept active SSH port ${active_port}/tcp open (--skip-ssh-lockdown). Remove rule after hardening SSH."
        done < <(get_active_ssh_ports)
    fi

    # Install ufw-docker BEFORE route rules (never swallow failure!)
    install_ufw_docker

    # Docker published ports undergo PREROUTING DNAT -> destination IP in FORWARD is the container IP,
    # NOT ${MONITOR_TS_IP}. Using 'ufw route allow in on tailscale0 proto tcp to any port <P>'
    # plus Docker's host bind (${MONITOR_TS_IP}:<P>:<P>) strictly isolates dashboards to tailscale0.
    ufw route allow in on tailscale0 proto tcp to any port 3000 comment "nexlogiq-grafana" >/dev/null
    ufw route allow in on tailscale0 proto tcp to any port 3001 comment "nexlogiq-uptime-kuma" >/dev/null
    ufw route allow in on tailscale0 proto tcp to any port 9090 comment "nexlogiq-prometheus" >/dev/null
    # Allow Prometheus / Uptime Kuma egress from Docker bridges to Tailscale mesh nodes
    ufw route allow out on tailscale0 from 172.16.0.0/12 to 100.64.0.0/10 proto tcp \
        comment "nexlogiq-monitor-scrape" >/dev/null

    ufw --force enable >/dev/null
    ufw reload >/dev/null
    log_ok "UFW and ufw-docker active with strict Tailscale-only ingress & post-DNAT route rules."
}

deploy_observability_stack() {
    log_phase "9/12" "Hardened Observability Stack Deployment (${OBSERVABILITY_DIR})"
    if (( SKIP_STACK )); then
        log_info "Observability stack skipped (--skip-stack)."
        return 0
    fi
    if (( DRY_RUN )); then
        log_info "[DRY ] Would deploy Prometheus (dir-mounted targets/, UID 65534), Grafana (Docker secret file, UID 472), Uptime Kuma (cap_drop ALL)."
        return 0
    fi

    local user_group
    user_group="$(get_user_group "${TARGET_USER}")"

    mkdir -p \
        "${TARGETS_DIR}" \
        "${OBSERVABILITY_DIR}/prometheus/data" \
        "${OBSERVABILITY_DIR}/grafana/data" \
        "${OBSERVABILITY_DIR}/grafana/provisioning/datasources" \
        "${OBSERVABILITY_DIR}/uptime-kuma/data" \
        "${OBSERVABILITY_DIR}/secrets"

    # Auto-migrate legacy v1 single-file targets.json if present
    local legacy_targets="${OBSERVABILITY_DIR}/prometheus/targets.json"
    if [[ -f "${legacy_targets}" && ! -f "${TARGETS_FILE}" ]]; then
        cp -p "${legacy_targets}" "${TARGETS_FILE}"
        mv -f "${legacy_targets}" "${legacy_targets}.migrated.bak"
        log_warn "Migrated legacy single-file ${legacy_targets} -> ${TARGETS_FILE}."
    fi

    if [[ ! -f "${TARGETS_FILE}" ]]; then
        printf '[]\n' > "${TARGETS_FILE}"
    fi

    # Write Grafana secret file atomically (mode 0400, owner 472:472) — never exposed in docker inspect env!
    chown "root:${NEXLOGIQ_GRAFANA_GID}" "${OBSERVABILITY_DIR}/secrets"
    chmod 0750 "${OBSERVABILITY_DIR}/secrets"
    if [[ -n "${GRAFANA_PASSWORD}" ]]; then
        local tmp_secret
        tmp_secret="$(mktemp "${OBSERVABILITY_DIR}/secrets/.grafana_admin_password.tmp.XXXXXX")"
        nexlogiq_register_cleanup "${tmp_secret}"
        chmod 0400 "${tmp_secret}"
        printf '%s' "${GRAFANA_PASSWORD}" > "${tmp_secret}"
        chown "${NEXLOGIQ_GRAFANA_UID}:${NEXLOGIQ_GRAFANA_GID}" "${tmp_secret}"
        mv -f "${tmp_secret}" "${GRAFANA_SECRET_FILE}"
        log_ok "Wrote Grafana secret file atomically (${GRAFANA_SECRET_FILE}, 0400, 472:472)."
        if [[ -s "${OBSERVABILITY_DIR}/grafana/data/grafana.db" ]]; then
            log_warn "Note: Grafana ignores GF_SECURITY_ADMIN_PASSWORD__FILE once grafana.db exists. To rotate password on an existing DB, run: sudo docker exec -it nexlogiq-grafana grafana cli admin reset-admin-password <new>"
        fi
    fi

    cat > "${OBSERVABILITY_DIR}/prometheus/prometheus.yml" <<'EOF'
global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  - job_name: "nexlogiq-nodes"
    file_sd_configs:
      - files:
          - "/etc/prometheus/targets/targets.json"
        refresh_interval: 15s
EOF

    cat > "${OBSERVABILITY_DIR}/grafana/provisioning/datasources/prometheus.yml" <<'EOF'
apiVersion: 1

datasources:
  - name: Nexlogiq Prometheus
    type: prometheus
    access: proxy
    url: http://prometheus:9090
    isDefault: true
    editable: false
EOF

    cat > "${OBSERVABILITY_DIR}/docker-compose.yml" <<EOF
services:
  prometheus:
    image: ${PROMETHEUS_IMAGE}
    container_name: nexlogiq-prometheus
    user: "${NEXLOGIQ_PROMETHEUS_UID}:${NEXLOGIQ_PROMETHEUS_GID}"
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 384m
    cpus: 0.75
    command:
      - "--config.file=/etc/prometheus/prometheus.yml"
      - "--storage.tsdb.path=/prometheus"
      - "--storage.tsdb.retention.time=7d"
      - "--storage.tsdb.retention.size=2GB"
    ports:
      - "${MONITOR_TS_IP}:9090:9090"
    volumes:
      - ./prometheus/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - ./prometheus/targets:/etc/prometheus/targets:ro
      - ./prometheus/data:/prometheus
    networks:
      - observability_net
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

  grafana:
    image: ${GRAFANA_IMAGE}
    container_name: nexlogiq-grafana
    user: "${NEXLOGIQ_GRAFANA_UID}:${NEXLOGIQ_GRAFANA_GID}"
    restart: unless-stopped
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 256m
    cpus: 0.50
    tmpfs:
      - /tmp
    secrets:
      - grafana_admin_password
    environment:
      - GF_SECURITY_ADMIN_USER=${GRAFANA_ADMIN_USER}
      - GF_SECURITY_ADMIN_PASSWORD__FILE=/run/secrets/grafana_admin_password
      - GF_USERS_ALLOW_SIGN_UP=false
      - GF_AUTH_ANONYMOUS_ENABLED=false
      - GF_ANALYTICS_REPORTING_ENABLED=false
      - GF_ANALYTICS_CHECK_FOR_UPDATES=false
      - GF_LOG_LEVEL=warn
    ports:
      - "${MONITOR_TS_IP}:3000:3000"
    volumes:
      - ./grafana/data:/var/lib/grafana
      - ./grafana/provisioning:/etc/grafana/provisioning:ro
    depends_on:
      - prometheus
    networks:
      - observability_net
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

  uptime-kuma:
    image: ${UPTIME_KUMA_IMAGE}
    container_name: nexlogiq-uptime-kuma
    restart: unless-stopped
    cap_drop:
      - ALL
    # HTTP/HTTPS/TCP/DNS monitors work with cap_drop ALL.
    # Add cap_add: [NET_RAW] ONLY if ICMP ping monitors are required.
    security_opt:
      - no-new-privileges:true
    mem_limit: 256m
    cpus: 0.50
    ports:
      - "${MONITOR_TS_IP}:3001:3001"
    volumes:
      - ./uptime-kuma/data:/app/data
    networks:
      - observability_net
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"

secrets:
  grafana_admin_password:
    file: ./secrets/grafana_admin_password

networks:
  observability_net:
    driver: bridge
    name: nexlogiq-observability
EOF

    # Strict least-privilege ownership & traversal bits aligned to container UIDs (safe under umask 027)
    chown -R "${TARGET_USER}:${user_group}" "${OBSERVABILITY_DIR}"
    chmod 0755 "${OBSERVABILITY_DIR}" "${OBSERVABILITY_DIR}/prometheus" "${OBSERVABILITY_DIR}/grafana" \
               "${OBSERVABILITY_DIR}/grafana/provisioning" "${OBSERVABILITY_DIR}/grafana/provisioning/datasources" \
               "${OBSERVABILITY_DIR}/uptime-kuma"

    chown -R "${NEXLOGIQ_PROMETHEUS_UID}:${NEXLOGIQ_PROMETHEUS_GID}" "${OBSERVABILITY_DIR}/prometheus/data" "${TARGETS_DIR}"
    chmod 0750 "${OBSERVABILITY_DIR}/prometheus/data"
    chmod 0755 "${TARGETS_DIR}"
    chown "${NEXLOGIQ_PROMETHEUS_UID}:${NEXLOGIQ_PROMETHEUS_GID}" "${OBSERVABILITY_DIR}/prometheus/prometheus.yml" "${TARGETS_FILE}"
    chmod 0640 "${OBSERVABILITY_DIR}/prometheus/prometheus.yml" "${TARGETS_FILE}"

    chown -R "${NEXLOGIQ_GRAFANA_UID}:${NEXLOGIQ_GRAFANA_GID}" "${OBSERVABILITY_DIR}/grafana/data"
    chmod 0750 "${OBSERVABILITY_DIR}/grafana/data"
    chown "${NEXLOGIQ_GRAFANA_UID}:${NEXLOGIQ_GRAFANA_GID}" "${OBSERVABILITY_DIR}/grafana/provisioning/datasources/prometheus.yml"
    chmod 0640 "${OBSERVABILITY_DIR}/grafana/provisioning/datasources/prometheus.yml"

    chown "root:${NEXLOGIQ_GRAFANA_GID}" "${OBSERVABILITY_DIR}/secrets"
    chmod 0750 "${OBSERVABILITY_DIR}/secrets"
    chown "${NEXLOGIQ_GRAFANA_UID}:${NEXLOGIQ_GRAFANA_GID}" "${GRAFANA_SECRET_FILE}"
    chmod 0400 "${GRAFANA_SECRET_FILE}"

    chown -R root:root "${OBSERVABILITY_DIR}/uptime-kuma/data"
    chmod 0700 "${OBSERVABILITY_DIR}/uptime-kuma/data"
    chmod 0640 "${OBSERVABILITY_DIR}/docker-compose.yml"

    (
        cd "${OBSERVABILITY_DIR}" || exit 1
        docker compose config -q
        docker compose up -d
    )
    log_ok "Observability stack active (Prometheus :9090, Grafana :3000, Uptime Kuma :3001 on ${MONITOR_TS_IP})."
}

harden_ssh_monitor() {
    log_phase "10/12" "Zero-Trust SSH Hardening (00-nexlogiq.conf + FreeBind + Tailnet)"
    if (( SKIP_SSH_LOCKDOWN )); then
        log_warn "SSH hardening skipped (--skip-ssh-lockdown)."
        return 0
    fi
    if (( DRY_RUN )); then
        log_info "[DRY ] Would enroll TOTP (unless --skip-mfa-enroll/non-TTY), write ${NEXLOGIQ_DEFAULT_SSH_DROPIN} (ListenAddress ${MONITOR_TS_IP}, AllowUsers ${TARGET_USER}), configure ssh.socket FreeBind=yes + tailscaled ordering, validate sshd -T & ss -ltn."
        return 0
    fi

    local user_home user_group
    user_home="$(get_user_home "${TARGET_USER}")"
    user_group="$(get_user_group "${TARGET_USER}")"
    local ga_file="${user_home}/.google_authenticator"
    local mfa_ready="false"

    if [[ -s "${ga_file}" ]]; then
        mfa_ready="true"
        chown "${TARGET_USER}:${user_group}" "${ga_file}"
        chmod 0400 "${ga_file}"
        log_ok "Existing Google Authenticator config detected for '${TARGET_USER}'."
    elif (( ! SKIP_MFA_ENROLL )) && [[ -t 0 ]]; then
        log_info "Enrolling TOTP MFA for '${TARGET_USER}' — scan QR code and store scratch codes securely!"
        su - "${TARGET_USER}" -c "google-authenticator -t -d -f -r 3 -R 30 -w 3 -Q UTF8"
        [[ -s "${ga_file}" ]] || die "TOTP enrollment failed to create ${ga_file}."
        chown "${TARGET_USER}:${user_group}" "${ga_file}"
        chmod 0400 "${ga_file}"
        mfa_ready="true"
    else
        log_warn "Skipping TOTP enrollment (no TTY or --skip-mfa-enroll). Run common/enable_mfa.sh later to enforce MFA."
    fi

    configure_ssh_hardened "${TARGET_USER}" "${SSH_PORT}" "${MONITOR_TS_IP}" "${TARGET_USER}" \
        "${mfa_ready}" "${REQUIRE_PASSWORD}" "${DISABLE_IPV6}"
}

print_summary() {
    local ts_display="${MONITOR_TS_IP:-<MONITOR_TS_IP>}"
    printf "\n%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
    if (( DRY_RUN )); then
        log_ok "Monitor Node dry-run completed cleanly. Zero changes were made."
    else
        log_ok "Monitor Node ('The Watchtower') provisioned successfully!"
    fi
    cat <<EOF

Watchtower Endpoints (Tailscale-only — unreachable from public internet):
  - Grafana      : http://${ts_display}:3000  (user: ${GRAFANA_ADMIN_USER})
  - Uptime Kuma  : http://${ts_display}:3001
  - Prometheus   : http://${ts_display}:9090
  - Targets File : ${TARGETS_FILE}  (directory bind-mounted for atomic reload)
  - Grafana Pass : ${GRAFANA_SECRET_FILE}  (0400, 472:472 Docker secret; NOT in docker inspect)

Next Steps:
  1. Open a NEW terminal and verify SSH login BEFORE closing this session:
       ssh -p ${SSH_PORT} ${TARGET_USER}@${ts_display}
  2. If MFA was deferred, enroll and enable it using the unified script:
       sudo bash ${REPO_ROOT}/common/enable_mfa.sh --user ${TARGET_USER}
  3. On each Core Node ("The Fortress"), enable Tailscale-locked telemetry:
       sudo bash ${REPO_ROOT}/core-node/enable_telemetry.sh --monitor-ip ${ts_display} --port 9100
  4. On this Monitor Node, register Core Nodes atomically (zero restart):
       sudo bash ${REPO_ROOT}/monitor-node/add_target.sh --ip <CORE_TS_IP> --port 9100 --alias fortress-arm-01 --role core --env production
EOF
    printf "%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
}

main() {
    parse_args "$@"
    print_banner
    preflight_checks

    log_phase "1/12" "System Update, Base Tooling, Chrony NTP & Unattended Upgrades"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install base packages, enable chrony, configure unattended-upgrades (reboot=${AUTO_REBOOT} at ${AUTO_REBOOT_TIME})."
    else
        install_base_packages
        configure_unattended_upgrades "${AUTO_REBOOT_TIME}" "${AUTO_REBOOT}"
    fi

    log_phase "2/12" "Admin User Provisioning & Sanitized SSH Key Import"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would ensure '${TARGET_USER}' in sudo and import sanitized authorized_keys."
    else
        ensure_admin_user "${TARGET_USER}" "${ADMIN_PASSWORD}" "false"
        discover_and_install_ssh_keys "${TARGET_USER}"
    fi

    log_phase "3/12" "Hardware-Aware Swap Allocation (dd method, chmod 600)"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would configure ${DETECTED_SWAP_GB}GB /swapfile using dd (btrfs NOCOW aware)."
    else
        configure_swap "${DETECTED_SWAP_GB}"
    fi

    log_phase "4/12" "Kernel Tuning, ulimits, UFW IPv6 Sync & journald Cap (100MB)"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would write /etc/sysctl.d/99-nexlogiq.conf (swappiness=${DETECTED_SWAPPINESS}, disable_ipv6=${DISABLE_IPV6}) and journald cap."
    else
        configure_sysctl_and_limits "${DETECTED_SWAPPINESS}" "${DETECTED_VFS_CACHE_PRESSURE}" "${DISABLE_IPV6}"
        configure_journald_limits "100M" "50M" "14day"
    fi

    log_phase "5/12" "Docker Engine, Compose v2 & Log Rotation"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install Docker Engine (dynamic APT repo) & merge /etc/docker/daemon.json (no-new-privileges=true, add_to_group=${ADD_TO_DOCKER_GROUP})."
    else
        install_docker "${TARGET_USER}" "${ADD_TO_DOCKER_GROUP}" "true"
    fi

    log_phase "6/12" "Tailscale Mesh VPN & Docker Boot-Ordering Drop-In"
    if (( DRY_RUN )); then
        MONITOR_TS_IP="${MONITOR_TS_IP:-100.64.0.20}"
        log_info "[DRY ] Would install Tailscale (official APT repo), verify IPv4, and configure docker.service wait-for-tailscale drop-in."
    else
        install_tailscale "${TAILSCALE_AUTHKEY}" "true"
        if [[ -z "${MONITOR_TS_IP}" ]]; then
            MONITOR_TS_IP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
        fi
        valid_tailscale_ipv4 "${MONITOR_TS_IP}" || \
            die "Unable to resolve valid Monitor Node Tailscale IPv4 (got '${MONITOR_TS_IP}')."
        configure_tailscale_service_dropin "docker.service" "${MONITOR_TS_IP}" 60 "false"
        log_ok "Monitor Node Tailscale IPv4: ${MONITOR_TS_IP}"
    fi

    configure_firewall_monitor

    log_phase "8/12" "Active IPS (CrowdSec + iptables bouncer + journald acquisition)"
    if (( SKIP_CROWDSEC )); then
        log_info "CrowdSec skipped (--skip-crowdsec)."
    elif (( DRY_RUN )); then
        log_info "[DRY ] Would install CrowdSec via official APT repo, acquis.d journald rule & DOCKER-USER bouncer hook."
    else
        install_crowdsec "true"
    fi

    deploy_observability_stack
    harden_ssh_monitor

    log_phase "11/12" "Forensic Auditing (auditd) & Self-Healing Watchdog (Monit)"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would load auditd rules (watching ${TARGETS_DIR}) and Monit drop-in (profile=monitor, Docker /_ping + tailscaled)."
    else
        if (( ! SKIP_STACK )) && [[ -d "${TARGETS_DIR}" ]]; then
            configure_auditd "${TARGETS_DIR}"
        else
            configure_auditd
        fi
        configure_monit "monitor"
    fi

    log_phase "12/12" "Custom Nexlogiq ASCII MOTD Banner"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install /etc/update-motd.d/99-nexlogiq (preserves reboot-required notice)."
    else
        configure_motd "MONITOR NODE" "THE WATCHTOWER"
    fi

    print_summary
}

main "$@"
