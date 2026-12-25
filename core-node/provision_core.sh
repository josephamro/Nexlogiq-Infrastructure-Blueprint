#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Core Node Provisioning Engine
# File: core-node/provision_core.sh
# Version: 2.0.0
# Role: "The Fortress" — Hardened production application node (Coolify / Docker
#       / Traefik / n8n / AI services) with Phase-1 key-only SSH, Tailscale,
#       UFW+ufw-docker, CrowdSec IPS, auditd forensics, Monit watchdog, and MOTD.
# Compatible with: Ubuntu 22.04 / 24.04 LTS & Debian 12 (AMD64 & ARM64)
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

TARGET_USER="${TARGET_USER:-}"
SSH_PORT="${SSH_PORT:-}"
SWAP_GB="${SWAP_SIZE_GB:-auto}"
DISABLE_IPV6="${NEXLOGIQ_DISABLE_IPV6}"
ADD_TO_DOCKER_GROUP="${NEXLOGIQ_ADD_TO_DOCKER_GROUP}"
ALLOW_PUBLIC_WEB="${ALLOW_PUBLIC_WEB:-true}"
ALLOW_TAILSCALE_DIRECT_UDP="${ALLOW_TAILSCALE_DIRECT_UDP:-true}"
AUTO_REBOOT="${NEXLOGIQ_AUTO_REBOOT}"
AUTO_REBOOT_TIME="${AUTO_REBOOT_TIME:-03:00}"
DOCKER_NO_NEW_PRIVILEGES="${DOCKER_NO_NEW_PRIVILEGES:-false}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
TAILSCALE_AUTHKEY="${TAILSCALE_AUTHKEY:-}"

SKIP_CROWDSEC=0
NON_INTERACTIVE=0
DRY_RUN=0

print_banner() {
    printf "%b" "${C_CYAN}"
    cat <<'EOF'
 _   _ _______   ___     ___   ____ ___ ___      _    ___
| \ | | ____\ \ / / |   / _ \ / ___|_ _/ _ \    / \  |_ _|
|  \| |  _|  \ V /| |  | | | | |  _ | | | | |  / _ \  | |
| |\  | |___  | | | |__| |_| | |_| || | |_| | / ___ \ | |
|_| \_|_____| |_| |_____\___/ \____|___\__\_\/_/   \_\___|

        THE FORTRESS // CORE NODE PROVISIONING ENGINE (v2.0.0)
EOF
    printf "%b\n" "${C_RESET}"
}

usage() {
    cat <<EOF
Usage: sudo bash ./core-node/provision_core.sh [OPTIONS]

Provisions and hardens a Core Node ("The Fortress") running Ubuntu 22.04/24.04
or Debian 12 (AMD64/ARM64). Supports both CLI flags and environment variables.

Options:
  --user <NAME>            Non-root admin username (created if missing)
  --ssh-port <PORT>        Custom SSH port (1-65535; forbids 80,443,2812,3000,3001,9090,9100)
  --swap-gb <N|auto>       Swap size in GB (0 disables; auto tunes from RAM)
  --disable-ipv6           Disable IPv6 on non-loopback interfaces & sync UFW IPV6=no
  --allow-docker-group     Add admin user to docker group (root-equivalent privilege)
  --no-public-web          Restrict ports 80/443 strictly to tailscale0 instead of public
  --no-tailscale-udp       Do not open UDP 41641 for direct WireGuard peering
  --no-auto-reboot         Disable automatic security-update reboots
  --reboot-time <HH:MM>    Unattended-upgrades reboot time (default: 03:00)
  --skip-crowdsec          Skip CrowdSec IPS installation
  --non-interactive        Fail instead of prompting for missing values
  --dry-run                Validate inputs & print planned phases without modifying host
  --version                Print version and exit
  -h, --help               Show this help message and exit

Optional environment variables:
  ADMIN_PASSWORD               Admin sudo user password (min 12 chars)
  TAILSCALE_AUTHKEY            Auth key for unattended Tailscale join
  UFW_DOCKER_URL               Override ufw-docker download URL
  UFW_DOCKER_SHA256            Required SHA-256 checksum for ufw-docker download
  ALLOW_UNPINNED_UFW_DOCKER    true|false override (default: false; not recommended)
  UFW_DOCKER_OFFLINE_FALLBACK  true|false fallback DOCKER-USER rules if offline
  MONIT_MAILSERVER / MONIT_ALERT_EMAIL
  AUDITD_IMMUTABLE=true        Lock auditd rules until reboot (-e 2)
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
            --swap-gb)
                [[ $# -ge 2 ]] || { log_err "Missing value for --swap-gb"; exit 2; }
                SWAP_GB="$2"; shift 2 ;;
            --disable-ipv6)
                DISABLE_IPV6="true"; shift ;;
            --allow-docker-group)
                ADD_TO_DOCKER_GROUP="true"; shift ;;
            --no-public-web)
                ALLOW_PUBLIC_WEB="false"; shift ;;
            --no-tailscale-udp)
                ALLOW_TAILSCALE_DIRECT_UDP="false"; shift ;;
            --no-auto-reboot)
                AUTO_REBOOT="false"; shift ;;
            --reboot-time)
                [[ $# -ge 2 ]] || { log_err "Missing value for --reboot-time"; exit 2; }
                AUTO_REBOOT_TIME="$2"; shift 2 ;;
            --skip-crowdsec)
                SKIP_CROWDSEC=1; shift ;;
            --non-interactive)
                NON_INTERACTIVE=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "provision_core.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
}

preflight() {
    log_phase "0/11" "Pre-flight Checks & Input Validation"
    if (( ! DRY_RUN )); then
        require_root
        init_logging "provision-core"
    elif [[ "${EUID}" -ne 0 ]]; then
        log_warn "Running --dry-run without root (validation mode)."
    fi
    check_supported_os

    local -a forbidden_ports=(80 443 2812 3000 3001 9090 9100)

    if [[ -z "${TARGET_USER}" ]]; then
        (( NON_INTERACTIVE )) && { log_err "--user is required in --non-interactive mode."; exit 2; }
        prompt_username "Enter non-root admin username" TARGET_USER
    fi
    valid_username "${TARGET_USER}" || { log_err "Invalid or reserved username: ${TARGET_USER}"; exit 2; }

    if [[ -z "${SSH_PORT}" ]]; then
        (( NON_INTERACTIVE )) && { log_err "--ssh-port is required in --non-interactive mode."; exit 2; }
        prompt_port "Enter custom SSH port (e.g. 2222)" SSH_PORT "${forbidden_ports[@]}"
    fi
    valid_port "${SSH_PORT}" "${forbidden_ports[@]}" || \
        { log_err "Invalid or reserved SSH port '${SSH_PORT}' (cannot conflict with 80,443,2812,3000,3001,9090,9100 or have leading zeros)."; exit 2; }

    valid_reboot_time "${AUTO_REBOOT_TIME}" || { log_err "Invalid --reboot-time '${AUTO_REBOOT_TIME}' (expected HH:MM)."; exit 2; }
    detect_swap_and_vm_defaults "${SWAP_GB}"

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

    log_ok "Validated Core Node config: user='${TARGET_USER}', ssh_port='${SSH_PORT}', swap='${DETECTED_SWAP_GB}GB', public_web='${ALLOW_PUBLIC_WEB}', disable_ipv6='${DISABLE_IPV6}'."
}

configure_firewall_core() {
    log_phase "7/11" "UFW Default-Deny Firewall & ufw-docker Bypass Seal"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install ufw-docker, enforce default deny incoming/routed, allow SSH ${SSH_PORT}/tcp, public_web=${ALLOW_PUBLIC_WEB}, ts_udp=${ALLOW_TAILSCALE_DIRECT_UDP}."
        return 0
    fi

    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw default deny routed >/dev/null

    if [[ "${ALLOW_TAILSCALE_DIRECT_UDP}" == "true" ]]; then
        ufw allow 41641/udp comment "tailscale-wireguard" >/dev/null
    fi

    # Temporary SSH ingress on chosen port until operator completes Tailscale-only lockdown
    ufw allow "${SSH_PORT}/tcp" comment "nexlogiq-ssh-bootstrap" >/dev/null
    ufw allow in on tailscale0 to any port "${SSH_PORT}" proto tcp comment "nexlogiq-ssh-tailnet" >/dev/null

    # Install ufw-docker BEFORE adding post-DNAT route rules
    install_ufw_docker

    if [[ "${ALLOW_PUBLIC_WEB}" == "true" ]]; then
        ufw route allow proto tcp to any port 80 comment "nexlogiq-http-public" >/dev/null
        ufw route allow proto tcp to any port 443 comment "nexlogiq-https-public" >/dev/null
    else
        ufw route allow in on tailscale0 proto tcp to any port 80 comment "nexlogiq-http-tailnet" >/dev/null
        ufw route allow in on tailscale0 proto tcp to any port 443 comment "nexlogiq-https-tailnet" >/dev/null
    fi

    ufw --force enable >/dev/null
    ufw reload >/dev/null
    log_ok "UFW and ufw-docker active (public_web=${ALLOW_PUBLIC_WEB}, tailscale_udp=${ALLOW_TAILSCALE_DIRECT_UDP})."
}

print_summary() {
    printf "\n%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
    if (( DRY_RUN )); then
        log_ok "Core Node dry-run completed cleanly. Zero changes were made."
    else
        log_ok "Core Node ('The Fortress') provisioned successfully!"
    fi
    cat <<EOF

Next Steps:
  1. Open a NEW terminal and verify key-only SSH login BEFORE closing this session:
       ssh -p ${SSH_PORT} ${TARGET_USER}@<PUBLIC_OR_TAILSCALE_IP>
  2. Connect Tailscale (if not yet authenticated):
       sudo tailscale up --ssh=false
  3. (Optional) Restrict SSH in your Cloud Firewall (OCI Security List) to your VPN / close port ${SSH_PORT} publicly.
  4. Enable Phase-2 SSH TOTP MFA (unified script):
       sudo bash ${REPO_ROOT}/common/enable_mfa.sh --user ${TARGET_USER}
  5. Enable Zero-Trust node_exporter telemetry bound to tailscale0:
       sudo bash ${REPO_ROOT}/core-node/enable_telemetry.sh --monitor-ip <MONITOR_TS_IP> --port 9100
  6. On Monitor Node ("The Watchtower"), register this Core Node:
       sudo bash ${REPO_ROOT}/monitor-node/add_target.sh --ip <CORE_TS_IP> --port 9100 --alias <ALIAS> --role core --env production
EOF
    printf "%b==============================================================================%b\n" "${C_GREEN}" "${C_RESET}"
}

main() {
    parse_args "$@"
    print_banner
    preflight

    log_phase "1/11" "System Update, Base Tooling, Chrony NTP & Unattended Upgrades"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install base packages, enable chrony, configure unattended-upgrades (reboot=${AUTO_REBOOT} at ${AUTO_REBOOT_TIME})."
    else
        install_base_packages
        configure_unattended_upgrades "${AUTO_REBOOT_TIME}" "${AUTO_REBOOT}"
    fi

    log_phase "2/11" "Admin User Provisioning & Sanitized SSH Key Import"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would ensure '${TARGET_USER}' in sudo and import sanitized authorized_keys."
    else
        ensure_admin_user "${TARGET_USER}" "${ADMIN_PASSWORD}" "false"
        discover_and_install_ssh_keys "${TARGET_USER}"
    fi

    log_phase "3/11" "Hardware-Aware Swap Allocation (dd method, chmod 600)"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would configure ${DETECTED_SWAP_GB}GB /swapfile using dd (btrfs NOCOW aware)."
    else
        configure_swap "${DETECTED_SWAP_GB}"
    fi

    log_phase "4/11" "Kernel Tuning, ulimits, UFW IPv6 Sync & journald Cap (100MB)"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would write /etc/sysctl.d/99-nexlogiq.conf (swappiness=${DETECTED_SWAPPINESS}, disable_ipv6=${DISABLE_IPV6}) and journald cap."
    else
        configure_sysctl_and_limits "${DETECTED_SWAPPINESS}" "${DETECTED_VFS_CACHE_PRESSURE}" "${DISABLE_IPV6}"
        configure_journald_limits "100M" "50M" "14day"
    fi

    log_phase "5/11" "Docker Engine, Compose v2 & Log Rotation"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install Docker Engine (dynamic APT repo) & merge /etc/docker/daemon.json (add_to_group=${ADD_TO_DOCKER_GROUP})."
    else
        install_docker "${TARGET_USER}" "${ADD_TO_DOCKER_GROUP}" "${DOCKER_NO_NEW_PRIVILEGES}"
    fi

    log_phase "6/11" "Tailscale Mesh VPN (Official APT Repository)"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install Tailscale via official APT repo and enable tailscaled."
    else
        install_tailscale "${TAILSCALE_AUTHKEY}" "$( [[ -n "${TAILSCALE_AUTHKEY}" ]] && echo true || echo false )"
    fi

    configure_firewall_core

    log_phase "8/11" "Active IPS (CrowdSec + iptables bouncer + journald acquisition)"
    if (( SKIP_CROWDSEC )); then
        log_info "CrowdSec skipped (--skip-crowdsec)."
    elif (( DRY_RUN )); then
        log_info "[DRY ] Would install CrowdSec via official APT repo, acquis.d journald rule & DOCKER-USER bouncer hook."
    else
        install_crowdsec "true"
    fi

    log_phase "9/11" "Phase-1 SSH Hardening (00-nexlogiq.conf, sshd -T & ss verification)"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would harden SSH on port ${SSH_PORT} (key-only, modern crypto, disables ssh.socket, rollback-safe)."
    else
        configure_ssh_hardened "${TARGET_USER}" "${SSH_PORT}" "" "${TARGET_USER}" "false" "false" "${DISABLE_IPV6}"
    fi

    log_phase "10/11" "Forensic Auditing (auditd) & Self-Healing Watchdog (Monit)"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would load auditd rules and Monit drop-in (profile=core, Docker /_ping check)."
    else
        configure_auditd
        configure_monit "core"
    fi

    log_phase "11/11" "Custom Nexlogiq ASCII MOTD Banner"
    if (( DRY_RUN )); then
        log_info "[DRY ] Would install /etc/update-motd.d/99-nexlogiq (preserves reboot-required notice)."
    else
        configure_motd "CORE NODE" "THE FORTRESS"
    fi

    print_summary
}

main "$@"
