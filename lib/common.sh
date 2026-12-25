#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Unified Shared Library
# File: lib/common.sh
# Version: 2.0.0
# Role: Single source of truth for defensive runtime posture, validation,
#       APT locking, Tailscale ordering, UFW/ufw-docker rules, CrowdSec IPS,
#       auditd forensics, Monit watchdog, SSH/PAM hardening, and MOTD.
# Compatible with: Ubuntu 22.04 / 24.04 LTS & Debian 12 (AMD64 & ARM64)
# ==============================================================================

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    echo "lib/common.sh is a shared library and must be sourced, not executed." >&2
    exit 1
fi

if [[ -n "${_NEXLOGIQ_COMMON_LOADED:-}" ]]; then
    return 0
fi
readonly _NEXLOGIQ_COMMON_LOADED=1

readonly NEXLOGIQ_BLUEPRINT_VERSION="2.0.0"
readonly NEXLOGIQ_DEFAULT_SSH_DROPIN="/etc/ssh/sshd_config.d/00-nexlogiq.conf"
readonly NEXLOGIQ_LEGACY_MONITOR_DROPIN="/etc/ssh/sshd_config.d/00-nexlogiq-hardening.conf"
readonly NEXLOGIQ_PAM_SSHD="/etc/pam.d/sshd"
readonly NEXLOGIQ_SSH_SOCKET_DROPIN="/etc/systemd/system/ssh.socket.d/99-nexlogiq.conf"
readonly NEXLOGIQ_SSH_SERVICE_DROPIN="/etc/systemd/system/ssh.service.d/10-nexlogiq-tailscale.conf"
# shellcheck disable=SC2034
readonly NEXLOGIQ_DOCKER_SERVICE_DROPIN="/etc/systemd/system/docker.service.d/10-nexlogiq-tailscale.conf"
readonly NEXLOGIQ_WAIT_TS_SCRIPT="/usr/local/lib/nexlogiq/wait-for-tailscale.sh"
readonly NEXLOGIQ_MIN_PASSWORD_LEN=12
# shellcheck disable=SC2034
readonly NEXLOGIQ_PROMETHEUS_UID="65534"
# shellcheck disable=SC2034
readonly NEXLOGIQ_PROMETHEUS_GID="65534"
# shellcheck disable=SC2034
readonly NEXLOGIQ_GRAFANA_UID="472"
# shellcheck disable=SC2034
readonly NEXLOGIQ_GRAFANA_GID="472"

NEXLOGIQ_APT_TIMEOUT_SEC="${NEXLOGIQ_APT_TIMEOUT_SEC:-300}"
# shellcheck disable=SC2034
NEXLOGIQ_SWAP_SIZE_GB="${SWAP_SIZE_GB:-auto}"
# shellcheck disable=SC2034
NEXLOGIQ_DISABLE_IPV6="${DISABLE_IPV6:-false}"
NEXLOGIQ_ADD_TO_DOCKER_GROUP="${ADD_TO_DOCKER_GROUP:-false}"
NEXLOGIQ_UFW_DOCKER_URL="${UFW_DOCKER_URL:-https://raw.githubusercontent.com/chaifeng/ufw-docker/master/ufw-docker}"
NEXLOGIQ_UFW_DOCKER_SHA256="${UFW_DOCKER_SHA256:-}"
NEXLOGIQ_ALLOW_UNPINNED_UFW_DOCKER="${ALLOW_UNPINNED_UFW_DOCKER:-false}"
NEXLOGIQ_UFW_DOCKER_OFFLINE_FALLBACK="${UFW_DOCKER_OFFLINE_FALLBACK:-false}"
NEXLOGIQ_AUDITD_IMMUTABLE="${AUDITD_IMMUTABLE:-false}"
NEXLOGIQ_AUTO_REBOOT="${AUTO_REBOOT:-true}"
NEXLOGIQ_AUTO_REBOOT_TIME="${AUTO_REBOOT_TIME:-03:00}"
NEXLOGIQ_MONIT_MAILSERVER="${MONIT_MAILSERVER:-}"
NEXLOGIQ_MONIT_ALERT_EMAIL="${MONIT_ALERT_EMAIL:-}"
NEXLOGIQ_MONIT_PORT="${MONIT_PORT:-2812}"
NEXLOGIQ_LOG_DIR="/var/log/nexlogiq"

# Colors (disabled when non-TTY or NO_COLOR set)
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    C_RESET='\033[0m'
    C_BLUE='\033[1;34m'
    C_GREEN='\033[1;32m'
    C_YELLOW='\033[1;33m'
    C_RED='\033[1;31m'
    C_CYAN='\033[1;36m'
    C_BOLD='\033[1m'
else
    # shellcheck disable=SC2034
    C_RESET='' C_BLUE='' C_GREEN='' C_YELLOW='' C_RED='' C_CYAN='' C_BOLD=''
fi

# Unified cleanup & trap registry
NEXLOGIQ_CLEANUP_PATHS=()
NEXLOGIQ_LOCK_FDS=()
# shellcheck disable=SC2034
NEXLOGIQ_DRY_RUN=0

nexlogiq_register_cleanup() {
    local path="$1"
    [[ -n "${path}" ]] && NEXLOGIQ_CLEANUP_PATHS+=("${path}")
}

nexlogiq_register_lock_fd() {
    local fd="$1"
    [[ -n "${fd}" ]] && NEXLOGIQ_LOCK_FDS+=("${fd}")
}

nexlogiq_cleanup() {
    local path="" fd=""
    for path in "${NEXLOGIQ_CLEANUP_PATHS[@]:-}"; do
        [[ -n "${path}" && -e "${path}" ]] && rm -rf -- "${path}" 2>/dev/null || true
    done
    for fd in "${NEXLOGIQ_LOCK_FDS[@]:-}"; do
        [[ -n "${fd}" ]] && exec {fd}>&- 2>/dev/null || true
    done
    unset ADMIN_PASSWORD GRAFANA_PASSWORD GF_SECURITY_ADMIN_PASSWORD TAILSCALE_AUTHKEY 2>/dev/null || true
}

nexlogiq_on_error() {
    local exit_code="$1"
    local line_no="$2"
    local cmd="${3:-unknown}"
    printf "%b[ERR ]%b Failed at line %s (exit %s): %s\n" \
        "${C_RED}" "${C_RESET}" "${line_no}" "${exit_code}" "${cmd}" >&2
}

nexlogiq_install_traps() {
    trap nexlogiq_cleanup EXIT
    trap 'nexlogiq_on_error "$?" "${LINENO}" "${BASH_COMMAND}"' ERR
}

nexlogiq_init_strict() {
    set -Eeuo pipefail
    IFS=$'\n\t'
    umask 027
    nexlogiq_install_traps
}

nexlogiq_make_tmpdir() {
    local dir
    dir="$(mktemp -d /tmp/nexlogiq.XXXXXX)"
    chmod 0700 "${dir}"
    nexlogiq_register_cleanup "${dir}"
    printf '%s\n' "${dir}"
}

# ------------------------------------------------------------------------------
# Logging
# ------------------------------------------------------------------------------
log_info()  { printf "%b[INFO]%b %s\n" "${C_BLUE}" "${C_RESET}" "$*"; }
log_ok()    { printf "%b[ OK ]%b %s\n" "${C_GREEN}" "${C_RESET}" "$*"; }
log_warn()  { printf "%b[WARN]%b %s\n" "${C_YELLOW}" "${C_RESET}" "$*" >&2; }
log_err()   { printf "%b[ERR ]%b %s\n" "${C_RED}" "${C_RESET}" "$*" >&2; }
log_phase() { printf "\n%b==> [%s] %s%b\n" "${C_CYAN}" "$1" "$2" "${C_RESET}"; }
log_step()  { printf "\n%b==> %s%b\n" "${C_CYAN}" "$*" "${C_RESET}"; }

die() {
    log_err "$*"
    exit 1
}

init_logging() {
    local log_name="$1"
    mkdir -p "${NEXLOGIQ_LOG_DIR}"
    chmod 0750 "${NEXLOGIQ_LOG_DIR}"
    local log_file
    log_file="${NEXLOGIQ_LOG_DIR}/${log_name}-$(date +%Y%m%d-%H%M%S).log"
    touch "${log_file}"
    chmod 0600 "${log_file}"
    exec > >(tee -a "${log_file}") 2>&1
    log_info "Logging session to ${log_file}"
}

# ------------------------------------------------------------------------------
# Validation Helpers (IFS-safe, octal-safe, overflow-safe)
# ------------------------------------------------------------------------------
valid_username() {
    local user="${1:-}"
    [[ "${user}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || return 1
    case "${user}" in
        root|daemon|bin|sys|sync|games|man|lp|mail|news|uucp|proxy|www-data|\
        backup|list|irc|_apt|nobody|systemd-network|systemd-resolve|\
        systemd-timesync|messagebus|syslog|sshd|postgres|redis|caddy|\
        traefik|prometheus|grafana|node_exporter)
            return 1 ;;
    esac
    return 0
}

valid_ipv4() {
    local ip="${1:-}"
    [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    local IFS='.'
    local -a octets=()
    read -r -a octets <<< "${ip}"
    [[ "${#octets[@]}" -eq 4 ]] || return 1
    local o=""
    for o in "${octets[@]}"; do
        [[ "${o}" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
        (( 10#${o} >= 0 && 10#${o} <= 255 )) || return 1
    done
    return 0
}

valid_tailscale_ipv4() {
    local ip="${1:-}"
    valid_ipv4 "${ip}" || return 1
    local IFS='.'
    local first="" second=""
    read -r first second _ _ <<< "${ip}"
    (( 10#${first} == 100 && 10#${second} >= 64 && 10#${second} <= 127 ))
}

valid_port() {
    local port="${1:-}"
    shift || true
    [[ "${port}" =~ ^(0|[1-9][0-9]*)$ ]] || return 1
    (( ${#port} <= 5 )) || return 1
    (( 10#${port} >= 1 && 10#${port} <= 65535 )) || return 1
    local forbidden=""
    for forbidden in "$@"; do
        [[ "${port}" == "${forbidden}" ]] && return 1
    done
    return 0
}

valid_ip_port() {
    local ep="${1:-}"
    [[ "${ep}" == *:* ]] || return 1
    local ip="${ep%:*}"
    local port="${ep##*:}"
    [[ "${ip}" != *:* ]] || return 1
    valid_ipv4 "${ip}" && valid_port "${port}"
}

valid_swap_gb() {
    local val="${1:-}"
    [[ "${val}" =~ ^(0|[1-9][0-9]*)$ ]] || return 1
    (( ${#val} <= 2 )) || return 1
    (( 10#${val} >= 0 && 10#${val} <= 64 ))
}

valid_label() {
    [[ "${1:-}" =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,63}$ ]]
}

valid_reboot_time() {
    local t="${1:-}"
    [[ "${t}" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]
}

# ------------------------------------------------------------------------------
# System & Environment Helpers
# ------------------------------------------------------------------------------
require_root() {
    if [[ "${EUID}" -ne 0 ]]; then
        die "This script must be run as root (use: sudo bash $0 ...)."
    fi
}

verify_command() {
    local cmd="$1"
    command -v "${cmd}" >/dev/null 2>&1 || die "Required command not found: ${cmd}"
}

verify_service() {
    local svc="$1"
    if ! systemctl is-active --quiet "${svc}"; then
        log_err "Service failed health check: ${svc}"
        systemctl status "${svc}" --no-pager -l >&2 || true
        die "Service '${svc}' is not active."
    fi
    log_ok "Service active: ${svc}"
}

get_user_home() {
    local user="$1"
    local home_dir=""
    home_dir="$(getent passwd "${user}" | cut -d: -f6 || true)"
    [[ -n "${home_dir}" ]] || return 1
    printf '%s\n' "${home_dir}"
}

get_user_group() {
    local user="$1"
    id -gn "${user}"
}

load_os_info() {
    OS_ID="unknown"
    OS_CODENAME=""
    OS_PRETTY_NAME="unknown"
    OS_VERSION_ID=""
    OS_ARCH="$(dpkg --print-architecture 2>/dev/null || uname -m)"
    if [[ -r /etc/os-release ]]; then
        OS_ID="$( (set -a; . /etc/os-release; printf '%s' "${ID:-unknown}") )"
        OS_CODENAME="$( (set -a; . /etc/os-release; printf '%s' "${VERSION_CODENAME:-}") )"
        OS_PRETTY_NAME="$( (set -a; . /etc/os-release; printf '%s' "${PRETTY_NAME:-unknown}") )"
        OS_VERSION_ID="$( (set -a; . /etc/os-release; printf '%s' "${VERSION_ID:-}") )"
    fi
    export OS_ID OS_CODENAME OS_PRETTY_NAME OS_VERSION_ID OS_ARCH
}

check_supported_os() {
    load_os_info
    log_info "Detected OS: ${OS_PRETTY_NAME} (${OS_ARCH})"
    case "${OS_ID}" in
        ubuntu|debian)
            [[ -n "${OS_CODENAME}" ]] || die "Unable to determine VERSION_CODENAME from /etc/os-release."
            ;;
        *)
            log_warn "Tested on Ubuntu 22.04/24.04 LTS and Debian 12; proceeding cautiously on '${OS_ID}'."
            ;;
    esac
}

wait_for_apt_locks() {
    local timeout="${1:-${NEXLOGIQ_APT_TIMEOUT_SEC}}"
    local elapsed=0
    local step=3
    local locks=(
        /var/lib/dpkg/lock-frontend
        /var/lib/dpkg/lock
        /var/lib/apt/lists/lock
        /var/cache/apt/archives/lock
    )
    if command -v fuser >/dev/null 2>&1; then
        while fuser "${locks[@]}" >/dev/null 2>&1; do
            if (( elapsed >= timeout )); then
                die "Timed out waiting for APT/DPKG locks after ${timeout}s."
            fi
            log_info "Waiting for APT/DPKG lock release (${elapsed}s/${timeout}s)..."
            sleep "${step}"
            elapsed=$(( elapsed + step ))
        done
    elif command -v flock >/dev/null 2>&1; then
        local lock=""
        for lock in "${locks[@]}"; do
            [[ -e "${lock}" ]] || continue
            while ! flock -n "${lock}" true 2>/dev/null; do
                if (( elapsed >= timeout )); then
                    die "Timed out waiting for APT lock ${lock} after ${timeout}s."
                fi
                log_info "Waiting for APT lock ${lock} (${elapsed}s/${timeout}s)..."
                sleep "${step}"
                elapsed=$(( elapsed + step ))
            done
        done
    fi
}

apt_update_once() {
    wait_for_apt_locks
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
}

apt_install() {
    wait_for_apt_locks
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
        -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold" \
        "$@"
}

apt_upgrade_system() {
    wait_for_apt_locks
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
        -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold"
}

detect_ram_mb() {
    local mem_kb=1048576
    if [[ -r /proc/meminfo ]]; then
        mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
    fi
    printf '%d\n' "$(( mem_kb / 1024 ))"
}

detect_swap_and_vm_defaults() {
    local requested="${1:-auto}"
    local mem_mb
    mem_mb="$(detect_ram_mb)"

    if [[ "${requested}" == "auto" || -z "${requested}" ]]; then
        if (( mem_mb <= 2048 )); then
            DETECTED_SWAP_GB=4
            DETECTED_SWAPPINESS=60
        elif (( mem_mb <= 8192 )); then
            DETECTED_SWAP_GB=4
            DETECTED_SWAPPINESS=20
        else
            DETECTED_SWAP_GB=8
            DETECTED_SWAPPINESS=10
        fi
    else
        valid_swap_gb "${requested}" || die "Invalid swap size '${requested}' (expected integer 0-64)."
        DETECTED_SWAP_GB="${requested}"
        if (( mem_mb <= 2048 )); then
            DETECTED_SWAPPINESS=60
        elif (( mem_mb <= 8192 )); then
            DETECTED_SWAPPINESS=20
        else
            DETECTED_SWAPPINESS=10
        fi
    fi
    # shellcheck disable=SC2034
    DETECTED_VFS_CACHE_PRESSURE=50
    log_info "RAM: ${mem_mb} MB | Swap target: ${DETECTED_SWAP_GB} GB | vm.swappiness=${DETECTED_SWAPPINESS}"
}

# ------------------------------------------------------------------------------
# Interactive Prompts
# ------------------------------------------------------------------------------
prompt_username() {
    local prompt_text="${1:-Enter non-root admin username}"
    local -n out_ref="$2"
    local val=""
    while true; do
        read -r -p "${prompt_text}: " val
        if valid_username "${val}"; then
            out_ref="${val}"
            return 0
        fi
        log_warn "Invalid/reserved username '${val}'. Use lowercase [a-z_][a-z0-9_-]{0,31}."
    done
}

prompt_port() {
    local prompt_text="$1"
    local -n out_ref="$2"
    shift 2
    local val=""
    while true; do
        read -r -p "${prompt_text}: " val
        if valid_port "${val}" "$@"; then
            out_ref="${val}"
            return 0
        fi
        log_warn "Invalid or reserved port '${val}' (integer 1-65535, no leading zeros)."
    done
}

prompt_double_password() {
    local label="$1"
    local -n out_ref="$2"
    local min_len="${3:-${NEXLOGIQ_MIN_PASSWORD_LEN}}"
    local p1="" p2=""
    while true; do
        read -r -s -p "${label} (min ${min_len} chars): " p1; echo
        if (( ${#p1} < min_len )); then
            log_warn "Password must be at least ${min_len} characters."
            continue
        fi
        read -r -s -p "Confirm ${label}: " p2; echo
        if [[ "${p1}" == "${p2}" ]]; then
            # shellcheck disable=SC2034
            out_ref="${p1}"
            unset p1 p2
            return 0
        fi
        log_warn "Passwords do not match. Try again."
    done
}

# ------------------------------------------------------------------------------
# Admin User & Authorized Keys Sanitization / Discovery
# ------------------------------------------------------------------------------
ensure_admin_user() {
    local user="$1"
    local password="${2:-}"
    local update_existing_pw="${3:-false}"

    if ! id "${user}" >/dev/null 2>&1; then
        [[ -n "${password}" ]] || die "Password is required to create new admin user '${user}'."
        useradd -m -s /bin/bash -G sudo "${user}"
        printf '%s:%s\n' "${user}" "${password}" | chpasswd
        log_ok "Created admin user '${user}' with sudo privileges."
    else
        usermod -aG sudo "${user}"
        if [[ "${update_existing_pw}" == "true" && -n "${password}" ]]; then
            printf '%s:%s\n' "${user}" "${password}" | chpasswd
            log_ok "Updated password and ensured sudo group for existing user '${user}'."
        else
            log_ok "User '${user}' exists; preserved current password and ensured sudo group."
        fi
    fi
}

sanitize_authorized_keys_file() {
    local src="$1"
    local dst="$2"
    [[ -f "${src}" && -s "${src}" ]] || { : > "${dst}"; return 0; }

    local valid_count=0 skipped_count=0 line=""
    local tmp_out
    tmp_out="$(mktemp)"
    nexlogiq_register_cleanup "${tmp_out}"

    local key_re='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+'
    local tmp_key=""
    if command -v ssh-keygen >/dev/null 2>&1; then
        tmp_key="$(mktemp)"
        nexlogiq_register_cleanup "${tmp_key}"
    fi

    while IFS= read -r line || [[ -n "${line}" ]]; do
        # Strip CR and leading/trailing spaces
        line="${line//$'\r'/}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "${line}" || "${line}" == \#* ]] && continue

        if [[ "${line}" =~ ${key_re} ]]; then
            if [[ -n "${tmp_key}" ]]; then
                printf '%s\n' "${line}" > "${tmp_key}"
                if ssh-keygen -l -f "${tmp_key}" >/dev/null 2>&1; then
                    printf '%s\n' "${line}" >> "${tmp_out}"
                    valid_count=$(( valid_count + 1 ))
                else
                    skipped_count=$(( skipped_count + 1 ))
                fi
            else
                printf '%s\n' "${line}" >> "${tmp_out}"
                valid_count=$(( valid_count + 1 ))
            fi
        else
            skipped_count=$(( skipped_count + 1 ))
        fi
    done < "${src}"
    [[ -n "${tmp_key}" ]] && rm -f "${tmp_key}"

    mv -f "${tmp_out}" "${dst}"
    if (( skipped_count > 0 )); then
        log_warn "Skipped ${skipped_count} non-standard/option-prefixed/invalid key line(s) in ${src} (e.g. cloud-init command= guards)."
    fi
    return 0
}

has_valid_authorized_key() {
    local auth_file="$1"
    [[ -s "${auth_file}" ]] || return 1
    grep -qE '^[[:space:]]*(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+' "${auth_file}"
}

discover_and_install_ssh_keys() {
    local target_user="$1"
    local target_home target_group
    target_home="$(get_user_home "${target_user}")" || die "Cannot resolve home directory for '${target_user}'."
    target_group="$(get_user_group "${target_user}")"
    local target_ssh_dir="${target_home}/.ssh"
    local target_auth="${target_ssh_dir}/authorized_keys"

    local work_dir
    work_dir="$(nexlogiq_make_tmpdir)"
    local combined="${work_dir}/combined_keys"
    : > "${combined}"

    local candidate_users=("${target_user}" "${SUDO_USER:-}" "ubuntu" "opc" "debian" "root")
    local u="" u_home="" src_file="" cand_out="" seen_files="|"
    for u in "${candidate_users[@]}"; do
        [[ -n "${u}" ]] || continue
        u_home="$(get_user_home "${u}" 2>/dev/null || true)"
        [[ -n "${u_home}" ]] || continue
        src_file="${u_home}/.ssh/authorized_keys"
        [[ "${seen_files}" == *"|${src_file}|"* ]] && continue
        seen_files="${seen_files}${src_file}|"
        [[ -s "${src_file}" ]] || continue
        cand_out="${work_dir}/cand_$(printf '%s' "${u}" | tr -c 'a-zA-Z0-9_' '_')"
        sanitize_authorized_keys_file "${src_file}" "${cand_out}"
        if [[ -s "${cand_out}" ]]; then
            log_info "Imported sanitized SSH key(s) from ${src_file}"
            cat "${cand_out}" >> "${combined}"
        fi
    done

    local dedup="${work_dir}/dedup_keys"
    awk 'NF && !seen[$0]++' "${combined}" > "${dedup}"

    if ! has_valid_authorized_key "${dedup}"; then
        die "No valid SSH public key found across ${candidate_users[*]}. Add your public key to ${target_auth} before hardening SSH."
    fi

    mkdir -p "${target_ssh_dir}"
    mv -f "${dedup}" "${target_auth}"
    chown -R "${target_user}:${target_group}" "${target_ssh_dir}"
    chmod 0700 "${target_ssh_dir}"
    chmod 0600 "${target_auth}"
    local key_count
    key_count="$(wc -l < "${target_auth}" | tr -d ' ')"
    log_ok "Installed ${key_count} unique verified SSH public key(s) for '${target_user}' (0700/0600)."
}

# ------------------------------------------------------------------------------
# Base Packages, Chrony, Unattended Upgrades, Journald, Swap & Kernel Tuning
# ------------------------------------------------------------------------------
install_base_packages() {
    log_info "Updating APT indexes and installing baseline tooling..."
    apt_upgrade_system
    apt_install \
        curl wget jq gnupg ca-certificates lsb-release psmisc \
        chrony ufw auditd audispd-plugins monit libpam-google-authenticator \
        unattended-upgrades apt-listchanges lsof openssl python3 iproute2 \
        tar gzip e2fsprogs

    systemctl enable --now chrony >/dev/null
    verify_service chrony
}

configure_unattended_upgrades() {
    local reboot_time="${1:-${NEXLOGIQ_AUTO_REBOOT_TIME}}"
    local auto_reboot="${2:-${NEXLOGIQ_AUTO_REBOOT}}"
    valid_reboot_time "${reboot_time}" || die "Invalid reboot time '${reboot_time}' (expected HH:MM)."

    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    chmod 0644 /etc/apt/apt.conf.d/20auto-upgrades

    cat > /etc/apt/apt.conf.d/52unattended-upgrades-local <<EOF
// Managed by Nexlogiq Infrastructure Blueprint v${NEXLOGIQ_BLUEPRINT_VERSION}
Unattended-Upgrade::Automatic-Reboot "${auto_reboot}";
Unattended-Upgrade::Automatic-Reboot-Time "${reboot_time}";
Unattended-Upgrade::Remove-Unused-Dependencies "false";
Unattended-Upgrade::SyslogEnable "true";
EOF
    chmod 0644 /etc/apt/apt.conf.d/52unattended-upgrades-local

    systemctl enable --now unattended-upgrades >/dev/null
    log_ok "Unattended upgrades configured (auto_reboot=${auto_reboot}, time=${reboot_time})."
}

configure_swap() {
    local swap_gb="${1}"
    valid_swap_gb "${swap_gb}" || die "Invalid swap size '${swap_gb}'."

    if (( 10#${swap_gb} == 0 )); then
        log_info "Swap allocation skipped (swap_gb=0)."
        return 0
    fi

    local active_swaps=""
    active_swaps="$(swapon --show=NAME --noheadings 2>/dev/null || true)"
    if grep -qx "/swapfile" <<< "${active_swaps}"; then
        log_ok "/swapfile is already active."
    else
        local swap_mb=$(( 10#${swap_gb} * 1024 ))
        local avail_mb
        avail_mb="$(df -Pm / | awk 'NR==2 {print $4}')"
        local required_mb=$(( swap_mb + 4096 ))
        if (( avail_mb < required_mb )); then
            log_warn "Free root disk (${avail_mb} MB) below target (${required_mb} MB incl. 4GB headroom)."
            if (( avail_mb <= 5120 )); then
                log_warn "Skipping /swapfile creation to prevent exhausting root disk."
                return 0
            fi
            swap_mb=$(( avail_mb - 4096 ))
            log_info "Adjusted /swapfile size safely to ${swap_mb} MB."
        fi

        if [[ -e /swapfile ]]; then
            log_info "Existing inactive /swapfile detected; recreating cleanly..."
            rm -f /swapfile
        fi

        local root_fstype=""
        root_fstype="$(df -T / | awk 'NR==2 {print $2}')"
        touch /swapfile
        chmod 0600 /swapfile
        if [[ "${root_fstype}" == "btrfs" ]] && command -v chattr >/dev/null 2>&1; then
            chattr +C /swapfile 2>/dev/null || log_warn "Could not set NOCOW (+C) on /swapfile (btrfs)."
        fi

        log_info "Allocating ${swap_mb} MB /swapfile via dd (contiguous, filesystem-safe)..."
        dd if=/dev/zero of=/swapfile bs=1M count="${swap_mb}" status=progress
        chmod 0600 /swapfile
        mkswap /swapfile >/dev/null
        swapon /swapfile
    fi

    if ! grep -qE '^/swapfile[[:space:]]' /etc/fstab; then
        printf '/swapfile none swap sw 0 0\n' >> /etc/fstab
    fi
    log_ok "Swap active and persisted in /etc/fstab."
}

sync_ufw_ipv6_setting() {
    local disable_ipv6="${1:-false}"
    [[ -f /etc/default/ufw ]] || return 0
    local desired="yes"
    [[ "${disable_ipv6}" == "true" ]] && desired="no"

    if grep -qE '^IPV6=' /etc/default/ufw; then
        sed -i -E "s/^IPV6=.*/IPV6=${desired}/" /etc/default/ufw
    else
        printf 'IPV6=%s\n' "${desired}" >> /etc/default/ufw
    fi
    chmod 0644 /etc/default/ufw

    if command -v ufw >/dev/null 2>&1; then
        local ufw_st=""
        ufw_st="$(ufw status 2>/dev/null || true)"
        if grep -q "^Status: active" <<< "${ufw_st}"; then
            ufw reload >/dev/null
        fi
    fi
}

configure_sysctl_and_limits() {
    local swappiness="${1}"
    local vfs_cache_pressure="${2}"
    local disable_ipv6="${3:-false}"

    local cc_block=""
    modprobe tcp_bbr 2>/dev/null || true
    local avail_cc=""
    [[ -r /proc/sys/net/ipv4/tcp_available_congestion_control ]] && \
        avail_cc="$(cat /proc/sys/net/ipv4/tcp_available_congestion_control)"
    if grep -qw "bbr" <<< "${avail_cc}"; then
        cc_block="$(cat <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
)"
    else
        log_warn "Kernel does not advertise tcp_bbr; leaving default TCP congestion control."
    fi

    local ipv6_block=""
    if [[ "${disable_ipv6}" == "true" ]]; then
        # Never disable IPv6 on loopback (lo), as local services may rely on ::1.
        ipv6_block="$(cat <<'EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
)"
    fi

    mkdir -p /etc/sysctl.d /etc/security/limits.d
    chmod 0755 /etc/sysctl.d /etc/security/limits.d

    cat > /etc/sysctl.d/99-nexlogiq.conf <<EOF
# Managed by Nexlogiq Infrastructure Blueprint v${NEXLOGIQ_BLUEPRINT_VERSION}
${cc_block}

# Memory & File Descriptor Scaling
vm.swappiness = ${swappiness}
vm.vfs_cache_pressure = ${vfs_cache_pressure}
fs.file-max = 2097152

# Kernel & Network Hardening
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.sysrq = 0
fs.suid_dumpable = 0

${ipv6_block}
EOF
    chmod 0644 /etc/sysctl.d/99-nexlogiq.conf
    sysctl -e -p /etc/sysctl.d/99-nexlogiq.conf >/dev/null

    sync_ufw_ipv6_setting "${disable_ipv6}"

    cat > /etc/security/limits.d/99-nexlogiq.conf <<'EOF'
* soft nofile 65535
* hard nofile 65535
root soft nofile 65535
root hard nofile 65535
EOF
    chmod 0644 /etc/security/limits.d/99-nexlogiq.conf
    log_ok "Kernel sysctl tuning (disable_ipv6=${disable_ipv6}) and ulimits applied."
}

configure_journald_limits() {
    local max_use="${1:-100M}"
    local runtime_max="${2:-50M}"
    local max_retention="${3:-14day}"
    mkdir -p /etc/systemd/journald.conf.d
    chmod 0755 /etc/systemd/journald.conf.d
    cat > /etc/systemd/journald.conf.d/99-nexlogiq.conf <<EOF
[Journal]
SystemMaxUse=${max_use}
RuntimeMaxUse=${runtime_max}
MaxRetentionSec=${max_retention}
EOF
    chmod 0644 /etc/systemd/journald.conf.d/99-nexlogiq.conf
    systemctl restart systemd-journald
    journalctl --vacuum-size="${max_use}" >/dev/null 2>&1 || true
    log_ok "journald log retention capped at SystemMaxUse=${max_use}, MaxRetentionSec=${max_retention}."
}

# ------------------------------------------------------------------------------
# Docker Engine (Ubuntu & Debian dynamic APT repo + safe daemon.json merge)
# ------------------------------------------------------------------------------
install_docker() {
    local admin_user="$1"
    local add_to_group="${2:-${NEXLOGIQ_ADD_TO_DOCKER_GROUP}}"
    local no_new_privs="${3:-false}"
    load_os_info

    local repo_distro="ubuntu"
    [[ "${OS_ID}" == "debian" ]] && repo_distro="debian"

    if ! command -v docker >/dev/null 2>&1; then
        mkdir -p /etc/apt/keyrings
        chmod 0755 /etc/apt/keyrings
        curl -fsSL "https://download.docker.com/linux/${repo_distro}/gpg" \
            | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
        chmod 0644 /etc/apt/keyrings/docker.gpg
        printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/%s %s stable\n' \
            "${OS_ARCH}" "${repo_distro}" "${OS_CODENAME}" \
            > /etc/apt/sources.list.d/docker.list
        chmod 0644 /etc/apt/sources.list.d/docker.list
        apt_update_once
        apt_install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    else
        log_ok "Docker Engine already installed."
    fi

    mkdir -p /etc/docker
    chmod 0755 /etc/docker
    local daemon_json="/etc/docker/daemon.json"
    local existing_json="{}"
    if [[ -s "${daemon_json}" ]] && jq -e 'type == "object"' "${daemon_json}" >/dev/null 2>&1; then
        existing_json="$(cat "${daemon_json}")"
    fi
    local tmp_json
    tmp_json="$(mktemp /etc/docker/.daemon.json.tmp.XXXXXX)"
    nexlogiq_register_cleanup "${tmp_json}"
    printf '%s\n' "${existing_json}" \
        | jq --argjson nnp "${no_new_privs}" \
            '. + {
                "log-driver": (.["log-driver"] // "json-file"),
                "log-opts": ((.["log-opts"] // {}) + {"max-size": "10m", "max-file": "3"}),
                "live-restore": true,
                "no-new-privileges": $nnp
            }' > "${tmp_json}"
    chmod 0644 "${tmp_json}"
    mv -f "${tmp_json}" "${daemon_json}"

    systemctl enable --now docker >/dev/null
    systemctl restart docker
    verify_service docker
    verify_command docker

    if [[ "${add_to_group}" == "true" ]]; then
        usermod -aG docker "${admin_user}"
        log_warn "Added '${admin_user}' to 'docker' group (grants root-equivalent host privileges)."
    else
        log_ok "Kept '${admin_user}' out of 'docker' group (least-privilege; use sudo docker)."
    fi
}

# ------------------------------------------------------------------------------
# Tailscale (Official APT repo — zero curl|sh) & Boot-Race Wait Drop-Ins
# ------------------------------------------------------------------------------
install_tailscale() {
    local authkey="${1:-}"
    local auto_up="${2:-false}"
    load_os_info

    local repo_distro="ubuntu"
    [[ "${OS_ID}" == "debian" ]] && repo_distro="debian"

    if ! command -v tailscale >/dev/null 2>&1; then
        mkdir -p /etc/apt/keyrings
        chmod 0755 /etc/apt/keyrings
        curl -fsSL "https://pkgs.tailscale.com/stable/${repo_distro}/${OS_CODENAME}.noarmor.gpg" \
            -o /etc/apt/keyrings/tailscale-archive-keyring.gpg
        chmod 0644 /etc/apt/keyrings/tailscale-archive-keyring.gpg
        curl -fsSL "https://pkgs.tailscale.com/stable/${repo_distro}/${OS_CODENAME}.tailscale-keyring.list" \
            -o /etc/apt/sources.list.d/tailscale.list
        chmod 0644 /etc/apt/sources.list.d/tailscale.list
        apt_update_once
        apt_install tailscale
    else
        log_ok "Tailscale already installed."
    fi

    systemctl enable --now tailscaled >/dev/null
    verify_service tailscaled

    if [[ "${auto_up}" == "true" ]]; then
        if [[ -z "$(tailscale ip -4 2>/dev/null || true)" ]]; then
            if [[ -n "${authkey}" ]]; then
                tailscale up --authkey="${authkey}" --ssh=false
            elif [[ -t 0 ]]; then
                log_info "Authenticating Tailscale (follow the login URL shown below)..."
                tailscale up --ssh=false
            else
                die "Tailscale is not authenticated. Supply TAILSCALE_AUTHKEY or run 'tailscale up --ssh=false' first."
            fi
        fi
    fi
    log_ok "Tailscale package and tailscaled service ready."
}

install_wait_for_tailscale_helper() {
    mkdir -p "$(dirname "${NEXLOGIQ_WAIT_TS_SCRIPT}")"
    chmod 0755 "$(dirname "${NEXLOGIQ_WAIT_TS_SCRIPT}")"
    cat > "${NEXLOGIQ_WAIT_TS_SCRIPT}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
TARGET_IP="${1:-}"
MAX_WAIT="${2:-60}"
ELAPSED=0
while (( ELAPSED < MAX_WAIT )); do
    if [[ -n "${TARGET_IP}" ]]; then
        if ip -4 addr show dev tailscale0 2>/dev/null | grep -qwF "${TARGET_IP}"; then
            exit 0
        fi
    else
        if ip -4 addr show dev tailscale0 2>/dev/null | grep -qE 'inet 100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.'; then
            exit 0
        fi
    fi
    sleep 2
    ELAPSED=$(( ELAPSED + 2 ))
done
logger -t nexlogiq "WARN: tailscale0 did not acquire ${TARGET_IP:-100.64.0.0/10} within ${MAX_WAIT}s; continuing startup." || true
echo "WARN: tailscale0 did not acquire ${TARGET_IP:-100.64.0.0/10} within ${MAX_WAIT}s; continuing startup." >&2
exit 0
EOF
    chmod 0755 "${NEXLOGIQ_WAIT_TS_SCRIPT}"
}

configure_tailscale_service_dropin() {
    local unit_name="$1"
    local target_ip="${2:-}"
    local wait_sec="${3:-60}"
    local add_restart="${4:-true}"
    local dropin_dir="/etc/systemd/system/${unit_name}.d"
    local dropin_file="${dropin_dir}/10-nexlogiq-tailscale.conf"

    install_wait_for_tailscale_helper
    mkdir -p "${dropin_dir}"
    chmod 0755 "${dropin_dir}"

    local restart_block=""
    if [[ "${add_restart}" == "true" ]]; then
        restart_block=$'Restart=on-failure\nRestartSec=5s'
    fi

    cat > "${dropin_file}" <<EOF
# Managed by Nexlogiq Infrastructure Blueprint v${NEXLOGIQ_BLUEPRINT_VERSION}
[Unit]
After=network-online.target tailscaled.service
Wants=network-online.target tailscaled.service

[Service]
ExecStartPre=${NEXLOGIQ_WAIT_TS_SCRIPT} ${target_ip} ${wait_sec}
${restart_block}
EOF
    chmod 0644 "${dropin_file}"
    systemctl daemon-reload
    log_ok "Configured Tailscale boot-ordering drop-in for ${unit_name}."
}

# ------------------------------------------------------------------------------
# UFW Rule Matcher (POSIX awk — mawk & gawk safe) & ufw-docker
# ------------------------------------------------------------------------------
ufw_matching_rule_numbers() {
    local port="$1"
    local ufw_numbered_text="${2:-}"
    if [[ -z "${ufw_numbered_text}" ]]; then
        ufw_numbered_text="$(ufw status numbered 2>/dev/null || true)"
    fi
    [[ -n "${ufw_numbered_text}" ]] || return 0

    printf '%s\n' "${ufw_numbered_text}" | awk -v port="${port}" '
    /^\[[[:space:]]*[0-9]+\]/ {
        line = $0
        # Extract rule index
        sub(/^\[[[:space:]]*/, "", line)
        idx = line
        sub(/\].*$/, "", idx)
        sub(/^[0-9]+\][[:space:]]*/, "", line)

        # Strip trailing comment so ticket numbers/comments never cause false matches
        sub(/#.*/, "", line)

        # Isolate destination ("To") column before action keyword
        if (match(line, /[[:space:]]+(ALLOW|DENY|REJECT|LIMIT)([[:space:]]|$)/) == 0) {
            next
        }
        to_part = substr(line, 1, RSTART - 1)

        # Remove (v6) and "on <iface>" qualifiers cleanly
        gsub(/\(v6\)/, " ", to_part)
        gsub(/[[:space:]]+on[[:space:]]+[^[:space:]]+/, " ", to_part)
        # Drop trailing (out) / (in) markers
        gsub(/[[:space:]]+\((in|out|fwd)\)/, " ", to_part)

        n = split(to_part, tok, /[[:space:]]+/)
        matched = 0
        for (i = 1; i <= n; i++) {
            t = tok[i]
            if (t == port || t == port "/tcp") {
                matched = 1
                break
            }
        }
        if (matched) {
            print idx
        }
    }
    ' | sort -rn
}

install_ufw_docker() {
    local url="${1:-${NEXLOGIQ_UFW_DOCKER_URL}}"
    local expected_sha="${2:-${NEXLOGIQ_UFW_DOCKER_SHA256}}"
    local offline_fallback="${3:-${NEXLOGIQ_UFW_DOCKER_OFFLINE_FALLBACK}}"
    local allow_unpinned="${4:-${NEXLOGIQ_ALLOW_UNPINNED_UFW_DOCKER}}"
    local tmp_bin
    tmp_bin="$(mktemp /tmp/ufw-docker.XXXXXX)"
    nexlogiq_register_cleanup "${tmp_bin}"

    if curl -fsSL --max-time 30 "${url}" -o "${tmp_bin}"; then
        head -n1 "${tmp_bin}" | grep -qE '^#!/.*(sh|bash)' || \
            die "Downloaded ufw-docker script failed shebang verification."

        if [[ -n "${expected_sha}" ]]; then
            local actual_sha
            actual_sha="$(sha256sum "${tmp_bin}" | awk '{print $1}')"
            if [[ "${actual_sha}" != "${expected_sha}" ]]; then
                die "ufw-docker SHA-256 mismatch! expected=${expected_sha} actual=${actual_sha}"
            fi
            log_ok "Verified ufw-docker SHA-256 checksum."
        elif [[ "${allow_unpinned}" == "true" ]]; then
            log_warn "UFW_DOCKER_SHA256 not set; proceeding ONLY because ALLOW_UNPINNED_UFW_DOCKER=true."
        else
            die "Production guard: UFW_DOCKER_SHA256 is required to verify ufw-docker before running it as root. Pin UFW_DOCKER_SHA256 (recommended) or explicitly set ALLOW_UNPINNED_UFW_DOCKER=true."
        fi

        install -m 0755 "${tmp_bin}" /usr/local/bin/ufw-docker
        /usr/local/bin/ufw-docker install
        if ! grep -q "ufw-user-forward" /etc/ufw/after.rules 2>/dev/null; then
            die "ufw-docker install ran but ufw-user-forward hook missing in /etc/ufw/after.rules!"
        fi
        log_ok "ufw-docker installed and verified in /etc/ufw/after.rules."
    elif [[ "${offline_fallback}" == "true" ]]; then
        log_warn "Failed to download ufw-docker; applying explicit DOCKER-USER fallback (UFW_DOCKER_OFFLINE_FALLBACK=true)."
        if ! grep -q "BEGIN NEXLOGIQ DOCKER-USER" /etc/ufw/after.rules; then
            cat >> /etc/ufw/after.rules <<'EOF'

# BEGIN NEXLOGIQ DOCKER-USER
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A DOCKER-USER -i lo -j RETURN
-A DOCKER-USER -i docker0 -j RETURN
-A DOCKER-USER -i br-+ -j RETURN
-A DOCKER-USER -j ufw-user-forward
-A DOCKER-USER -j DROP
COMMIT
# END NEXLOGIQ DOCKER-USER
EOF
        fi
    else
        die "Failed to download ufw-docker from ${url}. Set UFW_DOCKER_OFFLINE_FALLBACK=true only if air-gapped."
    fi
}

# ------------------------------------------------------------------------------
# CrowdSec IPS (Official APT repo + journalctl acquisition + safe bouncer check)
# ------------------------------------------------------------------------------
install_crowdsec() {
    local enable_docker_user="${1:-true}"
    load_os_info

    local repo_distro="ubuntu"
    [[ "${OS_ID}" == "debian" ]] && repo_distro="debian"

    if ! command -v cscli >/dev/null 2>&1; then
        mkdir -p /etc/apt/keyrings
        chmod 0755 /etc/apt/keyrings
        curl -fsSL "https://packagecloud.io/crowdsec/crowdsec/gpgkey" \
            | gpg --dearmor --yes -o /etc/apt/keyrings/crowdsec-archive-keyring.gpg
        chmod 0644 /etc/apt/keyrings/crowdsec-archive-keyring.gpg
        printf 'deb [signed-by=/etc/apt/keyrings/crowdsec-archive-keyring.gpg] https://packagecloud.io/crowdsec/crowdsec/%s %s main\n' \
            "${repo_distro}" "${OS_CODENAME}" \
            > /etc/apt/sources.list.d/crowdsec_crowdsec.list
        chmod 0644 /etc/apt/sources.list.d/crowdsec_crowdsec.list
        apt_update_once
        apt_install crowdsec crowdsec-firewall-bouncer-iptables
    else
        log_ok "CrowdSec already installed."
    fi

    cscli collections install crowdsecurity/sshd crowdsecurity/linux >/dev/null

    # Ensure CrowdSec monitors systemd journald for ssh.service on Ubuntu 24.04 (no auth.log required)
    mkdir -p /etc/crowdsec/acquis.d
    chmod 0755 /etc/crowdsec/acquis.d
    cat > /etc/crowdsec/acquis.d/nexlogiq-sshd.yaml <<'EOF'
# Managed by Nexlogiq Infrastructure Blueprint
source: journalctl
journalctl_filter:
  - "_SYSTEMD_UNIT=ssh.service"
labels:
  type: syslog
EOF
    chmod 0644 /etc/crowdsec/acquis.d/nexlogiq-sshd.yaml

    local bouncer_cfg="/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
    if [[ "${enable_docker_user}" == "true" && -f "${bouncer_cfg}" ]]; then
        if ! grep -q "DOCKER-USER" "${bouncer_cfg}" && grep -qE '^iptables_chains:' "${bouncer_cfg}"; then
            cp -p "${bouncer_cfg}" "${bouncer_cfg}.nexlogiq.bak"
            sed -i -E '/^iptables_chains:/a\  - DOCKER-USER' "${bouncer_cfg}"
            if command -v crowdsec-firewall-bouncer >/dev/null 2>&1; then
                if ! crowdsec-firewall-bouncer -c "${bouncer_cfg}" -t >/dev/null 2>&1; then
                    log_warn "Bouncer config test failed after adding DOCKER-USER; rolling back bouncer config."
                    mv -f "${bouncer_cfg}.nexlogiq.bak" "${bouncer_cfg}"
                else
                    rm -f "${bouncer_cfg}.nexlogiq.bak"
                fi
            fi
        fi
    fi

    systemctl enable --now crowdsec >/dev/null
    systemctl restart crowdsec
    verify_service crowdsec

    local unit_files=""
    unit_files="$(systemctl list-unit-files --no-legend crowdsec-firewall-bouncer.service 2>/dev/null || true)"
    if grep -q "crowdsec-firewall-bouncer" <<< "${unit_files}"; then
        systemctl enable --now crowdsec-firewall-bouncer >/dev/null
        systemctl restart crowdsec-firewall-bouncer
        verify_service crowdsec-firewall-bouncer
    fi
    log_ok "CrowdSec behavioral IPS and iptables bouncer active."
}

# ------------------------------------------------------------------------------
# auditd Forensics & Monit Watchdog (Drop-In Safe — Never Clobbers monitrc)
# ------------------------------------------------------------------------------
configure_auditd() {
    local extra_paths=("$@")
    mkdir -p /etc/audit/rules.d
    chmod 0755 /etc/audit/rules.d

    local rules_file="/etc/audit/rules.d/99-nexlogiq.rules"
    {
        cat <<EOF
# Managed by Nexlogiq Infrastructure Blueprint v${NEXLOGIQ_BLUEPRINT_VERSION}
-w /etc/shadow -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k privilege_esc
-w /etc/sudoers.d/ -p wa -k privilege_esc
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /etc/ssh/sshd_config.d/ -p wa -k sshd_config
-w /etc/pam.d/sshd -p wa -k pam_auth
EOF
        if [[ -e /var/log/auth.log ]]; then
            printf '%s\n' "-w /var/log/auth.log -p wa -k auth_log"
        fi
        local p=""
        for p in "${extra_paths[@]:-}"; do
            [[ -n "${p}" ]] || continue
            if [[ -e "${p}" ]]; then
                printf '%s\n' "-w ${p} -p wa -k nexlogiq_custom"
            else
                log_warn "Skipping auditd watch for non-existent path: ${p}"
            fi
        done
        if [[ "${NEXLOGIQ_AUDITD_IMMUTABLE}" == "true" ]]; then
            printf '%s\n' "-e 2"
        fi
    } > "${rules_file}"
    chmod 0640 "${rules_file}"

    systemctl enable --now auditd >/dev/null
    verify_service auditd
    augenrules --load >/dev/null
    log_ok "auditd forensic rules loaded from ${rules_file}."
}

configure_monit() {
    local profile="${1:-core}" # "core" or "monitor"
    local monitrc="/etc/monit/monitrc"
    local dropin_dir="/etc/monit/conf.d"
    local dropin_file="${dropin_dir}/99-nexlogiq.conf"

    mkdir -p "${dropin_dir}" /var/lib/monit/events
    chmod 0755 "${dropin_dir}"

    # Only add httpd loopback block if neither monitrc nor other drop-ins define it
    local has_httpd=0
    if [[ -f "${monitrc}" ]] && grep -qE '^[[:space:]]*set[[:space:]]+httpd' "${monitrc}"; then
        has_httpd=1
    elif compgen -G "${dropin_dir}/*" >/dev/null 2>&1; then
        local f=""
        for f in "${dropin_dir}"/*; do
            [[ "${f}" == "${dropin_file}" || ! -f "${f}" ]] && continue
            if grep -qE '^[[:space:]]*set[[:space:]]+httpd' "${f}"; then
                has_httpd=1
                break
            fi
        done
    fi

    local mail_block=""
    if [[ -n "${NEXLOGIQ_MONIT_MAILSERVER}" && -n "${NEXLOGIQ_MONIT_ALERT_EMAIL}" ]]; then
        mail_block="$(cat <<EOF
set mailserver ${NEXLOGIQ_MONIT_MAILSERVER}
set alert ${NEXLOGIQ_MONIT_ALERT_EMAIL}
EOF
)"
    fi

    local httpd_block=""
    if (( ! has_httpd )); then
        httpd_block="$(cat <<EOF
set httpd port ${NEXLOGIQ_MONIT_PORT} and
    use address 127.0.0.1
    allow 127.0.0.1
EOF
)"
    fi

    local tailscale_check=""
    local systemctl_bin curl_bin
    systemctl_bin="$(command -v systemctl 2>/dev/null || echo /usr/bin/systemctl)"
    curl_bin="$(command -v curl 2>/dev/null || echo /usr/bin/curl)"

    if [[ "${profile}" == "monitor" ]]; then
        tailscale_check="$(cat <<EOF
check program tailscaled_service with path "${systemctl_bin} is-active --quiet tailscaled"
    start program = "${systemctl_bin} start tailscaled"
    stop program  = "${systemctl_bin} stop tailscaled"
    if status != 0 then restart
EOF
)"
    fi

    # Note: Ubuntu 22.04/24.04 Monit 5.31/5.33 reliably supports sha1 checksum tracking
    # ("if changed sha1 checksum" avoids false positives when config changes after install).
    cat > "${dropin_file}" <<EOF
# Managed by Nexlogiq Infrastructure Blueprint v${NEXLOGIQ_BLUEPRINT_VERSION} (profile=${profile})
${httpd_block}
${mail_block}

check system \$HOST
    if loadavg (5min) > 4 then alert
    if memory usage > 85% for 3 cycles then alert
    if swap usage > 80% for 5 cycles then alert
    if cpu usage > 90% for 5 cycles then alert

check filesystem rootfs with path /
    if space usage > 85% then alert

check file shadow_file with path /etc/shadow
    if changed sha1 checksum then alert

check file sudoers_file with path /etc/sudoers
    if changed sha1 checksum then alert

check file sshd_config_file with path /etc/ssh/sshd_config
    if changed sha1 checksum then alert

check file sshd_nexlogiq_dropin with path ${NEXLOGIQ_DEFAULT_SSH_DROPIN}
    if changed sha1 checksum then alert

check program docker_ping with path "${curl_bin} -fsS --max-time 3 --unix-socket /var/run/docker.sock http://localhost/_ping"
    start program = "${systemctl_bin} start docker"
    stop program  = "${systemctl_bin} stop docker"
    if status != 0 then restart
    if 3 restarts within 5 cycles then timeout

${tailscale_check}
EOF
    chmod 0600 "${dropin_file}"

    if ! monit -t >/dev/null 2>&1; then
        monit -t >&2 || true
        die "Monit syntax check failed for ${dropin_file}."
    fi
    systemctl enable --now monit >/dev/null
    systemctl restart monit
    verify_service monit
    log_ok "Monit watchdog active (profile=${profile}, drop-in=${dropin_file})."
}

# ------------------------------------------------------------------------------
# Unified SSH & PAM Hardening (Core + Monitor + enable_mfa)
# ------------------------------------------------------------------------------
set_sshd_kv() {
    local file="$1"
    local key="$2"
    local value="$3"
    local tmp_file
    tmp_file="$(mktemp)"
    nexlogiq_register_cleanup "${tmp_file}"

    awk -v k="${key}" -v v="${value}" '
    BEGIN { kl = tolower(k); found = 0 }
    {
        line = $0
        first = ""
        if (match(line, /^[[:space:]]*[^#[:space:]]+/)) {
            first = tolower(substr(line, RSTART, RLENGTH))
            gsub(/^[[:space:]]+/, "", first)
        }
        if (first == kl) {
            if (!found) {
                print k " " v
                found = 1
            }
            next
        }
        print $0
    }
    END {
        if (!found) {
            print k " " v
        }
    }
    ' "${file}" > "${tmp_file}"

    # Prepend if key was newly inserted (END appended), ensuring first-match precedence
    if ! grep -qiE "^[[:space:]]*${key}[[:space:]]+" "${file}"; then
        local prepend_tmp
        prepend_tmp="$(mktemp)"
        nexlogiq_register_cleanup "${prepend_tmp}"
        printf '%s %s\n' "${key}" "${value}" > "${prepend_tmp}"
        cat "${file}" >> "${prepend_tmp}"
        mv -f "${prepend_tmp}" "${tmp_file}"
    fi

    chmod 0644 "${tmp_file}"
    mv -f "${tmp_file}" "${file}"
}

get_active_ssh_ports() {
    local ports=""
    if command -v sshd >/dev/null 2>&1; then
        ports="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' || true)"
    fi
    if [[ -z "${ports}" ]]; then
        ports="22"
    fi
    printf '%s\n' "${ports}" | awk '!seen[$0]++'
}

apply_pam_mfa() {
    local pam_file="${1:-${NEXLOGIQ_PAM_SSHD}}"
    local require_password="${2:-false}"
    [[ -f "${pam_file}" ]] || die "PAM file not found: ${pam_file}"

    local tmp_file
    tmp_file="$(mktemp)"
    nexlogiq_register_cleanup "${tmp_file}"

    # 1. Handle @include common-auth strictly according to mode
    if [[ "${require_password}" == "true" ]]; then
        awk '
        /^[[:space:]]*#[[:space:]]*Disabled by Nexlogiq MFA \(Key\+TOTP only\):[[:space:]]*@include[[:space:]]+common-auth([[:space:]]|$)/ && !done {
            sub(/^[[:space:]]*#[[:space:]]*Disabled by Nexlogiq MFA \(Key\+TOTP only\):[[:space:]]*/, "")
            done = 1
        }
        /^[[:space:]]*#[[:space:]]*@include[[:space:]]+common-auth([[:space:]]|$)/ && !done {
            sub(/^[[:space:]]*#[[:space:]]*/, "")
            done = 1
        }
        /^[[:space:]]*@include[[:space:]]+common-auth([[:space:]]|$)/ {
            done = 1
        }
        { print }
        END {
            if (!done) {
                print "@include common-auth"
            }
        }
        ' "${pam_file}" > "${tmp_file}"
    else
        sed -E 's/^([[:space:]]*@include[[:space:]]+common-auth([[:space:]]|$))/# Disabled by Nexlogiq MFA (Key+TOTP only): \1/' \
            "${pam_file}" > "${tmp_file}"
    fi

    # 2. Uncomment pam_google_authenticator.so & remove ALL nullok tokens ONLY on that module line
    sed -i -E \
        -e 's/^[[:space:]]*#[[:space:]]*(auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so)/\1/' \
        -e '/pam_google_authenticator\.so/{:strip; s/[[:space:]]+nullok([[:space:]]|$)/\1/; t strip}' \
        "${tmp_file}"

    # 3. Append if no active pam_google_authenticator.so line exists
    if ! grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so([[:space:]]|$)' "${tmp_file}"; then
        printf '\nauth required pam_google_authenticator.so\n' >> "${tmp_file}"
    fi

    # 4. Strict post-check
    grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so([[:space:]]|$)' "${tmp_file}" || \
        die "PAM MFA verification failed: active pam_google_authenticator.so missing."
    if grep -E '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so' "${tmp_file}" | grep -qw "nullok"; then
        die "PAM MFA verification failed: nullok still present on pam_google_authenticator.so."
    fi

    local orig_mode="0644"
    orig_mode="$(stat -c '%a' "${pam_file}" 2>/dev/null || echo 0644)"
    chmod "${orig_mode}" "${tmp_file}"
    mv -f "${tmp_file}" "${pam_file}"
}

backup_ssh_state() {
    local backup_dir="$1"
    mkdir -p "${backup_dir}/sshd_config.d"
    chmod 0700 "${backup_dir}"
    cp -a /etc/ssh/sshd_config "${backup_dir}/sshd_config"
    if [[ -d /etc/ssh/sshd_config.d ]]; then
        cp -a /etc/ssh/sshd_config.d/. "${backup_dir}/sshd_config.d/"
    fi
    cp -a "${NEXLOGIQ_PAM_SSHD}" "${backup_dir}/pam_sshd"
    if [[ -f "${NEXLOGIQ_SSH_SOCKET_DROPIN}" ]]; then
        cp -a "${NEXLOGIQ_SSH_SOCKET_DROPIN}" "${backup_dir}/ssh_socket_99_nexlogiq.conf"
    else
        : > "${backup_dir}/ssh_socket_99_nexlogiq.absent"
    fi
    if [[ -f "${NEXLOGIQ_SSH_SERVICE_DROPIN}" ]]; then
        cp -a "${NEXLOGIQ_SSH_SERVICE_DROPIN}" "${backup_dir}/ssh_service_10_nexlogiq.conf"
    else
        : > "${backup_dir}/ssh_service_10_nexlogiq.absent"
    fi
}

restore_ssh_state() {
    local backup_dir="$1"
    [[ -d "${backup_dir}" ]] || die "Backup directory does not exist: ${backup_dir}"
    log_warn "Restoring SSH/PAM configuration from ${backup_dir}..."

    [[ -f "${backup_dir}/sshd_config" ]] && cp -a "${backup_dir}/sshd_config" /etc/ssh/sshd_config
    if [[ -d "${backup_dir}/sshd_config.d" ]]; then
        rm -rf /etc/ssh/sshd_config.d
        mkdir -p /etc/ssh/sshd_config.d
        cp -a "${backup_dir}/sshd_config.d/." /etc/ssh/sshd_config.d/
        chmod 0755 /etc/ssh/sshd_config.d
    fi
    [[ -f "${backup_dir}/pam_sshd" ]] && cp -a "${backup_dir}/pam_sshd" "${NEXLOGIQ_PAM_SSHD}"

    if [[ -f "${backup_dir}/ssh_socket_99_nexlogiq.conf" ]]; then
        mkdir -p "$(dirname "${NEXLOGIQ_SSH_SOCKET_DROPIN}")"
        cp -a "${backup_dir}/ssh_socket_99_nexlogiq.conf" "${NEXLOGIQ_SSH_SOCKET_DROPIN}"
    elif [[ -f "${backup_dir}/ssh_socket_99_nexlogiq.absent" ]]; then
        rm -f "${NEXLOGIQ_SSH_SOCKET_DROPIN}"
    fi

    if [[ -f "${backup_dir}/ssh_service_10_nexlogiq.conf" ]]; then
        mkdir -p "$(dirname "${NEXLOGIQ_SSH_SERVICE_DROPIN}")"
        cp -a "${backup_dir}/ssh_service_10_nexlogiq.conf" "${NEXLOGIQ_SSH_SERVICE_DROPIN}"
    elif [[ -f "${backup_dir}/ssh_service_10_nexlogiq.absent" ]]; then
        rm -f "${NEXLOGIQ_SSH_SERVICE_DROPIN}"
    fi

    systemctl daemon-reload 2>/dev/null || true
    if systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
        systemctl restart ssh.socket 2>/dev/null || true
    fi
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
    log_ok "SSH/PAM state restored."
}

reload_and_verify_ssh() {
    local expected_port="$1"
    local expected_listen_ip="${2:-}"

    if systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
        systemctl daemon-reload
        systemctl restart ssh.socket
        if ! systemctl is-active --quiet ssh.socket; then
            log_err "ssh.socket failed to become active."
            return 1
        fi
    else
        systemctl daemon-reload
        if systemctl list-unit-files --no-legend ssh.service 2>/dev/null | grep -q "ssh.service"; then
            systemctl restart ssh
            systemctl is-active --quiet ssh || return 1
        else
            systemctl restart sshd
            systemctl is-active --quiet sshd || return 1
        fi
    fi

    local listeners=""
    listeners="$(ss -ltnH "sport = :${expected_port}" 2>/dev/null || true)"
    if [[ -z "${listeners}" ]]; then
        log_err "No listener detected on TCP port ${expected_port} after SSH restart!"
        return 1
    fi
    if [[ -n "${expected_listen_ip}" ]]; then
        if ! grep -qF "${expected_listen_ip}:${expected_port}" <<< "${listeners}"; then
            log_err "Expected SSH listener on ${expected_listen_ip}:${expected_port}, found: ${listeners}"
            return 1
        fi
    fi
    return 0
}

comment_out_duplicate_sshd_directives() {
    local main_cfg="/etc/ssh/sshd_config"
    local dropin_dir="/etc/ssh/sshd_config.d"
    local target_dropin="${NEXLOGIQ_DEFAULT_SSH_DROPIN}"
    local comment_listen_addr="${1:-false}"

    local files=("${main_cfg}")
    if [[ -d "${dropin_dir}" ]]; then
        local f=""
        for f in "${dropin_dir}"/*.conf; do
            [[ -f "${f}" && "${f}" != "${target_dropin}" ]] || continue
            files+=("${f}")
        done
    fi

    for f in "${files[@]}"; do
        [[ -f "${f}" ]] || continue
        sed -i -E 's/^([[:space:]]*Port[[:space:]]+)/# Disabled by Nexlogiq: \1/i' "${f}"
        if [[ "${comment_listen_addr}" == "true" ]]; then
            sed -i -E 's/^([[:space:]]*ListenAddress[[:space:]]+)/# Disabled by Nexlogiq: \1/i' "${f}"
        fi
    done
}

configure_ssh_hardened() {
    local admin_user="$1"
    local ssh_port="$2"
    local listen_ip="${3:-}"
    local allow_users="${4:-}"
    local enable_mfa="${5:-false}"
    local require_password="${6:-false}"
    local disable_ipv6="${7:-false}"

    local user_home
    user_home="$(get_user_home "${admin_user}")" || die "Cannot resolve home for '${admin_user}'."
    has_valid_authorized_key "${user_home}/.ssh/authorized_keys" || \
        die "Refusing to harden SSH: no valid public key in ${user_home}/.ssh/authorized_keys."

    if [[ ! -f /etc/ssh/ssh_host_ed25519_key ]]; then
        ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N "" >/dev/null
    fi

    local backup_dir
    backup_dir="$(mktemp -d "/var/backups/nexlogiq-ssh-$(date +%Y%m%d%H%M%S)-XXXXXX")"
    backup_ssh_state "${backup_dir}"
    log_info "SSH/PAM state backed up to ${backup_dir}"

    # Remove legacy Monitor Node drop-in name if present (standardized to 00-nexlogiq.conf)
    if [[ -f "${NEXLOGIQ_LEGACY_MONITOR_DROPIN}" ]]; then
        mv -f "${NEXLOGIQ_LEGACY_MONITOR_DROPIN}" "${backup_dir}/legacy-00-nexlogiq-hardening.conf"
        log_warn "Migrated legacy ${NEXLOGIQ_LEGACY_MONITOR_DROPIN} -> ${NEXLOGIQ_DEFAULT_SSH_DROPIN}."
    fi

    mkdir -p /etc/ssh/sshd_config.d
    chmod 0755 /etc/ssh/sshd_config.d

    # Ensure Include sits at top of sshd_config so 00-nexlogiq.conf wins first-match
    if ! grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config; then
        local tmp_sshd
        tmp_sshd="$(mktemp /etc/ssh/.sshd_config.tmp.XXXXXX)"
        nexlogiq_register_cleanup "${tmp_sshd}"
        printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n' > "${tmp_sshd}"
        cat /etc/ssh/sshd_config >> "${tmp_sshd}"
        chmod 0644 "${tmp_sshd}"
        mv -f "${tmp_sshd}" /etc/ssh/sshd_config
    fi

    local comment_listen="false"
    [[ -n "${listen_ip}" ]] && comment_listen="true"
    comment_out_duplicate_sshd_directives "${comment_listen}"

    local auth_methods="publickey"
    local kbd_auth="no"
    if [[ "${enable_mfa}" == "true" ]]; then
        auth_methods="publickey,keyboard-interactive"
        kbd_auth="yes"
        apply_pam_mfa "${NEXLOGIQ_PAM_SSHD}" "${require_password}"
    fi

    local addr_family="any"
    [[ "${disable_ipv6}" == "true" ]] && addr_family="inet"

    {
        cat <<EOF
# Managed by Nexlogiq Infrastructure Blueprint v${NEXLOGIQ_BLUEPRINT_VERSION}
# 00- prefix ensures first-match precedence over cloud-init drop-ins.
Port ${ssh_port}
AddressFamily ${addr_family}
EOF
        [[ -n "${listen_ip}" ]] && printf 'ListenAddress %s\n' "${listen_ip}"
        cat <<EOF

PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
KbdInteractiveAuthentication ${kbd_auth}
UsePAM yes
AuthenticationMethods ${auth_methods}
EOF
        [[ -n "${allow_users}" ]] && printf 'AllowUsers %s\n' "${allow_users}"
        cat <<'EOF'

MaxAuthTries 4
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
ClientAliveInterval 300
ClientAliveCountMax 2
LogLevel VERBOSE

# Strict Modern Cryptography
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256
EOF
    } > "${NEXLOGIQ_DEFAULT_SSH_DROPIN}"
    chmod 0644 "${NEXLOGIQ_DEFAULT_SSH_DROPIN}"

    if ! sshd -t -f /etc/ssh/sshd_config; then
        log_err "sshd -t syntax validation failed!"
        restore_ssh_state "${backup_dir}"
        die "Aborted SSH hardening due to invalid config."
    fi

    # Verify effective runtime directives via sshd -T
    local sshd_eff
    sshd_eff="$(sshd -T)"
    local eff_ports eff_pw eff_root eff_auth eff_kbd eff_pam
    eff_ports="$(awk '$1=="port"{print $2}' <<< "${sshd_eff}" | xargs)"
    eff_pw="$(awk '$1=="passwordauthentication"{print $2}' <<< "${sshd_eff}")"
    eff_root="$(awk '$1=="permitrootlogin"{print $2}' <<< "${sshd_eff}")"
    eff_auth="$(awk '$1=="authenticationmethods"{$1=""; sub(/^ /,""); print}' <<< "${sshd_eff}")"
    eff_kbd="$(awk '$1=="kbdinteractiveauthentication"{print $2}' <<< "${sshd_eff}")"
    eff_pam="$(awk '$1=="usepam"{print $2}' <<< "${sshd_eff}")"

    if [[ "${eff_ports}" != "${ssh_port}" || "${eff_pw}" != "no" || "${eff_root}" != "no" \
          || "${eff_auth}" != "${auth_methods}" || "${eff_kbd}" != "${kbd_auth}" || "${eff_pam}" != "yes" ]]; then
        log_err "Effective sshd -T mismatch: port='${eff_ports}' pw='${eff_pw}' root='${eff_root}' auth='${eff_auth}' kbd='${eff_kbd}' pam='${eff_pam}'"
        restore_ssh_state "${backup_dir}"
        die "Aborted SSH hardening due to unexpected effective directives."
    fi

    if [[ -n "${listen_ip}" ]]; then
        local eff_listen
        eff_listen="$(awk '$1=="listenaddress"{print $2}' <<< "${sshd_eff}" | xargs)"
        if [[ "${eff_listen}" != *"${listen_ip}"* ]]; then
            log_err "Effective listenaddress='${eff_listen}' does not include '${listen_ip}'!"
            restore_ssh_state "${backup_dir}"
            die "Aborted SSH hardening due to ListenAddress mismatch."
        fi
    fi

    # Configure systemd socket activation or classic ssh.service cleanly (zero reboot race!)
    if [[ -n "${listen_ip}" ]]; then
        if systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
            mkdir -p "$(dirname "${NEXLOGIQ_SSH_SOCKET_DROPIN}")"
            chmod 0755 "$(dirname "${NEXLOGIQ_SSH_SOCKET_DROPIN}")"
            cat > "${NEXLOGIQ_SSH_SOCKET_DROPIN}" <<EOF
# Managed by Nexlogiq Infrastructure Blueprint v${NEXLOGIQ_BLUEPRINT_VERSION}
[Unit]
After=network-online.target tailscaled.service
Wants=network-online.target tailscaled.service

[Socket]
ListenStream=
ListenStream=${listen_ip}:${ssh_port}
FreeBind=yes
EOF
            chmod 0644 "${NEXLOGIQ_SSH_SOCKET_DROPIN}"
        else
            configure_tailscale_service_dropin "ssh.service" "${listen_ip}" 60 "true"
        fi
    else
        # Core Node binds port on all interfaces initially; disable ssh.socket to enforce sshd_config cleanly
        if systemctl is-enabled --quiet ssh.socket 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
            systemctl disable --now ssh.socket >/dev/null 2>&1 || true
            systemctl enable --now ssh.service >/dev/null 2>&1 || true
        fi
    fi

    if ! reload_and_verify_ssh "${ssh_port}" "${listen_ip}"; then
        restore_ssh_state "${backup_dir}"
        die "SSH failed to start/listen on expected endpoint; rolled back cleanly."
    fi

    log_ok "SSH hardened (port=${ssh_port}, listen=${listen_ip:-all}, auth=${auth_methods}, backup=${backup_dir})."
}

# ------------------------------------------------------------------------------
# Custom MOTD Banner (Preserves reboot-required notice!)
# ------------------------------------------------------------------------------
configure_motd() {
    local role_title="${1:-CORE NODE}"
    local role_sub="${2:-THE FORTRESS}"

    # Silence marketing noise scripts only (keep 98-reboot-required intact)
    local noisy=""
    for noisy in /etc/update-motd.d/10-help-text /etc/update-motd.d/50-motd-news \
                 /etc/update-motd.d/80-esm /etc/update-motd.d/80-livepatch; do
        [[ -f "${noisy}" ]] && chmod -x "${noisy}" 2>/dev/null || true
    done

    cat > /etc/update-motd.d/99-nexlogiq <<EOF
#!/usr/bin/env bash
TS_IP="\$(tailscale ip -4 2>/dev/null | head -n1 || echo 'offline')"
MEM_INFO="\$(free -h 2>/dev/null | awk '/^Mem:/ {print \$3 " / " \$2}')"
SWAP_INFO="\$(free -h 2>/dev/null | awk '/^Swap:/ {print \$3 " / " \$2}')"
cat <<BANNER

  _   _ _______   ___     ___   ____ ___ ___      _    ___
 | \\ | | ____\\ \\ / / |   / _ \\ / ___|_ _/ _ \\    / \\  |_ _|
 |  \\| |  _|  \\ V /| |  | | | | |  _ | | | | |  / _ \\  | |
 | |\\  | |___  | | | |__| |_| | |_| || | |_| | / ___ \\ | |
 |_| \\_|_____| |_| |_____\\___/ \\____|___\\__\\_\\/_/   \\_\\___|
                  [ ${role_sub} // ${role_title} ]

  Tailscale IP : \${TS_IP}
  Memory Used  : \${MEM_INFO}  |  Swap Used: \${SWAP_INFO}
  Security     : Zero-Trust | UFW+ufw-docker | CrowdSec | auditd | Monit

  WARNING: Authorized personnel only. All access and command activity on
  this Nexlogiq AI infrastructure node is cryptographically authenticated,
  logged, and audited. Unauthorized access will be prosecuted.

BANNER
if [[ -f /var/run/reboot-required ]]; then
    echo "  [NOTICE] System reboot required to complete kernel/security updates."
    echo ""
fi
EOF
    chmod 0755 /etc/update-motd.d/99-nexlogiq
    log_ok "MOTD banner installed at /etc/update-motd.d/99-nexlogiq."
}

# ------------------------------------------------------------------------------
# Targets File Resolution (Directory Bind-Mount Safe Layout)
# ------------------------------------------------------------------------------
resolve_targets_file() {
    local explicit="${1:-}"
    if [[ -n "${explicit}" ]]; then
        printf '%s\n' "${explicit}"
        return 0
    fi

    local sudo_home=""
    if [[ -n "${SUDO_USER:-}" ]]; then
        sudo_home="$(get_user_home "${SUDO_USER}" 2>/dev/null || true)"
        if [[ -n "${sudo_home}" && -f "${sudo_home}/observability/prometheus/targets/targets.json" ]]; then
            printf '%s\n' "${sudo_home}/observability/prometheus/targets/targets.json"
            return 0
        fi
    fi

    local candidate=""
    for candidate in /home/*/observability/prometheus/targets/targets.json; do
        if [[ -f "${candidate}" ]]; then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done

    # Helpful error if legacy v1 single-file bind-mount layout is detected
    for candidate in /home/*/observability/prometheus/targets.json; do
        if [[ -f "${candidate}" ]]; then
            die "Legacy v1 single-file targets.json detected at ${candidate}. Run v2 provision_monitor.sh to migrate to prometheus/targets/targets.json, or pass --targets-file explicitly."
        fi
    done

    die "Could not auto-detect prometheus/targets/targets.json. Run provision_monitor.sh first or pass --targets-file <PATH>."
}
