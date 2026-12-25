#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Defensive Post-Provisioning Audit
# File: tests/security_audit.sh
# Version: 2.2.3
# Role: Read-only defensive security posture audit to run ON a provisioned
#       Core Node or Monitor Node. Checks SSH/PAM policy, UFW & ufw-docker,
#       exposed listening sockets, core security services, file permissions,
#       Docker container hardening, and optionally runs `lynis audit system`.
#       (Never runs offensive exploits or attacks.)
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

PROFILE="core" # core | monitor
TARGET_USER=""
RUN_LYNIS=0
DRY_RUN=0

PASS=0
WARN=0
FAIL=0

audit_pass() { printf "[PASS] %s\n" "$1"; PASS=$(( PASS + 1 )); }
audit_warn() { printf "[WARN] %s\n" "$1"; WARN=$(( WARN + 1 )); }
audit_fail() { printf "[FAIL] %s\n" "$1"; FAIL=$(( FAIL + 1 )); }

usage() {
    cat <<EOF
Usage: sudo bash ./tests/security_audit.sh [OPTIONS]

Read-only defensive security audit for a provisioned Nexlogiq node.
Produces a PASS / WARN / FAIL summary and security posture score.

Options:
  --profile <core|monitor>  Node role profile to check (default: core)
  --user <NAME>             Admin username (to verify ~/.google_authenticator & secret perms)
  --with-lynis              Run 'lynis audit system --quick' if installed
  --dry-run                 Preview audit checks without running host inspections
  --version                 Print version and exit
  -h, --help                Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --profile)
                [[ $# -ge 2 ]] || { log_err "Missing value for --profile"; exit 2; }
                PROFILE="$2"
                [[ "${PROFILE}" == "core" || "${PROFILE}" == "monitor" ]] || { log_err "Invalid --profile '${PROFILE}' (use core or monitor)."; exit 2; }
                shift 2 ;;
            --user)
                [[ $# -ge 2 ]] || { log_err "Missing value for --user"; exit 2; }
                TARGET_USER="$2"
                valid_username "${TARGET_USER}" || { log_err "Invalid username: ${TARGET_USER}"; exit 2; }
                shift 2 ;;
            --with-lynis)
                RUN_LYNIS=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "security_audit.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
}

check_ssh_posture() {
    echo "=== 1. SSH & PAM Hardening ==="
    if [[ -f "${NEXLOGIQ_DEFAULT_SSH_DROPIN}" ]]; then
        audit_pass "SSH drop-in present: ${NEXLOGIQ_DEFAULT_SSH_DROPIN}"
    else
        audit_fail "Missing SSH drop-in: ${NEXLOGIQ_DEFAULT_SSH_DROPIN}"
        return 0
    fi

    if command -v sshd >/dev/null 2>&1; then
        local sshd_eff=""
        sshd_eff="$(sshd -T 2>/dev/null || true)"
        if [[ -n "${sshd_eff}" ]]; then
            local pw root auth x11
            pw="$(awk '$1=="passwordauthentication"{print $2}' <<< "${sshd_eff}")"
            root="$(awk '$1=="permitrootlogin"{print $2}' <<< "${sshd_eff}")"
            auth="$(awk '$1=="authenticationmethods"{$1=""; sub(/^ /,""); print}' <<< "${sshd_eff}")"
            x11="$(awk '$1=="x11forwarding"{print $2}' <<< "${sshd_eff}")"
            [[ "${pw}" == "no" ]] && audit_pass "PasswordAuthentication is 'no'" || audit_fail "PasswordAuthentication is '${pw}' (expected 'no')"
            [[ "${root}" == "no" ]] && audit_pass "PermitRootLogin is 'no'" || audit_fail "PermitRootLogin is '${root}' (expected 'no')"
            [[ "${x11}" == "no" ]] && audit_pass "X11Forwarding is 'no'" || audit_warn "X11Forwarding is '${x11}' (expected 'no')"
            if [[ "${auth}" == "publickey,keyboard-interactive" ]]; then
                audit_pass "SSH MFA enforced (AuthenticationMethods: ${auth})"
            elif [[ "${auth}" == "publickey" ]]; then
                audit_warn "SSH is Phase-1 key-only (${auth}); run common/enable_mfa.sh to enforce TOTP MFA"
            else
                audit_fail "Unexpected AuthenticationMethods: '${auth}'"
            fi
        fi
    else
        audit_warn "sshd command not found; skipped runtime sshd -T check"
    fi

    if [[ -f "${NEXLOGIQ_PAM_SSHD}" ]] && grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so' "${NEXLOGIQ_PAM_SSHD}"; then
        if grep -E '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so' "${NEXLOGIQ_PAM_SSHD}" | grep -qw "nullok"; then
            audit_fail "pam_google_authenticator.so still contains 'nullok'"
        else
            audit_pass "PAM enforces pam_google_authenticator.so without nullok"
        fi
    else
        audit_warn "PAM TOTP MFA is not yet enabled in ${NEXLOGIQ_PAM_SSHD}"
    fi
}

check_firewall_posture() {
    echo "=== 2. UFW Firewall & ufw-docker ==="
    if command -v ufw >/dev/null 2>&1; then
        local ufw_st=""
        ufw_st="$(ufw status verbose 2>/dev/null || true)"
        if grep -q "^Status: active" <<< "${ufw_st}"; then
            audit_pass "UFW is active"
            grep -q "deny (incoming)" <<< "${ufw_st}" && audit_pass "UFW default incoming policy is deny" || audit_fail "UFW default incoming policy is NOT deny"
            grep -q "deny (routed)" <<< "${ufw_st}" && audit_pass "UFW default routed policy is deny" || audit_warn "UFW default routed policy is NOT deny"
        else
            audit_fail "UFW is NOT active"
        fi
    else
        audit_fail "ufw command not found"
    fi

    if [[ -f /etc/ufw/after.rules ]] && grep -q "ufw-user-forward" /etc/ufw/after.rules; then
        audit_pass "ufw-docker hook (ufw-user-forward) present in /etc/ufw/after.rules"
    else
        audit_fail "Missing ufw-user-forward hook in /etc/ufw/after.rules"
    fi
}

check_services_and_listeners() {
    echo "=== 3. Security Services & Listening Sockets ==="
    local -a services=(chrony tailscaled auditd monit unattended-upgrades)
    local svc=""
    for svc in "${services[@]}"; do
        if systemctl is-active --quiet "${svc}" 2>/dev/null; then
            audit_pass "Service active: ${svc}"
        else
            audit_warn "Service not active: ${svc}"
        fi
    done

    if systemctl is-active --quiet crowdsec 2>/dev/null; then
        audit_pass "Service active: crowdsec"
    else
        audit_warn "CrowdSec is not active (expected if --skip-crowdsec was used)"
    fi

    if command -v ss >/dev/null 2>&1; then
        local wildcard=""
        wildcard="$(ss -tlnH 2>/dev/null | awk '$4 ~ /(^|\*:|\[::\]:|:::|0\.0\.0\.0:)(2375|3000|3001|9090|9100)$/' || true)"
        if [[ -z "${wildcard}" ]]; then
            audit_pass "No sensitive ports (2375, 3000, 3001, 9090, 9100) bound to wildcard interfaces"
        else
            audit_fail "Wildcard listener detected on sensitive port: ${wildcard}"
        fi
    fi
}

check_permissions_and_docker() {
    echo "=== 4. Sensitive File Permissions & Profile Checks (${PROFILE}) ==="
    if [[ -n "${TARGET_USER}" ]]; then
        local home_dir=""
        home_dir="$(get_user_home "${TARGET_USER}" 2>/dev/null || true)"
        if [[ -n "${home_dir}" && -f "${home_dir}/.google_authenticator" ]]; then
            local ga_mode=""
            ga_mode="$(stat -c '%a' "${home_dir}/.google_authenticator" 2>/dev/null || true)"
            [[ "${ga_mode}" == "400" ]] && audit_pass "${home_dir}/.google_authenticator mode is 0400" || audit_fail "${home_dir}/.google_authenticator mode is '${ga_mode}' (expected 400)"
        fi

        if [[ "${PROFILE}" == "monitor" && -n "${home_dir}" ]]; then
            local secret_file="${home_dir}/observability/secrets/grafana_admin_password"
            if [[ -f "${secret_file}" ]]; then
                local s_mode="" s_owner=""
                s_mode="$(stat -c '%a' "${secret_file}" 2>/dev/null || true)"
                s_owner="$(stat -c '%u:%g' "${secret_file}" 2>/dev/null || true)"
                [[ "${s_mode}" == "400" && "${s_owner}" == "472:472" ]] \
                    && audit_pass "Grafana secret file is 0400 owned by 472:472" \
                    || audit_fail "Grafana secret file perms/owner unexpected: ${s_mode} ${s_owner}"
            fi
        fi
    else
        audit_warn "Pass --user <NAME> to verify user-specific MFA and Grafana secret permissions"
    fi

    if [[ "${PROFILE}" == "monitor" ]] && command -v docker >/dev/null 2>&1; then
        local c=""
        for c in nexlogiq-prometheus nexlogiq-grafana nexlogiq-uptime-kuma; do
            if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "${c}"; then
                local nnp=""
                nnp="$(docker inspect --format '{{.HostConfig.SecurityOpt}}' "${c}" 2>/dev/null || true)"
                [[ "${nnp}" == *"no-new-privileges"* ]] \
                    && audit_pass "Container ${c} running with no-new-privileges" \
                    || audit_warn "Container ${c} missing no-new-privileges option"
            else
                audit_warn "Monitor container not running: ${c}"
            fi
        done
    fi
}

check_lynis() {
    if (( ! RUN_LYNIS )); then
        return 0
    fi
    echo "=== 5. Lynis System Hardening Audit ==="
    if command -v lynis >/dev/null 2>&1; then
        lynis audit system --quick --no-colors || true
        audit_pass "Completed Lynis quick system audit (review warnings/suggestions above)"
    else
        audit_warn "lynis is not installed (install via: sudo apt-get install -y lynis)"
    fi
}

main() {
    parse_args "$@"
    if (( DRY_RUN )); then
        log_ok "[DRY ] Defensive security audit plan (profile=${PROFILE}):"
        log_info "[DRY ]   1. SSH & PAM policy verification (sshd -T, nullok check)"
        log_info "[DRY ]   2. UFW default-deny & ufw-docker hook check"
        log_info "[DRY ]   3. Security services & wildcard listener exposure check"
        log_info "[DRY ]   4. Sensitive file permissions & Docker posture checks"
        (( RUN_LYNIS )) && log_info "[DRY ]   5. Lynis quick hardening audit"
        exit 0
    fi

    require_root
    check_ssh_posture
    check_firewall_posture
    check_services_and_listeners
    check_permissions_and_docker
    check_lynis

    local total=$(( PASS + FAIL ))
    local score=0
    if (( total > 0 )); then
        score=$(( PASS * 100 / total ))
    fi
    printf "\n=== Defensive Audit Summary: %d passed, %d warnings, %d failed (Pass Score: %d/100) ===\n" \
        "${PASS}" "${WARN}" "${FAIL}" "${score}"
    (( FAIL == 0 ))
}

main "$@"
