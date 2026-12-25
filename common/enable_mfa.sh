#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Unified Phase-2 SSH TOTP MFA
# File: common/enable_mfa.sh
# Version: 2.0.0
# Role: Enables Google Authenticator TOTP MFA on BOTH Core Node ("The Fortress")
#       and Monitor Node ("The Watchtower") using unified 00-nexlogiq.conf.
#       Default: Key + TOTP (disables @include common-auth).
#       Optional --require-password: Key + System Password + TOTP.
#       Full backup + automatic rollback on any sshd -t / sshd -T / ss failure.
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

TARGET_USER="${TARGET_USER:-}"
REQUIRE_PASSWORD="false"
ASSUME_YES=0
NON_INTERACTIVE=0
DRY_RUN=0
DO_ROLLBACK=0
ROLLBACK_DIR=""

usage() {
    cat <<EOF
Usage: sudo bash ./common/enable_mfa.sh [OPTIONS]

Enables TOTP MFA for SSH on any Nexlogiq node provisioned with 00-nexlogiq.conf
(both Core Node and Monitor Node).

Options:
  --user <NAME>          Non-root admin username to enroll/enable MFA for
  --require-password     Keep @include common-auth enabled (Key + Password + TOTP)
  -y, --yes              Skip final confirmation prompt
  --non-interactive      Require existing ~/.google_authenticator; never prompt
  --dry-run              Validate preconditions & print planned actions only
  --rollback [DIR]       Restore latest (or specified) /var/backups/nexlogiq-mfa-* backup
  --version              Print version and exit
  -h, --help             Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --user)
                [[ $# -ge 2 ]] || { log_err "Missing value for --user"; exit 2; }
                TARGET_USER="$2"; shift 2 ;;
            --require-password)
                REQUIRE_PASSWORD="true"; shift ;;
            -y|--yes)
                ASSUME_YES=1; shift ;;
            --non-interactive)
                NON_INTERACTIVE=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --rollback)
                DO_ROLLBACK=1
                if [[ $# -ge 2 && "$2" != -* ]]; then
                    ROLLBACK_DIR="$2"; shift 2
                else
                    shift
                fi ;;
            --version)
                echo "enable_mfa.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
}

find_latest_mfa_backup() {
    local latest=""
    latest="$(compgen -G "/var/backups/nexlogiq-mfa-*" 2>/dev/null | sort | tail -n1 || true)"
    [[ -n "${latest}" && -d "${latest}" ]] || return 1
    printf '%s\n' "${latest}"
}

check_pam_module_installed() {
    compgen -G "/lib/*/security/pam_google_authenticator.so" >/dev/null 2>&1 || \
    compgen -G "/usr/lib/*/security/pam_google_authenticator.so" >/dev/null 2>&1 || \
    [[ -f /lib/security/pam_google_authenticator.so || -f /usr/lib/security/pam_google_authenticator.so ]]
}

main() {
    parse_args "$@"

    if (( DO_ROLLBACK )); then
        require_root
        init_logging "disable-mfa-rollback"
        if [[ -z "${ROLLBACK_DIR}" ]]; then
            ROLLBACK_DIR="$(find_latest_mfa_backup)" || die "No /var/backups/nexlogiq-mfa-* directory found."
        fi
        restore_ssh_state "${ROLLBACK_DIR}"
        exit 0
    fi

    if (( DRY_RUN )); then
        log_info "[DRY ] Validating MFA configuration plan..."
        if [[ -n "${TARGET_USER}" ]]; then
            valid_username "${TARGET_USER}" || { log_err "Invalid username: ${TARGET_USER}"; exit 2; }
        fi
        log_ok "[DRY ] Mode: $( [[ "${REQUIRE_PASSWORD}" == "true" ]] && echo "Key + Password + TOTP" || echo "Key + TOTP (common-auth disabled)" )"
        log_ok "[DRY ] Target drop-in: ${NEXLOGIQ_DEFAULT_SSH_DROPIN} (PAM: ${NEXLOGIQ_PAM_SSHD})"
        exit 0
    fi

    require_root
    init_logging "enable-mfa"

    if [[ ! -f "${NEXLOGIQ_DEFAULT_SSH_DROPIN}" ]]; then
        if [[ -f "${NEXLOGIQ_LEGACY_MONITOR_DROPIN}" ]]; then
            die "Found legacy ${NEXLOGIQ_LEGACY_MONITOR_DROPIN}. Re-run v2 provision_monitor.sh first to standardize on ${NEXLOGIQ_DEFAULT_SSH_DROPIN}."
        fi
        die "Missing ${NEXLOGIQ_DEFAULT_SSH_DROPIN}. Run provision_core.sh or provision_monitor.sh first."
    fi

    if [[ -z "${TARGET_USER}" ]]; then
        if (( NON_INTERACTIVE )); then
            die "--user is required in --non-interactive mode."
        fi
        prompt_username "Enter admin username to enable TOTP MFA for" TARGET_USER
    fi
    valid_username "${TARGET_USER}" || die "Invalid or reserved username: ${TARGET_USER}"

    local user_home user_group
    user_home="$(get_user_home "${TARGET_USER}")" || die "User '${TARGET_USER}' does not exist."
    user_group="$(get_user_group "${TARGET_USER}")"

    has_valid_authorized_key "${user_home}/.ssh/authorized_keys" || \
        die "No valid SSH public key in ${user_home}/.ssh/authorized_keys. Refusing to lock SSH."

    if ! check_pam_module_installed; then
        log_info "Installing libpam-google-authenticator..."
        apt_update_once
        apt_install libpam-google-authenticator
    fi
    check_pam_module_installed || die "pam_google_authenticator.so not found after installation."

    local ga_file="${user_home}/.google_authenticator"
    if [[ ! -s "${ga_file}" ]]; then
        if (( NON_INTERACTIVE )) || [[ ! -t 0 ]]; then
            die "${ga_file} missing. Run 'su - ${TARGET_USER} -c google-authenticator' interactively first."
        fi
        log_info "Enrolling TOTP MFA for '${TARGET_USER}' — scan QR code and save emergency scratch codes!"
        su - "${TARGET_USER}" -c "google-authenticator -t -d -f -r 3 -R 30 -w 3 -Q UTF8"
        [[ -s "${ga_file}" ]] || die "TOTP enrollment did not create ${ga_file}."
    else
        log_ok "Existing ${ga_file} detected."
    fi
    chown "${TARGET_USER}:${user_group}" "${ga_file}"
    chmod 0400 "${ga_file}"

    if (( ! ASSUME_YES && ! NON_INTERACTIVE )); then
        local mode_desc="Key + TOTP only (system password prompt disabled)"
        [[ "${REQUIRE_PASSWORD}" == "true" ]] && mode_desc="Key + System Password + TOTP"
        local reply=""
        read -r -p "Enable MFA (${mode_desc}) on ${NEXLOGIQ_DEFAULT_SSH_DROPIN}? [y/N]: " reply
        case "${reply}" in
            y|Y|yes|YES) ;;
            *) log_info "Cancelled. No changes made."; exit 0 ;;
        esac
    fi

    local backup_dir
    backup_dir="$(mktemp -d "/var/backups/nexlogiq-mfa-$(date +%Y%m%d%H%M%S)-XXXXXX")"
    backup_ssh_state "${backup_dir}"
    log_info "Backed up SSH/PAM state to ${backup_dir}"

    # Apply PAM & SSH updates (preserving existing Port, ListenAddress, AllowUsers)
    apply_pam_mfa "${NEXLOGIQ_PAM_SSHD}" "${REQUIRE_PASSWORD}"
    set_sshd_kv "${NEXLOGIQ_DEFAULT_SSH_DROPIN}" "UsePAM" "yes"
    set_sshd_kv "${NEXLOGIQ_DEFAULT_SSH_DROPIN}" "KbdInteractiveAuthentication" "yes"
    set_sshd_kv "${NEXLOGIQ_DEFAULT_SSH_DROPIN}" "AuthenticationMethods" "publickey,keyboard-interactive"
    set_sshd_kv "${NEXLOGIQ_DEFAULT_SSH_DROPIN}" "PasswordAuthentication" "no"
    set_sshd_kv "${NEXLOGIQ_DEFAULT_SSH_DROPIN}" "PermitRootLogin" "no"

    if ! sshd -t -f /etc/ssh/sshd_config; then
        log_err "sshd -t failed! Rolling back..."
        restore_ssh_state "${backup_dir}"
        die "Aborted MFA enforcement."
    fi

    local sshd_eff eff_port eff_listen eff_auth eff_kbd eff_pw eff_pam
    sshd_eff="$(sshd -T)"
    eff_port="$(awk '$1=="port"{print $2}' <<< "${sshd_eff}" | head -n1)"
    eff_listen="$(awk '$1=="listenaddress"{print $2}' <<< "${sshd_eff}" | head -n1)"
    eff_auth="$(awk '$1=="authenticationmethods"{$1=""; sub(/^ /,""); print}' <<< "${sshd_eff}")"
    eff_kbd="$(awk '$1=="kbdinteractiveauthentication"{print $2}' <<< "${sshd_eff}")"
    eff_pw="$(awk '$1=="passwordauthentication"{print $2}' <<< "${sshd_eff}")"
    eff_pam="$(awk '$1=="usepam"{print $2}' <<< "${sshd_eff}")"

    if [[ "${eff_auth}" != "publickey,keyboard-interactive" || "${eff_kbd}" != "yes" \
          || "${eff_pw}" != "no" || "${eff_pam}" != "yes" ]]; then
        log_err "Effective sshd -T mismatch: auth='${eff_auth}' kbd='${eff_kbd}' pw='${eff_pw}' pam='${eff_pam}'"
        restore_ssh_state "${backup_dir}"
        die "Aborted MFA enforcement."
    fi

    # Check if ListenAddress was explicitly restricted in drop-in (Monitor Node)
    local dropin_listen=""
    dropin_listen="$(awk 'tolower($1)=="listenaddress"{print $2; exit}' "${NEXLOGIQ_DEFAULT_SSH_DROPIN}" || true)"

    if ! reload_and_verify_ssh "${eff_port:-22}" "${dropin_listen}"; then
        restore_ssh_state "${backup_dir}"
        die "SSH failed health check after MFA update; rolled back."
    fi

    log_ok "TOTP MFA enforced cleanly!"
    log_warn "KEEP THIS SESSION OPEN! Test login in a NEW terminal right now:"
    log_info "  ssh -p ${eff_port:-22} ${TARGET_USER}@${dropin_listen:-<NODE_IP>}"
    log_info "If anything goes wrong, run: sudo bash $0 --rollback ${backup_dir}"
}

main "$@"
