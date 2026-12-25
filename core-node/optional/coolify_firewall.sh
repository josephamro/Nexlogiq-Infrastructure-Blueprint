#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Optional Coolify Firewall Add-on
# File: core-node/optional/coolify_firewall.sh
# Version: 2.2.3
# Role: Temporarily opens Coolify's direct-IP ports (8000, 6001, 6002 TCP)
#       strictly on tailscale0 (post-DNAT `ufw route allow`) for initial setup
#       or troubleshooting, and removes them cleanly once a domain + HTTPS (443)
#       is configured via Traefik.
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=../../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

readonly COOLIFY_PORTS=(8000 6001 6002)
readonly RULE_COMMENT="nexlogiq-coolify-tailnet"
readonly TS_IFACE="tailscale0"

ACTION=""
ASSUME_YES=0
DRY_RUN=0

usage() {
    cat <<EOF
Usage: sudo bash ./core-node/optional/coolify_firewall.sh [ACTION] [OPTIONS]

Optional add-on for Core Nodes running self-hosted Coolify.
Manages temporary Tailscale-only access to Coolify direct-IP ports:
  - 8000/tcp  Coolify Dashboard (initial setup / emergency access)
  - 6001/tcp  Coolify Realtime (Soketi)
  - 6002/tcp  Coolify Web Terminal

Actions (required — pick one):
  --enable         Allow ports 8000, 6001, 6002 TCP ONLY on ${TS_IFACE}
  --disable        Remove only the ${RULE_COMMENT} rules after HTTPS domain setup
  --status         Show matching Coolify UFW rules

Options:
  -y, --yes        Skip confirmation prompts
  --dry-run        Validate and print planned UFW commands without modifying host
  --version        Print version and exit
  -h, --help       Show this help message and exit

Note: Once Coolify is configured with a domain behind Traefik (ports 80/443),
run --disable to close direct-IP ports 8000, 6001, and 6002.
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --enable|--disable|--status)
                if [[ -n "${ACTION}" ]]; then
                    log_err "Specify only one action (--enable, --disable, or --status)."
                    exit 2
                fi
                ACTION="${1#--}"
                shift ;;
            -y|--yes)
                ASSUME_YES=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "coolify_firewall.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
    if [[ -z "${ACTION}" ]]; then
        log_err "Missing required action: --enable, --disable, or --status."
        usage >&2
        exit 2
    fi
}

matching_coolify_rule_numbers() {
    local ufw_numbered_text="${1:-}"
    [[ -n "${ufw_numbered_text}" ]] || return 0
    printf '%s\n' "${ufw_numbered_text}" | awk -v tag="${RULE_COMMENT}" '
    /^\[[[:space:]]*[0-9]+\]/ && index($0, tag) > 0 {
        line = $0
        sub(/^\[[[:space:]]*/, "", line)
        sub(/\].*$/, "", line)
        print line
    }' | sort -rn
}

show_status() {
    local numbered=""
    numbered="$(ufw status numbered 2>/dev/null || true)"
    local matches=""
    matches="$(printf '%s\n' "${numbered}" | grep -F "${RULE_COMMENT}" || true)"
    if [[ -z "${matches}" ]]; then
        log_info "No ${RULE_COMMENT} rules currently present in UFW."
    else
        log_info "Active ${RULE_COMMENT} rules:"
        printf '%s\n' "${matches}"
    fi
}

enable_rules() {
    local p=""
    if (( DRY_RUN )); then
        log_ok "[DRY ] Would add Tailscale-only post-DNAT route rules for Coolify:"
        for p in "${COOLIFY_PORTS[@]}"; do
            log_info "[DRY ]   ufw route allow in on ${TS_IFACE} proto tcp to any port ${p} comment \"${RULE_COMMENT}\""
        done
        return 0
    fi

    verify_command ufw
    local numbered=""
    numbered="$(ufw status numbered 2>/dev/null || true)"
    for p in "${COOLIFY_PORTS[@]}"; do
        if grep -qE "to any port ${p}|${p}/tcp" <<< "$(printf '%s\n' "${numbered}" | grep -F "${RULE_COMMENT}" || true)"; then
            log_ok "Rule for TCP ${p} (${RULE_COMMENT}) already exists."
        else
            ufw route allow in on "${TS_IFACE}" proto tcp to any port "${p}" comment "${RULE_COMMENT}" >/dev/null
            log_ok "Allowed TCP ${p} on ${TS_IFACE} only (${RULE_COMMENT})."
        fi
    done

    if ufw status 2>/dev/null | grep -q "^Status: active"; then
        ufw reload >/dev/null
    fi
    log_warn "Temporary access enabled. After setting up a Coolify domain over HTTPS (443), run:"
    log_info "  sudo bash $0 --disable"
}

disable_rules() {
    if (( DRY_RUN )); then
        log_ok "[DRY ] Would remove all UFW rules tagged '${RULE_COMMENT}' (ports ${COOLIFY_PORTS[*]})."
        return 0
    fi

    verify_command ufw
    if (( ! ASSUME_YES )); then
        [[ -t 0 ]] || die "Non-interactive stdin detected. Re-run with --yes to remove ${RULE_COMMENT} rules."
        local reply=""
        read -r -p "Remove temporary Coolify Tailscale rules (ports ${COOLIFY_PORTS[*]})? [y/N]: " reply
        case "${reply}" in
            y|Y|yes|YES) ;;
            *) log_info "Cancelled. No changes made."; exit 0 ;;
        esac
    fi

    local numbered="" rule_num="" removed=0
    numbered="$(ufw status numbered 2>/dev/null || true)"
    while IFS= read -r rule_num; do
        [[ -n "${rule_num}" ]] || continue
        log_info "Deleting UFW rule #${rule_num} (${RULE_COMMENT})..."
        ufw --force delete "${rule_num}" >/dev/null
        removed=$(( removed + 1 ))
    done < <(matching_coolify_rule_numbers "${numbered}")

    if (( removed > 0 )) && ufw status 2>/dev/null | grep -q "^Status: active"; then
        ufw reload >/dev/null
    fi
    log_ok "Removed ${removed} Coolify temporary UFW rule(s)."
}

main() {
    parse_args "$@"
    if (( ! DRY_RUN )); then
        require_root
        init_logging "coolify-firewall-${ACTION}"
    elif [[ "${EUID}" -ne 0 ]]; then
        log_warn "Running --dry-run without root (validation mode)."
    fi

    case "${ACTION}" in
        enable)  enable_rules ;;
        disable) disable_rules ;;
        status)  verify_command ufw; show_status ;;
    esac
}

main "$@"
