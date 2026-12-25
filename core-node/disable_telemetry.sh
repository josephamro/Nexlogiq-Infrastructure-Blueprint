#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Core Node Telemetry Radical Purge
# File: core-node/disable_telemetry.sh
# Version: 2.0.0
# Role: Stops, disables, and purges prometheus-node-exporter, deletes Tailscale
#       systemd drop-in, removes exact matching TCP UFW rules (never UDP or
#       comments), and verifies zero lingering listener exposure.
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

readonly DEFAULT_PORT="9100"
readonly EXPORTER_SVC="prometheus-node-exporter"
readonly DROPIN_FILE="/etc/systemd/system/${EXPORTER_SVC}.service.d/10-nexlogiq-tailscale.conf"
readonly DROPIN_DIR="/etc/systemd/system/${EXPORTER_SVC}.service.d"

EXPORTER_PORT="${EXPORTER_PORT:-${DEFAULT_PORT}}"
ASSUME_YES=0
KEEP_PACKAGE=0
SKIP_UFW=0
DRY_RUN=0

usage() {
    cat <<EOF
Usage: sudo bash ./core-node/disable_telemetry.sh [OPTIONS]

Completely removes node_exporter telemetry from a Core Node and cleans up
exact matching TCP UFW rules for the exporter port.

Options:
  --port <PORT>      Exporter TCP port to sanitize (default: ${DEFAULT_PORT})
  -y, --yes          Skip confirmation prompt
  --keep-package     Stop/disable & clean UFW/drop-in without purging APT package
  --skip-ufw         Do not modify UFW rules
  --dry-run          Preview purge steps without modifying the host
  --version          Print version and exit
  -h, --help         Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --port)
                [[ $# -ge 2 ]] || { log_err "Missing value for --port"; exit 2; }
                EXPORTER_PORT="$2"; shift 2 ;;
            -y|--yes)
                ASSUME_YES=1; shift ;;
            --keep-package)
                KEEP_PACKAGE=1; shift ;;
            --skip-ufw)
                SKIP_UFW=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "disable_telemetry.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
}

main() {
    parse_args "$@"
    if ! valid_port "${EXPORTER_PORT}"; then
        log_err "Invalid port '${EXPORTER_PORT}' (integer 1-65535, no leading zeros)."
        exit 2
    fi

    if (( DRY_RUN )); then
        log_ok "[DRY ] Validated telemetry purge plan:"
        log_info "[DRY ]   Stop/disable : ${EXPORTER_SVC}.service & .socket"
        log_info "[DRY ]   Remove dropin: ${DROPIN_FILE}"
        log_info "[DRY ]   Purge APT    : $( (( KEEP_PACKAGE )) && echo "no (--keep-package)" || echo "yes" )"
        log_info "[DRY ]   Clean UFW    : $( (( SKIP_UFW )) && echo "no (--skip-ufw)" || echo "exact TCP rules for port ${EXPORTER_PORT}" )"
        exit 0
    fi

    require_root
    init_logging "disable-telemetry"

    if (( ! ASSUME_YES )); then
        [[ -t 0 ]] || die "Non-interactive stdin detected. Re-run with --yes to confirm purge."
        local reply=""
        read -r -p "Purge node_exporter and remove TCP/${EXPORTER_PORT} UFW rules? [y/N]: " reply
        case "${reply}" in
            y|Y|yes|YES) ;;
            *) log_info "Cancelled. No changes made."; exit 0 ;;
        esac
    fi

    local unit_files=""
    unit_files="$(systemctl list-unit-files --no-legend "${EXPORTER_SVC}*" 2>/dev/null || true)"
    if grep -q "${EXPORTER_SVC}\.socket" <<< "${unit_files}"; then
        systemctl disable --now "${EXPORTER_SVC}.socket" >/dev/null 2>&1 || true
    fi
    if grep -q "${EXPORTER_SVC}\.service" <<< "${unit_files}"; then
        systemctl disable --now "${EXPORTER_SVC}.service" >/dev/null 2>&1 || true
    fi

    if [[ -f "${DROPIN_FILE}" ]]; then
        rm -f "${DROPIN_FILE}"
        rmdir "${DROPIN_DIR}" 2>/dev/null || true
        log_ok "Removed systemd drop-in ${DROPIN_FILE}."
    fi
    systemctl daemon-reload

    if (( ! KEEP_PACKAGE )); then
        local pkg_state=""
        pkg_state="$(dpkg-query -W -f='${Status}' prometheus-node-exporter 2>/dev/null || true)"
        if [[ -n "${pkg_state}" ]]; then
            wait_for_apt_locks
            DEBIAN_FRONTEND=noninteractive apt-get purge -y prometheus-node-exporter >/dev/null
            rm -f /etc/default/prometheus-node-exporter
            log_ok "Purged prometheus-node-exporter and residual configs."
        else
            log_info "prometheus-node-exporter package not installed."
        fi
    fi

    if (( ! SKIP_UFW )) && command -v ufw >/dev/null 2>&1; then
        local ufw_status="" numbered="" rule_num="" removed=0
        ufw_status="$(ufw status 2>/dev/null || true)"
        numbered="$(ufw status numbered 2>/dev/null || true)"
        while IFS= read -r rule_num; do
            [[ -n "${rule_num}" ]] || continue
            log_info "Deleting UFW rule #${rule_num} (exact TCP/${EXPORTER_PORT} match)..."
            ufw --force delete "${rule_num}" >/dev/null
            removed=$(( removed + 1 ))
        done < <(ufw_matching_rule_numbers "${EXPORTER_PORT}" "${numbered}")
        if (( removed > 0 )) && grep -q "^Status: active" <<< "${ufw_status}"; then
            ufw reload >/dev/null
        fi
        log_ok "Removed ${removed} exact TCP/${EXPORTER_PORT} UFW rule(s)."
        # Warn about any remaining UDP/multi-port rules mentioning the port
        if grep -qE "(^|[^0-9.])${EXPORTER_PORT}(/udp|,|:[0-9])" <<< "${numbered}"; then
            log_warn "Additional UDP or multi-port UFW rules mention port ${EXPORTER_PORT}; inspect manually with 'sudo ufw status numbered'."
        fi
    fi

    if command -v ss >/dev/null 2>&1; then
        local lingering=""
        lingering="$(ss -tlnH "sport = :${EXPORTER_PORT}" 2>/dev/null || true)"
        if [[ -n "${lingering}" ]]; then
            die "SECURITY WARNING: A process is STILL listening on TCP port ${EXPORTER_PORT}: ${lingering}"
        fi
        log_ok "Verified zero lingering TCP listeners on port ${EXPORTER_PORT}."
    fi

    cat <<EOF

Next Step — On your Monitor Node ("The Watchtower"), remove this target:
  sudo bash ${REPO_ROOT}/monitor-node/remove_target.sh --ip <CORE_TS_IP> --yes
EOF
}

main "$@"
