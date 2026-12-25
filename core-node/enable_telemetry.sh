#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Core Node Telemetry Enabler
# File: core-node/enable_telemetry.sh
# Version: 2.0.0
# Role: Installs prometheus-node-exporter, binds strictly to Core tailscale0 IPv4,
#       adds systemd tailscaled boot-ordering drop-in, restricts UFW TCP ingress
#       strictly to the Monitor Node Tailscale IPv4, and verifies zero exposure.
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

readonly DEFAULT_PORT="9100"
readonly EXPORTER_SVC="prometheus-node-exporter"
readonly EXPORTER_DEFAULTS="/etc/default/prometheus-node-exporter"

MONITOR_TS_IP="${MONITOR_TS_IP:-}"
CORE_TS_IP="${CORE_TS_IP:-}"
EXPORTER_PORT="${EXPORTER_PORT:-${DEFAULT_PORT}}"
SKIP_APT=0
ALLOW_SELF_SCRAPE=0
NON_INTERACTIVE=0
DRY_RUN=0

usage() {
    cat <<EOF
Usage: sudo bash ./core-node/enable_telemetry.sh [OPTIONS]

Installs and locks down Prometheus node_exporter strictly on the Core Node's
Tailscale IPv4 interface, accepting TCP scrapes ONLY from the Monitor Node.

Options:
  --monitor-ip <IP>      Monitor Node Tailscale IPv4 (100.64.0.0/10) [required]
  --core-ip <IP>         Override detected Core Node Tailscale IPv4
  --port <PORT>          Exporter TCP port (default: ${DEFAULT_PORT})
  --skip-apt             Skip APT install if prometheus-node-exporter is preinstalled
  --allow-self-scrape    Allow monitor-ip == core-ip (single-node lab test only)
  --non-interactive      Fail instead of prompting for missing inputs
  --dry-run              Validate inputs & print planned actions without changing host
  --version              Print version and exit
  -h, --help             Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --monitor-ip)
                [[ $# -ge 2 ]] || { log_err "Missing value for --monitor-ip"; exit 2; }
                MONITOR_TS_IP="$2"; shift 2 ;;
            --core-ip)
                [[ $# -ge 2 ]] || { log_err "Missing value for --core-ip"; exit 2; }
                CORE_TS_IP="$2"; shift 2 ;;
            --port)
                [[ $# -ge 2 ]] || { log_err "Missing value for --port"; exit 2; }
                EXPORTER_PORT="$2"; shift 2 ;;
            --skip-apt)
                SKIP_APT=1; shift ;;
            --allow-self-scrape)
                ALLOW_SELF_SCRAPE=1; shift ;;
            --non-interactive)
                NON_INTERACTIVE=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "enable_telemetry.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
}

resolve_inputs() {
    if ! valid_port "${EXPORTER_PORT}"; then
        log_err "Invalid port '${EXPORTER_PORT}' (integer 1-65535, no leading zeros)."
        exit 2
    fi

    if [[ -z "${MONITOR_TS_IP}" ]]; then
        if (( NON_INTERACTIVE )) || [[ ! -t 0 ]]; then
            log_err "--monitor-ip is required in non-interactive mode."
            exit 2
        fi
        while true; do
            read -r -p "Enter Monitor Node Tailscale IPv4 [100.64.x.x]: " MONITOR_TS_IP
            valid_tailscale_ipv4 "${MONITOR_TS_IP}" && break
            log_warn "Expected Tailscale CGNAT IPv4 (100.64.0.0/10)."
        done
    fi
    if ! valid_tailscale_ipv4 "${MONITOR_TS_IP}"; then
        log_err "Invalid Monitor Node Tailscale IPv4 '${MONITOR_TS_IP}' (expected 100.64.0.0/10)."
        exit 2
    fi

    if [[ -z "${CORE_TS_IP}" ]]; then
        if (( DRY_RUN )); then
            CORE_TS_IP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
            [[ -n "${CORE_TS_IP}" ]] || die "Could not detect Core Tailscale IPv4; pass --core-ip in --dry-run."
        else
            verify_command tailscale
            CORE_TS_IP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
            [[ -n "${CORE_TS_IP}" ]] || die "tailscale ip -4 returned empty. Run 'sudo tailscale up --ssh=false' first."
        fi
    fi
    if ! valid_tailscale_ipv4 "${CORE_TS_IP}"; then
        log_err "Invalid Core Node Tailscale IPv4 '${CORE_TS_IP}' (expected 100.64.0.0/10)."
        exit 2
    fi

    if [[ "${CORE_TS_IP}" == "${MONITOR_TS_IP}" ]] && (( ! ALLOW_SELF_SCRAPE )); then
        log_err "Monitor IP equals Core IP (${CORE_TS_IP}). Pass --allow-self-scrape only for single-node testing."
        exit 2
    fi
}

configure_exporter_defaults() {
    local bind_addr="${CORE_TS_IP}:${EXPORTER_PORT}"
    local tmp_file
    tmp_file="$(mktemp)"
    nexlogiq_register_cleanup "${tmp_file}"

    if [[ -f "${EXPORTER_DEFAULTS}" ]]; then
        grep -vE '^[[:space:]]*ARGS=' "${EXPORTER_DEFAULTS}" > "${tmp_file}" || true
    fi
    printf 'ARGS="--web.listen-address=%s"\n' "${bind_addr}" >> "${tmp_file}"
    chmod 0644 "${tmp_file}"
    mv -f "${tmp_file}" "${EXPORTER_DEFAULTS}"
    log_ok "Configured ${EXPORTER_DEFAULTS} -> ARGS=\"--web.listen-address=${bind_addr}\"."
}

configure_ufw_telemetry() {
    verify_command ufw
    local ufw_status=""
    ufw_status="$(ufw status 2>/dev/null || true)"
    if ! grep -q "^Status: active" <<< "${ufw_status}"; then
        log_warn "UFW is not active; adding rule anyway (will apply when UFW is enabled)."
    fi

    local numbered="" rule_num=""
    numbered="$(ufw status numbered 2>/dev/null || true)"
    while IFS= read -r rule_num; do
        [[ -n "${rule_num}" ]] || continue
        log_info "Removing stale TCP UFW rule #${rule_num} for port ${EXPORTER_PORT}..."
        ufw --force delete "${rule_num}" >/dev/null
    done < <(ufw_matching_rule_numbers "${EXPORTER_PORT}" "${numbered}")

    ufw allow in on tailscale0 from "${MONITOR_TS_IP}" to "${CORE_TS_IP}" port "${EXPORTER_PORT}" proto tcp \
        comment "nexlogiq-telemetry" >/dev/null
    if grep -q "^Status: active" <<< "${ufw_status}"; then
        ufw reload >/dev/null
    fi
    log_ok "UFW locked: TCP ${EXPORTER_PORT} allowed ONLY on tailscale0 from ${MONITOR_TS_IP} -> ${CORE_TS_IP}."
}

verify_binding_and_metrics() {
    verify_command ss
    local listeners=""
    local attempt=0
    while (( attempt < 10 )); do
        listeners="$(ss -tlnH "sport = :${EXPORTER_PORT}" 2>/dev/null || true)"
        [[ -n "${listeners}" ]] && break
        sleep 1
        attempt=$(( attempt + 1 ))
    done

    [[ -n "${listeners}" ]] || die "node_exporter is not listening on port ${EXPORTER_PORT}!"

    if grep -qE '(^|[[:space:]])(0\.0\.0\.0|\*|\[::\]|::):'"${EXPORTER_PORT}"'([[:space:]]|$)' <<< "${listeners}"; then
        die "SECURITY VIOLATION: Wildcard listener detected on port ${EXPORTER_PORT}: ${listeners}"
    fi
    if ! grep -qF "${CORE_TS_IP}:${EXPORTER_PORT}" <<< "${listeners}"; then
        die "Expected listener on ${CORE_TS_IP}:${EXPORTER_PORT}, got: ${listeners}"
    fi
    log_ok "Verified strict Tailscale-only socket binding: ${CORE_TS_IP}:${EXPORTER_PORT}"

    if command -v curl >/dev/null 2>&1; then
        local body=""
        body="$(curl -fsS --max-time 5 "http://${CORE_TS_IP}:${EXPORTER_PORT}/metrics" 2>/dev/null || true)"
        if grep -q "node_exporter_build_info" <<< "${body}"; then
            log_ok "Local /metrics health probe succeeded (node_exporter_build_info present)."
        else
            log_warn "Local /metrics probe did not return node_exporter_build_info (check firewall/service logs)."
        fi
    fi
}

main() {
    parse_args "$@"
    resolve_inputs

    if (( DRY_RUN )); then
        log_ok "[DRY ] Validated telemetry plan:"
        log_info "[DRY ]   Core IP    : ${CORE_TS_IP}:${EXPORTER_PORT} (strict tailscale0 bind)"
        log_info "[DRY ]   Monitor IP : ${MONITOR_TS_IP} (sole allowed TCP scrape source)"
        log_info "[DRY ]   Systemd    : ${EXPORTER_SVC}.service.d/10-nexlogiq-tailscale.conf"
        log_info "[DRY ]   UFW        : replace exact TCP ${EXPORTER_PORT} rules -> allow tailscale0 ${MONITOR_TS_IP} -> ${CORE_TS_IP}:${EXPORTER_PORT}/tcp"
        exit 0
    fi

    require_root
    init_logging "enable-telemetry"
    verify_service tailscaled

    if (( ! SKIP_APT )); then
        log_info "Installing prometheus-node-exporter..."
        apt_update_once
        apt_install prometheus-node-exporter
    else
        log_info "Skipping APT install (--skip-apt)."
    fi

    # Disable socket activation if distro shipped one
    systemctl disable --now "${EXPORTER_SVC}.socket" >/dev/null 2>&1 || true

    configure_exporter_defaults
    configure_tailscale_service_dropin "${EXPORTER_SVC}.service" "${CORE_TS_IP}" 60 "true"

    systemctl enable --now "${EXPORTER_SVC}" >/dev/null
    systemctl restart "${EXPORTER_SVC}"
    verify_service "${EXPORTER_SVC}"

    configure_ufw_telemetry
    verify_binding_and_metrics

    cat <<EOF

Next Step — On your Monitor Node ("The Watchtower"), register this Core Node:
  sudo bash ${REPO_ROOT}/monitor-node/add_target.sh --ip ${CORE_TS_IP} --port ${EXPORTER_PORT} --alias <NODE_ALIAS> --role core --env production
EOF
}

main "$@"
