#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Dynamic Prometheus Target Adder
# File: monitor-node/add_target.sh
# Version: 2.0.0
# Role: Atomically adds/updates a scrape target in prometheus/targets/targets.json
#       using jq + flock + mktemp (zero Prometheus restart via dir bind-mount).
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

readonly DEFAULT_PORT="9100"
readonly DEFAULT_ENV="production"
readonly DEFAULT_ROLE="core"

TARGETS_FILE="${TARGETS_FILE:-}"
TARGET_IP=""
TARGET_PORT="${DEFAULT_PORT}"
TARGET_ALIAS=""
TARGET_ENV="${DEFAULT_ENV}"
TARGET_ROLE="${DEFAULT_ROLE}"
UPDATE_EXISTING=0
ALLOW_NON_TAILSCALE=0
SKIP_PROBE=0
FORCE_ADD=0
NO_CHOWN=0
DRY_RUN=0

usage() {
    cat <<EOF
Usage: sudo bash ./monitor-node/add_target.sh [OPTIONS]

Adds (or updates) a Prometheus file_sd_configs target atomically inside
prometheus/targets/targets.json (directory bind-mount safe, zero restart).

Options:
  --ip <IP>              Target node Tailscale IPv4 (100.64.0.0/10)
  --port <PORT>          Exporter TCP port (default: ${DEFAULT_PORT})
  --alias, --name <NAME> Human-friendly node alias / instance label
  --env <ENV>            Environment label (default: ${DEFAULT_ENV})
  --role <ROLE>          Node role label (default: ${DEFAULT_ROLE})
  --targets-file <PATH>  Explicit path to targets.json (auto-detected if omitted)
  --update               Update labels if target IP:PORT already exists
  --allow-non-tailscale  Allow valid IPv4 outside 100.64.0.0/10 (lab testing only)
  --skip-probe           Skip HTTP /metrics reachability probe before adding
  --force                Add even if /metrics probe fails in non-interactive mode
  --no-chown             Skip chown ${NEXLOGIQ_PROMETHEUS_UID}:${NEXLOGIQ_PROMETHEUS_GID} (required if non-root)
  --dry-run              Validate and print resulting JSON without modifying disk
  --version              Print version and exit
  -h, --help             Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --ip)
                [[ $# -ge 2 ]] || { log_err "Missing value for --ip"; exit 2; }
                TARGET_IP="$2"; shift 2 ;;
            --port)
                [[ $# -ge 2 ]] || { log_err "Missing value for --port"; exit 2; }
                TARGET_PORT="$2"; shift 2 ;;
            --alias|--name)
                [[ $# -ge 2 ]] || { log_err "Missing value for $1"; exit 2; }
                TARGET_ALIAS="$2"; shift 2 ;;
            --env)
                [[ $# -ge 2 ]] || { log_err "Missing value for --env"; exit 2; }
                TARGET_ENV="$2"; shift 2 ;;
            --role)
                [[ $# -ge 2 ]] || { log_err "Missing value for --role"; exit 2; }
                TARGET_ROLE="$2"; shift 2 ;;
            --targets-file)
                [[ $# -ge 2 ]] || { log_err "Missing value for --targets-file"; exit 2; }
                TARGETS_FILE="$2"; shift 2 ;;
            --update)
                UPDATE_EXISTING=1; shift ;;
            --allow-non-tailscale)
                ALLOW_NON_TAILSCALE=1; shift ;;
            --skip-probe)
                SKIP_PROBE=1; shift ;;
            --force)
                FORCE_ADD=1; shift ;;
            --no-chown)
                NO_CHOWN=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "add_target.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
}

prompt_missing_inputs() {
    if [[ -z "${TARGET_IP}" ]]; then
        [[ -t 0 ]] || { log_err "--ip is required in non-interactive mode."; exit 2; }
        while true; do
            read -r -p "Target node Tailscale IPv4 [100.64.x.x]: " TARGET_IP
            if (( ALLOW_NON_TAILSCALE )); then
                valid_ipv4 "${TARGET_IP}" && break
                log_warn "Invalid IPv4 address."
            else
                valid_tailscale_ipv4 "${TARGET_IP}" && break
                log_warn "Invalid Tailscale IPv4 (expected 100.64.0.0/10). Use --allow-non-tailscale to override."
            fi
        done
    fi

    if [[ -z "${TARGET_ALIAS}" ]]; then
        [[ -t 0 ]] || { log_err "--alias is required in non-interactive mode."; exit 2; }
        while true; do
            read -r -p "Target alias / instance name (e.g. fortress-arm-01): " TARGET_ALIAS
            valid_label "${TARGET_ALIAS}" && break
            log_warn "Alias must match ^[a-zA-Z0-9._-]{1,64}$."
        done
    fi
}

validate_inputs() {
    if (( ALLOW_NON_TAILSCALE )); then
        valid_ipv4 "${TARGET_IP}" || { log_err "Invalid IPv4 address: ${TARGET_IP}"; exit 2; }
    else
        valid_tailscale_ipv4 "${TARGET_IP}" || { log_err "IP '${TARGET_IP}' is not in Tailscale CGNAT range (100.64.0.0/10)."; exit 2; }
    fi
    valid_port "${TARGET_PORT}" || { log_err "Invalid port '${TARGET_PORT}' (integer 1-65535, no leading zeros)."; exit 2; }
    valid_label "${TARGET_ALIAS}" || { log_err "Invalid alias '${TARGET_ALIAS}'. Allowed: [a-zA-Z0-9._-]{1,64}"; exit 2; }
    valid_label "${TARGET_ENV}"   || { log_err "Invalid env '${TARGET_ENV}'. Allowed: [a-zA-Z0-9._-]{1,64}"; exit 2; }
    valid_label "${TARGET_ROLE}"  || { log_err "Invalid role '${TARGET_ROLE}'. Allowed: [a-zA-Z0-9._-]{1,64}"; exit 2; }
}

probe_target() {
    local endpoint="${TARGET_IP}:${TARGET_PORT}"
    if (( SKIP_PROBE || DRY_RUN )); then
        return 0
    fi
    if ! command -v curl >/dev/null 2>&1; then
        log_warn "curl not installed; skipping connectivity probe."
        return 0
    fi
    log_info "Probing http://${endpoint}/metrics ..."
    local metrics_body=""
    metrics_body="$(curl -fsS --max-time 5 "http://${endpoint}/metrics" 2>/dev/null || true)"
    if [[ -n "${metrics_body}" ]] && grep -qE "node_exporter_build_info|# HELP" <<< "${metrics_body}"; then
        log_ok "Endpoint reachable and serving Prometheus metrics."
        return 0
    fi

    log_warn "Endpoint http://${endpoint}/metrics is not reachable right now."
    if (( FORCE_ADD )); then
        log_warn "Continuing due to --force."
        return 0
    fi
    if [[ -t 0 ]]; then
        local reply=""
        read -r -p "Add target anyway? [y/N]: " reply
        case "${reply}" in
            y|Y|yes|YES) return 0 ;;
            *) log_info "Aborted. Verify enable_telemetry.sh ran on ${TARGET_IP}."; exit 1 ;;
        esac
    fi
    die "Probe failed in non-interactive mode. Use --skip-probe or --force to override."
}

main() {
    parse_args "$@"
    verify_command jq
    verify_command mktemp

    TARGETS_FILE="$(resolve_targets_file "${TARGETS_FILE}")"
    prompt_missing_inputs
    validate_inputs

    # Refuse silent permission corruption (0640 non-65534 file locks Prometheus out!)
    if (( ! DRY_RUN && ! NO_CHOWN )) && [[ "${EUID}" -ne 0 ]]; then
        die "Must run as root (sudo) so targets.json remains readable by Prometheus (${NEXLOGIQ_PROMETHEUS_UID}:${NEXLOGIQ_PROMETHEUS_GID}). Pass --no-chown only for non-root lab tests."
    fi

    probe_target

    local targets_dir
    targets_dir="$(dirname "${TARGETS_FILE}")"
    [[ -d "${targets_dir}" ]] || die "Targets directory does not exist: ${targets_dir}"

    local lock_file="${targets_dir}/.targets.json.lock"
    local lock_fd=""
    if (( ! DRY_RUN )) && command -v flock >/dev/null 2>&1; then
        exec {lock_fd}>"${lock_file}"
        nexlogiq_register_lock_fd "${lock_fd}"
        flock -x -w 10 "${lock_fd}" || die "Could not acquire lock on ${lock_file} within 10s."
    fi

    local base_json="[]"
    if [[ -f "${TARGETS_FILE}" ]]; then
        if [[ -s "${TARGETS_FILE}" ]] && grep -q '[^[:space:]]' "${TARGETS_FILE}"; then
            jq -e 'type == "array"' "${TARGETS_FILE}" >/dev/null 2>&1 || \
                die "Existing ${TARGETS_FILE} is corrupted or not a JSON array. Refusing to overwrite!"
            base_json="$(cat "${TARGETS_FILE}")"
        fi
    fi

    local endpoint="${TARGET_IP}:${TARGET_PORT}"
    local exists_count alias_conflict
    exists_count="$(printf '%s\n' "${base_json}" | jq --arg t "${endpoint}" '[.[] | select((.targets // []) | index($t) != null)] | length')"
    alias_conflict="$(
        printf '%s\n' "${base_json}" \
        | jq --arg t "${endpoint}" --arg a "${TARGET_ALIAS}" \
            '[.[] | select(((.labels.alias // .labels.instance // "") == $a) and (((.targets // []) | index($t)) == null))] | length'
    )"

    if (( alias_conflict > 0 )); then
        die "Alias '${TARGET_ALIAS}' is already assigned to a different target in ${TARGETS_FILE}."
    fi
    if (( exists_count > 0 && ! UPDATE_EXISTING )); then
        die "Target '${endpoint}' already exists in ${TARGETS_FILE}. Use --update to modify its labels."
    fi

    local new_json
    new_json="$(
        printf '%s\n' "${base_json}" \
        | jq --arg target "${endpoint}" \
             --arg alias "${TARGET_ALIAS}" \
             --arg env "${TARGET_ENV}" \
             --arg role "${TARGET_ROLE}" \
             '
             (map(
                 if ((.targets // []) | index($target) != null) then
                     .targets = (.targets | map(select(. != $target)))
                 else
                     .
                 end
             ) | map(select((.targets // []) | length > 0)))
             + [
                 {
                     targets: [$target],
                     labels: {
                         instance: $alias,
                         alias: $alias,
                         env: $env,
                         role: $role,
                         managed_by: "nexlogiq-blueprint"
                     }
                 }
             ]
             '
    )"

    printf '%s\n' "${new_json}" | jq -e 'type == "array"' >/dev/null

    if (( DRY_RUN )); then
        log_ok "[DRY ] Validated update for ${TARGETS_FILE}. Resulting JSON:"
        printf '%s\n' "${new_json}"
        exit 0
    fi

    if [[ -f "${TARGETS_FILE}" ]]; then
        cp -p "${TARGETS_FILE}" "${targets_dir}/.targets.json.bak"
        chmod 0640 "${targets_dir}/.targets.json.bak" || true
    fi

    local tmp_file
    tmp_file="$(mktemp "${targets_dir}/.targets.json.tmp.XXXXXX")"
    nexlogiq_register_cleanup "${tmp_file}"

    printf '%s\n' "${new_json}" > "${tmp_file}"
    jq -e 'type == "array"' "${tmp_file}" >/dev/null
    chmod 0640 "${tmp_file}"
    if (( ! NO_CHOWN )); then
        chown "${NEXLOGIQ_PROMETHEUS_UID}:${NEXLOGIQ_PROMETHEUS_GID}" "${tmp_file}"
    fi
    mv -f "${tmp_file}" "${TARGETS_FILE}"

    if (( exists_count > 0 )); then
        log_ok "Updated target '${endpoint}' (${TARGET_ALIAS}) in ${TARGETS_FILE}."
    else
        log_ok "Added target '${endpoint}' (${TARGET_ALIAS}) to ${TARGETS_FILE}."
    fi

    printf "\nCurrent Prometheus targets:\n"
    printf "%-24s %-22s %-14s %-14s\n" "TARGET" "ALIAS" "ROLE" "ENV"
    printf "%-24s %-22s %-14s %-14s\n" "------------------------" "----------------------" "--------------" "--------------"
    jq -r '.[] | (.labels.alias // .labels.instance // "-") as $a | (.labels.role // "-") as $r | (.labels.env // "-") as $e | (.targets // [])[] | [., $a, $r, $e] | @tsv' "${TARGETS_FILE}" \
        | while IFS=$'\t' read -r t a r e; do
            printf "%-24s %-22s %-14s %-14s\n" "${t}" "${a}" "${r}" "${e}"
        done
    printf "\nPrometheus picks up changes inside the bind-mounted directory within 15s (zero restart).\n"
}

main "$@"
