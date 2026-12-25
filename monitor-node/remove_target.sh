#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Interactive Prometheus Target Remover
# File: monitor-node/remove_target.sh
# Version: 2.2.3
# Role: Safely removes targets from prometheus/targets/targets.json via
#       interactive CLI menu or scripted selectors using jq + flock + mktemp.
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

TARGETS_FILE="${TARGETS_FILE:-}"
SELECTOR_TARGET=""
SELECTOR_IP=""
SELECTOR_ALIAS=""
ASSUME_YES=0
NO_CHOWN=0
DRY_RUN=0

usage() {
    cat <<EOF
Usage: sudo bash ./monitor-node/remove_target.sh [OPTIONS]

Removes scrape target(s) atomically from prometheus/targets/targets.json.
Run without selector flags for an interactive numbered menu.

Options:
  --target <IP:PORT>     Remove exact endpoint (e.g. 100.64.0.10:9100)
  --ip <IP>              Remove all endpoints matching IPv4 address
  --alias, --name <NAME> Remove endpoint(s) matching alias/instance label
  --targets-file <PATH>  Explicit path to targets.json (auto-detected if omitted)
  -y, --yes              Skip confirmation prompt
  --no-chown             Skip chown ${NEXLOGIQ_PROMETHEUS_UID}:${NEXLOGIQ_PROMETHEUS_GID} (required if non-root)
  --dry-run              Preview updated JSON without modifying targets.json
  --version              Print version and exit
  -h, --help             Show this help message and exit
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --target)
                [[ $# -ge 2 ]] || { log_err "Missing value for --target"; exit 2; }
                SELECTOR_TARGET="$2"; shift 2 ;;
            --ip)
                [[ $# -ge 2 ]] || { log_err "Missing value for --ip"; exit 2; }
                SELECTOR_IP="$2"; shift 2 ;;
            --alias|--name)
                [[ $# -ge 2 ]] || { log_err "Missing value for $1"; exit 2; }
                SELECTOR_ALIAS="$2"; shift 2 ;;
            --targets-file)
                [[ $# -ge 2 ]] || { log_err "Missing value for --targets-file"; exit 2; }
                TARGETS_FILE="$2"; shift 2 ;;
            -y|--yes)
                ASSUME_YES=1; shift ;;
            --no-chown)
                NO_CHOWN=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "remove_target.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
}

print_targets_table() {
    local json_data="$1"
    local count
    count="$(printf '%s\n' "${json_data}" | jq '[.[] | (.targets // [])[]] | length')"
    if (( count == 0 )); then
        log_info "No targets currently configured."
        return 0
    fi
    printf "\n%-4s %-24s %-22s %-14s %-14s\n" "#" "TARGET" "ALIAS" "ROLE" "ENV"
    printf "%-4s %-24s %-22s %-14s %-14s\n" "---" "------------------------" "----------------------" "--------------" "--------------"
    local idx=1
    printf '%s\n' "${json_data}" \
        | jq -r '.[] | (.labels.alias // .labels.instance // "-") as $a | (.labels.role // "-") as $r | (.labels.env // "-") as $e | (.targets // [])[] | [., $a, $r, $e] | @tsv' \
        | while IFS=$'\t' read -r t a r e; do
            printf "%-4s %-24s %-22s %-14s %-14s\n" "${idx}" "${t}" "${a}" "${r}" "${e}"
            idx=$(( idx + 1 ))
        done
}

main() {
    parse_args "$@"
    verify_command jq
    verify_command mktemp

    TARGETS_FILE="$(resolve_targets_file "${TARGETS_FILE}")"

    local selector_count=0
    if [[ -n "${SELECTOR_TARGET}" ]]; then
        valid_ip_port "${SELECTOR_TARGET}" || { log_err "Invalid --target '${SELECTOR_TARGET}' (expected IPv4:PORT)."; exit 2; }
        selector_count=$(( selector_count + 1 ))
    fi
    if [[ -n "${SELECTOR_IP}" ]]; then
        valid_ipv4 "${SELECTOR_IP}" || { log_err "Invalid --ip '${SELECTOR_IP}'."; exit 2; }
        selector_count=$(( selector_count + 1 ))
    fi
    if [[ -n "${SELECTOR_ALIAS}" ]]; then
        valid_label "${SELECTOR_ALIAS}" || { log_err "Invalid --alias '${SELECTOR_ALIAS}'."; exit 2; }
        selector_count=$(( selector_count + 1 ))
    fi
    if (( selector_count > 1 )); then
        log_err "Specify only one of --target, --ip, or --alias."
        exit 2
    fi

    if (( ! DRY_RUN && ! NO_CHOWN )) && [[ "${EUID}" -ne 0 ]]; then
        die "Must run as root (sudo) so targets.json remains readable by Prometheus (${NEXLOGIQ_PROMETHEUS_UID}:${NEXLOGIQ_PROMETHEUS_GID}). Pass --no-chown only for non-root lab tests."
    fi

    [[ -f "${TARGETS_FILE}" ]] || die "Targets file does not exist: ${TARGETS_FILE}"
    local targets_dir
    targets_dir="$(dirname "${TARGETS_FILE}")"

    local lock_file="${targets_dir}/.targets.json.lock"
    local lock_fd=""
    if (( ! DRY_RUN )) && command -v flock >/dev/null 2>&1; then
        exec {lock_fd}>"${lock_file}"
        nexlogiq_register_lock_fd "${lock_fd}"
        flock -x -w 10 "${lock_fd}" || die "Could not acquire lock on ${lock_file} within 10s."
    fi

    jq -e 'type == "array"' "${TARGETS_FILE}" >/dev/null 2>&1 || \
        die "File ${TARGETS_FILE} is corrupted or not a JSON array. Refusing to modify!"

    local base_json
    base_json="$(cat "${TARGETS_FILE}")"

    local -a all_targets=()
    mapfile -t all_targets < <(printf '%s\n' "${base_json}" | jq -r '.[] | (.targets // [])[]')
    if (( ${#all_targets[@]} == 0 )); then
        log_info "Targets file is already empty (${TARGETS_FILE}). Nothing to remove."
        exit 0
    fi

    if (( selector_count == 0 )); then
        [[ -t 0 ]] || { log_err "No selector provided in non-interactive mode. Pass --target, --ip, or --alias."; exit 2; }
        printf "%b=== Nexlogiq Monitor Node :: Remove Scrape Target ===%b\n" "${C_CYAN}" "${C_RESET}"
        print_targets_table "${base_json}"
        printf "\nEnter target number to remove (1-%d), or 'q' to cancel: " "${#all_targets[@]}"
        local choice=""
        read -r choice
        case "${choice}" in
            q|Q|0|"") log_info "Cancelled. No changes made."; exit 0 ;;
        esac
        if [[ ! "${choice}" =~ ^(0|[1-9][0-9]*)$ ]] || (( 10#${choice} < 1 || 10#${choice} > ${#all_targets[@]} )); then
            log_err "Invalid selection: ${choice}"
            exit 2
        fi
        SELECTOR_TARGET="${all_targets[$(( 10#${choice} - 1 ))]}"
    fi

    local new_json="" matched_list=""
    if [[ -n "${SELECTOR_TARGET}" ]]; then
        matched_list="$(printf '%s\n' "${base_json}" | jq -r --arg t "${SELECTOR_TARGET}" '.[] | (.targets // [])[] | select(. == $t)')"
        new_json="$(
            printf '%s\n' "${base_json}" \
            | jq --arg t "${SELECTOR_TARGET}" '
                map(.targets = ((.targets // []) | map(select(. != $t))))
                | map(select((.targets // []) | length > 0))
            '
        )"
    elif [[ -n "${SELECTOR_IP}" ]]; then
        matched_list="$(printf '%s\n' "${base_json}" | jq -r --arg ip "${SELECTOR_IP}" '.[] | (.targets // [])[] | select(startswith($ip + ":"))')"
        new_json="$(
            printf '%s\n' "${base_json}" \
            | jq --arg ip "${SELECTOR_IP}" '
                map(.targets = ((.targets // []) | map(select(startswith($ip + ":") | not))))
                | map(select((.targets // []) | length > 0))
            '
        )"
    else
        matched_list="$(printf '%s\n' "${base_json}" | jq -r --arg a "${SELECTOR_ALIAS}" '.[] | select((.labels.alias // .labels.instance // "") == $a) | (.targets // [])[]')"
        new_json="$(
            printf '%s\n' "${base_json}" \
            | jq --arg a "${SELECTOR_ALIAS}" '
                map(select((.labels.alias // .labels.instance // "") != $a))
            '
        )"
    fi

    [[ -n "${matched_list}" ]] || die "No matching target found in ${TARGETS_FILE}."

    printf "\nTargets selected for removal:\n"
    printf '%s\n' "${matched_list}" | sed 's/^/  - /'

    if (( ! ASSUME_YES && ! DRY_RUN )); then
        [[ -t 0 ]] || { log_err "Non-interactive stdin detected. Re-run with --yes to confirm removal."; exit 2; }
        local reply=""
        read -r -p "Confirm removal? [y/N]: " reply
        case "${reply}" in
            y|Y|yes|YES) ;;
            *) log_info "Cancelled. No changes made."; exit 0 ;;
        esac
    fi

    printf '%s\n' "${new_json}" | jq -e 'type == "array"' >/dev/null

    if (( DRY_RUN )); then
        log_ok "[DRY ] Validated removal. Resulting JSON:"
        printf '%s\n' "${new_json}"
        exit 0
    fi

    cp -p "${TARGETS_FILE}" "${targets_dir}/.targets.json.bak"
    chmod 0640 "${targets_dir}/.targets.json.bak" || true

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

    log_ok "Target(s) removed atomically from ${TARGETS_FILE}."
    print_targets_table "${new_json}"
}

main "$@"
