#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Optional Cloudflare Origin Lockdown
# File: core-node/optional/cloudflare_origin_ufw.sh
# Version: 2.2.3
# Role: Restricts public HTTP/HTTPS (80/443 TCP) post-DNAT `ufw route allow`
#       rules strictly to official Cloudflare edge CIDR ranges so origin IPs
#       cannot be bypassed directly. Supports clean --revert back to public.
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
# shellcheck source=../../lib/common.sh
source "${REPO_ROOT}/lib/common.sh"

nexlogiq_init_strict

readonly CF_IPV4_URL="${CF_IPV4_URL:-https://www.cloudflare.com/ips-v4}"
readonly CF_IPV6_URL="${CF_IPV6_URL:-https://www.cloudflare.com/ips-v6}"
readonly CF_TAG="nexlogiq-cf"
readonly PUBLIC_HTTP_TAG="nexlogiq-http-public"
readonly PUBLIC_HTTPS_TAG="nexlogiq-https-public"

ACTION=""
INCLUDE_IPV6=0
IPV4_FILE=""
IPV6_FILE=""
ASSUME_YES=0
DRY_RUN=0

usage() {
    cat <<EOF
Usage: sudo bash ./core-node/optional/cloudflare_origin_ufw.sh [ACTION] [OPTIONS]

Optional add-on for Core Nodes sitting behind Cloudflare Proxy (Orange Cloud).
Replaces broad public 80/443 route rules with strict Cloudflare CIDR rules.

Actions (required — pick one):
  --apply            Fetch & validate Cloudflare CIDRs and lock 80/443 to them
  --revert           Remove Cloudflare-only rules and restore public 80/443 rules
  --status           Show active ${CF_TAG} and public web UFW rules

Options:
  --ipv6             Also apply Cloudflare IPv6 CIDRs (requires UFW IPV6=yes)
  --ipv4-file <PATH> Read IPv4 CIDRs from a local file instead of downloading
  --ipv6-file <PATH> Read IPv6 CIDRs from a local file instead of downloading
  -y, --yes          Skip confirmation prompt
  --dry-run          Validate CIDRs & print planned changes without modifying UFW
  --version          Print version and exit
  -h, --help         Show this help message and exit

Warning: Ensure Cloudflare Proxy (Orange Cloud) is enabled on your DNS records
before running --apply; otherwise direct visitor traffic to 80/443 is dropped.
EOF
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --apply|--revert|--status)
                if [[ -n "${ACTION}" ]]; then
                    log_err "Specify only one action (--apply, --revert, or --status)."
                    exit 2
                fi
                ACTION="${1#--}"
                shift ;;
            --ipv6)
                INCLUDE_IPV6=1; shift ;;
            --ipv4-file)
                [[ $# -ge 2 ]] || { log_err "Missing value for --ipv4-file"; exit 2; }
                IPV4_FILE="$2"; shift 2 ;;
            --ipv6-file)
                [[ $# -ge 2 ]] || { log_err "Missing value for --ipv6-file"; exit 2; }
                IPV6_FILE="$2"; shift 2 ;;
            -y|--yes)
                ASSUME_YES=1; shift ;;
            --dry-run)
                DRY_RUN=1; shift ;;
            --version)
                echo "cloudflare_origin_ufw.sh v${NEXLOGIQ_BLUEPRINT_VERSION}"; exit 0 ;;
            -h|--help)
                usage; exit 0 ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2 ;;
        esac
    done
    if [[ -z "${ACTION}" ]]; then
        log_err "Missing required action: --apply, --revert, or --status."
        usage >&2
        exit 2
    fi
}

valid_cidr_v4() {
    local cidr="${1:-}"
    [[ "${cidr}" == */* ]] || return 1
    local ip="${cidr%/*}"
    local prefix="${cidr##*/}"
    [[ "${ip}" != */* ]] || return 1
    valid_ipv4 "${ip}" || return 1
    [[ "${prefix}" =~ ^(0|[1-9][0-9]*)$ ]] || return 1
    (( 10#${prefix} >= 8 && 10#${prefix} <= 32 ))
}

valid_cidr_v6() {
    local cidr="${1:-}"
    [[ "${cidr}" =~ ^[0-9a-fA-F:]+/([0-9]{1,3})$ ]] || return 1
    local prefix="${BASH_REMATCH[1]}"
    [[ "${prefix}" =~ ^(0|[1-9][0-9]*)$ ]] || return 1
    (( 10#${prefix} >= 16 && 10#${prefix} <= 128 ))
}

matching_tag_rule_numbers() {
    local ufw_numbered_text="${1:-}"
    shift
    local tags=("$@")
    [[ -n "${ufw_numbered_text}" ]] || return 0
    local tag=""
    for tag in "${tags[@]}"; do
        printf '%s\n' "${ufw_numbered_text}" | awk -v t="${tag}" '
        /^\[[[:space:]]*[0-9]+\]/ && index($0, t) > 0 {
            line = $0
            sub(/^\[[[:space:]]*/, "", line)
            sub(/\].*$/, "", line)
            print line
        }'
    done | sort -rn -u
}

load_cidrs() {
    local family="$1" # v4 or v6
    local local_file="$2"
    local url="$3"
    local tmp_file
    tmp_file="$(mktemp)"
    nexlogiq_register_cleanup "${tmp_file}"

    if [[ -n "${local_file}" ]]; then
        [[ -r "${local_file}" ]] || die "Cannot read CIDR file: ${local_file}"
        cp "${local_file}" "${tmp_file}"
    else
        verify_command curl
        curl -fsSL --max-time 20 "${url}" -o "${tmp_file}" || \
            die "Failed to fetch Cloudflare ${family} ranges from ${url}."
    fi

    local line="" count=0
    local -a validated=()
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line//$'\r'/}"
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -z "${line}" || "${line}" == \#* ]] && continue
        if [[ "${family}" == "v4" ]]; then
            valid_cidr_v4 "${line}" || die "Invalid Cloudflare IPv4 CIDR received: '${line}'. Aborting with zero UFW changes."
        else
            valid_cidr_v6 "${line}" || die "Invalid Cloudflare IPv6 CIDR received: '${line}'. Aborting with zero UFW changes."
        fi
        validated+=("${line}")
        count=$(( count + 1 ))
    done < "${tmp_file}"

    (( count > 0 )) || die "No valid Cloudflare ${family} CIDRs loaded. Aborting with zero UFW changes."
    printf '%s\n' "${validated[@]}"
}

canonicalize_cidr() {
    local raw="${1:-}"
    raw="${raw//$'\r'/}"
    raw="${raw#"${raw%%[![:space:]]*}"}"
    raw="${raw%"${raw##*[![:space:]]}"}"
    [[ -n "${raw}" ]] || return 1

    # Strip trailing parenthetical annotations like (v6) if accidentally passed
    raw="${raw%%[[:space:]]*}"

    if command -v python3 >/dev/null 2>&1; then
        local norm=""
        if norm="$(python3 - "${raw}" 2>/dev/null <<'PY'
import ipaddress, sys
val = sys.argv[1].strip()
if val.startswith('[') and ']' in val:
    val = val[1:val.index(']')] + val[val.index(']')+1:]
net = ipaddress.ip_network(val, strict=False)
print(str(net))
PY
        )" && [[ -n "${norm}" ]]; then
            printf '%s\n' "${norm}"
            return 0
        fi
    fi

    # Graceful fallback when python3 is absent or input cannot be parsed
    printf '%s\n' "${raw,,}"
    return 0
}

compute_stale_ufw_rule_numbers() {
    local numbered="${1:-}"
    shift
    local -a raw_desired=("$@")
    local -A desired_cidrs=()
    local cidr="" canon=""
    for cidr in "${raw_desired[@]}"; do
        canon="$(canonicalize_cidr "${cidr}")" || continue
        [[ -n "${canon}" ]] && desired_cidrs["${canon}"]=1
    done

    local -a to_delete=()
    local rule_num=""
    while IFS= read -r rule_num; do
        [[ -n "${rule_num}" ]] && to_delete+=("${rule_num}")
    done < <(matching_tag_rule_numbers "${numbered}" "${PUBLIC_HTTP_TAG}" "${PUBLIC_HTTPS_TAG}")

    local line="" cf_num="" cf_src="" cf_canon=""
    while IFS= read -r line; do
        [[ "${line}" =~ ^\[[[:space:]]*([0-9]+)\] ]] || continue
        cf_num="${BASH_REMATCH[1]}"
        [[ "${line}" == *"${CF_TAG}"* ]] || continue
        cf_src="$(awk '{
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) { print $i; exit }
                if ($i ~ /^[0-9a-fA-F:]*:[0-9a-fA-F:.]*(\/[0-9]+)?$/) { print $i; exit }
            }
        }' <<< "${line}")"
        if [[ -z "${cf_src}" ]]; then
            to_delete+=("${cf_num}")
            continue
        fi
        cf_canon="$(canonicalize_cidr "${cf_src}")" || cf_canon="${cf_src,,}"
        if [[ -z "${desired_cidrs[${cf_canon}]:-}" ]]; then
            to_delete+=("${cf_num}")
        fi
    done <<< "${numbered}"

    if (( ${#to_delete[@]} > 0 )); then
        printf '%s\n' "${to_delete[@]}" | sort -rn -u
    fi
}

apply_cloudflare() {
    local raw_v4="" raw_v6=""
    local -a cidrs_v4=() cidrs_v6=()
    raw_v4="$(load_cidrs "v4" "${IPV4_FILE}" "${CF_IPV4_URL}")" || die "Failed to load valid Cloudflare IPv4 CIDRs."
    mapfile -t cidrs_v4 <<< "${raw_v4}"
    if (( INCLUDE_IPV6 )); then
        raw_v6="$(load_cidrs "v6" "${IPV6_FILE}" "${CF_IPV6_URL}")" || die "Failed to load valid Cloudflare IPv6 CIDRs."
        mapfile -t cidrs_v6 <<< "${raw_v6}"
    fi

    if (( INCLUDE_IPV6 )); then
        log_ok "Validated ${#cidrs_v4[@]} Cloudflare IPv4 CIDR(s) and ${#cidrs_v6[@]} IPv6 CIDR(s)."
    else
        log_ok "Validated ${#cidrs_v4[@]} Cloudflare IPv4 CIDR(s)."
    fi

    if (( DRY_RUN )); then
        log_info "[DRY ] Would remove rules tagged: ${CF_TAG}, ${PUBLIC_HTTP_TAG}, ${PUBLIC_HTTPS_TAG}"
        log_info "[DRY ] Would add ufw route allow 80/443 TCP rules strictly for validated Cloudflare CIDRs."
        return 0
    fi

    verify_command ufw
    if (( ! ASSUME_YES )); then
        [[ -t 0 ]] || die "Non-interactive stdin detected. Re-run with --yes to apply Cloudflare lockdown."
        local reply=""
        read -r -p "Lock ports 80/443 to ${#cidrs_v4[@]} IPv4 Cloudflare CIDRs? [y/N]: " reply
        case "${reply}" in
            y|Y|yes|YES) ;;
            *) log_info "Cancelled. No changes made."; exit 0 ;;
        esac
    fi

    # Add new Cloudflare rules first so there is zero downtime window during replacement
    local cidr=""
    for cidr in "${cidrs_v4[@]}"; do
        ufw route allow proto tcp from "${cidr}" to any port 80 comment "${CF_TAG}-http" >/dev/null
        ufw route allow proto tcp from "${cidr}" to any port 443 comment "${CF_TAG}-https" >/dev/null
    done
    if (( INCLUDE_IPV6 )); then
        for cidr in "${cidrs_v6[@]}"; do
            ufw route allow proto tcp from "${cidr}" to any port 80 comment "${CF_TAG}-http-v6" >/dev/null
            ufw route allow proto tcp from "${cidr}" to any port 443 comment "${CF_TAG}-https-v6" >/dev/null
        done
    fi

    # Remove old public 80/443 rules and any stale nexlogiq-cf rules not in desired CIDRs
    local numbered="" rule_num="" removed=0
    local -a desired_list=("${cidrs_v4[@]}")
    if (( INCLUDE_IPV6 )); then
        desired_list+=("${cidrs_v6[@]}")
    fi

    numbered="$(ufw status numbered 2>/dev/null || true)"
    while IFS= read -r rule_num; do
        [[ -n "${rule_num}" ]] || continue
        ufw --force delete "${rule_num}" >/dev/null
        removed=$(( removed + 1 ))
    done < <(compute_stale_ufw_rule_numbers "${numbered}" "${desired_list[@]}")

    if ufw status 2>/dev/null | grep -q "^Status: active"; then
        ufw reload >/dev/null
    fi
    log_ok "Origin locked to Cloudflare edge CIDRs (removed ${removed} obsolete/broad web rule(s))."
}

revert_cloudflare() {
    if (( DRY_RUN )); then
        log_ok "[DRY ] Would remove all '${CF_TAG}' rules and restore public 80/443 route rules."
        return 0
    fi

    verify_command ufw
    if (( ! ASSUME_YES )); then
        [[ -t 0 ]] || die "Non-interactive stdin detected. Re-run with --yes to revert Cloudflare rules."
        local reply=""
        read -r -p "Remove Cloudflare-only rules and reopen 80/443 publicly? [y/N]: " reply
        case "${reply}" in
            y|Y|yes|YES) ;;
            *) log_info "Cancelled. No changes made."; exit 0 ;;
        esac
    fi

    ufw route allow proto tcp to any port 80 comment "${PUBLIC_HTTP_TAG}" >/dev/null
    ufw route allow proto tcp to any port 443 comment "${PUBLIC_HTTPS_TAG}" >/dev/null

    local numbered="" rule_num="" removed=0
    numbered="$(ufw status numbered 2>/dev/null || true)"
    while IFS= read -r rule_num; do
        [[ -n "${rule_num}" ]] || continue
        ufw --force delete "${rule_num}" >/dev/null
        removed=$(( removed + 1 ))
    done < <(matching_tag_rule_numbers "${numbered}" "${CF_TAG}")

    if ufw status 2>/dev/null | grep -q "^Status: active"; then
        ufw reload >/dev/null
    fi
    log_ok "Reverted to public 80/443 rules (removed ${removed} Cloudflare rule(s))."
}

show_status() {
    local numbered=""
    numbered="$(ufw status numbered 2>/dev/null || true)"
    local matches=""
    matches="$(printf '%s\n' "${numbered}" | grep -E "${CF_TAG}|${PUBLIC_HTTP_TAG}|${PUBLIC_HTTPS_TAG}" || true)"
    if [[ -z "${matches}" ]]; then
        log_info "No Cloudflare or Nexlogiq public web rules found in UFW."
    else
        printf '%s\n' "${matches}"
    fi
}

main() {
    parse_args "$@"
    if (( ! DRY_RUN )); then
        require_root
        init_logging "cloudflare-origin-ufw-${ACTION}"
    elif [[ "${EUID}" -ne 0 ]]; then
        log_warn "Running --dry-run without root (validation mode)."
    fi

    case "${ACTION}" in
        apply)  apply_cloudflare ;;
        revert) revert_cloudflare ;;
        status) verify_command ufw; show_status ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
