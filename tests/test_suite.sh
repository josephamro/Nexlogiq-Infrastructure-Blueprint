#!/usr/bin/env bash
# ==============================================================================
# Nexlogiq AI Infrastructure Blueprint — Unified Verification Test Suite
# File: tests/test_suite.sh
# Version: 2.2.3
# Usage: bash ./tests/test_suite.sh
# ==============================================================================
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

PASS=0
FAIL=0
SKIP=0

ok()   { printf "[PASS] %s\n" "$1"; PASS=$(( PASS + 1 )); }
fail() { printf "[FAIL] %s\n" "$1" >&2; FAIL=$(( FAIL + 1 )); }
skip() { printf "[SKIP] %s\n" "$1"; SKIP=$(( SKIP + 1 )); }

LIB_FILES=(
    "${ROOT_DIR}/lib/common.sh"
)

EXEC_SCRIPTS=(
    "${ROOT_DIR}/common/enable_mfa.sh"
    "${ROOT_DIR}/core-node/provision_core.sh"
    "${ROOT_DIR}/core-node/enable_telemetry.sh"
    "${ROOT_DIR}/core-node/disable_telemetry.sh"
    "${ROOT_DIR}/core-node/optional/coolify_firewall.sh"
    "${ROOT_DIR}/core-node/optional/cloudflare_origin_ufw.sh"
    "${ROOT_DIR}/monitor-node/provision_monitor.sh"
    "${ROOT_DIR}/monitor-node/add_target.sh"
    "${ROOT_DIR}/monitor-node/remove_target.sh"
    "${ROOT_DIR}/tests/security_audit.sh"
)

ALL_SHELL=("${LIB_FILES[@]}" "${EXEC_SCRIPTS[@]}")

TMPDIR_TEST="$(mktemp -d)"
trap 'rm -rf "${TMPDIR_TEST}"' EXIT

echo "=== 1. Syntax, Shebang, LF Line-Endings & Mode Checks ==="
if bash -n "${BASH_SOURCE[0]}"; then ok "bash -n tests/test_suite.sh"; else fail "bash -n tests/test_suite.sh"; fi
for s in "${ALL_SHELL[@]}"; do
    rel="${s#"${ROOT_DIR}/"}"
    if bash -n "${s}"; then ok "bash -n ${rel}"; else fail "bash -n ${rel}"; fi
    if LC_ALL=C grep -q $'\r' "${s}"; then fail "CRLF detected in ${rel}"; else ok "LF endings on ${rel}"; fi
    if head -n1 "${s}" | grep -qx '#!/usr/bin/env bash'; then ok "shebang valid on ${rel}"; else fail "invalid shebang on ${rel}"; fi
done
for s in "${EXEC_SCRIPTS[@]}"; do
    rel="${s#"${ROOT_DIR}/"}"
    if [[ -x "${s}" ]]; then ok "executable bit on ${rel}"; else fail "missing +x on ${rel}"; fi
    if grep -q 'source "${REPO_ROOT}/lib/common.sh"' "${s}" && grep -q 'nexlogiq_init_strict' "${s}"; then
        ok "shared library integration in ${rel}"
    else
        fail "missing lib/common.sh or nexlogiq_init_strict in ${rel}"
    fi
done

echo "=== 2. Static Security & Integration Invariants ==="
if grep -rnEv '^[[:space:]]*#' "${ALL_SHELL[@]}" | grep -q '\bfallocate\b'; then
    fail "fallocate found in executable code"
else
    ok "zero fallocate in executable code (dd everywhere)"
fi

if grep -rnEv '^[[:space:]]*#' "${ALL_SHELL[@]}" | grep -v 'tests/security_audit.sh:' | grep -q '2375'; then
    fail "insecure Docker TCP 2375 found in executable code"
else
    ok "zero Docker TCP 2375 exposure"
fi

if grep -rnEv '^[[:space:]]*#' "${ALL_SHELL[@]}" | grep -qE 'curl[^|]*\|[[:space:]]*(sh|bash)'; then
    fail "pipe-to-shell (curl | sh/bash) found in executable code"
else
    ok "zero curl|sh supply-chain anti-pattern"
fi

if grep -q 'targets\.json:/etc/prometheus/targets\.json' "${ROOT_DIR}/monitor-node/provision_monitor.sh"; then
    fail "legacy single-file targets.json bind-mount found!"
else
    ok "Prometheus uses directory bind-mount (./prometheus/targets:/etc/prometheus/targets:ro)"
fi

if grep -rnEv '^[[:space:]]*#' "${EXEC_SCRIPTS[@]}" | grep -q '00-nexlogiq-hardening\.conf'; then
    fail "inconsistent SSH drop-in naming"
else
    ok "unified 00-nexlogiq.conf SSH drop-in across Core, Monitor & MFA"
fi

if grep -q 'FreeBind=yes' "${ROOT_DIR}/lib/common.sh" \
   && grep -q 'tailscaled\.service' "${ROOT_DIR}/lib/common.sh" \
   && grep -q 'ufw route allow in on tailscale0' "${ROOT_DIR}/monitor-node/provision_monitor.sh"; then
    ok "boot-race FreeBind/tailscaled ordering + post-DNAT ufw route allow present"
else
    fail "missing FreeBind/tailscaled ordering or post-DNAT ufw route allow"
fi

if grep -q 'GF_SECURITY_ADMIN_PASSWORD__FILE=/run/secrets/grafana_admin_password' "${ROOT_DIR}/monitor-node/provision_monitor.sh"; then
    ok "Grafana uses Docker secret file (__FILE) instead of plaintext env"
else
    fail "Grafana secret file missing"
fi

if grep -rnEv '^[[:space:]]*#' "${ALL_SHELL[@]}" | grep -q 'net\.ipv6\.conf\.lo\.disable_ipv6'; then
    fail "found forbidden loopback IPv6 disable"
else
    ok "loopback IPv6 (lo) never disabled"
fi

if grep -rnEv '^[[:space:]]*#' "${ALL_SHELL[@]}" | grep -q 'ufw-docker install.*|| true'; then
    fail "ufw-docker install swallows errors"
else
    ok "ufw-docker install errors fail loudly"
fi

if grep -q 'set -Eeuo pipefail' "${ROOT_DIR}/lib/common.sh"; then
    ok "strict set -Eeuo pipefail (errtrace) active in shared library"
else
    fail "missing set -Eeuo pipefail"
fi

if grep -q 'Production guard: UFW_DOCKER_SHA256 is required' "${ROOT_DIR}/lib/common.sh" \
   && grep -q 'NEXLOGIQ_ALLOW_UNPINNED_UFW_DOCKER="${ALLOW_UNPINNED_UFW_DOCKER:-false}"' "${ROOT_DIR}/lib/common.sh"; then
    ok "ufw-docker enforces SHA-256 verification (fail-closed) by default"
else
    fail "ufw-docker missing fail-closed SHA-256 guard"
fi

if ! grep -qE '^(PROMETHEUS_IMAGE|GRAFANA_IMAGE)=.*:latest' "${ROOT_DIR}/monitor-node/provision_monitor.sh" \
   && ! grep -qE '^GRAFANA_IMAGE=.*grafana-oss' "${ROOT_DIR}/monitor-node/provision_monitor.sh"; then
    ok "Monitor stack default images are pinned (no :latest, no deprecated grafana-oss)"
else
    fail "Monitor stack still uses :latest or deprecated grafana-oss"
fi

echo "=== 3. Optional shellcheck ==="
if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -S warning "${ALL_SHELL[@]}"; then ok "shellcheck passed"; else fail "shellcheck reported issues"; fi
else
    skip "shellcheck not installed"
fi

echo "=== 4. Unit Tests (lib/common.sh) ==="
# shellcheck source=../lib/common.sh
source "${ROOT_DIR}/lib/common.sh"

# Username checks
if valid_username "joseph" && valid_username "nexlogiq_ops-1" \
   && ! valid_username "root" && ! valid_username "sshd" && ! valid_username "Admin" && ! valid_username "1bad"; then
    ok "valid_username accepts valid and rejects reserved/invalid names"
else
    fail "valid_username test failed"
fi

# Port checks (incl. octal leading zero & overflow)
if valid_port "22" && valid_port "2244" && valid_port "65535" \
   && ! valid_port "0" && ! valid_port "65536" && ! valid_port "0800" && ! valid_port "0100" && ! valid_port "0022" \
   && ! valid_port "99999999999999999999999" && ! valid_port "9100" 9100 3000; then
    ok "valid_port blocks octal zeros, overflow, out-of-range & forbidden ports"
else
    fail "valid_port test failed"
fi

# Swap checks
if valid_swap_gb "0" && valid_swap_gb "4" && valid_swap_gb "64" \
   && ! valid_swap_gb "04" && ! valid_swap_gb "65" && ! valid_swap_gb "-1" && ! valid_swap_gb "abc"; then
    ok "valid_swap_gb blocks octal zeros and out-of-range values"
else
    fail "valid_swap_gb test failed"
fi

# IPv4 & Tailscale checks
if valid_tailscale_ipv4 "100.64.0.1" && valid_tailscale_ipv4 "100.127.255.254" \
   && ! valid_tailscale_ipv4 "100.63.255.255" && ! valid_tailscale_ipv4 "100.128.0.1" \
   && ! valid_tailscale_ipv4 "8.8.8.8" && ! valid_tailscale_ipv4 "100.064.0.10" \
   && valid_ipv4 "192.168.1.1" && ! valid_ipv4 "010.0.0.1" && ! valid_ipv4 "256.0.0.1"; then
    ok "valid_ipv4 & valid_tailscale_ipv4 enforce CGNAT bounds and reject octal octets"
else
    fail "IPv4 / Tailscale validation test failed"
fi

# Label & IP:PORT checks
if valid_label "fortress-arm-01" && valid_label "prod_1.0" \
   && ! valid_label "" && ! valid_label "bad label" && ! valid_label "a;rm" \
   && ! valid_label "-evil-flag" && ! valid_label "--help" && ! valid_label ".." && ! valid_label ".hidden" \
   && valid_ip_port "100.64.0.10:9100" && ! valid_ip_port "100.64.0.10:0910" && ! valid_ip_port "100.64.0.10"; then
    ok "valid_label & valid_ip_port behave accurately (incl. leading dash/dot rejection)"
else
    fail "valid_label / valid_ip_port test failed"
fi

# Mock UFW rule matcher (verifies exact TCP port match, descending order, UDP/comment/other-port ignored)
MOCK_UFW="$(cat <<'EOF'
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 100.64.0.10 9100/tcp on tailscale0 ALLOW IN    100.64.0.20                # nexlogiq-telemetry
[ 2] 9100/udp                   ALLOW IN    Anywhere
[ 3] 19100/tcp                  ALLOW IN    Anywhere
[ 4] 22/tcp                     ALLOW IN    Anywhere                   # ticket 9100
[ 5] 9200/tcp on tailscale0     ALLOW IN    100.64.0.20                # nexlogiq-telemetry
[ 6] 9100                       ALLOW IN    Anywhere
[ 7] 9100/tcp (v6)              ALLOW IN    Anywhere (v6)
[ 8] 80/tcp                     ALLOW IN    100.64.0.10 9100
EOF
)"
MATCHED_RULES="$(ufw_matching_rule_numbers "9100" "${MOCK_UFW}" | tr '\n' ',' | sed 's/,$//')"
if [[ "${MATCHED_RULES}" == "7,6,1" ]]; then
    ok "ufw_matching_rule_numbers returned exact descending TCP rules (7,6,1)"
else
    fail "ufw_matching_rule_numbers expected '7,6,1', got '${MATCHED_RULES}'"
fi

# authorized_keys sanitizer test (uses real ssh-keygen keys when available)
SRC_KEYS="${TMPDIR_TEST}/src_keys"
DST_KEYS="${TMPDIR_TEST}/dst_keys"
if command -v ssh-keygen >/dev/null 2>&1; then
    ssh-keygen -q -t ed25519 -N "" -C "me@lap" -f "${TMPDIR_TEST}/test_ed25519"
    ssh-keygen -q -t ecdsa -b 384 -N "" -C "ecdsa@host" -f "${TMPDIR_TEST}/test_ecdsa384"
    ED_KEY="$(cat "${TMPDIR_TEST}/test_ed25519.pub")"
    EC_KEY="$(cat "${TMPDIR_TEST}/test_ecdsa384.pub")"
    printf 'command="echo no" %s\r\n' "${ED_KEY}" > "${SRC_KEYS}"
    printf '  %s\r\n' "${ED_KEY}" >> "${SRC_KEYS}"
    printf '%s\n' "${EC_KEY}" >> "${SRC_KEYS}"
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockInvalidKey invalid\n' >> "${SRC_KEYS}"
    printf '# comment line\n' >> "${SRC_KEYS}"
    sanitize_authorized_keys_file "${SRC_KEYS}" "${DST_KEYS}" 2>/dev/null
    KEY_LINES="$(wc -l < "${DST_KEYS}" | tr -d ' ')"
    if [[ "${KEY_LINES}" -eq 2 ]] && ! grep -q "command=" "${DST_KEYS}" && ! grep -q "IMockInvalidKey" "${DST_KEYS}" && ! LC_ALL=C grep -q $'\r' "${DST_KEYS}"; then
        ok "sanitize_authorized_keys_file stripped command=/CRLF/invalid and preserved 2 real keys (ed25519 & nistp384)"
    else
        fail "sanitize_authorized_keys_file expected 2 valid keys, got ${KEY_LINES}"
    fi
else
    printf 'command="echo no" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey1234567890123456789012345678901234 cloud\r\n' > "${SRC_KEYS}"
    printf '  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockGoodKey0000000000000000000000000000000 me@lap\r\n' >> "${SRC_KEYS}"
    printf 'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQ= ecdsa@host\n' >> "${SRC_KEYS}"
    printf '# comment line\n' >> "${SRC_KEYS}"
    sanitize_authorized_keys_file "${SRC_KEYS}" "${DST_KEYS}" 2>/dev/null
    KEY_LINES="$(wc -l < "${DST_KEYS}" | tr -d ' ')"
    if [[ "${KEY_LINES}" -eq 2 ]] && ! grep -q "command=" "${DST_KEYS}" && ! LC_ALL=C grep -q $'\r' "${DST_KEYS}"; then
        ok "sanitize_authorized_keys_file stripped command=/CRLF and preserved 2 keys (regex mode)"
    else
        fail "sanitize_authorized_keys_file expected 2 clean keys, got ${KEY_LINES}"
    fi
fi

# Mock apply_pam_mfa (Key+TOTP default vs --require-password, scoped nullok stripping!)
MOCK_PAM_1="${TMPDIR_TEST}/pam1"
cat > "${MOCK_PAM_1}" <<'EOF'
@include common-auth
auth required pam_unix.so nullok
#auth required pam_google_authenticator.so nullok
EOF
apply_pam_mfa "${MOCK_PAM_1}" "false"
if grep -qE '^# Disabled by Nexlogiq MFA.*@include common-auth' "${MOCK_PAM_1}" \
   && grep -qE '^auth required pam_unix\.so nullok$' "${MOCK_PAM_1}" \
   && grep -qE '^auth required pam_google_authenticator\.so$' "${MOCK_PAM_1}"; then
    ok "apply_pam_mfa (Key+TOTP) disabled common-auth, uncommented MFA, scoped nullok removal"
else
    fail "apply_pam_mfa (Key+TOTP) unexpected output: $(cat "${MOCK_PAM_1}")"
fi

# Idempotency check: re-run Key+TOTP twice, then switch to --require-password (must restore line 1 IN PLACE)
apply_pam_mfa "${MOCK_PAM_1}" "false"
apply_pam_mfa "${MOCK_PAM_1}" "true"
if ! grep -qE '^# Disabled by Nexlogiq' "${MOCK_PAM_1}" \
   && [[ "$(head -n1 "${MOCK_PAM_1}")" == "@include common-auth" ]] \
   && [[ "$(grep -cE '^[[:space:]]*@include[[:space:]]+common-auth' "${MOCK_PAM_1}")" -eq 1 ]] \
   && [[ "$(grep -cE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so' "${MOCK_PAM_1}")" -eq 1 ]]; then
    ok "apply_pam_mfa (--require-password) restored common-auth IN PLACE idempotently"
else
    fail "apply_pam_mfa (--require-password) unexpected output: $(cat "${MOCK_PAM_1}")"
fi

# Regression check: consecutive duplicate nullok tokens must all be stripped
MOCK_PAM_DUP="${TMPDIR_TEST}/pam_dup"
cat > "${MOCK_PAM_DUP}" <<'EOF'
@include common-auth
auth required pam_unix.so nullok
auth required pam_google_authenticator.so nullok nullok secret=/etc/ga
EOF
apply_pam_mfa "${MOCK_PAM_DUP}" "false"
if grep -qE '^auth required pam_unix\.so nullok$' "${MOCK_PAM_DUP}" \
   && grep -qE '^auth required pam_google_authenticator\.so secret=/etc/ga$' "${MOCK_PAM_DUP}"; then
    ok "apply_pam_mfa stripped consecutive duplicate nullok tokens while preserving other flags"
else
    fail "apply_pam_mfa duplicate nullok regression failed: $(cat "${MOCK_PAM_DUP}")"
fi

# Verify append behavior when pam_google_authenticator.so is absent initially
MOCK_PAM_2="${TMPDIR_TEST}/pam2"
printf '@include common-auth\n' > "${MOCK_PAM_2}"
apply_pam_mfa "${MOCK_PAM_2}" "false"
apply_pam_mfa "${MOCK_PAM_2}" "false"
if [[ "$(grep -cE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator\.so' "${MOCK_PAM_2}")" -eq 1 ]]; then
    ok "apply_pam_mfa appended pam_google_authenticator.so once when missing"
else
    fail "apply_pam_mfa duplicate append check failed"
fi

# Test set_sshd_kv (update, dedupe, and prepend-if-missing)
MOCK_SSHD="${TMPDIR_TEST}/sshd_drop"
cat > "${MOCK_SSHD}" <<'EOF'
Port 2244
PasswordAuthentication yes
PasswordAuthentication yes
EOF
set_sshd_kv "${MOCK_SSHD}" "PasswordAuthentication" "no"
set_sshd_kv "${MOCK_SSHD}" "AuthenticationMethods" "publickey,keyboard-interactive"
if [[ "$(grep -c '^PasswordAuthentication ' "${MOCK_SSHD}")" -eq 1 ]] \
   && grep -qx 'PasswordAuthentication no' "${MOCK_SSHD}" \
   && [[ "$(head -n1 "${MOCK_SSHD}")" == "AuthenticationMethods publickey,keyboard-interactive" ]]; then
    ok "set_sshd_kv deduplicated directive and prepended missing directive"
else
    fail "set_sshd_kv unexpected output: $(cat "${MOCK_SSHD}")"
fi

echo "=== 5. Dry-Run & CLI Validation Tests ==="
if bash "${ROOT_DIR}/core-node/provision_core.sh" --dry-run --user joseph --ssh-port 2222 --non-interactive >/dev/null 2>&1; then
    ok "provision_core.sh --dry-run valid"
else
    fail "provision_core.sh --dry-run valid"
fi
if bash "${ROOT_DIR}/core-node/provision_core.sh" --dry-run --user root --ssh-port 2222 --non-interactive >/dev/null 2>&1; then
    fail "provision_core.sh should reject --user root"
else
    ok "provision_core.sh rejects --user root"
fi
if bash "${ROOT_DIR}/core-node/provision_core.sh" --dry-run --user joseph --ssh-port 0800 --non-interactive >/dev/null 2>&1; then
    fail "provision_core.sh should reject octal port 0800"
else
    ok "provision_core.sh rejects octal port 0800"
fi
if bash "${ROOT_DIR}/core-node/provision_core.sh" --dry-run --user joseph --ssh-port 9100 --non-interactive >/dev/null 2>&1; then
    fail "provision_core.sh should reject reserved port 9100"
else
    ok "provision_core.sh rejects reserved port 9100"
fi

if bash "${ROOT_DIR}/common/enable_mfa.sh" --dry-run --user joseph >/dev/null 2>&1; then
    ok "enable_mfa.sh --dry-run valid"
else
    fail "enable_mfa.sh --dry-run valid"
fi

if bash "${ROOT_DIR}/monitor-node/provision_monitor.sh" --dry-run --user joseph --ssh-port 2244 --tailscale-ip 100.64.0.20 --non-interactive >/dev/null 2>&1; then
    ok "provision_monitor.sh --dry-run valid"
else
    fail "provision_monitor.sh --dry-run valid"
fi
if bash "${ROOT_DIR}/monitor-node/provision_monitor.sh" --dry-run --user root --ssh-port 2244 --non-interactive >/dev/null 2>&1; then
    fail "provision_monitor.sh should reject --user root"
else
    ok "provision_monitor.sh rejects --user root"
fi
if bash "${ROOT_DIR}/monitor-node/provision_monitor.sh" --dry-run --user joseph --ssh-port 3000 --non-interactive >/dev/null 2>&1; then
    fail "provision_monitor.sh should reject conflicting port 3000"
else
    ok "provision_monitor.sh rejects conflicting port 3000"
fi
if bash "${ROOT_DIR}/monitor-node/provision_monitor.sh" --dry-run --user joseph --ssh-port 2244 --swap-gb 04 --non-interactive >/dev/null 2>&1; then
    fail "provision_monitor.sh should reject octal swap 04"
else
    ok "provision_monitor.sh rejects octal swap 04"
fi
if bash "${ROOT_DIR}/monitor-node/provision_monitor.sh" --dry-run --user joseph --ssh-port 2244 --tailscale-ip 8.8.8.8 --non-interactive >/dev/null 2>&1; then
    fail "provision_monitor.sh should reject public tailscale IP"
else
    ok "provision_monitor.sh rejects public tailscale IP"
fi

if bash "${ROOT_DIR}/core-node/enable_telemetry.sh" --dry-run --core-ip 100.64.0.10 --monitor-ip 100.64.0.20 --port 9100 --non-interactive >/dev/null 2>&1; then
    ok "enable_telemetry.sh --dry-run valid"
else
    fail "enable_telemetry.sh --dry-run valid"
fi
if bash "${ROOT_DIR}/core-node/enable_telemetry.sh" --dry-run --core-ip 100.64.0.10 --monitor-ip 8.8.8.8 --non-interactive >/dev/null 2>&1; then
    fail "enable_telemetry.sh should reject public monitor IP"
else
    ok "enable_telemetry.sh rejects public monitor IP"
fi
if bash "${ROOT_DIR}/core-node/enable_telemetry.sh" --dry-run --core-ip 100.64.0.10 --monitor-ip 100.64.0.20 --port 0910 --non-interactive >/dev/null 2>&1; then
    fail "enable_telemetry.sh should reject octal port 0910"
else
    ok "enable_telemetry.sh rejects octal port 0910"
fi
if bash "${ROOT_DIR}/core-node/enable_telemetry.sh" --dry-run --core-ip 100.64.0.10 --monitor-ip 100.64.0.10 --non-interactive >/dev/null 2>&1; then
    fail "enable_telemetry.sh should reject self-scrape without flag"
else
    ok "enable_telemetry.sh rejects self-scrape without --allow-self-scrape"
fi
if bash "${ROOT_DIR}/core-node/enable_telemetry.sh" --dry-run --core-ip 100.64.0.10 --monitor-ip 100.64.0.10 --allow-self-scrape --non-interactive >/dev/null 2>&1; then
    ok "enable_telemetry.sh accepts self-scrape with --allow-self-scrape"
else
    fail "enable_telemetry.sh should accept self-scrape with --allow-self-scrape"
fi

if bash "${ROOT_DIR}/core-node/disable_telemetry.sh" --dry-run --port 9100 >/dev/null 2>&1; then
    ok "disable_telemetry.sh --dry-run valid"
else
    fail "disable_telemetry.sh --dry-run valid"
fi
if bash "${ROOT_DIR}/core-node/disable_telemetry.sh" --dry-run --port 0910 >/dev/null 2>&1; then
    fail "disable_telemetry.sh should reject octal port 0910"
else
    ok "disable_telemetry.sh rejects octal port 0910"
fi

# Optional template add-ons dry-run & CIDR validation tests
if bash "${ROOT_DIR}/core-node/optional/coolify_firewall.sh" --enable --dry-run >/dev/null 2>&1 \
   && bash "${ROOT_DIR}/core-node/optional/coolify_firewall.sh" --disable --dry-run >/dev/null 2>&1; then
    ok "coolify_firewall.sh --enable/--disable --dry-run valid"
else
    fail "coolify_firewall.sh --dry-run failed"
fi
if bash "${ROOT_DIR}/core-node/optional/coolify_firewall.sh" --enable --disable --dry-run >/dev/null 2>&1; then
    fail "coolify_firewall.sh should reject conflicting actions"
else
    ok "coolify_firewall.sh rejects conflicting actions"
fi

CF_V4_GOOD="${TMPDIR_TEST}/cf_v4_good"
CF_V4_BAD="${TMPDIR_TEST}/cf_v4_bad"
CF_V6_GOOD="${TMPDIR_TEST}/cf_v6_good"
printf "173.245.48.0/20\n103.21.244.0/22\n" > "${CF_V4_GOOD}"
printf "2400:cb00::/32\n" > "${CF_V6_GOOD}"
printf "999.0.0.0/24\n" > "${CF_V4_BAD}"
if bash "${ROOT_DIR}/core-node/optional/cloudflare_origin_ufw.sh" --apply --dry-run --ipv4-file "${CF_V4_GOOD}" --ipv6 --ipv6-file "${CF_V6_GOOD}" >/dev/null 2>&1; then
    ok "cloudflare_origin_ufw.sh --apply --dry-run accepts valid IPv4/IPv6 CIDRs"
else
    fail "cloudflare_origin_ufw.sh --apply --dry-run failed on valid CIDRs"
fi
if bash "${ROOT_DIR}/core-node/optional/cloudflare_origin_ufw.sh" --apply --dry-run --ipv4-file "${CF_V4_BAD}" >/dev/null 2>&1; then
    fail "cloudflare_origin_ufw.sh should reject invalid IPv4 CIDR"
else
    ok "cloudflare_origin_ufw.sh rejects invalid IPv4 CIDR"
fi
if bash "${ROOT_DIR}/core-node/optional/cloudflare_origin_ufw.sh" --revert --dry-run >/dev/null 2>&1; then
    ok "cloudflare_origin_ufw.sh --revert --dry-run valid"
else
    fail "cloudflare_origin_ufw.sh --revert --dry-run failed"
fi

if bash "${ROOT_DIR}/tests/security_audit.sh" --dry-run --profile core >/dev/null 2>&1 \
   && bash "${ROOT_DIR}/tests/security_audit.sh" --dry-run --profile monitor --with-lynis >/dev/null 2>&1; then
    ok "security_audit.sh --dry-run valid (core & monitor profiles)"
else
    fail "security_audit.sh --dry-run failed"
fi

echo "=== 6. Functional Target Lifecycle Tests (requires jq) ==="
if command -v jq >/dev/null 2>&1; then
    TDIR="${TMPDIR_TEST}/prometheus/targets"
    mkdir -p "${TDIR}"
    TF="${TDIR}/targets.json"
    printf '[]\n' > "${TF}"

    # Verify non-root refusal without --no-chown
    if [[ "${EUID}" -ne 0 ]]; then
        if bash "${ROOT_DIR}/monitor-node/add_target.sh" --targets-file "${TF}" --ip 100.64.0.10 --port 9100 --alias core-01 --skip-probe >/dev/null 2>&1; then
            fail "add_target.sh should refuse non-root without --no-chown"
        else
            ok "add_target.sh refuses non-root without --no-chown"
        fi
    else
        skip "non-root guard test skipped (running as root)"
    fi

    bash "${ROOT_DIR}/monitor-node/add_target.sh" --targets-file "${TF}" --ip 100.64.0.10 --port 9100 --alias core-01 --skip-probe --no-chown >/dev/null
    bash "${ROOT_DIR}/monitor-node/add_target.sh" --targets-file "${TF}" --ip 100.64.0.11 --port 9100 --alias core-02 --env staging --role worker --skip-probe --no-chown >/dev/null
    if [[ "$(jq 'length' "${TF}")" -eq 2 ]]; then ok "add_target.sh added 2 targets"; else fail "add_target.sh expected 2 targets"; fi

    if bash "${ROOT_DIR}/monitor-node/add_target.sh" --targets-file "${TF}" --ip 100.64.0.10 --port 9100 --alias core-01 --skip-probe --no-chown >/dev/null 2>&1; then
        fail "add_target.sh should reject duplicate without --update"
    else
        ok "add_target.sh rejects duplicate target"
    fi

    if bash "${ROOT_DIR}/monitor-node/add_target.sh" --targets-file "${TF}" --ip 100.64.0.12 --port 9100 --alias core-01 --skip-probe --no-chown >/dev/null 2>&1; then
        fail "add_target.sh should reject alias conflict"
    else
        ok "add_target.sh rejects alias conflict"
    fi

    OLD_INODE="$(stat -c '%i' "${TF}")"
    bash "${ROOT_DIR}/monitor-node/add_target.sh" --targets-file "${TF}" --ip 100.64.0.10 --port 9100 --alias core-01 --env dr --update --skip-probe --no-chown >/dev/null
    NEW_INODE="$(stat -c '%i' "${TF}")"
    if [[ "$(jq -r '.[] | select(.labels.alias=="core-01") | .labels.env' "${TF}")" == "dr" && "${OLD_INODE}" != "${NEW_INODE}" && -f "${TDIR}/.targets.json.bak" ]]; then
        ok "add_target.sh --update atomically replaced inode and wrote .targets.json.bak"
    else
        fail "add_target.sh --update failed"
    fi

    bash "${ROOT_DIR}/monitor-node/remove_target.sh" --targets-file "${TF}" --alias core-02 --yes --no-chown >/dev/null
    if [[ "$(jq 'length' "${TF}")" -eq 1 ]]; then ok "remove_target.sh removed target by alias"; else fail "remove_target.sh --alias failed"; fi

    bash "${ROOT_DIR}/monitor-node/remove_target.sh" --targets-file "${TF}" --ip 100.64.0.10 --yes --no-chown >/dev/null
    if [[ "$(jq 'length' "${TF}")" -eq 0 ]]; then ok "remove_target.sh removed target by ip"; else fail "remove_target.sh --ip failed"; fi

    printf '{broken\n' > "${TF}"
    if bash "${ROOT_DIR}/monitor-node/add_target.sh" --targets-file "${TF}" --ip 100.64.0.10 --port 9100 --alias core-01 --skip-probe --no-chown >/dev/null 2>&1; then
        fail "add_target.sh should refuse corrupted targets.json"
    else
        ok "add_target.sh refuses corrupted targets.json"
    fi
else
    skip "jq not installed (install jq to run target lifecycle tests)"
fi

echo "=== 6b. Security Audit & Cloudflare Rule-Pruning Regression Tests ==="
AUDIT_AWK_EXPR="$(sed -n "s/.*awk '\([^']*\)'.*/\1/p" "${ROOT_DIR}/tests/security_audit.sh" | grep '2375|3000|3001|9090|9100' | head -n1 || true)"
if [[ -n "${AUDIT_AWK_EXPR}" ]]; then
    MATCHED_WILDCARDS="$(printf '%s\n' \
        'LISTEN 0 4096 *:9100 *:*' \
        'LISTEN 0 4096 :::3000 *:*' \
        'LISTEN 0 4096 [::]:9090 *:*' \
        'LISTEN 0 4096 0.0.0.0:2375 *:*' \
        'LISTEN 0 4096 100.64.0.1:9100 *:*' \
        'LISTEN 0 4096 127.0.0.1:3000 *:*' \
        'LISTEN 0 4096 [fd7a:115c:a1e0::1]:9090 *:*' \
        | awk "${AUDIT_AWK_EXPR}" | wc -l | tr -d ' ')"
    if [[ "${MATCHED_WILDCARDS}" -eq 4 ]]; then
        ok "security_audit.sh wildcard regex catches *:9100, :::3000, [::]:9090, 0.0.0.0:2375 and ignores private IPs"
    else
        fail "security_audit.sh wildcard regex matched ${MATCHED_WILDCARDS} lines (expected 4)"
    fi
else
    fail "Could not extract wildcard port regex from tests/security_audit.sh"
fi

CF_TEST_OUT="$(bash -c '
    set -Eeuo pipefail
    source "$1"
    c1="$(canonicalize_cidr "2400:CB00:0000:0000:0000:0000:0000:0000/32")"
    c2="$(canonicalize_cidr "2400:cb00:1::1/32")"
    c3="$(canonicalize_cidr "173.245.48.5/20")"
    c4="$(canonicalize_cidr "::FFFF:192.0.2.1/128")"
    c5="$(canonicalize_cidr "2001:db8::1")"
    [[ "${c1}" == "2400:cb00::/32" ]] || { echo "FAIL c1=${c1}"; exit 1; }
    [[ "${c2}" == "2400:cb00::/32" ]] || { echo "FAIL c2=${c2}"; exit 1; }
    [[ "${c3}" == "173.245.48.0/20" ]] || { echo "FAIL c3=${c3}"; exit 1; }
    [[ "${c4}" == "::ffff:192.0.2.1/128" || "${c4}" == "::ffff:c000:201/128" ]] || { echo "FAIL c4=${c4}"; exit 1; }
    [[ "${c5}" == "2001:db8::1/128" ]] || { echo "FAIL c5=${c5}"; exit 1; }

    # Graceful fallback when python3 is absent
    c6="$(PATH="/nonexistent" canonicalize_cidr "2400:CB00::/32")"
    [[ "${c6}" == "2400:cb00::/32" ]] || { echo "FAIL c6=${c6}"; exit 1; }

    sample_ufw="$(cat <<EOF
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 80/tcp                     ALLOW FWD   173.245.48.0/20            # nexlogiq-cf-http
[ 2] 443/tcp                    ALLOW FWD   199.27.128.0/21            # nexlogiq-cf-https
[ 3] 80/tcp                     ALLOW FWD   173.245.48.5/20            # nexlogiq-cf-http
[ 4] 80/tcp (v6)                ALLOW FWD   2400:CB00:0000:0000:0000:0000:0000:0000/32 # nexlogiq-cf-http-v6
[ 5] 443/tcp (v6)               ALLOW FWD   2400:cb00:1::1/32          # nexlogiq-cf-https-v6
[ 6] 443/tcp (v6)               ALLOW FWD   ::FFFF:192.0.2.1/128       # nexlogiq-cf-https-v6
[ 7] 80/tcp                     ALLOW FWD   Anywhere                   # nexlogiq-http-public
[ 8] 443/tcp                    ALLOW FWD   Anywhere                   # nexlogiq-https-public
[ 9] 80/tcp                     ALLOW FWD   malformed                  # nexlogiq-cf-http
EOF
)"
    got="$(compute_stale_ufw_rule_numbers "${sample_ufw}" "173.245.48.0/20" "2400:cb00::/32" "::ffff:192.0.2.1/128" | paste -sd, -)"
    [[ "${got}" == "9,8,7,2" ]] || { echo "FAIL got=${got} expected=9,8,7,2"; exit 1; }
    echo "OK"
' _ "${ROOT_DIR}/core-node/optional/cloudflare_origin_ufw.sh" 2>&1)"
if [[ "${CF_TEST_OUT}" == "OK" ]]; then
    ok "cloudflare_origin_ufw.sh canonicalizes IPv4/IPv6 edge cases, falls back without python3, and prunes only stale rules in descending order"
else
    fail "cloudflare_origin_ufw.sh helper test failed: ${CF_TEST_OUT}"
fi

echo "=== 7. Checksum Integrity (SHA256SUMS) ==="
if [[ -f "${ROOT_DIR}/SHA256SUMS" ]] && command -v sha256sum >/dev/null 2>&1; then
    if (cd "${ROOT_DIR}" && sha256sum -c SHA256SUMS >/dev/null); then
        ok "SHA256SUMS verification passed"
    else
        fail "SHA256SUMS verification failed"
    fi
else
    skip "SHA256SUMS or sha256sum missing"
fi

printf "\n=== Summary: %d passed, %d failed, %d skipped ===\n" "${PASS}" "${FAIL}" "${SKIP}"
(( FAIL == 0 ))
