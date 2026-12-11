#!/usr/bin/env bash
# ==============================================================================
# scan_packages_cve.sh — package versions + critical binary hash baseline
# ------------------------------------------------------------------------------
# Extracts installed package versions (for CVE comparison) and hashes critical
# binaries (for known-good baseline comparison). Fully static — no execution.
#
# Output: 29_packages_cve/installed_packages.txt + critical_binaries.sha256
# ==============================================================================
set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
for _c in "$TOOLKIT_ROOT/modules/core/colors.sh"; do [[ -f "$_c" ]] && source "$_c" && break; done
source "$TOOLKIT_ROOT/modules/core/mount_evidence.sh" 2>/dev/null || true
[[ $EUID -ne 0 ]] && { log_err "Run with root privileges (sudo)."; exit 1; }

ISO_PATH=""; MNT_ROOT=""; OUT_DIR="";
while [[ $# -gt 0 ]]; do case "$1" in --iso) ISO_PATH="$2"; shift 2;; --root) MNT_ROOT="$2"; shift 2;; --out) OUT_DIR="$2"; shift 2;; --image-type) IMAGE_TYPE="$2"; shift 2;; *) echo "[ERROR] Unknown: $1" >&2; exit 1;; esac; done
[[ -z "$OUT_DIR" || ( -z "$ISO_PATH" && -z "$MNT_ROOT" ) ]] && { echo "Usage: sudo $0 (--iso <image> | --root <dir>) --out <dir>" >&2; exit 1; }
mkdir -p "$OUT_DIR"

if [[ -n "$ISO_PATH" ]]; then
    mount_evidence "$ISO_PATH" "/mnt/dfir_scan_$$" \
        || { log_err "mount_evidence failed for $ISO_PATH"; exit 2; }
    MNT_ROOT="${DFIR_EVIDENCE_ROOT:-}"
fi
MNT_ROOT="$(realpath "$MNT_ROOT")"
log_banner "PACKAGE / CVE VERSION EXTRACTION STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

# Resolve an evidence path strictly inside $MNT_ROOT (max 16 hops) so absolute
# symlinks such as /usr/bin/nc -> /etc/alternatives/nc are NEVER read from host.
ev_resolve() {
    local p="$1" t hops=0 norm
    while [[ -L "$p" && $hops -lt 16 ]]; do
        t="$(readlink "$p" 2>/dev/null || true)"
        [[ -z "$t" ]] && break
        case "$t" in
            /*) p="$MNT_ROOT/${t#/}" ;;
            *)  p="$(dirname "$p")/$t" ;;
        esac
        hops=$((hops+1))
    done
    # Containment: never return a path that escapes the evidence root. Lexical
    # normalization first closes any relative `../` escape before the prefix check.
    norm="$(realpath -ms "$p" 2>/dev/null || echo "")"
    [[ -z "$norm" ]] && norm="$p"
    case "$norm" in
        "$MNT_ROOT"/*) printf '%s' "$norm" ;;
        *) printf '%s' "$MNT_ROOT" ;;
    esac
}

log_step "[1/2] Extracting installed package versions (dpkg status)..."
{
    awk '/^Package:/{p=$2} /^Version:/{print p"="$2}' "$(ev_resolve "$MNT_ROOT/var/lib/dpkg/status")" 2>/dev/null | sort | head -n 5000
} > "$OUT_DIR/installed_packages.txt"

log_step "[2/2] Hashing critical binaries (known-good baseline)..."
{
    for b in usr/bin/bash usr/sbin/sshd usr/bin/sudo usr/lib/systemd/systemd usr/bin/ss usr/bin/curl usr/bin/wget usr/bin/nc usr/bin/socat usr/bin/python3; do
        f="$(ev_resolve "$MNT_ROOT/$b")"
        [[ -f "$f" && ! -L "$f" ]] && sha256sum "$f" 2>/dev/null | sed "s|$MNT_ROOT||"
    done
} > "$OUT_DIR/critical_binaries.sha256"

log_banner "PACKAGE / CVE EXTRACTION COMPLETE: $OUT_DIR"
