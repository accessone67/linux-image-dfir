#!/usr/bin/env bash
# ==============================================================================
# analyze_persistence_autoruns.sh — persistence / autoruns consolidated report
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
log_banner "AUTORUNS / PERSISTENCE REPORT STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

REPORT="$OUT_DIR/autoruns_report.txt"
{
    echo "AUTORUNS / PERSISTENCE CONSOLIDATED REPORT"
    echo "Generated (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "=========================================="
    echo ""
    echo "### systemd services/timers enabled"
    find -P "$MNT_ROOT/etc/systemd/system" -name "*.service" -o -name "*.timer" 2>/dev/null | while read -r f; do echo "SYSTEMD: ${f#$MNT_ROOT}"; done
    echo ""
    echo "### cron entries"
    find -P "$MNT_ROOT/etc/cron.d" "$MNT_ROOT/etc/crontab" "$MNT_ROOT/var/spool/cron" -type f -exec grep -vE "^#|^$" {} + 2>/dev/null | head -n 3000
    echo ""
    echo "### autostart (XDG)"
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -type f -path "*/.config/autostart/*.desktop" -exec cat {} + 2>/dev/null | head -n 2000
    echo ""
    echo "### shell profiles (hijack indicators)"
    find -P "$MNT_ROOT/etc/profile" "$MNT_ROOT/etc/profile.d" "$MNT_ROOT/etc/bash.bashrc" -type f -print0 2>/dev/null \
        | xargs -0 -r grep -hnE "curl|wget|/dev/tcp|base64 -d|nc -e" 2>/dev/null | head -n 2000
    echo ""
    echo "### ld.so.preload"
    if [[ -f "$MNT_ROOT/etc/ld.so.preload" && ! -L "$MNT_ROOT/etc/ld.so.preload" ]]; then
        cat "$MNT_ROOT/etc/ld.so.preload" 2>/dev/null
    else
        echo "(none)"
    fi
    echo ""
    echo "### udev rules with RUN+/PROGRAM="
    find -P "$MNT_ROOT/etc/udev" -type f -exec grep -lE "RUN\+|PROGRAM=" {} + 2>/dev/null | head -n 2000
    echo ""
    echo "### polkit / dbus"
    find -P "$MNT_ROOT/etc/polkit-1" -type f 2>/dev/null | head -n 2000
    echo ""
    echo "### git hooks (non-sample)"
    find -P "$MNT_ROOT" -maxdepth 5 -path "*/.git/hooks/*" -type f ! -name "*.sample" 2>/dev/null | head -n 2000
} > "$REPORT"

log_banner "AUTORUNS REPORT COMPLETE: $REPORT"
