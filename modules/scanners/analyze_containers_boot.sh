#!/usr/bin/env bash
# ==============================================================================
# analyze_containers_boot.sh — containers / boot / memory analysis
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
log_banner "CONTAINERS / BOOT / MEMORY ANALYSIS STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

{
    echo "### 1. DOCKER / PODMAN IMAGES AND CONTAINERS"
    find -P "$MNT_ROOT/var/lib/docker" "$MNT_ROOT/var/lib/containers" -maxdepth 4 -type f 2>/dev/null | head -n 2000
    echo ""
    echo "### 2. BOOT / KERNEL / INITRAMFS"
    find -P "$MNT_ROOT/boot" -type f -exec ls -la {} + 2>/dev/null | head -n 1000
    for _ir in "$MNT_ROOT/boot/initrd.img"*; do
        [[ -f "$_ir" && ! -L "$_ir" ]] && lsinitramfs "$_ir" 2>/dev/null | head -n 2000
    done
    echo ""
    echo "### 3. MEMORY DUMP ARTIFACTS"
    find -P "$MNT_ROOT" -maxdepth 4 \( -iname "*.mem" -o -iname "*.core" -o -iname "*.dump" -o -iname "core.*" \) 2>/dev/null | head -n 1000
    echo ""
    echo "### 4. CRASH DUMPS / COREDUMPS"
    find -P "$MNT_ROOT/var/crash" "$MNT_ROOT/var/lib/systemd/coredump" -type f 2>/dev/null | head -n 1000
} > "$OUT_DIR/containers_boot_memory.txt"

log_banner "CONTAINERS / BOOT / MEMORY ANALYSIS COMPLETE: $OUT_DIR/containers_boot_memory.txt"
