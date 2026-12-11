#!/usr/bin/env bash
# ==============================================================================
# carve_deleted_files.sh — deleted file carving (foremost)
# ==============================================================================
set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
for _c in "$TOOLKIT_ROOT/modules/core/colors.sh"; do [[ -f "$_c" ]] && source "$_c" && break; done
[[ $EUID -ne 0 ]] && { log_err "Run with root privileges (sudo)."; exit 1; }

ISO_PATH=""; OUT_DIR=""; ROOT_ARG=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso)         ISO_PATH="$2"; shift 2;;
        --out)         OUT_DIR="$2"; shift 2;;
        --root)        ROOT_ARG="$2"; shift 2;;   # pre-mounted evidence root (unused: carving needs the block device)
        --image-type)  shift 2;;                  # accepted for orchestrator compatibility
        *) echo "[ERROR] Unknown: $1" >&2; exit 1;;
    esac
done
[[ -z "$OUT_DIR" || -z "$ISO_PATH" ]] && { echo "Usage: sudo $0 --iso <image> --out <dir>" >&2; exit 1; }
mkdir -p "$OUT_DIR"

log_banner "DELETED FILE CARVING STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

log_step "[1/2] Running foremost carving..."
if command -v foremost >/dev/null; then
    foremost -i "$ISO_PATH" -o "$OUT_DIR/foremost_$(date -u +%Y%m%dT%H%M%SZ)" 2>&1 | tail -n 20 || true
elif command -v binwalk >/dev/null; then
    log_step "foremost missing — using binwalk carving fallback..."
    binwalk -e -C "$OUT_DIR/binwalk_$(date -u +%Y%m%dT%H%M%SZ)" "$ISO_PATH" 2>&1 | tail -n 20 || true
else
    log_warn "foremost missing (sudo apt install -y foremost)"
fi

log_step "[2/2] Hashing carved files..."
(cd "$OUT_DIR" && find . -type f ! -name "carved_manifest.sha256" -exec sha256sum {} + > carved_manifest.sha256 2>/dev/null || true)

log_banner "CARVING COMPLETE: $OUT_DIR"
