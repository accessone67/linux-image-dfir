#!/usr/bin/env bash
# ==============================================================================
# scan_vm_images.sh — nested VM image analysis
# ------------------------------------------------------------------------------
# Finds virtual machine images on the host and (when qemu-nbd/guestfish is
# available) inspects INSIDE them for reverse shells and persistence.
#
# Output: 28_vm_analysis/vm_analysis_report.txt + vm_images.txt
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
log_banner "NESTED VM IMAGE ANALYSIS STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

# 1) Find VM images on host
log_step "[1/4] Finding VM images..."
find -P "$MNT_ROOT" -maxdepth 6 -type f \( -name "*.qcow2" -o -name "*.qcow" -o -name "*.vdi" -o -name "*.vmdk" -o -name "*.vhdx" -o -name "*.vhd" -o -name "*.ova" -o -name "*.vmx" \) 2>/dev/null > "$OUT_DIR/vm_images.txt"
wc -l "$OUT_DIR/vm_images.txt" 2>/dev/null

# 2) VM autostart configs
log_step "[2/4] Finding VM autostart configs..."
{
    echo "=== libvirt autostart ==="
    find -P "$MNT_ROOT/etc/libvirt/qemu/autostart" -type f -exec grep -E "name|uuid" {} + 2>/dev/null
    echo "=== qemu/kvm autostart ==="
    find -P "$MNT_ROOT/etc" -path "*qemu*" -name "*.conf" -exec grep -lE "autostart|autoboot" {} + 2>/dev/null
} > "$OUT_DIR/vm_autostart.txt"

# 3) Inspect inside VM images (guestfish, if available)
log_step "[3/4] Inspecting inside VM images (guestfish/qemu-nbd)..."
# NOTE: guestfish --ro mounts the VM filesystem READ-ONLY — it does NOT boot the VM.
REPORT="$OUT_DIR/vm_analysis_report.txt"
{
    if command -v guestfish >/dev/null; then
        while IFS= read -r img; do
            [[ -f "$img" && ! -L "$img" ]] || continue
            echo "=== VM: $img ==="
            timeout 60 guestfish --ro -a "$img" -i ls / 2>/dev/null | head -n 50
            timeout 60 guestfish --ro -a "$img" -i cat /etc/passwd 2>/dev/null | head -n 30
            timeout 60 guestfish --ro -a "$img" -i cat /root/.bash_history 2>/dev/null | grep -E "/dev/tcp|nc -e|bash -i|socat" | head -n 50
        done < "$OUT_DIR/vm_images.txt"
    else
        echo "(guestfish missing — install libguestfs-tools for nested VM inspection)"
    fi
} > "$REPORT"

# 4) Persistence + reverse-shell scan INSIDE each VM (read-only, no boot)
log_step "[4/4] Scanning persistence INSIDE VM images (guestfish --ro, NO BOOT)..."
{
    if command -v guestfish >/dev/null; then
        while IFS= read -r img; do
            [[ -f "$img" && ! -L "$img" ]] || continue
            echo "======================================================"
            echo "=== VM: $img ==="
            echo "--- /etc/passwd (UID 0) ---"
            timeout 60 guestfish --ro -a "$img" -i cat /etc/passwd 2>/dev/null | awk -F: '$3==0 {print}' | head -n 20
            echo "--- /etc/crontab + cron.d ---"
            timeout 60 guestfish --ro -a "$img" -i cat /etc/crontab 2>/dev/null | grep -vE "^#|^$" | head -n 50
            timeout 60 guestfish --ro -a "$img" -i ls /etc/cron.d 2>/dev/null | head -n 50
            echo "--- /etc/rc.local ---"
            timeout 60 guestfish --ro -a "$img" -i cat /etc/rc.local 2>/dev/null | grep -vE "^#|^$" | head -n 50
            echo "--- systemd units ---"
            timeout 60 guestfish --ro -a "$img" -i ls /etc/systemd/system 2>/dev/null | head -n 100
            echo "--- reverse shell in bash histories ---"
            timeout 60 guestfish --ro -a "$img" -i cat /root/.bash_history 2>/dev/null | grep -E "/dev/tcp/|nc -e |bash -i|socat|socket.socket" | head -n 200
            echo "--- ssh authorized_keys ---"
            timeout 60 guestfish --ro -a "$img" -i cat /root/.ssh/authorized_keys 2>/dev/null | head -n 100
        done < "$OUT_DIR/vm_images.txt"
    else
        echo "(guestfish missing — install libguestfs-tools for read-only nested VM inspection)"
    fi
} >> "$REPORT"

log_banner "NESTED VM IMAGE ANALYSIS COMPLETE: $REPORT"
