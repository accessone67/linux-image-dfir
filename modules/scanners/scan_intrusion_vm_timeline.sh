#!/usr/bin/env bash
# ==============================================================================
# scan_intrusion_vm_timeline.sh — intrusion / VM / timeline deep analysis
# ==============================================================================
set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
for _c in "$TOOLKIT_ROOT/modules/core/colors.sh"; do [[ -f "$_c" ]] && source "$_c" && break; done
source "$TOOLKIT_ROOT/modules/core/mount_evidence.sh" 2>/dev/null || true
[[ $EUID -ne 0 ]] && { log_err "Run with root privileges (sudo)."; exit 1; }

ISO_PATH=""; MNT_ROOT=""; OUT_DIR="";
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso) ISO_PATH="$2"; shift 2 ;;
        --root) MNT_ROOT="$2"; shift 2 ;;
        --out) OUT_DIR="$2"; shift 2 ;;
        --image-type) IMAGE_TYPE="$2"; shift 2;;
        *) echo "[ERROR] Unknown parameter: $1" >&2; exit 1 ;;
    esac
done
[[ -z "$OUT_DIR" || ( -z "$ISO_PATH" && -z "$MNT_ROOT" ) ]] && { echo "Usage: sudo $0 (--iso <image> | --root <dir>) --out <dir>" >&2; exit 1; }
mkdir -p "$OUT_DIR"

if [[ -n "$ISO_PATH" ]]; then
    mount_evidence "$ISO_PATH" "/mnt/dfir_scan_$$" \
        || { log_err "mount_evidence failed for $ISO_PATH"; exit 2; }
    MNT_ROOT="${DFIR_EVIDENCE_ROOT:-}"
fi
MNT_ROOT="$(realpath "$MNT_ROOT")"
log_banner "INTRUSION / VM / TIMELINE DEEP ANALYSIS STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

mkdir -p "$OUT_DIR"/{01_ssh_remote_access,02_reverse_shell_persistence,03_virtualization_vms,04_system_timeline}

log_step "[1/4] SSH / remote access deep forensics..."
{
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 -name "authorized_keys" -exec ls -la {} + 2>/dev/null
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 \( -name "id_rsa" -o -name "id_ed25519" -o -name "id_dsa" \) -exec ls -la {} + 2>/dev/null
    [[ -f "$MNT_ROOT/etc/ssh/sshd_config" && ! -L "$MNT_ROOT/etc/ssh/sshd_config" ]] \
        && grep -nE "^PermitRootLogin" "$MNT_ROOT/etc/ssh/sshd_config" 2>/dev/null
    find -P "$MNT_ROOT/etc/sudoers.d" -type f -exec cat {} + 2>/dev/null | grep -vE "^#|^$" | head -n 200
} > "$OUT_DIR/01_ssh_remote_access/01_ssh_sudo_forensics.txt"

log_step "[1b/4] Detecting ~/.ssh changes and added keys (analyze_ssh_keys.py)..."
if [[ -f "$TOOLKIT_ROOT/modules/analyzers/analyze_ssh_keys.py" ]]; then
    python3 "$TOOLKIT_ROOT/modules/analyzers/analyze_ssh_keys.py" --root "$MNT_ROOT" --out "$OUT_DIR/01_ssh_remote_access" 2>&1 | tail -n 2 || true
fi

log_step "[2/4] Reverse shell and persistence deep search..."
{
    find -P "$MNT_ROOT/var/log" "$MNT_ROOT/home" "$MNT_ROOT/root" "$MNT_ROOT/opt" \
        -type f -size -5M -print0 2>/dev/null \
        | xargs -0 -r grep -HnE "/dev/tcp/|bash -i|nc -e|ncat -e|socat|mkfifo" \
        | grep -vE "/\.vscode/extensions|/node_modules/|/\.cache/|/Cache/" | head -n 2000
} > "$OUT_DIR/02_reverse_shell_persistence/01_reverse_shell_persistence.txt"

log_step "[3/4] Virtualization and VM detection..."
{
    find -P "$MNT_ROOT" -maxdepth 5 \( -iname "*.vdi" -o -iname "*.vmdk" -o -iname "*.qcow2" -o -iname "*.vhd*" -o -iname "*.ova" -o -iname "*.vmx" \) 2>/dev/null | head -n 2000
    # VM detection from DMI/kernel logs/guest drivers/VM packages — NOT the
    # analyst's /proc/cpuinfo (which is virtual and always empty in a disk image).
    find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f \( -name "kern.log*" -o -name "dmesg*" -o -name "syslog*" \) -print0 2>/dev/null \
        | xargs -0 -r grep -hiE "DMI: (VMware|innotek|QEMU|Xen)|Hypervisor detected|kvm|vmx|svm" 2>/dev/null | head -n 20
    ls "$MNT_ROOT/usr/sbin/vmtoolsd" "$MNT_ROOT/usr/bin/VBoxClient" "$MNT_ROOT/usr/bin/qemu-ga" 2>/dev/null
} > "$OUT_DIR/03_virtualization_vms/01_virtualization_vms.txt"

log_step "[4/4] Extracting system timeline (reboots, screen lock, suspend, sessions)..."
{
    if [[ -f "$MNT_ROOT/var/log/wtmp" && ! -L "$MNT_ROOT/var/log/wtmp" ]]; then
        if command -v last >/dev/null; then last -F -w -f "$MNT_ROOT/var/log/wtmp" 2>/dev/null | head -n 500 || true
        elif command -v wtmpdb >/dev/null; then tdir="$(mktemp -d "$OUT_DIR/04_system_timeline/.wtmp_XXXXXX")"; tdb="$tdir/w.db"; wtmpdb import -f "$tdb" "$MNT_ROOT/var/log/wtmp" >/dev/null 2>&1 && wtmpdb last -f "$tdb" -F 2>/dev/null | head -n 500 || true; rm -rf "$tdir"; fi
    fi
} > "$OUT_DIR/04_system_timeline/01_boot_login_history.txt"
find -P "$MNT_ROOT/var/log/journal" -maxdepth 1 -type f -name "*.journal" -exec ls -la {} + 2>/dev/null > "$OUT_DIR/04_system_timeline/02_boot_list_journal.txt"

log_banner "INTRUSION / VM / TIMELINE ANALYSIS COMPLETE"
