#!/usr/bin/env bash
# ==============================================================================
# scan_reverse_shells.sh — comprehensive reverse-shell detection from a snapshot
# ------------------------------------------------------------------------------
# Hunts reverse-shell evidence in EVERY location a disk image can retain it:
# shell histories, persistence (systemd/cron/rc/bashrc/profile/authorized_keys),
# scripts, process accounting (pacct), auditd EXECVE, logs and network configs.
#
# Output: 27_reverse_shells/reverse_shell_report.txt + reverse_shells.json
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
log_banner "REVERSE-SHELL DETECTION STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

# Reverse-shell signatures (grep -E compatible). CONFIRMED = active reverse-shell
# command; SUSPICIOUS = language/primitive that can be abused but needs review.
RS_CONFIRMED_PATTERN='(/dev/tcp/|bash[[:space:]]+-i[[:space:]]*>&|nc[[:space:]]+-[a-z]*e[[:space:]]|ncat[[:space:]]+-[a-z]*e[[:space:]]|netcat[[:space:]]+-[a-z]*e[[:space:]]|socat[[:space:]].*EXEC:)'
RS_SUSPICIOUS_PATTERN='(socket\.socket|os\.dup2|pty\.spawn|mkfifo|IO::Socket::INET|TCPSocket\.open|fsockopen|child_process)'

REPORT="$OUT_DIR/reverse_shell_report.txt"
CONFIRMED="$OUT_DIR/confirmed_reverse_shells.txt"
SUSPICIOUS="$OUT_DIR/suspicious_reverse_shells.txt"
: > "$CONFIRMED"; : > "$SUSPICIOUS"

scan_for_rs() {
    local file="$1"
    [[ -f "$file" && ! -L "$file" ]] || return 0
    # skip ELF binaries and huge files
    local ft; ft="$(file -b "$file" 2>/dev/null)"
    if echo "$ft" | grep -qi "ELF"; then return 0; fi
    if [[ $(stat -c %s "$file" 2>/dev/null || echo 0) -gt 2000000 ]]; then return 0; fi
    # Confirmed hits -> stdout; suspicious hits -> stderr (captured separately).
    grep -HnE "$RS_CONFIRMED_PATTERN" "$file" 2>/dev/null
    grep -HnE "$RS_SUSPICIOUS_PATTERN" "$file" 2>/dev/null >&2
}

log_step "[1/6] Scanning shell histories..."
while IFS= read -r -d '' h; do
    scan_for_rs "$h" >> "$CONFIRMED" 2>> "$SUSPICIOUS"
done < <(find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 \
    \( -name ".bash_history" -o -name ".zsh_history" -o -name ".fish_history" \) \
    -type f 2>/dev/null -print0)

log_step "[2/6] Scanning persistence (systemd, generators, cron, rc, initramfs, dhcp, NM dispatcher, motd, X11, SSH)..."
# systemd units + generators + tmpfiles (all can execute commands at boot)
while IFS= read -r -d '' f; do
    scan_for_rs "$f" >> "$CONFIRMED" 2>> "$SUSPICIOUS"
done < <(find -P "$MNT_ROOT/etc/systemd/system" "$MNT_ROOT/usr/lib/systemd/system" \
    "$MNT_ROOT/etc/systemd/system-generators" "$MNT_ROOT/usr/lib/systemd/system-generators" \
    "$MNT_ROOT/etc/tmpfiles.d" "$MNT_ROOT/usr/lib/tmpfiles.d" -type f 2>/dev/null -print0)
# cron / at / init / rc.local / profile.d
while IFS= read -r -d '' f; do
    scan_for_rs "$f" >> "$CONFIRMED" 2>> "$SUSPICIOUS"
done < <(find -P "$MNT_ROOT/etc/cron.d" "$MNT_ROOT/etc/cron.daily" "$MNT_ROOT/etc/cron.hourly" \
    "$MNT_ROOT/etc/cron.weekly" "$MNT_ROOT/etc/cron.monthly" "$MNT_ROOT/var/spool/cron" \
    "$MNT_ROOT/var/spool/at" "$MNT_ROOT/etc/init.d" "$MNT_ROOT/etc/rc.local" \
    "$MNT_ROOT/etc/profile.d" -type f 2>/dev/null -print0)
# initramfs hooks (early boot), dhcp hooks, NetworkManager dispatcher, motd (login)
while IFS= read -r -d '' f; do
    scan_for_rs "$f" >> "$CONFIRMED" 2>> "$SUSPICIOUS"
done < <(find -P "$MNT_ROOT/etc/initramfs-tools/hooks" "$MNT_ROOT/etc/initramfs-tools/scripts" \
    "$MNT_ROOT/etc/dhcp/dhclient-exit-hooks.d" "$MNT_ROOT/etc/dhcp/dhclient-enter-hooks.d" \
    "$MNT_ROOT/etc/NetworkManager/dispatcher.d" "$MNT_ROOT/etc/update-motd.d" \
    "$MNT_ROOT/etc/xdg/autostart" -type f 2>/dev/null -print0)
# user shell profiles, SSH rc/environment, X11 startup
while IFS= read -r -d '' f; do
    scan_for_rs "$f" >> "$CONFIRMED" 2>> "$SUSPICIOUS"
done < <(find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 5 -type f \
    \( -name ".bashrc" -o -name ".profile" -o -name ".bash_profile" -o -name "authorized_keys" \
       -o -path "*/.ssh/rc" -o -path "*/.ssh/environment" -o -name ".xinitrc" -o -name ".xsession" \
       -o -name ".Xsession" \) 2>/dev/null -print0)
while IFS= read -r -d '' f; do
    scan_for_rs "$f" >> "$CONFIRMED" 2>> "$SUSPICIOUS"
done < <(find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -path "*/.config/autostart/*.desktop" 2>/dev/null -print0)
# sshd ForceCommand (runs a command on every SSH login) — ignore commented lines.
mapfile -t SSH_CFG_FILES < <(find -P "$MNT_ROOT/etc/ssh/sshd_config" "$MNT_ROOT/etc/ssh/sshd_config.d" -maxdepth 1 -type f 2>/dev/null)
if [[ ${#SSH_CFG_FILES[@]} -gt 0 ]]; then
    grep -HnE "^[[:space:]]*ForceCommand" "${SSH_CFG_FILES[@]}" 2>/dev/null >> "$CONFIRMED"
    grep -HnE "$RS_CONFIRMED_PATTERN" "${SSH_CFG_FILES[@]}" 2>/dev/null >> "$CONFIRMED"
    grep -HnE "$RS_SUSPICIOUS_PATTERN" "${SSH_CFG_FILES[@]}" 2>/dev/null >> "$SUSPICIOUS"
fi

log_step "[3/6] Scanning scripts in suspicious locations (/tmp, /var/tmp, /dev/shm, /opt, /usr/local, /var/www)..."
while IFS= read -r -d '' f; do
    scan_for_rs "$f" >> "$CONFIRMED" 2>> "$SUSPICIOUS"
done < <(find -P "$MNT_ROOT/tmp" "$MNT_ROOT/var/tmp" "$MNT_ROOT/dev/shm" "$MNT_ROOT/opt" "$MNT_ROOT/usr/local" "$MNT_ROOT/var/www" "$MNT_ROOT/srv" -type f \( -name "*.sh" -o -name "*.pl" -o -name "*.py" -o -name "*.rb" -o -name "*.php" -o -name "*.cgi" -o -name "*.jsp" \) 2>/dev/null -print0)

log_step "[4/6] Scanning process accounting (pacct) for reverse-shell commands..."
{
    if command -v lastcomm >/dev/null; then
        for pacct in "$MNT_ROOT/var/log/account/pacct" "$MNT_ROOT/var/account/pacct"; do
            [[ -f "$pacct" && ! -L "$pacct" ]] && lastcomm -f "$pacct" 2>/dev/null | grep -E "bash|sh|nc|ncat|socat|python|perl|ruby|php" | head -n 2000
        done
    fi
} >> "$SUSPICIOUS" 2>/dev/null

log_step "[5/6] Scanning auditd EXECVE and logs for reverse-shell evidence..."
{
    mapfile -t AUDIT_LOGS < <(find -P "$MNT_ROOT/var/log/audit" -name "audit.log*" -type f 2>/dev/null)
    if [[ ${#AUDIT_LOGS[@]} -gt 0 ]]; then
        grep -ah "type=EXECVE" "${AUDIT_LOGS[@]}" 2>/dev/null | grep -E "/dev/tcp/|nc -e|ncat -e|socat|bash -i" | head -n 2000
    fi
    find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f \( -name "auth.log*" -o -name "syslog*" \) -print0 2>/dev/null \
        | xargs -0 -r grep -hE "/dev/tcp/|nc -e |ncat -e |bash -i" 2>/dev/null | head -n 2000
} >> "$SUSPICIOUS" 2>/dev/null

log_step "[6/6] Building consolidated report..."
{
    echo "REVERSE-SHELL DETECTION REPORT"
    echo "Generated (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "=========================================="
    echo ""
    echo "=== CONFIRMED (reverse-shell command in script/history/persistence) ==="
    if [[ -s "$CONFIRMED" ]]; then
        cat "$CONFIRMED" | head -n 5000
    else
        echo "None found."
    fi
    echo ""
    echo "=== SUSPICIOUS (process accounting / auditd / logs) ==="
    if [[ -s "$SUSPICIOUS" ]]; then
        cat "$SUSPICIOUS" | head -n 5000
    else
        echo "None found."
    fi
} > "$REPORT"

# JSON summary
python3 - "$OUT_DIR" "$CONFIRMED" "$SUSPICIOUS" <<'PY'
import json, sys
out, confirmed, suspicious = sys.argv[1], sys.argv[2], sys.argv[3]
c = sum(1 for _ in open(confirmed, errors='ignore'))
s = sum(1 for _ in open(suspicious, errors='ignore'))
json.dump({"generated_utc": __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),
           "confirmed_lines": c, "suspicious_lines": s,
           "confirmed_file": "confirmed_reverse_shells.txt",
           "suspicious_file": "suspicious_reverse_shells.txt"},
          open(f"{out}/reverse_shells.json", "w"), indent=2)
print(f"confirmed_lines={c} suspicious_lines={s}")
PY

log_banner "REVERSE-SHELL DETECTION COMPLETE: $REPORT"
