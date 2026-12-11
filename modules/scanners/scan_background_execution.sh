#!/usr/bin/env bash
# ==============================================================================
# scan_background_execution.sh — background / scheduling / DNS / logging analysis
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
log_banner "BACKGROUND / SCHEDULING / DNS / LOGGING ANALYSIS STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

log_step "[1/5] Process accounting (pacct)..."
{
    find -P "$MNT_ROOT/var/log/account" "$MNT_ROOT/var/account" "$MNT_ROOT/var/log" -maxdepth 2 -name "pacct*" -ls 2>/dev/null
    if command -v lastcomm >/dev/null; then
        for pacct in "$MNT_ROOT/var/log/account/pacct" "$MNT_ROOT/var/account/pacct" "$MNT_ROOT/var/log/pacct"; do
            [[ -f "$pacct" && ! -L "$pacct" ]] || continue
            lastcomm -f "$pacct" 2>/dev/null | head -n 3000 || true
        done
    fi
} > "$OUT_DIR/01_process_accounting.txt"

log_step "[2/5] Auditd attack vector analysis (analyze_auditd.py)..."
mkdir -p "$OUT_DIR/02_auditd_attack_vectors"
AUDITD_ANALYZER="$TOOLKIT_ROOT/modules/analyzers/analyze_auditd.py"
if [[ -f "$AUDITD_ANALYZER" ]]; then
    python3 "$AUDITD_ANALYZER" --audit-dir "$MNT_ROOT/var/log/audit" --out "$OUT_DIR/02_auditd_attack_vectors" 2>&1 | head -n 5 || true
fi
{
    mapfile -t AUDIT_LOGS < <(find -P "$MNT_ROOT/var/log/audit" -name "audit.log*" -type f 2>/dev/null)
    if [[ ${#AUDIT_LOGS[@]} -gt 0 ]]; then
        grep -ah "type=EXECVE" "${AUDIT_LOGS[@]}" 2>/dev/null | tail -n 3000 || true
    else
        echo "(auditd log missing — /var/log/audit/audit.log)"
    fi
} > "$OUT_DIR/02_auditd_execve.txt"

log_step "[3/5] Scheduled tasks (cron/systemd timers/at)..."
{
    find -P "$MNT_ROOT/etc/cron.d" "$MNT_ROOT/etc/cron.daily" "$MNT_ROOT/etc/cron.hourly" "$MNT_ROOT/etc/cron.weekly" "$MNT_ROOT/etc/cron.monthly" "$MNT_ROOT/var/spool/cron" -type f -exec cat {} + 2>/dev/null | grep -vE "^#|^$" | head -n 3000
    find -P "$MNT_ROOT/etc/systemd/system" -name "*.timer" -exec ls -la {} + 2>/dev/null | head -n 500
    find -P "$MNT_ROOT/var/spool/at" -type f 2>/dev/null | head -n 500
} > "$OUT_DIR/03_scheduled_tasks.txt"

log_step "[4/5] DNS query analysis (DNS tunnel)..."
{
    find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f -name "syslog*" -print0 2>/dev/null \
        | xargs -0 -r grep -hoE "query\[A.*\] .*" 2>/dev/null | head -n 500
    find -P "$MNT_ROOT/var/log" -type f \( -name "dnsmasq*" -o -name "named*" -o -name "daemon.log*" \) 2>/dev/null | head -n 50
} > "$OUT_DIR/04_dns_queries.txt"

log_step "[5/5] Log tampering detection..."
{
    find -P "$MNT_ROOT/var/log" -type f -size -100c 2>/dev/null | head -n 2000
    find -P "$MNT_ROOT/var/log" -type f -newermt "1970-01-01" ! -newermt "2000-01-01" 2>/dev/null | head -n 500
    # Offline journal integrity check (never touches the analyst host journal).
    if [[ -d "$MNT_ROOT/var/log/journal" && ! -L "$MNT_ROOT/var/log/journal" ]] && command -v journalctl >/dev/null 2>&1; then
        journalctl --verify -D "$MNT_ROOT/var/log/journal" 2>&1 | tail -n 40 || true
    fi
} > "$OUT_DIR/05_log_tampering.txt"

log_banner "BACKGROUND ACTIVITY ANALYSIS COMPLETE"
