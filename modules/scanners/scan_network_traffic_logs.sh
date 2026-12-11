#!/usr/bin/env bash
# ==============================================================================
# scan_network_traffic_logs.sh — network and log deep analysis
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
log_banner "NETWORK AND LOG DEEP ANALYSIS STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"
mkdir -p "$OUT_DIR"/{01_traffic_volume,02_suspicious_logs,03_incoming_connections}

log_step "[1/3] Assessing outbound traffic volume (vnstat, sysstat, iptables, firewall)..."
{
    # Only read the EVIDENCE image's vnstat/sysstat databases — never the host's.
    if [[ -f "$MNT_ROOT/var/lib/vnstat/vnstat.db" && ! -L "$MNT_ROOT/var/lib/vnstat/vnstat.db" ]]; then
        vnstat --dbdir "$MNT_ROOT/var/lib/vnstat" --json 2>/dev/null | head -c 2000
    else
        echo "(no vnstat database in evidence image)"
    fi
    for sa in "$MNT_ROOT"/var/log/sysstat/sa[0-9]*; do
        [[ -f "$sa" && ! -L "$sa" ]] || continue
        sadf -g "$sa" -- -n DEV 2>/dev/null | head -n 50
    done
    find -P "$MNT_ROOT/var/log" -type f \( -name "iptables*" -o -name "firewall*" \) 2>/dev/null | head -n 20
} > "$OUT_DIR/01_traffic_volume/01_vnstat_traffic.txt" 2>/dev/null

log_step "[2/3] Detecting suspicious activity in /var/log..."
find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f -name "auth.log*" -print0 2>/dev/null \
    | xargs -0 -r grep -hiE "failed password|invalid user|authentication failure|maximum authentication attempts" 2>/dev/null | head -n 200 > "$OUT_DIR/02_suspicious_logs/01_ssh_bruteforce.txt"
find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f -name "auth.log*" -print0 2>/dev/null \
    | xargs -0 -r grep -hE "Accepted (password|publickey)" 2>/dev/null | head -n 200 > "$OUT_DIR/02_suspicious_logs/02_successful_logins.txt"
find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f -name "auth.log*" -print0 2>/dev/null \
    | xargs -0 -r grep -hE "sudo:" 2>/dev/null | head -n 200 > "$OUT_DIR/02_suspicious_logs/03_sudo_usage.txt"
find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f -name "dpkg.log*" -print0 2>/dev/null \
    | xargs -0 -r grep -hE "install|upgrade" 2>/dev/null | head -n 200 > "$OUT_DIR/02_suspicious_logs/04_package_installs.txt"
find -P "$MNT_ROOT/var/log/apache2" "$MNT_ROOT/var/log/nginx" -type f -print0 2>/dev/null \
    | xargs -0 -r grep -hiE "GET|POST" 2>/dev/null | grep -iE "cmd|exec|shell|../../" | head -n 200 > "$OUT_DIR/02_suspicious_logs/05_webserver_suspicious.txt"

log_step "[3/3] Analyzing incoming connections (UFW/iptables) + DNS tunnel entropy..."
# UFW / iptables kernel logs: IN=/OUT=/LEN=/SRC=/DST=/DPT=.
find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f \( -name "kern.log*" -o -name "syslog*" -o -name "ufw.log*" \) -print0 2>/dev/null \
    | xargs -0 -r grep -hoE "IN=[A-Za-z0-9.]+ OUT=[A-Za-z0-9.]+ .*SRC=[0-9.]+ DST=[0-9.]+ .*DPT=[0-9]+" 2>/dev/null \
    | head -n 500 > "$OUT_DIR/03_incoming_connections/ufw_iptables_logs.txt"
find -P "$MNT_ROOT/var/log" -maxdepth 1 -type f \( -name "kern.log*" -o -name "syslog*" -o -name "ufw.log*" \) -print0 2>/dev/null \
    | xargs -0 -r grep -hoE "SRC=[0-9.]+ DST=[0-9.]+ (LEN=[0-9]+ )?.*DPT=[0-9]+" 2>/dev/null \
    | sort | uniq -c | sort -rn | head -n 200 > "$OUT_DIR/03_incoming_connections/incoming_connections.txt"
# DNS query entropy (high entropy labels => potential DNS tunneling).
find -P "$MNT_ROOT/var/log" -type f -size -5M -print0 2>/dev/null \
    | xargs -0 -r grep -hoE "query\[[A-Z0-9]+\] [A-Za-z0-9._-]+" 2>/dev/null \
    | awk '{print $2}' \
    | awk 'length($0) > 40 {print length($0), $0}' \
    | sort -rn | head -n 100 > "$OUT_DIR/03_incoming_connections/dns_tunnel_suspects.txt"

{
    echo "SUSPICIOUS ACTIVITY REPORT (network)"
    echo "==================================="
    echo ""
    echo "SSH brute-force:        $(wc -l < "$OUT_DIR/02_suspicious_logs/01_ssh_bruteforce.txt" 2>/dev/null || echo 0) lines"
    echo "Successful logins:      $(wc -l < "$OUT_DIR/02_suspicious_logs/02_successful_logins.txt" 2>/dev/null || echo 0) lines"
    echo "Sudo usage:             $(wc -l < "$OUT_DIR/02_suspicious_logs/03_sudo_usage.txt" 2>/dev/null || echo 0) lines"
    echo "Incoming conns:         $(wc -l < "$OUT_DIR/03_incoming_connections/incoming_connections.txt" 2>/dev/null || echo 0) lines"
    echo "DNS tunnel suspects:    $(wc -l < "$OUT_DIR/03_incoming_connections/dns_tunnel_suspects.txt" 2>/dev/null || echo 0) lines"
    echo ""
    echo "Top incoming connections:"
    head -n 20 "$OUT_DIR/03_incoming_connections/incoming_connections.txt" 2>/dev/null
} > "$OUT_DIR/SUSPICIOUS_ACTIVITY_REPORT.txt"

log_banner "NETWORK AND LOG ANALYSIS COMPLETE"
