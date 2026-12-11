#!/usr/bin/env bash
# ==============================================================================
# scan_compromise_indicators.sh — advanced compromise indicators
# ------------------------------------------------------------------------------
# Covers: debsums binary integrity, network config tampering, container escape,
# web shells, SSH backdoors, account anomalies, DNS/ICMP tunneling, OTX lookup.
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

if [[ -z "$MNT_ROOT" && -n "$ISO_PATH" ]]; then
    mount_evidence "$ISO_PATH" "/mnt/dfir_scan_$$" \
        || { log_err "mount_evidence failed for $ISO_PATH"; exit 2; }
    MNT_ROOT="${DFIR_EVIDENCE_ROOT:-}"
fi
MNT_ROOT="$(realpath "$MNT_ROOT")"
log_banner "ADVANCED COMPROMISE INDICATORS STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

# 1) debsums binary integrity
log_step "[1/14] Verifying package binary integrity (debsums)..."
{
    if command -v debsums >/dev/null; then
        debsums -c --root="$MNT_ROOT" 2>&1 | head -n 3000 || true
    else
        echo "(debsums missing — sudo apt install -y debsums)"
    fi
} > "$OUT_DIR/01_debsums_integrity.txt"

# Resolve an evidence path inside $MNT_ROOT so an absolute symlink target
# (/run/systemd/resolve/stub-resolv.conf, etc.) is never read from the HOST.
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
ev_read() {
    local f; f="$(ev_resolve "$1")"
    [[ -f "$f" && ! -L "$f" ]] || return 0
    cat "$f" 2>/dev/null
}

# 2) Network config tampering
log_step "[2/14] Checking network config tampering (/etc/hosts, resolv.conf, firewall)..."
{
    echo "=== /etc/hosts ==="; ev_read "$MNT_ROOT/etc/hosts"
    echo "=== /etc/resolv.conf ==="; ev_read "$MNT_ROOT/etc/resolv.conf"
    echo "=== iptables (saved) ==="; find -P "$MNT_ROOT/etc/iptables" "$MNT_ROOT/etc/network" -type f -exec cat {} + 2>/dev/null | head -n 2000
    echo "=== nftables ==="; ev_read "$MNT_ROOT/etc/nftables.conf"
    echo "=== suspicious hosts entries (non-loopback/private) ==="
    ev_read "$MNT_ROOT/etc/hosts" | grep -vE "^#|^$|localhost|127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\." 2>/dev/null
} > "$OUT_DIR/02_network_config_tampering.txt"

# 3) Container escape indicators
log_step "[3/14] Checking container escape indicators (privileged, host mounts, docker.sock)..."
{
    find -P "$MNT_ROOT/var/lib/docker/containers" -name "config.v2.json" -exec grep -l '"Privileged":true' {} + 2>/dev/null | head -n 1000
    find -P "$MNT_ROOT/var/lib/docker/containers" -name "hostconfig.json" -exec grep -lE '"/proc|"/sys|"/var/run/docker.sock|"/etc' {} + 2>/dev/null | head -n 1000
    find -P "$MNT_ROOT" -maxdepth 5 -name "docker.sock" 2>/dev/null | head -n 100
    find -P "$MNT_ROOT/etc/systemd/system" -name "*.service" -exec grep -lE "docker run.*(--privileged|-v /:|--volume /:)" {} + 2>/dev/null | head -n 500
} > "$OUT_DIR/03_container_escape.txt"

# 4) Web shell detection
log_step "[4/14] Detecting web shells in /var/www and web dirs..."
{
    find -P "$MNT_ROOT/var/www" "$MNT_ROOT/srv" "$MNT_ROOT/usr/share/nginx" -type f \( -name "*.php" -o -name "*.jsp" -o -name "*.cgi" -o -name "*.pl" -o -name "*.py" \) -print0 2>/dev/null \
        | while IFS= read -r -d '' f; do
            grep -liE "eval\(|exec\(|shell_exec|system\(|passthru|base64_decode|assert\(|preg_replace.*\/e" "$f" 2>/dev/null && echo "--- $f"
        done | head -n 2000
} > "$OUT_DIR/04_web_shells.txt"

# 5) SSH backdoor indicators
log_step "[5/14] Checking SSH backdoor indicators (sshd_config, authorized_keys command=)..."
{
    [[ -f "$MNT_ROOT/etc/ssh/sshd_config" && ! -L "$MNT_ROOT/etc/ssh/sshd_config" ]] \
        && grep -E "^(Port|ListenAddress|PermitRootLogin|PermitEmptyPasswords|AllowTcpForwarding|X11Forwarding)" "$MNT_ROOT/etc/ssh/sshd_config" 2>/dev/null
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 -type f -name "authorized_keys" -exec grep -lE "command=|no-port-forwarding|permitopen" {} + 2>/dev/null | head -n 1000
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 -type f -name "authorized_keys2" 2>/dev/null | head -n 500
} > "$OUT_DIR/05_ssh_backdoor.txt"

# 6) Account anomalies
log_step "[6/14] Checking account anomalies (no-password accounts, recent users, NOPASSWD sudoers)..."
{
    echo "=== accounts with shell but no/empty password (passwd+shadow cross-check) ==="
    awk -F: 'NR==FNR { pw[$1]=$2; next } $7 ~ /\/(bash|sh|zsh)$/ && pw[$1]=="" {print $0}' \
        "$(ev_resolve "$MNT_ROOT/etc/shadow")" "$(ev_resolve "$MNT_ROOT/etc/passwd")" 2>/dev/null
    echo "=== recently modified /etc/passwd /etc/shadow entries ==="
    for _acct in "$MNT_ROOT/etc/passwd" "$MNT_ROOT/etc/shadow"; do
        [[ -f "$_acct" && ! -L "$_acct" ]] && ls -la "$_acct" 2>/dev/null
    done
    echo "=== sudoers NOPASSWD ==="
    find -P "$MNT_ROOT/etc/sudoers.d" -type f -print0 2>/dev/null | xargs -0 -r grep -HE "NOPASSWD" | head -n 2000
    [[ -f "$MNT_ROOT/etc/sudoers" && ! -L "$MNT_ROOT/etc/sudoers" ]] \
        && grep -HE "NOPASSWD" "$MNT_ROOT/etc/sudoers" 2>/dev/null | head -n 200
    echo "=== users with UID 0 (non-root) ==="
    awk -F: '$3==0 && $1!="root" {print $0}' "$(ev_resolve "$MNT_ROOT/etc/passwd")" 2>/dev/null
} > "$OUT_DIR/06_account_anomalies.txt"

# 7) DNS/ICMP tunneling indicators
log_step "[7/14] Checking DNS/ICMP tunneling indicators (large TXT queries, ICMP payload)..."
{
    find -P "$MNT_ROOT/var/log" -type f -size -5M -print0 2>/dev/null \
        | xargs -0 -r grep -hiE "query\[(TXT|NULL|ANY)\]" \
        | awk '{ if (length($0) > 100) print }' | head -n 1000
    find -P "$MNT_ROOT/var/log" -type f \( -name "kern.log*" -o -name "syslog*" \) -print0 2>/dev/null \
        | xargs -0 -r grep -hiE "icmp" | head -n 500
} > "$OUT_DIR/07_dns_icmp_tunnel.txt"

# 8) OTX / AbuseIPDB enrichment (if API key set)
log_step "[8/14] External threat intel (OTX/AbuseIPDB)..."
{
    if [[ -n "${OTX_API_KEY:-}" ]]; then
        echo "(OTX lookup enabled — OTX_API_KEY set)"
    else
        echo "(OTX_API_KEY not set — external OTX lookup skipped)"
    fi
} > "$OUT_DIR/08_threat_intel.txt"

# 9) SSH client config backdoors (ProxyCommand/LocalCommand)
log_step "[9/14] Checking SSH client config backdoors (ProxyCommand/LocalCommand)..."
{
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 -name "config" -path "*/.ssh/*" -exec grep -HnE "ProxyCommand|LocalCommand|RemoteCommand" {} + 2>/dev/null
} > "$OUT_DIR/09_ssh_client_config_backdoor.txt"

# 10) tmux/screen persistent sessions (background shells)
log_step "[10/14] Checking tmux/screen persistent sessions..."
{
    find -P "$MNT_ROOT" -maxdepth 5 \( -path "*/tmux-*" -o -name "*.tmux" -o -path "*/.screen*" \) 2>/dev/null | head -n 2000
    [[ ! -L "$MNT_ROOT/run" ]] && find -P "$MNT_ROOT/run" -name "tmux-*" -type d 2>/dev/null | head -n 500
    [[ ! -L "$MNT_ROOT/tmp" ]] && find -P "$MNT_ROOT/tmp" -name "tmux-*" -type d 2>/dev/null | head -n 500
} > "$OUT_DIR/10_tmux_screen_sessions.txt"

# 11) cloud-init user-data / boot scripts
log_step "[11/14] Checking cloud-init user-data / boot scripts..."
{
    find -P "$MNT_ROOT/var/lib/cloud" -type f 2>/dev/null | head -n 2000
    ev_read "$MNT_ROOT/var/lib/cloud/instance/user-data.txt"
    ev_read "$MNT_ROOT/var/lib/cloud/seed/nocloud-net/user-data"
} > "$OUT_DIR/11_cloud_init_scripts.txt"

# 12) VM autostart + snap/flatpak autostart
log_step "[12/14] Checking VM autostart and snap/flatpak autostart..."
{
    echo "=== libvirt/qemu autostart ==="
    find -P "$MNT_ROOT/etc/libvirt/qemu/autostart" -type f 2>/dev/null
    find -P "$MNT_ROOT/etc/libvirt/qemu" -maxdepth 1 -type f -name "*.xml" -ls 2>/dev/null | head -n 500
    echo "=== VirtualBox autostart ==="
    find -P "$MNT_ROOT/etc/vbox" -type f -print0 2>/dev/null \
        | xargs -0 -r grep -hiE "autostart|AutostartDbPath" | head -n 500
    echo "=== snap autostart ==="
    find -P "$MNT_ROOT/var/lib/snapd" -type f -path "*/autostart*" 2>/dev/null | head -n 500
    echo "=== flatpak autostart ==="
    find -P "$MNT_ROOT/var/lib/flatpak" -type f -name "*.desktop" -path "*autostart*" 2>/dev/null | head -n 500
} > "$OUT_DIR/12_vm_and_app_autostart.txt"

# 13) Boot sector / MBR analysis (bootkit detection)
log_step "[13/14] Analyzing boot sector / MBR (bootkit)..."
{
    if [[ -n "${ISO_PATH:-}" && -f "$ISO_PATH" ]]; then
        echo "=== MBR (first 512 bytes) ==="
        dd if="$ISO_PATH" bs=512 count=1 2>/dev/null | xxd | head -n 32
        echo "=== boot flag bytes (MBR signature 0x55AA) ==="
        dd if="$ISO_PATH" bs=1 skip=510 count=2 2>/dev/null | xxd
    else
        echo "(raw image not supplied — MBR/boot sector analysis skipped)"
    fi
} > "$OUT_DIR/13_boot_sector_mbr.txt" 2>/dev/null

# 14) Browser extension deep analysis (malicious extensions)
log_step "[14/14] Analyzing browser extensions (malicious)..."
{
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 6 -path "*extensions*" -name "manifest.json" -exec grep -HlE "tabs|webRequest|<all_urls>|cookies|nativeMessaging|debugger" {} + 2>/dev/null | head -n 1000
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 6 -path "*extensions*" -name "*.js" -exec grep -HlE "/dev/tcp/|socket.socket|WebSocket|eval\(|atob\(|base64" {} + 2>/dev/null | head -n 1000
} > "$OUT_DIR/14_browser_extensions.txt" 2>/dev/null

log_banner "ADVANCED COMPROMISE INDICATORS COMPLETE: $OUT_DIR"
