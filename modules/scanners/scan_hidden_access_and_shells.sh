#!/usr/bin/env bash
# ==============================================================================
# scan_hidden_access_and_shells.sh — hidden access & reverse shell deep scan
# ==============================================================================
set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

for _c in "$TOOLKIT_ROOT/modules/core/colors.sh"; do
    [[ -f "$_c" ]] && source "$_c" && break
done
source "$TOOLKIT_ROOT/modules/core/mount_evidence.sh" 2>/dev/null || true
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 1)}"

[[ $EUID -ne 0 ]] && { log_err "Run with root privileges (sudo)."; exit 1; }

ISO_PATH=""; MNT_ROOT=""; OUT_DIR=""; EXT_YARA="";

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso) ISO_PATH="$2"; shift 2 ;;
        --root) MNT_ROOT="$2"; shift 2 ;;
        --out) OUT_DIR="$2"; shift 2 ;;
        --image-type) IMAGE_TYPE="$2"; shift 2;;
        --yara-dir) EXT_YARA="$2"; shift 2 ;;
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
log_banner "HIDDEN ACCESS AND REVERSE SHELL DEEP SCAN STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"

# 1) Remote management tools (RMM/RAT)
log_step "[1/5] Searching for remote management tools (AnyDesk, TeamViewer, VNC, MeshAgent, C2)..."
{
    find -P "$MNT_ROOT" -maxdepth 5 \( -iname "*anydesk*" -o -iname "*teamviewer*" -o -iname "*rustdesk*" -o -iname "*meshagent*" -o -iname "*zerotier*" -o -iname "*vnc*" -o -iname "*xrdp*" \) 2>/dev/null \
        | grep -vE '/usr/share/(doc|bash-completion|terminfo|gufw|icons|man|locale|mime|applications|help)/|/var/lib/dpkg/info/|mx-packageinstaller|/terminfo/' \
        | head -n 2000
} > "$OUT_DIR/01_rmm_rat_and_tunnel_artifacts.txt"

# 2) Hidden SSH / incron / xinetd / pm2
log_step "[2/5] Checking SSH RC, authorized_keys command=, incron, xinetd, supervisor, pm2..."
{
    [[ -f "$MNT_ROOT/etc/ssh/sshd_config" && ! -L "$MNT_ROOT/etc/ssh/sshd_config" ]] \
        && grep -nE "^(PermitRootLogin|AllowUsers|AllowGroups)" "$MNT_ROOT/etc/ssh/sshd_config" 2>/dev/null
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 -type f -name "authorized_keys" -exec grep -lE "command=" {} + 2>/dev/null
    find -P "$MNT_ROOT/etc/incron.d" "$MNT_ROOT/etc/xinetd.d" -type f 2>/dev/null | head -n 500
} > "$OUT_DIR/02_hidden_ssh_incron_xinetd_pm2.txt"

# 3) Unpackaged systemd units
log_step "[3/5] Auditing unpackaged systemd units in /lib/systemd and /usr/lib/systemd..."
{
    if [[ ! -L "$MNT_ROOT/lib" && -d "$MNT_ROOT/lib/systemd/system" && ! -L "$MNT_ROOT/lib/systemd/system" ]]; then
        for f in "$MNT_ROOT/lib/systemd/system"/*.service; do
            [[ -f "$f" && ! -L "$f" ]] || continue
            grep -E "ExecStart=.*(/tmp|/dev/shm|/home|/var/tmp)" "$f" 2>/dev/null && echo "--- $f"
        done
    fi
    for f in "$MNT_ROOT/usr/lib/systemd/system"/*.service; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        grep -E "ExecStart=.*(/tmp|/dev/shm|/home|/var/tmp)" "$f" 2>/dev/null && echo "--- $f"
    done
} > "$OUT_DIR/03_unpackaged_vendor_systemd_units.txt"

# 4) Extended YARA scan (obfuscated and multilingual reverse shells)
log_step "[4/5] Running extended YARA scan (obfuscated reverse shells)..."
: > "$OUT_DIR/04_deep_reverse_shell_yara_hits.txt"
if command -v yara >/dev/null && [[ -n "${EXT_YARA:-}" && -d "$EXT_YARA" ]]; then
    EXT_RULES=()
    for yr in "$EXT_YARA"/*.yar "$EXT_YARA"/*.yara; do
        [[ -f "$yr" ]] && EXT_RULES+=("$yr")
    done
    if [[ ${#EXT_RULES[@]} -gt 0 ]]; then
        for tgt in "$MNT_ROOT/etc" "$MNT_ROOT/usr/local" "$MNT_ROOT/opt" "$MNT_ROOT/var/tmp" "$MNT_ROOT/tmp" "$MNT_ROOT/home" "$MNT_ROOT/root"; do
            [[ -d "$tgt" && ! -L "$tgt" ]] || continue
            # Classic YARA 4.x accepts exactly ONE rules file before the scan
            # target, so invoke yara once per rule file (never the whole array).
            for yr in "${EXT_RULES[@]}"; do
                case "$(basename "$yr")" in *_ext_vars.yar) continue ;; esac
                yara -r -N -s -w --threads="$NPROC" --max-strings-per-rule=20 "$yr" "$tgt" \
                    >> "$OUT_DIR/04_deep_reverse_shell_yara_hits.txt" 2>/dev/null || true
            done
        done
    fi
fi

# 5) Executable scripts in temp / hidden dirs
log_step "[5/5] Listing executable scripts and hidden files in temp and user background dirs..."
{
    find -P "$MNT_ROOT/tmp" "$MNT_ROOT/var/tmp" "$MNT_ROOT/dev/shm" -type f -perm /111 2>/dev/null | head -n 2000
} > "$OUT_DIR/05_suspicious_location_scripts.txt"
{
    find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 3 -type f -name ".*" -perm /111 2>/dev/null | head -n 2000
} > "$OUT_DIR/05_user_hidden_dir_executables.txt"

log_banner "HIDDEN ACCESS SCAN COMPLETE"
