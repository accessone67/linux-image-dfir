#!/usr/bin/env bash
# ==============================================================================
# scan_antivirus.sh — antivirus scan (ClamAV strict + YARA + rootkits)
# ==============================================================================
# Zero-exclusion policy: every regular, non-empty, non-symlink file under the
# mounted evidence root is scanned. No directory inside the evidence image is
# excluded from the ClamAV or YARA passes (aux mounts /home /var /boot
# /boot/efi and the rest of the tree are all covered).
#
# Throughput optimisations (v1.0.0):
#   * ONE shared newline file list (`find -P ... -type f -size +0c`) reused by
#     every ClamAV tier AND every YARA pass — the evidence tree is walked once.
#   * Persistent `clamdscan --file-list=` workers (one per core) replace the
#     old many-process invocation storm.
#   * Ephemeral private clamd uses a RAM-backed `TemporaryDirectory` (/dev/shm)
#     when >= 2 GiB is free, with an automatic one-shot /tmp retry.
#   * YARA `-f` (--fast-scan) + a consolidated `all_custom_layers.yarc`.
#   * chkrootkit always runs in the background; ClamAV and YARA run concurrently
#     (sharing hot SquashFS page cache) when RAM and cores allow.
# ==============================================================================
set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
for _c in "$TOOLKIT_ROOT/modules/core/colors.sh"; do [[ -f "$_c" ]] && source "$_c" && break; done
source "$TOOLKIT_ROOT/modules/core/mount_evidence.sh" 2>/dev/null || true
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 1)}"
[[ $EUID -ne 0 ]] && { log_err "Run with root privileges (sudo)."; exit 1; }

ISO_PATH=""; MNT_ROOT=""; OUT_DIR=""; EXT_YARA=""; PROFILE="standard"; FORCE_PRIVATE_CLAMD=0;
while [[ $# -gt 0 ]]; do
    case "$1" in
        --iso)            ISO_PATH="$2"; shift 2;;
        --root)           MNT_ROOT="$2"; shift 2;;
        --out)            OUT_DIR="$2"; shift 2;;
        --image-type)     IMAGE_TYPE="$2"; shift 2;;
        --yara-dir)       EXT_YARA="$2"; shift 2;;
        --profile)        PROFILE="$2"; shift 2;;
        --private-clamd)  FORCE_PRIVATE_CLAMD=1; shift;;
        *) echo "[ERROR] Unknown: $1" >&2; exit 1;;
    esac
done
case "$PROFILE" in triage|standard|deep) ;; *) PROFILE="standard" ;; esac
[[ -z "$OUT_DIR" || ( -z "$ISO_PATH" && -z "$MNT_ROOT" ) ]] && { echo "Usage: sudo $0 (--iso <image> | --root <dir>) --out <dir> [--yara-dir <dir>] [--profile <triage|standard|deep>] [--private-clamd]" >&2; exit 1; }
mkdir -p "$OUT_DIR"

# ---------------------------------------------------------------------------
# Shared state
# ---------------------------------------------------------------------------
SCAN_LIST_NL=""          # ONE newline list of regular, non-empty, non-symlink files
AV_FILE_COUNT=0
CLAMD_TMP=""; CLAMD_PIDFILE=""; CLAMD_RAM_TMP=""
AV_WORKERS="$NPROC"
YARA_THREADS="$NPROC"

# ---------------------------------------------------------------------------
# Private-clamd lifecycle. We install our own EXIT trap that FIRST stops the
# ephemeral clamd, then chains _mnt_cleanup (registered by mount_evidence.sh)
# so the evidence mounts/loops are still torn down. Never loses _mnt_cleanup.
# ---------------------------------------------------------------------------
_stop_private_clamd() {
    if [[ -n "${CLAMD_PIDFILE:-}" && -f "$CLAMD_PIDFILE" ]]; then
        local cpid; cpid="$(cat "$CLAMD_PIDFILE" 2>/dev/null || true)"
        [[ -n "$cpid" ]] && kill "$cpid" 2>/dev/null || true
    fi
    [[ -n "${CLAMD_TMP:-}" && -d "$CLAMD_TMP" ]] && rm -rf "$CLAMD_TMP" 2>/dev/null || true
    [[ -n "${CLAMD_RAM_TMP:-}" && -d "$CLAMD_RAM_TMP" ]] && rm -rf "$CLAMD_RAM_TMP" 2>/dev/null || true
    CLAMD_TMP=""; CLAMD_PIDFILE=""; CLAMD_RAM_TMP=""
}
_av_cleanup() {
    local rc=$?
    _stop_private_clamd
    [[ -n "${SCAN_LIST_NL:-}" && -f "$SCAN_LIST_NL" ]] && rm -f "$SCAN_LIST_NL" 2>/dev/null || true
    SCAN_LIST_NL=""
    declare -F _mnt_cleanup >/dev/null 2>&1 && _mnt_cleanup || true
    return $rc
}
trap _av_cleanup EXIT

# ---------------------------------------------------------------------------
# Symlink-safe AV file-list builder. find -P never follows symlinks and emits
# ONLY regular files, so the list is 100% host-isolated even when handed to
# clamd (via --fdpass) or clamscan (via --file-list). Zero directory exclusions.
# Built ONCE and reused by every ClamAV tier and every YARA pass.
# ---------------------------------------------------------------------------
_build_shared_filelist() {
    SCAN_LIST_NL="$(mktemp "$OUT_DIR/.scan_filelist_XXXXXX")"
    find -P "$MNT_ROOT" -type f -size +0c 2>/dev/null > "$SCAN_LIST_NL" || true
    AV_FILE_COUNT="$(wc -l < "$SCAN_LIST_NL" | tr -d ' ')"
    AV_FILE_COUNT="${AV_FILE_COUNT:-0}"
}

# Write a tuned ClamAV 1.x clamd.conf for the ephemeral private daemon.
# No directory-exclusion directives; CrossFilesystems is on so aux-mounted
# evidence partitions (/home /var /boot /boot/efi) are never skipped.
# <temp_dir> (when non-empty) is emitted as `TemporaryDirectory` so the daemon
# uses a RAM-backed scratch dir instead of /tmp.
_write_private_clamd_conf() {
    local conf_path="$1" sock_path="$2" pid_path="$3" temp_dir="${4:-}"
    local clam_user="root"
    id -u clamav >/dev/null 2>&1 && clam_user="clamav"
    cat > "$conf_path" <<EOF
# DFIR ephemeral tuned clamd (ClamAV 1.x) — full coverage, no directory exclusions.
LocalSocket $sock_path
PidFile $pid_path
DatabaseDirectory /var/lib/clamav
User $clam_user
Foreground false
MaxThreads $NPROC
MaxQueue 500
MaxConnectionQueueLength 200
ReadTimeout 300
CommandReadTimeout 30
IdleTimeout 60
FollowDirectorySymlinks false
FollowFileSymlinks false
CrossFilesystems true
PCREMaxFileSize 25M
PCREMatchLimit 10000
PCRERecMatchLimit 2000
Bytecode true
BytecodeTimeout 10000
DisableCache false
ConcurrentDatabaseReload no
DetectPUA false
HeuristicAlerts true
AlertBrokenExecutables false
AlertBrokenMedia false
AlertEncrypted false
AlertEncryptedArchive false
AlertEncryptedDoc false
ScanArchive true
ScanELF true
ScanPE true
ScanOLE2 true
ScanPDF true
ScanHTML true
ScanMail true
EOF
    [[ -n "$temp_dir" ]] && echo "TemporaryDirectory $temp_dir" >> "$conf_path"
    if [[ "$PROFILE" == "standard" ]]; then
        cat >> "$conf_path" <<'EOF'
MaxFileSize 100M
MaxScanSize 250M
StreamMaxLength 100M
MaxRecursion 10
MaxFiles 5000
MaxScanTime 60000
EOF
    else
        cat >> "$conf_path" <<'EOF'
MaxFileSize 500M
MaxScanSize 1000M
StreamMaxLength 500M
MaxRecursion 16
MaxFiles 10000
MaxScanTime 120000
EOF
    fi
}

# ---------------------------------------------------------------------------
# yara_scan <rules_file> <yflags> <filelist> <threads>
# One `yara` invocation per rules file via --scan-list + --fast-scan (-f).
# The file list is the shared symlink-free list — never a fresh MNT_ROOT walk,
# never a symlink-following recursive walk.
# ---------------------------------------------------------------------------
yara_scan() {
    local lf="$1"; shift
    local yflags="$1"; shift
    local filelist="$1"; shift
    local threads="${1:-$NPROC}"
    local yflags_arg="$yflags"
    # Only pass -C when the file actually carries the "YARA" magic bytes.
    if [[ "$yflags" == "-C" ]]; then
        head -c 4 "$lf" 2>/dev/null | grep -q '^YARA' || yflags_arg=""
    fi
    [[ -f "$lf" && -s "$filelist" ]] || return 0
    yara $yflags_arg -f --scan-list -N -s -w --threads="$threads" "$lf" "$filelist" 2>&1 || true
}

# ---------------------------------------------------------------------------
# Persistent clamdscan --file-list workers: split the shared list into <workers>
# chunks and run ONE long-lived clamdscan per non-empty chunk (no process storm).
# ---------------------------------------------------------------------------
_run_clamdscan_parallel() {
    local workers="$1" out_file="$2"; shift 2
    local cfg_args=("$@")
    if [[ "$AV_FILE_COUNT" -le 0 ]]; then
        : > "$out_file"
        return 0
    fi
    local SPLIT_DIR
    SPLIT_DIR="$(mktemp -d "$OUT_DIR/.clamav_split_XXXXXX")"
    split -n "l/$workers" "$SCAN_LIST_NL" "$SPLIT_DIR/chunk." 2>/dev/null || true
    local idx=0 chunk
    for chunk in "$SPLIT_DIR"/chunk.*; do
        [[ -s "$chunk" ]] || continue
        idx=$((idx+1))
        clamdscan "${cfg_args[@]}" --file-list="$chunk" --fdpass --infected --no-summary \
            > "$SPLIT_DIR/out.${idx}" 2>&1 &
    done
    wait
    cat "$SPLIT_DIR"/out.* 2>/dev/null > "$out_file" || : > "$out_file"
    rm -rf "$SPLIT_DIR"
    return 0
}

# Start the ephemeral private clamd. First attempt uses a RAM-backed
# TemporaryDirectory (/dev/shm) when >= 2 GiB is free; if startup/probe fails
# with that tmpdir (e.g. strict AppArmor), retry ONCE with the default /tmp.
_start_private_clamd() {
    PRIVATE_CLAMD_OK=0
    local attempt use_ram ram_free
    for attempt in 1 2; do
        use_ram=0
        if [[ $attempt -eq 1 ]]; then
            CLAMD_RAM_TMP=""
            if [[ -d /dev/shm && -w /dev/shm ]] && command -v df >/dev/null 2>&1; then
                ram_free="$(df -Pk /dev/shm 2>/dev/null | awk 'NR==2{print $4}')"
                ram_free="${ram_free:-0}"
                if [[ "$ram_free" =~ ^[0-9]+$ && "$ram_free" -ge 2097152 ]]; then
                    CLAMD_RAM_TMP="$(mktemp -d /dev/shm/dfir_clamd_tmp.XXXXXX)"
                    if id -u clamav >/dev/null 2>&1; then
                        chown clamav:clamav "$CLAMD_RAM_TMP" 2>/dev/null || true
                        chmod 750 "$CLAMD_RAM_TMP" 2>/dev/null || true
                    else
                        chmod 700 "$CLAMD_RAM_TMP" 2>/dev/null || true
                    fi
                    use_ram=1
                fi
            fi
        else
            [[ -n "${CLAMD_RAM_TMP:-}" && -d "$CLAMD_RAM_TMP" ]] && rm -rf "$CLAMD_RAM_TMP" 2>/dev/null || true
            CLAMD_RAM_TMP=""
        fi

        CLAMD_TMP="$(mktemp -d /tmp/dfir_clamd.XXXXXX)"
        chmod 755 "$CLAMD_TMP"   # Debian/Ubuntu AppArmor-compatible.
        CLAMD_SOCK="$CLAMD_TMP/clamd.ctl"
        CLAMD_PIDFILE="$CLAMD_TMP/clamd.pid"
        CLAMD_CONF="$CLAMD_TMP/clamd.conf"

        if [[ $use_ram -eq 1 ]]; then
            _write_private_clamd_conf "$CLAMD_CONF" "$CLAMD_SOCK" "$CLAMD_PIDFILE" "$CLAMD_RAM_TMP"
        else
            _write_private_clamd_conf "$CLAMD_CONF" "$CLAMD_SOCK" "$CLAMD_PIDFILE" ""
        fi

        if clamd --config-file="$CLAMD_CONF" >"$CLAMD_TMP/clamd_startup.log" 2>&1; then
            if clamdscan --config-file="$CLAMD_CONF" --ping 60 >/dev/null 2>&1; then
                clamdscan --config-file="$CLAMD_CONF" --fdpass --no-summary "$PROBE" >/dev/null 2>&1
                local prc=$?
                if [[ "$prc" -eq 0 || "$prc" -eq 1 ]]; then
                    PRIVATE_CLAMD_OK=1
                    return 0
                fi
            fi
        fi
        echo "Tier 2 (private clamd) attempt $attempt failed:"
        tail -n 20 "$CLAMD_TMP/clamd_startup.log" 2>/dev/null || true
        _stop_private_clamd
    done
    return 0
}

# ---------------------------------------------------------------------------
# [1/3] ClamAV (strict, entire evidence root)
# ---------------------------------------------------------------------------
_run_clamav() {
    {
        echo "Files to scan (profile=$PROFILE): $AV_FILE_COUNT"
        PROBE="$(mktemp "$OUT_DIR/.clamav_probe_XXXXXX")"
        : > "$PROBE"

        CLAM_DAEMON_OK=0
        PRIVATE_CLAMD_OK=0

        # ---- Tier 1: system clamav-daemon (skipped when --private-clamd) --------
        if [[ "$FORCE_PRIVATE_CLAMD" -eq 0 ]] && command -v clamdscan >/dev/null 2>&1; then
            # Only ping when a ClamAV socket exists or clamav-daemon.socket is
            # active, so hosts without clamav-daemon never stall for 30 seconds.
            # Then PROVE scan-readiness with a 0-byte probe (rc 0=clean / 1=infected
            # is healthy, rc 2 = daemon not actually ready). --fdpass lets clamd read
            # our 0600 root-owned mktemp probe.
            if [[ -S /run/clamav/clamd.ctl || -S /var/run/clamav/clamd.ctl ]] \
               || systemctl is-active --quiet clamav-daemon.socket 2>/dev/null; then
                if clamdscan --ping 30 >/dev/null 2>&1; then
                    clamdscan --fdpass --no-summary "$PROBE" >/dev/null 2>&1
                    local prc=$?
                    [[ "$prc" -eq 0 || "$prc" -eq 1 ]] && CLAM_DAEMON_OK=1
                fi
            fi
        fi

        if [[ "$CLAM_DAEMON_OK" -eq 1 ]]; then
            CLAM_OUT="$(mktemp "$OUT_DIR/.clamav_XXXXXX")"
            START=$SECONDS
            echo "Engine: system clamdscan (persistent --file-list workers, workers=$AV_WORKERS, profile=$PROFILE)"
            _run_clamdscan_parallel "$AV_WORKERS" "$CLAM_OUT"
            ELAPSED=$((SECONDS-START))
            cat "$CLAM_OUT"
            echo ""
            echo "Scanned files: $AV_FILE_COUNT"
            echo "Elapsed: ${ELAPSED}s"
            echo "Access denied (unreadable) objects: $(grep -c 'Access denied' "$CLAM_OUT" 2>/dev/null || echo 0)"
            rm -f "$CLAM_OUT"
        else
            # ---- Tier 2: ephemeral tuned private clamd ---------------------------
            if command -v clamd >/dev/null 2>&1 && command -v clamdscan >/dev/null 2>&1 \
               && ls /var/lib/clamav/*.c[vl]d >/dev/null 2>&1; then
                echo "NOTE: system clamd unavailable/unhealthy — starting ephemeral tuned private clamd."
                _start_private_clamd
                if [[ "$PRIVATE_CLAMD_OK" -eq 1 ]]; then
                    CLAM_OUT="$(mktemp "$OUT_DIR/.clamav_XXXXXX")"
                    START=$SECONDS
                    echo "Engine: private tuned clamdscan (persistent --file-list workers, workers=$AV_WORKERS, profile=$PROFILE)"
                    _run_clamdscan_parallel "$AV_WORKERS" "$CLAM_OUT" --config-file="$CLAMD_CONF"
                    ELAPSED=$((SECONDS-START))
                    cat "$CLAM_OUT"
                    echo ""
                    echo "Scanned files: $AV_FILE_COUNT"
                    echo "Elapsed: ${ELAPSED}s"
                    echo "Access denied (unreadable) objects: $(grep -c 'Access denied' "$CLAM_OUT" 2>/dev/null || echo 0)"
                    rm -f "$CLAM_OUT"
                    _stop_private_clamd
                fi
            fi

            # ---- Tier 3: tuned parallel clamscan fallback ------------------------
            if [[ "$PRIVATE_CLAMD_OK" -ne 1 ]]; then
                if command -v clamscan >/dev/null 2>&1; then
                    echo "NOTE: clamd/clamdscan unavailable or unhealthy — falling back to parallel clamscan."
                    echo "Speed up: sudo apt install -y clamav-daemon && sudo systemctl enable --now clamav-daemon"
                    clamscan --version 2>&1
                    if [[ "$AV_FILE_COUNT" -gt 0 ]]; then
                        WORKERS=$(( NPROC > 4 ? 4 : NPROC ))
                        SPLIT_DIR="$(mktemp -d "$OUT_DIR/.clamav_split_XXXXXX")"
                        split -n "l/$WORKERS" "$SCAN_LIST_NL" "$SPLIT_DIR/chunk." 2>/dev/null || true
                        SCAN_ARGS=(
                            --infected --no-summary
                            --follow-file-symlinks=0 --follow-dir-symlinks=0
                            --bytecode=yes --bytecode-timeout=10000
                            --detect-pua=no --heuristic-alerts=yes
                            --alert-broken=no --alert-broken-media=no
                            --alert-encrypted=no --alert-encrypted-archive=no --alert-encrypted-doc=no
                            --scan-archive=yes --scan-elf=yes --scan-pe=yes --scan-ole2=yes
                            --scan-pdf=yes --scan-html=yes --scan-mail=yes
                            --pcre-max-filesize=25M --pcre-match-limit=10000 --pcre-recmatch-limit=2000
                        )
                        if [[ "$PROFILE" == "standard" ]]; then
                            SCAN_ARGS+=(--max-filesize=100M --max-scansize=250M --max-recursion=10 --max-files=5000 --max-scantime=60000)
                        else
                            SCAN_ARGS+=(--max-filesize=500M --max-scansize=1000M --max-recursion=16 --max-files=10000 --max-scantime=120000)
                        fi
                        START=$SECONDS
                        chunk_count=0
                        for chunk in "$SPLIT_DIR"/chunk.*; do
                            [[ -s "$chunk" ]] || continue
                            chunk_count=$((chunk_count+1))
                            clamscan "${SCAN_ARGS[@]}" --file-list="$chunk" > "$SPLIT_DIR/out.${chunk_count}" 2>&1 &
                        done
                        wait
                        ELAPSED=$((SECONDS-START))
                        cat "$SPLIT_DIR"/out.* 2>/dev/null || true
                        echo ""
                        echo "Scanned files: $AV_FILE_COUNT"
                        echo "Engine: parallel clamscan (workers=$chunk_count, profile=$PROFILE)"
                        echo "Elapsed: ${ELAPSED}s"
                        rm -rf "$SPLIT_DIR"
                    else
                        echo "Scanned files: 0"
                    fi
                else
                    echo "(clamscan missing — sudo apt install -y clamav clamav-daemon)"
                fi
            fi
        fi

        rm -f "$PROBE"
    } > "$OUT_DIR/01_clamav_full_scan.txt"
}

# ---------------------------------------------------------------------------
# [2/3] YARA (builtin + consolidated compiled layers, full evidence root)
# ---------------------------------------------------------------------------
_run_yara() {
    BUILTIN_RULES="$TOOLKIT_ROOT/modules/rules/malware_rules.yar"
    LAYER_DIR="$TOOLKIT_ROOT/rules/compiled"
    YARA_START=$SECONDS
    YARA_ELAPSED=0
    {
        if command -v yara >/dev/null; then
            echo "=== YARA VERSION ==="
            yara --version 2>&1 || true
            echo ""

            # Builtin DFIR rules (small, curated) — full evidence root.
            if [[ -f "$BUILTIN_RULES" ]]; then
                echo "=== BUILTIN malware_rules.yar ==="
                log_info "YARA layer starting: builtin" >&2
                yara_scan "$BUILTIN_RULES" "" "$SCAN_LIST_NL" "$YARA_THREADS"
                log_info "YARA layer finished: builtin" >&2
                echo ""
            fi

            # Prefer the consolidated custom layer (2 compiled passes instead of
            # 4), falling back to the 4 individual layers when it is missing.
            local consolidated="$LAYER_DIR/all_custom_layers.yarc"
            if [[ -f "$consolidated" ]] && head -c 4 "$consolidated" 2>/dev/null | grep -q '^YARA'; then
                echo "=== LAYER: all_custom_layers ==="
                log_info "YARA layer starting: all_custom_layers" >&2
                yara_scan "$consolidated" "-C" "$SCAN_LIST_NL" "$YARA_THREADS"
                log_info "YARA layer finished: all_custom_layers" >&2
                echo ""
                local yfc="$LAYER_DIR/yara_forge_core.yarc"
                if [[ -f "$yfc" ]]; then
                    echo "=== LAYER: yara_forge_core ==="
                    log_info "YARA layer starting: yara_forge_core" >&2
                    yara_scan "$yfc" "-C" "$SCAN_LIST_NL" "$YARA_THREADS"
                    log_info "YARA layer finished: yara_forge_core" >&2
                    echo ""
                else
                    echo "(missing yara_forge_core.yarc — run: sudo ./scripts/setup_rules.sh)"
                fi
            else
                # Every compiled layer scans the FULL evidence root — no directory
                # is skipped by any layer.
                for layer in linux_core scripts_webshells windows_pe_targeted yara_forge_core; do
                    local lf="$LAYER_DIR/$layer.yarc"
                    if [[ ! -f "$lf" ]]; then
                        echo "(missing $layer.yarc — run: sudo ./scripts/setup_rules.sh)"
                        continue
                    fi
                    echo "=== LAYER: $layer ==="
                    log_info "YARA layer starting: $layer" >&2
                    yara_scan "$lf" "-C" "$SCAN_LIST_NL" "$YARA_THREADS"
                    log_info "YARA layer finished: $layer" >&2
                    echo ""
                done
            fi

            # External YARA directory (analyst-provided) — errors are NOT silenced.
            if [[ -n "$EXT_YARA" && -d "$EXT_YARA" ]]; then
                EXT_REAL="$(realpath "$EXT_YARA" 2>/dev/null || true)"
                LAYER_REAL="$(realpath "$LAYER_DIR" 2>/dev/null || true)"
                if [[ "$EXT_REAL" != "$LAYER_REAL" ]]; then
                    echo "=== EXTERNAL RULES: $EXT_YARA ==="
                    while IFS= read -r f; do
                        # Non-standalone ext-vars files break compilation — skip them.
                        case "$(basename "$f")" in
                            *_ext_vars.yar) continue ;;
                        esac
                        log_info "YARA layer starting: external $(basename "$f")" >&2
                        yara_scan "$f" "" "$SCAN_LIST_NL" "$YARA_THREADS"
                        log_info "YARA layer finished: external $(basename "$f")" >&2
                    done < <(find -P "$EXT_YARA" -maxdepth 1 -type f \( -name '*.yar' -o -name '*.yara' \) 2>/dev/null | sort)
                fi
            fi
        else
            echo "(yara missing — sudo apt install -y yara)"
        fi
        YARA_ELAPSED=$((SECONDS-YARA_START))
        echo ""
        echo "Elapsed: ${YARA_ELAPSED}s"
    } > "$OUT_DIR/02_yara_full_scan.txt"
}

# ---------------------------------------------------------------------------
# [3/3] Rootkit scanner (chkrootkit offline static tests)
# ---------------------------------------------------------------------------
_run_chkrootkit() {
    {
        if command -v chkrootkit >/dev/null; then
            # OFFLINE static tests only: `chkrootkit -r` would run live-host checks
            # (chkproc/lkm/sniffer/ifpromisc/chkutmp/chklastlog) against the
            # ANALYST'S /proc and network interfaces — never acceptable here.
            chkrootkit -r "$MNT_ROOT" aliens basename biff chfn chsh cron date du dirname echo \
                egrep env find fingerd gpm grep hdparm su ifconfig inetd inetdconf identd init \
                killall ldsopreload login ls lsof mail mingetty netstat named passwd pidof pop2 \
                pop3 ps pstree rpcinfo rlogind rshd slogin sendmail sshd syslogd tar tcpd \
                tcpdump top telnetd timed traceroute vdir w write 2>&1 | tail -n 100 || true
        fi
        # NOTE: rkhunter's --rootdir option is DEPRECATED (no-op) in rkhunter >= 1.4.6.
        # Running `rkhunter --check` would scan the ANALYST'S HOST, not the evidence.
        # chkrootkit's static tests above cover rootkit detection on the mounted image.
        if command -v rkhunter >/dev/null; then
            echo "(rkhunter skipped: --rootdir is deprecated in this version and would scan the analyst's host)"
        fi
    } > "$OUT_DIR/03_rootkit_scan.txt"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if [[ -n "$ISO_PATH" ]]; then
    mount_evidence "$ISO_PATH" "/mnt/dfir_scan_$$" \
        || { log_err "mount_evidence failed for $ISO_PATH"; exit 2; }
    MNT_ROOT="${DFIR_EVIDENCE_ROOT:-}"
fi
MNT_ROOT="$(realpath "$MNT_ROOT")"
log_banner "ANTIVIRUS SCAN (strictest rules) STARTED (UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ))"
log_info "Scanning entire system: $MNT_ROOT"

_build_shared_filelist

log_step "[1/3] ClamAV strict scan (entire system)..."
log_step "[2/3] YARA scan (builtin + consolidated compiled layers, full evidence root)..."
log_step "[3/3] Rootkit scanner (chkrootkit offline static tests)..."

MEM_AVAIL_MB="$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
MEM_AVAIL_MB="${MEM_AVAIL_MB:-0}"

TOTAL_START=$SECONDS

# chkrootkit always runs in the background immediately (tiny CPU footprint,
# writes exclusively to $OUT_DIR/03_rootkit_scan.txt).
_run_chkrootkit &
CHK_PID=$!

if [[ "$MEM_AVAIL_MB" -ge 10240 && "$NPROC" -ge 4 ]]; then
    AV_WORKERS=$(( NPROC / 2 ))
    YARA_THREADS=$(( NPROC - AV_WORKERS ))
    log_info "Parallel AV+YARA enabled (MemAvailable=${MEM_AVAIL_MB}MiB, av_workers=${AV_WORKERS}, yara_threads=${YARA_THREADS})"
    _run_clamav &
    AV_PID=$!
    _run_yara &
    YARA_PID=$!
    wait "$AV_PID" "$YARA_PID"
else
    _run_clamav
    _run_yara
fi

wait "$CHK_PID"
TOTAL_ELAPSED=$((SECONDS-TOTAL_START))

log_banner "ANTIVIRUS SCAN COMPLETE (Elapsed: ${TOTAL_ELAPSED}s)"
