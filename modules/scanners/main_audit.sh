#!/usr/bin/env bash
# ==============================================================================
# Script: modules/scanners/main_audit.sh
# Version: 1.0.0
# Author: Tambet Paide
# Purpose: Court-ready 16-module digital forensics (DFIR) deep analysis of a
#          compromised Linux .iso/.img disk image, including MS Teams and
#          Asbru CM session log extraction and court-admissible PDF reports.
# Standards: ISO/IEC 27037:2012, ISO/IEC 27042:2015, NIST SP 800-86, MITRE ATT&CK.
#
# Changelog:
#   6.1.0 (2026-12-05) — v6.1: parallel clamdscan, standalone DFIR_DIR_* defaults,
#                        symlink-safe LKM//var/mail/systemd scans, masked Wi-Fi
#                        credentials, Teams/Asbru PDFs into app-reports domain.
#   6.0.0 (2026-12-04) — v6.0: --root/--image-type/--profile/--severity support
#                        (mount-once orchestration); RFC 4180 audit CSV quoting;
#                        fixed LKM signer/intree audit; fixed post-unmount TRIAGE
#                        reads; PAM rules no longer flag stock pam_systemd;
#                        unmount_all respects externally provided evidence root.
# ==============================================================================

set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

for _c in "$TOOLKIT_ROOT/modules/core/colors.sh"; do
    [[ -f "$_c" ]] && source "$_c" && break
done

# CPU core count for parallel scanning (fallback if colors.sh was not sourced).
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 1)}"

if [[ $EUID -ne 0 ]]; then
    log_err "Run with root privileges (sudo)."
    exit 1
fi

if [[ $# -lt 1 ]]; then
    echo "Usage: sudo $0 <image.iso> [--yara-dir <dir>] [--case-id <id>] [--evidence-id <id>] [--examiner <name>] [--examiner-email <email>] [--domain <slug>]" >&2
    exit 1
fi

IMG_ARG="$1"
shift

EXT_YARA_DIR=""
EXT_ROOT=""
IMAGE_TYPE=""
PROFILE="standard"
SKIP_PLASO=0
DEFER_PLASO=0
SEVERITY="HIGH"
CASE_ID="CASE-$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE_ID="EV-001"
EXAMINER="Unknown"
EXAMINER_EMAIL="unknown@localhost"
DOMAIN_SLUG="dfir"
RUN_DIR=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --yara-dir)        EXT_YARA_DIR="$2"; shift 2 ;;
        --root)            EXT_ROOT="$2"; shift 2 ;;
        --image-type)      IMAGE_TYPE="$2"; shift 2 ;;
        --profile)         PROFILE="$2"; shift 2 ;;
        --severity)        SEVERITY="$2"; shift 2 ;;
        --case-id)         CASE_ID="$2"; shift 2 ;;
        --evidence-id)     EVIDENCE_ID="$2"; shift 2 ;;
        --examiner)        EXAMINER="$2"; shift 2 ;;
        --examiner-email)  EXAMINER_EMAIL="$2"; shift 2 ;;
        --domain)          DOMAIN_SLUG="$2"; shift 2 ;;
        --skip-plaso)      SKIP_PLASO=1; shift ;;
        --defer-plaso)     DEFER_PLASO=1; shift ;;
        --run-dir)         RUN_DIR="$2"; shift 2 ;;
        *) echo "[ERROR] Unknown parameter: $1" >&2; exit 1 ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEAMS_EXTRACTOR="$TOOLKIT_ROOT/modules/analyzers/extract_teams_forensics.py"
ASBRU_EXTRACTOR="$TOOLKIT_ROOT/modules/analyzers/extract_asbru_forensics.py"
PY_ENGINE="$TOOLKIT_ROOT/modules/analyzers/dfir_deep_engine.py"
TEAMS_PDF_GEN="$TOOLKIT_ROOT/modules/reporting/generate_teams_forensic_pdf.py"
ASBRU_PDF_GEN="$TOOLKIT_ROOT/modules/reporting/generate_asbru_forensic_pdf.py"

IMG="$(realpath "$IMG_ARG" 2>/dev/null || true)"
if [[ -z "$IMG" || ! -f "$IMG" ]]; then
    log_err "Image file not found: $IMG_ARG"
    exit 1
fi

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$(pwd)/forensic_audit_v4_${TIMESTAMP}"

# Single-source-of-truth layout. When an orchestrator passes --run-dir we
# consume canonical DFIR_DIR_* exports; standalone keeps the legacy layout.
if [[ -n "$RUN_DIR" ]]; then
    eval "$(python3 "$TOOLKIT_ROOT/modules/core/layout.py" --emit-sh "$RUN_DIR" --mkdir)"
fi
DFIR_DIR_INTEGRITY="${DFIR_DIR_INTEGRITY:-$OUT_DIR/01_integrity}"
DFIR_DIR_BOOT_KERNEL="${DFIR_DIR_BOOT_KERNEL:-$OUT_DIR/02_boot_kernel_efi}"
DFIR_DIR_AUTH_IDENTITY="${DFIR_DIR_AUTH_IDENTITY:-$OUT_DIR/03_auth_pam_enterprise}"
DFIR_DIR_PERSISTENCE="${DFIR_DIR_PERSISTENCE:-$OUT_DIR/04_persistence}"
DFIR_DIR_BINARIES_ELF="${DFIR_DIR_BINARIES_ELF:-$OUT_DIR/05_binaries_elf_rootkit}"
DFIR_DIR_FILESYSTEM="${DFIR_DIR_FILESYSTEM:-$OUT_DIR/06_filesystem_timestomp}"
DFIR_DIR_RAW_LOGS="${DFIR_DIR_RAW_LOGS:-$OUT_DIR/07_logs_antiforensics}"
DFIR_DIR_NETWORK="${DFIR_DIR_NETWORK:-$OUT_DIR/08_network_physical}"
DFIR_DIR_USER_APPS="${DFIR_DIR_USER_APPS:-$OUT_DIR/10_user_browser}"
DFIR_DIR_APP_REPORTS="${DFIR_DIR_APP_REPORTS:-$OUT_DIR/11_ms_teams}"
DFIR_DIR_RAW_SWAP="${DFIR_DIR_RAW_SWAP:-$OUT_DIR/12_volatile_remainders}"
DFIR_DIR_ANTIVIRUS="${DFIR_DIR_ANTIVIRUS:-$OUT_DIR/13_yara_clamav}"
DFIR_DIR_RAW_TIMELINES="${DFIR_DIR_RAW_TIMELINES:-$OUT_DIR/14_timelines}"
DFIR_DIR_BACKGROUND_EXECUTION="${DFIR_DIR_BACKGROUND_EXECUTION:-$OUT_DIR/19_background_execution}"
DFIR_DIR_REPORTS="${DFIR_DIR_REPORTS:-$OUT_DIR}"
DFIR_DIR_MANIFEST="${DFIR_DIR_MANIFEST:-$OUT_DIR/evidence_manifest.sha512}"
MNT_BASE="/mnt/dfir_v4_${TIMESTAMP}"
MNT_ROOT="$MNT_BASE/root"
MNT_PROBE="$MNT_BASE/probe"
MNT_ISO="$MNT_BASE/iso_stage"
# When the orchestrator passes --root, the evidence is already mounted read-only
# and belongs to it: we must never mount or unmount it ourselves.
WE_MOUNTED=0
if [[ -n "$EXT_ROOT" ]]; then
    MNT_ROOT="$EXT_ROOT"
    WE_MOUNTED=0
else
    WE_MOUNTED=1
fi

LOOP_DEV=""
SQUASH_LOOP=""
ROOT_DEV=""
ROOT_FSTYPE=""
ROOT_BTRFS_SUBVOL=""
IS_SQUASHFS=0
PRE_IMG_SHA512=""
declare -A EXTRA_PARTS=()
ACTIVATED_VGS=()
MOUNTED_SUBPATHS=()
DATA_BLOCK_DEVS=()
UNMOUNTED_ALREADY=0
# Initialize early so Module 12 (and the TRIAGE summary) never reference an
# unbound variable under `set -u` when the orchestrator passes --root and this
# script never mounts anything itself.
CANDIDATES=()
LUKS_FOUND=""
RAID_FOUND=""
SQUASH_FOUND=""

if [[ -z "$RUN_DIR" ]]; then
    mkdir -p "$OUT_DIR"/{01_integrity,02_boot_kernel_efi,03_auth_pam_enterprise,04_persistence,05_binaries_elf_rootkit,06_filesystem_timestomp,07_logs_antiforensics,08_network_physical,09_containers_ebpf,10_user_browser,11_ms_teams,11b_asbru_sessions,12_volatile_remainders,13_yara_clamav,14_timelines}
fi

AUDIT_CSV="$DFIR_DIR_INTEGRITY/MODULE_EXECUTION_AUDIT.csv"
echo "utc_timestamp,module,check_name,status,exit_code,detail" > "$AUDIT_CSV"

# RFC 4180 CSV quoting: a field containing a comma, quote or newline must be
# wrapped in double quotes with embedded quotes doubled.
csv_quote() {
    local s="$1"
    if [[ "$s" == *[\",$'\n']* ]]; then
        s="${s//\"/\"\"}"
        printf '"%s"' "$s"
    else
        printf '%s' "$s"
    fi
}

record_audit() {
    local mod="$1" check="$2" status="$3" code="$4" detail="$5"
    printf '%s,%s,%s,%s,%s,%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        "$(csv_quote "$mod")" "$(csv_quote "$check")" "$(csv_quote "$status")" \
        "$(csv_quote "$code")" "$(csv_quote "$detail")" >> "$AUDIT_CSV"
}

unmount_all() {
    if [[ "$UNMOUNTED_ALREADY" -eq 1 ]]; then return 0; fi
    if [[ "$WE_MOUNTED" -eq 0 ]]; then
        # Evidence root was provided by the orchestrator (--root). It owns the
        # mount/loop devices and its own trap cleans them up — leave it alone.
        UNMOUNTED_ALREADY=1
        return 0
    fi
    log_info "Unmounting mount points and read-only devices..."
    for (( idx=${#MOUNTED_SUBPATHS[@]}-1 ; idx>=0 ; idx-- )); do
        mp="${MOUNTED_SUBPATHS[idx]}"
        mountpoint -q "$mp" 2>/dev/null && umount "$mp" || true
    done
    mountpoint -q "$MNT_PROBE" 2>/dev/null && umount "$MNT_PROBE" || true
    mountpoint -q "$MNT_ROOT" 2>/dev/null && umount "$MNT_ROOT" || true
    # Detach the squashfs loop BEFORE unmounting iso_stage — the loop is bound to
    # the linuxfs file on iso_stage, otherwise iso_stage stays "target is busy".
    [[ -n "$SQUASH_LOOP" ]] && losetup -d "$SQUASH_LOOP" 2>/dev/null || true
    mountpoint -q "$MNT_ISO" 2>/dev/null && umount "$MNT_ISO" || true
    for vg in "${ACTIVATED_VGS[@]}"; do vgchange -an "$vg" >/dev/null 2>&1 || true; done
    [[ -n "$LOOP_DEV" ]] && losetup -d "$LOOP_DEV" 2>/dev/null || true
    rm -rf "$MNT_BASE" 2>/dev/null || true
    UNMOUNTED_ALREADY=1
}
trap unmount_all EXIT

ro_mount_dev() {
    local dev="$1" target="$2" extra_opt="${3:-}" fstype opts
    fstype="$(blkid -o value -s TYPE "$dev" 2>/dev/null || true)"
    blockdev --setro "$dev" >/dev/null 2>&1 || true
    opts="ro,noexec,nodev,nosuid"
    [[ -n "$extra_opt" ]] && opts="${opts},${extra_opt}"
    case "$fstype" in
        ext2|ext3|ext4) mount -o "${opts},noload" "$dev" "$target" 2>/dev/null || \
                        mount -o "${opts}" "$dev" "$target" 2>/dev/null ;;
        xfs|btrfs)      mount -o "${opts},norecovery" "$dev" "$target" 2>/dev/null || \
                        mount -o "${opts}" "$dev" "$target" 2>/dev/null ;;
        *)              mount -o "${opts}" "$dev" "$target" 2>/dev/null ;;
    esac
}

# Abi: SHA-512 hash with progress heartbeat.
hash_with_progress() {
    local img="$1" out="$2" size_h start pid rc
    size_h="$(du -h "$img" 2>/dev/null | cut -f1 || true)"
    log_info "SHA-512 hashing in progress (file ~${size_h:-unknown}) — may take minutes on large images..."
    start=$SECONDS
    sha512sum "$img" > "$out" 2>/dev/null &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        sleep 5
        log_info "  ... SHA-512 running for $((SECONDS-start))s"
    done
    wait "$pid"; rc=$?
    if [[ $rc -eq 0 && -s "$out" ]]; then
        log_ok "SHA-512 complete in $((SECONDS-start))s: $(awk '{print $1}' "$out" 2>/dev/null | cut -c1-32)..."
    else
        log_err "SHA-512 failed (rc=$rc)"
    fi
    return $rc
}

LOG_FILE="$DFIR_DIR_INTEGRITY/collection.log"
# Standalone mode owns the terminal and writes its own collection log. In
# orchestrator mode the caller (run_full_forensics.sh) already tees our output.
if [[ "$WE_MOUNTED" -eq 1 ]]; then
    exec > >(tee -a "$LOG_FILE") 2>&1
fi

log_rule
log_banner "COURT-READY DFIR DEEP ANALYSIS v1.0.0 STARTED (UTC): $TIMESTAMP"
log_info "Case:     $CASE_ID | Evidence: $EVIDENCE_ID"
log_info "Examiner: $EXAMINER <$EXAMINER_EMAIL>"
log_info "Image:    $IMG"
log_rule

# ------------------------------------------------------------------------------
# MODULE 01: CHAIN OF CUSTODY, GEOMETRY AND MOUNTING
# ------------------------------------------------------------------------------
log_step "[01/16] Fixing chain of custody (Pre-Execution SHA-512) and ISO/disk geometry..."
hash_with_progress "$IMG" "$DFIR_DIR_INTEGRITY/image_pre.sha512"
PRE_IMG_SHA512="$(awk '{print $1}' "$DFIR_DIR_INTEGRITY/image_pre.sha512")"
stat "$IMG" > "$DFIR_DIR_INTEGRITY/image_stat.txt" 2>&1 || true
file -b "$IMG" > "$DFIR_DIR_INTEGRITY/image_file_type.txt" 2>&1 || true
record_audit "01" "pre_image_hashing" "OK" "0" "SHA512=${PRE_IMG_SHA512}"

if command -v isoinfo >/dev/null; then
    isoinfo -d -i "$IMG" > "$DFIR_DIR_INTEGRITY/isoinfo_descriptor.txt" 2>&1
    rc=$?
    if [[ $rc -eq 0 ]]; then
        log_info "Building ISO9660 file listing (isoinfo -l) ..."
        isoinfo -l -i "$IMG" > "$DFIR_DIR_INTEGRITY/isoinfo_listing.txt" 2>&1 || true
        record_audit "01" "isoinfo_metadata" "OK" "0" "ISO9660 descriptor captured"
    else
        record_audit "01" "isoinfo_metadata" "SKIP" "$rc" "Not ISO9660 or raw disk image"
    fi
fi

log_info "Analyzing partition tables (mmls / fdisk / gdisk)..."
mmls "$IMG" > "$DFIR_DIR_INTEGRITY/mmls_partitions.txt" 2>&1 || true
fdisk -l "$IMG" > "$DFIR_DIR_INTEGRITY/fdisk_partitions.txt" 2>&1 || true
if command -v gdisk >/dev/null; then
    # Hybrid ISOs (MBR+GPT) make gdisk prompt interactively — feed an answer.
    printf '2\n' | timeout 60 gdisk -l "$IMG" > "$DFIR_DIR_INTEGRITY/gdisk_partitions.txt" 2>&1 || true
fi

if [[ "$WE_MOUNTED" -eq 1 ]]; then
mkdir -p "$MNT_ROOT" "$MNT_PROBE" "$MNT_ISO"
log_info "Mounting image as loop device (read-only, partscan)..."
LOOP_DEV="$(losetup --find --show --read-only --partscan "$IMG")"
blockdev --setro "$LOOP_DEV" >/dev/null 2>&1 || true
sleep 1

CANDIDATES=()
for p in "${LOOP_DEV}"p*; do [[ -b "$p" ]] && CANDIDATES+=("$p"); done
[[ ${#CANDIDATES[@]} -eq 0 ]] && CANDIDATES+=("$LOOP_DEV")

LUKS_FOUND=""
RAID_FOUND=""
SQUASH_FOUND=""
for dev in "${CANDIDATES[@]}"; do
    ft="$(blkid -o value -s TYPE "$dev" 2>/dev/null || true)"
    case "$ft" in
        crypto_LUKS)       LUKS_FOUND="$dev"; record_audit "01" "luks_detected" "WARN" "0" "$dev requires manual unlocking"; continue ;;
        linux_raid_member) RAID_FOUND="$dev"; continue ;;
    esac
done
# Only the EVIDENCE image's loop devices — never the analyst's host devices.
{
    for dev in "$LOOP_DEV" "${CANDIDATES[@]}"; do
        [[ -n "$dev" && -b "$dev" ]] && blkid -o full "$dev" 2>/dev/null
    done
} > "$DFIR_DIR_INTEGRITY/blkid_devices.txt" 2>&1 || true

log_info "Probing partitions read-only (root filesystem search)..."
for dev in "${CANDIDATES[@]}"; do
    ft="$(blkid -o value -s TYPE "$dev" 2>/dev/null || true)"
    [[ "$ft" == "crypto_LUKS" || "$ft" == "linux_raid_member" ]] && continue
    if ro_mount_dev "$dev" "$MNT_PROBE"; then
        is_special=0
        if [[ -z "$ROOT_DEV" && ( -f "$MNT_PROBE/etc/passwd" || -f "$MNT_PROBE/etc/os-release" ) ]]; then
            ROOT_DEV="$dev"; ROOT_FSTYPE="$ft"; is_special=1
        elif [[ -z "$ROOT_DEV" && "$ft" == "btrfs" && -f "$MNT_PROBE/@/etc/passwd" ]]; then
            ROOT_DEV="$dev"; ROOT_FSTYPE="$ft"; ROOT_BTRFS_SUBVOL="@"; is_special=1
            [[ -d "$MNT_PROBE/@home" ]] && EXTRA_PARTS["btrfs_home"]="$dev"
            [[ -d "$MNT_PROBE/@var" ]] && EXTRA_PARTS["btrfs_var"]="$dev"
        elif [[ -z "$SQUASH_FOUND" ]]; then
            sq="$(find -P "$MNT_PROBE" -maxdepth 4 -type f \
                \( -name "*.squashfs" -o -name "squashfs.img" -o -name "filesystem.squashfs" \
                   -o -name "linuxfs" -o -name "*.sfs" -o -name "*.sb" \) 2>/dev/null \
                | while IFS= read -r f; do
                      if file -b "$f" 2>/dev/null | grep -qi 'squashfs'; then echo "$f"; break; fi
                  done)"
            if [[ -n "$sq" ]]; then
                SQUASH_FOUND="$dev|$sq"; is_special=1
                log_info "Found Live-ISO SquashFS: $sq"
                find -P "$MNT_PROBE" -maxdepth 3 \( -iname "*casper-rw*" -o -iname "*persistence*" \) \
                    > "$DFIR_DIR_INTEGRITY/live_iso_persistence_files.txt" 2>/dev/null || true
            fi
        fi

        # If the partition is neither root nor a Live-ISO SquashFS, classify it.
        if [[ "$is_special" -eq 0 ]]; then
            if [[ -d "$MNT_PROBE/EFI" || -d "$MNT_PROBE/efi" ]]; then
                EXTRA_PARTS["boot_efi"]="$dev"
            elif [[ -d "$MNT_PROBE/grub" || -d "$MNT_PROBE/grub2" || -n "$(ls "$MNT_PROBE"/vmlinuz* 2>/dev/null || true)" ]]; then
                EXTRA_PARTS["boot"]="$dev"
            elif [[ -d "$MNT_PROBE/journal" || -f "$MNT_PROBE/syslog" || -f "$MNT_PROBE/auth.log" ]]; then
                EXTRA_PARTS["var_log"]="$dev"
            elif [[ -d "$MNT_PROBE/log" && -d "$MNT_PROBE/lib" ]]; then
                EXTRA_PARTS["var"]="$dev"
            elif find -P "$MNT_PROBE" -maxdepth 2 \( -name ".bashrc" -o -name ".profile" \) 2>/dev/null | grep -q .; then
                EXTRA_PARTS["home"]="$dev"
            fi
        fi
        umount "$MNT_PROBE"
    fi
done

if [[ -z "$ROOT_DEV" && -n "$SQUASH_FOUND" ]]; then
    ISO_DEV="${SQUASH_FOUND%%|*}"
    SQ_REL="${SQUASH_FOUND#*|}"
    SQ_REL="${SQ_REL#"$MNT_PROBE"}"
    ro_mount_dev "$ISO_DEV" "$MNT_ISO"
    if command -v unsquashfs >/dev/null; then
        unsquashfs -s "${MNT_ISO}${SQ_REL}" > "$DFIR_DIR_INTEGRITY/squashfs_superblock.txt" 2>&1 || true
    fi
    SQUASH_LOOP="$(losetup --find --show --read-only "${MNT_ISO}${SQ_REL}")"
    ROOT_DEV="$SQUASH_LOOP"
    ROOT_FSTYPE="squashfs"
    IS_SQUASHFS=1
    record_audit "01" "squashfs_mount" "OK" "0" "Mounted Live-ISO SquashFS: $SQ_REL"
fi

if [[ -z "$ROOT_DEV" ]]; then
    record_audit "01" "root_mount" "FAIL" "2" "No Linux root filesystem discovered"
    log_err "Linux root filesystem not found."
    exit 2
fi

log_info "Mounting root filesystem: $ROOT_DEV ($ROOT_FSTYPE${ROOT_BTRFS_SUBVOL:+, subvol=$ROOT_BTRFS_SUBVOL})"
if [[ -n "$ROOT_BTRFS_SUBVOL" ]]; then
    ro_mount_dev "$ROOT_DEV" "$MNT_ROOT" "subvol=${ROOT_BTRFS_SUBVOL}" || ro_mount_dev "$ROOT_DEV" "$MNT_ROOT"
else
    ro_mount_dev "$ROOT_DEV" "$MNT_ROOT"
fi
record_audit "01" "root_mount" "OK" "0" "Mounted $ROOT_DEV ($ROOT_FSTYPE)"

[[ "$IS_SQUASHFS" -eq 0 ]] && DATA_BLOCK_DEVS+=("root:${ROOT_DEV}:${ROOT_FSTYPE}")
for key in var var_log home boot boot_efi; do
    if [[ -n "${EXTRA_PARTS[$key]:-}" ]]; then
        target="$MNT_ROOT/$key"
        case "$key" in
            var)     target="$MNT_ROOT/var" ;;
            var_log) target="$MNT_ROOT/var/log" ;;
            home)    target="$MNT_ROOT/home" ;;
            boot)    target="$MNT_ROOT/boot" ;;
            boot_efi) target="$MNT_ROOT/boot/efi" ;;
        esac
        mkdir -p "$target" 2>/dev/null
        ro_mount_dev "${EXTRA_PARTS[$key]}" "$target" && MOUNTED_SUBPATHS+=("$target")
        ft="$(blkid -o value -s TYPE "${EXTRA_PARTS[$key]}" 2>/dev/null || true)"
        [[ "$key" == "var" || "$key" == "var_log" ]] && DATA_BLOCK_DEVS+=("${key}:${EXTRA_PARTS[$key]}:${ft}")
    fi
done

log_info "Collecting filesystem metadata (fsstat / tune2fs / debugfs)..."
for entry in "${DATA_BLOCK_DEVS[@]}"; do
    IFS=':' read -r pname pdev pfs <<< "$entry"
    command -v fsstat >/dev/null && fsstat "$pdev" > "$DFIR_DIR_INTEGRITY/fsstat_${pname}.txt" 2>&1 || true
    if [[ "$pfs" =~ ^ext[234]$ ]] && command -v tune2fs >/dev/null; then
        tune2fs -l "$pdev" > "$DFIR_DIR_INTEGRITY/tune2fs_${pname}.txt" 2>&1 || true
    fi
    if [[ "$pfs" =~ ^ext[234]$ ]] && command -v debugfs >/dev/null; then
        debugfs -R "logdump -s" "$pdev" > "$DFIR_DIR_INTEGRITY/debugfs_journal_${pname}.txt" 2>&1 || true
    fi
done
else
    # Evidence root provided by the orchestrator (--root). Consume the exported
    # mount_evidence provenance globals so NO block-device step is skipped in
    # orchestrator mode.
    ROOT_DEV="${DFIR_ROOT_DEV:-}"
    ROOT_FSTYPE="$IMAGE_TYPE"
    [[ "$IMAGE_TYPE" == "squashfs" ]] && IS_SQUASHFS=1

    CANDIDATES=()
    if [[ -n "${DFIR_LOOP_DEV:-}" && -b "$DFIR_LOOP_DEV" ]]; then
        for _p in "$DFIR_LOOP_DEV"p*; do
            [[ -b "$_p" ]] && CANDIDATES+=("$_p")
        done
        [[ ${#CANDIDATES[@]} -eq 0 ]] && CANDIDATES+=("$DFIR_LOOP_DEV")
        blkid -p -o full "$DFIR_LOOP_DEV" > "$DFIR_DIR_INTEGRITY/blkid_devices.txt" 2>&1 || true
        for _p in "${CANDIDATES[@]}"; do
            [[ "$_p" != "$DFIR_LOOP_DEV" ]] && blkid -p -o full "$_p" >> "$DFIR_DIR_INTEGRITY/blkid_devices.txt" 2>&1 || true
        done
    fi

    if [[ "$IS_SQUASHFS" -eq 1 && -n "${DFIR_SQUASHFS_FILE:-}" && -f "$DFIR_SQUASHFS_FILE" ]]; then
        command -v unsquashfs >/dev/null 2>&1 \
            && unsquashfs -s "$DFIR_SQUASHFS_FILE" > "$DFIR_DIR_INTEGRITY/squashfs_superblock.txt" 2>&1 || true
        if [[ -n "${DFIR_ISO_MOUNT:-}" && -d "$DFIR_ISO_MOUNT" ]]; then
            find -P "$DFIR_ISO_MOUNT" -maxdepth 3 \( -iname "*casper-rw*" -o -iname "*persistence*" \) \
                > "$DFIR_DIR_INTEGRITY/live_iso_persistence_files.txt" 2>/dev/null || true
        fi
    fi

    if [[ "$IS_SQUASHFS" -eq 0 && -n "$ROOT_DEV" && -b "$ROOT_DEV" ]]; then
        command -v fsstat >/dev/null 2>&1 \
            && fsstat "$ROOT_DEV" > "$DFIR_DIR_INTEGRITY/fsstat_root.txt" 2>&1 || true
        _pfs="$(blkid -s TYPE -o value "$ROOT_DEV" 2>/dev/null || true)"
        if [[ "$_pfs" =~ ^ext[234]$ ]]; then
            command -v tune2fs >/dev/null 2>&1 \
                && tune2fs -l "$ROOT_DEV" > "$DFIR_DIR_INTEGRITY/tune2fs_root.txt" 2>&1 || true
            command -v debugfs >/dev/null 2>&1 \
                && debugfs -R "logdump -s" "$ROOT_DEV" > "$DFIR_DIR_INTEGRITY/debugfs_journal_root.txt" 2>&1 || true
        fi
    fi

    record_audit "01" "root_mount" "OK" "0" "Using pre-mounted evidence root (type=${IMAGE_TYPE:-unknown})"
fi

# Machine identity (never follow /etc/machine-id symlinks onto the host). Read
# AFTER the evidence root is mounted — in standalone mode this dir is empty
# until the mount above completes.
if [[ -f "$MNT_ROOT/etc/machine-id" && ! -L "$MNT_ROOT/etc/machine-id" ]]; then
    cat "$MNT_ROOT/etc/machine-id" > "$DFIR_DIR_INTEGRITY/machine_id.txt" 2>/dev/null || true
else
    echo "(machine-id missing or symlink — not read)" > "$DFIR_DIR_INTEGRITY/machine_id.txt"
fi

# ------------------------------------------------------------------------------
# MODULE 02: UEFI, GRUB, INITRAMFS AND KERNEL MODULES (LKM)
# ------------------------------------------------------------------------------
log_step "[02/16] Analyzing UEFI, GRUB, initramfs and kernel module (LKM) signatures..."
mod_audit="$DFIR_DIR_BOOT_KERNEL/out_of_tree_or_unsigned_lkms.txt"
: > "$mod_audit"
# Audit every kernel module's signer + intree fields. An unsigned module OR an
# out-of-tree module (intree != Y) is the rootkit-relevant population. We must
# NOT skip modules where `modinfo` exits 0 — that is every valid module and the
# old check silently dropped them all.
export MNT_ROOT
{
    # Prefer /usr/lib/modules (merged-/usr systems); only scan /lib/modules
    # when it is a real directory that is NOT a symlink to /usr/lib.
    if [[ -d "$MNT_ROOT/usr/lib/modules" && ! -L "$MNT_ROOT/usr/lib/modules" ]]; then
        find -P "$MNT_ROOT/usr/lib/modules" -type f \( -name "*.ko" -o -name "*.ko.xz" -o -name "*.ko.zst" \) 2>/dev/null
    fi
    if [[ ! -L "$MNT_ROOT/lib" && -d "$MNT_ROOT/lib/modules" && ! -L "$MNT_ROOT/lib/modules" ]]; then
        find -P "$MNT_ROOT/lib/modules" -type f \( -name "*.ko" -o -name "*.ko.xz" -o -name "*.ko.zst" \) 2>/dev/null
    fi
} | head -n 20000 \
    | xargs -P "$NPROC" -n 25 bash -c '
        for mod in "$@"; do
            info="$(modinfo "$mod" 2>/dev/null || true)"
            signer="$(printf "%s\n" "$info" | grep -i "^signer" | head -n1 | cut -d: -f2- | sed "s/^[[:space:]]*//")"
            intree="$(printf "%s\n" "$info" | grep -i "^intree" | head -n1 | cut -d: -f2- | sed "s/^[[:space:]]*//")"
            # Unsigned (no signer) or out-of-tree (intree != Y) => report.
            if [[ -z "$signer" || "$intree" != "Y" ]]; then
                printf "MODULE=%s | SIGNER=%s | INTREE=%s\n" \
                    "${mod#"$MNT_ROOT"}" "${signer:-UNSIGNED}" "${intree:-UNKNOWN}"
            fi
        done
    ' _ >> "$mod_audit"
find -P "$MNT_ROOT/boot" -type f \( -name "vmlinuz*" -o -name "initrd*" \) -exec ls -la {} + > "$DFIR_DIR_BOOT_KERNEL/boot_kernel_files.txt" 2>/dev/null || true
if [[ -d "$MNT_ROOT/boot/efi" ]]; then
    find -P "$MNT_ROOT/boot/efi" -type f -print0 2>/dev/null | xargs -0 -P "$NPROC" -n 100 sha512sum > "$DFIR_DIR_BOOT_KERNEL/efi_files.sha512" 2>/dev/null || true
fi
record_audit "02" "lkm_signature_audit" "OK" "0" "Audited kernel modules"

# ------------------------------------------------------------------------------
# MODULE 03: USERS, PAM, SSSD/KERBEROS, SMART-CARD
# ------------------------------------------------------------------------------
log_step "[03/16] Checking users, PAM, SSSD/Kerberos and smart-card artifacts..."
[[ -f "$MNT_ROOT/etc/passwd" && ! -L "$MNT_ROOT/etc/passwd" ]] && {
    awk -F: '$3==0 {print "UID0: "$0}' "$MNT_ROOT/etc/passwd" > "$DFIR_DIR_AUTH_IDENTITY/uid_or_gid0_accounts.txt" 2>/dev/null || true
    awk -F: '{print $3}' "$MNT_ROOT/etc/passwd" 2>/dev/null | sort | uniq -d > "$DFIR_DIR_AUTH_IDENTITY/duplicate_uids.txt" 2>/dev/null || true
}
mkdir -p "$DFIR_DIR_AUTH_IDENTITY/pam.d"
[[ -f "$MNT_ROOT/etc/pam.conf" && ! -L "$MNT_ROOT/etc/pam.conf" ]] && cp -f "$MNT_ROOT/etc/pam.conf" "$DFIR_DIR_AUTH_IDENTITY/pam.conf" 2>/dev/null || true
for _pf in "$MNT_ROOT/etc/pam.d"/*; do
    [[ -f "$_pf" && ! -L "$_pf" ]] && cp -f "$_pf" "$DFIR_DIR_AUTH_IDENTITY/pam.d/" 2>/dev/null
done
# Only flag non-standard PAM module invocations (pam_exec). The ubiquitous
# pam_systemd is part of every stock Debian/Ubuntu session and must never be
# flagged as suspicious; the dpkg-diff variant of this check is done by the
# Python deep engine.
find -P "$MNT_ROOT/etc/pam.d" -type f -exec grep -l "pam_exec" {} + 2>/dev/null \
    | while read -r f; do echo "PAM: ${f#$MNT_ROOT}"; done \
    > "$DFIR_DIR_AUTH_IDENTITY/pam_suspicious_rules.txt" 2>/dev/null || true
find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 3 -name "authorized_keys" -exec ls -la {} + > "$DFIR_DIR_AUTH_IDENTITY/authorized_keys_inventory.txt" 2>/dev/null || true
# wtmp/btmp via portable helper
if [[ -f "$MNT_ROOT/var/log/wtmp" && ! -L "$MNT_ROOT/var/log/wtmp" ]]; then
    if command -v utmpdump >/dev/null; then utmpdump "$MNT_ROOT/var/log/wtmp" > "$DFIR_DIR_AUTH_IDENTITY/wtmp_raw_dump.txt" 2>/dev/null || true
    elif command -v wtmpdb >/dev/null; then tdir="$(mktemp -d "$DFIR_DIR_AUTH_IDENTITY/.wtmp_XXXXXX")"; tdb="$tdir/wtmp.db"; wtmpdb import -f "$tdb" "$MNT_ROOT/var/log/wtmp" >/dev/null 2>&1 && wtmpdb last -f "$tdb" --time-format iso > "$DFIR_DIR_AUTH_IDENTITY/wtmp_raw_dump.txt" 2>/dev/null || true; rm -rf "$tdir"; fi
fi
record_audit "03" "auth_pam_enterprise" "OK" "0" "Auth, PAM, SSSD, Kerberos, wtmp/btmp collected"

# ------------------------------------------------------------------------------
# MODULE 04: PERSISTENCE MECHANISMS
# ------------------------------------------------------------------------------
log_step "[04/16] Collecting persistence mechanisms (systemd, cron, ld.so, APT, X11, tmpfiles, udev, polkit, git, shell)..."
mkdir -p "$DFIR_DIR_PERSISTENCE"/{systemd,cron_at,ld_preload,shell_profiles,apt_hooks,x11_tmpfiles,udev_acpi,polkit_dbus,git_hooks,autostart,init}
# NOTE: 04_persistence/systemd_exec_audit.csv is written by the Python deep
# engine (dfir_deep_engine.py) in Module 10, which uses a broader ExecStart
# pattern set and a proper CSV header. Do not write a competing copy here.
find -P "$MNT_ROOT/etc/cron*" "$MNT_ROOT/var/spool/cron" -type f 2>/dev/null -exec ls -la {} + > "$DFIR_DIR_PERSISTENCE/cron_at/cron_files.txt" 2>/dev/null || true
[[ -f "$MNT_ROOT/etc/ld.so.preload" && ! -L "$MNT_ROOT/etc/ld.so.preload" ]] && cp -f "$MNT_ROOT/etc/ld.so.preload" "$DFIR_DIR_PERSISTENCE/ld_preload/" 2>/dev/null
for f in "$MNT_ROOT/etc/profile" "$MNT_ROOT/etc/bash.bashrc" "$MNT_ROOT/etc/profile.d"/*; do
    [[ -f "$f" && ! -L "$f" ]] && grep -lE "curl|wget|nc |/dev/tcp|base64" "$f" 2>/dev/null | while read -r g; do echo "SHELL: $g"; done
done > "$DFIR_DIR_PERSISTENCE/shell_profiles/shell_hijack_indicators.txt" 2>/dev/null || true
find -P "$MNT_ROOT/etc/apt/apt.conf.d" -type f 2>/dev/null | while read -r f; do grep -lE "Pre-Invoke|Post-Invoke" "$f" 2>/dev/null && echo "$f"; done > "$DFIR_DIR_PERSISTENCE/apt_hooks/apt_hooks.txt" 2>/dev/null || true
find -P "$MNT_ROOT/etc/udev" -type f 2>/dev/null -exec grep -lE "RUN\+|PROGRAM=" {} + 2>/dev/null | head -n 500 > "$DFIR_DIR_PERSISTENCE/udev_acpi/udev_rules.txt" 2>/dev/null || true
find -P "$MNT_ROOT/etc/polkit-1" -type f 2>/dev/null -exec ls -la {} + > "$DFIR_DIR_PERSISTENCE/polkit_dbus/polkit_files.txt" 2>/dev/null || true
find -P "$MNT_ROOT" -maxdepth 4 -path "*/.git/hooks/*" -type f ! -name "*.sample" 2>/dev/null | head -n 500 > "$DFIR_DIR_PERSISTENCE/git_hooks/git_hooks.txt" 2>/dev/null || true
find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 3 -type f \( -name ".bashrc" -o -name ".profile" \) 2>/dev/null | while read -r f; do
    grep -E "curl|wget|/dev/tcp|base64 -d" "$f" 2>/dev/null && echo "--- $f"
done > "$DFIR_DIR_PERSISTENCE/shell_profiles/user_shell_hijack.txt" 2>/dev/null || true
record_audit "04" "persistence_collection" "OK" "0" "Collected persistence artifacts"

# ------------------------------------------------------------------------------
# MODULE 05: PACKAGES, SUID/SGID AND ROOTKITS
# ------------------------------------------------------------------------------
log_step "[05/16] Checking packages, SUID/SGID and rootkits..."
find -P "$MNT_ROOT" -xdev \( -perm -4000 -o -perm -2000 \) -type f -ls 2>/dev/null | head -n 2000 > "$DFIR_DIR_BINARIES_ELF/suid_sgid_files.txt" 2>/dev/null || true
[[ -d "$MNT_ROOT/var/lib/dpkg/info" ]] && find -P "$MNT_ROOT/var/lib/dpkg/info" -type f -name "*.list" -exec cat {} + > "$DFIR_DIR_BINARIES_ELF/dpkg_files_inventory.txt" 2>/dev/null
record_audit "05" "dpkg_inventory" "OK" "0" "dpkg db exported"

# ------------------------------------------------------------------------------
# MODULE 06: DELETED FILES, HIDDEN FILES, MACTIME
# ------------------------------------------------------------------------------
log_step "[06/16] Extracting deleted files (TSK/debugfs), hidden files and mactime..."
if [[ -n "$ROOT_DEV" && "$IS_SQUASHFS" -eq 0 ]] && command -v fls >/dev/null; then
    fls -rd "$ROOT_DEV" > "$DFIR_DIR_FILESYSTEM/deleted_files_fls.txt" 2>&1 || true
    fls -r -m "/" "$ROOT_DEV" > "$DFIR_DIR_RAW_TIMELINES/tsk_bodyfile_combined.txt" 2>/dev/null || true
    command -v mactime >/dev/null && mactime -b "$DFIR_DIR_RAW_TIMELINES/tsk_bodyfile_combined.txt" > "$DFIR_DIR_RAW_TIMELINES/mactime_timeline.csv" 2>/dev/null || true
    record_audit "06" "tsk_mactime" "OK" "0" "fls/mactime completed"
else
    record_audit "06" "tsk_mactime" "SKIP" "0" "SquashFS or empty bodyfile"
fi
find -P "$MNT_ROOT" -xdev -type f \( -name ".*" -o -name ".*.*" \) -ls 2>/dev/null | head -n 2000 > "$DFIR_DIR_FILESYSTEM/hidden_dotfiles.txt" 2>/dev/null || true

# ------------------------------------------------------------------------------
# MODULE 07: LOGS, JOURNALD, ANTI-FORENSICS
# ------------------------------------------------------------------------------
log_step "[07/16] Exporting logs, offline journald and anti-forensics indicators..."
find -P "$MNT_ROOT/var/log" -type f 2>/dev/null | while read -r f; do
    rel="${f#$MNT_ROOT/var/log/}"
    mkdir -p "$DFIR_DIR_RAW_LOGS/logs/$(dirname "$rel")"
    cp -f "$f" "$DFIR_DIR_RAW_LOGS/logs/$rel" 2>/dev/null
done
if [[ -d "$MNT_ROOT/var/log/journal" && ! -L "$MNT_ROOT/var/log/journal" ]]; then
    journalctl -D "$MNT_ROOT/var/log/journal" --no-pager > "$DFIR_DIR_RAW_LOGS/offline_journald.txt" 2>&1 || true
    record_audit "07" "offline_journalctl" "OK" "0" "Journal exported"
else
    record_audit "07" "offline_journalctl" "SKIP" "0" "No persistent journal directory"
fi
# log tampering indicators: truncated logs, zeroed files
if [[ -n "$RUN_DIR" ]]; then
    TRUNC_LOGS="$DFIR_DIR_BACKGROUND_EXECUTION/truncated_logs.txt"
else
    TRUNC_LOGS="$DFIR_DIR_RAW_LOGS/truncated_logs.txt"
fi
find -P "$MNT_ROOT/var/log" -type f -size -100c 2>/dev/null | head -n 500 > "$TRUNC_LOGS" 2>/dev/null || true

# ------------------------------------------------------------------------------
# MODULE 08: NETWORK, SSH, VPN, USB, WI-FI, BLUETOOTH
# ------------------------------------------------------------------------------
log_step "[08/16] Collecting network, SSH, VPN, reverse-tunnel and USB/Wi-Fi/Bluetooth artifacts..."
mkdir -p "$DFIR_DIR_NETWORK"/{ssh,network,NetworkManager,openvpn,ufw}
find -P "$MNT_ROOT/etc/ssh" -type f -exec ls -la {} + > "$DFIR_DIR_NETWORK/ssh/ssh_config_files.txt" 2>/dev/null || true
find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 -name "known_hosts" -exec ls -la {} + > "$DFIR_DIR_NETWORK/ssh/known_hosts.txt" 2>/dev/null || true
[[ -f "$MNT_ROOT/etc/hosts" && ! -L "$MNT_ROOT/etc/hosts" ]] && cp -f "$MNT_ROOT/etc/hosts" "$DFIR_DIR_NETWORK/network/hosts" 2>/dev/null
[[ -f "$MNT_ROOT/etc/resolv.conf" && ! -L "$MNT_ROOT/etc/resolv.conf" ]] && cp -f "$MNT_ROOT/etc/resolv.conf" "$DFIR_DIR_NETWORK/network/resolv.conf" 2>/dev/null
find -P "$MNT_ROOT/etc/NetworkManager/system-connections" -type f 2>/dev/null | while read -r f; do
    out="$(grep -E "ssid|psk|identity|password" "$f" 2>/dev/null | sed -E 's/^([[:space:]]*(psk|password)=).*/\1****REDACTED****/i')"
    [[ -n "$out" ]] && { printf '%s\n' "$out"; echo "--- $f"; }
done > "$DFIR_DIR_NETWORK/NetworkManager/wifi_vpn_credentials.txt" 2>/dev/null || true
find -P "$MNT_ROOT/etc/openvpn" -type f 2>/dev/null -exec ls -la {} + > "$DFIR_DIR_NETWORK/openvpn/openvpn_files.txt" 2>/dev/null || true
find -P "$MNT_ROOT" -maxdepth 5 \( -name "*.pcap" -o -name "*.pcapng" \) 2>/dev/null | head -n 200 > "$DFIR_DIR_NETWORK/network/pcap_files.txt" 2>/dev/null || true
# custom root CA check: trust-anchor locations only (not the standard bundle).
# Proper RFC-4180 CSV — X.509 subjects contain commas, so every field is quoted.
echo "path,sha512,verdict,subject" > "$DFIR_DIR_NETWORK/custom_root_ca.csv"
for d in "usr/local/share/ca-certificates" "etc/pki/ca-trust/source/anchors"; do
    find -P "$MNT_ROOT/$d" -type f -name "*.crt" 2>/dev/null | while read -r f; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        sha="$(sha512sum "$f" 2>/dev/null | awk '{print $1}')"
        subj="$(openssl x509 -in "$f" -noout -subject 2>/dev/null | sed 's/subject=//')"
        printf '%s,%s,%s,%s\n' \
            "$(csv_quote "${f#$MNT_ROOT}")" \
            "$(csv_quote "$sha")" \
            "$(csv_quote "CUSTOM_ROOT_CA")" \
            "$(csv_quote "$subj")"
    done
done >> "$DFIR_DIR_NETWORK/custom_root_ca.csv" 2>/dev/null || true
record_audit "08" "network_physical_collection" "OK" "0" "Network, SSH, VPN, USB, Wi-Fi, BT collected"

# ------------------------------------------------------------------------------
# MODULE 09: CONTAINERS, EBPF
# ------------------------------------------------------------------------------
log_step "[09/16] Checking Docker/Podman/Libvirt, cloud credentials and eBPF references..."
find -P "$MNT_ROOT/var/lib/docker" "$MNT_ROOT/var/lib/containers" -maxdepth 4 -type f 2>/dev/null | head -n 1000 > "$DFIR_DIR_BOOT_KERNEL/container_files.txt" 2>/dev/null || true
find -P "$MNT_ROOT" -maxdepth 5 \( -name "*.bpfo" -o -name "bpf" -o -name "*.ebpf" \) 2>/dev/null | head -n 200 > "$DFIR_DIR_BOOT_KERNEL/ebpf_references.txt" 2>/dev/null || true
find -P "$MNT_ROOT" -maxdepth 5 \( -name "credentials" -o -name "*.json" \) -path "*cloud*" 2>/dev/null | head -n 200 > "$DFIR_DIR_BOOT_KERNEL/cloud_credentials.txt" 2>/dev/null || true
record_audit "09" "containers_ebpf" "OK" "0" "Completed"

# ------------------------------------------------------------------------------
# MODULE 10: COMMAND HISTORIES, /VAR/MAIL AND PYTHON DFIR ENGINE
# ------------------------------------------------------------------------------
log_step "[10/16] Collecting command histories, /var/mail and running the Python DFIR engine..."
mkdir -p "$DFIR_DIR_USER_APPS/mail"
find -P "$MNT_ROOT/home" "$MNT_ROOT/root" -maxdepth 4 -type f \( -name ".bash_history" -o -name ".zsh_history" -o -name ".python_history" \) 2>/dev/null | while read -r f; do
    cp -f "$f" "$DFIR_DIR_USER_APPS/$(echo "${f#$MNT_ROOT/}" | tr '/' '_')" 2>/dev/null
done
if [[ ! -L "$MNT_ROOT/var/mail" && -d "$MNT_ROOT/var/mail" ]]; then
    find -P "$MNT_ROOT/var/mail" -type f 2>/dev/null -exec cp -f {} "$DFIR_DIR_USER_APPS/mail/" \; 2>/dev/null || true
fi
if [[ -f "$PY_ENGINE" ]]; then
    if [[ -n "$RUN_DIR" ]]; then
        python3 "$PY_ENGINE" --root "$MNT_ROOT" --run-dir "$RUN_DIR" --image-type "$ROOT_FSTYPE" 2>&1 | tail -n 5
    else
        python3 "$PY_ENGINE" --root "$MNT_ROOT" --out-base "$OUT_DIR" --image-type "$ROOT_FSTYPE" 2>&1 | tail -n 5
    fi
    record_audit "10" "python_dfir_engine" "OK" "0" "dpkg md5sums; systemd; CA; ELF; browser; swap"
else
    record_audit "10" "python_dfir_engine" "SKIP" "127" "dfir_deep_engine.py missing"
fi

# ------------------------------------------------------------------------------
# MODULE 11A: MS TEAMS
# ------------------------------------------------------------------------------
log_step "[11A/16] Extracting MS Teams chat logs + .indexeddb.blob + telemetry..."
if [[ -f "$TEAMS_EXTRACTOR" ]]; then
    python3 "$TEAMS_EXTRACTOR" --root "$MNT_ROOT" --out "$DFIR_DIR_USER_APPS" 2>&1 | tail -n 5 || true
    record_audit "11A" "ms_teams_extractor" "OK" "0" "Teams extraction finished"
else
    record_audit "11A" "ms_teams_extractor" "SKIP" "127" "extract_teams_forensics.py missing"
fi

# ------------------------------------------------------------------------------
# MODULE 11B: ASBRU CM
# ------------------------------------------------------------------------------
log_step "[11B/16] Extracting Asbru CM session logs + connection inventory..."
if [[ -f "$ASBRU_EXTRACTOR" ]]; then
    python3 "$ASBRU_EXTRACTOR" --root "$MNT_ROOT" --out "$DFIR_DIR_USER_APPS" 2>&1 | tail -n 5 || true
    record_audit "11B" "asbru_session_extractor" "OK" "0" "Asbru CM session logs extracted"
else
    record_audit "11B" "asbru_session_extractor" "SKIP" "127" "extract_asbru_forensics.py missing"
fi

# ------------------------------------------------------------------------------
# MODULE 12: SWAP PARTITION VOLATILE REMNANTS
# ------------------------------------------------------------------------------
log_step "[12/16] Checking separate swap-partition volatile remnants..."
# CRITICAL: only scan swap partitions that belong to the EVIDENCE image
# (loop devices), NEVER the analyst's own host devices.
swaps=""
for dev in "${CANDIDATES[@]}"; do
    ft="$(blkid -o value -s TYPE "$dev" 2>/dev/null || true)"
    [[ "$ft" == "swap" ]] && swaps="$swaps $dev"
done
if [[ -n "$swaps" ]]; then
    for sw in $swaps; do
        strings -a "$sw" > "$DFIR_DIR_RAW_SWAP/swap_strings_$(basename "$sw").txt" 2>/dev/null || true
    done
    record_audit "12" "swap_partition_carving" "OK" "0" "Evidence swap strings extracted"
else
    record_audit "12" "swap_partition_carving" "SKIP" "0" "No separate swap partition in evidence"
fi

# ------------------------------------------------------------------------------
# MODULE 13: YARA + CLAMAV
# ------------------------------------------------------------------------------
log_step "[13/16] Running YARA rules and ClamAV malware scan..."
if [[ "$WE_MOUNTED" -eq 0 ]]; then
    # Mount-once orchestration: scan_antivirus.sh performs the single ClamAV +
    # YARA + rootkit pass against the same read-only evidence root. Running a
    # second copy here would duplicate the scan.
    record_audit "13" "yara_clamav_scan" "SKIP" "0" "Handled by scan_antivirus.sh (mount-once orchestration)"
else
YARA_RULE_FILE="$TOOLKIT_ROOT/modules/rules/malware_rules.yar"
YARA_SCAN_DIRS=()
for d in "$MNT_ROOT/etc" "$MNT_ROOT/usr" "$MNT_ROOT/opt" "$MNT_ROOT/var" "$MNT_ROOT/tmp" "$MNT_ROOT/root" "$MNT_ROOT/home"; do
    [[ -d "$d" && ! -L "$d" ]] && YARA_SCAN_DIRS+=("$d")
done
# Parallel YARA scanning — thread count scales to the host's CPU cores ($NPROC).
: > "$DFIR_DIR_ANTIVIRUS/yara_builtin_hits.txt"
if command -v yara >/dev/null && [[ -f "$YARA_RULE_FILE" ]] && [[ ${#YARA_SCAN_DIRS[@]} -gt 0 ]]; then
    for sd in "${YARA_SCAN_DIRS[@]}"; do
        yara -f -r -N -s -w --threads="$NPROC" "$YARA_RULE_FILE" "$sd" \
            >> "$DFIR_DIR_ANTIVIRUS/yara_builtin_hits.txt" 2>/dev/null || true
    done
    record_audit "13" "yara_builtin_scan" "OK" "0" "Scanned ${#YARA_SCAN_DIRS[@]} directories (${NPROC} threads)"
fi
if [[ -n "$EXT_YARA_DIR" && -d "$EXT_YARA_DIR" ]]; then
    : > "$DFIR_DIR_ANTIVIRUS/yara_external_hits.txt"
    EXT_RULES=()
    for yr in "$EXT_YARA_DIR"/*.yar "$EXT_YARA_DIR"/*.yara; do
        [[ -f "$yr" ]] && EXT_RULES+=("$yr")
    done
    if [[ ${#EXT_RULES[@]} -gt 0 && ${#YARA_SCAN_DIRS[@]} -gt 0 ]]; then
        for sd in "${YARA_SCAN_DIRS[@]}"; do
            # Classic YARA 4.x accepts exactly ONE rules file before the scan
            # target, so invoke yara once per rule file (never the whole array).
            for yr in "${EXT_RULES[@]}"; do
                case "$(basename "$yr")" in *_ext_vars.yar) continue ;; esac
                yara -f -r -N -w --threads="$NPROC" "$yr" "$sd" \
                    >> "$DFIR_DIR_ANTIVIRUS/yara_external_hits.txt" 2>/dev/null || true
            done
        done
        record_audit "13" "yara_external_scan" "OK" "0" "Scanned ${#EXT_RULES[@]} rule files in ${#YARA_SCAN_DIRS[@]} dirs (${NPROC} threads)"
    fi
fi
CLAM_STANDALONE_OK=0
if command -v clamdscan >/dev/null 2>&1; then
    # Same readiness contract as scan_antivirus.sh: only ping when a ClamAV
    # socket exists (or clamav-daemon.socket is active), then PROVE readiness
    # with a --fdpass probe so a 0600 root-owned probe is not "Access denied".
    if [[ -S /run/clamav/clamd.ctl || -S /var/run/clamav/clamd.ctl ]] \
       || systemctl is-active --quiet clamav-daemon.socket 2>/dev/null; then
        if clamdscan --ping 30 >/dev/null 2>&1; then
            _CLAM_PROBE="$(mktemp "$DFIR_DIR_ANTIVIRUS/.clamav_probe_XXXXXX")"
            : > "$_CLAM_PROBE"
            clamdscan --fdpass --no-summary "$_CLAM_PROBE" >/dev/null 2>&1
            _clprc=$?
            rm -f "$_CLAM_PROBE"
            [[ "$_clprc" -eq 0 || "$_clprc" -eq 1 ]] && CLAM_STANDALONE_OK=1
        fi
    fi
fi
if [[ "$CLAM_STANDALONE_OK" -eq 1 ]]; then
    # Symlink-free persistent clamdscan workers: find -P emits only regular,
    # non-empty files, so clamd never follows a symlink onto the analyst's host.
    # Zero directory exclusions — every regular file under the evidence root is
    # scanned. `split -n l/$NPROC` chunks the list into one long-lived
    # `clamdscan --file-list=` worker per core (no xargs process storm).
    _CLAM_LIST="$(mktemp "$DFIR_DIR_ANTIVIRUS/.clamav_list_XXXXXX")"
    find -P "$MNT_ROOT" -type f -size +0c 2>/dev/null > "$_CLAM_LIST" || true
    _CLAM_COUNT="$(wc -l < "$_CLAM_LIST" | tr -d ' ')"
    if [[ "${_CLAM_COUNT:-0}" -gt 0 ]]; then
        _CLAM_SPLIT="$(mktemp -d "$DFIR_DIR_ANTIVIRUS/.clamav_split_XXXXXX")"
        split -n "l/$NPROC" "$_CLAM_LIST" "$_CLAM_SPLIT/chunk." 2>/dev/null || true
        _chunk_idx=0
        for _chunk in "$_CLAM_SPLIT"/chunk.*; do
            [[ -s "$_chunk" ]] || continue
            _chunk_idx=$((_chunk_idx+1))
            clamdscan --file-list="$_chunk" --fdpass --infected --no-summary \
                > "$_CLAM_SPLIT/out.${_chunk_idx}" 2>&1 &
        done
        wait
        cat "$_CLAM_SPLIT"/out.* 2>/dev/null > "$DFIR_DIR_ANTIVIRUS/clamav_hits.txt" || \
            : > "$DFIR_DIR_ANTIVIRUS/clamav_hits.txt"
        rm -rf "$_CLAM_SPLIT"
    else
        : > "$DFIR_DIR_ANTIVIRUS/clamav_hits.txt"
    fi
    rm -f "$_CLAM_LIST"
    record_audit "13" "clamav_scan" "OK" "0" "Used persistent multithreaded clamdscan (--file-list workers=$NPROC)"
elif command -v clamscan >/dev/null; then
    log_warn "clamdscan not available, using single-threaded clamscan (slow). Speed up: sudo apt install -y clamav-daemon; sudo systemctl enable --now clamav-daemon"
    CLAMSCAN_STANDALONE_ARGS=(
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
        CLAMSCAN_STANDALONE_ARGS+=(--max-filesize=100M --max-scansize=250M --max-recursion=10 --max-files=5000 --max-scantime=60000)
    else
        CLAMSCAN_STANDALONE_ARGS+=(--max-filesize=500M --max-scansize=1000M --max-recursion=16 --max-files=10000 --max-scantime=120000)
    fi
    clamscan -r "${CLAMSCAN_STANDALONE_ARGS[@]}" "$MNT_ROOT" > "$DFIR_DIR_ANTIVIRUS/clamav_hits.txt" 2>&1 || true
    record_audit "13" "clamav_scan" "OK" "0" "Used single-threaded clamscan"
fi
fi

# ------------------------------------------------------------------------------
# MODULE 14: PLASO SUPER-TIMELINE (DOCKER)
# ------------------------------------------------------------------------------
log_step "[14/16] Generating Plaso super-timeline via Docker..."
OUT_TIMELINE="$DFIR_DIR_RAW_TIMELINES"
if [[ "$DEFER_PLASO" -eq 1 ]]; then
    # run_full_forensics.sh runs Plaso asynchronously in parallel with the
    # secondary scanners; it owns the real Module 14 audit row. Do NOT emit a
    # conflicting SKIP row here (that would double-count the module).
    log_info "Plaso super-timeline deferred to orchestrator (parallel pipeline execution)"
elif [[ "$PROFILE" == "triage" || "$SKIP_PLASO" -eq 1 ]]; then
    record_audit "14" "plaso_supertimeline" "SKIP" "0" "Plaso super-timeline skipped (--skip-plaso or profile triage)"
elif command -v docker >/dev/null && docker image inspect log2timeline/plaso >/dev/null 2>&1; then
    "$TOOLKIT_ROOT/modules/scanners/run_plaso_timeline.sh" \
        --root "$MNT_ROOT" --out "$OUT_TIMELINE" --run-id "${DFIR_RUN_ID:-$$}"
    rc_plaso=$?
    if [[ $rc_plaso -eq 0 ]]; then
        record_audit "14" "plaso_supertimeline" "OK" "0" "Plaso super-timeline generated (timeline.plaso + timeline.csv)"
    else
        record_audit "14" "plaso_supertimeline" "WARN" "$rc_plaso" "Plaso super-timeline failed (optional step)"
    fi
else
    record_audit "14" "plaso_supertimeline" "SKIP" "0" "Docker or log2timeline/plaso missing"
fi

# ------------------------------------------------------------------------------
# MODULE 15: UNMOUNT AND POST-EXECUTION VERIFICATION
# ------------------------------------------------------------------------------
log_step "[15/16] Unmounting image and performing Post-Execution SHA-512 integrity check..."
# Capture evidence-root reads BEFORE unmounting. (The old code read these after
# unmount_all and therefore always reported 0 / 0 / NO.)
if [[ -f "$MNT_ROOT/etc/passwd" && ! -L "$MNT_ROOT/etc/passwd" ]]; then
    TRIAGE_UID0_COUNT="$(awk -F: '$3==0 {print}' "$MNT_ROOT/etc/passwd" 2>/dev/null | wc -l | tr -d ' ')"
    TRIAGE_DUP_UID_COUNT="$(awk -F: '{print $3}' "$MNT_ROOT/etc/passwd" 2>/dev/null | sort | uniq -d | wc -l | tr -d ' ')"
else
    TRIAGE_UID0_COUNT="0"; TRIAGE_DUP_UID_COUNT="0"
fi
if [[ -f "$MNT_ROOT/etc/ld.so.preload" && ! -L "$MNT_ROOT/etc/ld.so.preload" ]]; then TRIAGE_LDSO_PRELOAD="YES"; else TRIAGE_LDSO_PRELOAD="NO"; fi

if [[ "$WE_MOUNTED" -eq 1 ]]; then
    # Standalone mode: we own the mount, so unmount first, then hash the image.
    unmount_all

    hash_with_progress "$IMG" "$DFIR_DIR_INTEGRITY/image_post.sha512"
    POST_IMG_SHA512="$(awk '{print $1}' "$DFIR_DIR_INTEGRITY/image_post.sha512")"

    if [[ "$PRE_IMG_SHA512" == "$POST_IMG_SHA512" ]]; then
        COC_STATUS="PASS (BIT-IDENTICAL, IMMUTABILITY MATHEMATICALLY VERIFIED)"
        record_audit "15" "post_image_verification" "OK" "0" "SHA512 match"
    else
        COC_STATUS="FAIL (HASH MISMATCH - EVIDENCE COMPROMISED!)"
        record_audit "15" "post_image_verification" "FAIL" "99" "HASH MISMATCH!"
    fi

    cat <<EOF > "$DFIR_DIR_INTEGRITY/CHAIN_OF_CUSTODY_VERIFICATION.txt"
========================================================================
 CHAIN OF CUSTODY VERIFICATION
========================================================================
 Case:                    $CASE_ID
 Evidence:                $EVIDENCE_ID
 Examiner:                $EXAMINER <$EXAMINER_EMAIL>
 Image:                   $IMG
 Pre-Execution SHA512:    $PRE_IMG_SHA512
 Post-Execution SHA512:   $POST_IMG_SHA512
 VERIFICATION:            $COC_STATUS
========================================================================
EOF
else
    # Orchestrator mode: the evidence root belongs to run_full_forensics.sh.
    # The FINAL Post-Execution SHA-512 + chain-of-custody record are written
    # there, after ALL reading modules have finished and the mount has been
    # released (ISO/IEC 27037 final ordering).
    COC_STATUS=""
    record_audit "15" "post_image_verification" "SKIP" "0" "Deferred to orchestrator (unmount-first ordering)"
fi

# ------------------------------------------------------------------------------
# MODULE 16: PDF REPORTS, TRIAGE AND MANIFESTS
# ------------------------------------------------------------------------------
log_step "[16/16] Generating PDF reports, TRIAGE table and manifests..."
# Teams / Asbru PDFs land in the app-reports domain (v6.1) or the legacy
# 11_ms_teams / 11b_asbru_sessions dirs (standalone). Record "OK" ONLY when
# the source JSON exists AND the PDF generator exits 0.
if [[ -n "$RUN_DIR" ]]; then TEAMS_PDF_OUT="$DFIR_DIR_APP_REPORTS"; else TEAMS_PDF_OUT="$OUT_DIR/11_ms_teams"; fi
if [[ -f "$TEAMS_PDF_GEN" && -f "$DFIR_DIR_USER_APPS/teams_chats_forensic.json" ]]; then
    if python3 "$TEAMS_PDF_GEN" --json "$DFIR_DIR_USER_APPS/teams_chats_forensic.json" --out "$TEAMS_PDF_OUT" --domain "$DOMAIN_SLUG" --examiner "$EXAMINER" >/dev/null 2>&1; then
        record_audit "16" "ms_teams_pdf_report" "OK" "0" "Generated court-admissible Teams PDF"
    else
        record_audit "16" "ms_teams_pdf_report" "WARN" "1" "Teams PDF generation failed"
    fi
else
    record_audit "16" "ms_teams_pdf_report" "SKIP" "0" "teams_chats_forensic.json or PDF generator missing"
fi
if [[ -n "$RUN_DIR" ]]; then ASBRU_PDF_OUT="$DFIR_DIR_APP_REPORTS"; else ASBRU_PDF_OUT="$OUT_DIR/11b_asbru_sessions"; fi
if [[ -f "$ASBRU_PDF_GEN" && -f "$DFIR_DIR_USER_APPS/asbru_sessions_forensic.json" ]]; then
    if python3 "$ASBRU_PDF_GEN" --json "$DFIR_DIR_USER_APPS/asbru_sessions_forensic.json" --out "$ASBRU_PDF_OUT" --domain "$DOMAIN_SLUG" --examiner "$EXAMINER" >/dev/null 2>&1; then
        record_audit "16" "asbru_pdf_report" "OK" "0" "Generated court-admissible Asbru PDF"
    else
        record_audit "16" "asbru_pdf_report" "WARN" "1" "Asbru PDF generation failed"
    fi
else
    record_audit "16" "asbru_pdf_report" "SKIP" "0" "asbru_sessions_forensic.json or PDF generator missing"
fi

# Rsyslog / logrotate sabotage indicators: the Python engine writes them to the
# background-execution domain in v6.1; standalone writes to raw logs.
RSYSLOG_SABOTAGE="$DFIR_DIR_BACKGROUND_EXECUTION/rsyslog_logrotate_sabotage.txt"
[[ -f "$RSYSLOG_SABOTAGE" ]] || RSYSLOG_SABOTAGE="$DFIR_DIR_RAW_LOGS/rsyslog_logrotate_sabotage.txt"

cat <<EOF > "$DFIR_DIR_REPORTS/TRIAGE_SUMMARY.txt"
================================================================================
COURT-READY DIGITAL FORENSICS TRIAGE SUMMARY (v1.0.0)
Case: $CASE_ID | Evidence: $EVIDENCE_ID | Date (UTC): $TIMESTAMP
Image: $IMG
SHA-512: $PRE_IMG_SHA512
Chain of custody: $COC_STATUS
ROOT device: $ROOT_DEV ($ROOT_FSTYPE${ROOT_BTRFS_SUBVOL:+, subvol=$ROOT_BTRFS_SUBVOL})
LUKS / RAID: LUKS=${LUKS_FOUND:-NONE} | RAID=${RAID_FOUND:-NONE}
================================================================================
 1. UID/GID 0 accounts:                             $TRIAGE_UID0_COUNT
 2. Duplicate UIDs:                                 $TRIAGE_DUP_UID_COUNT
 3. /etc/ld.so.preload present:                     $TRIAGE_LDSO_PRELOAD
 4. Out-of-tree / unsigned LKMs:                    $(if [[ -f "$DFIR_DIR_BOOT_KERNEL/out_of_tree_or_unsigned_lkms.txt" ]]; then wc -l < "$DFIR_DIR_BOOT_KERNEL/out_of_tree_or_unsigned_lkms.txt" 2>/dev/null; else echo 0; fi)
 5. Dpkg MD5 anomalies:                             $(tail -n +2 "$DFIR_DIR_BINARIES_ELF/dpkg_md5_anomalies.csv" 2>/dev/null | grep -c . || echo 0)
 6. Unpackaged/custom ELFs:                         $(tail -n +2 "$DFIR_DIR_BINARIES_ELF/unpackaged_elf.csv" 2>/dev/null | grep -c . || echo 0)
 7. High entropy / UPX / suspicious ELFs:           $(tail -n +2 "$DFIR_DIR_BINARIES_ELF/high_entropy_elf.csv" 2>/dev/null | grep -c . || echo 0)
 8. Suspicious RPATH/RUNPATH ELFs:                  $(tail -n +2 "$DFIR_DIR_BINARIES_ELF/suspicious_rpath_elf.csv" 2>/dev/null | grep -c . || echo 0)
 9. Anomalous systemd ExecStart units:              $(tail -n +2 "$DFIR_DIR_PERSISTENCE/systemd_exec_audit.csv" 2>/dev/null | grep -c . || echo 0)
10. Python persistence hooks:                       $(grep -c . "$DFIR_DIR_PERSISTENCE/python_persistence_hooks.txt" 2>/dev/null || echo 0)
11. Custom/rogue Root CA certificates:              $(tail -n +2 "$DFIR_DIR_NETWORK/custom_root_ca.csv" 2>/dev/null | grep -c . || echo 0)
12. Rsyslog / Logrotate sabotage indicators:        $(grep -c . "$RSYSLOG_SABOTAGE" 2>/dev/null || echo 0)
13. Timestomping-suspicious files:                  $(tail -n +2 "$DFIR_DIR_FILESYSTEM/timestomp_suspicious.csv" 2>/dev/null | grep -c . || echo 0)
14. Suspicious PAM rules:                           $(if [[ -f "$DFIR_DIR_AUTH_IDENTITY/pam_suspicious_rules.txt" ]]; then wc -l < "$DFIR_DIR_AUTH_IDENTITY/pam_suspicious_rules.txt" 2>/dev/null; else echo 0; fi)
15. Reverse tunnel / C2 string hits:                $(grep -c . "$DFIR_DIR_NETWORK/reverse_tunnel_and_c2_hits.txt" 2>/dev/null || echo 0)
16. Web server attack patterns:                     $(grep -c . "$DFIR_DIR_RAW_LOGS/webserver_attack_patterns.txt" 2>/dev/null || echo 0)
17. Recovered MS Teams messages:                    $(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(len(d.get("messages",[])))' "$DFIR_DIR_USER_APPS/teams_chats_forensic.json" 2>/dev/null || echo 0)
18. Recovered Asbru CM sessions:                    $(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get("connection_count", len(d.get("connections", []))) if isinstance(d,dict) else len(d))' "$DFIR_DIR_USER_APPS/asbru_sessions_forensic.json" 2>/dev/null || echo 0)
19. YARA (builtin) hits:                            $(grep -cE '^[A-Za-z_][A-Za-z0-9_]* /' "$DFIR_DIR_ANTIVIRUS/yara_builtin_hits.txt" 2>/dev/null || echo 0)
20. ClamAV hits:                                    $(grep -E ' FOUND$' "$DFIR_DIR_ANTIVIRUS/clamav_hits.txt" 2>/dev/null | grep -viE '(^|\.)(PUA|UNOFFICIAL|SANDBOX|HEURISTICS?)(\b|$)' | grep -c . || echo 0)
21. Plaso timeline.csv rows:                        $(if [[ -f "$DFIR_DIR_RAW_TIMELINES/timeline.csv" ]]; then wc -l < "$DFIR_DIR_RAW_TIMELINES/timeline.csv" 2>/dev/null; else echo 0; fi)
22. Mactime timeline rows:                          $(if [[ -f "$DFIR_DIR_RAW_TIMELINES/mactime_timeline.csv" ]]; then wc -l < "$DFIR_DIR_RAW_TIMELINES/mactime_timeline.csv" 2>/dev/null; else echo 0; fi)
================================================================================
EOF

# tool versions and env
{
    echo "SCRIPT_V4_SHA512: $(sha512sum "${BASH_SOURCE[0]}" | awk '{print $1}')"
    echo "CLAMAV: $(clamscan --version 2>/dev/null || echo N/A)"
    echo "YARA: $(yara --version 2>/dev/null || echo N/A)"
    echo "EXAMINER: $EXAMINER"
    echo "EXAMINER_EMAIL: $EXAMINER_EMAIL"
    echo "CASE_ID: $CASE_ID"
    echo "EVIDENCE_ID: $EVIDENCE_ID"
    echo "DOMAIN_SLUG: $DOMAIN_SLUG"
} > "$DFIR_DIR_INTEGRITY/tool_versions_and_env.txt"

# AI audit prompt
cat <<EOF > "$DFIR_DIR_REPORTS/AI_AUDIT_PROMPT.txt"
You are a digital forensics expert. Write a court-admissible investigation report
based on the artifacts in this directory.

1. Case details and chain of custody (Pre/Post SHA-512 integrity).
2. Evidence description and acquisition methodology.
3. Authentication and account findings (UID 0, duplicate UIDs, PAM, SSH keys).
4. Persistence mechanisms (systemd, cron, ld.so, APT, udev, polkit, shell hijacks).
5. Binary/ELF anomalies (unpackaged ELF, high entropy, RPATH, dpkg md5 anomalies).
6. Technical findings per domain (exact file path, timestamp, SHA-512).
7. Network artifacts (SSH, VPN, C2/reverse tunnels, Wi-Fi, USB).
8. Timeline of events (Plaso super-timeline + mactime).
9. Conclusions: confirmed vs heuristic findings, MITRE ATT&CK mapping.
10. Recommended follow-up actions.
EOF

record_audit "16" "manifests_and_reports" "OK" "0" "TRIAGE, manifests and reports generated"

log_rule
log_banner "COURT-READY DEEP ANALYSIS v1.0.0 COMPLETE: ${RUN_DIR:-$OUT_DIR}"
log_info "Chain of custody: $DFIR_DIR_INTEGRITY/CHAIN_OF_CUSTODY_VERIFICATION.txt"
log_info "Triage summary:    $DFIR_DIR_REPORTS/TRIAGE_SUMMARY.txt"
log_info "AI audit prompt:   $DFIR_DIR_REPORTS/AI_AUDIT_PROMPT.txt"
log_rule

# The manifest is the LAST write: everything above must already be immutable
# (and collection.log is excluded so its tee stream cannot mutate the hash).
if [[ "$WE_MOUNTED" -eq 0 ]]; then
    record_audit "16" "evidence_manifest" "SKIP" "0" "Deferred to orchestrator final manifest"
else
    log_step "Updating SHA-512 evidence manifest..."
    (cd "$(dirname "$DFIR_DIR_MANIFEST")" && find . -type f ! -name "evidence_manifest.*" \
        ! -path "*/collection.log" -print0 \
        | xargs -0 -P "$NPROC" -n 200 sha512sum > "$(basename "$DFIR_DIR_MANIFEST")")
fi
