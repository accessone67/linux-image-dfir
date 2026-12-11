#!/usr/bin/env bash
# ==============================================================================
# modules/core/mount_evidence.sh — read-only evidence mount library (DFIR v1.0).
#
# Purpose:
#   Centralise the read-only mounting + cleanup logic that was previously
#   duplicated across 10+ .sh scanners. Mounts a disk image (.iso/.img) once
#   read-only (ro,noexec,nosuid,nodev), auto-detects ext4/squashfs/btrfs/xfs/
#   iso9660 (and LVM/Btrfs subvolumes/partitions via losetup), and guarantees
#   that all loop devices / mounts are torn down on exit (SIGINT/SIGTERM/EXIT).
#
#   IMPORTANT: mount_evidence() is a function that mutates the CURRENT shell —
#   it must be CALLED DIRECTLY, never through command substitution, because
#   `$(mount_evidence ...)` runs in a subshell and discards the DFIR_* globals
#   (DFIR_MOUNT_POINTS, DFIR_LOOP_DEVICES, DFIR_IMAGE_TYPE, DFIR_EVIDENCE_ROOT)
#   needed by umount_evidence().
#
# Standards: ISO/IEC 27037:2012 (read-only acquisition), NIST SP 800-86.
#
# Version: 1.0.0
# Author: Tambet Paide
# Changelog:
#   6.0.0 (2026-12-04) — Initial v6.0 mount library.
#   6.0.1 (2026-12-04) — Hybrid Live-ISO fix (iso9660/squashfs probed BEFORE
#                        failing on raw partitions), exported DFIR_EVIDENCE_ROOT,
#                        fixed partition glob (never matches ${lo} itself), and
#                        content-based aux partition classification (/boot,
#                        /boot/efi, /var, /home).
# ==============================================================================

set -uo pipefail

# ---------------------------------------------------------------------------
# Global mount state (tracked for trap-based cleanup)
# ---------------------------------------------------------------------------
declare -a DFIR_MOUNT_POINTS=()   # active mount points (for umount)
declare -a DFIR_LOOP_DEVICES=()   # active loop devices (for losetup -d)
declare -a DFIR_VG_ACTIVATED=()   # activated LVM volume groups (for vgchange -an)
declare -a DFIR_NBD_DEVICES=()    # connected qemu-nbd devices (for --disconnect)
declare -a DFIR_LUKS_MAPPERS=()   # opened LUKS mappers (for cryptsetup close)
declare -A DFIR_LOOP_FOR_MP=()    # mount point -> loop device
# Reverse-ordered teardown stack ("mount:<mp>" / "loop:<dev>" / "nbd:<dev>" /
# "vg:<vg>" / "luks:<mapper>"). Processing it back-to-front detaches inner
# SquashFS loops BEFORE unmounting their parent ISO mount point.
declare -a DFIR_CLEANUP_STACK=()

# Exported so callers can read the chosen root/type after a direct call.
export DFIR_EVIDENCE_ROOT=""
export DFIR_IMAGE_TYPE=""
export DFIR_LOOP_DEV=""
export DFIR_ROOT_DEV=""
export DFIR_ISO_MOUNT=""
export DFIR_SQUASHFS_FILE=""

# Default mount options: read-only + no execution / device / suid / dev.
DFIR_MOUNT_OPTS_DEFAULT="ro,noexec,nosuid,nodev"

# ---------------------------------------------------------------------------
# Logging helpers (minimal, colours when on a tty)
# ---------------------------------------------------------------------------

if [[ -t 1 ]] && [[ -z "${NO_COLOR:-}" ]]; then
    C_RED='\033[0;31m'; C_GREEN='\033[0;32m'; C_YELLOW='\033[0;33m'
    C_BLUE='\033[0;34m'; C_CYAN='\033[0;36m'; C_MAGENTA='\033[0;35m'
    C_BOLD='\033[1m'; C_DIM='\033[2m'; C_RESET='\033[0m'
else
    C_RED=''; C_GREEN=''; C_YELLOW=''; C_BLUE=''; C_CYAN=''
    C_MAGENTA=''; C_BOLD=''; C_DIM=''; C_RESET=''
fi

_mnt_ts() { date -u +"%Y-%m-%d %H:%M:%S UTC"; }
mnt_log()  { printf "%b%s %b%-5s%b %b%s%b\n" "$C_DIM" "$(_mnt_ts)" "$1" "$2" "$C_RESET" "$1" "$3" "$C_RESET" >&2; }
mnt_info() { mnt_log "$C_CYAN"   "INFO"  "$*"; }
mnt_ok()   { mnt_log "$C_GREEN"  "OK"    "$*"; }
mnt_warn() { mnt_log "$C_YELLOW" "WARN"  "$*"; }
mnt_err()  { mnt_log "$C_RED"    "ERROR" "$*"; }

# ---------------------------------------------------------------------------
# Cleanup: umount all mount points + detach loop devices + deactivate LVM.
# Registered as EXIT trap by mount_evidence(); callers may also call it
# directly via umount_evidence().
# ---------------------------------------------------------------------------

_mnt_cleanup() {
    local rc=$?
    local entry kind target i

    # Tear down in the REVERSE order operations were recorded, so inner loop
    # devices are detached before the mount point that hosts their backing file.
    for ((i=${#DFIR_CLEANUP_STACK[@]}-1; i>=0; i--)); do
        entry="${DFIR_CLEANUP_STACK[$i]}"
        kind="${entry%%:*}"
        target="${entry#*:}"
        case "$kind" in
            mount)
                if mountpoint -q "$target" 2>/dev/null; then
                    umount -R "$target" 2>/dev/null || umount -l "$target" 2>/dev/null || true
                    mnt_info "unmounted: $target"
                fi
                rmdir "$target" 2>/dev/null || true
                ;;
            loop)
                if [[ -b "$target" ]]; then
                    losetup -d "$target" 2>/dev/null || true
                    mnt_info "detached loop: $target"
                fi
                ;;
            ewf)
                if mountpoint -q "$target" 2>/dev/null; then
                    fusermount -u "$target" 2>/dev/null || umount -l "$target" 2>/dev/null || true
                fi
                rmdir "$target" 2>/dev/null || true
                mnt_info "unmounted ewf: $target"
                ;;
            nbd)
                if command -v qemu-nbd >/dev/null 2>&1; then
                    qemu-nbd --disconnect="$target" 2>/dev/null || true
                    mnt_info "disconnected nbd: $target"
                fi
                ;;
            vg)
                vgchange -an "$target" 2>/dev/null || true
                mnt_info "deactivated VG: $target"
                ;;
            luks)
                cryptsetup close "$target" 2>/dev/null || true
                mnt_info "closed LUKS mapper: $target"
                ;;
        esac
    done
    DFIR_CLEANUP_STACK=()
    DFIR_MOUNT_POINTS=()
    DFIR_LOOP_DEVICES=()
    DFIR_VG_ACTIVATED=()
    DFIR_NBD_DEVICES=()
    DFIR_LUKS_MAPPERS=()
    DFIR_LOOP_FOR_MP=()
    DFIR_LOOP_DEV=""
    DFIR_ROOT_DEV=""
    DFIR_ISO_MOUNT=""
    DFIR_SQUASHFS_FILE=""
    DFIR_EVIDENCE_ROOT=""
    DFIR_IMAGE_TYPE=""

    return $rc
}

# Register cleanup on EXIT (and on signals).
trap _mnt_cleanup EXIT
trap 'mnt_warn "Interrupted — cleaning up mounts/loops..."; _mnt_cleanup; exit 130' INT
trap 'mnt_warn "Terminated — cleaning up mounts/loops..."; _mnt_cleanup; exit 143' TERM

# ---------------------------------------------------------------------------
# Image type detection
# ---------------------------------------------------------------------------

detect_image_type() {
    # Detect the filesystem / image type of a disk image.
    # Prints one of: ext4 squashfs btrfs xfs iso9660 lvm unknown
    # and sets DFIR_IMAGE_TYPE for convenience.
    local img="$1"
    local fstype="unknown"

    if [[ ! -f "$img" ]]; then
        mnt_err "Image not found: $img"
        echo "unknown"
        return 1
    fi

    # Use blkid on the image file itself first.
    if command -v blkid >/dev/null 2>&1; then
        fstype="$(blkid -p -s TYPE -o value "$img" 2>/dev/null || true)"
    fi

    # Fallback: file(1) magic.
    if [[ -z "$fstype" || "$fstype" == "unknown" ]]; then
        local magic
        magic="$(file -b "$img" 2>/dev/null || true)"
        if [[ "$magic" == *"Squashfs"* ]]; then fstype="squashfs"
        elif [[ "$magic" == *"ext2"* ]]; then fstype="ext2"
        elif [[ "$magic" == *"ext3"* ]]; then fstype="ext3"
        elif [[ "$magic" == *"ext4"* ]]; then fstype="ext4"
        elif [[ "$magic" == *"XFS"* ]]; then fstype="xfs"
        elif [[ "$magic" == *"Btrfs"* ]]; then fstype="btrfs"
        elif [[ "$magic" == *"ISO 9660"* ]]; then fstype="iso9660"
        elif [[ "$magic" == *"LVM2"* ]]; then fstype="lvm"
        elif [[ "$magic" == *"QEMU QCOW"* || "$img" == *.qcow2 ]]; then fstype="qcow2"
        elif [[ "$magic" == *"VMware"* || "$img" == *.vmdk ]]; then fstype="vmdk"
        elif [[ "$magic" == *"VirtualBox"* || "$img" == *.vdi ]]; then fstype="vdi"
        elif [[ "$magic" == *"EWF"* || "$img" == *.E01 || "$img" == *.e01 ]]; then fstype="ewf"
        fi
    fi

    DFIR_IMAGE_TYPE="$fstype"
    export DFIR_IMAGE_TYPE
    echo "$fstype"
}

# Record a successful mount: export the evidence root / image type / loop and
# root device provenance so the CALLER's shell (same shell — never a subshell)
# can read them. Prints nothing: callers read the exported globals.
_mnt_success() {
    local mp="$1" type="${2:-}" root_dev="${3:-}" iso_mount="${4:-}" sq_file="${5:-}"
    DFIR_EVIDENCE_ROOT="$mp"
    export DFIR_EVIDENCE_ROOT
    if [[ -n "$type" ]]; then
        DFIR_IMAGE_TYPE="$type"
        export DFIR_IMAGE_TYPE
    fi
    if [[ -n "$root_dev" ]]; then
        DFIR_ROOT_DEV="$root_dev"
        export DFIR_ROOT_DEV
    fi
    if [[ -n "$iso_mount" ]]; then
        DFIR_ISO_MOUNT="$iso_mount"
        export DFIR_ISO_MOUNT
    fi
    if [[ -n "$sq_file" ]]; then
        DFIR_SQUASHFS_FILE="$sq_file"
        export DFIR_SQUASHFS_FILE
    fi
}

# ---------------------------------------------------------------------------
# Read-only filesystem mount helper.
#   _ro_mount_fs <dev> <mp> <fstype>
# Mounts read-only with the shared default options, then retries with the
# forensic "don't touch the journal/log" fallback for the filesystems that
# support one: noload (ext2/3/4) and norecovery (xfs/btrfs).
# ---------------------------------------------------------------------------
_ro_mount_fs() {
    local dev="$1" mp="$2" fstype="$3"
    if mount -t "$fstype" -o "$DFIR_MOUNT_OPTS_DEFAULT" "$dev" "$mp" 2>/dev/null; then
        return 0
    fi
    case "$fstype" in
        ext2|ext3|ext4)
            mount -t "$fstype" -o "$DFIR_MOUNT_OPTS_DEFAULT,noload" "$dev" "$mp" 2>/dev/null
            ;;
        xfs|btrfs)
            mount -t "$fstype" -o "$DFIR_MOUNT_OPTS_DEFAULT,norecovery" "$dev" "$mp" 2>/dev/null
            ;;
        *)
            return 1
            ;;
    esac
}

# ---------------------------------------------------------------------------
# _mount_lvm_pv <pv_dev> <mp>
#   Scan an LVM physical volume STRICTLY on <pv_dev>, activate its volume
#   group(s), then iterate ALL logical volumes (never blindly `head -n1`, which
#   can pick a swap LV). Each LV is probed for a Linux root (`etc/passwd` or
#   `etc/os-release`); the first root LV wins, otherwise the first mountable
#   non-swap LV is used as a fallback. Sets DFIR_ROOT_DEV and returns 0 on
#   success. The caller must never run an unfiltered `vgs`/`lvs` over the host.
# ---------------------------------------------------------------------------
_mount_lvm_pv() {
    local pv_dev="$1" mp="$2"
    pvscan --cache "$pv_dev" 2>/dev/null || true
    local vgs
    vgs="$(pvs --noheadings -o vg_name "$pv_dev" "${pv_dev}"p* 2>/dev/null | awk 'NF{print $1}' | sort -u || true)"
    for vg in $vgs; do
        if vgchange -ay "$vg" 2>/dev/null; then
            DFIR_VG_ACTIVATED+=("$vg")
            DFIR_CLEANUP_STACK+=("vg:$vg")
            mnt_info "activated LVM VG: $vg"
        fi
    done
    if [[ -z "${vgs// /}" ]]; then
        mnt_err "No LVM volume group found on $pv_dev"
        return 1
    fi

    local lv lv_fs first_lv=""
    while IFS= read -r lv; do
        [[ -b "$lv" ]] || continue
        lv_fs="$(blkid -s TYPE -o value "$lv" 2>/dev/null || true)"
        [[ "$lv_fs" == "swap" ]] && continue
        [[ -z "$lv_fs" ]] && lv_fs="auto"
        [[ -z "$first_lv" ]] && first_lv="$lv"
        if _ro_mount_fs "$lv" "$mp" "$lv_fs"; then
            if [[ -f "$mp/etc/passwd" || -f "$mp/etc/os-release" ]]; then
                DFIR_CLEANUP_STACK+=("mount:$mp")
                DFIR_ROOT_DEV="$lv"
                export DFIR_ROOT_DEV
                mnt_ok "Mounted LVM root LV: $lv -> $mp"
                return 0
            fi
            umount "$mp" 2>/dev/null || true
        fi
    done < <(lvs --noheadings -o lv_path $vgs 2>/dev/null | awk 'NF{print $1}')

    # No LV looked like a root filesystem: fall back to the first mountable
    # non-swap LV so the evidence is still exposed read-only.
    if [[ -n "$first_lv" ]]; then
        lv_fs="$(blkid -s TYPE -o value "$first_lv" 2>/dev/null || true)"
        [[ -z "$lv_fs" ]] && lv_fs="auto"
        if _ro_mount_fs "$first_lv" "$mp" "$lv_fs"; then
            DFIR_CLEANUP_STACK+=("mount:$mp")
            DFIR_ROOT_DEV="$first_lv"
            export DFIR_ROOT_DEV
            mnt_ok "Mounted LVM fallback LV: $first_lv -> $mp"
            return 0
        fi
    fi
    return 1
}

# ---------------------------------------------------------------------------
# _unlock_and_mount_luks <dev> <mp>
#   Open a LUKS container read-only with DFIR_LUKS_KEYFILE. When the unlocked
#   device is an inner LVM2_member, delegate to _mount_lvm_pv; otherwise mount
#   the inner filesystem read-only (with noload/norecovery for dirty journals).
#   Sets DFIR_ROOT_DEV and returns 0 on success.
# ---------------------------------------------------------------------------
_unlock_and_mount_luks() {
    local dev="$1" mp="$2"
    if [[ -z "${DFIR_LUKS_KEYFILE:-}" || ! -f "${DFIR_LUKS_KEYFILE:-}" ]]; then
        mnt_err "LUKS image detected — provide --luks-keyfile <keyfile>"
        return 1
    fi
    local mapper
    mapper="dfir_luks_$$"
    if ! cryptsetup open --readonly --key-file "$DFIR_LUKS_KEYFILE" "$dev" "$mapper" 2>/dev/null; then
        mnt_err "LUKS unlock failed (wrong keyfile?)"
        return 1
    fi
    DFIR_LUKS_MAPPERS+=("$mapper")
    DFIR_CLEANUP_STACK+=("luks:$mapper")

    local inner_fs
    inner_fs="$(blkid -s TYPE -o value "/dev/mapper/$mapper" 2>/dev/null || true)"
    if [[ "$inner_fs" == "LVM2_member" ]]; then
        if _mount_lvm_pv "/dev/mapper/$mapper" "$mp"; then
            return 0
        fi
        return 1
    fi
    [[ -z "$inner_fs" ]] && inner_fs="auto"
    if _ro_mount_fs "/dev/mapper/$mapper" "$mp" "$inner_fs"; then
        DFIR_CLEANUP_STACK+=("mount:$mp")
        DFIR_ROOT_DEV="/dev/mapper/$mapper"
        export DFIR_ROOT_DEV
        mnt_ok "Mounted LUKS inner filesystem: /dev/mapper/$mapper -> $mp"
        return 0
    fi
    return 1
}

# ---------------------------------------------------------------------------
# Mount a disk image read-only
# ---------------------------------------------------------------------------

# Usage: mount_evidence <image> <mount_root> [<image_type>]
#   image     : path to .iso/.img
#   mount_root: base dir where a unique subdir mount point is created
#   image_type: optional override (ext4|squashfs|btrfs|xfs|iso9660|lvm)
#
# Sets and exports DFIR_EVIDENCE_ROOT + DFIR_IMAGE_TYPE on success and echoes
# the chosen mount point on stdout. Returns 0 on success.
mount_evidence() {
    local img="$1"
    local mount_root="$2"
    local image_type="${3:-}"
    local mp lo pt fstype opts rc

    [[ -f "$img" ]] || { mnt_err "Image not found: $img"; return 1; }
    [[ -d "$mount_root" ]] || mkdir -p "$mount_root"

    # Detect type if not overridden.
    if [[ -z "$image_type" ]]; then
        image_type="$(detect_image_type "$img")"
    fi
    mnt_info "Image type detected/forced: $image_type ($img)"

    # EWF (.E01) images are decoded via ewfmount (ewf-tools) into a FUSE mount
    # exposing the raw image stream as $ewf_mp/ewf1. They must NOT be routed to
    # qemu-nbd. After decoding we re-detect the real image type and fall through
    # to the read-only losetup --partscan path below.
    if [[ "$image_type" == "ewf" ]]; then
        if ! command -v ewfmount >/dev/null 2>&1; then
            mnt_err "EWF image requires ewfmount (sudo apt install -y ewf-tools)"
            return 1
        fi
        local ewf_mp
        ewf_mp="$(mktemp -d "${mount_root}/dfir_ewf.XXXXXX")"
        DFIR_MOUNT_POINTS+=("$ewf_mp")
        if ! ewfmount "$img" "$ewf_mp" 2>/dev/null; then
            mnt_err "ewfmount failed for $img"
            rmdir "$ewf_mp" 2>/dev/null || true
            return 1
        fi
        DFIR_CLEANUP_STACK+=("ewf:$ewf_mp")
        img="$ewf_mp/ewf1"
        [[ -f "$img" ]] || { mnt_err "ewfmount produced no ewf1 segment"; return 1; }
        image_type="$(detect_image_type "$img")"
        mnt_info "EWF decoded via ewfmount, re-detected: $image_type ($img)"
    fi

    # Virtual-disk formats (QCOW2/VMDK/VDI) need qemu-nbd --read-only to be
    # exposed as a block device before mounting.
    if [[ "$image_type" == "qcow2" || "$image_type" == "vmdk" || "$image_type" == "vdi" ]]; then
        if ! command -v qemu-nbd >/dev/null 2>&1; then
            mnt_err "$image_type requires qemu-nbd (sudo apt install -y qemu-utils)"
            return 1
        fi
        modprobe nbd max_part=16 2>/dev/null || true
        mp="$(mktemp -d "${mount_root}/dfir_mount.XXXXXX")"
        DFIR_MOUNT_POINTS+=("$mp")
        local nbddev
        for nbddev in /dev/nbd0 /dev/nbd1 /dev/nbd2 /dev/nbd3; do
            [[ -b "$nbddev" ]] || continue
            if qemu-nbd --read-only --connect="$nbddev" "$img" 2>/dev/null; then
                DFIR_NBD_DEVICES+=("$nbddev")
                DFIR_CLEANUP_STACK+=("nbd:$nbddev")
                break
            fi
        done
        [[ -n "${DFIR_NBD_DEVICES[0]:-}" ]] || { mnt_err "qemu-nbd connect failed for $img"; return 1; }
        udevadm settle --timeout=5 2>/dev/null || sleep 1
        # Probe nbd partitions for a Linux root, then fall back to the whole
        # device. Never blindly mount "${nd}p1".
        local nd="${DFIR_NBD_DEVICES[0]}" ndfs
        for ndp in "${nd}"p*; do
            [[ -b "$ndp" ]] || continue
            ndfs="$(blkid -s TYPE -o value "$ndp" 2>/dev/null || true)"
            if [[ -n "$ndfs" ]] && _ro_mount_fs "$ndp" "$mp" "$ndfs"; then
                if [[ -f "$mp/etc/passwd" || -f "$mp/etc/os-release" ]]; then
                    # Keep this partition mounted: return immediately so $mp is
                    # never mounted a second time on top of itself.
                    DFIR_CLEANUP_STACK+=("mount:$mp")
                    mnt_ok "Mounted read-only nbd partition: $ndp -> $mp (type=$image_type)"
                    _mnt_success "$mp" "$image_type" "$ndp"
                    return 0
                fi
                umount "$mp" 2>/dev/null || true
            elif [[ -z "$ndfs" ]] && mount -o "$DFIR_MOUNT_OPTS_DEFAULT" "$ndp" "$mp" 2>/dev/null; then
                if [[ -f "$mp/etc/passwd" || -f "$mp/etc/os-release" ]]; then
                    DFIR_CLEANUP_STACK+=("mount:$mp")
                    mnt_ok "Mounted read-only nbd partition: $ndp -> $mp (type=$image_type)"
                    _mnt_success "$mp" "$image_type" "$ndp"
                    return 0
                fi
                umount "$mp" 2>/dev/null || true
            fi
        done
        ndfs="$(blkid -s TYPE -o value "$nd" 2>/dev/null || true)"
        if [[ -n "$ndfs" ]] && _ro_mount_fs "$nd" "$mp" "$ndfs"; then
            DFIR_CLEANUP_STACK+=("mount:$mp")
            mnt_ok "Mounted read-only nbd device: $nd -> $mp (type=$image_type)"
            _mnt_success "$mp" "$image_type" "$nd"
            return 0
        elif [[ -z "$ndfs" ]] && mount -o "$DFIR_MOUNT_OPTS_DEFAULT" "$nd" "$mp" 2>/dev/null; then
            DFIR_CLEANUP_STACK+=("mount:$mp")
            mnt_ok "Mounted read-only nbd device: $nd -> $mp (type=$image_type)"
            _mnt_success "$mp" "$image_type" "$nd"
            return 0
        fi
        mnt_err "qemu-nbd inner mount failed for $img"
        return 1
    fi

    # Create a unique, per-image mount point under mount_root.
    mp="$(mktemp -d "${mount_root}/dfir_mount.XXXXXX")"
    DFIR_MOUNT_POINTS+=("$mp")

    # Try to set up a read-only loop device WITH partscan so partitioned raw
    # images (.img) expose their partitions (/dev/loopXp1, p2, ...).
    lo="$(losetup -f --show --read-only --partscan "$img" 2>/dev/null)" || {
        mnt_err "losetup --read-only --partscan failed for $img"
        return 1
    }
    DFIR_LOOP_DEVICES+=("$lo")
    DFIR_LOOP_FOR_MP["$mp"]="$lo"
    DFIR_CLEANUP_STACK+=("loop:$lo")
    DFIR_LOOP_DEV="$lo"
    export DFIR_LOOP_DEV
    udevadm settle --timeout=5 2>/dev/null || sleep 1

    # Force block device read-only as well (defence in depth).
    blockdev --setro "$lo" 2>/dev/null || true

    # 2 MiB sequential read-ahead (4096 x 512-byte sectors) dramatically improves
    # SquashFS/ISO throughput when ClamAV and YARA stream the evidence in order.
    blockdev --setra 4096 "$lo" 2>/dev/null || true

    # Pick mount options.
    opts="$DFIR_MOUNT_OPTS_DEFAULT"

    # ------------------------------------------------------------------
    # Hybrid Live-ISO / SquashFS: handle these FIRST so a hybrid ISO9660
    # image that also carries a partition table never falls through to the
    # "No Linux root partition found" error before its inner SquashFS is
    # probed.
    # ------------------------------------------------------------------
    if [[ "$image_type" == "iso9660" ]]; then
        if ! mount -t iso9660 -o "$opts" "$lo" "$mp" 2>/dev/null; then
            mnt_err "iso9660 mount failed: $lo -> $mp"
            return 1
        fi
        DFIR_CLEANUP_STACK+=("mount:$mp")
        # Probe for an inner SquashFS (Live-ISO: /antiX/linuxfs, *.squashfs,
        # filesystem.squashfs, squashfs.img, *.sfs).
        local sq
        sq="$(find -P "$mp" -maxdepth 4 -type f \
            \( -name '*.squashfs' -o -name 'squashfs.img' -o -name 'filesystem.squashfs' \
               -o -name 'linuxfs' -o -name '*.sfs' -o -name '*.sb' \) 2>/dev/null | head -n1 || true)"
        if [[ -n "$sq" && -f "$sq" ]]; then
            local sq_lo sq_mp
            sq_lo="$(losetup -f --show --read-only "$sq" 2>/dev/null)" || {
                mnt_err "losetup (squashfs) failed for $sq"
                return 1
            }
            DFIR_LOOP_DEVICES+=("$sq_lo")
            DFIR_CLEANUP_STACK+=("loop:$sq_lo")
            blockdev --setra 4096 "$sq_lo" 2>/dev/null || true
            sq_mp="$(mktemp -d "${mount_root}/dfir_mount.XXXXXX")"
            DFIR_MOUNT_POINTS+=("$sq_mp")
            if ! mount -t squashfs -o "$opts" "$sq_lo" "$sq_mp" 2>/dev/null; then
                mnt_err "inner squashfs mount failed: $sq -> $sq_mp"
                return 1
            fi
            DFIR_CLEANUP_STACK+=("mount:$sq_mp")
            mnt_ok "Mounted Live-ISO SquashFS: $sq -> $sq_mp (type=squashfs)"
            _mnt_success "$sq_mp" "squashfs" "$sq_lo" "$mp" "$sq"
            return 0
        fi
        # Plain ISO (no inner squashfs): the ISO mount is the evidence root.
        mnt_ok "Mounted read-only ISO: $img -> $mp (type=iso9660)"
        _mnt_success "$mp" "iso9660" "$lo"
        return 0
    fi

    if [[ "$image_type" == "squashfs" ]]; then
        if ! mount -t squashfs -o "$opts" "$lo" "$mp" 2>/dev/null; then
            mnt_err "squashfs mount failed: $lo -> $mp"
            return 1
        fi
        DFIR_CLEANUP_STACK+=("mount:$mp")
        mnt_ok "Mounted read-only SquashFS: $img -> $mp (type=squashfs)"
        _mnt_success "$mp" "squashfs" "$lo"
        return 0
    fi

    # ------------------------------------------------------------------
    # Partitioned raw image? Detect a Linux root partition and mount it (plus
    # common aux partitions /var /home /boot /boot/efi) read-only. NOTE: the
    # loop globs must only match partition block devices ("${lo}p*"), never
    # "${lo}" itself or host devices like /dev/loop10..19.
    # ------------------------------------------------------------------
    if [[ -b "${lo}p1" ]]; then
        local parts=()
        local part
        for part in "${lo}"p*; do
            [[ -b "$part" ]] && parts+=("$part")
        done
        local root_part="" root_fs=""
        for part in "${parts[@]}"; do
            local pfs
            pfs="$(blkid -s TYPE -o value "$part" 2>/dev/null || true)"
            case "$pfs" in ext2|ext3|ext4|xfs|btrfs) ;; *) continue ;; esac
            if _ro_mount_fs "$part" "$mp" "$pfs"; then
                if [[ -f "$mp/etc/passwd" || -f "$mp/etc/os-release" ]]; then
                    root_part="$part"; root_fs="$pfs"; umount "$mp" 2>/dev/null; break
                fi
                umount "$mp" 2>/dev/null || true
            fi
        done

        # Hybrid Live-ISO where `file -b` reports "DOS/MBR boot sector": probe
        # iso9660 partitions for an inner SquashFS before giving up.
        if [[ -z "$root_part" ]]; then
            local sq_iso="" sq_file="" pfs2
            for part in "${parts[@]}"; do
                pfs2="$(blkid -s TYPE -o value "$part" 2>/dev/null || true)"
                [[ "$pfs2" == "iso9660" ]] || continue
                if mount -t iso9660 -o "$opts" "$part" "$mp" 2>/dev/null; then
                    sq_file="$(find -P "$mp" -maxdepth 4 -type f \
                        \( -name '*.squashfs' -o -name 'filesystem.squashfs' \
                           -o -name 'linuxfs' -o -name '*.sfs' -o -name '*.sb' \) 2>/dev/null | head -n1 || true)"
                    if [[ -n "$sq_file" && -f "$sq_file" ]]; then
                        sq_iso="$part"
                        DFIR_CLEANUP_STACK+=("mount:$mp")
                        break
                    fi
                    umount "$mp" 2>/dev/null || true
                fi
            done
            if [[ -n "$sq_iso" && -n "$sq_file" ]]; then
                local sq_lo2 sq_mp2
                sq_lo2="$(losetup -f --show --read-only "$sq_file" 2>/dev/null)" || {
                    mnt_err "losetup (squashfs) failed for $sq_file"
                    return 1
                }
                DFIR_LOOP_DEVICES+=("$sq_lo2")
                DFIR_CLEANUP_STACK+=("loop:$sq_lo2")
                blockdev --setra 4096 "$sq_lo2" 2>/dev/null || true
                sq_mp2="$(mktemp -d "${mount_root}/dfir_mount.XXXXXX")"
                DFIR_MOUNT_POINTS+=("$sq_mp2")
                if ! mount -t squashfs -o "$opts" "$sq_lo2" "$sq_mp2" 2>/dev/null; then
                    mnt_err "inner squashfs mount failed: $sq_file -> $sq_mp2"
                    return 1
                fi
                DFIR_CLEANUP_STACK+=("mount:$sq_mp2")
                mnt_ok "Mounted hybrid Live-ISO SquashFS: $sq_file -> $sq_mp2 (type=squashfs)"
                _mnt_success "$sq_mp2" "squashfs" "$sq_lo2" "$mp" "$sq_file"
                return 0
            fi
        fi

        # Partitioned LVM / LUKS images (standard Debian/Ubuntu/RHEL layouts):
        # when no plain ext*/xfs/btrfs root partition was found above, probe the
        # evidence partitions for an LVM PV or a LUKS container and mount its
        # root LV / inner filesystem through the shared helpers.
        if [[ -z "$root_part" ]]; then
            local pv_dev pvfs
            for pv_dev in "${parts[@]}"; do
                pvfs="$(blkid -s TYPE -o value "$pv_dev" 2>/dev/null || true)"
                if [[ "$pvfs" == "LVM2_member" ]]; then
                    if _mount_lvm_pv "$pv_dev" "$mp"; then
                        mnt_ok "Mounted partitioned LVM root: $pv_dev -> $mp"
                        _mnt_success "$mp" "$pvfs" "$DFIR_ROOT_DEV"
                        return 0
                    fi
                elif [[ "$pvfs" == "crypto_LUKS" ]]; then
                    if _unlock_and_mount_luks "$pv_dev" "$mp"; then
                        mnt_ok "Mounted partitioned LUKS root: $pv_dev -> $mp"
                        _mnt_success "$mp" "$pvfs" "$DFIR_ROOT_DEV"
                        return 0
                    fi
                fi
            done
        fi

        if [[ -n "$root_part" ]]; then
            if ! _ro_mount_fs "$root_part" "$mp" "$root_fs"; then
                mnt_err "root partition mount failed: $root_part -> $mp"
                return 1
            fi
            DFIR_CLEANUP_STACK+=("mount:$mp")
            # Mount aux partitions read-only (best effort), classified by their
            # CONTENT rather than device name globs.
            local aux target probe
            for aux in "${parts[@]}"; do
                [[ "$aux" == "$root_part" ]] && continue
                local afs mfs
                afs="$(blkid -s TYPE -o value "$aux" 2>/dev/null || true)"
                case "$afs" in
                    ext2|ext3|ext4|xfs|btrfs|vfat|fat32) ;;
                    *) continue ;;
                esac
                mfs="$afs"
                [[ "$mfs" == "fat32" ]] && mfs="vfat"
                probe="$(mktemp -d "${mount_root}/dfir_probe.XXXXXX")"
                if _ro_mount_fs "$aux" "$probe" "$mfs"; then
                    target=""
                    if [[ -f "$probe/grub/grub.cfg" ]] || compgen -G "$probe/vmlinuz-*" >/dev/null 2>&1; then
                        target="$mp/boot"
                    elif [[ -d "$probe/EFI" || -d "$probe/efi" ]]; then
                        target="$mp/boot/efi"
                    elif [[ -d "$probe/log" && -d "$probe/lib" ]]; then
                        target="$mp/var"
                    elif find -P "$probe" -maxdepth 2 \( -name ".bashrc" -o -name ".profile" \) 2>/dev/null | grep -q .; then
                        target="$mp/home"
                    fi
                    umount "$probe" 2>/dev/null || true
                    rmdir "$probe" 2>/dev/null || true
                    [[ -n "$target" ]] || continue
                    mkdir -p "$target" 2>/dev/null
                    if _ro_mount_fs "$aux" "$target" "$mfs"; then
                        DFIR_MOUNT_POINTS+=("$target")
                        DFIR_CLEANUP_STACK+=("mount:$target")
                        mnt_ok "Mounted aux partition: $aux -> $target (type=$afs)"
                    fi
                else
                    rmdir "$probe" 2>/dev/null || true
                fi
            done
            mnt_ok "Mounted read-only root partition: $root_part -> $mp (type=$root_fs)"
            _mnt_success "$mp" "$root_fs" "$root_part"
            return 0
        fi
        mnt_err "No Linux root partition found on $img"
        return 1
    fi

    local root_dev_arg=""
    case "$image_type" in
        ext2|ext3|ext4|xfs|btrfs)
            # Read-only with the forensic noload/norecovery fallback (see
            # _ro_mount_fs) for whole-image filesystems.
            if ! _ro_mount_fs "$lo" "$mp" "$image_type"; then
                mnt_err "$image_type mount failed: $lo -> $mp"
                return 1
            fi
            DFIR_CLEANUP_STACK+=("mount:$mp")
            root_dev_arg="$lo"
            ;;
        lvm)
            # Discover/activate LVM volume groups STRICTLY on the evidence loop
            # device and mount the root LV (never `lvs` over the analyst's host).
            if ! _mount_lvm_pv "$lo" "$mp"; then
                mnt_err "LVM mount failed for $lo"
                return 1
            fi
            root_dev_arg="$DFIR_ROOT_DEV"
            ;;
        crypto_LUKS)
            if ! _unlock_and_mount_luks "$lo" "$mp"; then
                return 1
            fi
            root_dev_arg="$DFIR_ROOT_DEV"
            ;;
        *)
            mnt_err "Unsupported/unknown image type: $image_type"
            return 1
            ;;
    esac

    mnt_ok "Mounted read-only: $img -> $mp (type=$image_type, opts=$opts)"
    _mnt_success "$mp" "$image_type" "$root_dev_arg"
    return 0
}

# ---------------------------------------------------------------------------
# Unmount everything tracked so far (explicit caller control).
# ---------------------------------------------------------------------------

umount_evidence() {
    _mnt_cleanup
    mnt_ok "All evidence mounts/loops cleaned up."
}

# ---------------------------------------------------------------------------
# Self-test when sourced directly (not executed)
# ---------------------------------------------------------------------------
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    mnt_err "This file is a library — source it, do not execute directly."
    exit 1
fi
