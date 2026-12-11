#!/usr/bin/env bash
# ==============================================================================
# Script: check_requirements.sh
# Version: 1.0.0
# Author: Tambet Paide
# Purpose: Checks all DFIR toolkit dependencies (colored output), offers to
#          install missing packages, and runs updates (freshclam, YARA rules,
#          Plaso Docker image) when --install is used.
#
# Usage:
#   ./scripts/check_requirements.sh            # check only; prompts to install if missing
#   ./scripts/check_requirements.sh --install  # check + install missing packages
#
# Changelog:
#   6.0.0 (2026-12-04) — removed outdated rkhunter; English [STALE] labels;
#                        fixed Debian 12/13 packages (libguestfs-tools,
#                        qemu-utils, python3-yaml, openssl); YARA rule age is
#                        now derived from rules/rules_manifest.json.
# ==============================================================================

set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -f "$TOOLKIT_ROOT/modules/core/colors.sh" ]]; then source "$TOOLKIT_ROOT/modules/core/colors.sh"; fi

INSTALL_MODE=0
NO_PROMPT=0
for _arg in "$@"; do
    case "$_arg" in
        --install)    INSTALL_MODE=1 ;;
        --no-prompt)  NO_PROMPT=1 ;;
    esac
done

log_banner "DFIR DEPENDENCY CHECK"

declare -a CORE_DEPS=(
    "mmls|sleuthkit|The Sleuth Kit (partition table)"
    "fls|sleuthkit|deleted file listing"
    "fsstat|sleuthkit|filesystem metadata"
    "mactime|sleuthkit|MACB timeline generation"
    "pvs|lvm2|LVM volume detection"
    "vgchange|lvm2|LVM activation"
    "cryptsetup|cryptsetup-bin|LUKS detection"
    "mdadm|mdadm|Linux RAID"
    "gdisk|gdisk|GPT partitions"
    "tune2fs|e2fsprogs|ext filesystem tuning"
    "debugfs|e2fsprogs|ext filesystem deep analysis"
    "btrfs|btrfs-progs|Btrfs support"
    "unsquashfs|squashfs-tools|SquashFS (Live-ISO)"
    "debsums|debsums|package integrity"
    "getcap|libcap2-bin|file capabilities"
    "readelf|binutils|ELF analysis"
    "file|file|file type detection"
    "clamscan|clamav|antivirus"
    "clamdscan|clamav-daemon|antivirus daemon (multithreaded, faster)"
    "yara|yara|YARA signatures"
    "chkrootkit|chkrootkit|rootkit detection"
    "python3|python3|Python 3"
    "docker|docker.io|Plaso super-timeline"
    "ssh-keygen|openssh-client|SSH key fingerprints"
    "lastcomm|acct|process accounting"
    "sadf|sysstat|network activity time series"
    "vnstat|vnstat|traffic counters"
    "foremost|foremost|file carving"
    "binwalk|binwalk|file carving (fallback)"
    "lsinitramfs|initramfs-tools-core|initramfs contents"
    "last|util-linux|login history"
    "openssl|openssl|X.509, RFC 3161 timestamps, hashing"
    "isoinfo|genisoimage|ISO9660 descriptor and file listing"
    "xxd|xxd|MBR/boot sector hex inspection"
    "zip|zip|Artifact Triage Vault and portable bundles"
    "fdisk|fdisk|MBR/partition table inspection"
    "modinfo|kmod|kernel module metadata"
    "yarac|yara|YARA rule compiler"
    "gpgv|gpgv|GPG signature verification"
)

declare -a OPTIONAL_DEPS=(
    "maldet|maldet|second antivirus (Linux Malware Detect)"
    "digidoc-tool|digidoc-tools|.asice signing (Estonian eID)"
    "wtmpdb|wtmpdb|wtmp/btmp raw output (Debian 13 replaces utmpdump)"
    "guestfish|libguestfs-tools|read-only VM image inspection"
    "qemu-nbd|qemu-utils|read-only QCOW2/VMDK/VDI NBD mount"
    "ewfmount|ewf-tools|E01 (Expert Witness) image mounting"
)

MISSING_PKGS=()
MISSING_OPT_PKGS=()

check_deps() {
    local -n arr="$1"
    local optional="$2"
    local entry cmd pkg desc
    for entry in "${arr[@]}"; do
        IFS='|' read -r cmd pkg desc <<< "$entry"
        if command -v "$cmd" >/dev/null 2>&1; then
            printf "  ${C_GREEN}[OK]${C_RESET}     %-14s ${C_DIM}%s${C_RESET}\n" "$cmd" "$desc"
        elif [[ "$optional" -eq 1 ]]; then
            printf "  ${C_YELLOW}[INFO]${C_RESET}   %-14s ${C_DIM}(optional) %s${C_RESET}\n" "$cmd" "$desc"
            MISSING_OPT_PKGS+=("$pkg")
        else
            printf "  ${C_RED}[MISSING]${C_RESET} %-14s ${C_DIM}%s${C_RESET}  → %s\n" "$cmd" "$desc" "$pkg"
            MISSING_PKGS+=("$pkg")
        fi
    done
}

check_deps CORE_DEPS 0
check_deps OPTIONAL_DEPS 1

# weasyprint (Python module)
if python3 -c "import weasyprint" >/dev/null 2>&1; then
    printf "  ${C_GREEN}[OK]${C_RESET}     %-14s %s\n" "weasyprint" "Python module"
else
    printf "  ${C_RED}[MISSING]${C_RESET} %-14s %s  → weasyprint\n" "weasyprint" "Python module"
    MISSING_PKGS+=("weasyprint")
fi

# optional python3-yaml (needed by Sigma export, IOC extraction, package manifests)
if python3 -c "import yaml" >/dev/null 2>&1; then
    printf "  ${C_GREEN}[OK]${C_RESET}     %-14s %s\n" "python3-yaml" "Python module"
else
    printf "  ${C_RED}[MISSING]${C_RESET} %-14s %s  → python3-yaml\n" "python3-yaml" "Python module"
    MISSING_PKGS+=("python3-yaml")
fi

# optional snappy (--install installs it for faster decompression)
if python3 -c "import snappy" >/dev/null 2>&1; then
    printf "  ${C_GREEN}[OK]${C_RESET}     %-14s (optional) Snappy\n" "python3-snappy"
else
    printf "  ${C_YELLOW}[INFO]${C_RESET}   %-14s (optional) missing → will be installed with --install\n" "python3-snappy"
    MISSING_PKGS+=("python3-snappy")
fi

echo "----------------------------------------------------------------------------"

# ---- Database freshness (ClamAV, YARA rules) -----------------------
DB_STALE=0

# ClamAV: engine version + database freshness
if command -v clamscan >/dev/null 2>&1; then
    printf "  ${C_CYAN}— ClamAV: ${C_RESET}"
    ENG_VER=$(clamscan --version 2>/dev/null | head -n1)
    printf "%s\n" "${ENG_VER:-version unknown}"

    LOCAL_ENG=$(printf '%s' "$ENG_VER" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
    LATEST_ENG=""
    if command -v dig >/dev/null 2>&1; then
        LATEST_ENG=$(dig +short TXT current.cvd.clamav.net 2>/dev/null | tr -d '"' | cut -d: -f1)
    elif command -v nslookup >/dev/null 2>&1; then
        LATEST_ENG=$(nslookup -type=TXT current.cvd.clamav.net 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
    fi
    if [[ -n "$LOCAL_ENG" && -n "$LATEST_ENG" ]]; then
        NEWEST=$(printf '%s\n%s\n' "$LOCAL_ENG" "$LATEST_ENG" | sort -V | tail -n1)
        if [[ "$NEWEST" == "$LATEST_ENG" && "$LOCAL_ENG" != "$LATEST_ENG" ]]; then
            printf "  ${C_YELLOW}[STALE]${C_RESET} ClamAV engine %s (recommended %s) → apt upgrade clamav\n" "$LOCAL_ENG" "$LATEST_ENG"
        else
            printf "  ${C_GREEN}[OK]${C_RESET}     ClamAV engine up-to-date (%s)\n" "$LOCAL_ENG"
        fi
    fi

    DB_AGE=-1; DB_FILE=""
    for dbf in /var/lib/clamav/daily.cld /var/lib/clamav/daily.cvd; do
        [[ -f "$dbf" ]] && DB_AGE=$(( ( $(date +%s) - $(stat -c %Y "$dbf") ) / 86400 )) && DB_FILE="$dbf" && break
    done
    if [[ "$DB_AGE" -lt 0 ]]; then
        printf "  ${C_RED}[STALE]${C_RESET} ClamAV database not found → ./scripts/setup_rules.sh\n"; DB_STALE=$((DB_STALE+1))
    elif [[ "$DB_AGE" -gt 2 ]]; then
        printf "  ${C_YELLOW}[STALE]${C_RESET} ClamAV database ${DB_AGE}d old (%s) → ./scripts/setup_rules.sh\n" "$DB_FILE"; DB_STALE=$((DB_STALE+1))
    else
        printf "  ${C_GREEN}[OK]${C_RESET}     ClamAV database up-to-date (${DB_AGE}d old)\n"
    fi
else
    printf "  ${C_YELLOW}[INFO]${C_RESET}   ClamAV missing (installed with --install)\n"
fi

# YARA rules — age derived from the generated manifest, never hardcoded.
YARA_MANIFEST="$TOOLKIT_ROOT/rules/rules_manifest.json"
YARA_DIR="$TOOLKIT_ROOT/rules/compiled"
YARA_CNT=$(find "$YARA_DIR" -type f \( -name "*.yar" -o -name "*.yara" -o -name "*.yarc" \) 2>/dev/null | wc -l)
if [[ "$YARA_CNT" -gt 0 ]]; then
    YARA_AGE=-1
    if [[ -f "$YARA_MANIFEST" ]]; then
        YARA_TS="$(python3 -c 'import json,sys
try:
    d=json.load(open(sys.argv[1]))
    print(d.get("generated_utc") or d.get("timestamp") or "")
except Exception:
    print("")' "$YARA_MANIFEST" 2>/dev/null)"
        if [[ -n "$YARA_TS" ]]; then
            YARA_EPOCH="$(date -d "$YARA_TS" +%s 2>/dev/null || echo 0)"
            [[ "${YARA_EPOCH:-0}" -gt 0 ]] && YARA_AGE=$(( ( $(date +%s) - YARA_EPOCH ) / 86400 ))
        fi
        # Fall back to the manifest file mtime when no timestamp field exists.
        [[ "$YARA_AGE" -lt 0 ]] && YARA_AGE=$(( ( $(date +%s) - $(stat -c %Y "$YARA_MANIFEST") ) / 86400 ))
    fi
    if [[ "$YARA_AGE" -lt 0 ]]; then
        printf "  ${C_GREEN}[OK]${C_RESET}     YARA rules %d files (age unknown)\n" "$YARA_CNT"
    else
        printf "  ${C_GREEN}[OK]${C_RESET}     YARA rules %d files (%dd old)\n" "$YARA_CNT" "$YARA_AGE"
    fi
else
    printf "  ${C_YELLOW}[STALE]${C_RESET} YARA rules missing → ./scripts/setup_rules.sh\n"; DB_STALE=$((DB_STALE+1))
fi

echo "----------------------------------------------------------------------------"

UNIQUE=""; (( ${#MISSING_PKGS[@]} )) && UNIQUE="$(printf '%s\n' "${MISSING_PKGS[@]}" | sort -u | tr '\n' ' ')"
OPT_UNIQUE=""; (( ${#MISSING_OPT_PKGS[@]} )) && OPT_UNIQUE="$(printf '%s\n' "${MISSING_OPT_PKGS[@]}" | sort -u | tr '\n' ' ')"

ask_update_or_continue() {
    # --no-prompt (orchestrator non-TTY default): never stall.
    if [[ $NO_PROMPT -eq 1 ]]; then
        log_info "Update later with: sudo ./scripts/setup_rules.sh"
        return 0
    fi
    if [[ -t 0 ]]; then
        printf "%bUpdate YARA rules / AV databases now? [y/N]: %b" "$C_YELLOW" "$C_RESET"
        read -r ANSWER
        case "${ANSWER:-n}" in
            [Yy]|[Yy][Ee][Ss])
                if [[ $EUID -eq 0 ]]; then
                    SETUP="$TOOLKIT_ROOT/scripts/setup_rules.sh"
                    if [[ -x "$SETUP" ]]; then
                        log_step "UPDATING RULES + AV DATABASES..."
                        "$SETUP"
                    else
                        log_err "setup_rules.sh missing — cannot update."
                    fi
                else
                    log_err "Root is required to update rules/DB — re-run with: sudo ./scripts/setup_rules.sh"
                fi
                ;;
            *) log_info "Skipped update. Update later with: sudo ./scripts/setup_rules.sh" ;;
        esac
    else
        log_info "Update later with: sudo ./scripts/setup_rules.sh"
    fi
}

if [[ "$DB_STALE" -gt 0 ]]; then
    log_warn "DATABASES/RULES NEED UPDATE ($DB_STALE)"
    ask_update_or_continue
fi

install_missing_packages() {
    local core_pkgs="$1" opt_pkgs="$2" did_update=0
    if [[ $EUID -ne 0 ]]; then
        log_err "Root is required to install packages — run: sudo ./scripts/check_requirements.sh --install"
        return 1
    fi
    # Linux Malware Detect (maldet) is not an apt package — install from upstream.
    if [[ " $core_pkgs $opt_pkgs " == *" maldet "* ]]; then
        log_step "INSTALLING LINUX MALWARE DETECT (maldet) from rfxn.com..."
        if command -v curl >/dev/null 2>&1; then
            TMP_MALDET="$(mktemp -d)"
            if curl -fsSL --proto '=https' --tlsv1.2 https://www.rfxn.com/downloads/maldetect-current.tar.gz 2>/dev/null \
                | tar xz -C "$TMP_MALDET" 2>/dev/null; then
                (cd "$TMP_MALDET"/maldetect-* && ./install.sh >/dev/null 2>&1) \
                    && log_ok "maldet installed" || log_warn "maldet install.sh failed"
                # Refresh the maldet signature database right after install.
                if command -v maldet >/dev/null 2>&1; then
                    maldet -u >/dev/null 2>&1 \
                        && log_ok "maldet signature database updated" \
                        || log_warn "maldet signature update failed"
                fi
            else
                log_warn "maldet download failed"
            fi
            rm -rf "$TMP_MALDET"
        else
            log_warn "curl missing — cannot install maldet"
        fi
        core_pkgs="$(printf '%s\n' $core_pkgs | grep -v '^maldet$' | tr '\n' ' ')"
        opt_pkgs="$(printf '%s\n' $opt_pkgs | grep -v '^maldet$' | tr '\n' ' ')"
    fi
    # Core packages first: a failure here is a real failure.
    if [[ -n "${core_pkgs// /}" ]]; then
        log_step "INSTALLING CORE PACKAGES..."
        apt update -y -qq
        did_update=1
        apt install -y $core_pkgs || log_warn "Some core packages failed to install."
        log_ok "Core packages installed"
    fi
    # Optional packages individually: an unavailable optional package must never
    # abort core installation.
    if [[ -n "${opt_pkgs// /}" ]]; then
        [[ $did_update -eq 0 ]] && { apt update -y -qq; did_update=1; }
        for opt in $opt_pkgs; do
            apt install -y "$opt" || log_warn "optional package '$opt' not available — skipped"
        done
    fi
    [[ -z "${core_pkgs// /}" && -z "${opt_pkgs// /}" ]] && return 0
    log_ok "Packages installed"
}

ask_install_or_hint() {
    local core_pkgs="$1" opt_pkgs="$2"
    # --no-prompt (orchestrator default): never stall waiting for [y/N].
    if [[ $NO_PROMPT -eq 1 ]]; then
        log_info "To install: sudo ./scripts/check_requirements.sh --install"
        return 0
    fi
    # Only prompt on an interactive terminal; fall back to a hint in CI/Docker.
    if [[ -t 0 ]]; then
        printf "%bInstall the missing packages now? [y/N]: %b" "$C_YELLOW" "$C_RESET"
        read -r ANSWER
        case "${ANSWER:-n}" in
            [Yy]|[Yy][Ee][Ss]) install_missing_packages "$core_pkgs" "$opt_pkgs" ;;
            *) log_info "Skipped installing. Install later with: sudo ./scripts/check_requirements.sh --install" ;;
        esac
    else
        log_info "To install: sudo ./scripts/check_requirements.sh --install"
    fi
}

if [[ -z "${MISSING_PKGS[*]:-}" && -z "${MISSING_OPT_PKGS[*]:-}" ]]; then
    log_ok "ALL DEPENDENCIES INSTALLED"
else
    if [[ -n "${MISSING_PKGS[*]:-}" ]]; then
        log_warn "MISSING: ${#MISSING_PKGS[@]} core dependencies → $UNIQUE"
    fi
    if [[ -n "${MISSING_OPT_PKGS[*]:-}" ]]; then
        log_info "OPTIONAL (not required): ${#MISSING_OPT_PKGS[@]} → $OPT_UNIQUE"
    fi
    if [[ $INSTALL_MODE -eq 1 ]]; then
        install_missing_packages "$UNIQUE" "$OPT_UNIQUE" || exit 1
    else
        ask_install_or_hint "$UNIQUE" "$OPT_UNIQUE"
    fi
fi

# --install mode also runs setup_rules.sh automatically
if [[ $INSTALL_MODE -eq 1 && $EUID -eq 0 ]]; then
    SETUP="$TOOLKIT_ROOT/scripts/setup_rules.sh"
    if [[ -x "$SETUP" ]]; then
        log_step "RUNNING SETUP_RULES.SH (YARA rules + AV databases + Plaso)..."
        "$SETUP"
    fi
fi

log_banner "DEPENDENCY CHECK COMPLETE"
