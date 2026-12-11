#!/usr/bin/env bash
# ==============================================================================
# Script: run_full_forensics.sh
# Version: 1.0.0
# Author: Tambet Paide
# Purpose: SINGLE entry point for the whole DFIR v1.0 workflow.
#
#   [PHASE 1/6] PRE-FLIGHT & EVIDENCE ACQUISITION
#     1.1  Configuration & Dependency Check (check_config.sh / check_requirements.sh)
#     1.2  Read-Only Evidence Mount (mount_evidence)
#   [PHASE 2/6] CORE 16-MODULE AUDIT & SUPER-TIMELINE
#     2.1  Core 16-Module Forensic Audit (main_audit.sh)
#     2.2  Plaso Super-Timeline (async background launch, or SKIP)
#   [PHASE 3/6] DEEP HOST & PERSISTENCE SCANNERS (3.1 - 3.8)
#   [PHASE 4/6] MALWARE & COMPROMISE HUNT (4.1 - 4.5)
#   [PHASE 5/6] PROVENANCE, DEEP ANALYZERS & THREAT INTELLIGENCE (5.1 - 5.4)
#   [PHASE 6/6] CHAIN OF CUSTODY, SCORING, REPORTING & DELIVERY (6.1 - 6.4)
#
#   Independent verification mode: --verify-run <run_dir>
#
# Standards: ISO/IEC 27037:2012, ISO/IEC 27042:2015, ISO/IEC 27043,
#            NIST SP 800-86, NIST CFTT, MITRE ATT&CK.
#
# Changelog:
#   6.1.0 (2026-12-05) — v6.1: flat case layout (modules/core/layout.py),
#                        parallel ClamAV, --check-* / --setup-rules / --regenerate
#                        dispatch, strict option guards, dual config/secrets
#                        fallback, quiet-aware heartbeat, immutable logs/.
#   6.0.0 (2026-12-04) — v6.0 core rewrite: mount_evidence.sh library, UTC logging,
#                        deterministic AUDIT_DIR, per-module logs under
#                        logs/, case_metadata.json, --verify-run,
#                        strict CLI validation, secrets.local.conf (0600),
#                        trap-based mount/loop/docker cleanup.
# ==============================================================================

set -uo pipefail

# Preserve the original command line for the chain of custody before any
# argument shifting happens.
ORIG_ARGS=("$0" "$@")

# Deterministic environment for forensic reproducibility.
export LC_ALL=C
export TZ=UTC

# ---------------------------------------------------------------------------
# Libraries: colors + read-only evidence mount
# ---------------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLKIT_ROOT="$SCRIPT_DIR"
export PYTHONPATH="$TOOLKIT_ROOT:$TOOLKIT_ROOT/modules/core:$TOOLKIT_ROOT/modules/analyzers:$TOOLKIT_ROOT/modules/intel:$TOOLKIT_ROOT/modules/reporting"

# shellcheck source=modules/core/colors.sh
for _c in "$TOOLKIT_ROOT/modules/core/colors.sh"; do
    [[ -f "$_c" ]] && source "$_c" && break
done
# shellcheck source=modules/core/mount_evidence.sh
for _m in "$TOOLKIT_ROOT/modules/core/mount_evidence.sh"; do
    [[ -f "$_m" ]] && source "$_m" && break
done

# ---------------------------------------------------------------------------
# Help (single definition)
# ---------------------------------------------------------------------------

show_help() {
    cat <<EOF
DFIR Toolkit v1.0 — run_full_forensics.sh
==========================================
Fully automated, court-ready digital forensics of a Linux disk image
(.iso / .img / .E01 / .qcow2). Evidence is mounted read-only ONCE and
every scanner works against the same mount point (--root).

Usage:
  sudo ./run_full_forensics.sh <image.iso> [options]

Identity & case:
  --case-id <id>            Case / investigation number
                          (^[A-Za-z0-9._-]+$)
  --evidence-id <id>        Evidence identifier
                          (^[A-Za-z0-9._-]+$)
  --examiner <name>         Analyst name
  --examiner-email <email>  Analyst email
  --domain <slug>           Organization slug for report filenames
                          (^[A-Za-z0-9._-]+$)

Inputs & output:
  --yara-dir <dir>          External YARA rules directory
  --out <dir>               Run directory (default: runs/<case>_<UTC>/)
  --memory <file>           RAM capture for Volatility / Plaso analysis
  --pcap <file>             Packet capture for Zeek / Suricata

Detection:
  --severity <level>        Detection severity: HIGH | MEDIUM | LOW (default HIGH)
  --profile <name>          Scan profile: triage | standard | deep (default standard)
  --private-clamd           Force the antivirus stage to run its own tuned
                            ephemeral clamd instead of the system clamav-daemon

Skip stages:
  --skip-dependency-check   Skip dependency / rules check
  --auto-install-deps       Auto-install missing packages & update DBs (HOST)
  --skip-deep-scan          Skip hidden-access deep scanner
  --skip-intrusion-scan     Skip intrusion/VM/timeline analysis
  --skip-network-scan       Skip network/log analysis
  --skip-background-scan    Skip background-activity analysis
  --skip-persistence-scan   Skip persistence/Autoruns report
  --skip-containers-scan    Skip containers/boot/memory analysis
  --skip-carving            Skip deleted-file carving
  --skip-suspicious-files   Skip suspicious-file detection
  --skip-antivirus          Skip antivirus scan
  --skip-plaso              Skip the Plaso super-timeline stage

Evidence integrity & sealing:
  --verify-run <dir>        Independent verification mode: re-verify an
                            existing run directory and exit.
  --tsa-url <url>           RFC 3161 time-stamp authority URL (e.g. FreeTSA)
  --seal-asice              Create .asice container (digidoc-tool)
  --no-bundle               Skip both delivery ZIP bundles
  --no-cert-bundle          Build only the report bundle (skip CERT package)
  --external-anchor <file>  Optional .tsr/.asice external evidence anchor

Other:
  --help, -h                Show this help and exit
  --check-deps              Run scripts/check_requirements.sh and exit
  --check-config            Run scripts/check_config.sh and exit
  --setup-rules             Run scripts/setup_rules.sh and exit
  --regenerate [opts]       Run scripts/regenerate_report.sh and exit

Environment variables (preferred over config files — never commit secrets):
  VT_API_KEY    VirusTotal API key (optional)
  OTX_API_KEY   AlienVault OTX API key (optional)

Examples:
  sudo ./run_full_forensics.sh /path/hacked-system.iso
  sudo ./run_full_forensics.sh /path/hacked-system.iso --case-id CASE-2026-001 \
      --severity HIGH --profile standard
  sudo ./run_full_forensics.sh --verify-run runs/CASE-2026-003_20261202T205337Z
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing + strict validation
# ---------------------------------------------------------------------------

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    show_help
    exit 0
fi

# Convenience dispatch: delegate directly to the matching toolkit script.
case "${1:-}" in
    --check-deps)   shift; exec "$TOOLKIT_ROOT/scripts/check_requirements.sh" "$@" ;;
    --check-config) shift; exec "$TOOLKIT_ROOT/scripts/check_config.sh" "$@" ;;
    --setup-rules)  shift; exec "$TOOLKIT_ROOT/scripts/setup_rules.sh" "$@" ;;
    --regenerate)   shift; exec "$TOOLKIT_ROOT/scripts/regenerate_report.sh" "$@" ;;
esac

if [[ $# -lt 1 ]]; then
    echo "Usage: sudo $0 <image.iso> [options] (try --help)" >&2
    exit 1
fi

# --verify-run and --resume take no image argument; the positional image is
# optional only in those modes.
if [[ "${1:-}" == "--verify-run" || "${1:-}" == "--resume" ]]; then
    IMG_ARG=""
else
    IMG_ARG="$1"
    shift
fi

# Defaults
SKIP_DEPCHECK=0
AUTO_INSTALL_DEPS=0
SKIP_DEEP=0
SKIP_INTRUSION=0
SKIP_NETWORK=0
SKIP_BACKGROUND=0
SKIP_PERSISTENCE=0
SKIP_CONTAINERS=0
SKIP_CARVING=0
SKIP_SUSPICIOUS=0
SKIP_ANTIVIRUS=0
SKIP_PLASO=0
PRIVATE_CLAMD=0
VERIFY_RUN=""
OUT_DIR=""
MEMORY_IMG=""
PCAP_IMG=""
ANNOTATIONS_JSON=""
PORTABLE_BUNDLE=""
SEVERITY="HIGH"
PROFILE="standard"
TSA_URL=""
SEAL_ASICE=0
NO_BUNDLE=0
NO_CERT_BUNDLE=0
EXTERNAL_ANCHOR=""
RESUME_RUN=""
LUKS_KEYFILE=""
REDACT=0
VT_UPLOAD=0
PLASO_BG_PID=""
PLASO_WAITED=0
ORCH_ARGS=()

ID_RE='^[A-Za-z0-9._-]+$'
SEVERITY_RE='^(HIGH|MEDIUM|LOW)$'
PROFILE_RE='^(triage|standard|deep)$'

_need_arg() {
    [[ $# -ge 2 ]] || { log_err "Missing argument for $1"; exit 1; }
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-dependency-check)   SKIP_DEPCHECK=1; shift ;;
        --auto-install-deps)       AUTO_INSTALL_DEPS=1; shift ;;
        --skip-deep-scan)          SKIP_DEEP=1; shift ;;
        --skip-intrusion-scan)     SKIP_INTRUSION=1; shift ;;
        --skip-network-scan)       SKIP_NETWORK=1; shift ;;
        --skip-background-scan)    SKIP_BACKGROUND=1; shift ;;
        --skip-persistence-scan)   SKIP_PERSISTENCE=1; shift ;;
        --skip-containers-scan)    SKIP_CONTAINERS=1; shift ;;
        --skip-carving)            SKIP_CARVING=1; shift ;;
        --skip-suspicious-files)   SKIP_SUSPICIOUS=1; shift ;;
        --skip-antivirus)          SKIP_ANTIVIRUS=1; shift ;;
        --private-clamd)           PRIVATE_CLAMD=1; shift ;;
        --skip-plaso)              SKIP_PLASO=1; ORCH_ARGS+=(--skip-plaso); shift ;;
        --out|--out-dir)           _need_arg "$@"; OUT_DIR="$2"; shift 2 ;;
        --memory)                  _need_arg "$@"; MEMORY_IMG="$2"; shift 2 ;;
        --pcap)                    _need_arg "$@"; PCAP_IMG="$2"; shift 2 ;;
        --severity)                _need_arg "$@"; SEVERITY="$(echo "$2" | tr '[:lower:]' '[:upper:]')"; shift 2 ;;
        --profile)                 _need_arg "$@"; PROFILE="$2"; shift 2 ;;
        --tsa-url)                 _need_arg "$@"; TSA_URL="$2"; shift 2 ;;
        --seal-asice)              SEAL_ASICE=1; shift ;;
        --no-bundle)               NO_BUNDLE=1; shift ;;
        --no-cert-bundle)          NO_CERT_BUNDLE=1; shift ;;
        --external-anchor)         _need_arg "$@"; EXTERNAL_ANCHOR="$2"; shift 2 ;;
        --luks-keyfile)            _need_arg "$@"; LUKS_KEYFILE="$2"; shift 2 ;;
        --redact)                  REDACT=1; shift ;;
        --annotations)             _need_arg "$@"; ANNOTATIONS_JSON="$2"; shift 2 ;;
        --portable-bundle)         _need_arg "$@"; PORTABLE_BUNDLE="$2"; shift 2 ;;
        --vt-upload)               VT_UPLOAD=1; shift ;;
        --verify-run)              _need_arg "$@"; VERIFY_RUN="$2"; shift 2 ;;
        --resume)                  _need_arg "$@"; RESUME_RUN="$2"; shift 2 ;;
        --case-id)                 _need_arg "$@"; ORCH_ARGS+=(--case-id "$2"); shift 2 ;;
        --evidence-id)             _need_arg "$@"; ORCH_ARGS+=(--evidence-id "$2"); shift 2 ;;
        --examiner)                _need_arg "$@"; ORCH_ARGS+=(--examiner "$2"); shift 2 ;;
        --examiner-email)          _need_arg "$@"; ORCH_ARGS+=(--examiner-email "$2"); shift 2 ;;
        --domain)                  _need_arg "$@"; ORCH_ARGS+=(--domain "$2"); shift 2 ;;
        --yara-dir)                _need_arg "$@"; ORCH_ARGS+=(--yara-dir "$2"); shift 2 ;;
        --help|-h)                 show_help; exit 0 ;;
        *)                         ORCH_ARGS+=("$1"); shift ;;
    esac
done

# ---- Verify-run mode (independent, no root required, no image required) ----
if [[ -n "$VERIFY_RUN" ]]; then
    VERIFY_DIR="$(realpath "$VERIFY_RUN" 2>/dev/null || true)"
    [[ -d "$VERIFY_DIR" ]] || { log_err "Verify-run directory not found: $VERIFY_RUN"; exit 1; }
    VERIFY_PY="$TOOLKIT_ROOT/modules/reporting/verify_run_integrity.py"
    if [[ -f "$VERIFY_PY" ]]; then
        python3 "$VERIFY_PY" --run-dir "$VERIFY_DIR"
        exit $?
    else
        log_err "modules/reporting/verify_run_integrity.py missing — cannot verify."
        exit 1
    fi
fi

# ---- Resume mode: re-run report generation from an existing completed run ---
if [[ -n "${RESUME_RUN:-}" ]]; then
    RESUME_DIR="$(realpath "$RESUME_RUN" 2>/dev/null || true)"
    STATE="$RESUME_DIR/integrity/run_state.json"
    [[ -f "$STATE" ]] || STATE="$RESUME_DIR/run_state.json"
    [[ -f "$STATE" ]] || { log_err "run_state.json not found in $RESUME_DIR — cannot resume."; exit 1; }
    AUDIT_DIR="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("audit_dir",""))' "$STATE" 2>/dev/null)"
    # run_state.json's audit_dir may have been redacted (--redact) or moved.
    # Fall back to the v6.1 flat layout, then to a legacy forensic_audit_v4_*.
    if [[ -z "$AUDIT_DIR" || ! -d "$AUDIT_DIR" ]]; then
        if [[ -d "$RESUME_DIR/integrity" ]]; then
            AUDIT_DIR="$RESUME_DIR"
        else
            AUDIT_DIR="$(find "$RESUME_DIR" -maxdepth 1 -type d -name 'forensic_audit_v4_*' -print -quit 2>/dev/null)"
        fi
    fi
    [[ -n "$AUDIT_DIR" && -d "$AUDIT_DIR" ]] || { log_err "Audit dir not found in $RESUME_DIR (run_state.json redacted?) — cannot resume."; exit 1; }

    # Identity comes from run_state.json unless the CLI overrides it.
    EXAMINER_FROM_CLI=""; EMAIL_FROM_CLI=""; DOMAIN_FROM_CLI=""
    for ((i=0; i<${#ORCH_ARGS[@]}; i++)); do
        case "${ORCH_ARGS[$i]}" in
            --examiner)        EXAMINER_FROM_CLI="${ORCH_ARGS[$((i+1))]}" ;;
            --examiner-email)  EMAIL_FROM_CLI="${ORCH_ARGS[$((i+1))]}" ;;
            --domain)          DOMAIN_FROM_CLI="${ORCH_ARGS[$((i+1))]}" ;;
        esac
    done
    EXAMINER="${EXAMINER_FROM_CLI:-$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("examiner",""))' "$STATE" 2>/dev/null)}"
    EXAMINER_EMAIL="${EMAIL_FROM_CLI:-$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("examiner_email",""))' "$STATE" 2>/dev/null)}"
    ORG_SLUG="${DOMAIN_FROM_CLI:-$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("domain","dfir"))' "$STATE" 2>/dev/null)}"

    log_info "Resuming report generation from $AUDIT_DIR (no re-scan)..."
    RESUME_ARGS=(--audit-dir "$AUDIT_DIR" --domain "$ORG_SLUG")
    [[ -n "$EXAMINER" ]] && RESUME_ARGS+=(--examiner "$EXAMINER")
    [[ -n "$EXAMINER_EMAIL" ]] && RESUME_ARGS+=(--examiner-email "$EXAMINER_EMAIL")
    [[ -n "$ANNOTATIONS_JSON" && -f "$ANNOTATIONS_JSON" ]] && RESUME_ARGS+=(--annotations "$ANNOTATIONS_JSON")
    [[ -n "$PORTABLE_BUNDLE" ]] && RESUME_ARGS+=(--portable-bundle "$PORTABLE_BUNDLE")
    "$TOOLKIT_ROOT/scripts/regenerate_report.sh" "${RESUME_ARGS[@]}"
    exit $?
fi

# ---- Validate CLI arguments ------------------------------------------------
if [[ -z "${IMG_ARG:-}" ]]; then
    log_err "Missing required argument: <image.iso>"
    exit 1
fi

# Validate the positional values that follow identity flags.
for ((i=0; i<${#ORCH_ARGS[@]}; i++)); do
    key="${ORCH_ARGS[$i]}"
    val="${ORCH_ARGS[$((i+1))]:-}"
    case "$key" in
        --case-id)
            [[ "$val" =~ $ID_RE ]] || { log_err "--case-id must match $ID_RE: $val"; exit 1; }
            ;;
        --evidence-id)
            [[ "$val" =~ $ID_RE ]] || { log_err "--evidence-id must match $ID_RE: $val"; exit 1; }
            ;;
        --domain)
            [[ "$val" =~ $ID_RE ]] || { log_err "--domain must match $ID_RE: $val"; exit 1; }
            ;;
    esac
done

[[ "$SEVERITY" =~ $SEVERITY_RE ]] || { log_err "--severity must be HIGH|MEDIUM|LOW: $SEVERITY"; exit 1; }
[[ "$PROFILE" =~ $PROFILE_RE ]] || { log_err "--profile must be triage|standard|deep: $PROFILE"; exit 1; }

# ---- Root required for normal acquisition ----------------------------------
if [[ $EUID -ne 0 ]]; then
    log_err "Run with root privileges (sudo)."
    exit 1
fi

# ---------------------------------------------------------------------------
# Configuration (config.local.conf overrides config.conf; both git-ignored)
# ---------------------------------------------------------------------------

CONFIG_FILE=""
for _cf in "$TOOLKIT_ROOT/config/config.local.conf" "$TOOLKIT_ROOT/config.local.conf" "$TOOLKIT_ROOT/config/config.conf"; do
    [[ -f "$_cf" ]] && { CONFIG_FILE="$_cf"; break; }
done

get_cfg() {
    [[ -n "$CONFIG_FILE" ]] || return 1
    grep -E "^[[:space:]]*$1=" "$CONFIG_FILE" 2>/dev/null | tail -n1 \
        | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*$//; s/^"//; s/"$//'
}

# secrets.local.conf (0600) — optional local secret overrides, git-ignored.
# Canonical config/ first, legacy repository root as fallback.
SECRETS_FILE=""
for _sf in "$TOOLKIT_ROOT/config/secrets.local.conf" "$TOOLKIT_ROOT/secrets.local.conf"; do
    [[ -f "$_sf" ]] && { SECRETS_FILE="$_sf"; break; }
done
if [[ -n "$SECRETS_FILE" ]]; then
    SECRET_PERMS="$(stat -c %a "$SECRETS_FILE" 2>/dev/null || echo "")"
    if [[ "$SECRET_PERMS" != "600" ]]; then
        log_err "secrets.local.conf has permissions $SECRET_PERMS — must be 600."
        exit 1
    fi
    # shellcheck disable=SC1090
    source "$SECRETS_FILE"
fi

# `sudo` strips the caller's environment. If the API keys are still unset,
# pull them from the invoking user's ~/.bashrc (explicit `export KEY=...`
# lines only — we never source the whole file, so interactive guards and
# other shell code cannot leak into the forensic process).
if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    USER_HOME="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)"
    [[ -z "$USER_HOME" ]] && USER_HOME="/home/$SUDO_USER"
    USER_BASHRC="$USER_HOME/.bashrc"
    if [[ -z "${VT_API_KEY:-}" && -f "$USER_BASHRC" ]]; then
        VT_API_KEY="$(grep -E '^[[:space:]]*export[[:space:]]+VT_API_KEY=' "$USER_BASHRC" 2>/dev/null \
            | tail -n1 | sed -E "s/^[^=]*=[[:space:]]*//; s/^['\"]//; s/['\"]$//")"
        [[ -n "$VT_API_KEY" ]] && export VT_API_KEY
    fi
    if [[ -z "${OTX_API_KEY:-}" && -f "$USER_BASHRC" ]]; then
        OTX_API_KEY="$(grep -E '^[[:space:]]*export[[:space:]]+OTX_API_KEY=' "$USER_BASHRC" 2>/dev/null \
            | tail -n1 | sed -E "s/^[^=]*=[[:space:]]*//; s/^['\"]//; s/['\"]$//")"
        [[ -n "$OTX_API_KEY" ]] && export OTX_API_KEY
    fi
fi

# ---- Identity & case (CLI > config > interactive prompt) -------------------
EXAMINER="$(get_cfg examiner)"
EXAMINER_EMAIL="$(get_cfg examiner_email)"
CASE_ID="$(get_cfg case_id)"
EVIDENCE_ID="$(get_cfg evidence_id)"
DOMAIN="$(get_cfg org_slug)"; DOMAIN="${DOMAIN:-dfir}"

# Override from CLI args already collected in ORCH_ARGS.
for ((i=0; i<${#ORCH_ARGS[@]}; i++)); do
    case "${ORCH_ARGS[$i]}" in
        --case-id)      CASE_ID="${ORCH_ARGS[$((i+1))]}" ;;
        --evidence-id)  EVIDENCE_ID="${ORCH_ARGS[$((i+1))]}" ;;
        --examiner)     EXAMINER="${ORCH_ARGS[$((i+1))]}" ;;
        --examiner-email) EXAMINER_EMAIL="${ORCH_ARGS[$((i+1))]}" ;;
        --domain)       DOMAIN="${ORCH_ARGS[$((i+1))]}" ;;
    esac
done

if [[ -z "$EXAMINER" ]]; then
    read -r -p "Examiner / analyst name: " EXAMINER
fi
if [[ -z "$EXAMINER_EMAIL" ]]; then
    read -r -p "Examiner email: " EXAMINER_EMAIL
fi
BASE_RUNS="$(pwd)/runs"
if [[ -z "$CASE_ID" ]]; then
    NEXT_CASE="CASE-2026-001"
    while [[ -d "$BASE_RUNS" ]] && ls -d "$BASE_RUNS"/"${NEXT_CASE}"_* >/dev/null 2>&1; do
        if [[ "$NEXT_CASE" =~ ^(.*-)([0-9]+)$ ]]; then
            NEXT_CASE="$(printf '%s%03d' "${BASH_REMATCH[1]}" "$((10#${BASH_REMATCH[2]} + 1))")"
        else
            NEXT_CASE="${NEXT_CASE}-2"; break
        fi
    done
    read -r -p "Case / investigation ID [${NEXT_CASE}]: " CASE_ID
    CASE_ID="${CASE_ID:-$NEXT_CASE}"
fi
# NOTE: an explicitly provided --case-id is never silently renamed. Uniqueness
# comes from the timestamped RUN_DIR (${CASE_ID}_${START_SAFE}), not from
# mutating the analyst's case number.
if [[ -z "$EVIDENCE_ID" ]]; then
    NEXT_EV="EV-001"
    while [[ -d "$BASE_RUNS" ]] && grep -rqE "Evidence:[[:space:]]*${NEXT_EV}([^0-9]|$)" \
        "$BASE_RUNS"/*/reports/TRIAGE_SUMMARY.txt \
        "$BASE_RUNS"/*/integrity/CHAIN_OF_CUSTODY_VERIFICATION.txt \
        "$BASE_RUNS"/*/forensic_audit_v4_*/TRIAGE_SUMMARY.txt \
        "$BASE_RUNS"/*/forensic_audit_v4_*/01_integrity/CHAIN_OF_CUSTODY_VERIFICATION.txt 2>/dev/null; do
        if [[ "$NEXT_EV" =~ ^(.*-)([0-9]+)$ ]]; then
            NEXT_EV="$(printf '%s%03d' "${BASH_REMATCH[1]}" "$((10#${BASH_REMATCH[2]} + 1))")"
        else
            NEXT_EV="${NEXT_EV}-2"; break
        fi
    done
    read -r -p "Evidence ID [${NEXT_EV}]: " EVIDENCE_ID
    EVIDENCE_ID="${EVIDENCE_ID:-$NEXT_EV}"
fi
EXAMINER="${EXAMINER:-Unknown}"
EXAMINER_EMAIL="${EXAMINER_EMAIL:-unknown@localhost}"
ORG_SLUG="${DOMAIN:-dfir}"

# Final identity validation AFTER config/interactive prompts (the CLI-only
# validation above runs before config defaults are merged).
[[ "$CASE_ID" =~ $ID_RE ]] || { log_err "CASE_ID must match $ID_RE: $CASE_ID"; exit 1; }
[[ "$EVIDENCE_ID" =~ $ID_RE ]] || { log_err "EVIDENCE_ID must match $ID_RE: $EVIDENCE_ID"; exit 1; }
[[ "$ORG_SLUG" =~ $ID_RE ]] || { log_err "ORG_SLUG must match $ID_RE: $ORG_SLUG"; exit 1; }

# Append final identity values to ORCH_ARGS (last occurrence wins downstream).
ORCH_ARGS+=(--case-id "$CASE_ID" --evidence-id "$EVIDENCE_ID" \
            --examiner "$EXAMINER" --examiner-email "$EXAMINER_EMAIL" --domain "$ORG_SLUG")

# ---- Resolve caller-supplied paths to absolute BEFORE cd --------------------
_abs_path() {
    local p="$1"
    [[ -n "$p" ]] || { echo ""; return; }
    realpath "$p" 2>/dev/null || realpath -m "$p" 2>/dev/null || echo "$p"
}
IMG="$(_abs_path "$IMG_ARG")"
[[ -n "$OUT_DIR" ]] && OUT_DIR="$(realpath -m "$OUT_DIR" 2>/dev/null || echo "$OUT_DIR")"
# Extract --image-type / --yara-dir from the orchestrator args now (before cd)
# so relative paths still resolve against the invocation directory.
IMAGE_TYPE="${DFIR_IMAGE_TYPE:-}"
YARA_DIR=""
for ((i=0; i<${#ORCH_ARGS[@]}; i++)); do
    case "${ORCH_ARGS[$i]}" in
        --image-type) IMAGE_TYPE="${ORCH_ARGS[$((i+1))]}" ;;
        --yara-dir)   YARA_DIR="${ORCH_ARGS[$((i+1))]}" ;;
    esac
done
[[ -n "$YARA_DIR" ]] && YARA_DIR="$(_abs_path "$YARA_DIR")"
[[ -n "$MEMORY_IMG" ]] && MEMORY_IMG="$(_abs_path "$MEMORY_IMG")"
[[ -n "$PCAP_IMG" ]] && PCAP_IMG="$(_abs_path "$PCAP_IMG")"
[[ -n "$EXTERNAL_ANCHOR" ]] && EXTERNAL_ANCHOR="$(_abs_path "$EXTERNAL_ANCHOR")"
[[ -n "$LUKS_KEYFILE" ]] && LUKS_KEYFILE="$(_abs_path "$LUKS_KEYFILE")"
[[ -n "$ANNOTATIONS_JSON" ]] && ANNOTATIONS_JSON="$(_abs_path "$ANNOTATIONS_JSON")"
[[ -n "$PORTABLE_BUNDLE" ]] && PORTABLE_BUNDLE="$(realpath -m "$PORTABLE_BUNDLE" 2>/dev/null || echo "$PORTABLE_BUNDLE")"

# ---- Run directory ----------------------------------------------------------
START_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
START_SAFE="$(date -u +%Y%m%dT%H%M%SZ)"
WORKFLOW_START_EPOCH="$(date +%s)"
export DFIR_RUN_ID="$$"
RUN_DIR="${OUT_DIR:-$(pwd)/runs/${CASE_ID}_${START_SAFE}}"
mkdir -p "$RUN_DIR" || { log_err "Could not create run directory: $RUN_DIR"; exit 1; }

# Initialize the v6.1 layout IMMEDIATELY so every downstream reference uses the
# canonical DFIR_DIR_* paths (single source of truth: modules/core/layout.py).
eval "$(python3 "$TOOLKIT_ROOT/modules/core/layout.py" --emit-sh "$RUN_DIR" --mkdir)"
LOG_DIR="$DFIR_DIR_MODULE_LOGS"
DFIR_LOG="$DFIR_DIR_LOGS/run_full_forensics.log"
export DFIR_LOG
# Orchestration mode: every child script (scanners, check_config.sh,
# check_requirements.sh, main_audit.sh) collapses its standalone "===="
# banners into compact single lines beneath our phase/step headers.
export DFIR_ORCHESTRATED=1

SUDO_OWNER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
SUDO_GROUP="$(id -gn "$SUDO_OWNER" 2>/dev/null || echo "$SUDO_OWNER")"

fix_run_ownership() {
    chown -hR "$SUDO_OWNER:$SUDO_GROUP" "$RUN_DIR" 2>/dev/null || true
}

# Ensure both the runs/ parent (when root-owned) and the run directory are
# immediately owned by the invoking user while the script keeps root for
# reading 0600 evidence files inside the mounted ISO.
RUNS_PARENT="$(dirname "$RUN_DIR")"
if [[ "$(stat -c %U "$RUNS_PARENT" 2>/dev/null || echo '')" == "root" ]]; then
    chown "$SUDO_OWNER:$SUDO_GROUP" "$RUNS_PARENT" 2>/dev/null || true
fi
chown "$SUDO_OWNER:$SUDO_GROUP" "$RUN_DIR" 2>/dev/null || true

# Trap: always release mounts/loops/LVM, stop Plaso Docker, restore ownership.
_cleanup() {
    local rc=$?
    # Stop the live-progress heartbeat if one is still ticking.
    if [[ -n "${DFIR_HEARTBEAT_PID:-}" ]]; then
        kill "$DFIR_HEARTBEAT_PID" 2>/dev/null || true
        wait "$DFIR_HEARTBEAT_PID" 2>/dev/null || true
        DFIR_HEARTBEAT_PID=""
    fi
    umount_evidence 2>/dev/null || true
    rmdir "${MOUNT_ROOT:-}" 2>/dev/null || true
    rm -rf "$RUN_DIR"/.vault_tmp_* 2>/dev/null || true
    # Reap a still-running background Plaso job BEFORE its Docker containers are
    # stopped below, so its own EXIT/TERM trap releases /dev/shm staging first.
    if [[ -n "${PLASO_BG_PID:-}" ]]; then
        kill "$PLASO_BG_PID" 2>/dev/null || true
        wait "$PLASO_BG_PID" 2>/dev/null || true
    fi
    # Stop any Plaso Docker container this run started (best effort), scoped to
    # this run's ID so a concurrent run's containers are never touched.
    if command -v docker >/dev/null 2>&1; then
        docker ps --filter "name=dfir_plaso_.*_${DFIR_RUN_ID}" -q 2>/dev/null \
            | xargs -r docker stop >/dev/null 2>&1 || true
    fi
    fix_run_ownership 2>/dev/null || true
    return $rc
}
trap _cleanup EXIT
trap 'mnt_warn "Interrupted — cleaning up..."; _cleanup; exit 130' INT
trap 'mnt_warn "Terminated — cleaning up..."; _cleanup; exit 143' TERM

cd "$RUN_DIR" || { log_err "Could not enter run directory: $RUN_DIR"; exit 1; }

# ---------------------------------------------------------------------------
# Module inventory + executability check
# ---------------------------------------------------------------------------
ORCH="$TOOLKIT_ROOT/modules/scanners/main_audit.sh"
DEEP_SCAN="$TOOLKIT_ROOT/modules/scanners/scan_hidden_access_and_shells.sh"
INT_SCAN="$TOOLKIT_ROOT/modules/scanners/scan_intrusion_vm_timeline.sh"
NET_SCAN="$TOOLKIT_ROOT/modules/scanners/scan_network_traffic_logs.sh"
BG_SCAN="$TOOLKIT_ROOT/modules/scanners/scan_background_execution.sh"
PERSIST_SCAN="$TOOLKIT_ROOT/modules/scanners/analyze_persistence_autoruns.sh"
CONT_SCAN="$TOOLKIT_ROOT/modules/scanners/analyze_containers_boot.sh"
CARVE_SCAN="$TOOLKIT_ROOT/modules/scanners/carve_deleted_files.sh"
FINDINGS_INDEX="$TOOLKIT_ROOT/modules/reporting/generate_findings_index.py"
SUSPICIOUS_FILES="$TOOLKIT_ROOT/modules/scanners/analyze_suspicious_files.sh"
AV_SCAN="$TOOLKIT_ROOT/modules/scanners/scan_antivirus.sh"
PLASO_SCAN="$TOOLKIT_ROOT/modules/scanners/run_plaso_timeline.sh"
COMP_IND="$TOOLKIT_ROOT/modules/scanners/scan_compromise_indicators.sh"
RS_SCAN="$TOOLKIT_ROOT/modules/scanners/scan_reverse_shells.sh"
VM_SCAN="$TOOLKIT_ROOT/modules/scanners/scan_vm_images.sh"
PKG_SCAN="$TOOLKIT_ROOT/modules/scanners/scan_packages_cve.sh"
APT_IND="$TOOLKIT_ROOT/modules/intel/apt_indicators.py"
VT_LOOKUP="$TOOLKIT_ROOT/modules/intel/virustotal_lookup.py"
IOC_EXT="$TOOLKIT_ROOT/modules/intel/extract_iocs.py"
TL_RECON="$TOOLKIT_ROOT/modules/intel/attack_timeline.py"
SIGMA_EXP="$TOOLKIT_ROOT/modules/intel/sigma_export.py"
OPT_ANAL="$TOOLKIT_ROOT/modules/intel/optional_analyses.py"
HTML_GEN="$TOOLKIT_ROOT/modules/reporting/generate_html_report.py"
VERIFY_PY="$TOOLKIT_ROOT/modules/reporting/verify_run_integrity.py"

REQUIRED_SH=("$ORCH" "$DEEP_SCAN" "$INT_SCAN" "$NET_SCAN" "$BG_SCAN" "$PERSIST_SCAN" \
             "$CONT_SCAN" "$CARVE_SCAN" "$SUSPICIOUS_FILES" "$AV_SCAN" "$PLASO_SCAN" \
             "$COMP_IND" "$RS_SCAN" "$VM_SCAN" "$PKG_SCAN")

# chmod +x every modules/*.sh so the toolkit stays executable, then verify
# every required module is present and runnable.
for shf in "$TOOLKIT_ROOT"/modules/*/*.sh "$TOOLKIT_ROOT"/scripts/*.sh; do
    [[ -f "$shf" ]] && chmod +x "$shf" 2>/dev/null || true
done
for req in "${REQUIRED_SH[@]}"; do
    if [[ ! -x "$req" ]]; then
        log_err "Required script missing or not executable: $req"
        log_info "Fix: sudo chmod +x $req  (and check_requirements.sh --install)"
        exit 1
    fi
done

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
# Workflow/module logs live under the run directory. LOG_DIR / DFIR_LOG were
# initialized from layout.py right after the run directory was created.
fix_run_ownership 2>/dev/null || true

log_rule
log_phase_banner " DFIR TOOLKIT v1.0 — AUTOMATED FORENSIC WORKFLOW"
log_info "Start (UTC):       $START_UTC"
log_info "Image:             $IMG"
log_info "Scripts:           $SCRIPT_DIR"
log_info "Run dir:           $RUN_DIR"
log_info "Log file:          $DFIR_LOG"
log_info "Profile:           $PROFILE    Severity: $SEVERITY"

# Pre-flight: surface API-key availability BEFORE any scanning starts (values
# are never printed, only their presence).
if [[ -n "${VT_API_KEY:-}" ]]; then
    log_info "VT_API_KEY:        SET (masked)"
else
    log_warn "VT_API_KEY:        MISSING (set VT_API_KEY or add it to secrets.local.conf)"
fi
if [[ -n "${OTX_API_KEY:-}" ]]; then
    log_info "OTX_API_KEY:       SET (masked)"
else
    log_warn "OTX_API_KEY:       MISSING (set OTX_API_KEY or add it to secrets.local.conf)"
fi
log_rule

# ---------------------------------------------------------------------------
# Orchestration helpers: heartbeat, module runner (shell + python), Plaso wait,
# and the secondary-scanner stage runner. Defined BEFORE the phase execution
# below so every phase can log a clean step line + elapsed time.
# ---------------------------------------------------------------------------
# _heartbeat <label> <start_epoch> [log_file]
# pv-style, in-place progress line (spinner + elapsed mm:ss) — replaces the old
# "... still running (Ns elapsed)" log spam. Prints ONLY to an interactive
# terminal. When a log_file is given, the spinner only animates while that log
# is EMPTY or has been QUIET (unchanged size) for >= 10 seconds — a busy module
# streaming output does not need a heartbeat on top of its own output.
_heartbeat() {
    local label="$1" start_ts="$2" log_file="${3:-}"
    local spinner='|/-\' i=0 now elapsed mm ss size last_size=-1 quiet_since=0
    local c_spin c_label c_time c_dim c_reset
    [[ -t 1 ]] || return 0
    c_spin=$'\033[1;36m'; c_label=$'\033[0;36m'; c_time=$'\033[1;33m'
    c_dim=$'\033[2m';       c_reset=$'\033[0m'
    while :; do
        sleep 1
        now=$(date +%s)
        elapsed=$((now - start_ts))
        mm=$((elapsed / 60)); ss=$((elapsed % 60))
        i=$(( (i + 1) % 4 ))
        if [[ -n "$log_file" ]]; then
            size="$(stat -c %s "$log_file" 2>/dev/null || echo 0)"
            if [[ "$size" == "$last_size" ]]; then
                # Only draw once the log has been quiet for >= 10s.
                [[ $((now - quiet_since)) -ge 10 ]] || continue
            else
                last_size="$size"; quiet_since="$now"; continue
            fi
        fi
        # Clear the line first, then redraw so shorter labels never leave
        # leftovers; every segment is colored (no plain-white text).
        printf "\r\033[2K  %b%s%b %b%-30s%b %b%02d:%02d%b %belapsed%b" \
            "$c_spin" "${spinner:$i:1}" "$c_reset" \
            "$c_label" "$label" "$c_reset" \
            "$c_time" "$mm" "$ss" "$c_reset" \
            "$c_dim" "$c_reset"
    done
}

_fmt_secs() {
    local s="${1:-0}"
    printf '%dm%02ds' "$(( s / 60 ))" "$(( s % 60 ))"
}

run_module() {
    # run_module <step_id> <log_name> <label> <cmd...>
    # Streams stdout/stderr to BOTH the console (live progress) and the log
    # file, preserving the command's exact exit code via PIPESTATUS. The exact
    # command line is recorded at the top of the log file for forensic
    # traceability; a pv-style heartbeat keeps a single progress line moving
    # during long quiet steps (ClamAV/YARA/Plaso/foremost/SHA-512).
    local step_id="$1" log_name="$2" label="$3"; shift 3
    local log_file="$LOG_DIR/${log_name}.log"
    local start_ts hb_pid rc mm ss elapsed
    {
        printf '%s\n' "STEP_ID:   $step_id"
        printf '%s\n' "LABEL:     $label"
        printf '%s\n' "COMMAND:   $*"
        printf '%s\n' "START_UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf '%s\n' "----------------------------------------------------------------------------"
    } > "$log_file"
    log_step "[$step_id] $label"
    export DFIR_STEP_ID="$step_id"
    start_ts=$(date +%s)
    _heartbeat "$log_name" "$start_ts" "$log_file" &
    hb_pid=$!
    DFIR_HEARTBEAT_PID=$hb_pid
    "$@" 2>&1 | tee -a "$log_file"
    rc=${PIPESTATUS[0]}
    kill "$hb_pid" 2>/dev/null || true
    wait "$hb_pid" 2>/dev/null || true
    DFIR_HEARTBEAT_PID=""
    [[ -t 1 ]] && printf "\r\033[2K"
    fix_run_ownership 2>/dev/null || true
    elapsed=$(( $(date +%s) - start_ts ))
    mm=$(( elapsed / 60 )); ss=$(( elapsed % 60 ))
    if [[ $rc -eq 0 ]]; then
        log_ok "[$step_id] $label — OK (${mm}m${ss}s)"
    else
        log_warn "[$step_id] $label — RC=$rc (${mm}m${ss}s) -> $log_file"
    fi
    return $rc
}

run_py_module() {
    # run_py_module <step_id> <log_name> <label> <cmd...>
    # Same as run_module; callers pass the interpreter explicitly (e.g.
    # "python3 module.py ..."), so we must NOT prepend another "python3".
    local step_id="$1" log_name="$2" label="$3"; shift 3
    local log_file="$LOG_DIR/${log_name}.log"
    local start_ts hb_pid rc mm ss elapsed
    {
        printf '%s\n' "STEP_ID:   $step_id"
        printf '%s\n' "LABEL:     $label"
        printf '%s\n' "COMMAND:   $*"
        printf '%s\n' "START_UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        printf '%s\n' "----------------------------------------------------------------------------"
    } > "$log_file"
    log_step "[$step_id] $label"
    export DFIR_STEP_ID="$step_id"
    start_ts=$(date +%s)
    _heartbeat "$log_name" "$start_ts" "$log_file" &
    hb_pid=$!
    DFIR_HEARTBEAT_PID=$hb_pid
    "$@" 2>&1 | tee -a "$log_file"
    rc=${PIPESTATUS[0]}
    kill "$hb_pid" 2>/dev/null || true
    wait "$hb_pid" 2>/dev/null || true
    DFIR_HEARTBEAT_PID=""
    [[ -t 1 ]] && printf "\r\033[2K"
    fix_run_ownership 2>/dev/null || true
    elapsed=$(( $(date +%s) - start_ts ))
    mm=$(( elapsed / 60 )); ss=$(( elapsed % 60 ))
    if [[ $rc -eq 0 ]]; then
        log_ok "[$step_id] $label — OK (${mm}m${ss}s)"
    else
        log_warn "[$step_id] $label — RC=$rc (${mm}m${ss}s) -> $log_file"
    fi
    return $rc
}

_wait_plaso() {
    [[ "$PLASO_WAITED" -eq 1 ]] && return 0
    [[ -z "${PLASO_BG_PID:-}" ]] && { PLASO_WAITED=1; return 0; }
    local rc_plaso=0 hb_pid=""
    if kill -0 "$PLASO_BG_PID" 2>/dev/null; then
        _heartbeat "plaso_supertimeline" "$(date +%s)" "$LOG_DIR/plaso_supertimeline.log" &
        hb_pid=$!
        DFIR_HEARTBEAT_PID=$hb_pid
        wait "$PLASO_BG_PID"; rc_plaso=$?
        kill "$hb_pid" 2>/dev/null || true
        wait "$hb_pid" 2>/dev/null || true
        DFIR_HEARTBEAT_PID=""
        [[ -t 1 ]] && printf "\r\033[2K"
    else
        wait "$PLASO_BG_PID" 2>/dev/null; rc_plaso=$?
    fi
    local PLASO_ROWS=0 status="OK"
    [[ -f "$DFIR_DIR_RAW_TIMELINES/timeline.csv" ]] && PLASO_ROWS="$(wc -l < "$DFIR_DIR_RAW_TIMELINES/timeline.csv" 2>/dev/null || echo 0)"
    [[ "$rc_plaso" -eq 0 ]] || status="WARN"
    printf '%s,14,plaso_supertimeline,%s,%s,%s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$status" "$rc_plaso" \
        "async_plaso rc=$rc_plaso rows=$PLASO_ROWS" \
        >> "$DFIR_DIR_INTEGRITY/MODULE_EXECUTION_AUDIT.csv" 2>/dev/null || true
    sed -i "s|^21\. Plaso.*|21. Plaso timeline.csv rows:                        $PLASO_ROWS|" \
        "$DFIR_DIR_REPORTS/TRIAGE_SUMMARY.txt" 2>/dev/null || true
    PLASO_WAITED=1
    if [[ "$rc_plaso" -eq 0 ]]; then
        log_ok "Plaso super-timeline background job finished (rc=0 rows=$PLASO_ROWS)"
    else
        log_warn "Plaso super-timeline background job finished (rc=$rc_plaso rows=$PLASO_ROWS)"
    fi
}

_sec_out() {
    # $1 = legacy stage number, $2 = legacy subdir basename, $3 = canonical domain (upper)
    if [[ "${DFIR_LAYOUT_IS_LEGACY:-0}" == "1" ]]; then
        printf '%s/%s' "$AUDIT_DIR" "$2"
    else
        local var="DFIR_DIR_$3"
        printf '%s' "${!var}"
    fi
}

run_stage() {
    # run_stage <step_id> <legacy_no> <stage_name> <label> <script> [args...]
    # Secondary scanners work on the pre-mounted evidence root (--root), NOT the
    # raw image. Only carving (and MBR checks) ever need --iso. legacy_no only
    # selects the canonical DFIR_DIR_* output domain (path contract unchanged).
    local step_id="$1" legacy_no="$2" stage_name="$3" label="$4" script="$5"; shift 5
    [[ -z "$script" || ! -x "$script" ]] && { log_warn "SKIP [$step_id] $label: $script missing/not executable"; return 0; }
    local domain=""
    case "$legacy_no" in
        15) domain="PERSISTENCE" ;;
        16) domain="NETWORK" ;;
        17) domain="NETWORK" ;;
        19) domain="BACKGROUND_EXECUTION" ;;
        20) domain="PERSISTENCE" ;;
        21) domain="BOOT_KERNEL" ;;
        22) domain="RAW_CARVED" ;;
        23) domain="FILESYSTEM" ;;
        24) domain="ANTIVIRUS" ;;
    esac
    local out_dir
    if [[ -z "$domain" ]]; then
        out_dir="$AUDIT_DIR/$(printf '%02d_%s' "$legacy_no" "$stage_name")"
    else
        out_dir="$(_sec_out "$legacy_no" "$(printf '%02d_%s' "$legacy_no" "$stage_name")" "$domain")"
    fi
    mkdir -p "$out_dir"
    run_module "$step_id" "$(basename "$script" .sh 2>/dev/null || basename "$script" .py)" "$label" \
        "$script" --root "$EVIDENCE_ROOT" --image-type "$IMAGE_TYPE" --out "$out_dir" "$@"
}

# ---------------------------------------------------------------------------
# [PHASE 1/6] PRE-FLIGHT & EVIDENCE ACQUISITION
# ---------------------------------------------------------------------------
CHECK_REQ="$TOOLKIT_ROOT/scripts/check_requirements.sh"
CHECK_CONFIG="$TOOLKIT_ROOT/scripts/check_config.sh"

PHASE1_START=$(date +%s)
log_phase 1 6 "PRE-FLIGHT & EVIDENCE ACQUISITION"

# ---- 1.1 Configuration & Dependency Check ---------------------------------
if [[ $SKIP_DEPCHECK -eq 0 ]]; then
    if [[ -x "$CHECK_CONFIG" ]]; then
        run_module "1.1" check_config "Configuration & Dependency Check" \
            "$CHECK_CONFIG" || log_warn "Configuration check produced warnings."
    fi

    if [[ $AUTO_INSTALL_DEPS -eq 1 ]]; then
        if [[ -x "$CHECK_REQ" ]]; then
            run_module "1.1" check_requirements "Dependency/Rules/AV Database Check (auto-install)" \
                "$CHECK_REQ" --install \
                || log_warn "Dependency check produced warnings — continuing."
        fi
    else
        if [[ -x "$CHECK_REQ" ]]; then
            if [[ -t 0 ]]; then
                # Interactive terminal: ask install-or-continue / update-or-continue.
                run_module "1.1" check_requirements "Dependency/Rules/AV Database Check" \
                    "$CHECK_REQ" || log_warn "Dependency check produced warnings — continuing."
            else
                # CI / Docker / piped stdin: never stall on a prompt.
                run_module "1.1" check_requirements "Dependency/Rules/AV Database Check" \
                    "$CHECK_REQ" --no-prompt || log_warn "Dependency check produced warnings — continuing."
            fi
        fi
    fi
else
    log_warn "[1.1] Dependency/rules check SKIPPED (--skip-dependency-check)."
fi

# ---- 1.2 Read-Only Evidence Mount -----------------------------------------
[[ -n "$IMG" && -f "$IMG" ]] || { log_err "Image file not found: $IMG_ARG"; exit 1; }

# Keep the active read-only mountpoint OUTSIDE $RUN_DIR so the run directory
# contains strictly case outputs and never holds a live mount.
MOUNT_ROOT="/mnt/dfir_mount_${START_SAFE}_$$"
mkdir -p "$MOUNT_ROOT"

log_section "1.2" "Read-Only Evidence Mount"
export DFIR_LUKS_KEYFILE="${LUKS_KEYFILE:-}"
# IMPORTANT: call mount_evidence() DIRECTLY (no command substitution). A
# `$(...)` subshell would discard DFIR_MOUNT_POINTS/DFIR_LOOP_DEVICES/
# DFIR_IMAGE_TYPE and break umount_evidence() cleanup.
mount_evidence "$IMG" "$MOUNT_ROOT" "$IMAGE_TYPE" \
    || { log_err "Failed to mount evidence image: $IMG"; exit 1; }
EVIDENCE_ROOT="${DFIR_EVIDENCE_ROOT:-}"
IMAGE_TYPE="${DFIR_IMAGE_TYPE:-$IMAGE_TYPE}"
log_ok "Evidence root: $EVIDENCE_ROOT (type=$IMAGE_TYPE)"
PHASE1_SECS=$(( $(date +%s) - PHASE1_START ))

# ---------------------------------------------------------------------------
# [PHASE 2/6] CORE 16-MODULE AUDIT & SUPER-TIMELINE
# ---------------------------------------------------------------------------
PHASE2_START=$(date +%s)
log_phase 2 6 "CORE 16-MODULE AUDIT & SUPER-TIMELINE"

# ---- 2.1 Core 16-Module Forensic Audit ------------------------------------
# Decide whether Plaso runs asynchronously (in parallel with Phases 3-5)
# instead of synchronously inside the main audit. It is deferred only when the
# profile is not triage, --skip-plaso is absent, Docker + the log2timeline/plaso
# image are present, and the shared runner is executable.
ASYNC_PLASO=0
if [[ "$PROFILE" != "triage" && "$SKIP_PLASO" -eq 0 ]] \
   && command -v docker >/dev/null 2>&1 \
   && docker image inspect log2timeline/plaso >/dev/null 2>&1 \
   && [[ -x "$PLASO_SCAN" ]]; then
    ASYNC_PLASO=1
fi

ORCH_STAGE2_ARGS=(--root "$EVIDENCE_ROOT" --image-type "$IMAGE_TYPE" --profile "$PROFILE" \
                  --severity "$SEVERITY" --run-dir "$RUN_DIR")
[[ "$ASYNC_PLASO" -eq 1 ]] && ORCH_STAGE2_ARGS+=(--defer-plaso)
ORCH_STAGE2_ARGS+=("${ORCH_ARGS[@]}")
run_module "2.1" 01_main_audit "Core 16-Module Forensic Audit" \
    "$ORCH" "$IMG" "${ORCH_STAGE2_ARGS[@]}"
rc_orch=$?

# ---- 2.2 Plaso Super-Timeline (async background launch) --------------------
# Launch Plaso asynchronously right after the main audit so its heavy
# super-timeline build overlaps with the lightweight Phase 3-5 scanners. Worker
# count is halved so concurrent scanners stay responsive; run_plaso_timeline.sh
# additionally caps workers by free RAM and stages SQLite temp files in /dev/shm.
if [[ "$ASYNC_PLASO" -eq 1 ]]; then
    MEM_AVAIL_MB="$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
    PLASO_BG_WORKERS=$(( NPROC > 2 ? NPROC / 2 : 1 ))
    "$PLASO_SCAN" --root "$EVIDENCE_ROOT" --out "$DFIR_DIR_RAW_TIMELINES" \
        --run-id "${DFIR_RUN_ID}" --max-workers "$PLASO_BG_WORKERS" \
        > "$LOG_DIR/plaso_supertimeline.log" 2>&1 &
    PLASO_BG_PID=$!
    log_info "Plaso super-timeline running in background (pid=$PLASO_BG_PID, workers<=$PLASO_BG_WORKERS -> $LOG_DIR/plaso_supertimeline.log)"
else
    log_info "[2.2] Plaso super-timeline: SKIP (--skip-plaso, triage profile, or Docker/log2timeline unavailable)"
fi

# v6.1 flat layout: the run dir IS the audit dir. Keep legacy auto-detection
# for v6.0 runs that still emit forensic_audit_v4_*.
AUDIT_DIR="$(find "$RUN_DIR" -maxdepth 1 -type d -name 'forensic_audit_v4_*' -print -quit)"
if [[ -n "$AUDIT_DIR" && -d "$AUDIT_DIR" ]]; then
    :
else
    AUDIT_DIR="$RUN_DIR"
fi
log_ok "Audit dir: $AUDIT_DIR"

# Canonical v6.1 layout exports; layout.py auto-detects legacy v6.0 runs.
eval "$(python3 "$TOOLKIT_ROOT/modules/core/layout.py" --emit-sh "$RUN_DIR" --mkdir)"

PHASE2_SECS=$(( $(date +%s) - PHASE2_START ))

# ---------------------------------------------------------------------------
# [PHASE 3/6] DEEP HOST & PERSISTENCE SCANNERS
# ---------------------------------------------------------------------------
PHASE3_START=$(date +%s)
log_phase 3 6 "DEEP HOST & PERSISTENCE SCANNERS"

# --profile triage  : skip Plaso (handled in the main audit), full AV/YARA,
#                     carving and VM analysis.
# --profile standard: run the full AV/YARA scan (only triage skips it) but
#                     skip deleted-file carving and VM image analysis.
# --profile deep    : run everything.
if [[ "$SKIP_DEEP" -eq 0 ]]; then
    DEEP_ARGS=()
    [[ -n "$YARA_DIR" ]] && DEEP_ARGS+=(--yara-dir "$YARA_DIR")
    run_stage "3.1" 15 deep_scan_hidden "Hidden Access & Reverse Shell Deep Scan" "$DEEP_SCAN" "${DEEP_ARGS[@]}" || true
fi
[[ "$SKIP_INTRUSION" -eq 0 ]] && run_stage "3.2" 16 intrusion_vm_timeline "Intrusion, VM & Login Timeline" "$INT_SCAN"  || true
[[ "$SKIP_NETWORK" -eq 0 ]] && run_stage "3.3" 17 network_traffic_logs "Network & Log Deep Analysis" "$NET_SCAN"     || true
[[ "$SKIP_BACKGROUND" -eq 0 ]] && run_stage "3.4" 19 background_execution "Background Activity, Scheduling, DNS & Logs" "$BG_SCAN"    || true
[[ "$SKIP_PERSISTENCE" -eq 0 ]] && run_stage "3.5" 20 persistence_autoruns "Autoruns & Persistence Consolidated Report" "$PERSIST_SCAN" || true
[[ "$SKIP_CONTAINERS" -eq 0 ]] && run_stage "3.6" 21 containers_boot "Containers, Boot & Memory Artifacts" "$CONT_SCAN"  || true

# Carving: SquashFS has no slack; otherwise only --profile deep (or explicit).
if [[ "$IMAGE_TYPE" == "squashfs" ]]; then
    log_info "[3.7] SquashFS live image — file carving is N/A (no deleted-file slack)."
    mkdir -p "$DFIR_DIR_RAW_CARVED"
    echo "N/A (SquashFS live image — no deleted-file slack)" > "$DFIR_DIR_RAW_CARVED/NOT_RUN.txt"
elif [[ "$SKIP_CARVING" -eq 0 && "$PROFILE" == "deep" ]]; then
    # Carving needs the raw block device (--iso), not the mounted root.
    run_stage "3.7" 22 carved_files "Deleted File Carving" "$CARVE_SCAN" --iso "$IMG" || true
elif [[ "$SKIP_CARVING" -eq 0 ]]; then
    log_info "[3.7] Profile $PROFILE skips deleted-file carving (use --profile deep)."
    mkdir -p "$DFIR_DIR_RAW_CARVED"
    echo "N/A (profile=$PROFILE; carving runs only in --profile deep)" > "$DFIR_DIR_RAW_CARVED/NOT_RUN.txt"
fi

[[ "$SKIP_SUSPICIOUS" -eq 0 ]] && run_stage "3.8" 23 suspicious_files "Suspicious & Misplaced Files" "$SUSPICIOUS_FILES" || true

PHASE3_SECS=$(( $(date +%s) - PHASE3_START ))

# ---------------------------------------------------------------------------
# [PHASE 4/6] MALWARE & COMPROMISE HUNT
# ---------------------------------------------------------------------------
PHASE4_START=$(date +%s)
log_phase 4 6 "MALWARE & COMPROMISE HUNT"

# ---- 4.1 Antivirus, YARA & Rootkit Scan ------------------------------------
# Full AV/YARA: heavy — runs in BOTH standard and deep; only triage skips it.
if [[ "$SKIP_ANTIVIRUS" -eq 0 && "$PROFILE" != "triage" ]]; then
    # RAM gate: ClamAV + YARA are memory-hungry; if less than 14 GiB is free,
    # wait for the background Plaso job first so the three never contend for
    # RAM/swap. With >= 14 GiB free, the AV/YARA scan overlaps with Plaso.
    MEM_AVAIL_MB="$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
    if [[ "$MEM_AVAIL_MB" -lt 14336 ]]; then
        _wait_plaso
    fi
    AV_ARGS=(--profile "$PROFILE")
    [[ -n "$YARA_DIR" ]] && AV_ARGS+=(--yara-dir "$YARA_DIR")
    [[ "$PRIVATE_CLAMD" -eq 1 ]] && AV_ARGS+=(--private-clamd)
    run_stage "4.1" 24 antivirus "Antivirus, YARA & Rootkit Scan" "$AV_SCAN" "${AV_ARGS[@]}" || true
elif [[ "$SKIP_ANTIVIRUS" -eq 0 ]]; then
    log_info "[4.1] Profile triage skips full AV/YARA scan (use --profile standard|deep)."
    mkdir -p "$DFIR_DIR_ANTIVIRUS"
    echo "N/A (profile=triage skips full AV/YARA; runs in standard|deep)" > "$DFIR_DIR_ANTIVIRUS/NOT_RUN.txt"
fi

# Sync the real AV/YARA counts into the triage summary (lines 19/20).
YARA24="$(_sec_out 24 "24_antivirus" "ANTIVIRUS")/02_yara_full_scan.txt"
CLAM24="$(_sec_out 24 "24_antivirus" "ANTIVIRUS")/01_clamav_full_scan.txt"
YARA24_CNT=$(grep -cE '^[A-Za-z_][A-Za-z0-9_]* /' "$YARA24" 2>/dev/null || echo 0)
CLAM24_CNT=$(grep -E ' FOUND$' "$CLAM24" 2>/dev/null | grep -viE '(^|\.)(PUA|UNOFFICIAL|SANDBOX|HEURISTICS?)(\b|$)' | grep -c . || echo 0)
# Pattern-anchored edits (never line numbers — the triage header is 9 lines
# long, so `19s`/`20s` would overwrite the wrong rows).
sed -i "s|^19\. YARA.*|19. YARA hits (all layers):                         $YARA24_CNT|" "$DFIR_DIR_REPORTS/TRIAGE_SUMMARY.txt" 2>/dev/null || true
sed -i "s|^20\. ClamAV.*|20. ClamAV hits:                                    $CLAM24_CNT|" "$DFIR_DIR_REPORTS/TRIAGE_SUMMARY.txt" 2>/dev/null || true

# ---- 4.2 Advanced Compromise Indicators ------------------------------------
[[ -x "$COMP_IND" ]] && run_module "4.2" compromise_hunt "Advanced Compromise Indicators" \
    "$COMP_IND" --root "$EVIDENCE_ROOT" --iso "$IMG" --image-type "$IMAGE_TYPE" \
    --out "$(_sec_out 0 "26_compromise_hunt" "COMPROMISE_HUNT")" || true

# ---- 4.3 Exhaustive Reverse-Shell Detection --------------------------------
[[ -x "$RS_SCAN" ]]  && run_module "4.3" reverse_shells "Exhaustive Reverse-Shell Detection" \
    "$RS_SCAN"  --root "$EVIDENCE_ROOT" --image-type "$IMAGE_TYPE" \
    --out "$(_sec_out 0 "27_reverse_shells" "PERSISTENCE")" || true

# ---- 4.4 Nested VM Image Analysis ------------------------------------------
if [[ "$PROFILE" != "deep" ]]; then
    log_info "[4.4] Profile $PROFILE skips VM image analysis (use --profile deep)."
    mkdir -p "$DFIR_DIR_BOOT_KERNEL"
    echo "N/A (profile=$PROFILE skips VM image analysis; runs in --profile deep)" > "$DFIR_DIR_BOOT_KERNEL/vm_analysis_NOT_RUN.txt"
else
    [[ -x "$VM_SCAN" ]] && run_module "4.4" vm_analysis "Nested VM Image Analysis" \
        "$VM_SCAN"   --root "$EVIDENCE_ROOT" --image-type "$IMAGE_TYPE" \
        --out "$(_sec_out 0 "28_vm_analysis" "BOOT_KERNEL")" || true
fi

# ---- 4.5 Package Versions & Critical Binary Baseline -----------------------
[[ -x "$PKG_SCAN" ]] && run_module "4.5" packages_cve "Package Versions & Critical Binary Baseline" \
    "$PKG_SCAN"  --root "$EVIDENCE_ROOT" --image-type "$IMAGE_TYPE" \
    --out "$(_sec_out 0 "29_packages_cve" "BINARIES_ELF")" || true

PHASE4_SECS=$(( $(date +%s) - PHASE4_START ))

# ---------------------------------------------------------------------------
# [PHASE 5/6] PROVENANCE, DEEP ANALYZERS & THREAT INTELLIGENCE
# ---------------------------------------------------------------------------
PHASE5_START=$(date +%s)
log_phase 5 6 "PROVENANCE, DEEP ANALYZERS & THREAT INTELLIGENCE"

# ---- 5.1 Snapshot Provenance & Tool Exclusions ----------------------------
# These read the LIVE evidence root, so they run BEFORE the final unmount and,
# crucially, BEFORE attack_timeline.py so timeline correlation gets the exact
# snapshot year.
SNAP_TS="$TOOLKIT_ROOT/modules/analyzers/verify_snapshot_timestamp.py"
SNAP_EXC="$TOOLKIT_ROOT/modules/analyzers/detect_snapshot_exclusions.py"
if [[ -f "$SNAP_TS" ]]; then
    SNAP_ARGS=(--root "$EVIDENCE_ROOT" --out "$DFIR_DIR_INTEGRITY" --audit-dir "$AUDIT_DIR")
    [[ -n "$EXTERNAL_ANCHOR" ]] && SNAP_ARGS+=(--external-anchor "$EXTERNAL_ANCHOR")
    run_py_module "5.1" snapshot_timestamp "Snapshot Provenance & Tool Exclusions" \
        python3 "$SNAP_TS" "${SNAP_ARGS[@]}"
fi
if [[ -f "$SNAP_EXC" ]]; then
    run_py_module "5.1" snapshot_exclusions "Snapshot Tool Exclusions" \
        python3 "$SNAP_EXC" --root "$EVIDENCE_ROOT" --out "$DFIR_DIR_INTEGRITY"
fi

# ---- 5.2 Live-Root Deep Python Analyzers -----------------------------------
SECRETS_AUDIT="$TOOLKIT_ROOT/modules/analyzers/audit_exposed_secrets.py"
PHYS_ART="$TOOLKIT_ROOT/modules/analyzers/analyze_physical_location_artifacts.py"
HIDDEN_PERS="$TOOLKIT_ROOT/modules/analyzers/analyze_hidden_persistence.py"
[[ -f "$SECRETS_AUDIT" ]] && run_py_module "5.2a" secrets_hygiene "Exposed Secrets Audit" python3 "$SECRETS_AUDIT" \
    --root "$EVIDENCE_ROOT" --out "$(_sec_out 0 "31_exposed_secrets" "AUTH_IDENTITY")"
[[ -f "$PHYS_ART" ]] && run_py_module "5.2b" physical_location "Physical Location Artifacts" python3 "$PHYS_ART" \
    --root "$EVIDENCE_ROOT" --out "$(_sec_out 0 "32_physical_location" "USER_APPS")"
[[ -f "$HIDDEN_PERS" ]] && run_py_module "5.2c" hidden_persistence "Hidden Persistence" python3 "$HIDDEN_PERS" \
    --root "$EVIDENCE_ROOT" --out "$(_sec_out 0 "33_hidden_persistence" "PERSISTENCE")"
ENT_ID="$TOOLKIT_ROOT/modules/analyzers/analyze_enterprise_identity.py"
SBOM_CVE="$TOOLKIT_ROOT/modules/analyzers/offline_sbom_cve.py"
[[ -f "$ENT_ID" ]] && run_py_module "5.2d" enterprise_identity "Enterprise Identity" python3 "$ENT_ID" \
    --root "$EVIDENCE_ROOT" --out "$(_sec_out 0 "34_enterprise_identity" "AUTH_IDENTITY")"
[[ -f "$SBOM_CVE" ]] && run_py_module "5.2e" offline_sbom_cve "Offline SBOM/CVE" python3 "$SBOM_CVE" \
    --root "$EVIDENCE_ROOT" --out "$(_sec_out 0 "35_sbom_cve" "BINARIES_ELF")"
DECODE_SCRIPTS="$TOOLKIT_ROOT/modules/analyzers/decode_obfuscated_scripts.py"
DESKTOP_ART="$TOOLKIT_ROOT/modules/analyzers/analyze_desktop_artifacts.py"
[[ -f "$DECODE_SCRIPTS" ]] && run_py_module "5.2f" obfuscated_scripts "Obfuscated Script Decoder" python3 "$DECODE_SCRIPTS" \
    --root "$EVIDENCE_ROOT" --out "$(_sec_out 0 "36_obfuscated_scripts" "FILESYSTEM")"
[[ -f "$DESKTOP_ART" ]] && run_py_module "5.2g" desktop_artifacts "Desktop Artifacts" python3 "$DESKTOP_ART" \
    --root "$EVIDENCE_ROOT" --out "$(_sec_out 0 "37_desktop_artifacts" "USER_APPS")"

# ---- 5.3 Threat Intel & Correlation ----------------------------------------
mkdir -p "$(_sec_out 0 "25_apt_indicators" "APT_INDICATORS")" "$(_sec_out 0 "26_compromise_hunt" "COMPROMISE_HUNT")"
# timeline.csv must be 100% finalized before timeline correlation, Elastic
# behavior matching and HTML reporting: always wait for background Plaso here.
_wait_plaso
# run_py_module apt_indicators consumes the finalized timeline.csv.
[[ -f "$APT_IND" ]]    && run_py_module "5.3a" apt_indicators "APT Indicators" python3 "$APT_IND" --audit-dir "$AUDIT_DIR"
[[ -f "$IOC_EXT" ]]    && run_py_module "5.3b" ioc_extraction "IOC Extraction (STIX/MISP)" python3 "$IOC_EXT" --audit-dir "$AUDIT_DIR"
[[ -f "$TL_RECON" ]]   && run_py_module "5.3c" attack_timeline "Attack Timeline" python3 "$TL_RECON" --audit-dir "$AUDIT_DIR"
[[ -f "$SIGMA_EXP" ]]  && run_py_module "5.3d" sigma_export "Sigma Rule Export" python3 "$SIGMA_EXP" --audit-dir "$AUDIT_DIR"

# Elastic Linux Behavioral Engine (offline match against auditd/pacct/history/...).
EB_MATCH="$TOOLKIT_ROOT/modules/intel/elastic_behavior_matcher.py"
if [[ -f "$EB_MATCH" ]]; then
    run_py_module "5.3e" elastic_behavior "Elastic Behavior Matcher" python3 "$EB_MATCH" --audit-dir "$AUDIT_DIR"
fi

if [[ -f "$OPT_ANAL" ]]; then
    OPT_ARGS=(--audit-dir "$AUDIT_DIR" --root "$EVIDENCE_ROOT")
    [[ -n "$MEMORY_IMG" ]] && OPT_ARGS+=(--memory "$MEMORY_IMG")
    [[ -n "$PCAP_IMG" ]] && OPT_ARGS+=(--pcap "$PCAP_IMG")
    run_py_module "5.3f" optional_analyses "Optional Analyses" python3 "$OPT_ANAL" "${OPT_ARGS[@]}"
fi

if [[ -f "$VT_LOOKUP" ]]; then
    if [[ -n "${VT_API_KEY:-}" ]]; then
        if [[ "$VT_UPLOAD" -eq 1 ]]; then
            run_py_module "5.3g" virustotal "VirusTotal Hash Lookup + Upload" python3 "$VT_LOOKUP" --audit-dir "$AUDIT_DIR" --upload
        else
            run_py_module "5.3g" virustotal "VirusTotal Hash Lookup" python3 "$VT_LOOKUP" --audit-dir "$AUDIT_DIR"
        fi
    else
        log_info "VT_API_KEY not set — VirusTotal lookup skipped (read-only). Set VT_API_KEY to enable."
    fi
fi

# ---------------------------------------------------------------------------
# 5.4 Artifact Triage Vault: quarantine high-risk files (password "infected").
# Runs while the evidence is still mounted.
# ---------------------------------------------------------------------------
log_section "5.4" "Artifact Triage Vault Quarantine"
if command -v zip >/dev/null 2>&1; then
    VAULT_DIR="$(mktemp -d "$RUN_DIR/.vault_tmp_XXXXXX")"
    VAULT_MANIFEST="$VAULT_DIR/manifest.sha256"
    : > "$VAULT_MANIFEST"
    VAULT_COUNT=0
    while IFS= read -r rel; do
        [[ -z "$rel" ]] && continue
        case "$rel" in *..*) continue ;; esac  # reject path traversal
        src="$EVIDENCE_ROOT/$rel"
        if [[ -f "$src" && ! -L "$src" ]]; then
            (cd "$EVIDENCE_ROOT" && sha256sum "$rel") >> "$VAULT_MANIFEST" 2>/dev/null || true
            mkdir -p "$VAULT_DIR/$(dirname "$rel")"
            cp -p "$src" "$VAULT_DIR/$rel" 2>/dev/null && VAULT_COUNT=$((VAULT_COUNT+1))
        fi
    done < <(python3 - "$DFIR_DIR_FILESYSTEM/suspicious_files.json" \
                    "$DFIR_DIR_BINARIES_ELF/unpackaged_elf.csv" \
                    "$DFIR_DIR_BINARIES_ELF/dpkg_md5_anomalies.csv" \
                    "$EVIDENCE_ROOT" <<'PY'
import csv, json, sys
from pathlib import Path
from modules.core.dfir_core import resolve_in_root
suspicious_json = Path(sys.argv[1])
unpackaged_csv = Path(sys.argv[2])
dpkg_csv = Path(sys.argv[3])
evidence_root = Path(sys.argv[4])
seen = set()
def emit(rel):
    rel = (rel or "").strip().lstrip("/")
    if not rel or rel in seen:
        return
    # Never follow intermediate dir symlinks (e.g. var/run -> /run) onto the
    # analyst's host: only emit paths that resolve strictly inside the evidence
    # root and are regular, non-symlink files.
    resolved = resolve_in_root(evidence_root, rel)
    if resolved is None:
        return
    try:
        if not resolved.is_file() or resolved.is_symlink():
            return
        safe_rel = resolved.relative_to(evidence_root).as_posix()
    except (OSError, ValueError):
        return
    if safe_rel not in seen:
        seen.add(safe_rel)
        print(safe_rel)
# suspicious_files.json -> evidence-relative paths
try:
    d = json.loads(suspicious_json.read_text(encoding="utf-8", errors="ignore"))
    for f in d.get("findings", []):
        emit(f.get("path", ""))
except Exception:
    pass
# CSVs whose first column is an evidence-relative path.
for csv_path in (unpackaged_csv, dpkg_csv):
    try:
        with csv_path.open(newline="", encoding="utf-8", errors="ignore") as fh:
            rd = csv.reader(fh)
            next(rd, None)  # skip header row
            for row in rd:
                if row:
                    emit(row[0])
    except Exception:
        pass
PY
)
    if [[ $VAULT_COUNT -gt 0 ]]; then
        (cd "$VAULT_DIR" && zip -q -r -P infected "$DFIR_DIR_QUARANTINE/artifact_triage_vault.zip" . >/dev/null 2>&1 || true)
        log_ok "Artifact Triage Vault: $VAULT_COUNT files -> $DFIR_DIR_QUARANTINE/artifact_triage_vault.zip (password: infected)"
    else
        log_info "Artifact Triage Vault: no high-risk files to quarantine."
    fi
    rm -rf "$VAULT_DIR"
fi

PHASE5_SECS=$(( $(date +%s) - PHASE5_START ))

# ---------------------------------------------------------------------------
# [PHASE 6/6] CHAIN OF CUSTODY, SCORING, REPORTING & DELIVERY
# ---------------------------------------------------------------------------
PHASE6_START=$(date +%s)
log_phase 6 6 "CHAIN OF CUSTODY, SCORING, REPORTING & DELIVERY"

# ---- 6.1 Evidence Unmount & Post-Execution SHA-512 Verification ------------
# (ISO/IEC 27037 ordering: all reading modules have finished; unmount FIRST,
# then hash the image.)
log_section "6.1" "Evidence Unmount & Post-Execution SHA-512 Verification"
umount_evidence 2>/dev/null || true

PRE_SHA="$(awk '{print $1}' "$DFIR_DIR_INTEGRITY/image_pre.sha512" 2>/dev/null || echo UNKNOWN)"
POST_FILE="$DFIR_DIR_INTEGRITY/image_post.sha512"
_sha_ts=$(date +%s)
_heartbeat "FINAL SHA-512" "$_sha_ts" &
_sha_hb=$!
DFIR_HEARTBEAT_PID=$_sha_hb
sha512sum "$IMG" > "$POST_FILE" 2>/dev/null || true
kill "$_sha_hb" 2>/dev/null || true
wait "$_sha_hb" 2>/dev/null || true
DFIR_HEARTBEAT_PID=""
[[ -t 1 ]] && printf "\r\033[2K"
POST_SHA="$(awk '{print $1}' "$POST_FILE" 2>/dev/null || echo UNKNOWN)"
if [[ -n "$PRE_SHA" && "$PRE_SHA" != "UNKNOWN" && "$PRE_SHA" == "$POST_SHA" ]]; then
    COC_STATUS="PASS (BIT-IDENTICAL, IMMUTABILITY MATHEMATICALLY VERIFIED)"
else
    COC_STATUS="FAIL (HASH MISMATCH - EVIDENCE COMPROMISED!)"
fi
cat <<EOF > "$DFIR_DIR_INTEGRITY/CHAIN_OF_CUSTODY_VERIFICATION.txt"
========================================================================
 CHAIN OF CUSTODY VERIFICATION
========================================================================
 Case:                    $CASE_ID
 Evidence:                $EVIDENCE_ID
 Examiner:                $EXAMINER <$EXAMINER_EMAIL>
 Image:                   $IMG
 Pre-Execution SHA512:    $PRE_SHA
 Post-Execution SHA512:   $POST_SHA
 VERIFICATION:            $COC_STATUS
========================================================================
EOF
# Keep the triage summary's chain-of-custody line consistent.
sed -i "s|^Chain of custody:.*|Chain of custody: $COC_STATUS|" "$DFIR_DIR_REPORTS/TRIAGE_SUMMARY.txt" 2>/dev/null || true
log_ok "Chain of custody: $COC_STATUS"

# ---- 6.2 Findings Index, Artifact SQLite DB & ATT&CK Navigator -------------
log_section "6.2" "Findings Index, Artifact SQLite DB & ATT&CK Navigator"
if [[ -f "$FINDINGS_INDEX" ]]; then
    python3 "$FINDINGS_INDEX" --audit-dir "$AUDIT_DIR" --severity "$SEVERITY" \
        >"$LOG_DIR/findings_index.log" 2>&1 || log_warn "Findings index failed."
else
    log_warn "generate_findings_index.py missing — findings index skipped."
fi

# Unified SQLite artifact base (case_artifacts.sqlite) for analyst review.
POP_DB="$TOOLKIT_ROOT/modules/reporting/populate_artifacts_db.py"
if [[ -f "$POP_DB" ]]; then
    python3 "$POP_DB" --audit-dir "$AUDIT_DIR" >"$LOG_DIR/populate_db.log" 2>&1 \
        || log_warn "Artifact base population failed."
fi

# MITRE ATT&CK Navigator layer export.
NAV_LAYER="$TOOLKIT_ROOT/modules/reporting/generate_attack_navigator_layer.py"
if [[ -f "$NAV_LAYER" ]]; then
    python3 "$NAV_LAYER" --audit-dir "$AUDIT_DIR" >"$LOG_DIR/navigator_layer.log" 2>&1 \
        || log_warn "Navigator layer export failed."
fi

# ---------------------------------------------------------------------------
# 6.3 Case Metadata, Summaries, AI Context, Redaction & HTML/PDF Reports
# ---------------------------------------------------------------------------
log_section "6.3" "Case Metadata, Summaries, AI Context, Redaction & HTML/PDF Reports"
META_FILE="$DFIR_DIR_INTEGRITY/case_metadata.json"
# Build the metadata with python3 json.dump so quoting/escaping is correct and
# the modules list is deduplicated (the REQUIRED_SH list can contain overlaps).
GIT_COMMIT="$(cd "$SCRIPT_DIR" && git rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(cd "$SCRIPT_DIR" && git diff --quiet 2>/dev/null && echo clean || echo dirty)"
MASKED_CMDLINE="$(printf ' %s' "${ORIG_ARGS[@]}" | sed -E 's/(VT_API_KEY|OTX_API_KEY|API_KEY|SECRET|TOKEN|PASSWD?)=[^ ]+/\1=***REDACTED***/g')"
export DFIR_CASE_ID="$CASE_ID" DFIR_EVIDENCE_ID="$EVIDENCE_ID" DFIR_EXAMINER="$EXAMINER" \
       DFIR_EXAMINER_EMAIL="$EXAMINER_EMAIL" DFIR_DOMAIN="$ORG_SLUG" DFIR_SEVERITY="$SEVERITY" \
       DFIR_PROFILE="$PROFILE" DFIR_IMG="$IMG" DFIR_EVIDENCE_ROOT="$EVIDENCE_ROOT" \
       DFIR_IMAGE_TYPE="$IMAGE_TYPE" DFIR_RUN_DIR="$RUN_DIR" DFIR_START_UTC="$START_UTC" \
       DFIR_GIT_COMMIT="$GIT_COMMIT" DFIR_GIT_DIRTY="$GIT_DIRTY" \
       DFIR_MASKED_CMDLINE="${MASKED_CMDLINE# }" DFIR_NPROC="$(nproc 2>/dev/null || echo 1)" \
       DFIR_HOST_KERNEL="$(uname -r 2>/dev/null || echo unknown)"
{
python3 - "${REQUIRED_SH[@]}" "$COMP_IND" "$RS_SCAN" "$VM_SCAN" "$PKG_SCAN" <<'PY'
import json, os, subprocess, sys
from pathlib import Path

env = os.environ
modules = []
seen = set()
for m in sys.argv[1:]:
    p = Path(m)
    if not p.is_file():
        continue
    name = p.name
    if name in seen:
        continue
    seen.add(name)
    try:
        sha = subprocess.check_output(["sha512sum", str(p)], text=True).split()[0]
    except Exception:
        sha = "unknown"
    modules.append({"module": name, "sha512": sha})

try:
    end_utc = subprocess.check_output(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"], text=True).strip()
except Exception:
    end_utc = ""

data = {
    "schema_version": "1.0.0",
    "toolkit_version": "1.0.0",
    "start_utc": env.get("DFIR_START_UTC", ""),
    "end_utc": end_utc,
    "case_id": env.get("DFIR_CASE_ID", ""),
    "evidence_id": env.get("DFIR_EVIDENCE_ID", ""),
    "examiner": env.get("DFIR_EXAMINER", ""),
    "examiner_email": env.get("DFIR_EXAMINER_EMAIL", ""),
    "domain": env.get("DFIR_DOMAIN", ""),
    "severity": env.get("DFIR_SEVERITY", "HIGH"),
    "profile": env.get("DFIR_PROFILE", "standard"),
    "image_path": env.get("DFIR_IMG", ""),
    "evidence_root": env.get("DFIR_EVIDENCE_ROOT", ""),
    "image_type": env.get("DFIR_IMAGE_TYPE", ""),
    "run_dir": env.get("DFIR_RUN_DIR", ""),
    "git_commit": env.get("DFIR_GIT_COMMIT", "unknown"),
    "git_dirty": env.get("DFIR_GIT_DIRTY", "unknown"),
    "command_line": env.get("DFIR_MASKED_CMDLINE", ""),
    "environment": {"LC_ALL": "C", "TZ": "UTC", "nproc": env.get("DFIR_NPROC", "1")},
    "host_kernel": env.get("DFIR_HOST_KERNEL", "unknown"),
    "modules": modules,
    "notes": f"All evidence accessed read-only under {env.get('DFIR_EVIDENCE_ROOT','')}; host filesystem never scanned.",
}
print(json.dumps(data, ensure_ascii=False, indent=2))
PY
} > "$META_FILE"
log_ok "case_metadata.json: $META_FILE"

# Final summary (6.3)
END_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
COC_LINE="$(grep -E 'VERIFITSEERIMINE:|VERIFICATION:' "$DFIR_DIR_INTEGRITY/CHAIN_OF_CUSTODY_VERIFICATION.txt" 2>/dev/null | head -n1 | sed 's/^[[:space:]]*//' || true)"
SHA_LINE="$(grep -E '^SHA-512:' "$DFIR_DIR_REPORTS/TRIAGE_SUMMARY.txt" 2>/dev/null | head -n1 | sed 's/^[[:space:]]*//' || true)"
MOD_OK="$(awk -F, 'NR>1 && $4=="OK"{c++} END{print c+0}' "$DFIR_DIR_INTEGRITY/MODULE_EXECUTION_AUDIT.csv" 2>/dev/null)"
MOD_FAIL="$(awk -F, 'NR>1 && $4=="FAIL"{c++} END{print c+0}' "$DFIR_DIR_INTEGRITY/MODULE_EXECUTION_AUDIT.csv" 2>/dev/null)"
MOD_WARN="$(awk -F, 'NR>1 && $4=="WARN"{c++} END{print c+0}' "$DFIR_DIR_INTEGRITY/MODULE_EXECUTION_AUDIT.csv" 2>/dev/null)"
MOD_SKIP="$(awk -F, 'NR>1 && $4=="SKIP"{c++} END{print c+0}' "$DFIR_DIR_INTEGRITY/MODULE_EXECUTION_AUDIT.csv" 2>/dev/null)"

FINAL="$DFIR_DIR_REPORTS/FINAL_SUMMARY.txt"
{
    echo "================================================================================"
    echo " CONSOLIDATED DFIR v1.0 FINAL REPORT (run_full_forensics.sh)"
    echo "================================================================================"
    echo " Start (UTC):              $START_UTC"
    echo " End (UTC):                $END_UTC"
    echo " Case ID:                  $CASE_ID"
    echo " Evidence ID:              $EVIDENCE_ID"
    echo " Examiner:                 $EXAMINER ($EXAMINER_EMAIL)"
    echo " Domain:                   $ORG_SLUG"
    echo " Image:                    $IMG"
    echo " Image type:               $IMAGE_TYPE"
    echo " Evidence root (read-only): $EVIDENCE_ROOT"
    echo " Audit dir:                $AUDIT_DIR"
    echo " Profile:                  $PROFILE  Severity: $SEVERITY"
    echo ""
    echo " Main audit (16 modules):  rc=$rc_orch"
    echo " Module audit:             OK=$MOD_OK | WARN=$MOD_WARN | FAIL=$MOD_FAIL | SKIP=$MOD_SKIP"
    echo " ${SHA_LINE:-SHA-512: MISSING}"
    echo " ${COC_LINE:-VERIFICATION: UNKNOWN}"
    echo ""
    echo " KEY OUTPUTS:"
    echo "   case metadata:          $DFIR_DIR_INTEGRITY/case_metadata.json"
    echo "   Triage summary:         $DFIR_DIR_REPORTS/TRIAGE_SUMMARY.txt"
    echo "   Chain of custody:       $DFIR_DIR_INTEGRITY/CHAIN_OF_CUSTODY_VERIFICATION.txt"
    echo "   Module audit:           $DFIR_DIR_INTEGRITY/MODULE_EXECUTION_AUDIT.csv"
    echo "   Evidence manifest:      $DFIR_DIR_MANIFEST"
    echo "   Module logs:            $DFIR_DIR_MODULE_LOGS/"
    echo "   Compromise indicators:  $DFIR_DIR_COMPROMISE_HUNT/"
    echo "   Reverse-shell report:   $DFIR_DIR_PERSISTENCE/reverse_shell_report.txt"
    echo "   APT indicators:         $DFIR_DIR_APT_INDICATORS/apt_indicators.txt"
    echo "   IOCs (STIX/MISP):       $DFIR_DIR_APT_INDICATORS/iocs.json"
    echo "   Attack timeline:        $DFIR_DIR_APT_INDICATORS/attack_timeline.txt"
    echo "   Sigma rules:            $DFIR_DIR_APT_INDICATORS/sigma_rules/"
    echo "   VirusTotal results:     $DFIR_DIR_APT_INDICATORS/virustotal_results.txt"
    echo "   Findings index:         $DFIR_DIR_INDEX/findings_index.json"
    echo "   Artifact Triage Vault:  $DFIR_DIR_QUARANTINE/artifact_triage_vault.zip"
    echo "   Delivery bundles:       $DFIR_DIR_DELIVERY/"
    echo "   HTML report:            $DFIR_DIR_HTML"
    echo "================================================================================"
} > "$FINAL"
log_ok "FINAL_SUMMARY.txt: $FINAL"

# ---------------------------------------------------------------------------
# run_metrics.json — machine-readable run metrics
# ---------------------------------------------------------------------------
log_step "Writing run_metrics.json + run_state.json..."
OVERALL_SCORE="$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("overall_score", 0))
except Exception: print(0)' "$DFIR_DIR_INDEX/findings_index.json" 2>/dev/null)"
export DFIR_M_START="$START_UTC" DFIR_M_END="$END_UTC" DFIR_M_CASE="$CASE_ID" \
       DFIR_M_EVIDENCE="$EVIDENCE_ID" DFIR_M_IMAGE_TYPE="$IMAGE_TYPE" \
       DFIR_M_PROFILE="$PROFILE" DFIR_M_SEVERITY="$SEVERITY" \
       DFIR_M_OVERALL="$OVERALL_SCORE" DFIR_M_OK="$MOD_OK" DFIR_M_WARN="$MOD_WARN" \
       DFIR_M_FAIL="$MOD_FAIL" DFIR_M_SKIP="$MOD_SKIP" DFIR_M_RC="${rc_orch:-0}" \
       DFIR_M_AUDIT_DIR="$AUDIT_DIR" DFIR_M_RUN_DIR="$RUN_DIR" DFIR_M_IMG="$IMG" \
       DFIR_M_EXAMINER="$EXAMINER" DFIR_M_EMAIL="$EXAMINER_EMAIL" DFIR_M_DOMAIN="$ORG_SLUG"
python3 - "$DFIR_DIR_INTEGRITY/run_metrics.json" "$DFIR_DIR_INTEGRITY/run_state.json" <<'PY'
import json, os, sys
from datetime import datetime, timezone
from pathlib import Path
env = os.environ
def epoch(ts):
    try:
        return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp())
    except Exception:
        return 0
def i(v, d=0):
    try:
        return int(env.get(v) or d)
    except ValueError:
        return d
start_epoch, end_epoch = epoch(env["DFIR_M_START"]), epoch(env["DFIR_M_END"])
metrics = {
    "schema_version": "1.0.0",
    "toolkit_version": "1.0.0",
    "start_utc": env["DFIR_M_START"],
    "end_utc": env["DFIR_M_END"],
    "duration_seconds": max(0, end_epoch - start_epoch),
    "case_id": env["DFIR_M_CASE"],
    "evidence_id": env["DFIR_M_EVIDENCE"],
    "image_type": env["DFIR_M_IMAGE_TYPE"],
    "profile": env["DFIR_M_PROFILE"],
    "severity": env["DFIR_M_SEVERITY"],
    "overall_score": i("DFIR_M_OVERALL"),
    "module_audit": {"OK": i("DFIR_M_OK"), "WARN": i("DFIR_M_WARN"),
                     "FAIL": i("DFIR_M_FAIL"), "SKIP": i("DFIR_M_SKIP")},
    "main_audit_rc": i("DFIR_M_RC"),
}
state = {
    "schema_version": "1.0.0",
    "case_id": env["DFIR_M_CASE"],
    "evidence_id": env["DFIR_M_EVIDENCE"],
    "audit_dir": env["DFIR_M_AUDIT_DIR"],
    "run_dir": env["DFIR_M_RUN_DIR"],
    "status": "completed",
    "completed_utc": env["DFIR_M_END"],
    "image": env["DFIR_M_IMG"],
    "image_type": env["DFIR_M_IMAGE_TYPE"],
    "examiner": env["DFIR_M_EXAMINER"],
    "examiner_email": env["DFIR_M_EMAIL"],
    "domain": env["DFIR_M_DOMAIN"],
}
Path(sys.argv[1]).write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
Path(sys.argv[2]).write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
PY
log_ok "run_metrics.json: $DFIR_DIR_INTEGRITY/run_metrics.json"
log_ok "run_state.json: $DFIR_DIR_INTEGRITY/run_state.json"

# ---------------------------------------------------------------------------
# AI_CONTEXT_COMPACT.json (<15k tokens) + AI_AUDIT_PROMPT.txt — a compact,
# self-contained brief of the whole run for an AI/analyst reviewer. Generated
# BEFORE the --redact block so the redaction pass also masks host paths in it.
# ---------------------------------------------------------------------------
log_step "Writing AI_CONTEXT_COMPACT.json + AI_AUDIT_PROMPT.txt..."
python3 - "$RUN_DIR" <<'PY'
import json, sys
from pathlib import Path
from modules.core.layout import CaseLayout
run_dir = Path(sys.argv[1])
L = CaseLayout(run_dir)
audit = L.audit_dir

def read(p, limit=12000):
    try:
        return p.read_text(encoding="utf-8", errors="ignore")[:limit]
    except OSError:
        return ""

fi = {}
for _fc in (L.artifact_dir("index") / "findings_index.json", audit / "findings_index.json"):
    try:
        fi = json.loads(_fc.read_text(encoding="utf-8", errors="ignore"))
        break
    except Exception:
        continue

ctx = {
    "schema_version": "1.0.0",
    "toolkit_version": "1.0.0",
    "overall_score": fi.get("overall_score", 0),
    "severity": fi.get("severity", "HIGH"),
    "findings": fi.get("findings", [])[:50],
    "triage": read(L.reports_files["triage"], 6000),
    "final_summary": read(L.reports_files["final_summary"], 4000),
    "chain_of_custody": read(L.integrity_files["chain_of_custody"], 2000),
}
(L.reports_dir / "AI_CONTEXT_COMPACT.json").write_text(json.dumps(ctx, ensure_ascii=False), encoding="utf-8")

prompt = (
    "You are an independent Linux DFIR expert. Audit the case context below "
    "(AI_CONTEXT_COMPACT.json) and answer: (1) is there a confirmed compromise; "
    "(2) what are the primary attack techniques (MITRE ATT&CK); (3) recommended "
    "next steps; (4) is there any sign of evidence tampering. Do not infer "
    "anything that is not present in the data.\n\n"
    "Case context: reports/AI_CONTEXT_COMPACT.json\n"
)
(L.reports_dir / "AI_AUDIT_PROMPT.txt").write_text(prompt, encoding="utf-8")
print(f"[*] AI context written ({len(json.dumps(ctx, ensure_ascii=False))} bytes)")
PY
log_ok "AI_CONTEXT_COMPACT.json: $DFIR_DIR_REPORTS/AI_CONTEXT_COMPACT.json"

# ---------------------------------------------------------------------------
# --redact: mask the analyst's local absolute paths BEFORE the HTML/PDF reports
# are generated, so an externally shared report never leaks the examiner's host
# filesystem layout.
# ---------------------------------------------------------------------------
if [[ "$REDACT" -eq 1 ]]; then
    log_step "Redacting analyst host paths from report outputs (--redact)..."
    python3 - "$RUN_DIR" "$SCRIPT_DIR" "$HOME" "$EVIDENCE_ROOT" <<'PY'
import sys
from pathlib import Path
from modules.core.layout import CaseLayout
run_dir, script_dir, home, evidence_root = (Path(x) for x in sys.argv[1:5])
L = CaseLayout(run_dir)
targets = [
    L.reports_files["final_summary"], L.reports_files["triage"],
    L.integrity_files["case_metadata"], L.reports_files["ai_prompt"],
    L.reports_files["ai_context"], L.integrity_files["run_state"],
    L.integrity_files["run_metrics"],
    L.integrity_files["chain_of_custody"], L.integrity_files["tool_versions"],
]
needles = [str(script_dir), str(run_dir), str(home), str(evidence_root)]
def redact(p: Path) -> None:
    if not p.is_file():
        return
    try:
        text = p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return
    for n in needles:
        text = text.replace(n, "[REDACTED]")
    try:
        p.write_text(text, encoding="utf-8")
    except OSError:
        pass
for t in targets:
    redact(t)
print("[*] redaction complete")
PY
fi

# ---------------------------------------------------------------------------
# HTML report (6.3)
# ---------------------------------------------------------------------------
if [[ -f "$HTML_GEN" ]]; then
    log_step "Building HTML report..."
    if [[ -n "$ANNOTATIONS_JSON" && -f "$ANNOTATIONS_JSON" ]]; then
        ANN_PY="$TOOLKIT_ROOT/modules/reporting/analyst_annotations.py"
        if [[ -f "$ANN_PY" ]]; then
            python3 "$ANN_PY" --audit-dir "$AUDIT_DIR" --annotations "$ANNOTATIONS_JSON" \
                >"$LOG_DIR/analyst_annotations.log" 2>&1 || true
        fi
    fi
    HTML_ARGS=(--audit-dir "$AUDIT_DIR" --examiner "$EXAMINER" \
               --examiner-email "$EXAMINER_EMAIL" --domain "$ORG_SLUG")
    [[ -n "$ANNOTATIONS_JSON" && -f "$ANNOTATIONS_JSON" ]] && HTML_ARGS+=(--annotations "$ANNOTATIONS_JSON")
    [[ -n "$PORTABLE_BUNDLE" ]] && HTML_ARGS+=(--portable-bundle "$PORTABLE_BUNDLE")
    python3 "$HTML_GEN" "${HTML_ARGS[@]}" >"$LOG_DIR/html_report.log" 2>&1 \
        || log_warn "HTML report generation failed."
else
    log_warn "generate_html_report.py missing — HTML report skipped."
fi

# ---------------------------------------------------------------------------
# Final log freeze (post-execution trace)
# ---------------------------------------------------------------------------
# Flush the final completion marker into the log FIRST, then freeze DFIR_LOG so
# every remaining message is console-only and logs/ stays immutable for hashing.
log_info "Run log finalized — remaining messages are console-only and are not part of the hashed manifest."
DFIR_LOG=""

# ---------------------------------------------------------------------------
# 6.4 Final SHA-512 Manifest, Sealing & Delivery ZIP Bundles
# ---------------------------------------------------------------------------
log_section "6.4" "Final SHA-512 Manifest, Sealing & Delivery ZIP Bundles"
# ONE single run-level manifest. delivery/ is excluded: it is written only after
# this manifest exists (bundles/tsr/asice reference the manifest itself).
(cd "$RUN_DIR" && find . -type f \
    ! -name "evidence_manifest.*" \
    ! -path "./delivery/*" \
    ! -name "*_report_bundle.zip*" \
    ! -name "*_cert_forensic_package.zip*" \
    -print0 | xargs -0 -P "$NPROC" -n 200 sha512sum > evidence_manifest.sha512) 2>/dev/null || true
# A separate audit-dir manifest only for legacy runs (audit dir != run dir).
if [[ "$AUDIT_DIR" != "$RUN_DIR" ]]; then
    (cd "$AUDIT_DIR" && find . -type f ! -name "evidence_manifest.*" -print0 \
        | xargs -0 -P "$NPROC" -n 200 sha512sum > evidence_manifest.sha512) 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# Optional RFC 3161 timestamp + .asice seal (written into delivery/)
# ---------------------------------------------------------------------------
MANIFEST="$DFIR_DIR_MANIFEST"
if [[ -n "$TSA_URL" ]] && command -v openssl >/dev/null 2>&1; then
    log_step "Creating RFC 3161 time-stamp token (--tsa-url $TSA_URL)..."
    if [[ -f "$MANIFEST" ]]; then
        openssl ts -query -data "$MANIFEST" -sha512 -cert | \
            curl -fsSL -H "Content-Type: application/timestamp-query" \
                --data-binary @- "$TSA_URL" -o "$DFIR_DIR_DELIVERY/evidence_manifest.tsr" \
            && log_ok "RFC 3161 .tsr written: $DFIR_DIR_DELIVERY/evidence_manifest.tsr" \
            || log_warn "RFC 3161 timestamping failed (network / TSA unreachable)."
    fi
fi

if [[ $SEAL_ASICE -eq 1 ]]; then
    if command -v digidoc-tool >/dev/null 2>&1; then
        log_step "Creating .asice container (--seal-asice)..."
        digidoc-tool create --file="$MANIFEST" \
            --file="$DFIR_DIR_INTEGRITY/case_metadata.json" \
            "$DFIR_DIR_DELIVERY/DFIR_evidence.asice" 2>/dev/null \
            && log_ok ".asice written: $DFIR_DIR_DELIVERY/DFIR_evidence.asice" \
            || log_warn "digidoc-tool sealing failed."
    else
        log_warn "--seal-asice requested but digidoc-tool not installed."
    fi
fi

# ---------------------------------------------------------------------------
# Delivery ZIP bundles (report bundle + CERT forensic package) — the build log
# goes into delivery/ (NOT logs/, which is already hashed and immutable).
# ---------------------------------------------------------------------------
BUNDLE_PY="$TOOLKIT_ROOT/modules/reporting/build_delivery_bundle.py"
if [[ $NO_BUNDLE -eq 1 ]]; then
    log_info "Delivery ZIP bundles skipped (--no-bundle)."
elif [[ -f "$BUNDLE_PY" ]]; then
    log_step "Building delivery ZIP bundles..."
    BUNDLE_ARGS=(--run-dir "$RUN_DIR" --case-id "$CASE_ID" --start-safe "$START_SAFE")
    [[ $NO_CERT_BUNDLE -eq 1 ]] && BUNDLE_ARGS+=(--no-cert-bundle)
    python3 "$BUNDLE_PY" "${BUNDLE_ARGS[@]}" >"$DFIR_DIR_DELIVERY/bundle_build.log" 2>&1 \
        && { while IFS= read -r bpath; do [[ -n "$bpath" ]] && log_ok "Delivery bundle: $bpath"; done < "$DFIR_DIR_DELIVERY/bundle_build.log"; } \
        || log_warn "Delivery bundle generation produced warnings (see $DFIR_DIR_DELIVERY/bundle_build.log)."
else
    log_warn "build_delivery_bundle.py missing — delivery ZIP bundles skipped."
fi

# ---------------------------------------------------------------------------
# Hand ownership back to the invoking user (done by trap as well)
# ---------------------------------------------------------------------------
fix_run_ownership 2>/dev/null || true

PHASE6_SECS=$(( $(date +%s) - PHASE6_START ))

# ---------------------------------------------------------------------------
# Phase duration summary
# ---------------------------------------------------------------------------
log_rule
log_step "PHASE DURATION SUMMARY"
log_info "Phase 1/6 PRE-FLIGHT & EVIDENCE ACQUISITION:                 $(_fmt_secs "${PHASE1_SECS:-0}")"
log_info "Phase 2/6 CORE 16-MODULE AUDIT & SUPER-TIMELINE:             $(_fmt_secs "${PHASE2_SECS:-0}")"
log_info "Phase 3/6 DEEP HOST & PERSISTENCE SCANNERS:                  $(_fmt_secs "${PHASE3_SECS:-0}")"
log_info "Phase 4/6 MALWARE & COMPROMISE HUNT:                         $(_fmt_secs "${PHASE4_SECS:-0}")"
log_info "Phase 5/6 PROVENANCE, DEEP ANALYZERS & THREAT INTELLIGENCE:  $(_fmt_secs "${PHASE5_SECS:-0}")"
log_info "Phase 6/6 CHAIN OF CUSTODY, SCORING, REPORTING & DELIVERY:   $(_fmt_secs "${PHASE6_SECS:-0}")"
log_info "Overall runtime:                                             $(_fmt_secs "$(( $(date +%s) - WORKFLOW_START_EPOCH ))")"

log_rule
log_phase_banner "WORKFLOW COMPLETE: $RUN_DIR"
log_info "End (UTC): $END_UTC"
log_info "Verify with: ./run_full_forensics.sh --verify-run $RUN_DIR"

exit 0
