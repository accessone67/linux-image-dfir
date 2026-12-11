#!/usr/bin/env bash
# ==============================================================================
# modules/core/colors.sh — shared colors and logging for all DFIR scripts.
#
# Usage (sourced from other scripts):
#   source "$TOOLKIT_ROOT/modules/core/colors.sh"
#
# Functions:
#   log_info <msg>   cyan INFO
#   log_ok   <msg>   green OK
#   log_warn <msg>   yellow WARN
#   log_err  <msg>   red ERROR
#   log_step <msg>   bold blue step header
#   log_banner <msg> bold magenta banner (compact single line when orchestrated)
#   log_phase_banner <msg>   always-full "====" banner (top-level workflow only)
#   log_phase <no> <total> <title>  numbered phase header box
#   log_section <step_id> <title>   crisp step sub-header (light separator)
#
# If DFIR_LOG is set, every message is also appended to the log file (no colors).
# If stdout is not a terminal (e.g. tee > file), colors are disabled automatically.
# ==============================================================================

if [[ -t 1 ]] && [[ -z "${NO_COLOR:-}" ]]; then
    C_RED='\033[0;31m'; C_GREEN='\033[0;32m'; C_YELLOW='\033[0;33m'
    C_BLUE='\033[0;34m'; C_CYAN='\033[0;36m'; C_MAGENTA='\033[0;35m'
    C_BOLD='\033[1m'; C_DIM='\033[2m'; C_RESET='\033[0m'
else
    C_RED=''; C_GREEN=''; C_YELLOW=''; C_BLUE=''
    C_CYAN=''; C_MAGENTA=''; C_BOLD=''; C_DIM=''; C_RESET=''
fi

DFIR_LOG="${DFIR_LOG:-}"

# Number of CPU cores available on this machine (from nproc). Used as the
# parallel thread/worker count for YARA, xargs, sha512sum and Plaso so that
# every scan automatically scales to the host's core count.
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 1)}"

_ts() {
    # Standard UTC timestamp: "2026-12-01 19:17:58 UTC"
    date -u +"%Y-%m-%d %H:%M:%S UTC"
}

_log() {
    local color="$1" level="$2" msg="$3"
    local ts; ts="$(_ts)"
    # Professional, aligned layout: "2026-12-04 21:00:00 UTC  INFO  message".
    # Both the level AND the message body are colored — no plain-white lines.
    printf "%b%s %b%-5s%b %b%s%b\n" \
        "$C_DIM" "$ts" "$color" "$level" "$C_RESET" "$color" "$msg" "$C_RESET"
    if [[ -n "$DFIR_LOG" ]]; then
        printf "%s %-5s %s\n" "$ts" "$level" "$msg" >> "$DFIR_LOG" 2>/dev/null || true
    fi
}

log_info()  { _log "$C_CYAN"        "INFO"  "$*"; }
log_ok()    { _log "$C_GREEN"       "OK"    "$*"; }
log_warn()  { _log "$C_YELLOW"      "WARN"  "$*"; }
log_err()   { _log "$C_RED"         "ERROR" "$*"; }
log_step()  { _log "$C_BOLD$C_BLUE" "STEP"  "$*"; }

# log_phase_banner <msg> — ALWAYS draws the full 3-line "====" box (terminal +
# $DFIR_LOG). Reserved for the top-level workflow start/phase/complete banners
# in run_full_forensics.sh so those headers never collapse under orchestration.
log_phase_banner() {
    local msg="$*"
    local rule; rule="============================================================================"
    printf "%b%s%b\n" "$C_BOLD$C_MAGENTA" "$rule" "$C_RESET"
    printf "%b  %s%b\n" "$C_BOLD$C_MAGENTA" "$msg" "$C_RESET"
    printf "%b%s%b\n" "$C_BOLD$C_MAGENTA" "$rule" "$C_RESET"
    if [[ -n "$DFIR_LOG" ]]; then
        printf "%s\n  %s\n%s\n" "$rule" "$msg" "$rule" >> "$DFIR_LOG" 2>/dev/null || true
    fi
}

# log_phase <phase_no> <total_phases> <title> — clean, consistent phase header:
#   ============================================================================
#     [PHASE 3/6] DEEP HOST & PERSISTENCE SCANNERS
#   ============================================================================
log_phase() {
    local phase_no="$1" total_phases="$2" title="$3"
    log_phase_banner "[PHASE ${phase_no}/${total_phases}] $title"
}

# log_section <step_id> <title> — a single crisp sub-header line with a light
# separator (never a 3-line "====" box):
#   STEP  [3.1] Hidden Access & Reverse Shell Deep Scan
log_section() {
    local step_id="$1" title="$2"
    log_rule
    log_step "[$step_id] $title"
}

# log_banner <msg> — full 3-line "====" banner in standalone mode. In an
# orchestrated run (DFIR_ORCHESTRATED=1, set by run_full_forensics.sh) it
# collapses to one compact line so child scanners never stack "====" walls on
# top of the orchestrator's phase/step headers.
log_banner() {
    local msg="$*"
    if [[ "${DFIR_ORCHESTRATED:-0}" == "1" ]]; then
        log_info "[${DFIR_STEP_ID:-SUB}] $msg"
        return
    fi
    log_phase_banner "$msg"
}

log_rule()  {
    local rule; rule="----------------------------------------------------------------------------"
    printf "%b%s%b\n" "$C_DIM" "$rule" "$C_RESET"
    if [[ -n "$DFIR_LOG" ]]; then
        printf "%s\n" "$rule" >> "$DFIR_LOG" 2>/dev/null || true
    fi
}
