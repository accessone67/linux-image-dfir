#!/usr/bin/env bash
# ==============================================================================
# modules/scanners/run_plaso_timeline.sh — shared Plaso super-timeline runner.
#
# Single place that builds the optimized `log2timeline` + `psort` pipeline:
#   * RAM-aware worker scaling (never thrashes swap)
#   * tiered /dev/shm RAM staging for SQLite temp files + merge/sort
#   * clean console output (ALL Docker stdout/stderr -> plaso_console.log)
#   * ISO-8601 `dynamic` CSV export (never the deprecated `l2tcsv` format)
#
# CLI:
#   run_plaso_timeline.sh --root <mounted_root> --out <timeline_dir> \
#       [--run-id <id>] [--max-workers <N>]
#
# Exit: 0 when log2timeline + psort both succeed and timeline.csv exists,
#       non-zero otherwise.
# ==============================================================================

set -uo pipefail
export LC_ALL=C
export TZ=UTC

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
for _c in "$TOOLKIT_ROOT/modules/core/colors.sh"; do
    [[ -f "$_c" ]] && source "$_c" && break
done

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
MNT_ROOT=""
OUT_TIMELINE=""
RUN_ID="${DFIR_RUN_ID:-$$}"
MAX_WORKERS=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --root)        MNT_ROOT="$2"; shift 2 ;;
        --out)         OUT_TIMELINE="$2"; shift 2 ;;
        --run-id)      RUN_ID="$2"; shift 2 ;;
        --max-workers) MAX_WORKERS="$2"; shift 2 ;;
        *)             log_err "Unknown parameter: $1"; exit 2 ;;
    esac
done

[[ -n "$MNT_ROOT" && -d "$MNT_ROOT" ]] || { log_err "--root must be an existing mounted evidence root"; exit 2; }
[[ -n "$OUT_TIMELINE" ]] || { log_err "--out is required"; exit 2; }
mkdir -p "$OUT_TIMELINE" || { log_err "Cannot create output directory: $OUT_TIMELINE"; exit 2; }

# ---------------------------------------------------------------------------
# RAM-aware worker scaling
#   Base: NPROC-1 (leave 1 core for foreman/I/O), capped by --max-workers and
#   by available RAM (each Plaso worker is budgeted ~1.5 GiB so it never
#   thrashes swap).
# ---------------------------------------------------------------------------
NPROC="${NPROC:-$(nproc 2>/dev/null || echo 1)}"
PLASO_WORKERS=$(( NPROC > 1 ? NPROC - 1 : 1 ))

if [[ -n "$MAX_WORKERS" && "$MAX_WORKERS" =~ ^[0-9]+$ && "$MAX_WORKERS" -gt 0 ]]; then
    PLASO_WORKERS=$(( PLASO_WORKERS < MAX_WORKERS ? PLASO_WORKERS : MAX_WORKERS ))
fi

MEM_AVAIL_MB="$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
[[ "$MEM_AVAIL_MB" =~ ^[0-9]+$ ]] || MEM_AVAIL_MB=0
RAM_CAP=$(( MEM_AVAIL_MB / 1536 ))
[[ "$RAM_CAP" -lt 1 ]] && RAM_CAP=1
[[ "$PLASO_WORKERS" -gt "$RAM_CAP" ]] && PLASO_WORKERS=$RAM_CAP
[[ "$PLASO_WORKERS" -lt 1 ]] && PLASO_WORKERS=1

# ---------------------------------------------------------------------------
# Tiered /dev/shm RAM staging (eliminates SQLite random disk fsyncs)
#   Tier A (>= 4 GiB free): storage file AND temporary dir AND CSV in RAM.
#   Tier B (>= 2 GiB free): temporary dir in RAM, storage+CSV on /output.
#   Tier C (< 2 GiB free):  everything on /output (safe low-RAM fallback).
# ---------------------------------------------------------------------------
SHM_FREE_KB="$(df -Pk /dev/shm 2>/dev/null | awk 'NR==2{print $4}' || echo 0)"
[[ "$SHM_FREE_KB" =~ ^[0-9]+$ ]] || SHM_FREE_KB=0

PLASO_SHM_DIR=""
PLASO_RAM_MOUNT=""
TIER="C"
STORAGE_IN_CONTAINER="/output/timeline.plaso"
CSV_IN_CONTAINER="/output/timeline.csv"
TMP_ARG=()

if [[ "$SHM_FREE_KB" -ge 2097152 ]] && [[ -w /dev/shm ]]; then
    PLASO_SHM_DIR="$(mktemp -d /dev/shm/dfir_plaso_ram.XXXXXX 2>/dev/null || true)"
fi

if [[ -n "$PLASO_SHM_DIR" && -d "$PLASO_SHM_DIR" ]]; then
    mkdir -p "$PLASO_SHM_DIR/work"
    PLASO_RAM_MOUNT="-v $PLASO_SHM_DIR:/plaso_ram"
    TMP_ARG=(--temporary_directory /plaso_ram/work)
    if [[ "$SHM_FREE_KB" -ge 4194304 ]]; then
        TIER="A"
        STORAGE_IN_CONTAINER="/plaso_ram/timeline.plaso"
        CSV_IN_CONTAINER="/plaso_ram/timeline.csv"
    else
        TIER="B"
        STORAGE_IN_CONTAINER="/output/timeline.plaso"
        CSV_IN_CONTAINER="/output/timeline.csv"
    fi
else
    # Safe low-RAM fallback: mktemp failed or /dev/shm is not writable.
    TIER="C"
    PLASO_SHM_DIR=""
    PLASO_RAM_MOUNT=""
    STORAGE_IN_CONTAINER="/output/timeline.plaso"
    CSV_IN_CONTAINER="/output/timeline.csv"
    TMP_ARG=()
fi

# ---------------------------------------------------------------------------
# Cleanup: stop any still-running Plaso container for THIS run and release the
# /dev/shm staging directory so it is never leaked on Ctrl+C or crash.
# ---------------------------------------------------------------------------
_plaso_cleanup() {
    if command -v docker >/dev/null 2>&1; then
        docker ps --filter "name=dfir_plaso_l2t_${RUN_ID}" -q 2>/dev/null \
            | xargs -r docker stop >/dev/null 2>&1 || true
        docker ps --filter "name=dfir_plaso_psort_${RUN_ID}" -q 2>/dev/null \
            | xargs -r docker stop >/dev/null 2>&1 || true
    fi
    [[ -n "$PLASO_SHM_DIR" && -d "$PLASO_SHM_DIR" ]] && rm -rf "$PLASO_SHM_DIR" 2>/dev/null || true
}
trap _plaso_cleanup EXIT
trap '_plaso_cleanup; exit 130' INT
trap '_plaso_cleanup; exit 143' TERM

CONSOLE_LOG="$OUT_TIMELINE/plaso_console.log"
START_TS=$(date +%s)

log_step "Plaso super-timeline: workers=$PLASO_WORKERS tier=$TIER (mem_avail=${MEM_AVAIL_MB}MiB shm_free=${SHM_FREE_KB}KiB)"

# ===========================================================================
# Stage 1: log2timeline -> Plaso storage file (SQLite), full /data scan.
# All Docker stdout/stderr is captured to plaso_console.log so the console and
# the orchestrator heartbeat stay clean (zero TUI spam / heartbeat collision).
# ===========================================================================
# shellcheck disable=SC2086
docker run --rm \
    --name "dfir_plaso_l2t_${RUN_ID}" \
    -e PYTHONOPTIMIZE=1 \
    --ulimit nofile=65536:65536 \
    --user 0:0 \
    -v "$MNT_ROOT:/data:ro" \
    -v "$OUT_TIMELINE:/output" \
    $PLASO_RAM_MOUNT \
    log2timeline/plaso \
    log2timeline --status_view none --unattended --no_dependencies_check \
        --parsers linux --hashers none --workers "$PLASO_WORKERS" \
        --logfile /output/log2timeline.log.gz \
        "${TMP_ARG[@]}" \
        --storage-file "$STORAGE_IN_CONTAINER" "/data" \
    >> "$CONSOLE_LOG" 2>&1
rc_l2t=$?

if [[ $rc_l2t -ne 0 ]]; then
    log_warn "log2timeline failed (rc=$rc_l2t) — see $CONSOLE_LOG"
    exit 1
fi

# ===========================================================================
# Stage 2: psort -> ISO-8601 `dynamic` CSV (RAM-backed merge/sort where staged).
# ===========================================================================
# shellcheck disable=SC2086
docker run --rm \
    --name "dfir_plaso_psort_${RUN_ID}" \
    -e PYTHONOPTIMIZE=1 \
    --ulimit nofile=65536:65536 \
    --user 0:0 \
    -v "$OUT_TIMELINE:/output" \
    $PLASO_RAM_MOUNT \
    log2timeline/plaso \
    psort --status_view none --no_dependencies_check --output_time_zone UTC \
        --logfile /output/psort.log.gz \
        -o dynamic -w "$CSV_IN_CONTAINER" "$STORAGE_IN_CONTAINER" \
    >> "$CONSOLE_LOG" 2>&1
rc_psort=$?

# Tier A: move the finished storage + CSV out of /dev/shm onto the case output
# directory, sequentially (so the run output is always self-contained).
if [[ "$TIER" == "A" ]]; then
    [[ -f "$PLASO_SHM_DIR/timeline.plaso" ]] && mv -f "$PLASO_SHM_DIR/timeline.plaso" "$OUT_TIMELINE/timeline.plaso" 2>/dev/null || true
    [[ -f "$PLASO_SHM_DIR/timeline.csv" ]] && mv -f "$PLASO_SHM_DIR/timeline.csv" "$OUT_TIMELINE/timeline.csv" 2>/dev/null || true
fi

ELAPSED=$(( $(date +%s) - START_TS ))
if [[ $rc_psort -eq 0 && -f "$OUT_TIMELINE/timeline.csv" ]]; then
    PLASO_ROWS="$(wc -l < "$OUT_TIMELINE/timeline.csv" 2>/dev/null || echo 0)"
    log_ok "Plaso super-timeline complete (tier=$TIER workers=$PLASO_WORKERS rows=$PLASO_ROWS elapsed=${ELAPSED}s)"
    exit 0
else
    log_warn "psort failed (rc=$rc_psort) — no timeline.csv produced (tier=$TIER workers=$PLASO_WORKERS elapsed=${ELAPSED}s)"
    exit 1
fi
