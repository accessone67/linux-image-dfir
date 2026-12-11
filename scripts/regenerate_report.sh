#!/usr/bin/env bash
# ==============================================================================
# regenerate_report.sh — regenerate the DFIR_REPORT.html from an existing run
# Author: Tambet Paide
# ------------------------------------------------------------------------------
# Rebuilds the main HTML report (and the two court-ready PDFs) WITHOUT re-running
# the full scan. The audit directory is selected explicitly or, when there is
# exactly one run, automatically. Never guesses across multiple cases.
#
# Usage:
#   ./regenerate_report.sh --list                         # list available runs
#   ./regenerate_report.sh --audit-dir <dir>
#   ./regenerate_report.sh --run-dir <dir>                # alias for --audit-dir
#   ./regenerate_report.sh --audit-dir <dir> --rescore
#   ./regenerate_report.sh --audit-dir <dir> --annotations analyst_annotations.json
#   ./regenerate_report.sh --audit-dir <dir> --portable-bundle report_bundle.zip
#   ./regenerate_report.sh --examiner "Tambet Paide" --examiner-email "x@y.ee" \
#       --domain acme --audit-dir <dir>
# ==============================================================================

set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="$TOOLKIT_ROOT"
HTML_GEN="$TOOLKIT_ROOT/modules/reporting/generate_html_report.py"
FINDINGS_INDEX="$TOOLKIT_ROOT/modules/reporting/generate_findings_index.py"
POP_DB="$TOOLKIT_ROOT/modules/reporting/populate_artifacts_db.py"
NAV_PY="$TOOLKIT_ROOT/modules/reporting/generate_attack_navigator_layer.py"
ANN_PY="$TOOLKIT_ROOT/modules/reporting/analyst_annotations.py"

AUDIT_DIR=""
EXAMINER=""
EXAMINER_EMAIL=""
DOMAIN="dfir"
SEVERITY=""
LIST_ONLY=0
RESCORE=0
ANNOTATIONS=""
PORTABLE_BUNDLE=""
UPDATE_MANIFEST=0

usage() {
    cat >&2 <<EOF
Usage: $0 [options]
  --audit-dir <dir>          audit directory (v6.1 case dir or forensic_audit_v4_*)
  --run-dir <dir>            alias for --audit-dir
  --list                     list available runs and exit
  --rescore                  re-score findings before regenerating
  --severity <level>         detection severity: HIGH|MEDIUM|LOW
  --annotations <json>       apply analyst annotations (analyst_annotations.json)
  --portable-bundle <zip>    write a portable ZIP bundle (report + linked files)
  --update-manifest          refresh evidence_manifest.sha512 after regenerating
  --examiner <name>          examiner name for the report
  --examiner-email <email>   examiner email for the report
  --domain <slug>            organization slug used in PDF filenames
EOF
    exit 1
}

_need_arg() {
    [[ $# -ge 2 ]] || { echo "[ERROR] Missing argument for $1" >&2; usage; }
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --audit-dir|--run-dir) _need_arg "$@"; AUDIT_DIR="$2"; shift 2 ;;
        --examiner) _need_arg "$@"; EXAMINER="$2"; shift 2 ;;
        --examiner-email) _need_arg "$@"; EXAMINER_EMAIL="$2"; shift 2 ;;
        --domain) _need_arg "$@"; DOMAIN="$2"; shift 2 ;;
        --severity) _need_arg "$@"; SEVERITY="$2"; shift 2 ;;
        --rescore) RESCORE=1; shift ;;
        --annotations) _need_arg "$@"; ANNOTATIONS="$2"; shift 2 ;;
        --portable-bundle) _need_arg "$@"; PORTABLE_BUNDLE="$2"; shift 2 ;;
        --update-manifest) UPDATE_MANIFEST=1; shift ;;
        --list) LIST_ONLY=1; shift ;;
        -h|--help) usage ;;
        *) echo "[ERROR] Unknown option: $1" >&2; usage ;;
    esac
done

# Discover runs: BOTH the v6.1 flat layout (runs/*/integrity -> parent case dir)
# AND legacy v6.0 runs (runs/*/forensic_audit_v4_*), newest first, deduplicated.
mapfile -t RUNS < <(
    {
        find -P "$TOOLKIT_ROOT/runs" -mindepth 2 -maxdepth 2 -type d -name integrity \
            -printf '%T@ %h\n' 2>/dev/null
        find -P "$TOOLKIT_ROOT/runs" -maxdepth 2 -type d -name "forensic_audit_v4_*" \
            -printf '%T@ %p\n' 2>/dev/null
    } | sort -rn | awk '!seen[$2]++ {print $2}'
)

if [[ "$LIST_ONLY" -eq 1 ]]; then
    if [[ ${#RUNS[@]} -eq 0 ]]; then
        echo "No runs found under $TOOLKIT_ROOT/runs" >&2
        exit 1
    fi
    for r in "${RUNS[@]}"; do
        printf '%s  (modified %s)\n' "$r" "$(stat -c %y "$r" 2>/dev/null | cut -d. -f1)"
    done
    exit 0
fi

if [[ -z "$AUDIT_DIR" ]]; then
    if [[ ${#RUNS[@]} -eq 0 ]]; then
        AUDIT_DIR=""
    elif [[ ${#RUNS[@]} -eq 1 ]]; then
        # Exactly one run — safe to auto-select (no cross-case ambiguity).
        AUDIT_DIR="${RUNS[0]}"
    else
        # Multiple runs across possibly different cases — never guess.
        echo "Multiple runs found. Choose the correct case:" >&2
        for i in "${!RUNS[@]}"; do
            printf '  [%d] %s\n' "$((i+1))" "${RUNS[$i]}" >&2
        done
        printf '  [q] abort\n' >&2
        read -r -p "Select [1-${#RUNS[@]}] or q: " CHOICE
        if [[ "$CHOICE" == "q" || "$CHOICE" == "Q" ]]; then
            exit 1
        elif [[ "$CHOICE" =~ ^[0-9]+$ ]] && (( CHOICE >= 1 && CHOICE <= ${#RUNS[@]} )); then
            AUDIT_DIR="${RUNS[$((CHOICE-1))]}"
        else
            echo "[ERROR] Invalid selection: $CHOICE" >&2
            exit 1
        fi
    fi
fi

if [[ -z "$AUDIT_DIR" || ! -d "$AUDIT_DIR" ]]; then
    echo "[ERROR] No audit directory found. Use --audit-dir <dir> or --list" >&2
    exit 1
fi

if [[ ! -f "$HTML_GEN" ]]; then
    echo "[ERROR] generate_html_report.py not found." >&2
    exit 1
fi

echo "Regenerating report from: $AUDIT_DIR"

# Severity: CLI > case_metadata.json (resolved via CaseLayout) > HIGH.
if [[ -z "$SEVERITY" ]]; then
    SEVERITY="$(python3 -c 'import json,sys
from pathlib import Path
from modules.core.layout import CaseLayout
try:
    L = CaseLayout(Path(sys.argv[1]))
    print(json.load(open(L.integrity_files["case_metadata"], encoding="utf-8")).get("severity", "HIGH"))
except Exception:
    print("HIGH")' "$AUDIT_DIR" 2>/dev/null)"
fi
case "$SEVERITY" in
    HIGH|MEDIUM|LOW) ;;
    *) SEVERITY="HIGH" ;;
esac

# Re-score findings from the collected artifacts (2D Severity x Confidence).
if [[ "$RESCORE" -eq 1 ]]; then
    if [[ -f "$FINDINGS_INDEX" ]]; then
        python3 "$FINDINGS_INDEX" --audit-dir "$AUDIT_DIR" --severity "$SEVERITY" || true
    fi
    if [[ -f "$POP_DB" ]]; then
        python3 "$POP_DB" --audit-dir "$AUDIT_DIR" || true
    fi
    if [[ -f "$NAV_PY" ]]; then
        python3 "$NAV_PY" --audit-dir "$AUDIT_DIR" || true
    fi
fi

# Apply analyst per-finding dispositions (expert-reviewed final report).
if [[ -n "$ANNOTATIONS" && -f "$ANNOTATIONS" ]]; then
    if [[ -f "$ANN_PY" ]]; then
        python3 "$ANN_PY" --audit-dir "$AUDIT_DIR" --annotations "$ANNOTATIONS" || true
    fi
fi

GEN_ARGS=(--audit-dir "$AUDIT_DIR" --domain "$DOMAIN")
[[ -n "$EXAMINER" ]] && GEN_ARGS+=(--examiner "$EXAMINER")
[[ -n "$EXAMINER_EMAIL" ]] && GEN_ARGS+=(--examiner-email "$EXAMINER_EMAIL")
[[ -n "$ANNOTATIONS" && -f "$ANNOTATIONS" ]] && GEN_ARGS+=(--annotations "$ANNOTATIONS")
[[ -n "$PORTABLE_BUNDLE" ]] && GEN_ARGS+=(--portable-bundle "$PORTABLE_BUNDLE")

# Regenerate the report FIRST; only refresh the evidence manifests when it
# succeeds (a half-written manifest over a failed report would hide the failure
# from --verify-run).
if python3 "$HTML_GEN" "${GEN_ARGS[@]}"; then
    # Resolve the canonical run dir (legacy forensic_audit_v4_* -> its parent)
    # so the success path always points at the real DFIR_REPORT.html location.
    RUN_DIR="$(python3 -c 'import sys
from pathlib import Path
from modules.core.layout import CaseLayout
print(CaseLayout(Path(sys.argv[1])).run_dir)' "$AUDIT_DIR" 2>/dev/null)"
    [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]] || RUN_DIR="$AUDIT_DIR"
    echo "[OK] Report regenerated: $RUN_DIR/DFIR_REPORT.html"
else
    echo "[ERROR] generate_html_report.py failed." >&2
    exit 1
fi

if [[ "$UPDATE_MANIFEST" -eq 1 ]]; then
    NPROC="${NPROC:-$(nproc 2>/dev/null || echo 1)}"
    RUN_DIR="$(python3 -c 'import sys
from pathlib import Path
from modules.core.layout import CaseLayout
print(CaseLayout(Path(sys.argv[1])).run_dir)' "$AUDIT_DIR" 2>/dev/null)"
    [[ -n "$RUN_DIR" && -d "$RUN_DIR" ]] || RUN_DIR="$AUDIT_DIR"

    echo "Refreshing evidence manifest: $RUN_DIR/evidence_manifest.sha512"
    (cd "$RUN_DIR" && find . -type f \
        ! -name "evidence_manifest.*" \
        ! -path "./delivery/*" \
        ! -name "*_report_bundle.zip*" \
        ! -name "*_cert_forensic_package.zip*" \
        -print0 | xargs -0 -P "$NPROC" -n 200 sha512sum > evidence_manifest.sha512) 2>/dev/null || true

    # A separate audit-dir manifest only makes sense for legacy runs where the
    # audit dir is a child of the run dir (v6.1: AUDIT_DIR == RUN_DIR).
    if [[ "$AUDIT_DIR" != "$RUN_DIR" ]]; then
        echo "Refreshing audit manifest: $AUDIT_DIR/evidence_manifest.sha512"
        (cd "$AUDIT_DIR" && find . -type f ! -name "evidence_manifest.*" -print0 \
            | xargs -0 -P "$NPROC" -n 200 sha512sum > evidence_manifest.sha512) 2>/dev/null || true
    fi
fi
