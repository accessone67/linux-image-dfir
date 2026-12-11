#!/usr/bin/env bash
# ==============================================================================
# docker-entrypoint.sh — linux-image-dfir container entrypoint
# Author: Tambet Paide
#
# Subcommands:
#   setup-rules    download/compile YARA layers, offline intel, ClamAV DB
#   verify <dir>   re-verify a completed run (./run_full_forensics.sh --verify-run)
#   rescore <dir>  regenerate + rescore report (./scripts/regenerate_report.sh --rescore)
#   test           run unit tests + validation suite
#   <no args>      forward arguments directly to ./run_full_forensics.sh
# ==============================================================================
set -uo pipefail
export LC_ALL=C TZ=UTC

# Self-locate the toolkit root (no hardcoded /opt/... install path).
TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$TOOLKIT_ROOT" || exit 1

# Start clamd ONLY for the scan path (graceful fallback to clamscan otherwise).
# setup-rules / verify / rescore / test must not touch a ClamAV daemon.
_start_clamd() {
    if command -v clamd >/dev/null 2>&1 && [ -d /var/lib/clamav ] \
       && [ -n "$(find /var/lib/clamav -name '*.cvd' -o -name '*.cld' 2>/dev/null | head -n1)" ]; then
        (clamd >/var/log/clamd.log 2>&1 || true) &
        sleep 1
    fi
}

case "${1:-}" in
    setup-rules)
        ./scripts/setup_rules.sh
        ;;
    verify)
        shift
        ./run_full_forensics.sh --verify-run "$@"
        ;;
    rescore)
        shift
        ./scripts/regenerate_report.sh --rescore "$@"
        ;;
    test)
        python3 -m unittest discover -s tests/unit -v \
            && ./tests/run_validation_suite.sh
        ;;
    *)
        _start_clamd
        exec ./run_full_forensics.sh "$@"
        ;;
esac
