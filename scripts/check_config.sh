#!/usr/bin/env bash
# =============================================================================
# check_config.sh — configuration security check
# -----------------------------------------------------------------------------
# Validates the DFIR toolkit configuration for insecure settings:
#   - local config permissions (must be 600, since they may hold secrets)
#   - API keys stored in files (prefer environment variables)
#   - missing identity / case values
#   - unsafe organization slug
#
# Checks BOTH the canonical config/ directory AND the legacy repository root
# locations, so a migrated checkout never silently skips a secret file.
#
# Usage: ./check_config.sh [--fix]
# =============================================================================

set -uo pipefail

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIX=0
[[ "${1:-}" == "--fix" ]] && FIX=1

WARN=0
ok()   { printf '  \033[32m[OK]\033[0m   %s\n' "$*"; }
warn() { printf '  \033[33m[WARN]\033[0m %s\n' "$*"; WARN=$((WARN+1)); }

echo "CONFIGURATION SECURITY CHECK"

# Local/secret files that must be 0600 (both canonical and legacy root paths).
CONFIG_CANDIDATES=(
    "$TOOLKIT_ROOT/config/config.local.conf"
    "$TOOLKIT_ROOT/config.local.conf"
)
SECRET_CANDIDATES=(
    "$TOOLKIT_ROOT/config/secrets.local.conf"
    "$TOOLKIT_ROOT/secrets.local.conf"
)

check_perms() {
    local f="$1" label="$2"
    if [[ -f "$f" ]]; then
        perms=$(stat -c %a "$f" 2>/dev/null)
        if [[ "$perms" != "600" ]]; then
            warn "$label permissions are $perms (should be 600 — may contain secrets)."
            if [[ "$FIX" -eq 1 ]]; then
                chmod 600 "$f" && ok "Fixed $label permissions to 600."
            fi
        else
            ok "$label permissions are 600."
        fi
    fi
}

for c in "${CONFIG_CANDIDATES[@]}"; do
    check_perms "$c" "$(basename "$c")"
done
for s in "${SECRET_CANDIDATES[@]}"; do
    check_perms "$s" "$(basename "$s")"
done

# Content checks use the first existing config file (canonical first, then
# legacy root).
CONFIG=""
for c in "$TOOLKIT_ROOT/config/config.local.conf" "$TOOLKIT_ROOT/config.local.conf" "$TOOLKIT_ROOT/config/config.conf"; do
    if [[ -f "$c" ]]; then
        CONFIG="$c"
        break
    fi
done

if [[ -z "$CONFIG" ]]; then
    warn "No configuration file found (expected config/config.conf, config/config.local.conf or config.local.conf)."
else
    echo "Using: $CONFIG"

    if grep -Eiq '^(export[[:space:]]+)?(vt_api_key|otx_api_key|misp_api_key)=' "$CONFIG"; then
        warn "API keys found in $CONFIG — prefer environment variables (VT_API_KEY / OTX_API_KEY / MISP_API_KEY)."
    else
        ok "No API keys stored in config file."
    fi

    examiner=$(grep -E '^[[:space:]]*examiner=' "$CONFIG" | tail -n1 | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*$//')
    email=$(grep -E '^[[:space:]]*examiner_email=' "$CONFIG" | tail -n1 | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*$//')
    [[ -z "$examiner" ]] && warn "examiner is empty — it will be prompted interactively." || ok "examiner is set."
    [[ -z "$email" ]] && warn "examiner_email is empty — it will be prompted interactively." || ok "examiner_email is set."

    slug=$(grep -E '^[[:space:]]*org_slug=' "$CONFIG" | tail -n1 | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*$//')
    if [[ -n "$slug" && ! "$slug" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
        warn "org_slug '$slug' is unsafe (use lowercase letters, digits, '-' or '_')."
    elif [[ -z "$slug" ]]; then
        warn "org_slug is empty — using default 'dfir'."
    else
        ok "org_slug is safe: $slug"
    fi
fi

echo
if [[ "$WARN" -eq 0 ]]; then
    echo "CONFIGURATION OK — no insecure settings detected."
else
    echo "CONFIGURATION HAS $WARN WARNING(S) — review them above."
fi
exit 0
