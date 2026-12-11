#!/usr/bin/env bash
# ==============================================================================
# Script: setup_rules.sh
# Version: 1.0.0
# Author: Tambet Paide
# Purpose: Builds the 3-layer, OS-aware, pre-compiled (yarac) YARA rule system
#          and downloads offline threat-intelligence bases.
#
#   Layer 1  rules/compiled/linux_core.yarc          Linux + Multi-platform
#   Layer 2  rules/compiled/scripts_webshells.yarc   script / webshell / reverse-shell
#   Layer 3  rules/compiled/windows_pe_targeted.yarc Windows PE / MSIL / documents
#
#   Offline intel (rules/intel/):
#     mitre_attack_compact.json   Debian/Ubuntu Security Tracker JSON
#     cisa_kev.json               MalwareBazaar SHA-256, ThreatFox, LOLRMM
#
# Standards: MITRE ATT&CK, NIST SP 800-86 (rule provenance).
#
# Changelog:
#   6.0.0 (2026-12-04) — 3-layer yarac compilation, noisy-rule exclusions,
#                        rule-name collision resolution with source priority,
#                        yara-forge pre-built release download, offline intel,
#                        rules_manifest.json; removed rkhunter --propupd.
# ==============================================================================

set -uo pipefail
export LC_ALL=C
export TZ=UTC

TOOLKIT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -f "$TOOLKIT_ROOT/modules/core/colors.sh" ]]; then source "$TOOLKIT_ROOT/modules/core/colors.sh"; fi

RULES_DIR="$TOOLKIT_ROOT/rules"
COMPILED_DIR="$RULES_DIR/compiled"
INTEL_DIR="$RULES_DIR/intel"
MANIFEST="$RULES_DIR/rules_manifest.json"
mkdir -p "$COMPILED_DIR" "$INTEL_DIR"

SKIP_DOWNLOADS=0
[[ "${1:-}" == "--skip-downloads" ]] && SKIP_DOWNLOADS=1

# systemctl wrapper: as root call systemctl directly (minimal root-only hosts
# may not have sudo); otherwise fall back to `sudo -n systemctl`.
_systemctl() {
    if [[ $EUID -eq 0 ]]; then
        systemctl "$@"
    else
        sudo -n systemctl "$@"
    fi
}

log_banner "DFIR v1.0 — 3-LAYER YARA RULE BUILDER + OFFLINE INTEL"

# ---------------------------------------------------------------------------
# Sources (name -> url). Order = collision priority (first wins).
# ---------------------------------------------------------------------------
declare -A SOURCES=(
    ["signature-base"]="https://github.com/Neo23x0/signature-base.git"
    ["elastic-protections"]="https://github.com/elastic/protections-artifacts.git"
    ["reversinglabs"]="https://github.com/reversinglabs/reversinglabs-yara-rules.git"
)
# Deterministic collision priority: the FIRST source wins.
SOURCE_ORDER=("signature-base" "elastic-protections" "reversinglabs")

# Already-validated, collision-resolved rule files accepted into the 3 custom
# source layers (linux_core, scripts_webshells, windows_pe_targeted). Used to
# compile the consolidated all_custom_layers.yarc WITHOUT re-running per-file
# yarac validation.
ACCEPTED_CUSTOM_RULES=()
COLLECT_CUSTOM_RULES=0

# Noisy / non-standalone files excluded from every layer.
EXCLUDE_PATTERNS=(
    "*_ext_vars.yar" "thor_inverse_matches.yar" "gen_suspicious_strings.yar"
    "generic_anomalies.yar" "gen_file_anomalies.yar" "gen_case_anomalies.yar"
    "gen_pua.yar"
)

clone_or_update() {
    local name="$1" url="$2"
    local target="$RULES_DIR/$name"
    if [[ -d "$target/.git" ]]; then
        log_info "Updating $name ..."
        (cd "$target" && git pull --ff-only --quiet) 2>/dev/null \
            && log_ok "$name updated" || log_warn "$name update failed (using cached copy)"
    elif command -v git >/dev/null; then
        log_info "Cloning $name (shallow)..."
        # --sparse + --filter=blob:none can leave subtrees empty on a fresh
        # clone; a plain --depth 1 always fetches the tree. For the behavior
        # repo we then set the needed sparse dirs explicitly.
        git clone --depth 1 "$url" "$target" >/dev/null 2>&1 \
            && log_ok "$name cloned" || log_warn "$name clone failed"
        if [[ "$name" == "elastic-protections" && -d "$target" ]]; then
            (cd "$target" && git sparse-checkout set behavior/rules/linux \
                behavior/rules/cross-platform yara 2>/dev/null) || true
        fi
    else
        log_warn "git missing — skipping $name"
    fi
}

# ---------------------------------------------------------------------------
# Rule classification + exclusion + collision resolution
# ---------------------------------------------------------------------------

is_excluded() {
    local bn; bn="$(basename "$1")"
    local pat
    for pat in "${EXCLUDE_PATTERNS[@]}"; do
        [[ "$bn" == $pat ]] && return 0
    done
    return 1
}

# classify_file <file> : echo one of linux|web|windows|skip
classify_file() {
    local f="$1"
    is_excluded "$f" && { echo "skip"; return; }

    local bn; bn="$(basename "$f")"
    # Webshell / reverse-shell / script rules (scanned ONLY on text/script files).
    if [[ "$bn" =~ [Ww]ebshell|[Ww]eb_shell|[Ww]eb-shell|reverse_shell|reverse-shell|webshells ]]; then
        echo "web"; return
    fi
    # Linux + multi-platform high-precision rules.
    if [[ "$bn" == Linux_* || "$bn" == Linux.* || "$bn" == Multi_* \
          || "$bn" == apt_lnx_* || "$bn" == mal_lnx_* \
          || "$bn" == expl_lnx_* || "$bn" == gen_lnx_* \
          || "$bn" == bkdr_xz_* ]]; then
        echo "linux"; return
    fi
    # Everything else is Windows PE / MSIL / document focused (Elastic Windows_*,
    # ReversingLabs PE families, signature-base apt_* PE reports).
    echo "windows"
}

# Extract rule names from a YARA file (supports `rule X` and `private rule X`).
rule_names_in() {
    grep -hE '^[[:space:]]*(private[[:space:]]+)?rule[[:space:]]+[A-Za-z_][A-Za-z0-9_]*' "$1" 2>/dev/null \
        | sed -E 's/^[[:space:]]*(private[[:space:]]+)?rule[[:space:]]+//; s/[[:space:]].*$//'
}

# compile_layer <layer> <out.yarc> <file...>
compile_layer() {
    local layer="$1" out="$2"; shift 2
    local -A seen=()
    local accepted=() collisions=0 skipped_invalid=0 total_rules=0
    local f names n fcnt
    local tmpd; tmpd="$(mktemp -d)"

    for f in "$@"; do
        names="$(rule_names_in "$f")"
        [[ -z "$names" ]] && { skipped_invalid=$((skipped_invalid+1)); continue; }

        # Collision resolution: first source in SOURCES order wins.
        local dup=0
        for n in $names; do
            if [[ -n "${seen[$n]:-}" ]]; then
                dup=1; collisions=$((collisions+1))
                log_info "collision: '$n' already from ${seen[$n]} — skipping $(basename "$f")"
                break
            fi
        done
        [[ $dup -eq 1 ]] && continue

        # Validate the file with yarac before including it in the layer.
        if command -v yarac >/dev/null; then
            if ! yarac "$f" "$tmpd/_check.yarc" >/dev/null 2>&1; then
                skipped_invalid=$((skipped_invalid+1))
                log_warn "yarac validation failed — skipping $(basename "$f")"
                continue
            fi
        fi

        fcnt=0
        for n in $names; do seen[$n]="$f"; fcnt=$((fcnt+1)); done
        total_rules=$((total_rules + fcnt))
        accepted+=("$f")
    done
    # Collect this layer's validated files for the consolidated custom layer.
    if [[ "${COLLECT_CUSTOM_RULES:-0}" -eq 1 ]]; then
        ACCEPTED_CUSTOM_RULES+=("${accepted[@]}")
    fi
    rm -rf "$tmpd"

    # Persist the accepted rule count for the manifest (the .yarc is binary,
    # so grep -c cannot count rules inside it).
    echo "$total_rules" > "$COMPILED_DIR/$layer.rules_count" 2>/dev/null || true

    if [[ ${#accepted[@]} -eq 0 ]]; then
        log_warn "$layer: no valid rule files (collisions=$collisions invalid=$skipped_invalid)"
        return 0
    fi

    if command -v yarac >/dev/null; then
        if yarac "${accepted[@]}" "$out" >/dev/null 2>&1; then
            log_ok "$layer: compiled ${#accepted[@]} files -> $out (collisions skipped: $collisions, invalid: $skipped_invalid)"
        else
            log_err "$layer: yarac compile failed for ${#accepted[@]} files — layer skipped"
            rm -f "$out"
        fi
    else
        log_warn "$layer: yarac missing — layer skipped (install yara for compiled .yarc)"
        rm -f "$out"
    fi
}

# ---------------------------------------------------------------------------
# 1) Collect + classify + compile
# ---------------------------------------------------------------------------
log_step "[1/5] Cloning/updating rule sources..."
if [[ $SKIP_DOWNLOADS -eq 0 ]]; then
    for name in "${SOURCE_ORDER[@]}"; do
        clone_or_update "$name" "${SOURCES[$name]}"
    done
else
    log_info "--skip-downloads: using cached rule sources under $RULES_DIR"
fi

# Remove mock ransomware rules (test artifacts shipped inside elastic-protections).
find "$RULES_DIR/elastic-protections" -path '*ransomware/testing/mock_ransomware*' -delete 2>/dev/null || true

log_step "[2/5] Classifying rules into 3 layers..."
declare -a LAYER_LINUX=() LAYER_WEB=() LAYER_WINDOWS=()
while IFS= read -r -d '' f; do
    layer="$(classify_file "$f")"
    case "$layer" in
        linux)   LAYER_LINUX+=("$f") ;;
        web)     LAYER_WEB+=("$f") ;;
        windows) LAYER_WINDOWS+=("$f") ;;
    esac
done < <(find "$RULES_DIR/signature-base" "$RULES_DIR/elastic-protections" "$RULES_DIR/reversinglabs" \
            -type f \( -name "*.yar" -o -name "*.yara" \) -print0 2>/dev/null)

log_info "classified: linux=${#LAYER_LINUX[@]} web=${#LAYER_WEB[@]} windows=${#LAYER_WINDOWS[@]}"

log_step "[3/5] Compiling 3 layers (yarac -C equivalent, collision-safe)..."
COLLECT_CUSTOM_RULES=1
compile_layer "linux_core"          "$COMPILED_DIR/linux_core.yarc"          "${LAYER_LINUX[@]}"
compile_layer "scripts_webshells"   "$COMPILED_DIR/scripts_webshells.yarc"   "${LAYER_WEB[@]}"
compile_layer "windows_pe_targeted" "$COMPILED_DIR/windows_pe_targeted.yarc" "${LAYER_WINDOWS[@]}"
COLLECT_CUSTOM_RULES=0

# Consolidated custom layer: deduplicate rule names across the 3 already-validated
# layers (preserving SOURCE_ORDER priority, WITHOUT re-running per-file yarac
# validation) and compile them into one all_custom_layers.yarc.
if [[ ${#ACCEPTED_CUSTOM_RULES[@]} -gt 0 ]] && command -v yarac >/dev/null; then
    log_info "Compiling consolidated all_custom_layers.yarc from ${#ACCEPTED_CUSTOM_RULES[@]} validated files..."
    declare -A ALL_SEEN=()
    declare -a DEDUPED=()
    ALL_TOTAL=0
    ALL_COLLISIONS=0
    for _csrc in "${SOURCE_ORDER[@]}"; do
        for _cf in "${ACCEPTED_CUSTOM_RULES[@]}"; do
            [[ "$_cf" == "$RULES_DIR/$_csrc/"* ]] || continue
            _cnames="$(rule_names_in "$_cf")"
            [[ -z "$_cnames" ]] && continue
            _cdup=0
            for _cn in $_cnames; do
                if [[ -n "${ALL_SEEN[$_cn]:-}" ]]; then
                    _cdup=1; ALL_COLLISIONS=$((ALL_COLLISIONS+1)); break
                fi
            done
            [[ $_cdup -eq 1 ]] && continue
            for _cn in $_cnames; do
                ALL_SEEN[$_cn]="$_cf"
                ALL_TOTAL=$((ALL_TOTAL+1))
            done
            DEDUPED+=("$_cf")
        done
    done
    echo "$ALL_TOTAL" > "$COMPILED_DIR/all_custom_layers.rules_count" 2>/dev/null || true
    if [[ ${#DEDUPED[@]} -gt 0 ]]; then
        if yarac "${DEDUPED[@]}" "$COMPILED_DIR/all_custom_layers.yarc" >/dev/null 2>&1; then
            log_ok "all_custom_layers: compiled ${#DEDUPED[@]} files -> $COMPILED_DIR/all_custom_layers.yarc (cross-layer collisions skipped: $ALL_COLLISIONS)"
        else
            log_err "all_custom_layers: yarac compile failed for ${#DEDUPED[@]} files — consolidated layer skipped"
            rm -f "$COMPILED_DIR/all_custom_layers.yarc"
        fi
    else
        log_warn "all_custom_layers: no files survived cross-layer dedup"
    fi
else
    log_info "all_custom_layers: skipped (${#ACCEPTED_CUSTOM_RULES[@]} validated files)"
fi

# ---------------------------------------------------------------------------
# 2) yara-forge pre-built Core/Extended release (validated upstream)
# ---------------------------------------------------------------------------
if [[ $SKIP_DOWNLOADS -eq 0 ]]; then
    log_step "[4/5] Downloading yara-forge pre-built Core/Extended release..."
    if command -v curl >/dev/null; then
        for pkg in core extended; do
            url="https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-${pkg}.zip"
            bn="yara-forge-rules-${pkg}.zip"
            log_info "Downloading $bn ..."
            curl -fsSL --proto '=https' --tlsv1.2 --max-time 300 "$url" -o "$RULES_DIR/$bn" 2>/dev/null \
                && log_ok "$bn downloaded" || log_warn "$bn download failed"
            if [[ -f "$RULES_DIR/$bn" ]] && command -v unzip >/dev/null; then
                unzip -oq "$RULES_DIR/$bn" -d "$RULES_DIR/yara-forge-$pkg" 2>/dev/null \
                    && log_ok "$bn unpacked -> rules/yara-forge-$pkg" \
                    || log_warn "$bn unpack failed (unzip missing?)"
            fi
        done
    else
        log_warn "curl missing — skipping yara-forge release download."
    fi
fi

# Compile yara-forge Core into its own layer (validated upstream ruleset).
if [[ -d "$RULES_DIR/yara-forge-core" ]]; then
    log_info "Compiling yara-forge Core layer..."
    declare -a YF_FILES=()
    while IFS= read -r -d '' f; do
        YF_FILES+=("$f")
    done < <(find -P "$RULES_DIR/yara-forge-core" -type f -name '*.yar' -print0 2>/dev/null)
    if [[ ${#YF_FILES[@]} -gt 0 ]]; then
        compile_layer "yara_forge_core" "$COMPILED_DIR/yara_forge_core.yarc" "${YF_FILES[@]}"
    else
        log_warn "yara-forge-core unpacked but no .yar files found."
    fi
fi

# ---------------------------------------------------------------------------
# 3) Offline threat-intelligence bases
# ---------------------------------------------------------------------------
if [[ $SKIP_DOWNLOADS -eq 0 ]]; then
    log_step "[5/5] Downloading offline threat-intelligence bases..."
    if command -v curl >/dev/null; then
        # MITRE ATT&CK (enterprise) — full STIX JSON, compacted afterwards.
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 180 \
            "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json" \
            -o "$INTEL_DIR/mitre_attack_enterprise.json" 2>/dev/null \
            && log_ok "MITRE ATT&CK (enterprise) downloaded" \
            || log_warn "MITRE ATT&CK download failed"

        # CISA Known Exploited Vulnerabilities (official JSON feed).
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 \
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" \
            -o "$INTEL_DIR/cisa_kev.json" 2>/dev/null \
            && log_ok "CISA KEV downloaded" \
            || log_warn "CISA KEV download failed"

        # Debian Security Tracker (official JSON — package timeline + CVE).
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 180 \
            "https://security-tracker.debian.org/tracker/data/json" \
            -o "$INTEL_DIR/debian_security_tracker.json" 2>/dev/null \
            && log_ok "Debian Security Tracker downloaded" \
            || log_warn "Debian Security Tracker download failed"

        # Ubuntu Security Tracker (official JSON API).
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 180 \
            "https://ubuntu.com/security/cves.json" \
            -o "$INTEL_DIR/ubuntu_security_cves.json" 2>/dev/null \
            && log_ok "Ubuntu Security Tracker downloaded" \
            || log_warn "Ubuntu Security Tracker download failed"

        # MalwareBazaar recent SHA-256 hashes (1000.sha256).
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 \
            "https://mb-api.abuse.ch/downloads/1000.sha256" \
            -o "$INTEL_DIR/malwarebazaar_sha256.txt" 2>/dev/null \
            && log_ok "MalwareBazaar SHA-256 feed downloaded" \
            || log_warn "MalwareBazaar download failed"

        # ThreatFox recent IOCs (legacy unauthenticated JSON export; full exports
        # now require a free abuse.ch Auth-Key).
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 \
            "https://threatfox.abuse.ch/export/json/recent/" \
            -o "$INTEL_DIR/threatfox_recent.json" 2>/dev/null \
            && log_ok "ThreatFox recent IOCs downloaded" \
            || log_warn "ThreatFox download failed"

        # LOLRMM — Living Off the Land RMM/RAT catalog + network domains.
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 \
            "https://lolrmm.io/api/rmm_tools.json" \
            -o "$INTEL_DIR/lolrmm_tools.json" 2>/dev/null \
            && log_ok "LOLRMM catalog downloaded" \
            || log_warn "LOLRMM catalog download failed"
        curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 \
            "https://lolrmm.io/api/rmm_domains.csv" \
            -o "$INTEL_DIR/lolrmm_domains.csv" 2>/dev/null \
            && log_ok "LOLRMM domains downloaded" \
            || log_warn "LOLRMM domains download failed"
    else
        log_warn "curl missing — skipping offline intel downloads."
    fi
fi

# ---------------------------------------------------------------------------
# 3b) Compact MITRE ATT&CK (strip the 40 MB STIX to a minimal technique table
#     with descriptions cut at a sentence boundary).
# ---------------------------------------------------------------------------
if [[ -f "$INTEL_DIR/mitre_attack_enterprise.json" ]]; then
    log_step "Compacting MITRE ATT&CK -> mitre_attack_compact.json..."
    python3 - "$INTEL_DIR/mitre_attack_enterprise.json" "$INTEL_DIR/mitre_attack_compact.json" <<'PY'
import datetime
import json
import re
import sys

src, dst = sys.argv[1], sys.argv[2]
try:
    raw = json.load(open(src, encoding="utf-8"))
    objects = raw.get("objects", []) if isinstance(raw, dict) else []
except Exception:
    objects = []

def first_sentences(text, n=2):
    t = re.sub(r"\s+", " ", text or "").strip()
    parts = re.split(r"(?<=[.!?])\s+", t)
    return " ".join(parts[:n])[:600]

techniques = {}
for o in objects:
    if o.get("type") != "attack-pattern":
        continue
    if o.get("revoked") or o.get("x_mitre_deprecated"):
        continue
    ext = o.get("external_references", [])
    tid = next((e["external_id"] for e in ext if e.get("source_name") == "mitre-attack"), None)
    if not tid or not tid.startswith("T"):
        continue
    kill = [p.get("phase_name", "") for p in o.get("kill_chain_phases", [])]
    techniques[tid] = {
        "name": o.get("name", ""),
        "tactics": kill,
        "platforms": sorted(o.get("x_mitre_platforms", [])),
        "description": first_sentences(o.get("description", "")),
    }

out = {
    "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "technique_count": len(techniques),
    "techniques": techniques,
}
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(out, fh, ensure_ascii=False, indent=1)
print(f"[*]   compact MITRE: {len(techniques)} techniques -> {dst}")
PY
    log_ok "mitre_attack_compact.json written"
fi

# ---------------------------------------------------------------------------
# 3c) ClamAV database update (freshclam) + daemon; Plaso Docker image.
#     Both are skipped gracefully when their dependencies are absent (e.g. a
#     minimal Docker container without the Docker CLI).
# ---------------------------------------------------------------------------
if [[ $SKIP_DOWNLOADS -eq 0 ]]; then
    log_step "Updating ClamAV database (freshclam) and pulling Plaso Docker image..."
    if command -v freshclam >/dev/null 2>&1; then
        # The clamav-freshclam daemon holds /var/log/clamav/freshclam.log — stop
        # it first so a manual `freshclam` run can acquire the log lock, then
        # bring it back up. `sudo -n` fails gracefully inside Docker (no sudo).
        FRESHCLAM_WAS_ACTIVE=0
        if _systemctl is-active --quiet clamav-freshclam 2>/dev/null; then
            _systemctl stop clamav-freshclam >/dev/null 2>&1 && FRESHCLAM_WAS_ACTIVE=1
        fi
        freshclam --quiet 2>/dev/null && log_ok "ClamAV database updated" \
            || log_warn "freshclam failed (offline?) — using existing ClamAV DB"
        if [[ $FRESHCLAM_WAS_ACTIVE -eq 1 ]]; then
            _systemctl start clamav-freshclam >/dev/null 2>&1 || true
        fi
    else
        log_warn "freshclam missing — ClamAV DB not updated (sudo apt install -y clamav clamav-daemon)"
    fi
    if command -v clamd >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1; then
        _systemctl enable --now clamav-daemon >/dev/null 2>&1 \
            || _systemctl restart clamav-daemon >/dev/null 2>&1 \
            || log_warn "could not (re)start clamav-daemon without sudo" \
            || true
    fi
    # Linux Malware Detect (maldet) signature database update.
    if command -v maldet >/dev/null 2>&1; then
        maldet -u >/dev/null 2>&1 \
            && log_ok "maldet signature database updated" \
            || log_warn "maldet update failed (offline?)"
    fi
    if command -v docker >/dev/null 2>&1; then
        docker pull log2timeline/plaso >/dev/null 2>&1 \
            && log_ok "Plaso Docker image pulled" \
            || log_warn "Plaso Docker pull failed (offline?)"
    else
        log_info "Docker CLI absent — Plaso super-timeline skipped (container mode)."
    fi
fi

# ---------------------------------------------------------------------------
# 4) rules_manifest.json (provenance + per-layer stats)
# ---------------------------------------------------------------------------
log_step "Writing rules_manifest.json..."
GIT_REV() { git -C "$1" rev-parse HEAD 2>/dev/null || echo "unknown"; }
NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

{
    echo "{"
    printf '  "generated_utc": "%s",\n' "$NOW_UTC"
    printf '  "toolkit_version": "1.0.0",\n'
    echo '  "sources": {'
    first=1
    for name in "${SOURCE_ORDER[@]}"; do
        [[ $first -eq 1 ]] && first=0 || echo ','
        printf '    "%s": {"url": "%s", "commit": "%s"}' "$name" "${SOURCES[$name]}" "$(GIT_REV "$RULES_DIR/$name")"
    done
    echo ''
    echo '  },'
    echo '  "layers": {'
    LAYERS=()
    for l in linux_core scripts_webshells windows_pe_targeted yara_forge_core all_custom_layers; do
        [[ -f "$COMPILED_DIR/$l.yarc" ]] && LAYERS+=("$l")
    done
    for i in "${!LAYERS[@]}"; do
        layer="${LAYERS[$i]}"
        f="$COMPILED_DIR/$layer.yarc"
        sha=""
        cnt="$(tr -dc '0-9' < "$COMPILED_DIR/$layer.rules_count" 2>/dev/null || true)"
        cnt="${cnt:-0}"
        [[ -f "$f" ]] && sha="$(sha256sum "$f" 2>/dev/null | awk '{print $1}')"
        printf '    "%s": {"file": "compiled/%s.yarc", "rules": %s, "sha256": "%s"}' "$layer" "$layer" "$cnt" "$sha"
        [[ $i -lt $((${#LAYERS[@]}-1)) ]] && echo ','
    done
    echo ''
    echo '  },'
    printf '  "excluded_patterns": [%s]\n' "$(printf '"%s",' "${EXCLUDE_PATTERNS[@]}" | sed 's/,$//')"
    echo "}"
} > "$MANIFEST"
log_ok "rules_manifest.json: $MANIFEST"

log_banner "RULES INSTALLATION COMPLETE"
log_info "Compiled layers: $COMPILED_DIR"
log_info "Manifest:        $MANIFEST"
log_info "Offline intel:   $INTEL_DIR"
