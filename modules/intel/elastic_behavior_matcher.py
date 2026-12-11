#!/usr/bin/env python3
# ==============================================================================
# modules/elastic_behavior_matcher.py — DFIR Toolkit v1.0 Elastic Behavioral Engine.
#
# Purpose:
#   Parse the LOCAL Elastic protections-artifacts behavior rules
#   (rules/elastic-protections/behavior/rules/{linux,cross-platform}/*.toml) and
#   evaluate them OFFLINE against the collected evidence: auditd EXECVE,
#   process accounting (pacct), shell history, cron, systemd, init.d and Plaso
#   timeline events. Outputs a prioritized match list with MITRE ATT&CK mapping.
#
#   NOTE: this is a signal matcher, not a full EQL engine — it extracts the
#   rule's key indicators (paths, actions, flags) and scores how many of them
#   are corroborated by the evidence.
#
# Changelog:
#   6.0.0 (2026-12-04) — initial implementation.
# ==============================================================================

from __future__ import annotations

import sys
from pathlib import Path

_TOOLKIT_ROOT = Path(__file__).resolve().parents[2]
for _d in (_TOOLKIT_ROOT, _TOOLKIT_ROOT / "modules/core", _TOOLKIT_ROOT / "modules/analyzers",
           _TOOLKIT_ROOT / "modules/intel", _TOOLKIT_ROOT / "modules/reporting"):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import argparse
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from modules.core.dfir_core import iter_evidence_files

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None

SIGNAL_RE = re.compile(
    r'(?:like|==|!=|in)\s*(?:\(([^)]*)\)|"([^"]+)"|\'([^\']+)\')', re.I)
IGNORE_SIGNALS = {"linux", "macos", "windows", "process", "file", "host", "event",
                  "user", "network", "registry", "dll", "image", "driver"}


def parse_toml(path: Path) -> Optional[Dict[str, Any]]:
    if tomllib is None:
        return None
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except Exception:
        return None
    rule = data.get("rule", {})
    if not rule:
        return None
    techniques, tactics = [], []
    for t in data.get("threat", []):
        for tech in t.get("technique", []):
            if tech.get("id"):
                techniques.append(tech["id"])
        if t.get("tactic", {}).get("id"):
            tactics.append(t["tactic"]["id"])
    return {
        "id": rule.get("id", ""),
        "name": rule.get("name", ""),
        "description": (rule.get("description") or "").strip(),
        "os_list": rule.get("os_list", []),
        "query": rule.get("query", ""),
        "mitre_techniques": techniques,
        "mitre_tactics": tactics,
        "file": str(path),
    }


def extract_signals(query: str) -> List[str]:
    """Extract the rule's key indicator literals from its EQL query."""
    signals: List[str] = []
    seen = set()
    for m in SIGNAL_RE.finditer(query):
        group = next((g for g in m.groups() if g), None)
        if not group:
            continue
        for token in re.split(r'[",\s]+', group):
            token = token.strip().strip('"\'')
            if not token or token in IGNORE_SIGNALS:
                continue
            if token.startswith(("/", "event.", "process.", "user.", "file.")):
                # keep path / field-value fragments of length >= 3
                if len(token) >= 3 and token not in seen:
                    seen.add(token)
                    signals.append(token)
    return signals[:80]


def _evidence_text(audit_dir: Path) -> str:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    sources = list(L.artifact_dirs("background_execution"))
    sources += list(L.artifact_dirs("user_apps"))
    sources += list(L.artifact_dirs("persistence"))
    sources += list(L.artifact_dirs("compromise_hunt"))
    sources.append(L.raw_subdir("timelines"))
    chunks: List[str] = []
    for base in sources:
        if base.is_file():
            try:
                chunks.append(base.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                pass
            continue
        if not base.is_dir() or base.is_symlink():
            continue
        for p in iter_evidence_files(L.audit_dir, base):
            try:
                if p.stat().st_size > 8 * 1024 * 1024:
                    continue
                chunks.append(p.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                pass
    return "\n".join(chunks)


# Overly generic root-path signals that match every Linux image — never score.
_GENERIC_SIGNALS = {
    "/*", "/bin/*", "/usr/*", "/usr/bin/*", "/sbin/*", "/usr/sbin/*",
    "/lib/*", "/etc/*", "/var/*", "/home/*", "/root/*",
}


def _signal_matches(signal: str, evidence: str) -> bool:
    if signal in _GENERIC_SIGNALS:
        return False
    if signal.endswith("/*"):
        return signal[:-1] in evidence  # glob: "/tmp/" prefix
    return signal in evidence


def evaluate(rule: Dict[str, Any], evidence: str) -> Dict[str, Any]:
    signals = extract_signals(rule.get("query", ""))
    matched = [s for s in signals if _signal_matches(s, evidence)]
    score = round(len(matched) / len(signals) * 100, 1) if signals else 0.0
    return {
        "id": rule["id"],
        "name": rule["name"],
        "mitre_techniques": rule["mitre_techniques"],
        "mitre_tactics": rule["mitre_tactics"],
        "signals_total": len(signals),
        "signals_matched": len(matched),
        "matched_signals": matched[:20],
        "score": score,
    }


def run(audit_dir: Path, rules_dir: Optional[Path] = None) -> Dict[str, Any]:
    rules_dir = rules_dir or (Path(__file__).resolve().parents[2] / "rules"
                              / "elastic-protections" / "behavior" / "rules")
    evidence = _evidence_text(audit_dir)

    results: List[Dict[str, Any]] = []
    for sub in ("linux", "cross-platform"):
        base = rules_dir / sub
        if not base.is_dir():
            continue
        for toml in sorted(base.rglob("*.toml")):
            rule = parse_toml(toml)
            if not rule or "linux" not in [o.lower() for o in rule.get("os_list", [])]:
                continue
            if not rule.get("query"):
                continue
            r = evaluate(rule, evidence)
            if r["signals_matched"] >= 2 or r["score"] >= 50:
                results.append(r)

    results.sort(key=lambda r: -r["score"])
    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        "rules_evaluated": len(results),
        "matches": results[:100],
    }


def _write(audit_dir: Path, data: Dict[str, Any]) -> None:
    from modules.core.layout import CaseLayout
    outdir = CaseLayout(audit_dir).artifact_dir("elastic_behavior")
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "elastic_behavior_matches.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["ELASTIC LINUX BEHAVIORAL ENGINE — OFFLINE MATCHES",
             f"Generated (UTC): {data['generated_utc']}",
             f"Rules with matches: {data['rules_evaluated']}", ""]
    for r in data["matches"]:
        lines.append(f"  [{r['score']:>5}%] {r['name']}")
        lines.append(f"          MITRE: {', '.join(r['mitre_techniques'])}")
        lines.append(f"          signals: {len(r['matched_signals'])}/{r['signals_total']} "
                     f"{r['matched_signals'][:6]}")
        lines.append("")
    (outdir / "elastic_behavior_matches.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    ap.add_argument("--rules-dir", type=Path, help="override rules directory")
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print("[ERROR] Audit directory not found", file=sys.stderr)
        return 2
    data = run(args.audit_dir, args.rules_dir)
    _write(args.audit_dir, data)
    print(json.dumps({"rules_evaluated": data["rules_evaluated"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
