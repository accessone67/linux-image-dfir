#!/usr/bin/env python3
# ==============================================================================
# modules/populate_artifacts_db.py — DFIR Toolkit v1.0 unified SQLite artifact base.
#
# Purpose:
#   Read the consolidated findings_index.json (and ioc_summary.json) and write
#   every finding into the unified case_artifacts.sqlite (ArtifactStore schema),
#   assigning a stable finding_id (F-001, F-002, ...), MITRE ATT&CK mapping and
#   a numeric confidence. This is the single source of truth the analyst review
#   workflow (--annotations) and the HTML report build on.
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
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from modules.core.dfir_core import ArtifactStore

CONFIDENCE_NUM = {"confirmed": 0.95, "high": 0.7, "medium": 0.5, "low": 0.3}

ATTACK_MAP: Dict[str, List[str]] = {
    "auditd": ["T1059", "T1070"], "SSH keys": ["T1098", "T1021.004"],
    "reverse shells (YARA)": ["T1059", "T1071"], "shell hijack": ["T1546.004"],
    "systemd ExecStart": ["T1543.002"], "unpackaged ELF": ["T1105"],
    "high-entropy ELF": ["T1027"], "RPATH anomalies": ["T1574.006"],
    "ELF anomalies": ["T1027", "T1055"], "dpkg md5 anomalies": ["T1554"],
    "timestomping": ["T1070.006"], "rogue Root CA": ["T1553.004"],
    "Python persistence": ["T1546"], "log sabotage": ["T1070"],
    "C2 / reverse tunnel": ["T1572", "T1071"], "unsigned LKM": ["T1547.006"],
    "UID 0 accounts": ["T1078"], "PAM suspicious rules": ["T1556.003"],
    "RMM/RAT": ["T1219"], "suspicious files": ["T1105", "T1204"],
    "ClamAV": ["T1204"], "YARA": ["T1204"], "rootkit scanners": ["T1014"],
    "process accounting (pacct)": ["T1059"], "APT indicators": ["T1059", "T1071"],
    "VirusTotal threat intel": ["T1204"],
}

TACTIC_MAP: Dict[str, str] = {
    "T1059": "execution", "T1070": "defense-evasion", "T1098": "persistence",
    "T1021": "lateral-movement", "T1071": "command-and-control",
    "T1546": "persistence", "T1543": "persistence", "T1105": "command-and-control",
    "T1027": "defense-evasion", "T1574": "persistence", "T1554": "persistence",
    "T1553": "defense-evasion", "T1078": "initial-access", "T1556": "credential-access",
    "T1219": "command-and-control", "T1204": "execution", "T1014": "defense-evasion",
    "T1572": "command-and-control", "T1055": "defense-evasion",
    "T1547": "persistence", "T1552": "credential-access", "T1016": "discovery",
    "T1190": "initial-access", "T1140": "defense-evasion", "T1213": "collection",
}


def _module_id(file: str) -> str:
    if file.startswith("artifacts/"):
        parts = file.split("/")
        return parts[1] if len(parts) > 1 else parts[0]
    return file.split("/")[0] if "/" in file else "root"


def populate(audit_dir: Path) -> Dict[str, Any]:
    from modules.core.layout import CaseLayout
    _L = CaseLayout(audit_dir)
    fi = _L.reports_files["findings_json"]
    if not fi.is_file():
        fi = _L.audit_dir / "findings_index.json"
    if not fi.is_file():
        return {"status": "SKIPPED", "reason": "findings_index.json missing"}
    try:
        data = json.loads(fi.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return {"status": "SKIPPED", "reason": "findings_index.json unparseable"}

    db_path = _L.reports_files["artifacts_db"]
    inserted = 0
    with ArtifactStore(db_path) as store:
        for i, f in enumerate(data.get("findings", []), 1):
            cat = f.get("category", "other")
            mitre = f.get("attack") or ATTACK_MAP.get(cat, [])
            mitre_tactic = TACTIC_MAP.get(mitre[0].split(".")[0]) if mitre else None
            finding_id = f.get("finding_id") or f"F-{i:03d}"
            store.insert_artifact(
                finding_id=finding_id,
                module_id=_module_id(f.get("file", "")),
                artifact_type=cat,
                evidence_path=f.get("file", ""),
                timestamp_utc=datetime.now(timezone.utc).isoformat(),
                sha256=None,
                dpkg_verified=0,
                severity=f.get("severity", "MEDIUM"),
                confidence=CONFIDENCE_NUM.get(f.get("confidence", ""), 0.5),
                mitre_id=mitre[0] if mitre else None,
                mitre_tactic=mitre_tactic,
                rule_source=f.get("file", ""),
                human_summary=f"{cat} — score {f.get('score')}/100 "
                              f"{'[CONFIRMED]' if f.get('confirmed') else ''}".strip(),
                raw_ref=json.dumps(f, ensure_ascii=False)[:2000],
                disposition="NEEDS_FOLLOWUP",
                analyst_note=None,
            )
            inserted += 1

    return {"status": "OK", "database": str(db_path), "inserted": inserted}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {args.audit_dir}", file=sys.stderr)
        return 2
    print(json.dumps(populate(args.audit_dir)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
