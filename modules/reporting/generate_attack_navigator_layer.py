#!/usr/bin/env python3
# ==============================================================================
# modules/generate_attack_navigator_layer.py — DFIR Toolkit v1.0.
#
# Purpose:
#   Export the MITRE ATT&CK Navigator heatmap layer from the consolidated
#   findings index, so analysts can open the case in ATT&CK Navigator.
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


def build(audit_dir: Path) -> Dict[str, Any]:
    from modules.core.layout import CaseLayout
    _L = CaseLayout(audit_dir)
    fi = _L.reports_files["findings_json"]
    if not fi.is_file():
        fi = _L.audit_dir / "findings_index.json"
    findings: List[Dict[str, Any]] = []
    if fi.is_file():
        try:
            findings = json.loads(fi.read_text(encoding="utf-8", errors="ignore")).get("findings", [])
        except json.JSONDecodeError:
            pass

    techniques: Dict[str, Dict[str, Any]] = {}
    for f in findings:
        cat = f.get("category", "other")
        score = f.get("score", 0)
        for t in (f.get("attack") or ATTACK_MAP.get(cat, [])):
            cur = techniques.setdefault(t, {"techniqueID": t, "score": 0, "comment": []})
            cur["score"] = max(cur["score"], score)
            cur["comment"].append(f.get("file", "")[:60])

    tech_list = []
    for t, info in sorted(techniques.items()):
        tech_list.append({
            "techniqueID": t,
            "score": info["score"],
            "comment": " | ".join(sorted(set(info["comment"])))[:300],
        })

    return {
        "name": "DFIR Toolkit — attack navigator layer",
        "versions": {"attack": "15", "navigator": "4.9", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        "filters": {"platforms": ["linux"]},
        "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": tech_list,
        "gradient": {"colors": ["#ffffff", "#ffd966", "#ff6666"], "minValue": 0, "maxValue": 100},
        "legendItems": [{"label": "score 0-39", "color": "#ffffff"},
                        {"label": "score 40-84", "color": "#ffd966"},
                        {"label": "score 85-100", "color": "#ff6666"}],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "metadata": [],
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print("[ERROR] Audit directory not found", file=sys.stderr)
        return 2
    from modules.core.layout import CaseLayout
    layer = build(args.audit_dir)
    out = CaseLayout(args.audit_dir).reports_files["navigator_layer"]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(layer, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"techniques": len(layer["techniques"]), "layer": str(out)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
