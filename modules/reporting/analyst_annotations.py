#!/usr/bin/env python3
# ==============================================================================
# modules/analyst_annotations.py — DFIR Toolkit v1.0 analyst review workflow.
#
# Purpose:
#   Apply the analyst's per-finding decisions to the unified artifact base.
#   Dispositions: CONFIRMED_MALICIOUS | BENIGN_EXPLAINED | FALSE_POSITIVE |
#   NEEDS_FOLLOWUP. Produces analyst_review_summary.json for the final expert
#   report and updates case_artifacts.sqlite disposition/analyst_note columns.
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

VALID_DISPOSITIONS = {
    "CONFIRMED_MALICIOUS", "BENIGN_EXPLAINED", "FALSE_POSITIVE", "NEEDS_FOLLOWUP",
}


def load_annotations(path: Path) -> List[Dict[str, str]]:
    """Load + validate analyst_annotations.json."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return []
    items = raw if isinstance(raw, list) else raw.get("annotations", [])
    valid: List[Dict[str, str]] = []
    for it in items:
        fid = str(it.get("finding_id", "")).strip()
        disp = str(it.get("disposition", "")).strip().upper()
        if not fid or disp not in VALID_DISPOSITIONS:
            continue
        valid.append({
            "finding_id": fid,
            "disposition": disp,
            "rationale": str(it.get("rationale", "")),
            "reviewer": str(it.get("reviewer", "")),
            "reviewed_utc": str(it.get("reviewed_utc", datetime.now(timezone.utc).isoformat())),
        })
    return valid


def apply(annotations: List[Dict[str, str]], findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_id = {a["finding_id"]: a for a in annotations}
    counts = {d: 0 for d in VALID_DISPOSITIONS}
    updated: List[Dict[str, Any]] = []
    for f in findings:
        fid = f.get("finding_id", f.get("file", ""))
        ann = by_id.get(fid)
        if ann:
            f["disposition"] = ann["disposition"]
            f["analyst_note"] = ann["rationale"]
            f["reviewed_by"] = ann["reviewer"]
            f["reviewed_utc"] = ann["reviewed_utc"]
            counts[ann["disposition"]] += 1
            updated.append(f)
    return {"counts": counts, "updated_findings": updated}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    ap.add_argument("--annotations", required=True, type=Path,
                    help="analyst_annotations.json")
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print("[ERROR] Audit directory not found", file=sys.stderr)
        return 2

    from modules.core.layout import CaseLayout
    _L = CaseLayout(args.audit_dir)
    annotations = load_annotations(args.annotations)
    db_path = _L.reports_files["artifacts_db"]

    # Update the artifact base dispositions (single commit after the loop).
    if db_path.is_file():
        with ArtifactStore(db_path) as store:
            for ann in annotations:
                store.conn.execute(
                    "UPDATE artifacts SET disposition=?, analyst_note=? WHERE finding_id=?",
                    (ann["disposition"], ann["rationale"], ann["finding_id"]))
            store.conn.commit()

    summary = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "annotations_applied": len(annotations),
        "counts": {d: 0 for d in VALID_DISPOSITIONS},
        "annotations": annotations,
    }
    for ann in annotations:
        summary["counts"][ann["disposition"]] += 1

    review_path = _L.reports_files["review_summary"]
    review_path.parent.mkdir(parents=True, exist_ok=True)
    review_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary["counts"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
