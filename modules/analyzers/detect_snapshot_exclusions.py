#!/usr/bin/env python3
# ==============================================================================
# modules/detect_snapshot_exclusions.py — DFIR Toolkit v1.0.
#
# Purpose:
#   Detect which tool created a snapshot (mx-snapshot/remaster.sh, Timeshift,
#   Cubic, Systemback or raw dd/E01) and parse its exclusion lists so the report
#   can honestly explain which missing logs/directories are due to the snapshot
#   tool's OWN exclusions — not attacker log-wiping.
#
# Output: 01_integrity/snapshot_exclusions.json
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

from modules.core.dfir_core import safe_read_text

# Tool fingerprints: (name, evidence path glob, marker strings in that file).
TOOL_FINGERPRINTS = [
    ("mx-snapshot", ["etc/mx-snapshot.conf", "etc/mx-snapshot-*.conf"],
     ["mx-snapshot", "MX Snapshot", "remaster.sh"]),
    ("Timeshift", ["etc/timeshift/timeshift.json", "etc/timeshift.json"],
     ["timeshift", "rsync", "btrfs"]),
    ("Cubic", ["etc/cubic.conf", "usr/share/cubic"], ["cubic", "Cubic"]),
    ("Systemback", ["etc/systemback.conf", "usr/share/systemback"], ["systemback", "Systemback"]),
    ("raw dd / E01", [], ["dd if=", "dcfldd", "ewfacquire"]),
]

EXCLUSION_GLOBS = [
    "etc/mx-snapshot.conf",
    "etc/mx-snapshot-*.conf",
    "usr/local/share/excludes/*snapshot*",
    "usr/local/share/excludes/*mx*",
    "etc/timeshift/timeshift.json",
    "etc/timeshift.json",
    "etc/cubic.conf",
    "etc/systemback.conf",
]


def _read(root: Path, p: Path) -> str:
    return safe_read_text(root, p)


def _tool_from_file(root: Path, path: str, markers: List[str]) -> bool:
    p = root / path
    if p.is_file():
        text = _read(root, p)
        if any(m in text for m in markers):
            return True
    # glob variant
    for cand in root.glob(path):
        if cand.is_file():
            text = _read(root, cand)
            if any(m in text for m in markers):
                return True
    return False


def detect(root: Path) -> Dict[str, Any]:
    detected: List[str] = []
    # Positive detection from config/evidence files.
    for name, paths, markers in TOOL_FINGERPRINTS:
        if paths and any(_tool_from_file(root, p, markers) for p in paths):
            if name not in detected:
                detected.append(name)
    # Heuristic: raw dd/E01 leaves no snapshot config — flag as "raw image".
    if not detected:
        detected.append("raw dd / E01 (no snapshot tool artifacts)")

    exclusions: Dict[str, Any] = {}
    for pattern in EXCLUSION_GLOBS:
        for p in sorted(root.glob(pattern)):
            if p.is_file():
                text = _read(root, p)
                # extract the exclude lines/entries for the report
                entries = [ln.strip() for ln in text.splitlines()
                           if ln.strip() and not ln.strip().startswith("#")]
                exclusions[str(p.relative_to(root))] = entries[:500]

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "snapshot_tool": detected,
        "exclusion_files": exclusions,
        "note": ("Missing logs/directories covered by these exclusion lists are "
                 "attributable to the snapshot tool, NOT to anti-forensic log wiping."),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print(f"[ERROR] Evidence root not found: {args.root}", file=sys.stderr)
        return 2
    data = detect(args.root)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "snapshot_exclusions.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"snapshot_tool": data["snapshot_tool"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
