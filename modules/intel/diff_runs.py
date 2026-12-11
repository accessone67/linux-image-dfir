#!/usr/bin/env python3
"""Compare two audit runs (v1.0.0).

Compares two forensic_audit_v4_* directories and reports changes:
new/removed/changed files, changed hashes and TRIAGE metric changes.

Usage:
  python3 diff_runs.py --a <audit1> --b <audit2> [--out <diff.txt>]
"""

from __future__ import annotations

import sys
from pathlib import Path

_TOOLKIT_ROOT = Path(__file__).resolve().parents[2]
for _d in (_TOOLKIT_ROOT, _TOOLKIT_ROOT / "modules/core", _TOOLKIT_ROOT / "modules/analyzers",
           _TOOLKIT_ROOT / "modules/intel", _TOOLKIT_ROOT / "modules/reporting"):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import argparse
import hashlib
from typing import Dict, List, Optional, Sequence


def _hash_file(p: Path) -> str:
    h = hashlib.sha256()
    try:
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def _inventory(d: Path) -> Dict[str, str]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(d)
    inv: Dict[str, str] = {}
    for p in L.run_dir.rglob("*"):
        try:
            if not p.is_file() or p.is_symlink():
                continue
        except OSError:
            continue
        if p.name == "evidence_manifest.sha512":
            continue
        rel = str(p.relative_to(L.run_dir))
        if rel.split("/")[0] == "delivery":
            continue
        inv[rel] = _hash_file(p)
    return inv


def _triage_metrics(d: Path) -> Dict[str, str]:
    from modules.core.layout import CaseLayout
    m: Dict[str, str] = {}
    t = CaseLayout(d).reports_files["triage"]
    if not t.is_file():
        return m
    for line in t.read_text(encoding="utf-8", errors="ignore").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            m[k.strip()] = v.strip()
    return m


def diff(a: Path, b: Path) -> List[str]:
    ia, ib = _inventory(a), _inventory(b)
    lines: List[str] = [
        "=" * 80,
        " COMPARISON OF TWO AUDIT RUNS",
        "=" * 80,
        f" A: {a}",
        f" B: {b}",
        "",
    ]
    only_a = sorted(set(ia) - set(ib))
    only_b = sorted(set(ib) - set(ia))
    changed = sorted(k for k in set(ia) & set(ib) if ia[k] != ib[k])
    lines.append(f"New files (only B): {len(only_b)}")
    lines.append(f"Removed files (only A): {len(only_a)}")
    lines.append(f"Changed files: {len(changed)}")
    lines.append("")

    for k in only_b[:80]:
        lines.append(f"  [NEW]  {k}")
    for k in only_a[:80]:
        lines.append(f"  [REMOVED] {k}")
    for k in changed[:80]:
        lines.append(f"  [CHANGED] {k}")
    lines.append("")

    ma, mb = _triage_metrics(a), _triage_metrics(b)
    lines.append("TRIAGE changes:")
    for k in sorted(set(ma) | set(mb)):
        if ma.get(k) != mb.get(k):
            lines.append(f"  {k}: {ma.get(k,'—')} -> {mb.get(k,'—')}")
    lines.append("=" * 80)
    return lines


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--a", required=True, type=Path)
    ap.add_argument("--b", required=True, type=Path)
    ap.add_argument("--out", default=None, type=Path)
    args = ap.parse_args(argv)
    if not args.a.is_dir() or not args.b.is_dir():
        print("[ERROR] Both directories must be audit directories.", file=sys.stderr)
        return 2
    lines = diff(args.a, args.b)
    text = "\n".join(lines) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"Comparison written to: {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
