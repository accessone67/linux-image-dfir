#!/usr/bin/env python3
# ==============================================================================
# modules/analyze_desktop_artifacts.py — DFIR Toolkit v1.0.
#
# Purpose:
#   Desktop artifacts: recently-used.xbel, Trash *.trashinfo, VS Code
#   state.vscdb, Remmina, FileZilla, Thunderbird. Secrets are masked.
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
import shutil
import sqlite3
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

from modules.core.dfir_core import iter_evidence_files


def _walk(root: Path) -> Iterable[Path]:
    """Walk ONLY ``home`` and ``root``, never leaving the evidence root."""
    for base in (root / "home", root / "root"):
        if base.is_dir() and not base.is_symlink():
            yield from iter_evidence_files(root, base)


def _recent_files(root: Path, files: Optional[List[Path]] = None) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if files is None:
        files = list(_walk(root))
    for f in files:
        if f.name != "recently-used.xbel":
            continue
        try:
            tree = ET.parse(f)
        except Exception:
            continue
        for bm in tree.iter("bookmark"):
            href = bm.get("href", "")
            added = bm.get("added", "")
            out.append({"file": str(f.relative_to(root)), "href": href, "added": added})
    return out[:200]


def _trash_info(root: Path, files: Optional[List[Path]] = None) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if files is None:
        files = list(_walk(root))
    for f in files:
        if f.suffix != ".trashinfo":
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        path = re.search(r"^Path=(.+)$", text, re.M)
        date = re.search(r"^DeletionDate=(.+)$", text, re.M)
        out.append({"file": str(f.relative_to(root)),
                    "deleted_path": path.group(1) if path else "",
                    "deletion_date": date.group(1) if date else ""})
    return out[:200]


def _vscode_state(root: Path, files: Optional[List[Path]] = None) -> List[str]:
    out: List[str] = []
    if files is None:
        files = list(_walk(root))
    for f in files:
        if f.name != "state.vscdb":
            continue
        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td) / "state.vscdb"
                shutil.copy2(f, tmp)
                for suffix in ("-wal", "-shm"):
                    side = Path(str(f) + suffix)
                    if side.is_file() and not side.is_symlink():
                        shutil.copy2(side, Path(str(tmp) + suffix))
                conn = sqlite3.connect(str(tmp))
                try:
                    for row in conn.execute(
                        "SELECT value FROM ItemTable WHERE key='history.recentlyOpenedPathsList'"
                    ):
                        out.append(row[0][:2000])
                finally:
                    conn.close()
        except (OSError, sqlite3.Error):
            continue
    return out[:50]


def _remmina(root: Path, files: Optional[List[Path]] = None) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if files is None:
        files = list(_walk(root))
    for f in files:
        if f.suffix != ".remmina":
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        name = re.search(r"^name=(.+)$", text, re.M)
        server = re.search(r"^server=(.+)$", text, re.M)
        user = re.search(r"^username=(.+)$", text, re.M)
        out.append({"file": str(f.relative_to(root)),
                    "name": name.group(1) if name else "",
                    "server": server.group(1) if server else "",
                    "username": user.group(1) if user else "",
                    "password": "****REDACTED****" if "password=" in text else ""})
    return out[:100]


def _filezilla(root: Path, files: Optional[List[Path]] = None) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if files is None:
        files = list(_walk(root))
    for name in ("recentservers.xml", "sitemanager.xml"):
        for f in files:
            if f.name != name:
                continue
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            hosts = re.findall(r"<Host>([^<]+)</Host>", text)
            users = re.findall(r"<User>([^<]+)</User>", text)
            out.append({"file": str(f.relative_to(root)), "hosts": hosts[:20], "users": users[:20],
                        "passwords_masked": True})
    return out[:50]


def _thunderbird(root: Path, files: Optional[List[Path]] = None) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if files is None:
        files = list(_walk(root))
    for f in files:
        if f.name != "profiles.ini":
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        names = re.findall(r"^Name=(.+)$", text, re.M)
        out.append({"file": str(f.relative_to(root)), "profiles": names[:20]})
    return out[:50]


def run(root: Path) -> Dict[str, Any]:
    # Walk home + root ONCE and share the file list across all helpers instead
    # of re-walking the evidence tree seven separate times.
    files = list(_walk(root))
    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        "recently_used": _recent_files(root, files),
        "trash": _trash_info(root, files),
        "vscode_state": _vscode_state(root, files),
        "remmina": _remmina(root, files),
        "filezilla": _filezilla(root, files),
        "thunderbird": _thunderbird(root, files),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print("[ERROR] Evidence root not found", file=sys.stderr)
        return 2
    data = run(args.root)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "desktop_artifacts.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"recently_used": len(data["recently_used"]), "trash": len(data["trash"]),
                      "remmina": len(data["remmina"]), "filezilla": len(data["filezilla"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
