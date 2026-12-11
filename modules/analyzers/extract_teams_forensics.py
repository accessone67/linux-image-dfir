#!/usr/bin/env python3
"""MS Teams chat log extraction (v1.0.0).

Parses MS Teams LevelDB / IndexedDB artifacts: real LevelDB (plyvel) + Snappy
decompression when available, with a raw byte-scan fallback that still recovers
message JSON fragments. Produces teams_chats_forensic.json + a SHA-256 manifest.

Changelog:
  6.0.0 (2026-12-04) — real LevelDB/Snappy parsing + byte-scan fallback,
                        originalArrivalTime / sender / channel extraction,
                        SHA-256 manifest of source database files.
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
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from modules.core.dfir_core import iter_evidence_files, stream_hash

try:
    import plyvel  # type: ignore
except ImportError:
    plyvel = None
try:
    import snappy  # type: ignore
except ImportError:
    snappy = None

EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
TS_RE = re.compile(r"originalArrivalTime[\"']?\s*:\s*[\"']([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z?)", re.I)
CONTENT_RE = re.compile(r"content[\"']?\s*:\s*\"((?:[^\"\\]|\\.)*)\"", re.I)
CHANNEL_RE = re.compile(r"(?:composeMode|channelId|conversationId)[\"']?\s*:\s*[\"']([^\"']+)[\"']", re.I)

MAX_RAW_SCAN_BYTES = 32 * 1024 * 1024  # 32 MiB per raw byte-scan file


def _find_dbs(root: Path) -> List[Path]:
    """Find Teams LevelDB dirs under home/root only, never following symlinks."""
    dbs: List[Path] = []
    for base in (root / "home", root / "root"):
        if not base.is_dir() or base.is_symlink():
            continue
        for dirpath, dirnames, _filenames in os.walk(base, topdown=True, followlinks=False):
            dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
            d = Path(dirpath)
            if "Teams" not in dirpath:
                continue
            if d.name == "leveldb" or d.name.endswith(".leveldb"):
                dbs.append(d)
    return sorted(set(dbs))


def _maybe_decompress(b: bytes) -> bytes:
    if snappy is not None and b[:1] == b"\x01":  # snappy chunk header heuristics
        try:
            return snappy.decompress(b)
        except Exception:
            return b
    return b


def _bytes_to_messages(blob: bytes, out: List[Dict[str, str]]) -> int:
    """Extract message fragments from raw bytes (fallback + post-decompress)."""
    n = 0
    text = blob.decode("utf-8", errors="ignore")
    for m in re.finditer(r"\{[^{}]*(?:originalArrivalTime|content|from)[^{}]*\}", text, re.I):
        frag = m.group(0)
        ts_m = TS_RE.search(frag)
        cont_m = CONTENT_RE.search(frag)
        chan_m = CHANNEL_RE.search(frag)
        sender = None
        sm = EMAIL_RE.search(frag[: frag.find("content") if "content" in frag else len(frag)])
        if sm:
            sender = sm.group(0)
        if cont_m or ts_m:
            out.append({
                "originalArrivalTime": ts_m.group(1) if ts_m else None,
                "sender": sender,
                "channel": chan_m.group(1) if chan_m else None,
                "content": (cont_m.group(1) if cont_m else frag)[:2000],
                "recovered_by": "byte-scan" if plyvel is None else "leveldb",
            })
            n += 1
    return n


def _manifest(db_files: List[Path], out: Path) -> None:
    lines = []
    for f in sorted(db_files):
        try:
            lines.append(f"{stream_hash(f, 'sha256')}  {f.name}")
        except OSError:
            pass
    (out / "teams_artifacts_manifest.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _copy_leveldb_to_temp(root: Path, db: Path, tmp_db: Path) -> None:
    """Copy only regular, non-symlink LevelDB files into a temp dir."""
    for src in iter_evidence_files(root, db):
        rel = src.relative_to(db)
        dst = tmp_db / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def run(root: Path, out: Path) -> Dict[str, Any]:
    dbs = _find_dbs(root)
    messages: List[Dict[str, str]] = []
    db_files: List[Path] = []
    seen = set()

    for db in dbs:
        if not db.is_dir() or db.is_symlink():
            continue
        db_files.extend(iter_evidence_files(root, db))
        if plyvel is not None:
            try:
                with tempfile.TemporaryDirectory() as td:
                    tmp_db = Path(td) / "db"
                    tmp_db.mkdir(parents=True, exist_ok=True)
                    _copy_leveldb_to_temp(root, db, tmp_db)
                    ldb = plyvel.DB(str(tmp_db), create_if_missing=False)
                    try:
                        for _k, v in ldb:
                            _bytes_to_messages(_maybe_decompress(v), messages)
                    finally:
                        ldb.close()
                continue
            except Exception:
                pass
        # fallback: scan every raw file (capped at 32 MiB each).
        for f in iter_evidence_files(root, db):
            try:
                if f.stat().st_size > MAX_RAW_SCAN_BYTES:
                    continue
                with f.open("rb") as fh:
                    _bytes_to_messages(fh.read(MAX_RAW_SCAN_BYTES), messages)
            except OSError:
                pass

    # de-duplicate (same ts+sender+content)
    dedup: List[Dict[str, str]] = []
    for m in messages:
        key = (m.get("originalArrivalTime"), m.get("sender"), m.get("content"))
        if key in seen:
            continue
        seen.add(key)
        dedup.append(m)

    data = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        "status": "OK",
        "messages": dedup,
        "count": len(dedup),
        "leveldb_engine": "plyvel" if plyvel else "byte-scan fallback",
        "snappy_available": snappy is not None,
        "databases": [str(db.relative_to(root)) for db in dbs],
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "teams_chats_forensic.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    _manifest(db_files, out)
    print(json.dumps({"status": "OK", "messages": len(dedup), "databases": len(dbs)}))
    return data


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print("[ERROR] Evidence root not found", file=sys.stderr)
        return 2
    run(args.root, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
