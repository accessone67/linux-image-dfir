#!/usr/bin/env python3
# ==============================================================================
# modules/decode_obfuscated_scripts.py — DFIR Toolkit v1.0.
#
# Purpose:
#   Safely decode Base64 / Hex / gzip obfuscation blocks found in scripts IN
#   MEMORY (never writing decoded payloads to disk), then flag the decoded
#   content against reverse-shell / download-execute patterns. Output is masked
#   for any secret-like values.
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
import base64
import gzip
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from modules.core.dfir_core import iter_evidence_files, safe_read_text

B64_RE = re.compile(r"(?:echo\s+)?['\"]?([A-Za-z0-9+/=]{40,})['\"]?\s*\|\s*base64\s+-d")
HEX_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
GZIP_MAGIC = b"\x1f\x8b"

SUSPICIOUS_RE = re.compile(
    r"(?i)(/dev/tcp/|bash\s+-i|nc\s+-[a-z]*e\s|ncat\s+-[a-z]*e\s|socat|mkfifo|"
    r"curl\s+[^|]*\|\s*(ba)?sh|wget\s+.*-O\s*-\s*\|\s*(ba)?sh|base64\s+-d)")

SECRET_RE = re.compile(r"(?i)(password|passwd|token|apikey|api_key|secret)[\"']?\s*[:=]\s*[\"']?([^\"'\s&|;]+)")


def decode_b64(s: str) -> str:
    try:
        raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=False)
    except Exception:
        return ""
    # Nested gzip payloads ("... | base64 -d" where the decoded bytes are gzip).
    if raw[:2] == GZIP_MAGIC:
        gz = decode_gzip(raw)
        if gz:
            return gz
    try:
        return raw.decode("utf-8", "replace")
    except Exception:
        return ""


def decode_hex_escapes(s: str) -> str:
    # Only decode when there are >= 4 hex escapes (a meaningful payload), so a
    # single "\x41" inside a regex is not mangled.
    if len(HEX_RE.findall(s)) < 4:
        return s
    def repl(m: re.Match) -> str:
        try:
            return bytes.fromhex(m.group(1)).decode("utf-8", "replace")
        except Exception:
            return m.group(0)
    return HEX_RE.sub(repl, s)


def decode_gzip(data: bytes) -> str:
    if data[:2] != GZIP_MAGIC:
        return ""
    try:
        return gzip.decompress(data).decode("utf-8", "replace")
    except Exception:
        return ""


def _mask_secrets(text: str) -> str:
    def repl(m: re.Match) -> str:
        val = m.group(2)
        if len(val) > 4:
            return m.group(0).replace(val, val[:3] + "****" + val[-3:])
        return m.group(0)
    return SECRET_RE.sub(repl, text)


def analyze_file(path: Path, root: Optional[Path] = None) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    try:
        if root is not None:
            text = safe_read_text(root, path)
        else:
            text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return hits
    decoded_parts: List[str] = []

    for m in B64_RE.finditer(text):
        dec = decode_b64(m.group(1))
        if dec:
            decoded_parts.append(dec)
    hex_dec = decode_hex_escapes(text)
    if hex_dec != text and "\\x" in text:
        decoded_parts.append(hex_dec)

    for part in decoded_parts[:20]:
        if SUSPICIOUS_RE.search(part):
            hits.append({
                "file": str(path.relative_to(root)) if root is not None else str(path),
                "kind": "obfuscated_suspicious",
                "decoded": _mask_secrets(part)[:400],
                "masked": True,
            })
    return hits


def run(root: Path) -> Dict[str, Any]:
    all_hits: List[Dict[str, str]] = []
    bases = [root / "home", root / "root", root / "tmp", root / "var/tmp",
             root / "dev/shm", root / "opt", root / "usr/local", root / "var/www",
             root / "etc"]
    for d in bases:
        if not d.is_dir() or d.is_symlink():
            continue
        for p in iter_evidence_files(root, d):
            if p.suffix.lower() not in (".sh", ".pl", ".py", ".rb", ".php", ".cgi", ".jsp"):
                continue
            try:
                if p.stat().st_size > 2 * 1024 * 1024:
                    continue
            except OSError:
                continue
            all_hits.extend(analyze_file(p, root))
    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        "obfuscated_scripts_count": len(all_hits),
        "decoded_masked": True,
        "findings": all_hits,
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
    (args.out / "obfuscated_scripts.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"obfuscated_scripts_count": data["obfuscated_scripts_count"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
