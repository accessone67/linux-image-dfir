#!/usr/bin/env python3
"""VirusTotal hash lookup and optional upload (v1.0.0).

Reads suspicious-file SHA-256 hashes (23_suspicious_files/suspicious_files.json)
and, if a VirusTotal API key is set, queries their verdict. Uploads happen ONLY
with an explicit --upload flag and only for files smaller than 32 MB.

Usage:
  export VT_API_KEY=xxx
  python3 virustotal_lookup.py --audit-dir <forensic_audit_v4_*>
  python3 virustotal_lookup.py --audit-dir <...> --upload

Output: <audit>/25_apt_indicators/virustotal_results.json + .txt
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
import csv
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from modules.core.dfir_core import iter_evidence_files

MAX_UPLOAD = 32 * 1024 * 1024
DEFAULT_RPM = 4  # VirusTotal public API: 4 lookups / minute


def _stream_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_hashes_from_sources(audit_dir: Path) -> List[Dict[str, str]]:
    """Collect hashes from ALL high-risk sources (not just suspicious_files.json).

    Sources: dpkg_md5_anomalies.csv (md5), unpackaged_elf.csv + high_entropy_elf.csv
    (sha256), suspicious_files.json (sha256), carved .exe/.dll files (sha256).
    """
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    items: List[Dict[str, str]] = []
    seen: Set[str] = set()

    def add(h: str, path: str, algo: str) -> None:
        if h and h not in seen and len(h) in (32, 40, 64):
            seen.add(h)
            items.append({"hash": h, "path": path, "algo": algo})

    binaries = L.artifact_dir("binaries_elf")
    csv_sources = [
        ("unpackaged_elf.csv", "sha256"),
        ("high_entropy_elf.csv", "sha256"),
        ("dpkg_md5_anomalies.csv", "md5"),
    ]
    for rel, field in csv_sources:
        p = binaries / rel
        if not p.is_file():
            continue
        try:
            with p.open(encoding="utf-8", errors="ignore") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    h = (row.get("sha256") or row.get("actual_md5") or "").strip()
                    add(h, row.get("path", ""), "sha256" if len(h) == 64 else "md5")
        except OSError:
            continue

    sj = L.find_artifact("filesystem", "suspicious_files.json")
    if sj is None:
        sj = L.audit_dir / "23_suspicious_files" / "suspicious_files.json"
    try:
        data = json.loads(sj.read_text(encoding="utf-8", errors="ignore"))
        for f in data.get("findings", []) or []:
            add(f.get("sha256", ""), f.get("path", ""), "sha256")
    except Exception:
        pass

    carved = L.raw_subdir("carved")
    if carved.is_dir() and not carved.is_symlink():
        for p in iter_evidence_files(L.audit_dir, carved):
            if p.suffix.lower() not in (".exe", ".dll", ".sys", ".bin"):
                continue
            try:
                if p.stat().st_size <= MAX_UPLOAD:
                    add(_stream_sha256(p), str(p.relative_to(L.audit_dir)), "sha256")
            except OSError:
                continue
    return items


def _vt_get(api_key: str, sha: str, backoff: bool = True) -> Dict[str, Any]:
    url = f"https://www.virustotal.com/api/v3/files/{sha}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read().decode("utf-8", "ignore"))
        except urllib.error.HTTPError as e:
            if e.code == 429 and backoff:
                time.sleep(60 * (attempt + 1))  # VT public API resets every minute
                continue
            if e.code == 404:
                return {"_not_found": True}
            return {"_error": f"HTTP {e.code}"}
        except Exception as e:
            return {"_error": str(e)}
    return {"_error": "HTTP 429 (rate limited after retries)"}


def _is_executable(path: Path) -> bool:
    """Only upload real executables (MZ / ELF magic) or suspicious extensions."""
    if path.suffix.lower() in (".exe", ".dll", ".sys", ".so", ".ko", ".bin", ".elf"):
        return True
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
        return magic in (b"MZ\x90\x00", b"\x7fELF")
    except OSError:
        return False


def _vt_upload(api_key: str, path: Path) -> Dict[str, Any]:
    boundary = "----dfirvtboundary7MA4YWxk"
    data = f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{path.name}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode()
    data += path.read_bytes()
    data += f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(
        "https://www.virustotal.com/api/v3/files",
        data=data,
        headers={"x-apikey": api_key, "Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read().decode("utf-8", "ignore"))
    except urllib.error.HTTPError as e:
        return {"_error": f"HTTP {e.code}"}
    except Exception as e:
        return {"_error": str(e)}


def _verdict_from_stats(attributes: Dict[str, Any]) -> Dict[str, Any]:
    stats = attributes.get("last_analysis_stats", {}) or {}
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "undetected": stats.get("undetected", 0),
        "harmless": stats.get("harmless", 0),
        "total": sum(stats.values()),
        "names": (attributes.get("meaningful_name") or "—"),
    }


def run(audit_dir: Path, api_key: str, upload: bool, rpm: int = DEFAULT_RPM) -> Dict[str, Any]:
    if not api_key:
        return {
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "api_key_set": False,
            "status": "SKIPPED",
            "queried": 0,
            "malicious": 0,
            "suspicious": 0,
            "clean": 0,
            "results": [{"_note": "VT_API_KEY not set — VirusTotal queries skipped."}],
            "uploads": [],
        }

    hashes = _load_hashes_from_sources(audit_dir)
    interval = max(0.2, 60.0 / max(1, rpm))

    results: List[Dict[str, Any]] = []
    for i, h in enumerate(hashes[:50]):
        if i > 0:
            time.sleep(interval)
        resp = _vt_get(api_key, h["hash"])
        if "_error" in resp or "error" in resp:
            results.append({"sha256": h["hash"], "path": h["path"],
                            "verdict": "ERROR", "detail": resp.get("_error", "error")})
            continue
        if resp.get("_not_found"):
            results.append({"sha256": h["hash"], "path": h["path"],
                            "verdict": "UNKNOWN", "detail": "Not analyzed in VirusTotal yet"})
            continue
        attrs = resp.get("data", {}).get("attributes", {}) or {}
        v = _verdict_from_stats(attrs)
        if v["malicious"] > 0:
            verdict = "MALICIOUS"
        elif v["suspicious"] > 0:
            verdict = "SUSPICIOUS"
        elif v["undetected"] == 0 and v["total"] == 0:
            verdict = "UNKNOWN"
        else:
            verdict = "CLEAN"
        results.append({"sha256": h["hash"], "path": h["path"], "verdict": verdict,
                        "malicious": v["malicious"], "suspicious": v["suspicious"],
                        "undetected": v["undetected"], "total": v["total"], "name": v["names"]})

    uploads: List[Dict[str, Any]] = []
    if upload:
        from modules.core.layout import CaseLayout
        L = CaseLayout(audit_dir)
        carved_dir = L.raw_subdir("carved")
        uploaded = 0
        for p in sorted(iter_evidence_files(L.audit_dir, carved_dir)) if carved_dir.is_dir() and not carved_dir.is_symlink() else []:
            if uploaded >= 5:
                break
            try:
                if not _is_executable(p):
                    continue
                sz = p.stat().st_size
            except OSError:
                continue
            if sz > MAX_UPLOAD or sz < 100:
                continue
            print(f"[*] uploading {p.name} ({sz} bytes) to VirusTotal", file=sys.stderr)
            resp = _vt_upload(api_key, p)
            uploads.append({"path": str(p.relative_to(L.audit_dir)), "size": sz, "result": resp})
            uploaded += 1

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "api_key_set": True,
        "status": "OK",
        "queried": len(results),
        "malicious": sum(1 for r in results if r.get("verdict") == "MALICIOUS"),
        "suspicious": sum(1 for r in results if r.get("verdict") == "SUSPICIOUS"),
        "clean": sum(1 for r in results if r.get("verdict") == "CLEAN"),
        "results": results,
        "uploads": uploads,
    }


def _write(audit_dir: Path, data: Dict[str, Any]) -> None:
    from modules.core.layout import CaseLayout
    outdir = CaseLayout(audit_dir).artifact_dir("apt_indicators")
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "virustotal_results.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = ["VIRUSTOTAL HASH LOOKUP / UPLOAD",
             f"Generated (UTC): {data['generated_utc']}",
             f"API key: {'set' if data['api_key_set'] else 'MISSING'}",
             f"Status: {data.get('status', 'OK')}",
             f"Queried: {data['queried']} | MALICIOUS={data['malicious']} | "
             f"SUSPICIOUS={data['suspicious']} | CLEAN={data['clean']}",
             ""]
    for r in data["results"]:
        if "verdict" not in r:
            continue
        lines.append(f"  [{r['verdict']}] {r.get('path', '')}  sha256={r.get('sha256','')[:16]}…")
        if r.get("verdict") in ("MALICIOUS", "SUSPICIOUS"):
            lines.append(f"    name={r.get('name','')} | malicious={r.get('malicious',0)} "
                         f"suspicious={r.get('suspicious',0)} total={r.get('total',0)}")
    lines.append("")
    if data["uploads"]:
        lines.append("Uploads:")
        for u in data["uploads"]:
            lines.append(f"  {u.get('path','')}: {json.dumps(u.get('result',{}), ensure_ascii=False)[:200]}")
    lines.append("NOTE: VirusTotal verdict is external threat intel, NOT an independent forensic confirmation.")
    (outdir / "virustotal_results.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    ap.add_argument("--upload", action="store_true", help="Upload suspicious EXECUTABLES only (up to 32 MB)")
    ap.add_argument("--api-key", default=None, help="VirusTotal API key (or env VT_API_KEY)")
    ap.add_argument("--vt-rpm", type=int, default=DEFAULT_RPM,
                    help=f"Lookups per minute (default {DEFAULT_RPM} — VT public API limit)")
    args = ap.parse_args(argv)
    api_key = args.api_key or os.environ.get("VT_API_KEY", "")
    if not args.audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {args.audit_dir}", file=sys.stderr)
        return 2
    data = run(args.audit_dir, api_key, args.upload, max(1, args.vt_rpm))
    _write(args.audit_dir, data)
    print(json.dumps({"status": data.get("status", "OK"), "queried": data["queried"],
                      "malicious": data["malicious"], "suspicious": data["suspicious"],
                      "api_key_set": data["api_key_set"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
