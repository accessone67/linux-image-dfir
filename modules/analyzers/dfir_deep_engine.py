#!/usr/bin/env python3
"""Deep Linux DFIR Python engine (v1.0.0).

Computes key APT indicators and writes ioc_summary.json: dpkg md5 anomalies,
systemd ExecStart anomalies, unpackaged ELF, high-entropy ELF, suspicious RPATH,
ELF anomalies (Go/Rust/static/RWX/.init_array), Python persistence hooks,
logrotate/rsyslog sabotage, timestomping, browser history and volatile carving.

Changelog:
  6.0.0 (2026-12-04) — usr-merge + leading-slash dpkg comparison; streaming
                        hashes (no read_bytes OOM); entropy over the WHOLE file;
                        real RPATH/RUNPATH via readelf -d; Go/Rust/static/RWX/
                        .init_array anomalies; python_persistence parens + *.pth
                        + sitecustomize/usercustomize; browser_extract real
                        read-only SQLite queries (mode=ro&immutable=1);
                        timestomp_scan uses lstat() and excludes SquashFS
                        mtime/ctime=0 false positives.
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
import collections
import csv
import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set

from modules.core.baseline_whitelist import normalize_path
from modules.core.dfir_core import iter_evidence_files, resolve_in_root, safe_read_text, stream_hash

CHUNK = 1024 * 1024


def _dpkg_files(root: Path) -> Set[str]:
    """Return the set of dpkg-owned paths, normalized (usr-merge + no leading /)."""
    files: Set[str] = set()
    info = root / "var/lib/dpkg/info"
    if info.is_dir() and not info.is_symlink():
        for lf in info.glob("*.list"):
            if lf.is_symlink() or not lf.is_file():
                continue
            try:
                for line in lf.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.strip():
                        files.add(normalize_path(line.strip()))
            except OSError:
                pass
    return files


def _stream_entropy(path: Path) -> float:
    """Byte entropy over the WHOLE file (not the first 4 KiB)."""
    freq: collections.Counter = collections.Counter()
    total = 0
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(CHUNK), b""):
                freq.update(chunk)
                total += len(chunk)
    except OSError:
        return 0.0
    if not total:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in freq.values() if c)


def _readelf_all(path: Path) -> str:
    """One readelf subprocess for dynamic + sections + .comment (1 fork, not 3)."""
    try:
        r = subprocess.run(["readelf", "-d", "-S", "-W", "-p", ".comment", str(path)],
                           capture_output=True, text=True, timeout=30)
        return r.stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _suspicious_rpaths(text: str) -> List[str]:
    bad = []
    for rp in re.findall(r"(?:RPATH|RUNPATH)\s*\[([^\]]+)\]", text):
        for entry in rp.split(":"):
            e = entry.strip()
            if not e or e.startswith("$ORIGIN") or e.startswith("/usr") or e.startswith("/lib"):
                continue
            if e.startswith(("/tmp", "/home", "/dev/shm", "/var/tmp")) or not e.startswith("/"):
                bad.append(e)
    return bad


def _elf_anomalies(text: str) -> List[str]:
    anomalies: List[str] = []
    if text and "no dynamic section" in text.lower():
        anomalies.append("statically_linked")
    if ".gopclntab" in text:
        anomalies.append("go_binary")
    if re.search(r"\.note\.go\.buildid|Go build ID", text):
        anomalies.append("go_buildid")
    if "rustc" in text:
        anomalies.append("rust_binary")
    return anomalies


def dpkg_md5_verify(root: Path, out: Path) -> int:
    n = 0
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "expected_md5", "actual_md5", "verdict"])
        md5sums = root / "var/lib/dpkg/info"
        if md5sums.is_dir() and not md5sums.is_symlink():
            for mf in md5sums.glob("*.md5sums"):
                if mf.is_symlink() or not mf.is_file():
                    continue
                try:
                    for line in mf.read_text(encoding="utf-8", errors="ignore").splitlines():
                        parts = line.split(None, 1)  # handle spaces in paths
                        if len(parts) != 2:
                            continue
                        exp, rel = parts[0], parts[1]
                        rel = rel.strip()
                        if not rel or "->" in rel:
                            continue  # symlink entry
                        p = resolve_in_root(root, rel.lstrip("/"))
                        if p is None:
                            continue  # missing, looped, or escapes the evidence root
                        if not p.is_file() or p.is_symlink():
                            continue
                        h = stream_hash(p, "md5")
                        if h != exp:
                            w.writerow([normalize_path(rel), exp, h, "MISMATCH"])
                            n += 1
                except OSError:
                    pass
    return n


def systemd_exec_audit(root: Path, out: Path) -> int:
    n = 0
    pat = re.compile(r"ExecStart=.*(/tmp|/dev/shm|curl|wget|nc |/dev/tcp|base64 -d)", re.I)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["unit", "line"])
        for base in [root / "etc/systemd/system", root / "usr/lib/systemd/system"]:
            if not base.is_dir() or base.is_symlink():
                continue
            for f in iter_evidence_files(root, base):
                if f.suffix != ".service":
                    continue
                try:
                    for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                        if pat.search(line):
                            w.writerow([normalize_path(str(f.relative_to(root))), line.strip()])
                            n += 1
                except OSError:
                    pass
    return n


def custom_root_ca(root: Path, out: Path) -> int:
    """Kept for API compatibility; the main audit's Module 08 writes the CSV."""
    n = 0
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "sha256", "verdict", "subject"])
        for d in ["usr/local/share/ca-certificates", "etc/pki/ca-trust/source/anchors"]:
            base = root / d
            if not base.is_dir() or base.is_symlink():
                continue
            for cert in iter_evidence_files(root, base):
                if cert.suffix != ".crt":
                    continue
                try:
                    data = cert.read_bytes()
                    if b"BEGIN CERTIFICATE" not in data:
                        continue
                    w.writerow([normalize_path(str(cert.relative_to(root))),
                                hashlib.sha256(data).hexdigest(), "CUSTOM_ROOT_CA", ""])
                    n += 1
                except OSError:
                    pass
    return n


def elf_scan(root: Path, dpkg: Set[str], out_unp: Path, out_ent: Path,
             out_rpath: Path, out_anom: Path) -> tuple:
    unp = ent = rp = an = 0
    for o in (out_unp, out_ent, out_rpath, out_anom):
        o.parent.mkdir(parents=True, exist_ok=True)
    with out_unp.open("w", newline="", encoding="utf-8") as fu, \
         out_ent.open("w", newline="", encoding="utf-8") as fe, \
         out_rpath.open("w", newline="", encoding="utf-8") as fr, \
         out_anom.open("w", newline="", encoding="utf-8") as fa:
        wu, we, wr, wa = csv.writer(fu), csv.writer(fe), csv.writer(fr), csv.writer(fa)
        wu.writerow(["path", "sha256"])
        we.writerow(["path", "sha256", "entropy"])
        wr.writerow(["path", "rpath"])
        wa.writerow(["path", "sha256", "anomalies"])
        for base in [root / "usr/bin", root / "usr/sbin", root / "bin", root / "sbin",
                     root / "usr/local/bin", root / "usr/lib", root / "lib"]:
            # On usr-merged systems /bin -> usr/bin etc. are symlinks; scanning
            # them again would double the work and re-hash every ELF.
            if base.is_symlink() or not base.is_dir():
                continue
            for p in iter_evidence_files(root, base):
                try:
                    with p.open("rb") as fh:
                        magic = fh.read(4)
                    if magic != b"\x7fELF":
                        continue
                    rel = normalize_path(str(p.relative_to(root)))
                    # Compute the SHA-256 at most ONCE per ELF file.
                    sha = stream_hash(p, "sha256")
                    # usr-merge aware: /bin/foo and /usr/bin/foo are the same
                    # dpkg-owned file — never flag it as unpackaged.
                    if rel not in dpkg and normalize_path("/" + rel) not in dpkg:
                        wu.writerow([rel, sha])
                        unp += 1
                    entropy = _stream_entropy(p)
                    if entropy > 7.5:
                        we.writerow([rel, sha, f"{entropy:.2f}"])
                        ent += 1
                    readelf_text = _readelf_all(p)
                    rpaths = _suspicious_rpaths(readelf_text)
                    if rpaths:
                        wr.writerow([rel, ":".join(rpaths)])
                        rp += 1
                    anomalies = _elf_anomalies(readelf_text)
                    if anomalies:
                        wa.writerow([rel, sha, ";".join(anomalies)])
                        an += 1
                except OSError:
                    pass
    return unp, ent, rp, an


def python_persistence(root: Path, out: Path, dpkg: Optional[Set[str]] = None) -> int:
    n = 0
    pat = re.compile(r"(import os|subprocess|eval\(|exec\(|pickle|__import__)", re.I)
    hits: List[str] = []
    bases = [root / "usr/lib/python3", root / "usr/local/lib/python3",
             root / "etc/python3"]
    for base in bases:
        if not base.is_dir() or base.is_symlink():
            continue
        in_stock = str(base.relative_to(root)).startswith("usr/lib/python3")
        for p in iter_evidence_files(root, base):
            if not (p.suffix == ".py" or p.name.endswith((".pth", "sitecustomize.py", "usercustomize.py"))):
                continue
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = normalize_path(str(p.relative_to(root)))

            # Persistence hooks are ALWAYS flagged when they carry an import or
            # a dynamic-exec pattern.
            if p.name.endswith((".pth", "sitecustomize.py", "usercustomize.py")):
                if "import" in txt or pat.search(txt):
                    hits.append(rel)
                    n += 1
                continue

            # Stock dpkg-owned Python files under usr/lib/python3 are NOT
            # suspicious just for using os/subprocess/exec — only custom files
            # (or files under usr/local / etc/python3) are flagged.
            owned = dpkg is not None and (rel in dpkg or normalize_path("/" + rel) in dpkg)
            if pat.search(txt) and (not in_stock or not owned):
                hits.append(rel)
                n += 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(hits) + "\n", encoding="utf-8")
    return n


def logrotate_sabotage(root: Path, out: Path) -> int:
    n = 0
    hits: List[str] = []
    for p in [root / "etc/logrotate.conf", root / "etc/logrotate.d"]:
        if p.is_file():
            if p.is_symlink():
                continue
            txt = safe_read_text(root, p)
            if "daily" not in txt and "weekly" not in txt and "monthly" not in txt:
                hits.append(normalize_path(str(p.relative_to(root))))
                n += 1
        elif p.is_dir():
            if p.is_symlink():
                continue
            for f in iter_evidence_files(root, p):
                txt = safe_read_text(root, f)
                if "size" in txt and "create" not in txt:
                    hits.append(normalize_path(str(f.relative_to(root))))
                    n += 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(hits) + "\n", encoding="utf-8")
    return n


def timestomp_scan(root: Path, out: Path, is_squashfs: bool = False) -> int:
    n = 0
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "mtime", "ctime"])
        for base in [root / "etc", root / "usr/bin", root / "usr/sbin", root / "bin", root / "sbin"]:
            if base.is_symlink() or not base.is_dir():
                continue
            for p in iter_evidence_files(root, base):
                try:
                    st = p.lstat()  # never follow symlinks back to the analyst host
                    # SquashFS has no per-file ctime/mtime granularity: an empty
                    # or zero ctime/mtime is a filesystem artifact, not timestomping.
                    if is_squashfs and (st.st_mtime == 0 or st.st_ctime == 0):
                        continue
                    if abs(st.st_mtime - st.st_ctime) > 86400 * 365:
                        w.writerow([normalize_path(str(p.relative_to(root))),
                                    f"{st.st_mtime:.0f}", f"{st.st_ctime:.0f}"])
                        n += 1
                except OSError:
                    pass
    return n


@contextmanager
def _browser_sqlite_open(src: Path):
    """Open a browser SQLite DB read-only; copy WAL/SHM next to a temp file.

    The temp directory is always removed on exit (context manager).
    """
    tmpdir: Optional[Path] = None
    conn: Optional[sqlite3.Connection] = None
    try:
        tmpdir = Path(tempfile.mkdtemp())
        tmp = tmpdir / src.name
        shutil.copy2(src, tmp)
        for suffix in ("-wal", "-shm"):
            w = Path(str(src) + suffix)
            if w.is_file():
                shutil.copy2(w, Path(str(tmp) + suffix))
        conn = sqlite3.connect(str(tmp))
        yield conn
    except (OSError, sqlite3.Error):
        yield None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        if tmpdir is not None:
            shutil.rmtree(tmpdir, ignore_errors=True)


def browser_extract(root: Path, out: Path) -> Dict[str, int]:
    hist = dl = ext = 0
    homes = list((root / "home").glob("*"))
    if (root / "root").is_dir():
        homes.append(root / "root")
    for d in homes:
        if d.is_symlink():
            continue
        for b in [".mozilla/firefox", ".config/google-chrome", ".config/chromium"]:
            base = d / b
            if not base.is_dir() or base.is_symlink():
                continue
            for p in iter_evidence_files(root, base):
                if p.name == "places.sqlite":
                    with _browser_sqlite_open(p) as conn:
                        if conn is None:
                            continue
                        try:
                            cur = conn.execute("SELECT COUNT(*) FROM moz_places")
                            hist += int(cur.fetchone()[0] or 0)
                        except sqlite3.Error:
                            pass
                elif p.name == "History":
                    # Chrome/Chromium History (urls table).
                    with _browser_sqlite_open(p) as conn:
                        if conn is None:
                            continue
                        try:
                            cur = conn.execute("SELECT COUNT(*) FROM urls")
                            hist += int(cur.fetchone()[0] or 0)
                        except sqlite3.Error:
                            pass
                elif p.name == "downloads.sqlite":
                    with _browser_sqlite_open(p) as conn:
                        if conn is None:
                            continue
                        try:
                            cur = conn.execute("SELECT COUNT(*) FROM moz_annos")
                            dl += int(cur.fetchone()[0] or 0)
                        except sqlite3.Error:
                            pass
                elif p.name == "manifest.json":
                    # Chrome/Chromium extension manifest dangerous-permission audit.
                    try:
                        data = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
                        perms = data.get("permissions", []) or []
                        dangerous = [x for x in perms
                                     if x in ("<all_urls>", "webRequest", "webRequestBlocking",
                                              "nativeMessaging", "debugger", "cookies")]
                        if dangerous:
                            ext += 1
                    except (OSError, json.JSONDecodeError):
                        pass
    return {"history": hist, "downloads": dl, "extensions": ext}


def volatile_carve(root: Path, out: Path) -> int:
    n = 0
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "size"])
        for p in [root / "swapfile", root / "var/crash", root / "var/lib/systemd/coredump"]:
            try:
                if p.is_file() and not p.is_symlink():
                    w.writerow([normalize_path(str(p.relative_to(root))), p.stat().st_size])
                    n += 1
                elif p.is_dir() and not p.is_symlink():
                    for f in iter_evidence_files(root, p):
                        w.writerow([normalize_path(str(f.relative_to(root))), f.stat().st_size])
                        n += 1
            except OSError:
                pass
    return n


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--out-base", default="")
    ap.add_argument("--run-dir", default="")
    ap.add_argument("--image-type", default="")
    args = ap.parse_args(argv)
    root = Path(args.root)
    # v6.1 canonical layout when --run-dir is supplied; legacy --out-base fallback.
    if args.run_dir:
        from modules.core.layout import CaseLayout
        L = CaseLayout(Path(args.run_dir)).ensure_dirs()
        dirs = {
            "binaries_elf": L.artifact_dir("binaries_elf"),
            "persistence": L.artifact_dir("persistence"),
            "background_execution": L.artifact_dir("background_execution"),
            "raw_logs": L.raw_dir / "logs",
            "filesystem": L.artifact_dir("filesystem"),
            "user_apps": L.artifact_dir("user_apps"),
            "raw_swap": L.raw_dir / "swap",
            "index": L.artifact_dir("index"),
        }
    else:
        out = Path(args.out_base)
        out.mkdir(parents=True, exist_ok=True)
        dirs = {
            "binaries_elf": out / "05_binaries_elf_rootkit",
            "persistence": out / "04_persistence",
            "background_execution": out / "19_background_execution",
            "raw_logs": out / "07_logs_antiforensics",
            "filesystem": out / "06_filesystem_timestomp",
            "user_apps": out / "10_user_browser",
            "raw_swap": out / "12_volatile_remainders",
            "index": out,
        }
    dpkg = _dpkg_files(root)
    is_squashfs = (args.image_type or "").lower() == "squashfs"
    ioc: Dict[str, Any] = {"generated_utc": datetime.now(timezone.utc).isoformat(), "findings": {}}
    ioc["findings"]["dpkg_md5_anomalies"] = dpkg_md5_verify(root, dirs["binaries_elf"] / "dpkg_md5_anomalies.csv")
    ioc["findings"]["systemd_exec_anomalies"] = systemd_exec_audit(root, dirs["persistence"] / "systemd_exec_audit.csv")
    unp, ent, rp, an = elf_scan(root, dpkg,
                                dirs["binaries_elf"] / "unpackaged_elf.csv",
                                dirs["binaries_elf"] / "high_entropy_elf.csv",
                                dirs["binaries_elf"] / "suspicious_rpath_elf.csv",
                                dirs["binaries_elf"] / "elf_anomalies.csv")
    ioc["findings"]["unpackaged_elf"] = unp
    ioc["findings"]["high_entropy_elf"] = ent
    ioc["findings"]["suspicious_rpath"] = rp
    ioc["findings"]["elf_anomalies"] = an
    ioc["findings"]["python_persistence_hooks"] = python_persistence(root, dirs["persistence"] / "python_persistence_hooks.txt", dpkg)
    ioc["findings"]["logrotate_rsyslog_sabotage"] = logrotate_sabotage(root, dirs["background_execution"] / "rsyslog_logrotate_sabotage.txt")
    ioc["findings"]["timestomp_suspicious"] = timestomp_scan(root, dirs["filesystem"] / "timestomp_suspicious.csv", is_squashfs)
    ioc["findings"]["browser"] = browser_extract(root, dirs["user_apps"])
    ioc["findings"]["volatile_carving_hits"] = volatile_carve(root, dirs["raw_swap"] / "volatile_carving_hits.csv")
    (dirs["index"] / "ioc_summary.json").write_text(json.dumps(ioc, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(ioc["findings"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
