#!/usr/bin/env python3
"""Suspicious / misplaced file detection (v1.1.0).

Detects files that should not be in their location (excluding /home) and flags
whether each has the execute bit. Calibrated to reduce false positives:
symlinks skipped, MEDIUM severity requires the execute bit, and legitimate
data directories are whitelisted.

Usage: python3 analyze_suspicious_files.py --root <mounted_root> --out <dir>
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
import json
import os
import re
import stat
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

SUSPICIOUS_ROOTS = (
    ("/tmp/", "HIGH", "temporary directory"),
    ("/dev/shm/", "HIGH", "shared memory"),
    ("/var/tmp/", "HIGH", "var temporary directory"),
    ("/var/www/", "HIGH", "web server directory"),
    ("/srv/", "HIGH", "service directory"),
    ("/var/log/", "HIGH", "log directory"),
    ("/var/mail/", "HIGH", "mailbox"),
    ("/var/spool/", "HIGH", "spool directory"),
    ("/media/", "MEDIUM", "media mount point"),
    ("/mnt/", "MEDIUM", "mount point"),
    ("/run/", "MEDIUM", "runtime directory"),
    ("/root/", "MEDIUM", "root home directory"),
    ("/etc/", "MEDIUM", "configuration directory"),
    ("/usr/share/", "MEDIUM", "shared data"),
    ("/var/lib/", "MEDIUM", "application data"),
)

SKIP_PREFIXES = (
    "/var/lib/dpkg/", "/var/lib/rpm/", "/var/lib/snapd/",
    "/var/lib/docker/", "/var/lib/containerd/", "/var/lib/containers/",
    "/var/lib/apt/", "/var/lib/cloud/", "/var/lib/libvirt/",
    "/var/lib/flatpak/", "/var/lib/ghostscript/",
    "/usr/share/doc/", "/usr/share/man/", "/usr/share/locale/",
    "/usr/share/icons/", "/usr/share/fonts/", "/usr/share/themes/",
    "/usr/share/terminfo/", "/usr/share/zoneinfo/", "/usr/share/help/",
    "/usr/share/bash-completion/", "/usr/share/perl/", "/usr/share/perl5/",
    "/etc/ssl/", "/etc/pki/", "/etc/ca-certificates/",
)

ETC_EXEC_OK = (
    "/etc/init.d", "/etc/rc", "/etc/cron", "/etc/NetworkManager",
    "/etc/acpi", "/etc/udev", "/etc/grub.d", "/etc/profile.d",
    "/etc/kernel", "/etc/ppp", "/etc/pm", "/etc/dhcp", "/etc/sysconfig",
)

SCRIPT_EXTS = (".sh", ".py", ".pl", ".php", ".cgi", ".jsp", ".rb", ".lua", ".ps1")
SUSPICIOUS_EXTS = SCRIPT_EXTS + (".elf", ".so", ".ko", ".bin", ".run", ".out", ".x86", ".x64")
ELFMAG = b"\x7fELF"
SHEBANG = re.compile(rb"^#!\s*/\S+")

def _is_executable(mode: int) -> bool: return bool(mode & 0o111)
def _is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as fh: return fh.read(4) == ELFMAG
    except OSError: return False
def _has_shebang(path: Path) -> bool:
    try:
        with path.open("rb") as fh: return bool(SHEBANG.match(fh.read(64)))
    except OSError: return False
def _is_skipped(v: str) -> bool: return any(v.startswith(p) for p in SKIP_PREFIXES)
def _is_etc_exec_ok(v: str) -> bool: return any(v.startswith(p) for p in ETC_EXEC_OK)
def _sha256(path: Path) -> str:
    try:
        d = hashlib.sha256()
        with path.open("rb") as fh:
            for c in iter(lambda: fh.read(1048576), b""): d.update(c)
        return d.hexdigest()
    except OSError: return ""

def _scan(root: Path, out: Path) -> None:
    findings: List[Dict[str, Any]] = []
    for prefix, severity, desc in SUSPICIOUS_ROOTS:
        base = root / prefix.lstrip("/")
        if base.is_symlink() or not base.is_dir(): continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            virt_dir = "/" + str(Path(dirpath).relative_to(root)).rstrip("/") + "/"
            if virt_dir.startswith(("/home/", "/proc/", "/sys/", "/dev/")): dirnames[:] = []; continue
            if _is_skipped(virt_dir): dirnames[:] = []; continue
            if virt_dir.startswith("/etc/") and _is_etc_exec_ok(virt_dir): dirnames[:] = []; continue
            for name in filenames:
                fp = Path(dirpath) / name
                try: st = fp.lstat()
                except OSError: continue
                if stat.S_ISLNK(st.st_mode): continue
                if not os.path.isfile(fp): continue
                virt = "/" + str(fp.relative_to(root))
                mode = st.st_mode & 0o7777
                is_exec = _is_executable(mode)
                ext = fp.suffix.lower()
                suspicious_ext = ext in SUSPICIOUS_EXTS
                interesting = (is_exec or suspicious_ext) if severity == "HIGH" else is_exec
                if not interesting: continue
                is_elf = _is_elf(fp) if (is_exec or ext in (".elf", ".so", ".ko", ".bin", ".run", ".out", "")) else False
                shebang = _has_shebang(fp) if (suspicious_ext or is_exec) else False
                keep = is_exec or is_elf or shebang
                if severity == "HIGH": keep = keep or suspicious_ext
                if not keep: continue
                findings.append({"severity": severity, "location": desc, "path": virt,
                                 "mode": oct(mode), "executable": is_exec, "elf": is_elf,
                                 "shebang": shebang, "size": st.st_size,
                                 "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 "owner": f"{st.st_uid}:{st.st_gid}", "sha256": _sha256(fp)})
    findings.sort(key=lambda f: (0 if f["severity"] == "HIGH" else 1, f["path"]))
    (out / "suspicious_files.json").write_text(json.dumps(
        {"generated_utc": datetime.now(timezone.utc).isoformat(), "findings": findings},
        ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["SUSPICIOUS / MISPLACED FILE REPORT",
             f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
             f"Findings: {len(findings)}", ""]
    for sev in ("HIGH", "MEDIUM"):
        group = [f for f in findings if f["severity"] == sev]
        if not group: continue
        lines.append(f"[{sev}] ({len(group)})")
        for f in group:
            kind = "ELF" if f["elf"] else ("script" if f["shebang"] else "file")
            lines.append(f"  {f['path']}  type={kind} exec={'YES' if f['executable'] else 'no'} sha256={f['sha256'][:16]}…")
        lines.append("")
    (out / "suspicious_files.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"status": "OK", "findings": len(findings),
                      "executable": sum(1 for f in findings if f["executable"]),
                      "high": sum(1 for f in findings if f["severity"] == "HIGH"),
                      "medium": sum(1 for f in findings if f["severity"] == "MEDIUM")}))

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    _scan(args.root, args.out)
    return 0

if __name__ == "__main__":
    sys.exit(main())
