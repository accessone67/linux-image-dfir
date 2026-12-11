#!/usr/bin/env python3
"""auditd attack vector analysis (v1.0.0).

Decodes auditd hex-encoded EXECVE arguments (a0/a1/a2...), joins SYSCALL +
EXECVE + CWD + PROCTITLE by event id (msg=audit(epoch:serial)) and matches the
reconstructed command line against high/medium attack patterns.

Changelog:
  6.0.0 (2026-12-04) — hex EXECVE decoding + per-event command reconstruction.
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
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

HIGH = re.compile(r"(?i)(curl|wget|nc |ncat |/dev/tcp|base64 -d|setuid|chown.*root|ptrace|process_vm_writev|memfd_create)")
MEDIUM = re.compile(r"(?i)(useradd|usermod|passwd|sudo|crontab|ssh|scp|mount|insmod|modprobe|chmod|chown)")

MSG_ID_RE = re.compile(r"msg=audit\(([0-9.]+):(\d+)\)")
QUOTED_ARG_RE = re.compile(r"\ba(\d+)=\"((?:[^\"\\]|\\.)*)\"")
HEX_ARG_RE = re.compile(r"\ba(\d+)=([0-9a-fA-F]{2,})")
PROCTITLE_RE = re.compile(r"\bproctitle=([0-9a-fA-F]+)")
PROCTITLE_QUOTED_RE = re.compile(r"\bproctitle=\"([^\"]+)\"")


def _decode(value: str) -> str:
    """Decode auditd hex-encoded field (a0=2F62696E2F6375726C)."""
    try:
        if len(value) % 2 == 0:
            return bytes.fromhex(value).decode("utf-8", errors="replace")
    except ValueError:
        pass
    return value


def _group_events(lines: List[str]) -> Dict[str, List[str]]:
    """Group audit.log lines by event id msg=audit(epoch:serial)."""
    events: Dict[str, List[str]] = {}
    current: Optional[str] = None
    for line in lines:
        m = MSG_ID_RE.search(line)
        if m:
            current = m.group(0)
            events.setdefault(current, []).append(line)
        elif current is not None:
            events[current].append(line)
    return events


def _event_command(event_lines: List[str]) -> Tuple[str, List[str], str, str]:
    """Return (exe, args, cwd, syscall) reconstructed from the event records.

    Supports BOTH quoted ASCII arguments (``a0="/usr/bin/curl"``) and unquoted
    even-length hex arguments (``a0=6375726C``), ordered by argument index.
    Falls back to the ``proctitle=`` hex field (``\\x00`` -> space) when no
    EXECVE arguments are present.
    """
    exe = ""
    cwd = ""
    syscall = ""
    argv: Dict[int, str] = {}
    proctitle = ""

    for line in event_lines:
        m = re.search(r"\bsyscall=(\d+)", line)
        if m and not syscall:
            syscall = m.group(1)
        m = re.search(r"\bcwd=\"([^\"]+)\"", line)
        if m:
            cwd = m.group(1)
        m = re.search(r"\bexe=\"([^\"]+)\"", line)
        if m and not exe:
            exe = m.group(1)

        # Quoted ASCII args take precedence over hex on the same index.
        for am in QUOTED_ARG_RE.finditer(line):
            idx = int(am.group(1))
            argv.setdefault(idx, am.group(2).replace("\\\"", "\"").replace("\\\\", "\\"))
        for am in HEX_ARG_RE.finditer(line):
            idx = int(am.group(1))
            if idx not in argv:
                argv[idx] = _decode(am.group(2))

        # Quoted ASCII proctitle takes precedence over the hex-encoded form.
        m = PROCTITLE_QUOTED_RE.search(line)
        if m:
            proctitle = m.group(1).strip()
        else:
            m = PROCTITLE_RE.search(line)
            if m:
                proctitle = _decode(m.group(1)).replace("\x00", " ").strip()

    args: List[str] = []
    for idx in sorted(argv):
        val = argv[idx]
        if idx == 0:
            if not exe:
                exe = val
        else:
            args.append(val)

    if not args and proctitle:
        args = proctitle.split()
    return exe, args, cwd, syscall


def analyze(audit_dir: Path) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    # A symlinked audit dir (e.g. var/log/audit -> the analyst's host audit log)
    # must never be read: return immediately and never touch the host.
    if audit_dir.is_symlink() or not audit_dir.is_dir():
        return findings
    logs = list(audit_dir.glob("audit.log*"))
    for p in logs:
        if p.is_symlink() or not p.is_file():
            continue
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for eid, ev_lines in _group_events(lines).items():
            exe, args, cwd, syscall = _event_command(ev_lines)
            cmd = " ".join([exe] + args).strip()
            if not cmd:
                continue
            severity = None
            if HIGH.search(cmd):
                severity = "HIGH"
            elif MEDIUM.search(cmd):
                severity = "MEDIUM"
            if severity:
                findings.append({
                    "severity": severity,
                    "event": eid,
                    "command": cmd[:300],
                    "cwd": cwd,
                    "syscall": syscall,
                    "file": p.name,
                })
    return findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit-dir", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    findings = analyze(args.audit_dir)
    h = sum(1 for f in findings if f["severity"] == "HIGH")
    m = sum(1 for f in findings if f["severity"] == "MEDIUM")
    data = {"generated_utc": datetime.now(timezone.utc).isoformat(),
            "schema_version": "1.0.0", "toolkit_version": "1.0.0",
            "HIGH": h, "MEDIUM": m, "findings": findings}
    (args.out / "auditd_attack_vectors.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [f"AUDITD ATTACK VECTORS — HIGH={h} MEDIUM={m}", ""]
    for f in findings[:500]:
        lines.append(f"[{f['severity']}] {f['command']}")
        if f.get("cwd"):
            lines.append(f"    cwd={f['cwd']} syscall={f.get('syscall','')}")
    (args.out / "auditd_attack_vectors.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"HIGH": h, "MEDIUM": m}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
