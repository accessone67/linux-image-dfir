#!/usr/bin/env python3
"""Attack timeline reconstruction (v1.0.0).

Combines suspicious-file mtimes, logins, package installs and network events
into one chronological narrative to see the APT activity sequence.

Output:
  <audit>/25_apt_indicators/attack_timeline.txt
  <audit>/25_apt_indicators/attack_timeline.json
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
from typing import Any, Dict, List, Optional, Sequence

TS_RE = re.compile(r"(20[0-9]{2}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2})?)")
CLASSIC_RE = re.compile(r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\b")


def _parse_ts(s: str) -> str:
    m = TS_RE.search(s)
    return m.group(1).replace(" ", "T") if m else ""


def _parse_classic_ts(s: str, year: int) -> str:
    """Parse classic syslog 'Nov 28 14:22:01' (year derived from snapshot)."""
    m = CLASSIC_RE.search(s)
    if not m:
        return ""
    try:
        dt = datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)} {year}",
                               "%b %d %H:%M:%S %Y")
        return dt.replace(tzinfo=timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        return ""


def _snapshot_year(L: Any) -> int:
    prov = L.integrity_files["snapshot_provenance"]
    try:
        d = json.loads(prov.read_text(encoding="utf-8", errors="ignore"))
        tpq = d.get("terminus_post_quem_utc")
        if tpq:
            return datetime.fromtimestamp(tpq, tz=timezone.utc).year
    except Exception:
        pass
    return datetime.now(timezone.utc).year


def _network_path(L: Any, *rel: str) -> Optional[Path]:
    """First existing file across the network artifact domain(s)."""
    for d in L.artifact_dirs("network"):
        p = d.joinpath(*rel)
        if p.is_file():
            return p
    return None


def _year_of(ts: str) -> int:
    try:
        return int(ts[:4])
    except ValueError:
        return 0


def build(audit_dir: Path) -> List[Dict[str, str]]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    events: List[Dict[str, str]] = []
    snap_year = _snapshot_year(L)

    sj_path = L.find_artifact("filesystem", "suspicious_files.json")
    if sj_path is None:
        sj_path = L.audit_dir / "23_suspicious_files" / "suspicious_files.json"
    try:
        sj = json.loads(sj_path.read_text(encoding="utf-8", errors="ignore"))
        for f in (sj.get("findings", []) or [])[:300]:
            mt = f.get("mtime") or ""
            if mt:
                events.append({"ts": mt[:19], "event": "suspicious file", "detail": f.get("path", ""),
                               "source": "suspicious_files"})
    except Exception:
        pass

    login_files = [
        _network_path(L, "02_suspicious_logs", "02_successful_logins.txt"),
        _network_path(L, "01_ssh_remote_access", "01_ssh_sudo_forensics.txt"),
    ]
    for p in login_files:
        if p is None or not p.is_file():
            continue
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[:500]:
            ts = _parse_ts(line) or _parse_classic_ts(line, snap_year)
            if ts:
                events.append({"ts": ts, "event": "login/SSH", "detail": line.strip()[:180],
                               "source": str(p.relative_to(L.audit_dir))})

    p = _network_path(L, "02_suspicious_logs", "04_package_installs.txt")
    if p is not None and p.is_file():
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[:300]:
            ts = _parse_ts(line) or _parse_classic_ts(line, snap_year)
            if ts:
                events.append({"ts": ts, "event": "package install", "detail": line.strip()[:180],
                               "source": str(p.relative_to(L.audit_dir))})

    p = L.artifact_dir("background_execution") / "03_scheduled_tasks.txt"
    if p.is_file():
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[:300]:
            ts = _parse_ts(line) or _parse_classic_ts(line, snap_year)
            if ts:
                events.append({"ts": ts, "event": "scheduled task", "detail": line.strip()[:180],
                               "source": str(p.relative_to(L.audit_dir))})

    # Exclude stale base-image files (package installs AND suspicious-file
    # mtimes older than the snapshot year - 1) — they predate the incident.
    events = [e for e in events
              if _year_of(e["ts"]) >= snap_year - 1
              or e["event"] not in ("package install", "suspicious file")]
    events.sort(key=lambda e: e["ts"])
    return _cluster_attack_chains(events)


def _cluster_attack_chains(events: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Cluster consecutive events into ±15 min attack chains (CHAIN-01, ...)."""
    chain = 0
    prev: Optional[float] = None
    for e in events:
        try:
            s = e["ts"].replace("Z", "+00:00")
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            ts = dt.timestamp()
        except (ValueError, AttributeError):
            ts = 0.0
        if prev is None or (ts - prev) > 900:  # 15 minutes
            chain += 1
        e["chain"] = f"CHAIN-{chain:02d}"
        prev = ts
    return events


def _write(audit_dir: Path, events: List[Dict[str, str]]) -> None:
    from modules.core.layout import CaseLayout
    outdir = CaseLayout(audit_dir).artifact_dir("apt_indicators")
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "attack_timeline.json").write_text(json.dumps(
        {"generated_utc": datetime.now(timezone.utc).isoformat(), "events": events},
        ensure_ascii=False, indent=2), encoding="utf-8")

    lines = ["ATTACK TIMELINE (chronological)",
             f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
             f"Events: {len(events)}", ""]
    for e in events:
        lines.append(f"{e['ts']}  {e['event']:<22}  {e['detail']}")
        lines.append(f"    (source: {e['source']})")
    (outdir / "attack_timeline.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {args.audit_dir}", file=sys.stderr)
        return 2
    events = build(args.audit_dir)
    _write(args.audit_dir, events)
    print(json.dumps({"events": len(events)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
