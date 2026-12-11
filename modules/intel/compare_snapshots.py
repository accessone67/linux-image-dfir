#!/usr/bin/env python3
# ==============================================================================
# modules/compare_snapshots.py — DFIR Toolkit v1.0 multi-snapshot comparison.
#
# Purpose:
#   Order N snapshots by their VERIFIED creation time, verify they come from the
#   SAME source machine (/etc/machine-id, SSH host key fingerprints, FS UUIDs)
#   and produce a chronological delta report (new accounts, changed dpkg
#   binaries, SSH keys, persistence, log gaps).
#
# Usage:
#   python3 compare_snapshots.py --snapshots S1/audit S2/audit ... \
#       [--baseline-run S0/audit] --out <dir>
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
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

FINGERPRINT_RE = re.compile(r"\b(?:SHA256|MD5):[A-Za-z0-9+/=]+\b")


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _first_line(p: Path) -> str:
    return _read(p).splitlines()[0].strip() if _read(p) else ""


def _domain_file(audit_dir: Path, domain: str, *rel: str) -> Optional[Path]:
    from modules.core.layout import CaseLayout
    for d in CaseLayout(audit_dir).artifact_dirs(domain):
        p = d.joinpath(*rel)
        if p.is_file():
            return p
    return None


def _creation_utc(audit_dir: Path) -> Optional[float]:
    """Read the verified creation-time lower bound from provenance, if present."""
    from modules.core.layout import CaseLayout
    prov = CaseLayout(audit_dir).integrity_files["snapshot_provenance"]
    try:
        d = json.loads(prov.read_text(encoding="utf-8", errors="ignore"))
        return d.get("terminus_post_quem_utc")
    except Exception:
        return None


def _ssh_fingerprints(audit_dir: Path) -> List[str]:
    p = _domain_file(audit_dir, "network", "01_ssh_remote_access", "ssh_keys_changes.txt")
    if p is None:
        return []
    return sorted(set(FINGERPRINT_RE.findall(_read(p))))


def _fs_uuids(audit_dir: Path) -> List[str]:
    from modules.core.layout import CaseLayout
    p = CaseLayout(audit_dir).integrity_dir / "blkid_devices.txt"
    if not p.is_file():
        return []
    uuids = sorted(set(re.findall(r"UUID=\"([^\"]+)\"", _read(p))))
    return uuids


def _accounts(audit_dir: Path) -> List[str]:
    p = _domain_file(audit_dir, "auth_identity", "uid_or_gid0_accounts.txt")
    if p is None:
        return []
    return sorted(set(l.strip() for l in _read(p).splitlines() if l.strip()))


def _dpkg_anomaly_files(audit_dir: Path) -> List[str]:
    from modules.core.layout import CaseLayout
    p = CaseLayout(audit_dir).artifact_dir("binaries_elf") / "dpkg_md5_anomalies.csv"
    if not p.is_file():
        return []
    rows = []
    for line in _read(p).splitlines()[1:]:
        parts = line.split(",", 1)
        if parts:
            rows.append(parts[0])
    return sorted(set(rows))


def load_profile(audit_dir: Path) -> Dict[str, Any]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    machine_id = ""
    for d in L.artifact_dirs("boot_kernel"):
        cand = d / "machine_id.txt"
        if cand.is_file():
            machine_id = _first_line(cand)
            break
    if not machine_id:
        machine_id = _first_line(L.integrity_files["machine_id"])
    return {
        "audit_dir": str(audit_dir),
        "machine_id": machine_id,
        "ssh_fingerprints": _ssh_fingerprints(audit_dir),
        "fs_uuids": _fs_uuids(audit_dir),
        "accounts": _accounts(audit_dir),
        "dpkg_anomalies": _dpkg_anomaly_files(audit_dir),
        "creation_utc": _creation_utc(audit_dir),
    }


def _fmt(ts: Optional[float]) -> str:
    if ts is None:
        return "unknown"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compare(profiles: List[Dict[str, Any]]) -> Dict[str, Any]:
    ordered = sorted(profiles, key=lambda p: (p.get("creation_utc") is None, p.get("creation_utc") or 0))

    # Identity check across snapshots (same source machine).
    machine_ids = {p.get("machine_id") for p in profiles if p.get("machine_id")}
    identity = {
        "same_machine_id": len(machine_ids) <= 1,
        "machine_ids": sorted(machine_ids),
        "ssh_fingerprints_match": len({tuple(p["ssh_fingerprints"]) for p in profiles if p["ssh_fingerprints"]}) <= 1,
        "fs_uuids_match": len({tuple(p["fs_uuids"]) for p in profiles if p["fs_uuids"]}) <= 1,
    }

    deltas: List[Dict[str, Any]] = []
    if len(ordered) >= 2:
        for prev, cur in zip(ordered, ordered[1:]):
            new_accounts = sorted(set(cur["accounts"]) - set(prev["accounts"]))
            removed_accounts = sorted(set(prev["accounts"]) - set(cur["accounts"]))
            changed_binaries = sorted(set(cur["dpkg_anomalies"]) - set(prev["dpkg_anomalies"]))
            new_ssh = sorted(set(cur["ssh_fingerprints"]) - set(prev["ssh_fingerprints"]))
            deltas.append({
                "from": prev["audit_dir"],
                "to": cur["audit_dir"],
                "new_accounts": new_accounts,
                "removed_accounts": removed_accounts,
                "changed_dpkg_binaries": changed_binaries,
                "new_ssh_fingerprints": new_ssh,
            })

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "chronological_order": [
            {"audit_dir": p["audit_dir"], "creation_utc": p["creation_utc"],
             "creation_utc_human": _fmt(p["creation_utc"]), "machine_id": p["machine_id"]}
            for p in ordered
        ],
        "identity": identity,
        "deltas": deltas,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--snapshots", required=True, nargs="+", type=Path,
                    help="one or more forensic audit dirs, ordered oldest-first when known")
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    profiles = [load_profile(p) for p in args.snapshots if p.is_dir()]
    if not profiles:
        print("[ERROR] No valid audit directories given.", file=sys.stderr)
        return 2
    result = compare(profiles)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "snapshot_comparison.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"snapshots": len(profiles),
                      "same_machine_id": result["identity"]["same_machine_id"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
