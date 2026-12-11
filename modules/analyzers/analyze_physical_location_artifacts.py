#!/usr/bin/env python3
# ==============================================================================
# modules/analyze_physical_location_artifacts.py — DFIR Toolkit v1.0.
#
# Purpose:
#   Physical access / location forensics: USB device history (serial, VID:PID,
#   manufacturer, model, connect times), NetworkManager DHCP leases +
#   Wi-Fi system-connections (SSID/BSSID/last-connected), Bluetooth pairings,
#   and CUPS print history.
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
import gzip
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from modules.core.dfir_core import iter_evidence_files, resolve_in_root, safe_read_text

VIDPID_RE = re.compile(r"(?i)(?:idVendor|VID)[=: ]*([0-9a-f]{4})[ ,]*(?:idProduct|PID)[=: ]*([0-9a-f]{4})")
MAC_RE = re.compile(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b")


def _read_lines(root: Path, p: Path, limit: int = 4000) -> List[str]:
    """Read a text log line-by-line; skip .xz/.bz2, transparently gunzip .gz."""
    name = p.name.lower()
    if name.endswith((".xz", ".bz2")):
        return []
    if name.endswith(".gz"):
        target = resolve_in_root(root, p)
        if target is None:
            return []
        try:
            lines: List[str] = []
            with gzip.open(target, "rt", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    lines.append(line.rstrip("\n"))
                    if len(lines) >= limit:
                        break
            return lines
        except OSError:
            return []
    return safe_read_text(root, p).splitlines()[:limit]


def _usb_history(root: Path) -> List[Dict[str, str]]:
    hits: List[Dict[str, str]] = []
    varlog = root / "var/log"
    if varlog.is_dir() and not varlog.is_symlink():
        logs = sorted(varlog.glob("kern.log*")) + sorted(varlog.glob("syslog*"))
    else:
        logs = []
    for p in logs:
        if p.is_symlink() or not p.is_file():
            continue
        for line in _read_lines(root, p):
            if "usb" in line.lower() or "Manufacturer" in line or "SerialNumber" in line:
                m = VIDPID_RE.search(line)
                hits.append({"file": str(p.relative_to(root)) if p.exists() else p.name,
                             "line": line.strip()[:200],
                             "vid": m.group(1) if m else "",
                             "pid": m.group(2) if m else ""})
    return hits[:500]


def _network_location(root: Path) -> Dict[str, Any]:
    leases: List[str] = []
    nm = root / "var/lib/NetworkManager"
    if nm.is_dir() and not nm.is_symlink():
        for f in iter_evidence_files(root, nm):
            if f.name.endswith(".lease"):
                for line in _read_lines(root, f):
                    if line.strip():
                        leases.append(line.strip())
    wifi: List[Dict[str, str]] = []
    sc = root / "etc/NetworkManager/system-connections"
    if sc.is_dir() and not sc.is_symlink():
        for f in iter_evidence_files(root, sc):
            txt = safe_read_text(root, f)
            ssid = re.search(r"^ssid=(.+)$", txt, re.M)
            bssid = re.search(r"^mac-address=([0-9A-Fa-f:]+)$", txt, re.M)
            last = re.search(r"^timestamp=(\d+)$", txt, re.M)
            wifi.append({"file": str(f.relative_to(root)), "ssid": ssid.group(1) if ssid else "",
                         "bssid": bssid.group(1) if bssid else "",
                         "last_connected_epoch": last.group(1) if last else ""})
    return {"dhcp_leases": leases[:200], "wifi_connections": wifi[:200]}


def _bluetooth(root: Path) -> List[Dict[str, str]]:
    pairs: List[Dict[str, str]] = []
    bt = root / "var/lib/bluetooth"
    if bt.is_dir() and not bt.is_symlink():
        for info in iter_evidence_files(root, bt):
            if info.name != "info":
                continue
            txt = safe_read_text(root, info)
            name = re.search(r"^Name=(.+)$", txt, re.M)
            mac = MAC_RE.search(txt)
            pairs.append({"file": str(info.relative_to(root)), "mac": mac.group(1) if mac else "",
                          "name": name.group(1) if name else ""})
    return pairs[:200]


def _cups_history(root: Path) -> List[str]:
    entries: List[str] = []
    page_log = root / "var/log/cups/page_log"
    if page_log.is_file():
        entries.extend(_read_lines(root, page_log, 500))
    spool = root / "var/spool/cups"
    if spool.is_dir() and not spool.is_symlink():
        for c in iter_evidence_files(root, spool):
            if c.name.startswith("c"):
                entries.append(str(c.relative_to(root)))
    return entries[:500]


def run(root: Path) -> Dict[str, Any]:
    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        "usb_history": _usb_history(root),
        "network_location": _network_location(root),
        "bluetooth_pairings": _bluetooth(root),
        "cups_print_history": _cups_history(root),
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
    (args.out / "physical_location_artifacts.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"usb": len(data["usb_history"]),
                      "wifi": len(data["network_location"]["wifi_connections"]),
                      "bluetooth": len(data["bluetooth_pairings"]),
                      "cups": len(data["cups_print_history"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
