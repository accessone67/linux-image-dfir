#!/usr/bin/env python3
"""Ásbrú Connection Manager forensic extraction (v1.0.0).

Parses Ásbrú CM config (asbru.yml / pac.yml) for a connection inventory (hosts,
users, ports, protocols — passwords MASKED) and session logs. Produces
asbru_sessions_forensic.json + a SHA-256 manifest.

Changelog:
  6.0.0 (2026-12-04) — real YAML config parsing, masked secrets, session log
                        parsing, SHA-256 manifest.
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
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from modules.core.dfir_core import iter_evidence_files, safe_read_text, stream_hash

try:
    import yaml
except ImportError:
    yaml = None

MASKED = "****REDACTED****"


def _mask(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, dict):
        return {k: MASKED if "pass" in k.lower() or "secret" in k.lower() or "token" in k.lower()
                else _mask(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask(v) for v in value]
    return value


def _home_root_bases(root: Path) -> List[Path]:
    return [d for d in (root / "home", root / "root") if d.is_dir() and not d.is_symlink()]


def _find_configs(root: Path) -> List[Path]:
    configs: List[Path] = []
    for base in _home_root_bases(root):
        for f in iter_evidence_files(root, base):
            if f.name in ("asbru.yml", "pac.yml"):
                configs.append(f)
    return sorted(set(configs))


def _find_logs(root: Path) -> List[Path]:
    logs: List[Path] = []
    for base in _home_root_bases(root):
        for f in iter_evidence_files(root, base):
            parts = list(f.parts)
            if "logs" in parts and any("asbru" in p for p in parts):
                logs.append(f)
    return sorted(set(logs))


def _parse_connections(config: Path, root: Optional[Path] = None) -> List[Dict[str, Any]]:
    if yaml is None:
        return []
    try:
        if root is None:
            data = yaml.safe_load(config.read_text(encoding="utf-8", errors="ignore"))
        else:
            data = yaml.safe_load(safe_read_text(root, config))
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    conns: List[Dict[str, Any]] = []
    # asbru.yml structure: {"connections": {"<uuid>": {...}}} (also supports
    # "sessions:" and "environments:" collections with an "ip:" host key).
    for coll in (data.get("connections"), data.get("sessions"), data.get("environments"), data):
        if not isinstance(coll, dict):
            continue
        for key, item in coll.items():
            if not isinstance(item, dict):
                continue
            if not any(k in item for k in ("host", "Host", "hostname", "server", "ip")):
                continue
            conns.append({
                "id": str(key),
                "name": item.get("name") or item.get("title") or str(key),
                "host": item.get("host") or item.get("hostname") or item.get("server") or item.get("ip"),
                "user": item.get("user") or item.get("username"),
                "port": item.get("port"),
                "protocol": item.get("protocol") or item.get("method") or "ssh",
                "password_masked": MASKED if any(k in item for k in ("password", "passphrase", "secret")) else None,
            })
    return conns


def _parse_logs(root: Path, log_files: List[Path]) -> List[Dict[str, str]]:
    entries: List[Dict[str, str]] = []
    for f in log_files:
        for line in safe_read_text(root, f).splitlines():
            if not line.strip():
                continue
            entries.append({"file": f.name, "line": line[:2000]})
    return entries[:2000]


def _manifest(files: List[Path], out: Path) -> None:
    lines = []
    for f in sorted(files):
        try:
            lines.append(f"{stream_hash(f, 'sha256')}  {f.name}")
        except OSError:
            pass
    (out / "asbru_artifacts_manifest.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def run(root: Path, out: Path) -> Dict[str, Any]:
    configs = _find_configs(root)
    logs = _find_logs(root)
    connections: List[Dict[str, Any]] = []
    for c in configs:
        connections.extend(_parse_connections(c, root))

    data = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        "status": "OK",
        "connections": connections,
        "connection_count": len(connections),
        "session_log_entries": _parse_logs(root, logs),
        "config_files": [str(c.relative_to(root)) for c in configs],
        "log_files": [str(l.relative_to(root)) for l in logs],
        "passwords_masked": True,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "asbru_sessions_forensic.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    _manifest(configs + logs, out)
    print(json.dumps({"status": "OK", "connections": len(connections), "logs": len(logs)}))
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
