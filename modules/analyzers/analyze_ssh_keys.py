#!/usr/bin/env python3
"""SSH key inventory and change detection (v1.0.0).

Adds: streaming hashes, ssh-keygen with stdin=DEVNULL, known_hosts inventory,
~/.ssh/config options (ProxyCommand/RemoteForward/DynamicForward), authorized_keys
options (command=/permitopen=/environment=) and sshd_config audit
(AuthorizedKeysCommand/TrustedUserCAKeys/ForceCommand).

Changelog:
  6.0.0 (2026-12-04) — streaming hash, extended SSH option audit.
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
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from modules.core.dfir_core import iter_evidence_files, resolve_in_root, safe_read_text, stream_hash

_KEYTYPE_RE = re.compile(
    r"\b(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|"
    r"ecdsa-sha2-nistp521|sk-ssh-ed25519|sk-ecdsa-sha2-nistp256)\b")
_DANGEROUS_AUTH_OPTIONS = ("command=", "permitopen=", "environment=", "tunnel=",
                           "restrict", "cert-authority")


def _fingerprint(path: Path) -> str:
    try:
        r = subprocess.run(["ssh-keygen", "-lf", str(path)], capture_output=True,
                           text=True, timeout=10, stdin=subprocess.DEVNULL)
        return r.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def run(root: Path, out: Path) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    ssh_dir_list: List[Path] = []
    files = 0
    keys = 0
    suspicious_options: List[Dict[str, str]] = []

    for base in (root / "home", root / "root"):
        if not base.is_dir() or base.is_symlink():
            continue
        for f in iter_evidence_files(root, base):
            if ".ssh" not in f.parts:
                continue
            ssh_dir = f.parent
            if not any(d == ssh_dir for d in ssh_dir_list):
                ssh_dir_list.append(ssh_dir)
            safe = resolve_in_root(root, f)
            if safe is None:
                continue
            files += 1
            rec = {"path": str(f.relative_to(root)),
                   "sha256": stream_hash(safe, "sha256"),
                   "mtime": datetime.fromtimestamp(safe.stat().st_mtime, tz=timezone.utc).isoformat()}
            text = safe_read_text(root, f)
            if f.name == "authorized_keys":
                for line in text.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    keys += 1
                    kt = _KEYTYPE_RE.search(line)
                    prefix = line[:kt.start()] if kt else line
                    for opt in _DANGEROUS_AUTH_OPTIONS:
                        if opt in prefix:
                            suspicious_options.append({"path": rec["path"], "option": line[:200]})
                            break
                    findings.append({"type": "authorized_key",
                                     "key_comment": line.split()[-1] if line.split() else "",
                                     **rec})
            elif f.name.startswith("id_") and not f.name.endswith(".pub"):
                rec["fingerprint"] = _fingerprint(safe)
                findings.append({"type": "private_key", **rec})
            elif f.name == "known_hosts":
                findings.append({"type": "known_hosts", "hosts": len(
                    [l for l in text.splitlines() if l.strip() and not l.startswith("#")]), **rec})
            elif f.name == "config":
                for pat in ("ProxyCommand", "RemoteForward", "DynamicForward", "LocalForward"):
                    for line in text.splitlines():
                        if line.strip().startswith(pat):
                            suspicious_options.append({"path": rec["path"], "option": line.strip()[:200]})

    # sshd_config audit (case-insensitive filename + keys).
    sshd_configs: List[Path] = []
    etc_ssh = root / "etc/ssh"
    if etc_ssh.is_dir() and not etc_ssh.is_symlink():
        for entry in sorted(etc_ssh.iterdir()):
            if entry.name.lower() == "sshd_config":
                sshd_configs.append(entry)
        sshd_d = etc_ssh / "sshd_config.d"
        if sshd_d.is_dir() and not sshd_d.is_symlink():
            sshd_configs.extend(sorted(sshd_d.glob("*.conf")))
    for cfg in sshd_configs:
        safe_cfg = resolve_in_root(root, cfg)
        if safe_cfg is None:
            continue
        for line in safe_read_text(root, cfg).splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            for key in ("AuthorizedKeysCommand", "TrustedUserCAKeys", "ForceCommand",
                        "PermitRootLogin", "AllowTcpForwarding"):
                if s.lower().startswith(key.lower()):
                    suspicious_options.append({"path": str(cfg.relative_to(root)), "option": s[:200]})

    return {"status": "OK", "schema_version": "1.0.0", "toolkit_version": "1.0.0",
            "ssh_dirs": len(ssh_dir_list), "files": files, "keys": keys,
            "suspicious_options": suspicious_options, "findings": findings}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    data = run(args.root, args.out)
    (args.out / "ssh_keys_changes.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["SSH KEY CHANGES",
             f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
             f"ssh_dirs={data['ssh_dirs']} files={data['files']} keys={data['keys']}", ""]
    for f in data["findings"]:
        lines.append(f"{f['type']}: {f['path']}  sha256={f['sha256'][:16]}…")
    if data["suspicious_options"]:
        lines.append("")
        lines.append("Suspicious SSH options:")
        for s in data["suspicious_options"]:
            lines.append(f"  {s['path']}: {s['option']}")
    (args.out / "ssh_keys_changes.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({"ssh_dirs": data["ssh_dirs"], "keys": data["keys"],
                      "suspicious_options": len(data["suspicious_options"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
