#!/usr/bin/env python3
"""Sigma rules export (v1.0.0) — valid Sigma v2 + case-specific retro-hunt rules.

Converts the toolkit's detected APT patterns into Sigma YAML rules usable in
SIEMs (Splunk, Elastic, Wazuh) and additionally generates case-specific
retro-hunt Sigma + YARA rules from the incident's IOCs (IPs, hashes, SSH keys).

Changelog:
  6.0.0 (2026-12-04) — fixed broken `field|contains|value` Sigma (now
                        `field|contains: 'value'`), yaml.safe_load validation,
                        UTC date, retro-hunt Sigma/YARA from findings.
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

try:
    import yaml
except ImportError:  # pragma: no cover - python3-yaml is a soft dependency
    yaml = None

RULES = [
    ("linux_apt_reverse_shell_dev_tcp", "APT reverse shell via /dev/tcp",
     ["process.command_line"], [r"/dev/tcp/", r"bash -i >& /dev/tcp"], ["T1059", "T1071"]),
    ("linux_apt_netcat_reverse_shell", "APT netcat reverse shell",
     ["process.command_line"], [r"nc -e ", r"ncat -e "], ["T1059", "T1071"]),
    ("linux_apt_lolbin_curl_pipe_sh", "LOLBin curl|sh download-execute",
     ["process.command_line"], [r"curl .*\| *(ba)?sh"], ["T1059", "T1105"]),
    ("linux_apt_lolbin_wget_pipe_sh", "LOLBin wget|sh download-execute",
     ["process.command_line"], [r"wget .* -O - *\| *(ba)?sh"], ["T1059", "T1105"]),
    ("linux_apt_base64_decode", "APT base64 decode execution",
     ["process.command_line"], [r"base64 -d", r"base64 --decode"], ["T1059", "T1027"]),
    ("linux_apt_cobalt_strike", "Cobalt Strike / beacon artifact",
     ["process.command_line"], [r"cobalt strike", r"beacon"], ["T1071", "T1571"]),
]


def _sig(value: str) -> str:
    """Escape a value for a single-quoted YAML scalar."""
    return value.replace("'", "''")


def _apt_dir(audit_dir: Path) -> Path:
    """Canonical artifacts/apt_indicators in v6.1; legacy 25_apt_indicators otherwise."""
    from modules.core.layout import CaseLayout
    return CaseLayout(audit_dir).artifact_dir("apt_indicators")


def _rule(title_id: str, title: str, fields: List[str], patterns: List[str], tags: List[str]) -> str:
    """Build a syntactically valid Sigma v2 rule (`field|contains: 'value'`)."""
    sel_lines: List[str] = []
    for i, p in enumerate(patterns):
        sel_lines.append(f"  selection_{i}:")
        sel_lines.append(f"    {fields[0]}|contains: '{_sig(p)}'")
    det = "\n".join(sel_lines)
    cond = " or ".join(f"selection_{i}" for i in range(len(patterns)))
    tags_yaml = "\n".join(f"  - attack.{t.lower()}" for t in tags)
    return (
        f"title: {title}\n"
        f"id: {title_id}\n"
        f"status: experimental\n"
        f"description: Automatically generated DFIR detection rule (DFIR Toolkit).\n"
        f"author: DFIR Toolkit\n"
        f"date: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}\n"
        f"logsource:\n"
        f"  category: process_creation\n"
        f"  product: linux\n"
        f"detection:\n"
        f"{det}\n"
        f"  condition: {cond}\n"
        f"tags:\n"
        f"{tags_yaml}\n"
    )


def _load_json(p: Path) -> Dict[str, Any]:
    try:
        return json.loads(p.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return {}


def _stix_iocs(iocs: Dict[str, Any]) -> Dict[str, List[str]]:
    """Extract IPs / hashes / domains from a STIX 2.0 bundle (objects[].pattern)."""
    out: Dict[str, List[str]] = {"ipv4": [], "hashes": [], "domains": []}
    for o in (iocs.get("objects") or []) if isinstance(iocs, dict) else []:
        if not isinstance(o, dict) or o.get("type") != "indicator":
            continue
        pat = o.get("pattern", "")
        m = re.search(r"\[ipv4-addr:value\s*=\s*'([^']+)'\]", pat)
        if m:
            out["ipv4"].append(m.group(1))
        m = re.search(r"\[file:hashes\.['\"]([A-Za-z0-9-]+)['\"]\s*=\s*'([^']+)'\]", pat)
        if m:
            out["hashes"].append(m.group(2))
        m = re.search(r"\[domain-name:value\s*=\s*'([^']+)'\]", pat)
        if m:
            out["domains"].append(m.group(1))
    # Fall back to flat keys when extract_iocs.py emitted iocs_flat.json style.
    if not out["ipv4"] and isinstance(iocs, dict):
        out["ipv4"] = list(iocs.get("ipv4", []) or [])
    if not out["hashes"] and isinstance(iocs, dict):
        out["hashes"] = list(iocs.get("hashes", []) or [])
    return out


def _retro_hunt_sigma(audit_dir: Path) -> Optional[str]:
    """Case-specific Sigma rule from extracted IOCs (IPs + hashes)."""
    iocs = _stix_iocs(_load_json(_apt_dir(audit_dir) / "iocs.json"))
    ipv4 = iocs.get("ipv4", []) or []
    hashes = iocs.get("hashes", []) or []
    if not ipv4 and not hashes:
        return None
    lines = [
        "title: DFIR retro-hunt — case IOCs",
        "id: dfir_retro_hunt_case_iocs",
        "status: experimental",
        "description: Retro-hunt for IPs and file hashes extracted from the DFIR case.",
        "author: DFIR Toolkit",
        f"date: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}",
        "logsource:",
        "  category: network_connection",
        "  product: linux",
        "detection:",
    ]
    if ipv4:
        lines.append("  selection_ip:")
        lines.append("    destination.ip|contains:")
        for ip in ipv4[:200]:
            lines.append(f"      - '{ip}'")
    if hashes:
        lines.append("  selection_hash:")
        lines.append("    hashes|contains:")
        for h in hashes[:200]:
            lines.append(f"      - '{h}'")
    if ipv4 and hashes:
        lines.append("  condition: selection_ip or selection_hash")
    elif ipv4:
        lines.append("  condition: selection_ip")
    else:
        lines.append("  condition: selection_hash")
    lines.append("tags:")
    lines.append("  - attack.t1071")
    lines.append("  - attack.t1105")
    return "\n".join(lines) + "\n"


def _retro_hunt_yara(audit_dir: Path) -> Optional[str]:
    """Case-specific YARA rule from extracted hashes + SSH key fingerprints."""
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    iocs = _stix_iocs(_load_json(_apt_dir(audit_dir) / "iocs.json"))
    hashes = [h for h in (iocs.get("hashes", []) or []) if len(h) in (32, 40, 64)]
    ssh = None
    for d in L.artifact_dirs("network"):
        cand = d / "01_ssh_remote_access" / "ssh_keys_changes.txt"
        if cand.is_file():
            ssh = cand
            break
    if ssh is None:
        ssh = L.audit_dir / "16_intrusion_vm_timeline" / "01_ssh_remote_access" / "ssh_keys_changes.txt"
    ssh_strings: List[str] = []
    if ssh.is_file():
        try:
            for line in ssh.read_text(encoding="utf-8", errors="ignore").splitlines():
                # SSH public-key fingerprints are base64 after "SHA256:" or
                # colon-separated hex after "MD5:".
                for m in re.finditer(r"\b(?:SHA256|MD5):([A-Za-z0-9+/=:]+)", line):
                    ssh_strings.append(m.group(1).rstrip("="))
        except OSError:
            pass
    if not hashes and not ssh_strings:
        return None
    lines = [
        "rule DFIR_RetroHunt_Case_IOCs {",
        "  meta:",
        "    description = \"Retro-hunt for case IOCs (DFIR Toolkit)\"",
        "    author = \"DFIR Toolkit\"",
        "  strings:",
    ]
    for i, h in enumerate(hashes[:200]):
        lines.append(f"    $h{i} = \"{h}\" nocase")
    for i, s in enumerate(ssh_strings[:200]):
        lines.append(f"    $s{i} = \"{s}\" nocase")
    lines.append("  condition:")
    lines.append("    any of them")
    lines.append("}")
    return "\n".join(lines) + "\n"


def export(outdir: Path, audit_dir: Optional[Path] = None) -> int:
    outdir.mkdir(parents=True, exist_ok=True)
    written = 0
    for title_id, title, fields, patterns, tags in RULES:
        text = _rule(title_id, title, fields, patterns, tags)
        if yaml is not None:
            try:
                yaml.safe_load(text)
            except Exception as exc:  # never emit broken YAML
                print(f"[WARN] Sigma {title_id} failed yaml validation: {exc}", file=sys.stderr)
                continue
        (outdir / f"{title_id}.yml").write_text(text, encoding="utf-8")
        written += 1

    if audit_dir is not None:
        rh_sigma = _retro_hunt_sigma(audit_dir)
        if rh_sigma and (yaml is None or yaml.safe_load(rh_sigma) is not None):
            (outdir / "retro_hunt_case_iocs.yml").write_text(rh_sigma, encoding="utf-8")
            written += 1
        rh_yara = _retro_hunt_yara(audit_dir)
        if rh_yara:
            (outdir / "retro_hunt_case_iocs.yar").write_text(rh_yara, encoding="utf-8")
            written += 1
    return written


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {args.audit_dir}", file=sys.stderr)
        return 2
    n = export(_apt_dir(args.audit_dir) / "sigma_rules", args.audit_dir)
    print(f"Sigma rules: {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
