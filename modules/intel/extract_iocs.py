#!/usr/bin/env python3
"""IOC extractor (v1.0.0) — STIX 2.0 + MISP JSON + readable list.

Scans audit-directory text files and collects indicators of compromise:
IP addresses, domains, URLs, hashes (SHA-256/SHA-1/MD5) and suspicious file paths.

Output:
  <audit>/25_apt_indicators/iocs.json           (STIX 2.0 bundle)
  <audit>/25_apt_indicators/misp_event.json     (MISP event)
  <audit>/25_apt_indicators/IOCs.txt            (readable)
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
import os
import re
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set

IP_RE = re.compile(r"\b(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b", re.I)
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
SHA256_RE = re.compile(r"\b[a-f0-9]{64}\b", re.I)
SHA1_RE = re.compile(r"\b[a-f0-9]{40}\b", re.I)

IGNORE_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255", "255.255.255.0"}
IGNORE_DOMAINS = {"localhost", "example.com", "clamav.net", "docs.clamav.net",
                  "deb.debian.org", "github.com", "raw.githubusercontent.com",
                  "security-tracker.debian.org", "ubuntu.com", "kernel.org",
                  "salsa.debian.org", "snapshot.debian.org", "packages.debian.org",
                  "wikipedia.org", "mozilla.org", "gnu.org", "python.org"}

# File extensions that DOMAIN_RE mistakes for TLDs (e.g. "libfoo.so", "x.py").
FILE_EXT_TLDS = {
    "so", "py", "sh", "conf", "txt", "csv", "service", "ko", "js", "yar",
    "yara", "log", "json", "xml", "md", "yml", "yaml", "desktop", "list",
    "bin", "gz", "xz", "zip", "deb", "rpm", "crt", "pem", "key", "pub",
    "html", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "ttf",
    "cfg", "ini", "info", "db", "sqlite", "rules", "sum",
}

# Sources whose IOCs are treated as genuinely suspicious ("malicious-activity").
SUSPICIOUS_SOURCE_TOKENS = (
    "reverse_tunnel", "compromise_hunt", "apt_indicators", "suspicious_files",
    "c2", "webshell", "malware", "yara_builtin", "yara_external", "clamav",
    "yara_full_scan", "reverse_shell",
)


# Lines that describe software versions / kernels — IP-looking tokens there are
# version numbers (e.g. "5.18.0.4"), not network indicators.
VERSION_LINE_RE = re.compile(
    r"(?i)(linux-image|vmlinuz|uname|\bversion\b|\bkernel\b|package\s+version|\babi\b)"
)


def _is_valid_ipv4(ip: str) -> bool:
    """True only when every octet is 0..255 (excludes kernel/version 5.18.0.4)."""
    try:
        return all(0 <= int(o) <= 255 for o in ip.split("."))
    except ValueError:
        return False


def _is_private_ip(ip: str) -> bool:
    a, b = (int(x) for x in ip.split(".")[:2])
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def _is_multicast(ip: str) -> bool:
    return 224 <= int(ip.split(".")[0]) <= 239


def defang_ioc(value: str) -> str:
    """Human-readable defanging: hxxp:// and dots-in-IPs as [.]."""
    v = re.sub(r"(?i)^http", "hxxp", value)
    v = re.sub(r"(?i)^https", "hxxps", v)
    return v.replace(".", "[.]") if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", value) else v


def _is_suspicious_source(src: str) -> bool:
    return any(tok in src for tok in SUSPICIOUS_SOURCE_TOKENS)


def extract(audit_dir: Path) -> Dict[str, Any]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    ips: Set[str] = set()
    internal_ips: Set[str] = set()
    ip_sources: Dict[str, str] = {}
    domains: Set[str] = set()
    domain_sources: Dict[str, str] = {}
    urls: Set[str] = set()
    hashes: Set[str] = set()
    paths: Set[str] = set()

    scan_root = L.artifacts_dir if L.artifacts_dir.is_dir() else L.audit_dir
    for p in scan_root.rglob("*"):
        if p.suffix.lower() not in (".txt", ".csv", ".log", ".json"):
            continue
        if p.name in ("evidence_manifest.sha512", "suspicious_files.json", "iocs.json", "misp_event.json",
                      "IOCs.txt", "MODULE_EXECUTION_AUDIT.csv", "dpkg_files_inventory.txt"):
            continue
        if p.name.startswith("virustotal_results") or "14_timelines" in p.parts:
            continue
        if not L.is_legacy:
            rel_parts = p.relative_to(scan_root).parts
            if rel_parts and rel_parts[0] == "index":
                continue
        try:
            if not p.is_file() or p.stat().st_size > 8 * 1024 * 1024:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(p.relative_to(L.audit_dir))

        for line in text.splitlines():
            is_version_line = bool(VERSION_LINE_RE.search(line))
            for ip in IP_RE.findall(line):
                if ip in IGNORE_IPS or not _is_valid_ipv4(ip) or _is_multicast(ip):
                    continue
                if is_version_line:
                    # Version strings like "5.18.0.4" are valid octets but not IOCs.
                    continue
                if _is_private_ip(ip):
                    internal_ips.add(ip)
                    continue
                ips.add(ip)
                ip_sources.setdefault(ip, rel)

        for d in DOMAIN_RE.findall(text):
            dl = d.lower().rstrip(".")
            tld = dl.rsplit(".", 1)[-1]
            if tld in FILE_EXT_TLDS:
                continue
            if dl in IGNORE_DOMAINS or any(o in dl for o in ("clamav", "debian", "ubuntu", "github")):
                continue
            domains.add(dl)
            domain_sources.setdefault(dl, rel)

        urls.update(u.rstrip(".,);") for u in URL_RE.findall(text))
        hashes.update(h for h in SHA256_RE.findall(text))
        hashes.update(h for h in SHA1_RE.findall(text))

    sj_path = L.find_artifact("filesystem", "suspicious_files.json")
    if sj_path is None:
        sj_path = L.audit_dir / "23_suspicious_files" / "suspicious_files.json"
    try:
        sj = json.loads(sj_path.read_text(encoding="utf-8", errors="ignore"))
        for f in sj.get("findings", []) or []:
            if f.get("path"):
                paths.add(f["path"])
    except Exception:
        pass

    suspicious_ips = sorted(ip for ip in ips if _is_suspicious_source(ip_sources.get(ip, "")))
    suspicious_domains = sorted(d for d in domains if _is_suspicious_source(domain_sources.get(d, "")))

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "ipv4": sorted(ips),
        "internal_ips": sorted(internal_ips),
        "domains": sorted(domains),
        "urls": sorted(urls)[:200],
        "hashes": sorted(hashes),
        "paths": sorted(paths)[:500],
        "suspicious_ipv4": suspicious_ips,
        "suspicious_domains": suspicious_domains,
    }


def _stix_bundle(data: Dict[str, Any]) -> Dict[str, Any]:
    objects: List[Dict[str, Any]] = [
        {"type": "identity", "spec_version": "2.0", "id": "identity--dfir-toolkit",
         "name": "DFIR Toolkit", "identity_class": "organization"},
    ]
    for ip in data["ipv4"]:
        label = "malicious-activity" if ip in set(data.get("suspicious_ipv4", [])) else "observed"
        objects.append({"type": "indicator", "id": f"indicator--{uuid.uuid4().hex}",
                        "created": data["generated_utc"], "modified": data["generated_utc"],
                        "pattern": f"[ipv4-addr:value = '{ip}']",
                        "valid_from": data["generated_utc"], "labels": [label]})
    for d in data["domains"]:
        label = "malicious-activity" if d in set(data.get("suspicious_domains", [])) else "observed"
        objects.append({"type": "indicator", "id": f"indicator--{uuid.uuid4().hex}",
                        "created": data["generated_utc"], "modified": data["generated_utc"],
                        "pattern": f"[domain-name:value = '{d}']",
                        "valid_from": data["generated_utc"], "labels": [label]})
    for h in data["hashes"][:500]:
        t = "SHA-256" if len(h) == 64 else "SHA-1"
        objects.append({"type": "indicator", "id": f"indicator--{uuid.uuid4().hex}",
                        "created": data["generated_utc"], "modified": data["generated_utc"],
                        "pattern": f"[file:hashes.'{t}' = '{h}']",
                        "valid_from": data["generated_utc"], "labels": ["malicious-activity"]})
    return {"type": "bundle", "spec_version": "2.0", "id": f"bundle--{uuid.uuid4().hex}", "objects": objects}


def _misp_event(data: Dict[str, Any]) -> Dict[str, Any]:
    attrs: List[Dict[str, Any]] = []
    for ip in data["ipv4"]:
        attrs.append({"type": "ip-dst", "category": "Network activity", "to_ids": True, "value": ip})
    for d in data["domains"]:
        attrs.append({"type": "domain", "category": "Network activity", "to_ids": True, "value": d})
    for h in data["hashes"][:500]:
        t = "sha256" if len(h) == 64 else "sha1"
        attrs.append({"type": t, "category": "Artifacts dropped", "to_ids": True, "value": h})
    return {
        "Event": {
            "info": "DFIR Toolkit — automatically extracted IOCs",
            "date": data["generated_utc"][:10],
            "threat_level_id": 3,
            "published": False,
            "analysis": 0,
        },
        "Attribute": attrs,
    }


def _write(audit_dir: Path, data: Dict[str, Any]) -> None:
    from modules.core.layout import CaseLayout
    outdir = CaseLayout(audit_dir).artifact_dir("apt_indicators")
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "iocs.json").write_text(json.dumps(_stix_bundle(data), ensure_ascii=False, indent=2), encoding="utf-8")
    (outdir / "misp_event.json").write_text(json.dumps(_misp_event(data), ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "EXTRACTED IOCs (STIX 2.0 + MISP: iocs.json / misp_event.json)",
        f"Generated (UTC): {data['generated_utc']}",
        f"IPv4: {len(data['ipv4'])} | Internal (RFC1918): {len(data.get('internal_ips', []))} | Domains: {len(data['domains'])} | URLs: {len(data['urls'])} | Hashes: {len(data['hashes'])} | Paths: {len(data['paths'])}",
        "",
        "== IPv4 (public, defanged) ==",
        *(defang_ioc(ip) for ip in data["ipv4"]),
        "",
        "== Internal IPv4 (RFC 1918, defanged) ==",
        *(defang_ioc(ip) for ip in data.get("internal_ips", [])),
        "",
        "== Domains ==", *data["domains"], "",
        "== URLs (defanged) ==",
        *(defang_ioc(u) for u in data["urls"]),
        "",
        "== Hashes ==", *data["hashes"][:500], "",
        "== Suspicious file paths ==", *data["paths"],
    ]
    (outdir / "IOCs.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    ap.add_argument("--push-misp", action="store_true",
                    help="OPT-IN: upload extracted IOCs to a MISP instance "
                         "(requires MISP_URL and MISP_API_KEY env vars)")
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {args.audit_dir}", file=sys.stderr)
        return 2
    data = extract(args.audit_dir)
    _write(args.audit_dir, data)
    print(json.dumps({"ipv4": len(data["ipv4"]), "domains": len(data["domains"]),
                      "hashes": len(data["hashes"])}))
    # MISP upload is OPT-IN: never auto-exfiltrate evidence IOCs just because
    # env vars happen to be set on the analyst machine.
    if args.push_misp:
        misp_url = os.environ.get("MISP_URL", "")
        misp_key = os.environ.get("MISP_API_KEY", "")
        if misp_url and misp_key:
            try:
                event = _misp_event(data)
                req = urllib.request.Request(
                    f"{misp_url.rstrip('/')}/events/add",
                    data=json.dumps(event).encode(),
                    headers={"Authorization": misp_key, "Accept": "application/json",
                             "Content-Type": "application/json"},
                    method="POST")
                with urllib.request.urlopen(req, timeout=30) as r:
                    print(f"MISP upload: HTTP {r.status}")
            except Exception as e:
                print(f"MISP upload skipped: {e}")
        else:
            print("MISP upload skipped: set MISP_URL and MISP_API_KEY")
    return 0


if __name__ == "__main__":
    sys.exit(main())
