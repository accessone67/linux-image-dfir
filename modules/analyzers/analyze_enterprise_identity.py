#!/usr/bin/env python3
# ==============================================================================
# modules/analyze_enterprise_identity.py — DFIR Toolkit v1.0.
#
# Purpose:
#   Enterprise identity / eID / PKCS#11 / password-manager audit: sssd.conf,
#   Kerberos (krb5.conf + ccache inventory), OpenSC/PKCS#11/eID modules,
#   gpg-agent pinentry-program hijack, KeePassXC / GNOME Keyring metadata.
#   Secrets (Kerberos tickets, private material) are reported masked.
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
from typing import Any, Dict, Iterable, List, Optional, Sequence

from modules.core.dfir_core import iter_evidence_files, safe_read_text

PINENTRY_RE = re.compile(r"pinentry-program\s+(.+)")


def _bases(root: Path) -> List[Path]:
    return [
        root / "home", root / "root", root / "etc", root / "tmp",
        root / "run", root / "var/lib/sss/db",
    ]


def _walk(root: Path) -> Iterable[Path]:
    """Walk ONLY the identity-relevant trees, never leaving the evidence root."""
    for base in _bases(root):
        if base.is_dir() and not base.is_symlink():
            yield from iter_evidence_files(root, base)


def _read(root: Path, p: Path) -> str:
    return safe_read_text(root, p)


def run(root: Path) -> Dict[str, Any]:
    out: Dict[str, Any] = {}

    sssd = root / "etc/sssd/sssd.conf"
    if sssd.is_file():
        txt = _read(root, sssd)
        out["sssd_config"] = {
            "present": True,
            "domains": re.findall(r"^\[domain/([^\]]+)\]", txt, re.M),
            "ldap_uri": re.findall(r"ldap_uri\s*=\s*(\S+)", txt, re.I),
            "ad_server": re.findall(r"ad_server\s*=\s*(\S+)", txt, re.I),
        }
    sss_db = root / "var/lib/sss/db"
    if sss_db.is_dir() and not sss_db.is_symlink():
        out["sssd_cache_files"] = sorted(
            p.name for p in iter_evidence_files(root, sss_db))[:100]

    krb5 = root / "etc/krb5.conf"
    if krb5.is_file():
        txt = _read(root, krb5)
        out["krb5"] = {
            "default_realm": re.findall(r"default_realm\s*=\s*(\S+)", txt, re.I),
            "kdc": re.findall(r"\bkdc\s*=\s*(\S+)", txt, re.I),
        }
    ccaches = [p for p in _walk(root) if p.name.startswith("krb5cc_")]
    out["krb5_ticket_caches"] = sorted(str(p.relative_to(root)) for p in ccaches)[:50]

    # OpenSC / PKCS#11 / Estonian eID modules.
    opensc = root / "etc/opensc"
    out["opensc_present"] = opensc.is_dir() and not opensc.is_symlink()
    p11_dir = root / "etc/pkcs11/modules"
    p11_modules = (list(iter_evidence_files(root, p11_dir))
                   if p11_dir.is_dir() and not p11_dir.is_symlink() else [])
    out["pkcs11_modules"] = sorted(p.name for p in p11_modules)[:50]
    # qdigidoc lives under usr/share/applications — check only that subtree
    # instead of walking the entire (huge) /usr/share tree four times.
    apps = root / "usr/share/applications"
    eid = ([p for p in iter_evidence_files(root, apps) if p.name and "qdigidoc" in p.name]
           if apps.is_dir() and not apps.is_symlink() else [])
    out["estonian_eid_tools"] = sorted(str(p.relative_to(root)) for p in eid)[:20]

    # gpg-agent pinentry hijack.
    for g in _walk(root):
        if g.name != "gpg-agent.conf":
            continue
        m = PINENTRY_RE.search(_read(root, g))
        if m:
            out.setdefault("gpg_agent_pinentry", []).append(
                {"file": str(g.relative_to(root)), "pinentry": m.group(1)})

    # KeePassXC / GNOME Keyring metadata (no secrets).
    keepass = [p for p in _walk(root) if p.suffix == ".kdbx"]
    out["keepassxc_databases"] = sorted(str(p.relative_to(root)) for p in keepass)[:50]
    keyring = root / "home"
    gnome_keyring = ([p for p in iter_evidence_files(root, keyring)
                      if "/keyrings/" in str(p) and p.name.endswith(".keyring")]
                     if keyring.is_dir() and not keyring.is_symlink() else [])
    out["gnome_keyrings"] = sorted(str(p.relative_to(root)) for p in gnome_keyring)[:50]

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        **out,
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
    (args.out / "enterprise_identity.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"sssd": data.get("sssd_config", {}).get("present", False),
                      "krb5_tickets": len(data.get("krb5_ticket_caches", [])),
                      "keepass": len(data.get("keepassxc_databases", []))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
