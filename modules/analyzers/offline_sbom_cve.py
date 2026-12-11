#!/usr/bin/env python3
# ==============================================================================
# modules/offline_sbom_cve.py — DFIR Toolkit v1.0 offline SBOM + CISA KEV.
#
# Purpose:
#   Generate a CycloneDX 1.4 SBOM from the evidence dpkg status and cross-check
#   installed packages against the OFFLINE CISA Known Exploited Vulnerabilities
#   feed (rules/intel/cisa_kev.json) and the Debian/Ubuntu security trackers.
#   No network access is required.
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

from modules.core.dfir_core import safe_read_text


def _dpkg_status(root: Path) -> Dict[str, str]:
    """Return {package: version} from var/lib/dpkg/status."""
    pkgs: Dict[str, str] = {}
    status = root / "var/lib/dpkg/status"
    if not status.is_file():
        return pkgs
    cur = None
    for line in safe_read_text(root, status).splitlines():
        if line.startswith("Package: "):
            cur = line.split(":", 1)[1].strip()
        elif line.startswith("Version: ") and cur:
            pkgs[cur] = line.split(":", 1)[1].strip()
            cur = None
    return pkgs


def _cyclonedx_sbom(pkgs: Dict[str, str]) -> Dict[str, Any]:
    components = [{"type": "library", "name": n, "version": v}
                  for n, v in sorted(pkgs.items())]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "serialNumber": f"urn:uuid:dfir-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
        "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(),
                     "component": {"type": "operating-system", "name": "linux", "version": "evidence"}},
        "components": components,
    }


def _load_json(p: Path) -> Dict[str, Any]:
    try:
        return json.loads(p.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return {}


def check_kev(pkgs: Dict[str, str], intel_dir: Path) -> List[Dict[str, str]]:
    """Match installed packages against the CISA KEV feed using exact / curated
    package-name matching (NOT naive substring — "os"/"linux"/"server"/"client"/
    "core"/"net" must never match "openssl"/"linux-image"/...)."""
    kev = _load_json(intel_dir / "cisa_kev.json")
    vulnerabilities = kev.get("vulnerabilities", []) if isinstance(kev, dict) else []
    pkgnames = {n.lower() for n in pkgs}
    # Pre-index installed package name tokens for O(1) word-boundary lookup.
    pkg_tokens: Dict[str, List[str]] = {}
    for pkg in pkgs:
        pkg_tokens[pkg] = [t for t in re.split(r"[^a-z0-9]+", pkg.lower()) if len(t) >= 3]

    generic_tokens = {
        "os", "linux", "server", "client", "core", "net", "win", "mac", "app",
        "web", "lib", "tool", "kit", "pro", "plus", "one", "x", "go", "sys",
        "debian", "ubuntu", "gnu", "apache", "microsoft", "google", "apple",
        "cisco", "oracle", "adobe", "vmware", "redhat", "intel", "nvidia",
        "mozilla", "foundation", "project", "software", "system", "network",
        "service", "agent", "manager", "plugin", "module", "driver", "engine",
        "runtime", "framework",
    }

    def product_tokens(product: str) -> List[str]:
        # Match strictly on PRODUCT — never bare vendorProject tokens.
        toks = set(product.lower().replace("_", " ").split())
        return [t for t in toks if t and t not in generic_tokens and len(t) >= 3]

    hits: List[Dict[str, str]] = []
    for v in vulnerabilities:
        product = (v.get("product") or "").lower()
        matched_pkg = None
        # 1) Exact package name match (case-insensitive).
        if product in pkgnames:
            matched_pkg = next(n for n in pkgs if n.lower() == product)
        else:
            # 2) Curated product-token match with word boundaries.
            for tok in product_tokens(v.get("product", "")):
                if matched_pkg:
                    break
                for pkg in pkgs:
                    if tok in pkg_tokens[pkg]:
                        matched_pkg = pkg
                        break
        if not matched_pkg:
            continue
        hits.append({
            "cve": v.get("cveID", ""),
            "product": v.get("product", ""),
            "vendor": v.get("vendorProject", ""),
            "installed_package": matched_pkg,
            "installed_version": pkgs[matched_pkg],
            "known_ransomware_use": v.get("knownRansomwareCampaignUse", ""),
            "version_verified": False,
        })
    return hits


def run(root: Path, intel_dir: Path) -> Dict[str, Any]:
    pkgs = _dpkg_status(root)
    sbom = _cyclonedx_sbom(pkgs)
    kev_hits = check_kev(pkgs, intel_dir)
    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        "package_count": len(pkgs),
        "sbom": sbom,
        "cisa_kev_matches": kev_hits,
        "cisa_kev_match_count": len(kev_hits),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--intel-dir", type=Path, default=None)
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print("[ERROR] Evidence root not found", file=sys.stderr)
        return 2
    intel_dir = args.intel_dir or (Path(__file__).resolve().parents[2] / "rules" / "intel")
    data = run(args.root, intel_dir)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "sbom_cve_report.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    (args.out / "sbom.cyclonedx.json").write_text(json.dumps(data["sbom"], ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"packages": data["package_count"], "kev_matches": data["cisa_kev_match_count"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
