#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_stage7b.py — enterprise identity + SBOM/CVE tests.
# ==============================================================================

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_MODULES = _HERE.parent.parent / "modules"
if str(_MODULES) not in sys.path:
    sys.path.insert(0, str(_MODULES))
sys.path.insert(0, str(_MODULES.parent / "modules/core"))
sys.path.insert(0, str(_MODULES.parent / "modules/analyzers"))
sys.path.insert(0, str(_MODULES.parent / "modules/intel"))
sys.path.insert(0, str(_MODULES.parent / "modules/reporting"))

from offline_sbom_cve import _cyclonedx_sbom, _dpkg_status, check_kev  # noqa: E402
from analyze_enterprise_identity import run as identity_run  # noqa: E402


class TestSbomCve(unittest.TestCase):
    def test_dpkg_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            s = root / "var/lib/dpkg/status"
            s.parent.mkdir(parents=True)
            s.write_text("Package: openssl\nVersion: 3.0.11-1\n\nPackage: curl\nVersion: 7.88.1\n")
            pkgs = _dpkg_status(root)
            self.assertEqual(pkgs["openssl"], "3.0.11-1")
            self.assertEqual(len(pkgs), 2)

    def test_cyclonedx(self) -> None:
        sbom = _cyclonedx_sbom({"openssl": "3.0.11-1"})
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["components"][0]["name"], "openssl")

    def test_kev_match(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            intel = Path(td)
            (intel / "cisa_kev.json").write_text(json.dumps({
                "vulnerabilities": [{"cveID": "CVE-2023-1234", "product": "OpenSSL",
                                     "vendorProject": "OpenSSL"}]}))
            hits = check_kev({"openssl": "3.0.11-1"}, intel)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["cve"], "CVE-2023-1234")


class TestEnterpriseIdentity(unittest.TestCase):
    def test_sssd_domains(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            s = root / "etc/sssd/sssd.conf"
            s.parent.mkdir(parents=True)
            s.write_text("[sssd]\ndomains = corp.example.com\n\n[domain/corp.example.com]\nldap_uri = ldap://dc\n")
            data = identity_run(root)
            self.assertTrue(data["sssd_config"]["present"])
            self.assertIn("corp.example.com", data["sssd_config"]["domains"])

    def test_gpg_pinentry_hijack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            g = root / "home/u/.gnupg/gpg-agent.conf"
            g.parent.mkdir(parents=True)
            g.write_text("pinentry-program /tmp/evil-pinentry\n")
            data = identity_run(root)
            self.assertEqual(data["gpg_agent_pinentry"][0]["pinentry"], "/tmp/evil-pinentry")


if __name__ == "__main__":
    unittest.main(verbosity=2)
