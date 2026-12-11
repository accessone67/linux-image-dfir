#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_extract_iocs.py — IOC extraction validation tests.
# ==============================================================================

from __future__ import annotations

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

from extract_iocs import (  # noqa: E402
    defang_ioc,
    extract,
    _is_valid_ipv4,
)


class TestIpv4Validation(unittest.TestCase):
    def test_valid_octets(self) -> None:
        self.assertTrue(_is_valid_ipv4("1.2.3.4"))
        self.assertTrue(_is_valid_ipv4("255.255.255.255"))

    def test_rejects_version_number(self) -> None:
        self.assertFalse(_is_valid_ipv4("5.18.0.999"))  # octet > 255
        self.assertFalse(_is_valid_ipv4("256.1.1.1"))

    def test_rejects_out_of_range(self) -> None:
        self.assertFalse(_is_valid_ipv4("256.1.1.1"))
        self.assertFalse(_is_valid_ipv4("1.2.3.999"))


class TestDefang(unittest.TestCase):
    def test_ip_dots(self) -> None:
        self.assertEqual(defang_ioc("8.8.8.8"), "8[.]8[.]8[.]8")

    def test_url_scheme(self) -> None:
        self.assertEqual(defang_ioc("https://evil.com/x"), "hxxps://evil.com/x")


class TestExtract(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.audit = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_internal_ips_separated_and_versions_excluded(self) -> None:
        (self.audit / "notes.txt").write_text(
            "internal 10.0.0.5 and 192.168.1.1\n"
            "kernel version 5.18.0.4 and 5.19.0.1\n"
            "public 8.8.8.8\n"
        )
        data = extract(self.audit)
        self.assertEqual(data["internal_ips"], ["10.0.0.5", "192.168.1.1"])
        self.assertIn("8.8.8.8", data["ipv4"])
        # version-line IP lookalikes are excluded (octet-valid but not IOCs)
        self.assertNotIn("5.18.0.4", data["ipv4"])
        self.assertNotIn("5.19.0.1", data["ipv4"])

    def test_domain_extensions_excluded(self) -> None:
        (self.audit / "notes.txt").write_text(
            "libfoo.so and script.py and data.txt\nreal-domain.com\n"
        )
        data = extract(self.audit)
        self.assertIn("real-domain.com", data["domains"])
        for bad in ("libfoo.so", "script.py", "data.txt"):
            self.assertNotIn(bad, data["domains"])

    def test_suspicious_source_labeling(self) -> None:
        d = self.audit / "08_network_physical"
        d.mkdir(parents=True)
        (d / "reverse_tunnel_and_c2_hits.txt").write_text("c2 203.0.113.10\n")
        data = extract(self.audit)
        self.assertIn("203.0.113.10", data["suspicious_ipv4"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
