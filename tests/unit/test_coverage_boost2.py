#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_coverage_boost2.py — targeted tests for under-covered modules
# (verify_snapshot_timestamp, virustotal_lookup, compare_snapshots).
# ==============================================================================

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_MODULES = _HERE.parent.parent / "modules"
for _d in (_MODULES,
           _MODULES / "core", _MODULES / "analyzers",
           _MODULES / "intel", _MODULES / "reporting"):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

from verify_snapshot_timestamp import (  # noqa: E402
    _fmt,
    _parse_apt_dates,
    _ts,
    layer2_apt_mirrors,
    layer3_anchor_packages,
)
from virustotal_lookup import (  # noqa: E402
    _is_executable,
    _stream_sha256,
    _verdict_from_stats,
)
from compare_snapshots import (  # noqa: E402
    FINGERPRINT_RE,
    _first_line,
    _read,
    compare,
)


class TestVerifySnapshotTimestamp(unittest.TestCase):
    def test_ts_iso_utc(self):
        expected = datetime(2026, 12, 6, 10, 18, 50, tzinfo=timezone.utc).timestamp()
        self.assertEqual(_ts("2026-12-06T10:18:50Z"), expected)

    def test_ts_space_separated(self):
        self.assertEqual(_ts("2026-12-06 10:18:50"), _ts("2026-12-06T10:18:50"))

    def test_ts_rfc2822(self):
        self.assertIsNotNone(_ts("Thu, 28 Nov 2026 14:22:01 UTC"))
        self.assertIsNone(_ts("not a date at all"))

    def test_ts_tolerates_trailing_junk(self):
        self.assertEqual(_ts("2026-12-06T10:18:50Z trailing"), _ts("2026-12-06T10:18:50"))

    def test_parse_apt_dates(self):
        body = "Date: Thu, 28 Nov 2026 14:22:01 UTC\nValid-Until: Thu, 05 Dec 2026 14:22:01 UTC"
        d, v = _parse_apt_dates(body)
        self.assertIsNotNone(d)
        self.assertIsNotNone(v)
        self.assertGreater(v, d)

    def test_parse_apt_dates_missing(self):
        self.assertEqual(_parse_apt_dates("nothing here"), (None, None))

    def test_fmt(self):
        self.assertEqual(_fmt(None), "N/A")
        self.assertEqual(_fmt(0), "1970-01-01T00:00:00Z")

    def test_layer2_apt_mirrors(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "var/lib/apt/lists"
            base.mkdir(parents=True)
            (base / "demo_InRelease").write_text(
                "Date: Thu, 28 Nov 2026 14:22:01 UTC\n"
                "Valid-Until: Thu, 05 Dec 2026 14:22:01 UTC\n",
                encoding="utf-8",
            )
            r = layer2_apt_mirrors(root)
            self.assertTrue(r["found"])
            self.assertEqual(r["files"], 1)
            self.assertIsNotNone(r["earliest_date_utc"])
            self.assertIsNotNone(r["latest_valid_until_utc"])
            self.assertLess(r["earliest_date_utc"], r["latest_valid_until_utc"])

    def test_layer2_apt_mirrors_missing(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(layer2_apt_mirrors(Path(td)), {"found": False})

    def test_layer3_anchor_packages(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            status = root / "var/lib/dpkg/status"
            status.parent.mkdir(parents=True)
            status.write_text(
                "Package: tzdata\nVersion: 2024a-1\n\n"
                "Package: openssl\nVersion: 3.0.11-1\n",
                encoding="utf-8",
            )
            varlog = root / "var/log"
            varlog.mkdir(parents=True)
            (varlog / "dpkg.log").write_text(
                "2026-12-01 10:00:00 install tzdata:all <none> 2024a-1\n"
                "2026-12-02 11:00:00 install openssl:amd64 <none> 3.0.11-1\n",
                encoding="utf-8",
            )
            r = layer3_anchor_packages(root)
            self.assertTrue(r["found"])
            self.assertIn("tzdata", r["install_dates"])
            self.assertIn("openssl", r["versions"])
            self.assertEqual(r["versions"]["tzdata"], "2024a-1")
            self.assertGreaterEqual(r["latest_install_utc"], r["earliest_install_utc"])

    def test_layer3_anchor_packages_empty(self):
        with tempfile.TemporaryDirectory() as td:
            r = layer3_anchor_packages(Path(td))
            self.assertFalse(r["found"])


class TestVirustotalLookup(unittest.TestCase):
    def test_verdict_from_stats(self):
        r = _verdict_from_stats({
            "last_analysis_stats": {"malicious": 2, "suspicious": 1,
                                    "undetected": 10, "harmless": 5},
            "meaningful_name": "evil.exe",
        })
        self.assertEqual(r["malicious"], 2)
        self.assertEqual(r["total"], 18)
        self.assertEqual(r["names"], "evil.exe")

    def test_verdict_from_stats_empty(self):
        r = _verdict_from_stats({})
        self.assertEqual(r["malicious"], 0)
        self.assertEqual(r["total"], 0)
        self.assertEqual(r["names"], "—")

    def test_is_executable(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            exe = d / "x.exe"; exe.write_bytes(b"x")
            elf = d / "e"; elf.write_bytes(b"\x7fELF")
            mz = d / "m"; mz.write_bytes(b"MZ\x90\x00")
            txt = d / "t.txt"; txt.write_bytes(b"plain")
            self.assertTrue(_is_executable(exe))
            self.assertTrue(_is_executable(elf))
            self.assertTrue(_is_executable(mz))
            self.assertFalse(_is_executable(txt))
            self.assertFalse(_is_executable(d / "missing"))

    def test_stream_sha256(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f"
            p.write_bytes(b"abc")
            self.assertEqual(_stream_sha256(p), hashlib.sha256(b"abc").hexdigest())


class TestCompareSnapshots(unittest.TestCase):
    def test_read_and_first_line(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f"
            p.write_text("first\nsecond\n", encoding="utf-8")
            self.assertEqual(_read(p), "first\nsecond\n")
            self.assertEqual(_first_line(p), "first")
            self.assertEqual(_read(Path(td) / "missing"), "")
            self.assertEqual(_first_line(Path(td) / "missing"), "")

    def test_fingerprint_regex(self):
        # \b at the end stops before base64 padding (+, /, = are non-word chars).
        self.assertEqual(
            FINGERPRINT_RE.findall("key SHA256:abc+/= and MD5:def123"),
            ["SHA256:abc", "MD5:def123"],
        )

    def test_compare_deltas_and_identity(self):
        p1 = {"audit_dir": "a", "machine_id": "id1", "ssh_fingerprints": ["f1"],
              "fs_uuids": ["u1"], "accounts": ["root", "user"],
              "dpkg_anomalies": ["x"], "creation_utc": 100.0}
        p2 = {"audit_dir": "b", "machine_id": "id1", "ssh_fingerprints": ["f1", "f2"],
              "fs_uuids": ["u1"], "accounts": ["root", "user", "backdoor"],
              "dpkg_anomalies": ["x", "y"], "creation_utc": 200.0}
        r = compare([p2, p1])  # unordered input
        self.assertTrue(r["identity"]["same_machine_id"])
        self.assertEqual(r["chronological_order"][0]["audit_dir"], "a")
        self.assertEqual(len(r["deltas"]), 1)
        self.assertEqual(r["deltas"][0]["new_accounts"], ["backdoor"])
        self.assertEqual(r["deltas"][0]["new_ssh_fingerprints"], ["f2"])

    def test_compare_single_profile(self):
        p = {"audit_dir": "a", "machine_id": "", "ssh_fingerprints": [],
             "fs_uuids": [], "accounts": [], "dpkg_anomalies": [],
             "creation_utc": None}
        r = compare([p])
        self.assertEqual(r["deltas"], [])
        self.assertEqual(r["chronological_order"][0]["creation_utc_human"], "unknown")


if __name__ == "__main__":
    unittest.main()
