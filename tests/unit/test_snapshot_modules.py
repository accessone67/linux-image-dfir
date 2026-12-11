#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_snapshot_modules.py — Stage 4 provenance/exclusion/compare tests.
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

from verify_snapshot_timestamp import (  # noqa: E402
    _parse_apt_dates,
    _ts,
    layer3_anchor_packages,
    layer5_anachronism,
)
from detect_snapshot_exclusions import detect  # noqa: E402
from compare_snapshots import compare, load_profile  # noqa: E402


class TestAptDates(unittest.TestCase):
    def test_parse_inrelease(self) -> None:
        text = "Date: Thu, 28 Nov 2026 14:22:01 UTC\nValid-Until: Thu, 05 Dec 2026 14:22:01 UTC\n"
        d, v = _parse_apt_dates(text)
        self.assertIsNotNone(d)
        self.assertIsNotNone(v)
        self.assertLess(d, v)

    def test_ts_iso(self) -> None:
        self.assertIsNotNone(_ts("2026-12-04T10:00:00Z"))
        self.assertIsNone(_ts("not a date"))


class TestAnchorPackages(unittest.TestCase):
    def test_install_dates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            status = root / "var/lib/dpkg/status"
            status.parent.mkdir(parents=True)
            status.write_text("Package: openssl\nVersion: 3.0.11-1\n\nPackage: tzdata\nVersion: 2024a-1\n")
            log = root / "var/log/dpkg.log"
            log.parent.mkdir(parents=True)
            log.write_text(
                "2026-12-01 10:00:00 install openssl:amd64 <none> 3.0.11-1\n"
                "2026-11-28 09:00:00 install tzdata:all <none> 2024a-1\n"
                "2026-01-01 08:00:00 install unrelated:amd64 <none> 1.0\n"
            )
            r = layer3_anchor_packages(root)
            self.assertTrue(r["found"])
            self.assertEqual(len(r["install_dates"]), 2)


class TestAnachronism(unittest.TestCase):
    def test_future_mtime_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log = root / "var/log/auth.log"
            log.parent.mkdir(parents=True)
            log.write_text("x")
            import os
            future = 2000000000  # 2033
            os.utime(log, (future, future))
            lower = 1700000000  # 2023
            r = layer5_anachronism(root, lower)
            self.assertGreaterEqual(r["anachronism_count"], 1)

    def test_1970_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            log = root / "var/log/syslog"
            log.parent.mkdir(parents=True)
            log.write_text("x")
            import os
            os.utime(log, (0, 0))
            r = layer5_anachronism(root, 1700000000)
            self.assertEqual(r["anachronism_count"], 0)


class TestExclusions(unittest.TestCase):
    def test_detect_mx_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            conf = root / "etc/mx-snapshot.conf"
            conf.parent.mkdir(parents=True)
            conf.write_text("mx-snapshot\nHOME_FOLDER=/home\n")
            r = detect(root)
            self.assertIn("mx-snapshot", r["snapshot_tool"])

    def test_raw_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            r = detect(root)
            self.assertTrue(any("raw dd" in t for t in r["snapshot_tool"]))


class TestCompare(unittest.TestCase):
    def test_identity_and_delta(self) -> None:
        p1 = {"audit_dir": "S1", "machine_id": "abc", "ssh_fingerprints": ["SHA256:AA"],
              "fs_uuids": ["u1"], "accounts": ["UID0: root:x:0:0"],
              "dpkg_anomalies": ["usr/bin/a"], "creation_utc": 100}
        p2 = {"audit_dir": "S2", "machine_id": "abc", "ssh_fingerprints": ["SHA256:AA", "SHA256:BB"],
              "fs_uuids": ["u1"], "accounts": ["UID0: root:x:0:0", "UID0: hacker:x:0:0"],
              "dpkg_anomalies": ["usr/bin/a", "usr/bin/b"], "creation_utc": 200}
        r = compare([p2, p1])  # unsorted input
        self.assertTrue(r["identity"]["same_machine_id"])
        self.assertEqual(r["chronological_order"][0]["audit_dir"], "S1")
        self.assertEqual(r["deltas"][0]["new_accounts"], ["UID0: hacker:x:0:0"])
        self.assertEqual(r["deltas"][0]["changed_dpkg_binaries"], ["usr/bin/b"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
