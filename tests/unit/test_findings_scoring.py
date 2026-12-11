#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_findings_scoring.py — 2D Severity x Confidence scoring tests.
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

from generate_findings_index import (  # noqa: E402
    _compute_score,
    _structured_confirmed,
    _structured_counts,
)


class TestStructuredCounts(unittest.TestCase):
    def _path(self, name: str) -> Path:
        return Path("/tmp/evidence") / name

    def test_clamav_found_counted_pua_excluded(self) -> None:
        text = (
            "LibClamAV Warning: foo\n"
            "/tmp/evil: Win.Trojan.Generic FOUND\n"
            "/tmp/evil2: Win.Trojan.Stealer FOUND\n"
            "/tmp/ok: PUA.Win.Tool.Packer FOUND\n"
        )
        high, _, _, _ = _structured_counts(self._path("clamav_hits.txt"), text)
        self.assertEqual(high, 2)

    def test_uid0_root_not_counted(self) -> None:
        text = "UID0: root:x:0:0:root:/root:/bin/bash\nUID0: hacker:x:0:0::/root:/bin/sh\n"
        high, _, _, _ = _structured_counts(self._path("uid_or_gid0_accounts.txt"), text)
        self.assertEqual(high, 1)

    def test_csv_data_rows_only(self) -> None:
        text = "path,expected,actual,verdict\na,b,c,MISMATCH\nd,e,f,MISMATCH\n"
        high, _, _, lines = _structured_counts(self._path("dpkg_md5_anomalies.csv"), text)
        self.assertEqual(high, 2)  # two data rows, header skipped
        self.assertEqual(lines, 3)

    def test_apt_json_not_txt(self) -> None:
        text = '{"counts": {"confirmed": 2, "suspicious": 5, "yara_false_positives": 9}}'
        high, med, low, _ = _structured_counts(self._path("apt_indicators.json"), text)
        self.assertEqual((high, med, low), (2, 5, 9))
        high, med, low, _ = _structured_counts(self._path("apt_indicators.txt"), "duplicate text")
        self.assertEqual((high, med, low), (0, 0, 0))

    def test_virustotal_skipped_without_key(self) -> None:
        text = "API key: MISSING\nQueried: 0 | MALICIOUS=0 | SUSPICIOUS=0 | CLEAN=0\n"
        high, _, _, _ = _structured_counts(self._path("virustotal_results.txt"), text)
        self.assertEqual(high, 0)

    def test_virustotal_counts_with_key(self) -> None:
        text = "API key: SET\nQueried: 10 | MALICIOUS=3 | SUSPICIOUS=2 | CLEAN=5\n"
        high, med, _, _ = _structured_counts(self._path("virustotal_results.txt"), text)
        self.assertEqual((high, med), (3, 2))

    def test_yara_match_lines_not_offsets(self) -> None:
        text = "RuleName /tmp/file\n0x4a:$p2: credential\n0x291:$p3: password\n"
        high, _, _, _ = _structured_counts(self._path("yara_builtin_hits.txt"), text)
        self.assertEqual(high, 1)


class TestConfirmedAndMatrix(unittest.TestCase):
    def test_clamav_confirmed_only_real_found(self) -> None:
        p = Path("/tmp/evidence/clamav_hits.txt")
        self.assertTrue(_structured_confirmed(p, "/x: Win.Trojan.Generic FOUND\n", 0))
        self.assertFalse(_structured_confirmed(p, "just warnings\n", 0))

    def test_apt_confirmed_requires_count(self) -> None:
        p = Path("/tmp/evidence/apt_indicators.json")
        self.assertTrue(_structured_confirmed(p, "", 3))
        self.assertFalse(_structured_confirmed(p, "", 0))

    def test_non_confirmed_capped_below_85(self) -> None:
        # Even a 90-weight high-confidence artifact must not reach the
        # confirmed band (85+).
        self.assertEqual(_compute_score(90, 10, 0, "high"), 84)
        self.assertEqual(_compute_score(95, 100, 100, "high"), 84)

    def test_confirmed_reaches_85_plus(self) -> None:
        self.assertGreaterEqual(_compute_score(90, 0, 0, "confirmed"), 85)

    def test_low_confidence_capped_at_39(self) -> None:
        # The 39 cap is the upper bound; a 90-weight low-confidence artifact is
        # discounted to base//3 and must never exceed the cap.
        self.assertLessEqual(_compute_score(90, 0, 0, "low"), 39)
        self.assertEqual(_compute_score(90, 0, 0, "low"), 30)


if __name__ == "__main__":
    unittest.main(verbosity=2)
