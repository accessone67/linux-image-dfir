#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_apt_indicators.py — YARA parser + noise telemetry tests.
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

from apt_indicators import _parse_yara_hits  # noqa: E402


class TestYaraParser(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.audit = Path(self._tmp.name)
        self.yara_dir = self.audit / "13_yara_clamav"
        self.yara_dir.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_offset_lines_not_parsed_as_files(self) -> None:
        (self.yara_dir / "yara_builtin_hits.txt").write_text(
            "RuleOne /tmp/evil.sh\n"
            "0x4a7:$p2: /dev/tcp/10.0.0.1/4444\n"
            "0x291:$p3: /bin/bash\n"
            "RuleTwo /tmp/other\n"
        )
        hits, noisy, _ = _parse_yara_hits(self.audit)
        files = [h["file"] for h in hits]
        self.assertEqual(files, ["tmp/evil.sh", "tmp/other"])
        # The "/dev/tcp/..." and "/bin/bash" offset content is NOT a file header.
        self.assertNotIn("dev/tcp/10.0.0.1/4444", files)
        self.assertNotIn("bin/bash", files)

    def test_string_content_stripped_of_offset_prefix(self) -> None:
        (self.yara_dir / "yara_builtin_hits.txt").write_text(
            "RuleOne /tmp/x\n0x12:$s1: credential\n"
        )
        hits, _, _ = _parse_yara_hits(self.audit)
        self.assertEqual(hits[0]["match"], "credential")

    def test_noise_telemetry_threshold(self) -> None:
        # 3 distinct files for one rule -> below the 100 threshold, not noisy.
        text = "\n".join(f"NoisyRule /tmp/f{i}" for i in range(3)) + "\n"
        (self.yara_dir / "yara_builtin_hits.txt").write_text(text)
        _, noisy, top = _parse_yara_hits(self.audit)
        self.assertEqual(noisy, {})
        self.assertEqual(top[0][0], "NoisyRule")
        self.assertEqual(top[0][1], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
