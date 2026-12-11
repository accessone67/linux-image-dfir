#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_sigma_vt.py — Sigma YAML validity + VirusTotal no-key/sources.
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

try:
    import yaml
except ImportError:
    yaml = None

from sigma_export import _rule, export  # noqa: E402
from virustotal_lookup import _is_executable, run  # noqa: E402


class TestSigmaValidity(unittest.TestCase):
    def test_generated_yaml_is_valid_sigma_v2(self) -> None:
        text = _rule("t_id", "Title", ["process.command_line"],
                     ["/dev/tcp/", "bash -i >& /dev/tcp"], ["T1059"])
        if yaml is None:
            self.skipTest("python3-yaml not installed")
        data = yaml.safe_load(text)
        self.assertEqual(data["title"], "Title")
        # Correct Sigma v2 modifier form: field|contains with a quoted scalar.
        self.assertIn("process.command_line|contains", text)
        self.assertIn("'/dev/tcp/'", text)
        self.assertNotIn("|contains|", text)

    def test_export_writes_valid_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            n = export(Path(td))
            self.assertEqual(n, 6)
            for f in Path(td).glob("*.yml"):
                if yaml is not None:
                    yaml.safe_load(f.read_text())


class TestVirusTotal(unittest.TestCase):
    def test_no_key_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = run(Path(td), "", upload=False)
            self.assertEqual(d["status"], "SKIPPED")
            self.assertEqual(d["queried"], 0)

    def test_executable_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "x.exe"
            exe.write_bytes(b"MZ\x90\x00" + b"x" * 200)
            img = Path(td) / "photo.png"
            img.write_bytes(b"\x89PNG" + b"y" * 200)
            self.assertTrue(_is_executable(exe))
            self.assertFalse(_is_executable(img))


if __name__ == "__main__":
    unittest.main(verbosity=2)
