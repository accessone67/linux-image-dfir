#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_stage5.py — artifact DB, annotations, extractors, PDF helpers.
# ==============================================================================

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_MODULES = _HERE.parent.parent / "modules"
if str(_MODULES) not in sys.path:
    sys.path.insert(0, str(_MODULES))
sys.path.insert(0, str(_MODULES.parent / "modules/core"))
sys.path.insert(0, str(_MODULES.parent / "modules/analyzers"))
sys.path.insert(0, str(_MODULES.parent / "modules/intel"))
sys.path.insert(0, str(_MODULES.parent / "modules/reporting"))

from populate_artifacts_db import _module_id, populate  # noqa: E402
from analyst_annotations import apply, load_annotations  # noqa: E402
from extract_teams_forensics import _bytes_to_messages  # noqa: E402
from extract_asbru_forensics import _parse_connections, _mask  # noqa: E402
from pdf_report import esc, pdf_filename, slugify, uniqueness  # noqa: E402


class TestPopulateDb(unittest.TestCase):
    def test_module_id(self) -> None:
        self.assertEqual(_module_id("05_binaries_elf_rootkit/x.csv"), "05_binaries_elf_rootkit")
        self.assertEqual(_module_id("FINDINGS_INDEX.txt"), "root")

    def test_populate_writes_db(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit = Path(td)
            (audit / "findings_index.json").write_text(
                '{"findings": [{"file": "a/b.csv", "category": "YARA", "severity": "HIGH", '
                '"score": 84, "confidence": "high", "finding_id": "F-001"}]}')
            r = populate(audit)
            self.assertEqual(r["status"], "OK")
            self.assertEqual(r["inserted"], 1)
            import sqlite3
            c = sqlite3.connect(audit / "case_artifacts.sqlite")
            self.assertEqual(c.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 1)


class TestAnnotations(unittest.TestCase):
    def test_load_validates_dispositions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.json"
            p.write_text('[{"finding_id":"F-001","disposition":"BOGUS"},'
                         '{"finding_id":"F-002","disposition":"FALSE_POSITIVE","rationale":"x"}]')
            anns = load_annotations(p)
            self.assertEqual(len(anns), 1)
            self.assertEqual(anns[0]["finding_id"], "F-002")

    def test_apply_updates_findings(self) -> None:
        anns = [{"finding_id": "F-001", "disposition": "CONFIRMED_MALICIOUS",
                 "rationale": "real", "reviewer": "X", "reviewed_utc": "2026-01-01"}]
        findings = [{"finding_id": "F-001"}]
        r = apply(anns, findings)
        self.assertEqual(r["counts"]["CONFIRMED_MALICIOUS"], 1)
        self.assertEqual(findings[0]["disposition"], "CONFIRMED_MALICIOUS")


class TestTeamsBytes(unittest.TestCase):
    def test_bytes_to_messages(self) -> None:
        blob = b'{"originalArrivalTime":"2026-12-01T10:00:00Z","content":"hello",' \
               b'"from":"a@b.com","composeMode":"chan1"}'
        out = []
        n = _bytes_to_messages(blob, out)
        self.assertGreaterEqual(n, 1)
        self.assertEqual(out[0]["content"], "hello")


class TestAsbru(unittest.TestCase):
    def test_mask_passwords(self) -> None:
        d = {"host": "h", "password": "secret123", "nested": {"passphrase": "x"}}
        m = _mask(d)
        self.assertEqual(m["password"], "****REDACTED****")
        self.assertNotIn("secret123", str(m))

    def test_parse_connections_requires_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "asbru.yml"
            cfg.write_text("connections:\n  u1:\n    name: srv\n    host: 1.2.3.4\n    password: pw\n")
            conns = _parse_connections(cfg)
            if conns:  # only when yaml is available
                self.assertEqual(conns[0]["host"], "1.2.3.4")
                self.assertEqual(conns[0]["password_masked"], "****REDACTED****")


class TestPdfHelpers(unittest.TestCase):
    def test_slugify_strips_accents(self) -> None:
        self.assertEqual(slugify("Tambet Päide"), "Tambet_Paide")

    def test_pdf_filename_scheme(self) -> None:
        self.assertEqual(pdf_filename("ms-teams-chats", "dfir", "topic", "Tambet_Paide",
                                      date_utc=datetime(2026, 12, 4, tzinfo=timezone.utc)),
                         "ms-teams-chats-2026.12.04-dfir-topic_Tambet_Paide.pdf")

    def test_esc(self) -> None:
        self.assertEqual(esc("<script>"), "&lt;script&gt;")

    def test_uniqueness_16_hex(self) -> None:
        u = uniqueness()
        self.assertEqual(len(u), 16)
        int(u, 16)  # must be valid hex


if __name__ == "__main__":
    unittest.main(verbosity=2)
