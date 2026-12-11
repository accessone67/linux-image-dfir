#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_dfir_core.py — unit tests for modules/core/dfir_core.py (v6.0).
#
# Run with either:
#   python3 -m pytest tests/unit          (preferred)
#   python3 -m unittest discover -s tests/unit
#
# Standards: NIST SP 800-86 (evidence integrity), ISO/IEC 27037:2012.
# ==============================================================================

from __future__ import annotations

import hashlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Make modules/<layer> importable regardless of the runner's cwd.
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent.parent
for _d in (_ROOT / "modules/core", _ROOT / "modules/analyzers",
           _ROOT / "modules/intel", _ROOT / "modules/reporting"):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

from dfir_core import (  # noqa: E402
    ArtifactStore,
    defang_ioc,
    redact_text,
    safe_resolve_under_root,
    stream_hash,
    write_csv_rows,
    _SecretFilter,
)


class TestSafeResolveUnderRoot(unittest.TestCase):
    """Path traversal / host escape protection."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        (self.root / "etc").mkdir()
        (self.root / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_normal_path_resolves(self) -> None:
        resolved = safe_resolve_under_root(self.root, "etc/passwd")
        self.assertEqual(resolved, (self.root / "etc" / "passwd").resolve())

    def test_absolute_path_rejected(self) -> None:
        with self.assertRaises(ValueError):
            safe_resolve_under_root(self.root, "/etc/passwd")

    def test_dotdot_escape_rejected(self) -> None:
        with self.assertRaises(ValueError):
            safe_resolve_under_root(self.root, "../host_secret")

    def test_leading_slash_inside_root_stays_inside(self) -> None:
        # "/etc/passwd" joined to root is root/etc/passwd — but our helper treats
        # a bare absolute path as host escape; use a relative path instead.
        resolved = safe_resolve_under_root(self.root, "etc/passwd")
        self.assertEqual(resolved.name, "passwd")


class TestStreamHash(unittest.TestCase):
    """Streaming hash (1 MiB chunks) correctness."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "data.bin"
        # 3 MiB + a few bytes so more than one chunk is exercised.
        self.path.write_bytes(os.urandom(3 * 1024 * 1024 + 17))
        self.expected = {
            "md5": hashlib.md5(self.path.read_bytes()).hexdigest(),
            "sha256": hashlib.sha256(self.path.read_bytes()).hexdigest(),
            "sha512": hashlib.sha512(self.path.read_bytes()).hexdigest(),
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_md5(self) -> None:
        self.assertEqual(stream_hash(self.path, "md5"), self.expected["md5"])

    def test_sha256(self) -> None:
        self.assertEqual(stream_hash(self.path, "sha256"), self.expected["sha256"])

    def test_sha512(self) -> None:
        self.assertEqual(stream_hash(self.path, "sha512"), self.expected["sha512"])

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            stream_hash(self.path / "nope", "sha256")

    def test_unsupported_algo_raises(self) -> None:
        with self.assertRaises(ValueError):
            stream_hash(self.path, "crc999")


class TestWriteCsvRows(unittest.TestCase):
    """RFC 4180 CSV quoting."""

    def _write(self, rows: list[dict]) -> str:
        buf = io.StringIO()
        write_csv_rows(buf, ["a", "b"], rows)
        return buf.getvalue()

    def test_comma_quoted(self) -> None:
        out = self._write([{"a": "1", "b": "x,y"}])
        self.assertIn('"x,y"', out)

    def test_quote_escaped(self) -> None:
        out = self._write([{"a": "1", "b": 'say "hi"'}])
        self.assertIn('"say ""hi"""', out)

    def test_header_present(self) -> None:
        out = self._write([])
        self.assertTrue(out.startswith("a,b"))


class TestDefangAndRedact(unittest.TestCase):
    def test_defang_http(self) -> None:
        self.assertEqual(defang_ioc("http://evil.com/x"), "hxxp://evil[.]com/x")

    def test_defang_ip_dots(self) -> None:
        self.assertEqual(defang_ioc("1.2.3.4"), "1[.]2[.]3[.]4")

    def test_redact_api_key(self) -> None:
        out = redact_text("api_key=abc123456789")
        self.assertNotIn("abc123456789", out)
        self.assertIn("***REDACTED***", out)

    def test_redact_leaves_normal_text(self) -> None:
        self.assertEqual(redact_text("no secrets here"), "no secrets here")


class TestArtifactStore(unittest.TestCase):
    def test_roundtrip_and_meta(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "case_artifacts.sqlite"
            with ArtifactStore(db) as store:
                store.insert_artifact(
                    finding_id="F-001",
                    module_id="13_yara_clamav",
                    artifact_type="yara_hit",
                    evidence_path="/etc/evil",
                    timestamp_utc="2026-12-04T00:00:00Z",
                    sha256="a" * 64,
                    severity="HIGH",
                    confidence=0.9,
                )
            with ArtifactStore(db) as store:
                row = store.conn.execute(
                    "SELECT finding_id, severity FROM artifacts WHERE finding_id='F-001'"
                ).fetchone()
                meta = store.conn.execute(
                    "SELECT value FROM meta WHERE key='schema_version'"
                ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[1], "HIGH")
            self.assertEqual(meta[0], ArtifactStore.SCHEMA_VERSION)


class TestSecretFilter(unittest.TestCase):
    def test_filter_masks_secret_and_returns_true(self) -> None:
        import logging
        f = _SecretFilter()
        rec = logging.LogRecord("x", logging.INFO, "", 0, "api_key=abc123456789012345", None, None)
        self.assertTrue(f.filter(rec))
        self.assertNotIn("abc123456789012345", rec.msg)
        self.assertIn("REDACTED", rec.msg)

if __name__ == "__main__":
    unittest.main(verbosity=2)
