#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_baseline_whitelist.py — dpkg + usr-merge + NSRL baseline tests.
# ==============================================================================

from __future__ import annotations

import hashlib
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

from baseline_whitelist import (  # noqa: E402
    BaselineWhitelist,
    load_dpkg_md5sums,
    normalize_path,
    stream_hash,
)


class TestNormalizePath(unittest.TestCase):
    def test_strips_leading_slash(self) -> None:
        self.assertEqual(normalize_path("/usr/bin/bash"), "usr/bin/bash")

    def test_usrmerge_alias(self) -> None:
        self.assertEqual(normalize_path("/bin/bash"), "usr/bin/bash")
        self.assertEqual(normalize_path("/sbin/init"), "usr/sbin/init")
        self.assertEqual(normalize_path("/lib/x86_64-linux-gnu/libc.so.6"),
                         "usr/lib/x86_64-linux-gnu/libc.so.6")

    def test_non_usrmerge_untouched(self) -> None:
        self.assertEqual(normalize_path("/usr/share/doc/foo"), "usr/share/doc/foo")


class TestStreamHash(unittest.TestCase):
    def test_matches_hashlib(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f.bin"
            p.write_bytes(b"x" * (2 * 1024 * 1024 + 7))  # >1 chunk
            self.assertEqual(stream_hash(p, "md5"), hashlib.md5(p.read_bytes()).hexdigest())
            self.assertEqual(stream_hash(p, "sha256"), hashlib.sha256(p.read_bytes()).hexdigest())


class TestBaselineWhitelist(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.dpkg_info = self.root / "var/lib/dpkg/info"
        self.dpkg_info.mkdir(parents=True)
        (self.root / "usr/bin").mkdir(parents=True)
        (self.root / "bin").mkdir()  # usr-merge alias
        self.foo = self.root / "usr/bin/foo"
        self.foo.write_bytes(b"#!/bin/sh\necho foo\n")
        self.md5 = hashlib.md5(self.foo.read_bytes()).hexdigest()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_known_distro_file_via_dpkg_md5(self) -> None:
        (self.dpkg_info / "foo.md5sums").write_text(f"{self.md5}  usr/bin/foo\n")
        bl = BaselineWhitelist(self.root, self.dpkg_info)
        ok, verdict = bl.is_known_distro_file(self.foo)
        self.assertTrue(ok)
        self.assertEqual(verdict, "KNOWN_DISTRO_FILE")

    def test_usrmerge_alias_matches(self) -> None:
        # Package ships /bin/foo (pre-usrmerge), file is at /usr/bin/foo.
        (self.dpkg_info / "foo.md5sums").write_text(f"{self.md5}  bin/foo\n")
        bl = BaselineWhitelist(self.root, self.dpkg_info)
        ok, verdict = bl.is_known_distro_file(self.foo)
        self.assertTrue(ok)
        self.assertEqual(verdict, "KNOWN_DISTRO_FILE")

    def test_md5_mismatch_not_known(self) -> None:
        (self.dpkg_info / "foo.md5sums").write_text("0" * 32 + "  usr/bin/foo\n")
        bl = BaselineWhitelist(self.root, self.dpkg_info)
        ok, verdict = bl.is_known_distro_file(self.foo)
        self.assertFalse(ok)
        self.assertEqual(verdict, "NOT_IN_BASELINE")

    def test_nsrl_known(self) -> None:
        nsrl = self.root / "nsrl"
        nsrl.mkdir()
        sha = hashlib.sha256(self.foo.read_bytes()).hexdigest()
        (nsrl / "rds.txt").write_text(sha + "\n")
        bl = BaselineWhitelist(self.root, self.dpkg_info, nsrl)
        ok, verdict = bl.is_known_distro_file(self.foo)
        self.assertTrue(ok)
        self.assertEqual(verdict, "KNOWN_NSRL")

    def test_load_dpkg_skips_symlinks(self) -> None:
        (self.dpkg_info / "foo.md5sums").write_text(
            f"{self.md5}  usr/bin/foo\n" + "00000000000000000000000000000000  usr/bin/foo -> ../bin/foo\n")
        self.assertEqual(len(load_dpkg_md5sums(self.dpkg_info)), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
