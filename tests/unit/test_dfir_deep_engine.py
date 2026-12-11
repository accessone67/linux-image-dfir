#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_dfir_deep_engine.py — deep engine bug-fix tests.
# ==============================================================================

from __future__ import annotations

import sqlite3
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

from dfir_deep_engine import (  # noqa: E402
    _dpkg_files,
    _stream_entropy,
    browser_extract,
    elf_scan,
    python_persistence,
    timestomp_scan,
)


class TestDpkgUsrmerge(unittest.TestCase):
    def test_dpkg_files_normalized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            (info / "pkg.list").write_text("/bin/foo\n/usr/sbin/bar\n")
            files = _dpkg_files(root)
            self.assertIn("usr/bin/foo", files)  # /bin -> /usr/bin
            self.assertIn("usr/sbin/bar", files)

    def test_elf_scan_usrmerge_not_unpackaged(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            # dpkg ships /bin/foo (pre-usrmerge); on disk it is /usr/bin/foo.
            (info / "pkg.list").write_text("/bin/foo\n")
            (root / "usr/bin").mkdir(parents=True)
            (root / "usr/bin/foo").write_bytes(b"\x7fELF" + b"\x00" * 16)
            dpkg = _dpkg_files(root)
            out = Path(td) / "out"
            unp, ent, rp, an = elf_scan(
                root, dpkg,
                out / "unpackaged_elf.csv", out / "high_entropy_elf.csv",
                out / "suspicious_rpath_elf.csv", out / "elf_anomalies.csv")
            self.assertEqual(unp, 0)  # usr-merge alias must match


class TestEntropy(unittest.TestCase):
    def test_entropy_whole_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rand.bin"
            p.write_bytes(bytes(range(256)) * 40)  # uniform => high entropy
            self.assertGreater(_stream_entropy(p), 7.0)
            p2 = Path(td) / "zeros.bin"
            p2.write_bytes(b"\x00" * 5000)
            self.assertLess(_stream_entropy(p2), 0.01)


class TestPythonPersistence(unittest.TestCase):
    def test_pth_and_sitecustomize_and_parens(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "usr/lib/python3/dist-packages"
            base.mkdir(parents=True)
            (base / "evil.pth").write_text("import os\n")
            (base / "sitecustomize.py").write_text("import subprocess\n")
            (base / "clean_module.py").write_text("print('hello')\n")
            out = root / "out.txt"
            n = python_persistence(root, out)
            self.assertEqual(n, 2)  # .pth + sitecustomize; clean .py excluded
            text = out.read_text()
            self.assertIn("evil.pth", text)
            self.assertIn("sitecustomize.py", text)


class TestTimestomp(unittest.TestCase):
    def test_squashfs_zero_mtime_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base = root / "etc"
            base.mkdir()
            f = base / "x.conf"
            f.write_text("x")
            # set mtime=0, ctime=now -> squashfs false positive must be skipped
            import os
            os.utime(f, (0, 0))
            out = root / "out.csv"
            n = timestomp_scan(root, out, is_squashfs=True)
            self.assertEqual(n, 0)


class TestBrowserExtract(unittest.TestCase):
    def test_readonly_sqlite_places(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home/user/.mozilla/firefox/x.default"
            home.mkdir(parents=True)
            db = home / "places.sqlite"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE moz_places (id INTEGER)")
            conn.executemany("INSERT INTO moz_places VALUES (?)", [(1,), (2,), (3,)])
            conn.commit()
            conn.close()
            res = browser_extract(root, Path(td) / "out")
            self.assertEqual(res["history"], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
