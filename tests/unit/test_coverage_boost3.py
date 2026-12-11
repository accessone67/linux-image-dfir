#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_coverage_boost3.py — targeted tests for under-covered modules
# (analyze_ssh_keys, analyze_physical_location_artifacts).
# ==============================================================================

from __future__ import annotations

import gzip as gz
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_MODULES = _HERE.parent.parent / "modules"
for _d in (_MODULES,
           _MODULES / "core", _MODULES / "analyzers",
           _MODULES / "intel", _MODULES / "reporting"):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

from analyze_ssh_keys import run as ssh_run  # noqa: E402
from analyze_physical_location_artifacts import (  # noqa: E402
    _bluetooth,
    _cups_history,
    _network_location,
    _read_lines,
    _usb_history,
)


class TestAnalyzeSshKeys(unittest.TestCase):
    def _mk_root(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        ssh = root / "home" / "user" / ".ssh"
        ssh.mkdir(parents=True)
        (ssh / "authorized_keys").write_text(
            'command="/bin/evil" ssh-rsa AAAAB3NzaC1yc2E user@host\n',
            encoding="utf-8",
        )
        (ssh / "config").write_text(
            "Host target\n  LocalForward 1234 192.0.2.10:443\n",
            encoding="utf-8",
        )
        (ssh / "known_hosts").write_text(
            "host1 ssh-rsa AAAAB3Nza\nhost2 ssh-rsa BBBBC3Nza\n",
            encoding="utf-8",
        )
        etc = root / "etc" / "ssh"
        etc.mkdir(parents=True)
        (etc / "sshd_config").write_text(
            "PermitRootLogin yes\n# just a comment\n",
            encoding="utf-8",
        )
        return root

    def test_run_parses_ssh_artifacts(self):
        root = self._mk_root()
        r = ssh_run(root, root)
        self.assertEqual(r["status"], "OK")
        self.assertEqual(r["files"], 3)  # authorized_keys + config + known_hosts
        self.assertEqual(r["keys"], 1)
        self.assertEqual(r["ssh_dirs"], 1)

        opts = [o["option"] for o in r["suspicious_options"]]
        self.assertTrue(any("command=" in o for o in opts), opts)
        self.assertTrue(any(o.startswith("LocalForward") for o in opts), opts)
        self.assertTrue(any(o.startswith("PermitRootLogin") for o in opts), opts)

        types = {f["type"] for f in r["findings"]}
        self.assertIn("authorized_key", types)
        self.assertIn("known_hosts", types)
        known = next(f for f in r["findings"] if f["type"] == "known_hosts")
        self.assertEqual(known["hosts"], 2)

    def test_run_empty_root(self):
        with tempfile.TemporaryDirectory() as td:
            r = ssh_run(Path(td), Path(td))
            self.assertEqual(r["files"], 0)
            self.assertEqual(r["suspicious_options"], [])


class TestAnalyzePhysicalLocation(unittest.TestCase):
    def test_read_lines_plain_gz_xz(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plain = root / "plain.log"
            plain.write_text("a\nb\nc\n", encoding="utf-8")
            self.assertEqual(_read_lines(root, plain), ["a", "b", "c"])

            comp = root / "x.gz"
            with gz.open(comp, "wt", encoding="utf-8") as fh:
                fh.write("g1\ng2\n")
            self.assertEqual(_read_lines(root, comp), ["g1", "g2"])

            xz = root / "y.xz"
            xz.write_bytes(b"junk")
            self.assertEqual(_read_lines(root, xz), [])

    def test_usb_history(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            varlog = root / "var" / "log"
            varlog.mkdir(parents=True)
            (varlog / "kern.log").write_text(
                "kernel: usb 1-1: New USB device found, idVendor=abcd, idProduct=1234\n"
                "kernel: usb storage SerialNumber: ABCDEF\n",
                encoding="utf-8",
            )
            hits = _usb_history(root)
            self.assertGreaterEqual(len(hits), 1)
            self.assertTrue(any(h["vid"] == "abcd" and h["pid"] == "1234" for h in hits))

    def test_network_location(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            nm = root / "var" / "lib" / "NetworkManager"
            nm.mkdir(parents=True)
            (nm / "wlan0.lease").write_text("lease 192.0.2.1\n", encoding="utf-8")
            sc = root / "etc" / "NetworkManager" / "system-connections"
            sc.mkdir(parents=True)
            (sc / "Home.nmconnection").write_text(
                "[wifi]\nssid=HomeWiFi\nmac-address=AA:BB:CC:DD:EE:FF\n"
                "timestamp=1234567890\n",
                encoding="utf-8",
            )
            r = _network_location(root)
            self.assertIn("lease 192.0.2.1", r["dhcp_leases"])
            self.assertEqual(len(r["wifi_connections"]), 1)
            self.assertEqual(r["wifi_connections"][0]["ssid"], "HomeWiFi")
            self.assertEqual(r["wifi_connections"][0]["bssid"], "AA:BB:CC:DD:EE:FF")

    def test_bluetooth_and_cups(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bt_dir = root / "var" / "lib" / "bluetooth" / "AA:BB:CC:DD:EE:FF"
            bt_dir.mkdir(parents=True)
            (bt_dir / "info").write_text("Name=MySpeaker\n", encoding="utf-8")
            bt = _bluetooth(root)
            self.assertEqual(len(bt), 1)
            self.assertEqual(bt[0]["name"], "MySpeaker")

            cups = root / "var" / "log" / "cups"
            cups.mkdir(parents=True)
            (cups / "page_log").write_text("printer-1 user 1 page\n", encoding="utf-8")
            c = _cups_history(root)
            self.assertIn("printer-1 user 1 page", c)


if __name__ == "__main__":
    unittest.main()
