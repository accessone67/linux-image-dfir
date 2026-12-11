#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_stage6.py — auditd hex decoder + elastic behavior matcher tests.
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

from analyze_auditd import _decode, _event_command, _group_events  # noqa: E402
from elastic_behavior_matcher import evaluate, extract_signals  # noqa: E402


class TestAuditdHex(unittest.TestCase):
    def test_decode_hex(self) -> None:
        # "curl" = 63 75 72 6c
        self.assertEqual(_decode("6375726c"), "curl")

    def test_event_command_reconstruction(self) -> None:
        lines = [
            "type=SYSCALL msg=audit(1700000000.123:456): syscall=59",
            "type=EXECVE msg=audit(1700000000.123:456): a0=6375726c a1=2D6B a2=2F6574632F706173737764",
            "type=CWD msg=audit(1700000000.123:456): cwd=\"/tmp\"",
        ]
        exe, args, cwd, syscall = _event_command(lines)
        self.assertEqual(exe, "curl")
        self.assertEqual(args, ["-k", "/etc/passwd"])
        self.assertEqual(cwd, "/tmp")
        self.assertEqual(syscall, "59")

    def test_group_events_by_id(self) -> None:
        lines = [
            "a msg=audit(1.0:1) x",
            "b",  # continuation of event 1
            "c msg=audit(1.0:2) y",
        ]
        events = _group_events(lines)
        self.assertEqual(len(events), 2)
        self.assertIn("b", events["msg=audit(1.0:1)"])


class TestElasticSignals(unittest.TestCase):
    def test_extract_signals(self) -> None:
        q = 'sequence by process.entity_id\n[process where event.action == "exec" and process.executable like ("/tmp/*", "/dev/shm/*")]'
        sig = extract_signals(q)
        self.assertIn("/tmp/*", sig)
        self.assertIn("/dev/shm/*", sig)

    def test_evaluate_score(self) -> None:
        rule = {"id": "x", "name": "t", "mitre_techniques": ["T1059"], "mitre_tactics": ["TA0002"],
                "query": 'process where process.executable like ("/tmp/*", "/dev/shm/*")'}
        r = evaluate(rule, "evidence mentions /tmp/foo")
        self.assertGreater(r["signals_matched"], 0)
        self.assertGreaterEqual(r["score"], 0.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
