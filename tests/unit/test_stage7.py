#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_stage7.py — secrets hygiene + physical location + persistence.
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

from audit_exposed_secrets import _mask, run as secrets_run  # noqa: E402
from analyze_hidden_persistence import run as persistence_run  # noqa: E402


class TestSecretsMasking(unittest.TestCase):
    def test_mask_long(self) -> None:
        self.assertEqual(_mask("ghp_abcdefghijklmnopqrst"), "ghp_****qrst")
        self.assertNotIn("abcdefghij", _mask("ghp_abcdefghijklmnopqrst"))

    def test_mask_short(self) -> None:
        self.assertEqual(_mask("abcd"), "ab****")

    def test_finds_aws_key_masked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            aws = root / "home/user/.aws/credentials"
            aws.parent.mkdir(parents=True)
            aws.write_text("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n")
            data = secrets_run(root)
            self.assertGreaterEqual(data["exposed_secrets_count"], 1)
            # the actual secret must NOT appear unmasked in the JSON
            blob = str(data)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", blob)
            self.assertTrue(data["secrets_masked"])


class TestHiddenPersistence(unittest.TestCase):
    def test_grub_dangerous_params(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            grub = root / "etc/default/grub"
            grub.parent.mkdir(parents=True)
            grub.write_text('GRUB_CMDLINE_LINUX_DEFAULT="quiet splash nokaslr apparmor=0"\n')
            data = persistence_run(root)
            self.assertGreaterEqual(len(data["grub_security_params"]), 1)

    def test_no_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = persistence_run(Path(td))
            self.assertIn("generated_utc", data)


class TestSecretsMultiGroup(unittest.TestCase):
    def test_password_assignment_does_not_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = root / "home/user/.env"
            env.parent.mkdir(parents=True)
            env.write_text('password="MySecretPass123"\n')
            data = secrets_run(root)
            blob = str(data)
            self.assertNotIn("MySecretPass123", blob)
            self.assertGreaterEqual(data["exposed_secrets_count"], 1)

    def test_api_key_does_not_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = root / "home/user/.env"
            env.parent.mkdir(parents=True)
            env.write_text("api_key=abcdef1234567890\n")
            data = secrets_run(root)
            blob = str(data)
            self.assertNotIn("abcdef1234567890", blob)
            self.assertGreaterEqual(data["exposed_secrets_count"], 1)

if __name__ == "__main__":
    unittest.main(verbosity=2)
