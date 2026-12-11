#!/usr/bin/env python3
# ==============================================================================
# tests/unit/test_coverage_boost4.py — targeted tests for under-covered modules
# (decode_obfuscated_scripts, baseline_whitelist, offline_sbom_cve,
#  audit_exposed_secrets).
# ==============================================================================

from __future__ import annotations

import base64
import gzip
import hashlib
import json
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

from decode_obfuscated_scripts import (  # noqa: E402
    _mask_secrets,
    decode_b64,
    decode_gzip,
    decode_hex_escapes,
)
from baseline_whitelist import (  # noqa: E402
    BaselineWhitelist,
    load_dpkg_md5sums,
    load_nsrl_hashes,
    normalize_path,
    stream_hash,
)
from offline_sbom_cve import (  # noqa: E402
    _cyclonedx_sbom,
    _dpkg_status,
    _load_json,
    check_kev,
)
from audit_exposed_secrets import _mask, _scan_file  # noqa: E402


class TestDecodeObfuscatedScripts(unittest.TestCase):
    def test_decode_b64_plain_and_gzip(self):
        self.assertEqual(decode_b64(base64.b64encode(b"hello").decode()), "hello")
        self.assertEqual(decode_b64("aGVsbG8="), "hello")  # with padding
        self.assertEqual(decode_b64("aGVsbG8"), "hello")   # without padding
        self.assertEqual(decode_b64("@@@@"), "")           # only invalid chars

    def test_decode_b64_nested_gzip(self):
        gz = gzip.compress(b"nested payload")
        self.assertEqual(decode_b64(base64.b64encode(gz).decode()), "nested payload")

    def test_decode_hex_escapes(self):
        s = r"\x63\x61\x74\x20\x2f\x65\x74\x63\x2f\x70\x61\x73\x73\x77\x64"
        self.assertEqual(decode_hex_escapes(s), "cat /etc/passwd")
        # fewer than 4 escapes left untouched
        self.assertEqual(decode_hex_escapes(r"\x41"), r"\x41")

    def test_decode_gzip(self):
        self.assertEqual(decode_gzip(gzip.compress(b"payload")), "payload")
        self.assertEqual(decode_gzip(b"not gzip"), "")

    def test_mask_secrets(self):
        masked = _mask_secrets("password=supersecretvalue")
        self.assertNotIn("supersecretvalue", masked)
        self.assertIn("****", masked)


class TestBaselineWhitelist(unittest.TestCase):
    def test_normalize_path(self):
        self.assertEqual(normalize_path("/usr/bin/bash"), "usr/bin/bash")
        self.assertEqual(normalize_path("/bin/bash"), "usr/bin/bash")   # usr-merge
        self.assertEqual(normalize_path("/sbin/ifconfig"), "usr/sbin/ifconfig")
        self.assertEqual(normalize_path("/etc/passwd"), "etc/passwd")   # no alias

    def test_stream_hash(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "f"
            p.write_bytes(b"abc")
            self.assertEqual(stream_hash(p, "md5"), hashlib.md5(b"abc").hexdigest())
            self.assertEqual(stream_hash(p, "sha256"), hashlib.sha256(b"abc").hexdigest())

    def test_load_dpkg_md5sums(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "bash.md5sums").write_text(
                "abcdef0123456789  /bin/bash\n"
                "0123456789abcdef  usr/lib/libc.so.6 -> /lib/libc.so.6\n"
                "\n"
                "\\escaped line\n",
                encoding="utf-8",
            )
            m = load_dpkg_md5sums(d)
            self.assertEqual(m["usr/bin/bash"], "abcdef0123456789")
            self.assertNotIn("usr/lib/libc.so.6", m)  # symlink entry skipped

    def test_load_nsrl_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            md5 = hashlib.md5(b"test").hexdigest()  # 32-char md5
            (d / "h.txt").write_text(md5.upper() + "\nnotahash\n", encoding="utf-8")
            s = load_nsrl_hashes(d)
            self.assertIn(md5, s)  # lowercased on load
            self.assertNotIn("notahash", s)

    def test_is_known_distro_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dpkg = root / "dpkg"
            dpkg.mkdir()
            f = root / "usr" / "bin" / "hello"
            f.parent.mkdir(parents=True)
            f.write_text("hello", encoding="utf-8")
            (dpkg / "hello.md5sums").write_text(
                f"{hashlib.md5(b'hello').hexdigest()}  usr/bin/hello\n", encoding="utf-8")
            bw = BaselineWhitelist(root, dpkg)
            self.assertEqual(bw.is_known_distro_file(f), (True, "KNOWN_DISTRO_FILE"))

            other = root / "usr" / "bin" / "other"
            other.write_text("world", encoding="utf-8")
            self.assertEqual(bw.is_known_distro_file(other), (False, "NOT_IN_BASELINE"))

            nsrl = root / "nsrl"
            nsrl.mkdir()
            (nsrl / "nsrl.txt").write_text(hashlib.sha256(b"world").hexdigest() + "\n",
                                           encoding="utf-8")
            bw2 = BaselineWhitelist(root, dpkg, nsrl)
            self.assertEqual(bw2.is_known_distro_file(other), (True, "KNOWN_NSRL"))


class TestOfflineSbomCve(unittest.TestCase):
    def test_dpkg_status(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            st = root / "var" / "lib" / "dpkg" / "status"
            st.parent.mkdir(parents=True)
            st.write_text("Package: bash\nVersion: 5.2\n\n"
                          "Package: coreutils\nVersion: 9.4\n", encoding="utf-8")
            self.assertEqual(_dpkg_status(root), {"bash": "5.2", "coreutils": "9.4"})
            self.assertEqual(_dpkg_status(Path(td) / "nope"), {})

    def test_cyclonedx_sbom(self):
        sbom = _cyclonedx_sbom({"bash": "5.2"})
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["components"],
                         [{"type": "library", "name": "bash", "version": "5.2"}])

    def test_load_json(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.json"
            p.write_text('{"a": 1}', encoding="utf-8")
            self.assertEqual(_load_json(p), {"a": 1})
            self.assertEqual(_load_json(Path(td) / "missing"), {})
            self.assertEqual(_load_json(Path(td)), {})

    def test_check_kev(self):
        with tempfile.TemporaryDirectory() as td:
            intel = Path(td)
            (intel / "cisa_kev.json").write_text(json.dumps({
                "vulnerabilities": [
                    {"cveID": "CVE-2024-1234", "product": "openssl",
                     "vendorProject": "OpenSSL", "knownRansomwareCampaignUse": "Known"},
                ]}), encoding="utf-8")
            hits = check_kev({"openssl": "3.0.11"}, intel)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["cve"], "CVE-2024-1234")
            self.assertEqual(hits[0]["installed_package"], "openssl")
            # unrelated package set yields no hits
            self.assertEqual(check_kev({"bash": "5.2"}, intel), [])


class TestAuditExposedSecrets(unittest.TestCase):
    def test_mask(self):
        self.assertEqual(_mask("short"), "sh****")
        self.assertEqual(_mask("longvalue12345"), "long****2345")

    def test_scan_file_masks_secret(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f = root / "home" / "user" / ".env"
            f.parent.mkdir(parents=True)
            f.write_text("aws_secret_access_key=AKIA1234567890ABCDEF123456\n",
                         encoding="utf-8")
            hits = _scan_file(f, root)
            self.assertGreaterEqual(len(hits), 1)
            for h in hits:
                self.assertNotIn("AKIA1234567890ABCDEF123456", h["context"])
                self.assertIn("****", h["masked"])


if __name__ == "__main__":
    unittest.main()
