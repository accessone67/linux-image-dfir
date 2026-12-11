#!/usr/bin/env python3
# ==============================================================================
# modules/verify_run_integrity.py — DFIR Toolkit v1.0 independent verification.
#
# Purpose:
#   Re-verify a previously produced run directory without re-mounting the
#   evidence. Confirms that every output file still matches its recorded
#   SHA-512 digest, that the findings index / risk score is intact, and that
#   the chain of custody record is present and parseable.
#
#   Invoked by:  sudo ./run_full_forensics.sh --verify-run <run_dir>
#
# Standards: ISO/IEC 27037:2012 (integrity), ISO/IEC 27042:2015,
#            NIST SP 800-86.
#
# Version: 1.0.0
# ==============================================================================

from __future__ import annotations

import sys
from pathlib import Path

_TOOLKIT_ROOT = Path(__file__).resolve().parents[2]
for _d in (_TOOLKIT_ROOT, _TOOLKIT_ROOT / "modules/core", _TOOLKIT_ROOT / "modules/analyzers",
           _TOOLKIT_ROOT / "modules/intel", _TOOLKIT_ROOT / "modules/reporting"):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import argparse
import json
import re
import subprocess
from typing import List, Optional, Tuple

GREEN = "\033[0;32m" if sys.stdout.isatty() else ""
RED = "\033[0;31m" if sys.stdout.isatty() else ""
YELLOW = "\033[0;33m" if sys.stdout.isatty() else ""
BOLD = "\033[1m" if sys.stdout.isatty() else ""
RESET = "\033[0m" if sys.stdout.isatty() else ""


def _rule() -> None:
    print("-" * 76)


def _ok(msg: str) -> None:
    print(f"{GREEN}[OK]  {msg}{RESET}")


def _bad(msg: str) -> None:
    print(f"{RED}[FAIL]{msg}{RESET}")


def _info(msg: str) -> None:
    print(f"{BOLD}[*]   {msg}{RESET}")


def _warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{msg}{RESET}")


def _find_audit_dir(run_dir: Path) -> Optional[Path]:
    """Return the single forensic_audit_v4_* directory under run_dir."""
    candidates = sorted(run_dir.glob("forensic_audit_v4_*"))
    if not candidates:
        return None
    return candidates[0]


def _verify_manifest(manifest: Path) -> Tuple[bool, str]:
    """Run sha512sum -c against a manifest (paths are relative to its dir)."""
    if not manifest.is_file():
        return False, f"manifest missing: {manifest}"
    try:
        proc = subprocess.run(
            ["sha512sum", "-c", manifest.name],
            cwd=str(manifest.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=600,
        )
    except FileNotFoundError:
        return False, "sha512sum not found on PATH"
    except subprocess.TimeoutExpired:
        return False, "sha512sum verification timed out"
    if proc.returncode == 0:
        tail = proc.stdout.strip().splitlines()[-1:] or [""]
        return True, tail[0].strip()
    failed = [ln for ln in proc.stdout.splitlines() if ln.endswith(": FAILED")]
    if failed:
        return False, f"{len(failed)} file(s) FAILED: {', '.join(f[:80] for f in failed[:5])}"
    tail = proc.stdout.strip().splitlines()[-1:] or [""]
    return False, tail[0].strip()


def _load_json(path: Path) -> Tuple[bool, dict, str]:
    if not path.is_file():
        return False, {}, f"file missing: {path}"
    try:
        return True, json.loads(path.read_text(encoding="utf-8", errors="replace")), ""
    except (json.JSONDecodeError, OSError) as exc:
        return False, {}, f"unparseable: {exc}"


def _verify_sha256_sidecars(search_root: Path) -> Tuple[List[Tuple[bool, str]], List[str]]:
    """Verify ``*.sha256`` sidecars that are in sha256sum(1) ``-c`` format.

    ``search_root`` is the RUN directory so top-level executive/full PDF
    sidecars (one level above forensic_audit_v4_*) are included too. JSON-based
    manifests (Teams/Asbru ``*_manifest.sha256``) carry embedded digests and are
    not sha256sum-parseable; they are reported as skipped.
    """
    results: List[Tuple[bool, str]] = []
    skipped: List[str] = []
    # Evidence-source hash inventories record digests of files INSIDE the
    # unmounted evidence image (e.g. /usr/bin/*). Running `sha256sum -c` on them
    # would hash the analyst's HOST and fail --verify-run, so they are skipped.
    inventory_names = {"critical_binaries.sha256", "teams_artifacts_manifest.sha256",
                       "asbru_artifacts_manifest.sha256"}
    for sidecar in sorted(search_root.rglob("*.sha256")):
        rel = sidecar.relative_to(search_root).as_posix()
        if sidecar.name in inventory_names:
            skipped.append(rel)
            continue
        try:
            head = sidecar.read_text(encoding="utf-8", errors="replace")[:256]
        except OSError:
            skipped.append(rel)
            continue
        if not re.search(r"^[0-9a-fA-F]{64}[ \t]+\S", head):
            skipped.append(rel)
            continue
        try:
            proc = subprocess.run(
                ["sha256sum", "-c", sidecar.name],
                cwd=str(sidecar.parent),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=600,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            results.append((False, f"{rel}: {exc}"))
            continue
        if proc.returncode == 0:
            results.append((True, rel))
        else:
            results.append((False, f"{rel}: {proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else 'mismatch'}"))
    return results, skipped


def _verify_rfc3161(tsr_path: Path) -> Tuple[bool, str]:
    """Structurally parse an RFC 3161 time-stamp token with ``openssl ts``.

    Full chain validation additionally requires the TSA's issuing CA, which is
    not always available offline; the parse check confirms the token is real
    and intact rather than missing or corrupt.
    """
    try:
        proc = subprocess.run(
            ["openssl", "ts", "-reply", "-in", str(tsr_path), "-text"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=60,
        )
    except FileNotFoundError:
        return False, "openssl not found on PATH"
    except subprocess.TimeoutExpired:
        return False, "openssl ts verification timed out"
    if proc.returncode != 0:
        return False, f"RFC 3161 token unparseable: {proc.stdout.strip()[:120]}"
    return True, "RFC 3161 token parseable"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Independently verify a DFIR run directory's integrity."
    )
    parser.add_argument("--run-dir", required=True, help="Existing run directory")
    args = parser.parse_args(argv)

    run_dir = Path(args.run_dir).resolve()
    if not run_dir.is_dir():
        _bad(f"run directory not found: {run_dir}")
        return 2

    from modules.core.layout import CaseLayout
    L = CaseLayout(run_dir)
    run_dir = L.run_dir
    audit_dir = L.audit_dir
    failures = 0

    _rule()
    print(f"{BOLD}DFIR v1.0.0 — RUN INTEGRITY VERIFICATION{RESET}")
    _info(f"Run dir : {run_dir}")
    _info(f"Audit   : {audit_dir or 'NOT FOUND'}")
    _rule()

    # 1) Manifest verification (audit dir + run dir, deduplicated — in v6.1 the
    #    audit dir IS the run dir, so evidence_manifest.sha512 must be verified
    #    exactly once).
    manifests = list(dict.fromkeys(
        p for p in (L.manifest_file, L.audit_dir / "evidence_manifest.sha512")
        if p.is_file()))
    if not manifests:
        _bad("no evidence_manifest.sha512 found anywhere in the run")
        failures += 1
    for manifest in manifests:
        ok, detail = _verify_manifest(manifest)
        if ok:
            _ok(f"manifest verified: {manifest.relative_to(run_dir)} ({detail})")
        else:
            _bad(f"manifest verification failed: {manifest.relative_to(run_dir)} ({detail})")
            failures += 1

    # 2) case_metadata.json (if present).
    if audit_dir:
        meta_ok, meta, meta_err = _load_json(L.integrity_files["case_metadata"])
        if meta_ok:
            _ok(f"case_metadata.json parseable (case={meta.get('case_id', '?')}, "
                f"severity={meta.get('severity', '?')}, git={meta.get('git_commit', '?')[:8]})")
        else:
            _warn(f"case_metadata.json: {meta_err}")

        # 3) findings_index.json — overall risk score.
        fi_ok, fi, fi_err = _load_json(L.reports_files["findings_json"])
        if fi_ok:
            findings = fi.get("findings", [])
            confirmed = [f for f in findings if f.get("confirmed")]
            score = fi.get("overall_score", "?")
            sev = fi.get("severity", "?")
            _ok(f"findings_index.json intact: overall={score}/100 severity={sev} "
                f"findings={len(findings)} confirmed={len(confirmed)}")
        else:
            _warn(f"findings_index.json: {fi_err}")

        # 4) Chain of custody.
        coc = L.integrity_files["chain_of_custody"]
        if coc.is_file():
            text = coc.read_text(encoding="utf-8", errors="replace")
            match = re.search(
                r"(VERIFITSEERIMINE|VERIFICATION):\s*(.*)",
                text,
                re.IGNORECASE,
            )
            status = match.group(2).strip() if match else "STATUS NOT FOUND"
            if "PASS" in status.upper():
                _ok(f"chain of custody: {status}")
            else:
                _bad(f"chain of custody status: {status}")
                failures += 1
        else:
            _warn("CHAIN_OF_CUSTODY_VERIFICATION.txt missing")

        # 5) SHA-256 sidecar files (PDF reports, carved manifests, ...).
        sidecars, skipped_sidecars = _verify_sha256_sidecars(run_dir)
        for ok, detail in sidecars:
            if ok:
                _ok(f"sha256 sidecar verified: {detail}")
            else:
                _bad(f"sha256 sidecar verification failed: {detail}")
                failures += 1
        for rel in skipped_sidecars:
            _info(f"sha256 sidecar skipped (not sha256sum -c format): {rel}")

        # 6) RFC 3161 time-stamp tokens.
        tsr_tokens = sorted(run_dir.rglob("*.tsr"))
        if not tsr_tokens:
            _info("No RFC 3161 .tsr timestamp present (--tsa-url not used).")
        for tsr in tsr_tokens:
            ok, detail = _verify_rfc3161(tsr)
            rel = tsr.relative_to(run_dir).as_posix()
            if ok:
                _ok(f"RFC 3161 timestamp: {rel} ({detail})")
            else:
                _bad(f"RFC 3161 timestamp: {rel} ({detail})")
                failures += 1

    _rule()
    if failures:
        _bad(f"{failures} verification problem(s) detected — do not rely on this run.")
        return 1
    _ok("All integrity checks passed — run directory is verifiably intact.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
