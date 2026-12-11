#!/usr/bin/env python3
# ==============================================================================
# modules/build_delivery_bundle.py — DFIR Toolkit v1.0 delivery ZIP builder.
#
# Builds two tiered delivery archives at the end of run_full_forensics.sh:
#   1. <case>_<ts>_report_bundle.zip          — management / legal / court bundle
#   2. <case>_<ts>_cert_forensic_package.zip  — CERT/SOC full technical handoff
#
# Every archive gets a sha256sum(1)-compatible ".sha256" sidecar so
# --verify-run verifies it like any other run artifact.
#
# Author: Tambet Paide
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
import hashlib
import json
import sqlite3
import zipfile
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

CHUNK = 1024 * 1024  # 1 MiB streaming reads
MAX_REPORT_FILE = 25 * 1024 * 1024  # 25 MB per-file cap for the report bundle

# Files/dirs that must NEVER go into a management/court bundle.
REPORT_EXCLUDED_NAMES = {
    "artifact_triage_vault.zip",
}
REPORT_EXCLUDED_DIRS = {
    "22_carved_files",
}
REPORT_EXCLUDED_FILES = {
    "14_timelines/timeline.plaso",
    "14_timelines/timeline.csv",
    "14_timelines/mactime_timeline.csv",
    "14_timelines/tsk_bodyfile_combined.txt",
}


def stream_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _rel(run_dir: Path, p: Path) -> str:
    return p.relative_to(run_dir).as_posix()


def _load_manifest(run_dir: Path) -> Dict[str, str]:
    """Parse `run_dir/evidence_manifest.sha512` into {relpath: sha512}."""
    out: Dict[str, str] = {}
    m = run_dir / "evidence_manifest.sha512"
    if not m.is_file():
        return out
    for line in m.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.split()
        if len(parts) >= 2 and all(c in "0123456789abcdefABCDEF" for c in parts[0]) and len(parts[0]) == 128:
            rel = " ".join(parts[1:]).lstrip("./")
            out[rel] = parts[0].lower()
    return out


def _is_delivery_archive(rel: str) -> bool:
    return ("_report_bundle.zip" in rel) or ("_cert_forensic_package.zip" in rel)


def _is_sqlite_sidecar(rel: str) -> bool:
    return rel.endswith("-wal") or rel.endswith("-shm")


def _checkpoint_sqlite(path: Path) -> None:
    """TRUNCATE the WAL into the main SQLite file so it is self-contained."""
    try:
        if not path.is_file():
            return
        if not (Path(str(path) + "-wal")).exists():
            return
        conn = sqlite3.connect(str(path))
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.commit()
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        pass


def _add_file(zf: zipfile.ZipFile, src: Path, arcname: str, stored: bool = False) -> None:
    zf.write(
        src,
        arcname,
        compress_type=zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED,
    )


def _build_manifest_text(included_count: int, total_size: int,
                         excluded: List[Tuple[str, int, str]]) -> str:
    lines = [
        "BUNDLE MANIFEST",
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        f"Included files: {included_count}",
        f"Included size (bytes): {total_size}",
        "",
        "Excluded artifacts (chain-of-custody SHA-512 from evidence_manifest.sha512):",
    ]
    for rel, size, sha in excluded:
        lines.append(f"{sha or 'NO-HASH-IN-MANIFEST'}  {size}  {rel}")
    return "\n".join(lines) + "\n"


def build_report_bundle(run_dir: Path, case_id: str, start_safe: str,
                        max_file_mb: int = 25) -> Path:
    """Build the shareable management/legal/court report bundle."""
    from modules.core.layout import CaseLayout
    L = CaseLayout(run_dir)
    (run_dir / "delivery").mkdir(parents=True, exist_ok=True)
    out = run_dir / "delivery" / f"{case_id}_{start_safe}_report_bundle.zip"
    manifest = _load_manifest(run_dir)
    max_bytes = int(max_file_mb) * 1024 * 1024
    included_count = 0
    total_size = 0
    excluded: List[Tuple[str, int, str]] = []

    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        for p in sorted(run_dir.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            rel = _rel(run_dir, p)
            parts = Path(rel).parts
            name = p.name
            # Our own delivery outputs are never packaged back into the bundle,
            # but .tsr / .asice evidence anchors ARE included.
            if parts and parts[0] == "delivery":
                if name.endswith(".zip") or name.endswith(".zip.sha256") or name == "bundle_build.log":
                    continue
            if _is_delivery_archive(rel) or _is_sqlite_sidecar(rel):
                continue
            st = p.stat()

            # v6.1 structural exclusions: raw telemetry and quarantined artifacts
            # never belong in a court-facing bundle (their legacy equivalents are
            # excluded below via the legacy-specific rules).
            if not L.is_legacy and parts and parts[0] in ("raw", "quarantine"):
                excluded.append((rel, st.st_size, manifest.get(rel, "")))
                continue

            # Sensitive / heavy exclusions for the court-facing bundle.
            if name in REPORT_EXCLUDED_NAMES:
                excluded.append((rel, st.st_size, manifest.get(rel, "")))
                continue
            if any(part in REPORT_EXCLUDED_DIRS for part in parts):
                excluded.append((rel, st.st_size, manifest.get(rel, "")))
                continue
            rel_no_audit = "/".join(parts[1:]) if parts and parts[0].startswith("forensic_audit") else rel
            if rel_no_audit in REPORT_EXCLUDED_FILES or rel in REPORT_EXCLUDED_FILES:
                excluded.append((rel, st.st_size, manifest.get(rel, "")))
                continue
            if "12_volatile_remainders" in parts and name.startswith("swap_strings_"):
                excluded.append((rel, st.st_size, manifest.get(rel, "")))
                continue
            if st.st_size > max_bytes:
                excluded.append((rel, st.st_size, manifest.get(rel, "")))
                continue

            _add_file(zf, p, rel)
            included_count += 1
            total_size += st.st_size

        zf.writestr("BUNDLE_MANIFEST.txt",
                    _build_manifest_text(included_count, total_size, excluded))
    return out


def build_cert_package(run_dir: Path, case_id: str, start_safe: str) -> Path:
    """Build the full CERT/SOC technical handoff package."""
    from modules.core.layout import CaseLayout
    L = CaseLayout(run_dir)
    (run_dir / "delivery").mkdir(parents=True, exist_ok=True)
    out = run_dir / "delivery" / f"{case_id}_{start_safe}_cert_forensic_package.zip"
    # Make the artifact DB self-contained before archiving it.
    for db in run_dir.rglob("case_artifacts.sqlite"):
        _checkpoint_sqlite(db)

    apt_rel = L.rel_to_run(L.artifact_dir("apt_indicators"))
    sbom_rel = L.rel_to_run(L.artifact_dir("binaries_elf"))
    nav_rel = L.rel_to_run(L.reports_files["navigator_layer"])
    db_rel = L.rel_to_run(L.reports_files["artifacts_db"])
    timelines_rel = L.rel_to_run(L.raw_subdir("timelines"))
    vault_rel = L.rel_to_run(L.vault_zip)

    readme_lines = [
        "CERT / FORENSIC EXPERT HANDOFF",
        "=============================",
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}",
        "",
        "Quick verification:",
        "  ./run_full_forensics.sh --verify-run <extracted_dir>",
        "",
        "CERT/SOC entry points:",
        f"  {apt_rel}/iocs.json          STIX 2.0 indicators",
        f"  {apt_rel}/misp_event.json    MISP event",
        f"  {apt_rel}/sigma_rules/       Sigma v2 + retro-hunt rules",
        f"  {nav_rel}",
        f"  {sbom_rel}/sbom.cyclonedx.json      CycloneDX SBOM",
        f"  {timelines_rel}/                        Plaso super-timeline + CSV",
        f"  {db_rel}                unified artifact database",
        "",
        "Malware handling notice:",
        f"  {vault_rel} holds quarantined",
        "  suspicious binaries encrypted with the password: infected",
        "",
    ]
    # Fill case metadata when present.
    cm = L.integrity_files["case_metadata"]
    if cm.is_file():
        try:
            d = json.loads(cm.read_text(encoding="utf-8", errors="ignore"))
            readme_lines.extend([
                f"Case ID:      {d.get('case_id', '?')}",
                f"Evidence ID:  {d.get('evidence_id', '?')}",
                f"Examiner:     {d.get('examiner', '?')}",
                f"Image type:   {d.get('image_type', '?')}",
                "",
            ])
        except (json.JSONDecodeError, OSError):
            pass
    readme = "\n".join(readme_lines) + "\n"

    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        for p in sorted(run_dir.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            rel = _rel(run_dir, p)
            parts = Path(rel).parts
            # Exclude only our own delivery outputs; keep .tsr / .asice anchors.
            if parts and parts[0] == "delivery":
                if p.name.endswith(".zip") or p.name.endswith(".zip.sha256") or p.name == "bundle_build.log":
                    continue
            if _is_delivery_archive(rel) or _is_sqlite_sidecar(rel):
                continue
            # Quarantined vault is already zip-encrypted; store it, don't recompress.
            stored = p.name == "artifact_triage_vault.zip"
            _add_file(zf, p, rel, stored=stored)
        zf.writestr("CERT_HANDOFF_README.txt", readme)
    return out


def _human(size: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{size} B"
        size /= 1024
    return f"{size} B"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Build DFIR delivery ZIP bundles.")
    ap.add_argument("--run-dir", required=True, type=Path)
    ap.add_argument("--case-id", required=True)
    ap.add_argument("--start-safe", required=True)
    ap.add_argument("--max-file-mb", type=int, default=25)
    ap.add_argument("--no-cert-bundle", action="store_true")
    ap.add_argument("--no-bundle", action="store_true")
    args = ap.parse_args(argv)

    paths: List[Path] = []
    if not args.no_bundle:
        rp = build_report_bundle(args.run_dir, args.case_id, args.start_safe, args.max_file_mb)
        paths.append(rp)
    if not args.no_bundle and not args.no_cert_bundle:
        cp = build_cert_package(args.run_dir, args.case_id, args.start_safe)
        paths.append(cp)

    for p in paths:
        side = p.parent / (p.name + ".sha256")
        side.write_text(f"{stream_sha256(p)}  {p.name}\n", encoding="utf-8")
        print(f"{p} ({_human(p.stat().st_size)})")
        print(f"{side}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
