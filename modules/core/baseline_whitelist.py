#!/usr/bin/env python3
# ==============================================================================
# modules/baseline_whitelist.py — DFIR Toolkit v1.0 baseline whitelist.
#
# Purpose:
#   Provide the "known-good" baseline that removes false positives from the
#   deep engine: Debian/Ubuntu dpkg MD5 checksums (with usr-merge alias
#   handling) plus an optional local NSRL hash set. Files that match an
#   official, cryptographically verifiable distribution checksum are marked
#   KNOWN_DISTRO_FILE (score 0).
#
# Standards: NIST SP 800-86 (known-file filtering), ISO/IEC 27037:2012.
#
# Changelog:
#   6.0.0 (2026-12-04) — initial baseline whitelist: leading-slash + usr-merge
#                        normalization, streaming md5/sha256 verification,
#                        optional NSRL hash set, KNOWN_DISTRO_FILE verdict.
# ==============================================================================

from __future__ import annotations

import argparse
import csv
import hashlib
import logging
import sys
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

log = logging.getLogger("baseline_whitelist")

# Debian usr-merge: /bin, /sbin, /lib and /lib64 are symlinks / aliases of the
# /usr counterparts. Normalize every path to the /usr form so a package that
# ships "/usr/bin/foo" still matches an on-disk "/bin/foo".
USRMERGE_ALIASES: Tuple[Tuple[str, str], ...] = (
    ("/bin", "/usr/bin"),
    ("/sbin", "/usr/sbin"),
    ("/lib", "/usr/lib"),
    ("/lib64", "/usr/lib64"),
)

CHUNK = 1024 * 1024  # 1 MiB streaming reads (never read_bytes() on evidence)


def normalize_path(path: str) -> str:
    """Normalize a filesystem path: strip the leading slash and resolve the
    Debian usr-merge aliases so ``/bin/foo`` and ``/usr/bin/foo`` are equal."""
    s = str(path).lstrip("/")
    for alias, real in USRMERGE_ALIASES:
        if s == alias.lstrip("/") or s.startswith(alias.lstrip("/") + "/"):
            s = real.lstrip("/") + s[len(alias.lstrip("/")):]
            break
    return s


def stream_hash(path: Path, algo: str = "md5") -> str:
    """Streaming digest with 1 MiB chunks (OOM-safe on multi-GB evidence)."""
    h = hashlib.new(algo)
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_dpkg_md5sums(dpkg_info_dir: Path) -> Dict[str, str]:
    """Parse Debian ``/var/lib/dpkg/info/*.md5sums`` into {normalized_path: md5}.

    Lines are ``<md5>  <path>`` (paths relative to ``/``). The map is the
    authoritative, cryptographically verifiable distribution baseline.
    """
    known: Dict[str, str] = {}
    if not dpkg_info_dir.is_dir():
        return known
    for md5_file in dpkg_info_dir.glob("*.md5sums"):
        try:
            text = md5_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("\\"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            md5, pth = parts[0].strip(), parts[1].strip()
            if not md5 or not pth:
                continue
            # Skip symlink entries (dpkg md5sums marks them with a trailing "->").
            if "->" in pth:
                continue
            known[normalize_path(pth)] = md5
    return known


def load_nsrl_hashes(nsrl_dir: Path) -> Set[str]:
    """Load a local NSRL-style hash set (one lowercase md5/sha1/sha256 per line)."""
    hashes: Set[str] = set()
    if not nsrl_dir or not nsrl_dir.is_dir():
        return hashes
    for f in sorted(nsrl_dir.iterdir()):
        if not f.is_file():
            continue
        try:
            for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip().lower()
                if line and len(line) in (32, 40, 64):
                    hashes.add(line)
        except OSError:
            continue
    return hashes


class BaselineWhitelist:
    """Known-good baseline: dpkg md5 map + optional NSRL hash set."""

    def __init__(self, root: Path, dpkg_info_dir: Path, nsrl_dir: Optional[Path] = None) -> None:
        self.root = root
        self.dpkg_md5 = load_dpkg_md5sums(dpkg_info_dir)
        self.nsrl = load_nsrl_hashes(nsrl_dir) if nsrl_dir else set()
        log.info("baseline: %d dpkg md5 entries, %d NSRL hashes",
                 len(self.dpkg_md5), len(self.nsrl))

    def is_known_distro_file(self, path: Path) -> Tuple[bool, str]:
        """Return (is_known, verdict) for a file inside the evidence root.

        Verdicts: KNOWN_DISTRO_FILE (dpkg md5 match), KNOWN_NSRL (NSRL hash
        match), or NOT_IN_BASELINE.
        """
        try:
            if not path.is_file() or path.is_symlink():
                return False, "NOT_IN_BASELINE"
            try:
                rel = path.relative_to(self.root)
            except ValueError:
                rel = path
        except OSError:
            return False, "NOT_IN_BASELINE"

        norm = normalize_path(str(rel))
        if norm in self.dpkg_md5:
            try:
                if stream_hash(path, "md5") == self.dpkg_md5[norm]:
                    return True, "KNOWN_DISTRO_FILE"
            except OSError:
                pass
        if self.nsrl:
            try:
                if stream_hash(path, "sha256") in self.nsrl:
                    return True, "KNOWN_NSRL"
            except OSError:
                pass
        return False, "NOT_IN_BASELINE"


def _iter_elf_files(root: Path) -> Iterator[Path]:
    """Yield executable/ELF-looking files under the evidence root (best effort)."""
    from modules.core.dfir_core import iter_evidence_files
    for p in iter_evidence_files(root, root):
        try:
            if not p.is_file() or p.is_symlink():
                continue
            with p.open("rb") as fh:
                magic = fh.read(4)
            if magic == b"\x7fELF":
                yield p
        except OSError:
            continue


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="dpkg + usr-merge + NSRL baseline whitelist")
    ap.add_argument("--root", required=True, type=Path, help="evidence root (mounted read-only)")
    ap.add_argument("--dpkg-info", type=Path, help="path to /var/lib/dpkg/info")
    ap.add_argument("--nsrl-dir", type=Path, help="optional local NSRL hash set directory")
    ap.add_argument("--out", type=Path, help="output CSV (default: stdout)")
    args = ap.parse_args(argv)

    root = args.root.resolve() if args.root.exists() else args.root
    dpkg_info = args.dpkg_info or (root / "var/lib/dpkg/info")
    bl = BaselineWhitelist(root, dpkg_info, args.nsrl_dir)

    rows: List[Tuple[str, str, str]] = []
    for p in _iter_elf_files(root):
        is_known, verdict = bl.is_known_distro_file(p)
        rel = p.relative_to(root) if str(p).startswith(str(root)) else p
        rows.append((str(rel), "ELF", verdict))

    if args.out:
        with open(args.out, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["path", "type", "verdict"])
            for row in sorted(rows):
                writer.writerow(row)
        log.info("wrote %d rows -> %s", len(rows), args.out)
    else:
        writer = csv.writer(sys.stdout)
        writer.writerow(["path", "type", "verdict"])
        for row in sorted(rows):
            writer.writerow(row)
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    sys.exit(main())
