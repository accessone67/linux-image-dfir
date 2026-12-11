#!/usr/bin/env python3
# ==============================================================================
# modules/core/dfir_core.py — DFIR Toolkit v1.0 common core library.
#
# Purpose:
#   Centralise the shared, evidence-safe primitives used by every Python DFIR
#   module: safe path resolution (never escape the evidence root), streaming
#   hashes with 1 MiB chunk reads (no read_bytes() OOM risk), RFC 4180 CSV,
#   IOC defanging / redaction, logging with secret masking, and a SQLite
#   ArtifactStore base connection.
#
# Standards: ISO/IEC 27037:2012, ISO/IEC 27042:2015, NIST SP 800-86.
#
# Version: 1.0.0
# Author: Tambet Paide
# Changelog:
#   6.0.0 (2026-12-04) — Initial v6.0 core: safe_resolve_under_root(),
#                        stream_hash(), setup_logging(), RFC 4180 CSV writer,
#                        defang_ioc(), redact_text(), ArtifactStore.
# ==============================================================================

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import logging
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, TextIO, Tuple

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

_LOGGER_NAME = "dfir_core"

# Environment-variable names that may hold API keys / secrets and must be
# masked in log output. Never hard-code values here; read via os.getenv().
SECRET_ENV_VARS = (
    "VT_API_KEY",
    "OTX_API_KEY",
    "MISP_API_KEY",
    "GITHUB_TOKEN",
    "SECRET_KEY",
)

# Regex matching common secret-like values (API keys, tokens, passwords).
_SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|pwd|apikey|private[_-]?key)"
    r"\s*[:=]\s*[^\s]{6,}"
)

_MASK = "***REDACTED***"


def setup_logging(
    log_file: Optional[str | Path] = None,
    level: int = logging.INFO,
) -> logging.Logger:
    """Configure the DFIR logging subsystem.

    Secrets (API keys, tokens, passwords) are masked in every log message.
    If ``log_file`` is given, messages are appended to it in addition to
    stderr (no ANSI colours in the file).

    Args:
        log_file: Optional path to a log file. Parent directory is created.
        level: Logging level (default INFO).

    Returns:
        Configured :class:`logging.Logger`.
    """
    logger = logging.getLogger(_LOGGER_NAME)
    logger.setLevel(level)
    logger.propagate = False

    # Clear any handlers left over from imports / re-runs.
    logger.handlers.clear()

    fmt = logging.Formatter(
        "%(asctime)s UTC [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    sh.addFilter(_SecretFilter())
    logger.addHandler(sh)

    if log_file is not None:
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(fmt)
        fh.addFilter(_SecretFilter())
        logger.addHandler(fh)

    return logger


class _SecretFilter(logging.Filter):
    """Mask secret-looking substrings in log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            msg = str(record.msg)
        record.msg = redact_text(msg)
        record.args = None
        return True


def get_secret(env_var: str) -> Optional[str]:
    """Read a secret from the environment, returning None when unset.

    This is the only supported way to obtain API keys / tokens. Values are
    never read from config files in plain text.

    Args:
        env_var: Environment variable name (e.g. ``VT_API_KEY``).

    Returns:
        The secret value, or ``None`` if not set.
    """
    return os.getenv(env_var)


# ---------------------------------------------------------------------------
# Safe path resolution
# ---------------------------------------------------------------------------


def safe_resolve_under_root(root: str | Path, path: str | Path) -> Path:
    """Resolve ``path`` strictly under ``root`` and reject host escapes.

    This prevents path-traversal attacks (``..`` components) and absolute
    paths that would read the analyst's host instead of the evidence image.

    Args:
        root: Evidence root directory (mount point).
        path: Candidate path inside the evidence.

    Returns:
        Resolved :class:`pathlib.Path` strictly inside ``root``.

    Raises:
        ValueError: If the resolved path escapes ``root``.
    """
    root_p = Path(root).resolve(strict=False)
    target = (root_p / path).resolve(strict=False)

    # ``resolve()`` normalises ``..`` and symlinks; verify containment.
    try:
        target.relative_to(root_p)
    except ValueError as exc:
        raise ValueError(
            f"Path escapes evidence root: {path} -> {target} (root={root_p})"
        ) from exc

    return target


def resolve_in_root(root: str | Path, path: str | Path) -> Optional[Path]:
    """Resolve ``path`` strictly inside the evidence root, never the host.

    Symlinks are followed manually (max 16 hops): an absolute symlink target
    such as ``/usr/share/ca-certificates/...`` is REBASED inside ``root``
    instead of being read from the analyst's machine. Any path that escapes
    ``root`` returns ``None``.

    Args:
        root: Evidence root directory (mount point).
        path: Candidate path (absolute, or relative to ``root``).

    Returns:
        A resolved :class:`pathlib.Path` inside ``root``, or ``None`` when the
        path is missing, loops, or escapes the evidence root.
    """
    root_p = Path(root).resolve(strict=False)
    p = Path(path)

    # Resolve the input against root_p without ever calling Path.resolve() on
    # untrusted evidence symlinks (which could follow them onto the host).
    if p.is_absolute():
        try:
            p_rel = p.relative_to(root_p)
        except ValueError:
            # Fall back to the unresolved root so symlinked mountpoints /
            # tempdirs (where ``resolve()`` changed the prefix) still resolve.
            try:
                p_rel = p.relative_to(Path(root))
            except ValueError:
                return None  # absolute path outside the evidence root
    else:
        p_rel = p

    queue = list(p_rel.parts)
    parts: List[str] = []
    hops = 0

    while queue:
        comp = queue.pop(0)
        if comp in ("", "."):
            continue
        if comp == "..":
            if not parts:
                return None  # host escape rejected
            parts.pop()
            continue

        parts.append(comp)
        cand = root_p.joinpath(*parts) if parts else root_p
        if not cand.is_symlink():
            continue

        hops += 1
        if hops > 16:
            return None  # symlink loop / too many hops
        try:
            target = os.readlink(str(cand))
        except OSError:
            return None

        if os.path.isabs(target):
            # Rebase an absolute link target back inside the evidence root.
            parts = []
            prepend = Path(target.lstrip("/")).parts
        else:
            # Relative target: drop the symlink name, prepend target components.
            parts.pop()
            prepend = Path(target).parts
        queue = list(prepend) + queue

    return root_p.joinpath(*parts)


def iter_evidence_files(
    root: str | Path,
    base: str | Path,
    max_depth: Optional[int] = None,
) -> Iterable[Path]:
    """Yield regular, non-symlink files under ``base``, never leaving ``root``.

    This is a symlink-safe evidence walker: it refuses a symlinked ``base``,
    prunes symlinked subdirectories before descending, and (optionally) limits
    recursion depth. It is intended to prevent escapes such as a Wine ``z: ->
    /`` link or a nested symlink that would otherwise point the walker at the
    analyst's host filesystem.

    Args:
        root: Evidence root directory.
        base: Directory to walk (must be under ``root``, not a symlink).
        max_depth: Maximum depth to descend below ``base`` (``0`` yields only
            files directly inside ``base``; ``None`` means unlimited).

    Yields:
        Regular files (never symlinks) inside ``base``.
    """
    root_p = Path(root)
    base_p = Path(base)

    # ``base`` must be a real directory located inside the evidence root and
    # must not itself be a symlink (which could already point outside root).
    if base_p.is_symlink():
        return
    try:
        base_p.resolve(strict=False).relative_to(root_p.resolve(strict=False))
    except ValueError:
        return

    base_depth = len(base_p.parts)
    for dirpath, dirnames, filenames in os.walk(base_p, topdown=True, followlinks=False):
        depth = len(Path(dirpath).parts) - base_depth
        # Prune symlinked subdirectories before os.walk can record them; never
        # follow a link (Wine z: -> / or nested host escape).
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        if max_depth is not None and depth >= max_depth:
            dirnames[:] = []
        for name in filenames:
            entry = Path(dirpath) / name
            if entry.is_file() and not entry.is_symlink():
                yield entry


def safe_read_text(
    root: str | Path,
    path: str | Path,
    max_bytes: int = 8 * 1024 * 1024,
) -> str:
    """Read a text file that is guaranteed to live inside the evidence root.

    Absolute symlinks are rebased inside ``root`` (see :func:`resolve_in_root`).
    Returns ``""`` for missing files, symlink loops, host escapes and oversized
    files — it never raises and never touches the analyst's host.
    """
    target = resolve_in_root(root, path)
    if target is None:
        return ""
    try:
        if not target.is_file() or target.stat().st_size > max_bytes:
            return ""
        return target.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# Streaming hashes (1 MiB chunks — never read_bytes() on large evidence)
# ---------------------------------------------------------------------------

CHUNK_SIZE = 1024 * 1024  # 1 MiB


def stream_hash(
    path: str | Path,
    algo: str = "sha256",
    chunk_size: int = CHUNK_SIZE,
) -> str:
    """Compute a hash of a file using streaming 1 MiB reads.

    Args:
        path: File to hash (inside the evidence root).
        algo: Hash algorithm (md5, sha256, sha512, ...).
        chunk_size: Read chunk size in bytes (default 1 MiB).

    Returns:
        Hex digest string.

    Raises:
        FileNotFoundError: If the file does not exist.
        ValueError: If ``algo`` is unsupported by hashlib.
    """
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Not a regular file: {p}")

    try:
        h = hashlib.new(algo)
    except ValueError as exc:
        raise ValueError(f"Unsupported hash algorithm: {algo}") from exc

    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            h.update(chunk)

    return h.hexdigest()


# ---------------------------------------------------------------------------
# RFC 4180 CSV writer
# ---------------------------------------------------------------------------


def write_csv_rows(
    writer: TextIO,
    fieldnames: List[str],
    rows: Iterable[Dict[str, Any]],
) -> None:
    """Write RFC 4180-compliant CSV rows (quoting handles embedded commas).

    Args:
        writer: Open text file object (opened with newline="").
        fieldnames: Column names.
        rows: Iterable of dicts mapping fieldname -> value.
    """
    dw = csv.DictWriter(
        writer,
        fieldnames=fieldnames,
        quoting=csv.QUOTE_MINIMAL,
        lineterminator="\n",
    )
    dw.writeheader()
    for row in rows:
        dw.writerow(row)


# ---------------------------------------------------------------------------
# IOC defanging and redaction
# ---------------------------------------------------------------------------


def defang_ioc(ioc: str) -> str:
    """Defang an indicator of compromise for safe display.

    ``http://`` / ``https://`` -> ``hxxp://`` / ``hxxps://``,
    ``.`` -> ``[.]`` in domain/IP contexts, ``[.]`` kept intact.

    Args:
        ioc: Raw indicator string.

    Returns:
        Defanged string safe for HTML / report embedding.
    """
    out = ioc
    out = out.replace("https://", "hxxps://")
    out = out.replace("http://", "hxxp://")
    # Only defang dots that are not already inside [.]
    out = re.sub(r"(?<!\[)\.(?!\])", "[.]", out)
    return html.escape(out, quote=True)


def redact_text(text: str, patterns: Optional[List[str]] = None) -> str:
    """Mask secret-looking values in arbitrary text.

    Args:
        text: Input text (may contain API keys, tokens, passwords).
        patterns: Additional regex patterns to mask (optional).

    Returns:
        Text with secrets replaced by ``***REDACTED***``.
    """
    out = _SECRET_RE.sub(r"\1=***REDACTED***", text)
    for pat in patterns or []:
        out = re.sub(pat, "***REDACTED***", out)
    return out


# ---------------------------------------------------------------------------
# SQLite ArtifactStore
# ---------------------------------------------------------------------------


class ArtifactStore:
    """SQLite-backed artifact store for unified DFIR findings.

    Every module writes records with the same schema so the final report and
    verification tooling can query a single source of truth.

    Schema (``artifacts`` table):
        finding_id      TEXT PRIMARY KEY  (e.g. F-001)
        module_id       TEXT              (e.g. 13_yara_clamav)
        artifact_type   TEXT              (e.g. yara_hit, clamav_hit, apt)
        evidence_path   TEXT              (path relative to evidence root)
        timestamp_utc   TEXT              (ISO-8601)
        sha256          TEXT
        dpkg_verified   INTEGER           (0/1)
        severity        TEXT              (HIGH/MEDIUM/LOW)
        confidence      REAL              (0.0–1.0)
        mitre_id        TEXT
        mitre_tactic    TEXT
        rule_source     TEXT
        human_summary   TEXT
        raw_ref         TEXT
        disposition     TEXT              (CONFIRMED / NEEDS_FOLLOWUP / ...)
        analyst_note    TEXT
    """

    SCHEMA_VERSION = "1.0.0"
    TOOLKIT_VERSION = "1.0.0"

    def __init__(self, db_path: str | Path) -> None:
        """Open (creating if necessary) the artifact SQLite database.

        Args:
            db_path: Path to ``case_artifacts.sqlite``.
        """
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.execute("PRAGMA journal_mode=WAL")
        self._create_schema()

    def _create_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS artifacts (
                finding_id      TEXT PRIMARY KEY,
                module_id       TEXT NOT NULL,
                artifact_type   TEXT NOT NULL,
                evidence_path   TEXT NOT NULL,
                timestamp_utc   TEXT NOT NULL,
                sha256          TEXT,
                dpkg_verified   INTEGER DEFAULT 0,
                severity        TEXT NOT NULL,
                confidence      REAL NOT NULL DEFAULT 0.5,
                mitre_id        TEXT,
                mitre_tactic    TEXT,
                rule_source     TEXT,
                human_summary   TEXT,
                raw_ref         TEXT,
                disposition     TEXT DEFAULT 'NEEDS_FOLLOWUP',
                analyst_note    TEXT
            );
            CREATE TABLE IF NOT EXISTS meta (
                key             TEXT PRIMARY KEY,
                value           TEXT NOT NULL
            );
            """
        )
        self.conn.commit()
        self._set_meta("schema_version", self.SCHEMA_VERSION)
        self._set_meta("toolkit_version", self.TOOLKIT_VERSION)
        self._set_meta("created_utc", datetime.now(timezone.utc).isoformat())

    def _set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            (key, value),
        )
        self.conn.commit()

    def insert_artifact(
        self,
        finding_id: str,
        module_id: str,
        artifact_type: str,
        evidence_path: str,
        timestamp_utc: str,
        sha256: Optional[str] = None,
        dpkg_verified: bool = False,
        severity: str = "LOW",
        confidence: float = 0.5,
        mitre_id: Optional[str] = None,
        mitre_tactic: Optional[str] = None,
        rule_source: Optional[str] = None,
        human_summary: Optional[str] = None,
        raw_ref: Optional[str] = None,
        disposition: str = "NEEDS_FOLLOWUP",
        analyst_note: Optional[str] = None,
    ) -> None:
        """Insert a single artifact finding record.

        Args:
            finding_id: Unique id (e.g. F-001).
            module_id: Module that produced the finding.
            artifact_type: Type of artifact (yara_hit, clamav_hit, ...).
            evidence_path: Path relative to evidence root.
            timestamp_utc: ISO-8601 UTC timestamp.
            sha256: Optional SHA-256 of the artifact.
            dpkg_verified: Whether dpkg MD5 verification passed.
            severity: HIGH / MEDIUM / LOW.
            confidence: 0.0–1.0 analyst/tool confidence.
            mitre_id: MITRE ATT&CK technique id.
            mitre_tactic: MITRE ATT&CK tactic.
            rule_source: Source rule / signature name.
            human_summary: Plain-language summary.
            raw_ref: Reference to raw output file.
            disposition: Analyst disposition.
            analyst_note: Free-text analyst note.
        """
        self.conn.execute(
            """
            INSERT OR REPLACE INTO artifacts (
                finding_id, module_id, artifact_type, evidence_path,
                timestamp_utc, sha256, dpkg_verified, severity, confidence,
                mitre_id, mitre_tactic, rule_source, human_summary, raw_ref,
                disposition, analyst_note
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                finding_id,
                module_id,
                artifact_type,
                evidence_path,
                timestamp_utc,
                sha256,
                1 if dpkg_verified else 0,
                severity,
                confidence,
                mitre_id,
                mitre_tactic,
                rule_source,
                human_summary,
                raw_ref,
                disposition,
                analyst_note,
            ),
        )
        self.conn.commit()

    def close(self) -> None:
        """Checkpoint the WAL into the main DB, then close the connection.

        TRUNCATE folds ``-wal``/``-shm`` sidecars back into ``case_artifacts.sqlite``
        so the file is self-contained and is never mutated again by a later
        packaging step AFTER ``evidence_manifest.sha512`` was hashed.
        """
        try:
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> "ArtifactStore":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Small CLI helper (used by modules that need a --audit-dir / --root pair)
# ---------------------------------------------------------------------------


def build_base_parser(description: str) -> argparse.ArgumentParser:
    """Build a base argument parser with common DFIR options.

    Args:
        description: Parser description string.

    Returns:
        Configured :class:`argparse.ArgumentParser`.
    """
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--root",
        required=True,
        help="Evidence root directory (mount point).",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Output directory for this module's results.",
    )
    parser.add_argument(
        "--log",
        default=None,
        help="Optional log file path.",
    )
    return parser


if __name__ == "__main__":  # pragma: no cover
    logging.basicConfig(level=logging.INFO)
    log = logging.getLogger(_LOGGER_NAME)
    log.info("dfir_core v1.0.0 — core library (no standalone behaviour).")
