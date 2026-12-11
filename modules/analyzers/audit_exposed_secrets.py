#!/usr/bin/env python3
# ==============================================================================
# modules/audit_exposed_secrets.py — DFIR Toolkit v1.0 secrets hygiene audit.
#
# Purpose:
#   Detect plaintext credentials / tokens (AWS, GitHub, Docker, Kubernetes,
#   git-credentials, netrc, .env, shell history) on the evidence and report
#   them ONLY in masked form ("ghp_****xxxx") so the victim knows WHICH keys to
#   revoke without ever exposing the secret value in the report.
#
# Changelog:
#   6.0.0 (2026-12-04) — initial implementation.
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
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from modules.core.dfir_core import iter_evidence_files, safe_read_text

# (name, regex with ONE capture group = the secret value)
SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("aws_secret_key", re.compile(r"\baws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{20,})")),
    ("github_token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,})\b")),
    ("gitlab_token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b")),
    ("slack_token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{20,})\b")),
    ("generic_api_key", re.compile(r"(?i)\b(api[_-]?key|apikey)\s*[:=]\s*['\"]?([A-Za-z0-9_-]{16,})")),
    ("password_assignment", re.compile(r"(?i)\b(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{6,})['\"]")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("jwt_token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})\b")),
    ("kube_token", re.compile(r"\btoken:\s*['\"]?([A-Za-z0-9._-]{20,})")),
]

TARGET_FILES = (".aws", ".kube", ".docker/config.json", ".git-credentials", ".netrc",
                ".env", ".bash_history", ".zsh_history", ".config", "credentials")


def _mask(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "****"
    return value[:4] + "****" + value[-4:]


def _scan_file(path: Path, root: Path) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    lines = safe_read_text(root, path).splitlines()
    for line_no, line in enumerate(lines, 1):
        if line_no > 5000:
            break
        # Collect EVERY secret on the line first, then mask them all in the
        # context so no plaintext value ever leaks (not just the first match).
        matches: List[Tuple[str, str]] = []
        for name, rx in SECRET_PATTERNS:
            for m in rx.finditer(line):
                value = m.group(rx.groups) if rx.groups else (m.group(0)[:30] + "…")
                matches.append((name, value))
        if not matches:
            continue
        context = line
        for _name, value in matches:
            masked = _mask(value)
            context = context.replace(value, masked)
        for name, value in matches:
            hits.append({
                "type": name,
                "file": str(path.relative_to(root)),
                "line": line_no,
                "masked": _mask(value),
                "context": context.strip()[:160],
            })
    return hits


def _target_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for d in [root / "home", root / "root"]:
        if not d.is_dir() or d.is_symlink():
            continue
        for f in iter_evidence_files(root, d):
            try:
                if f.stat().st_size > 2 * 1024 * 1024:
                    continue
            except OSError:
                continue
            if ((f.parent.name == ".docker" and f.name == "config.json")
                    or any(t in f.parts[-3:] for t in TARGET_FILES)
                    or f.name in TARGET_FILES):
                files.append(f)
    return files


def run(root: Path) -> Dict[str, Any]:
    hits: List[Dict[str, Any]] = []
    for f in _target_files(root):
        hits.extend(_scan_file(f, root))
    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": "1.0.0",
        "toolkit_version": "1.0.0",
        "exposed_secrets_count": len(hits),
        "secrets_masked": True,
        "findings": hits,
    }


def _write(out: Path, data: Dict[str, Any]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "exposed_secrets.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["EXPOSED SECRETS HYGIENE AUDIT (masked)",
             f"Generated (UTC): {data['generated_utc']}",
             f"Count: {data['exposed_secrets_count']}", ""]
    for h in data["findings"]:
        lines.append(f"[{h['type']}] {h['file']}:{h['line']}  masked={h['masked']}")
        lines.append(f"    context: {h['context']}")
    (out / "exposed_secrets.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.root.is_dir():
        print("[ERROR] Evidence root not found", file=sys.stderr)
        return 2
    data = run(args.root)
    _write(args.out, data)
    print(json.dumps({"exposed_secrets_count": data["exposed_secrets_count"]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
