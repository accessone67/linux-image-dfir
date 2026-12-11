#!/usr/bin/env python3
"""Ásbrú CM forensic PDF report (v1.0.0) — XSS-safe, data-filled, uniqueness footer.

Changelog:
  6.0.0 (2026-12-04) — real connection table from asbru_sessions_forensic.json,
                        masked passwords, html.escape() on every value, standard
                        filename + "Uniqueness: <hex>" footer + .sha256 sidecar.
"""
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
from typing import Any, Dict, Optional, Sequence

from modules.core.pdf_report import esc, pdf_filename, render_html_pdf, uniqueness, write_sha256_sidecar


def build_body(data: Dict[str, Any]) -> str:
    rows = []
    for c in data.get("connections", [])[:500]:
        rows.append(f"<tr><td>{esc(c.get('name'))}</td><td>{esc(c.get('host'))}</td>"
                    f"<td>{esc(c.get('user'))}</td><td>{esc(c.get('port'))}</td>"
                    f"<td>{esc(c.get('protocol'))}</td><td>{esc(c.get('password_masked'))}</td></tr>")
    table = ("<table><tr><th>name</th><th>host</th><th>user</th><th>port</th>"
             "<th>protocol</th><th>password</th></tr>" + "".join(rows) + "</table>"
             if rows else "<p>No connections recovered.</p>")
    return f"""<h1>Ásbrú CM — forensic extraction</h1>
<p>Generated (UTC): {esc(data.get('generated_utc'))}</p>
<p>Connection count: {esc(data.get('connection_count', 0))} | passwords masked: {esc(data.get('passwords_masked'))}</p>
{table}"""


def run(out: Path, data: Dict[str, Any], domain: str, examiner: str) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    uniq = uniqueness()
    body = build_body(data)
    pdf = out / pdf_filename("asbrucm-sessions", domain, "asbrucm-sessions", examiner)
    if render_html_pdf("Asbru CM forensic report", body, pdf, uniq, author="Tambet Paide"):
        write_sha256_sidecar(pdf)
    return pdf


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True, type=Path, help="asbru_sessions_forensic.json")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--domain", default="dfir")
    ap.add_argument("--examiner", default="Unknown")
    args = ap.parse_args(argv)
    try:
        data = json.loads(args.json.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        print("[ERROR] unreadable asbru JSON", file=sys.stderr)
        return 2
    pdf = run(args.out, data, args.domain, args.examiner)
    print(json.dumps({"pdf": str(pdf)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
