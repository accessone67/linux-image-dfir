#!/usr/bin/env python3
"""MS Teams forensic PDF report (v1.0.0) — XSS-safe, data-filled, uniqueness footer.

Changelog:
  6.0.0 (2026-12-04) — real data table from teams_chats_forensic.json,
                        html.escape() on every value, standard filename +
                        "Uniqueness: <hex>" footer + .sha256 sidecar.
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
    for m in data.get("messages", [])[:500]:
        ts = esc(m.get("originalArrivalTime"))
        sender = esc(m.get("sender"))
        channel = esc(m.get("channel"))
        content = esc(m.get("content"))
        rows.append(f"<tr><td>{ts}</td><td>{sender}</td><td>{channel}</td><td>{content}</td></tr>")
    table = ("<table><tr><th>originalArrivalTime</th><th>sender</th><th>channel</th><th>content</th></tr>"
             + "".join(rows) + "</table>" if rows else "<p>No messages recovered.</p>")
    return f"""<h1>MS Teams — forensic extraction</h1>
<p>Generated (UTC): {esc(data.get('generated_utc'))}</p>
<p>Message count: {esc(data.get('count', 0))} | engine: {esc(data.get('leveldb_engine'))} |
Snappy: {esc(data.get('snappy_available'))}</p>
{table}"""


def run(out: Path, data: Dict[str, Any], domain: str, examiner: str) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    uniq = uniqueness()
    body = build_body(data)
    pdf = out / pdf_filename("ms-teams-chats", domain, "ms-teams-chats", examiner)
    if render_html_pdf("MS Teams forensic report", body, pdf, uniq, author="Tambet Paide"):
        write_sha256_sidecar(pdf)
    return pdf


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", required=True, type=Path, help="teams_chats_forensic.json")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--domain", default="dfir")
    ap.add_argument("--examiner", default="Unknown")
    args = ap.parse_args(argv)
    try:
        data = json.loads(args.json.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        print("[ERROR] unreadable teams JSON", file=sys.stderr)
        return 2
    pdf = run(args.out, data, args.domain, args.examiner)
    print(json.dumps({"pdf": str(pdf)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
