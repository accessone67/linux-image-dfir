#!/usr/bin/env python3
# ==============================================================================
# modules/core/pdf_report.py — DFIR Toolkit v1.0 shared PDF helper.
#
# Purpose:
#   Standardised court-ready PDF generation: fixed filename scheme, WeasyPrint
#   rendering with a per-page "Uniqueness: <hex>" footer, html.escape() of every
#   value, and a SHA-256 sidecar for integrity.
#
# Filename: <kind>-<YYYY.MM.DD>-<domain>-<topic>_<Examiner_Slug>.pdf
#
# Changelog:
#   6.0.0 (2026-12-04) — initial implementation.
# ==============================================================================

from __future__ import annotations

import hashlib
import html
import re
import secrets
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


def slugify(value: str) -> str:
    """ASCII slug: strip accents, keep [A-Za-z0-9._-], collapse separators."""
    value = unicodedata.normalize("NFKD", value or "")
    value = "".join(c for c in value if not unicodedata.combining(c))
    out = []
    for c in value:
        if c.isalnum() or c in "._-":
            out.append(c)
        elif c.isspace():
            out.append("_")
    return "".join(out).strip("_") or "examiner"


def pdf_filename(kind: str, domain: str, topic: str, examiner: str, date_utc: Optional[datetime] = None) -> str:
    d = (date_utc or datetime.now(timezone.utc)).strftime("%Y.%m.%d")
    return f"{slugify(kind)}-{d}-{slugify(domain)}-{slugify(topic)}_{slugify(examiner)}.pdf"


def esc(value: object) -> str:
    return html.escape(str(value or ""))


def uniqueness() -> str:
    return secrets.token_hex(8)  # 16 hex characters


def _html_document(
    title: str,
    body: str,
    uniq: str,
    author: Optional[str] = None,
    generator: Optional[str] = None,
    description: Optional[str] = None,
    keywords: Optional[str] = None,
) -> str:
    meta = "".join(
        [
            f'<meta name="{k}" content="{esc(v)}">'
            for k, v in (
                ("author", author),
                ("generator", generator),
                ("description", description),
                ("keywords", keywords),
            )
            if v
        ]
    )
    # Pre-escape the title for CSS content so the f-string expression below
    # stays free of backslashes (Python 3.11 forbids them inside f-string {}).
    css_title = title.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">{meta}<title>{esc(title)}</title>
<style>
  @page {{
    size: A4;
    margin: 2cm;
    @bottom-right {{
      content: "Uniqueness: {uniq}";
      font-size: 7pt; color: #555;
    }}
    @bottom-left {{
      content: "{css_title}";
      font-size: 7pt; color: #555;
    }}
  }}
  body {{ font-family: sans-serif; font-size: 10pt; }}
  h1 {{ font-size: 16pt; }}
  table {{ border-collapse: collapse; width: 100%; }}
  td, th {{ border: 1px solid #999; padding: 4px; text-align: left; font-size: 8pt; }}
  th {{ background: #eee; }}
</style></head>
<body>{body}</body></html>"""


def render_html_pdf(
    title: str,
    body: str,
    out_pdf: Path,
    uniq: Optional[str] = None,
    author: Optional[str] = None,
    generator: Optional[str] = None,
    description: Optional[str] = None,
    keywords: Optional[str] = None,
) -> bool:
    """Render an HTML body to PDF with WeasyPrint. Returns True on success.

    ``author``, ``generator``, ``description`` and ``keywords`` become the PDF
    document metadata (WeasyPrint reads them from the HTML ``<meta>`` tags).
    """
    uniq = uniq or uniqueness()
    doc = _html_document(
        title,
        body,
        uniq,
        author=author,
        generator=generator,
        description=description,
        keywords=keywords,
    )
    try:
        from weasyprint import HTML  # type: ignore
        HTML(string=doc).write_pdf(str(out_pdf))
        return True
    except Exception:
        # WeasyPrint missing or failed: still write the HTML source for review.
        out_pdf.with_suffix(".html").write_text(doc, encoding="utf-8")
        return False


def write_sha256_sidecar(pdf_path: Path) -> Path:
    sidecar = Path(str(pdf_path) + ".sha256")
    h = hashlib.sha256()
    try:
        with pdf_path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        digest = h.hexdigest()
    except OSError:
        digest = "0" * 64
    sidecar.write_text(f"{digest}  {pdf_path.name}\n", encoding="utf-8")
    return sidecar


def render_full_html_pdf(
    html_path: Path,
    out_pdf: Path,
    uniq: str,
    author: Optional[str] = None,
) -> bool:
    """Render an EXISTING full HTML report to PDF, injecting the uniqueness footer.

    When ``author`` is given it is injected as PDF metadata (and it wins over
    any existing author meta tag so court-ready PDFs carry the toolkit author).
    """
    try:
        from weasyprint import HTML
    except Exception:
        return False
    try:
        text = html_path.read_text(encoding="utf-8")
    except OSError:
        return False
    footer_css = (f'@page{{@bottom-right{{content:"Uniqueness: {uniq}";font-size:7pt;color:#555}}}}')
    text = text.replace("</style>", footer_css + "</style>", 1)
    if author:
        author_meta = f'<meta name="author" content="{esc(author)}">'
        if re.search(r"<meta name=['\"]author['\"][^>]*>", text):
            text = re.sub(r"<meta name=['\"]author['\"][^>]*>", author_meta, text, count=1)
        else:
            text = text.replace("<head>", "<head>" + author_meta, 1)
    try:
        HTML(string=text, base_url=str(html_path.parent)).write_pdf(str(out_pdf))
        return True
    except Exception:
        return False
