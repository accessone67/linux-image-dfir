#!/usr/bin/env python3
# ==============================================================================
# modules/generate_html_report.py — DFIR Toolkit v1.0 court-ready HTML report.
#
# Author: Tambet Paide
#
# Generates the MAIN report (DFIR_REPORT.html) one level ABOVE the audit
# directory, with a formal cover page, executive/technical view toggle, an
# accurate forensic-coverage score, a 6-layer snapshot-provenance table, a
# MITRE ATT&CK tactics heatmap, four-tier finding grouping, an action plan, a
# plain-language glossary, methodology/tool-version tables and two English
# WeasyPrint PDFs (summary + full) with SHA-256 sidecars.
#
# Offline-first: MITRE ATT&CK technique metadata is read from the compact local
# file rules/intel/mitre_attack_compact.json. No network downloads are made.
#
# Usage:
#   python3 generate_html_report.py --audit-dir <forensic_audit_v4_*>
#                                  [--out <path.html>] [--examiner <name>]
#                                  [--examiner-email <email>] [--domain <slug>]
#                                  [--annotations <analyst_annotations.json>]
#                                  [--portable-bundle <bundle.zip>]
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
import csv
import hashlib
import html
import json
import re
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MITRE_COMPACT = PROJECT_ROOT / "rules" / "intel" / "mitre_attack_compact.json"
RULES_MANIFEST = PROJECT_ROOT / "rules" / "rules_manifest.json"

CSS = """
body{font-family:system-ui,sans-serif;margin:0;color:#0f172a;background:#f8fafc;line-height:1.5;font-size:14px}
.layout{display:flex;align-items:stretch;min-height:100vh}
.content{flex:1;min-width:0;overflow-x:auto}
header{background:linear-gradient(135deg,#0f172a,#1e3a5f);color:#fff;padding:28px 36px 22px}
h1{margin:0 0 6px;font-size:26px;font-weight:700}h2{font-size:17px;border-bottom:2px solid #e2e8f0;padding-bottom:6px;margin-top:32px}
h3{font-size:15px;margin-top:22px}
main{max-width:1100px;margin:0 auto;padding:24px 32px 60px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #e2e8f0;vertical-align:top}
th{background:#f1f5f9;font-size:12px;text-transform:uppercase}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:700}
.OK{background:#dcfce7;color:#16a34a}.WARN{background:#fef3c7;color:#d97706}
.FAIL{background:#fee2e2;color:#dc2626}.SKIP{background:#e2e8f0;color:#64748b}
.HIGH{background:#fee2e2;color:#dc2626}.MEDIUM{background:#ffedd5;color:#ea580c}.LOW{background:#dcfce7;color:#16a34a}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px}
.card .num{font-size:24px;font-weight:800}.card .lbl{color:#64748b;font-size:12px}
.verdict{padding:16px 20px;border-radius:10px;margin:18px 0;font-size:16px;font-weight:700}
.clean{background:#dcfce7;color:#166534;border:1px solid #86efac}
.infected{background:#fee2e2;color:#991b1b;border:1px solid #fca5a5}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}.muted{color:#64748b}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;background:rgba(255,255,255,.12);color:#e2e8f0;margin-right:6px}
.links a{color:#2563eb;text-decoration:none}.links a:hover{text-decoration:underline}
.box{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:14px 18px;margin:12px 0}
.small{font-size:12px}
.toc{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px 20px;margin:16px 0}
.toc a{color:#2563eb;text-decoration:none}
.toc .desc{color:#64748b;font-size:12px}
.toc li{margin:7px 0}
.attack{display:inline-block;background:#e2e8f0;color:#334155;border-radius:6px;padding:2px 8px;font-size:11px;font-weight:600;margin:2px}
.sig{border-top:1px solid #e2e8f0;margin-top:30px;padding-top:16px}
.cover{background:#fff;border:1px solid #e2e8f0;border-radius:12px;text-align:center;padding:70px 40px;margin:16px 0}
.cover h1{font-size:30px;color:#0f172a}
.cover .sub{color:#64748b;font-size:15px;margin-top:8px}
.sidebar{position:sticky;top:0;height:100vh;width:230px;flex-shrink:0;background:linear-gradient(180deg,#0f172a,#1e3a5f);color:#e2e8f0;padding:56px 18px 22px;overflow-y:auto}
.sidebar h3{font-size:13px;text-transform:uppercase;color:#64748b;margin:0 0 10px}
.sidebar a{display:block;color:#cbd5e1;text-decoration:none;padding:5px 0;font-size:13px}
.sidebar a:hover{color:#fff}
.with-sidebar{padding-left:0}
.chart-row{display:flex;align-items:center;margin:7px 0}
.chart-label{width:150px;font-size:12px}
.chart-bar-wrap{flex:1;background:#e2e8f0;border-radius:4px;height:18px;overflow:hidden}
.chart-bar{height:100%;border-radius:4px}
.tl-item{border-left:3px solid #2563eb;padding:8px 16px;margin:8px 0;background:#fff;border-radius:0 6px 6px 0}
.tl-item .ts{font-family:monospace;font-size:12px;color:#64748b}
.searchbox{width:100%;padding:10px 14px;border:1px solid #e2e8f0;border-radius:8px;font-size:14px;margin:12px 0}
.sev-badge{display:inline-block;padding:4px 14px;border-radius:999px;font-size:13px;font-weight:800;margin:0 4px}
.sev-HIGH{background:#fee2e2;color:#dc2626;border:1px solid #fca5a5}
.sev-MEDIUM{background:#ffedd5;color:#ea580c;border:1px solid #fdba74}
.sev-LOW{background:#dcfce7;color:#16a34a;border:1px solid #86efac}
.confirm-item{border-left:3px solid #dc2626;background:#fef2f2;padding:8px 12px;margin:6px 0;border-radius:0 6px 6px 0}
.notice{background:#fffbeb;border:1px solid #fcd34d;border-radius:10px;padding:14px 18px;margin:12px 0}
.zero-result{color:#94a3b8;font-style:italic}
.mono-log{font-family:ui-monospace,Menlo,monospace;font-size:12px;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;overflow:auto;white-space:pre-wrap}
.meaning{color:#475569;font-size:12px}
.group{border-left:4px solid #2563eb;padding:10px 16px;margin:16px 0;background:#fff;border-radius:0 8px 8px 0}
.g1{border-color:#dc2626}.g2{border-color:#ea580c}.g3{border-color:#2563eb}.g4{border-color:#94a3b8}
.fp-row{opacity:.72}
.glossary dt{font-weight:700;margin-top:10px}
.glossary dd{margin:0 0 8px 18px;color:#475569;font-size:13px}
.action{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 16px;margin:10px 0}
.action h4{margin:0 0 6px}
details.technical summary{cursor:pointer;color:#2563eb;font-weight:600}
details.technical pre{background:#0f172a;color:#e2e8f0;border:1px solid #334155;padding:10px;overflow:auto;max-height:260px;font-size:12px}
.heatmap{overflow-x:auto}
.heatmap table{min-width:760px}
.heatmap th{font-size:10px;text-align:center;vertical-align:bottom}
.heatmap td{text-align:center;font-size:11px}
.heatmap .tactic{font-weight:700;text-align:left;font-size:11px;color:#334155}
.heatmap .on{color:#fff;font-weight:800}
/* Small screens: hide the sidebar so it never overlaps content */
@media (max-width: 900px){
  .sidebar{display:none}
  body{margin-left:0}
  header{padding:18px 20px}
  main{padding:16px 20px 40px}
}
@media print {
  body{background:#fff}
  /* WeasyPrint does not fully support flexbox; the screen layout (.layout flex +
     100vh sidebar) would clip the report to a single page. Flatten it here. */
  .layout{display:block;min-height:0;height:auto}
  .content{overflow:visible;min-width:0;max-width:none}
  main{max-width:none;padding:0 8mm}
  header{background:#0f172a;-webkit-print-color-adjust:exact;print-color-adjust:exact}
  .sidebar{display:none}
  .view-toggle{display:none}
  .github-badge{display:none !important}
  body{margin-left:0}
  .cover{page-break-after:always}
  .toc{page-break-after:always}
  h2{page-break-after:avoid}
  table{page-break-inside:auto}
  a{color:#000;text-decoration:none}
  details{page-break-inside:avoid}
}
@page{margin:2cm}
/* Role-based view toggle (executive vs technical) */
.view-toggle{position:fixed;top:12px;right:12px;z-index:99;display:flex;gap:6px}
.view-toggle button{background:#fff;color:#0f172a;border:1px solid #cbd5e1;border-radius:999px;
  padding:6px 14px;font-size:12px;font-weight:700;cursor:pointer}
.view-toggle button.active{background:#0f172a;color:#fff;border-color:#0f172a}
.github-badge{position:fixed;top:12px;left:12px;z-index:100;display:inline-flex;align-items:center;gap:7px;
  background:rgba(255,255,255,.96);color:#0f172a;border:1px solid #e2e8f0;border-radius:999px;
  padding:5px 12px;font-size:12px;font-weight:600;text-decoration:none;box-shadow:0 1px 3px rgba(0,0,0,.12)}
.github-badge svg{width:16px;height:16px;fill:currentColor}
.github-badge:hover{box-shadow:0 2px 6px rgba(0,0,0,.18);border-color:#cbd5e1}
.exec-view .technical{display:none}
.exec-view .zero-result{display:none}
.exec-view .fp-row{display:none}
.exec-view .mono-log{display:none}
"""

AUTHOR = "Tambet Paide"
GENERATOR = "DFIR Toolkit v1.0.0"
REPO_URL = "https://github.com/accessone67/linux-image-dfir"
META_KEYWORDS = ("digital forensics, DFIR, incident response, Linux disk image, "
                 "MITRE ATT&CK, YARA, ClamAV, VirusTotal, evidence report, ISO/IEC 27037")
META_DESCRIPTION = ("Court-ready DFIR evidence report generated by the DFIR Toolkit: "
                    "executive verdict, risk score, MITRE ATT&CK mapping, 6-layer snapshot "
                    "provenance and prioritized remediation actions.")

# Core post-compromise tactics used by the heatmap (Reconnaissance and Resource
# Development are pre-compromise and reported separately when present).
CORE_TACTICS = [
    "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact",
]
def _norm_tactic(value: str) -> str:
    """Normalize a tactic string to the Title Case used by CORE_TACTICS.

    MITRE ATT&CK 2026 STIX uses the new phase names ``stealth`` (formerly
    Defense Evasion) and ``defense-impairment``; both must map back to the
    12-tactic heatmap column "Defense Evasion" so every technique renders.
    """
    t = (value or "").strip()
    low = t.lower()
    if low in ("stealth", "defense-evasion", "defense-impairment", "defense impairment"):
        return "Defense Evasion"
    if "-" in t:
        t = " ".join(part.capitalize() for part in t.split("-"))
    else:
        t = t.title()
    return t.replace(" And ", " and ").replace(" Of ", " of ")


def esc(v: object) -> str:
    return html.escape("" if v is None else str(v))


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _json(p: Path) -> Dict[str, Any]:
    try:
        data = json.loads(_read(p))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _pill(s: str) -> str:
    return f'<span class="pill {esc(s)}">{esc(s)}</span>'


def _sev_badge(s: str) -> str:
    return f'<span class="sev-badge sev-{esc(s)}">{esc(s)} SEVERITY</span>'


def _status_pill(status: str) -> str:
    upper = (status or "").upper()
    if upper == "OK" or upper.startswith(("PASS", "DONE")):
        cls = "OK"
    elif upper.startswith(("N/A", "MISSING", "NOT RUN", "SKIP", "DISABLED")):
        cls = "SKIP"
    else:
        cls = "WARN"
    return f'<span class="pill {cls}">{esc(status)}</span>'


def _fmt_ts(ts: Optional[float]) -> str:
    if ts is None:
        return "N/A"
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except (TypeError, ValueError, OSError):
        return "N/A"


def _first_sentences(text: str, n: int = 2) -> str:
    """Trim a long description at a sentence boundary (offline-friendly)."""
    t = re.sub(r"\s+", " ", text or "").strip()
    parts = re.split(r"(?<=[.!?])\s+", t)
    return " ".join(parts[:n])[:600]


def _parse_coc(audit_dir: Path) -> Dict[str, str]:
    from modules.core.layout import CaseLayout
    _L = CaseLayout(audit_dir)
    out: Dict[str, str] = {}
    for line in _read(_L.integrity_files["chain_of_custody"]).splitlines():
        m = re.match(r"\s*([A-Za-z ]+):\s*(.+)$", line)
        if m:
            out[m.group(1).strip()] = m.group(2).strip()
    return out


def _parse_triage(audit_dir: Path) -> Dict[str, str]:
    from modules.core.layout import CaseLayout
    _L = CaseLayout(audit_dir)
    out: Dict[str, str] = {}
    for line in _read(_L.reports_files["triage"]).splitlines():
        s = line.strip()
        if not s:
            continue
        for part in s.split("|"):
            part = part.strip()
            m = re.match(r"^(Case|Evidence|Date \(UTC\)|Image|SHA-512|Chain of custody):\s*(.+)$", part, re.I)
            if m:
                out[m.group(1)] = m.group(2).strip()
    return out


def _triage_count(triage_text: str, key: str) -> int:
    for line in triage_text.splitlines():
        if key in line:
            m = re.search(r":\s*([0-9]+)\s*$", line)
            if m:
                return int(m.group(1))
    return 0


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "0" * 64


# Offline technique metadata fallback (used only when the compact intel file is
# absent). Every value is a complete sentence.
ATTACK_LOCAL: Dict[str, Tuple[str, str]] = {
    "T1003": ("OS Credential Dumping", "Dump operating system credentials to obtain account access."),
    "T1014": ("Rootkit", "Hide malicious presence via kernel or system rootkits."),
    "T1016": ("System Network Configuration Discovery", "Discover network configuration details of the compromised host."),
    "T1021": ("Remote Services", "Move laterally using remote services such as SSH, RDP or VNC."),
    "T1021.004": ("SSH", "Use SSH for remote access and lateral movement."),
    "T1027": ("Obfuscated Files or Information", "Obfuscate files or information to evade detection."),
    "T1053.006": ("Systemd Timers", "Use systemd timers for scheduled or persistent execution."),
    "T1055": ("Process Injection", "Inject code into running processes to evade defenses or escalate privileges."),
    "T1059": ("Command and Scripting Interpreter", "Abuse command-line interpreters and scripting languages to execute commands."),
    "T1070": ("Indicator Removal", "Remove indicators to hide malicious activity."),
    "T1070.006": ("Timestomp", "Modify file timestamps to evade detection."),
    "T1071": ("Application Layer Protocol", "Use application-layer protocols for command and control."),
    "T1078": ("Valid Accounts", "Use valid accounts to gain or maintain access."),
    "T1091": ("Replication Through Removable Media", "Spread through removable media such as USB drives."),
    "T1098": ("Account Manipulation", "Manipulate accounts to maintain access."),
    "T1105": ("Ingress Tool Transfer", "Transfer tools or files into the compromised environment."),
    "T1110": ("Brute Force", "Brute-force credentials to gain access."),
    "T1133": ("External Remote Services", "Use external remote services to gain initial access."),
    "T1140": ("Deobfuscate/Decode Files or Information", "Decode or deobfuscate encoded files or information."),
    "T1190": ("Exploit Public-Facing Application", "Exploit public-facing applications to gain access."),
    "T1195": ("Supply Chain Compromise", "Compromise the software or hardware supply chain."),
    "T1204": ("User Execution", "Rely on user execution of malicious content."),
    "T1213": ("Data from Information Repositories", "Collect data from information repositories."),
    "T1219": ("Remote Access Software", "Use remote access software for command and control."),
    "T1497": ("Virtualization/Sandbox Evasion", "Evade virtualization or sandbox detection."),
    "T1543": ("Create or Modify System Process", "Create or modify system services or processes for persistence or execution."),
    "T1543.002": ("Systemd Service", "Abuse systemd services for persistence or execution."),
    "T1546": ("Event Triggered Execution", "Execute code via event triggers for persistence."),
    "T1546.004": ("Unix Shell Configuration Modification", "Modify shell configuration for persistence."),
    "T1547": ("Boot or Logon Autostart Execution", "Configure autostart mechanisms for persistence."),
    "T1547.006": ("Kernel Modules and Extensions", "Load kernel modules for persistence or rootkit capabilities."),
    "T1552": ("Unsecured Credentials", "Find and use unsecured credentials stored on the system."),
    "T1553": ("Subvert Trust Controls", "Subvert trust controls such as code signing and certificates."),
    "T1553.004": ("Install Root Certificate", "Install a root certificate for man-in-the-middle."),
    "T1554": ("Compromise Client Software Binary", "Compromise client software binaries."),
    "T1556": ("Modify Authentication Process", "Modify authentication mechanisms to bypass them."),
    "T1556.003": ("Pluggable Authentication Modules", "Abuse PAM for backdoor access."),
    "T1571": ("Non-Standard Port", "Communicate over non-standard ports."),
    "T1572": ("Protocol Tunneling", "Tunnel traffic within legitimate protocols."),
    "T1574": ("Hijack Execution Flow", "Hijack execution flow to run malicious code."),
    "T1574.006": ("Dynamic Linker Hijacking", "Hijack the dynamic linker to execute malicious code."),
}

# Technique -> primary tactics for the heatmap when the compact intel file is
# unavailable. The compact file carries the authoritative list.
TECHNIQUE_TACTICS: Dict[str, List[str]] = {
    "T1003": ["Credential Access"],
    "T1014": ["Defense Evasion"],
    "T1016": ["Discovery"],
    "T1021": ["Lateral Movement"],
    "T1021.004": ["Lateral Movement"],
    "T1027": ["Defense Evasion"],
    "T1053.006": ["Execution", "Persistence", "Privilege Escalation"],
    "T1055": ["Defense Evasion", "Privilege Escalation"],
    "T1059": ["Execution"],
    "T1070": ["Defense Evasion"],
    "T1070.006": ["Defense Evasion"],
    "T1071": ["Command and Control"],
    "T1078": ["Defense Evasion", "Persistence", "Privilege Escalation", "Initial Access"],
    "T1091": ["Lateral Movement"],
    "T1098": ["Persistence"],
    "T1105": ["Command and Control"],
    "T1110": ["Credential Access"],
    "T1133": ["Initial Access", "Persistence"],
    "T1140": ["Defense Evasion"],
    "T1190": ["Initial Access"],
    "T1195": ["Initial Access"],
    "T1204": ["Execution"],
    "T1213": ["Collection"],
    "T1219": ["Command and Control"],
    "T1497": ["Defense Evasion", "Discovery"],
    "T1543": ["Persistence", "Privilege Escalation"],
    "T1543.002": ["Persistence", "Privilege Escalation"],
    "T1546": ["Persistence", "Privilege Escalation"],
    "T1546.004": ["Persistence", "Privilege Escalation"],
    "T1547": ["Persistence", "Privilege Escalation"],
    "T1547.006": ["Persistence", "Privilege Escalation"],
    "T1552": ["Credential Access"],
    "T1553": ["Defense Evasion"],
    "T1553.004": ["Defense Evasion"],
    "T1554": ["Persistence"],
    "T1556": ["Credential Access", "Defense Evasion", "Persistence"],
    "T1556.003": ["Credential Access", "Defense Evasion", "Persistence"],
    "T1571": ["Command and Control"],
    "T1572": ["Command and Control"],
    "T1574": ["Persistence", "Privilege Escalation", "Defense Evasion"],
    "T1574.006": ["Persistence", "Privilege Escalation", "Defense Evasion"],
}


def _load_mitre() -> Dict[str, Dict[str, Any]]:
    """Load the offline compact MITRE ATT&CK technique table (never download)."""
    if MITRE_COMPACT.is_file():
        try:
            data = json.loads(MITRE_COMPACT.read_text(encoding="utf-8"))
            techs = data.get("techniques", {}) if isinstance(data, dict) else {}
            if techs:
                return techs
        except Exception:
            pass
    return {
        tid: {
            "name": name,
            "description": desc,
            "tactics": TECHNIQUE_TACTICS.get(tid, []),
            "platforms": ["Linux"],
        }
        for tid, (name, desc) in ATTACK_LOCAL.items()
    }


def _meaning(category: str) -> str:
    """One-sentence plain-language explanation of a finding category."""
    c = (category or "").lower()
    if "reverse shell" in c or "reverse_shell" in c:
        return "A program on the device tried to open an outgoing shell back to an attacker-controlled address."
    if "clamav" in c or "antivirus" in c:
        return "An antivirus engine matched a known malware signature on the evidence."
    if "yara" in c:
        return "A YARA rule matched a known malicious pattern in a file."
    if "virustotal" in c:
        return "An external threat-intelligence service returned a malicious verdict for a hash or network indicator."
    if "ssh" in c or "brute" in c:
        return "Repeated or anomalous SSH logins suggest someone tried to guess or reuse credentials."
    if "apt" in c or "indicator" in c:
        return "A pattern commonly used by advanced persistent threat actors was detected."
    if "exposed secret" in c or "secret" in c:
        return "Plain-text credentials or tokens were found on the device and should be revoked."
    if "md5" in c or "dpkg" in c:
        return "Installed package files differ from the official package checksums, which can indicate tampering."
    if "systemd" in c or "persistence" in c or "autostart" in c:
        return "A mechanism was found that lets code start automatically, which attackers use to stay on the system."
    if "elf" in c or "binary" in c:
        return "An executable file has unusual properties that may indicate a custom or modified binary."
    if "root ca" in c or "certificate" in c:
        return "A custom certificate authority was installed, which could let an attacker intercept encrypted traffic."
    if "timestomp" in c or "timeline" in c:
        return "File timestamps were modified, which can be an attempt to hide when files were created or changed."
    if "obfuscat" in c:
        return "A script is encoded or obfuscated, which attackers use to hide what the code does."
    if "cve" in c or "sbom" in c or "vulnerab" in c:
        return "Known software vulnerabilities were identified that may have been exploitable."
    if "desktop" in c or "browser" in c or "physical" in c or "usb" in c:
        return "User activity artifacts were recovered that help reconstruct what happened on the device."
    return "A suspicious artifact was found that requires analyst review to determine its significance."


def _run_rel(audit_dir: Path, fp: str) -> str:
    """Canonicalize a finding path to a single run_dir-relative path.

    v6.1 finding paths are already ``artifacts/...`` (relative to run_dir);
    legacy finding paths are relative to the audit directory and are converted
    once via ``L.rel_to_run(L.audit_dir / fp)``.
    """
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    if L.is_legacy:
        return L.rel_to_run(L.audit_dir / fp)
    return fp


def _link(fp: str, audit_dir: Path, label: Optional[str] = None) -> str:
    """Return a clickable link only when the target exists; otherwise plain text.

    ``fp`` is a single canonical path relative to the run directory (see
    :func:`_run_rel`). This is the core guarantee behind the zero-broken-link
    validator: we never emit an <a href> for a file or directory that does not
    exist on disk, and we never double-prefix the path.
    """
    from modules.core.layout import CaseLayout
    base = CaseLayout(audit_dir).run_dir
    target = base / fp
    exists = target.is_file() or target.is_dir()
    label = label if label is not None else fp
    if exists:
        return f"<a href='{esc(fp)}'>{esc(label)}</a>"
    return f"<span class='muted'>{esc(label)}</span>"


def _validate_links(html_text: str, audit_dir: Path) -> List[str]:
    """Return the list of broken LOCAL links in a generated report.

    Absolute links (http/https/mailto), fragment links (#...), and directory
    links (trailing slash) are resolved against the audit directory's PARENT,
    because the HTML report lives one level above the audit directory.
    """
    broken: List[str] = []
    from modules.core.layout import CaseLayout
    base = CaseLayout(audit_dir).run_dir
    for href in re.findall(r'href=["\']([^"\']+)["\']', html_text):
        href = html.unescape(href).strip()
        if not href or href.startswith(("#", "http://", "https://", "mailto:", "data:", "//")):
            continue
        try:
            target = (base / href).resolve(strict=False)
        except (OSError, ValueError):
            broken.append(href)
            continue
        if href.endswith("/"):
            if not target.is_dir():
                broken.append(href)
        elif not target.is_file():
            broken.append(href)
    return broken


def _file_preview(audit_dir: Path, fp: str, max_chars: int = 3000) -> str:
    from modules.core.layout import CaseLayout
    base = CaseLayout(audit_dir).run_dir
    p = base / fp
    if not p.is_file():
        return ""
    try:
        text = p.read_text(encoding="utf-8", errors="ignore")[:max_chars]
    except OSError:
        return ""
    return esc(text)


def _load_annotations(audit_dir: Path, annotations_path: Optional[Path]) -> List[Dict[str, Any]]:
    if annotations_path is not None:
        raw = _json(annotations_path)
    else:
        from modules.core.layout import CaseLayout
        _AL = CaseLayout(audit_dir)
        raw = _json(_AL.artifact_dir("index") / "analyst_review_summary.json")
    items = raw if isinstance(raw, list) else raw.get("annotations", [])
    out: List[Dict[str, Any]] = []
    for it in items:
        if isinstance(it, dict):
            out.append(it)
    return out


def _merge_annotations(findings: List[Dict[str, Any]], annotations: List[Dict[str, Any]]) -> None:
    by_id = {str(a.get("finding_id", "")).strip(): a for a in annotations if a.get("finding_id")}
    for f in findings:
        fid = str(f.get("finding_id") or f.get("file", "")).strip()
        ann = by_id.get(fid)
        if ann:
            f["disposition"] = ann.get("disposition")
            f["analyst_note"] = ann.get("rationale")
            f["reviewed_by"] = ann.get("reviewer")
            f["reviewed_utc"] = ann.get("reviewed_utc")


def _group_findings(findings: List[Dict[str, Any]]) -> Tuple[List, List, List, List]:
    g1, g2, g3, g4 = [], [], [], []
    for f in findings:
        disp = str(f.get("disposition") or "").upper()
        if f.get("confirmed") or disp == "CONFIRMED_MALICIOUS":
            g1.append(f)
        elif disp in ("BENIGN_EXPLAINED", "FALSE_POSITIVE"):
            g3.append(f)
        elif disp == "NEEDS_FOLLOWUP":
            g2.append(f)
        else:
            score = int(f.get("score", 0) or 0)
            sev = str(f.get("severity") or "LOW").upper()
            cat = str(f.get("category") or "").lower()
            if score < 40 or sev == "LOW" or any(k in cat for k in ("pua", "heuristic", "false", "noise")):
                g4.append(f)
            else:
                g2.append(f)
    return g1, g2, g3, g4


def build(audit_dir: Path, examiner: str = "", examiner_email: str = "",
          annotations_path: Optional[Path] = None) -> str:
    from modules.core.layout import CaseLayout
    _L = CaseLayout(audit_dir)
    def _pick(*candidates: Path) -> Path:
        for c in candidates:
            if c.is_file() or c.is_dir():
                return c
        return candidates[0]
    triage = _parse_triage(audit_dir)
    coc = _parse_coc(audit_dir)
    if not examiner:
        coc_ex = coc.get("Examiner", "")
        m = re.match(r"([^<]+)\s*(?:<(.+)>)?", coc_ex)
        if m:
            examiner = m.group(1).strip() or "Unknown"
            examiner_email = m.group(2) or examiner_email
    examiner = examiner or "Unknown"

    meta = _json(_pick(_L.integrity_files["case_metadata"], audit_dir / "case_metadata.json"))
    fi = _json(_pick(_L.artifact_dir("index") / "findings_index.json", audit_dir / "findings_index.json"))
    ioc = _json(_pick(_L.artifact_dir("index") / "ioc_summary.json", audit_dir / "ioc_summary.json"))
    vt = _json(_pick(_L.artifact_dir("apt_indicators") / "virustotal_results.json", audit_dir / "25_apt_indicators" / "virustotal_results.json"))
    apt = _json(_pick(_L.artifact_dir("apt_indicators") / "apt_indicators.json", audit_dir / "25_apt_indicators" / "apt_indicators.json"))
    opt = _json(_pick(_L.artifact_dir("apt_indicators") / "optional_analyses.json", audit_dir / "25_apt_indicators" / "optional_analyses.json"))
    snap = _json(_pick(_L.integrity_files["snapshot_provenance"], audit_dir / "01_integrity" / "snapshot_timestamp_provenance.json"))
    excl = _json(_pick(_L.integrity_files["snapshot_exclusions"], audit_dir / "01_integrity" / "snapshot_exclusions.json"))
    triage_text = _read(_pick(_L.reports_files["triage"], audit_dir / "TRIAGE_SUMMARY.txt"))
    final = _read(_pick(_L.reports_files["final_summary"], audit_dir / "FINAL_SUMMARY.txt"))

    findings = fi.get("findings", []) or []
    overall = int(fi.get("overall_score", 0) or 0)
    severity = str(fi.get("severity", "HIGH") or "HIGH").upper()
    annotations = _load_annotations(audit_dir, annotations_path)
    _merge_annotations(findings, annotations)

    # Assign stable F-001 IDs (findings_index.json normally already provides them).
    for i, f in enumerate(findings, 1):
        if not f.get("finding_id"):
            f["finding_id"] = f"F-{i:03d}"

    f_high = sum(1 for f in findings if f.get("severity") == "HIGH")
    f_med = sum(1 for f in findings if f.get("severity") == "MEDIUM")
    f_low = sum(1 for f in findings if f.get("severity") == "LOW")
    confirmed_n = sum(1 for f in findings if f.get("confirmed"))
    vt_mal = int(vt.get("malicious", 0) or 0)
    vt_queried = int(vt.get("queried", 0) or 0)
    apt_conf = int((apt.get("counts", {}) or {}).get("confirmed", 0) or 0)
    apt_susp = int((apt.get("counts", {}) or {}).get("suspicious", 0) or 0)
    coc_status = coc.get("VERIFICATION", coc.get("VERIFITSEERIMINE", coc.get("Verification", "UNKNOWN")))
    coc_ok = "PASS" in coc_status.upper()
    infected = confirmed_n > 0 or vt_mal > 0 or apt_conf > 0

    plaso_rows = _triage_count(triage_text, "Plaso timeline.csv rows")
    teams_msgs = _triage_count(triage_text, "Recovered MS Teams messages")
    asbru_sessions = _triage_count(triage_text, "Recovered Asbru CM sessions")
    # Prefer the mount-once Stage 24 outputs; fall back to the legacy
    # 13_yara_clamav/ directory and finally the TRIAGE summary counters.
    yara_hits = _triage_count(triage_text, "YARA hits (all layers)") or _triage_count(triage_text, "YARA (builtin) hits")
    clamav_hits = _triage_count(triage_text, "ClamAV hits")
    yara24 = _pick(_L.artifact_dir("antivirus") / "02_yara_full_scan.txt", audit_dir / "24_antivirus" / "02_yara_full_scan.txt")
    clam24 = _pick(_L.artifact_dir("antivirus") / "01_clamav_full_scan.txt", audit_dir / "24_antivirus" / "01_clamav_full_scan.txt")
    if yara24.is_file():
        yara_hits = sum(1 for l in _read(yara24).splitlines()
                        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s+/\S+", l))
    if clam24.is_file():
        clamav_hits = sum(1 for l in _read(clam24).splitlines()
                          if re.search(r" FOUND$", l)
                          and not re.search(r"(?:^|\.)(PUA|UNOFFICIAL|SANDBOX|HEURISTICS?)\b", l, re.I))

    mitre = _load_mitre()

    # ------------------------------------------------------------------ JS --
    JS = """<script>
function filterFindings(q){
  q=(q||'').toLowerCase();
  document.querySelectorAll('#findingsTable tbody tr, .finding-row').forEach(function(r){
    r.style.display = r.textContent.toLowerCase().indexOf(q) >= 0 ? '' : 'none';
  });
}
function setView(v){
  document.body.classList.toggle('exec-view', v==='exec');
  document.querySelectorAll('.view-toggle button').forEach(function(x){
    if(x.getAttribute('data-v')==='print') return;
    x.classList.toggle('active', x.getAttribute('data-v')===v);
  });
  try{localStorage.setItem('dfir_view', v);}catch(e){}
}
document.addEventListener('DOMContentLoaded', function(){
  var saved='technical'; try{saved=localStorage.getItem('dfir_view')||'technical';}catch(e){}
  setView(saved);
});
</script>"""

    P: List[str] = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<meta name='author' content='{AUTHOR}'>",
        f"<meta name='generator' content='{GENERATOR}'>",
        f"<meta name='keywords' content='{esc(META_KEYWORDS)}'>",
        f"<meta name='description' content='{esc(META_DESCRIPTION)}'>",
        f"<title>DFIR Evidence Report — {esc(triage.get('Case', meta.get('case_id', 'CASE')))}</title>",
        f"<style>{CSS}</style>{JS}</head><body><div class='layout'>",
    ]

    # View toggle (executive / technical / print).
    P.append("<div class='view-toggle'>"
             "<button data-v='exec' onclick='setView(\"exec\")'>Executive View</button>"
             "<button data-v='technical' onclick='setView(\"technical\")'>Technical Full View</button>"
             "<button data-v='print' onclick='window.print()'>Print / Save PDF</button>"
             "</div>")

    # GitHub provenance badge (top-left corner) — links to the generator repo.
    P.append(f"<a class='github-badge' href='{esc(REPO_URL)}' target='_blank' rel='noopener' "
             f"title='Report generated by linux-image-dfir'>"
             "<svg viewBox='0 0 16 16' aria-hidden='true'>"
             "<path d='M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 "
             "0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 "
             "1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 "
             "0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 "
             "2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 "
             "0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z'/></svg>"
             "<span>Generated by linux-image-dfir</span></a>")

    SECTIONS = [
        ("Cover Page", "cover", "Formal case cover page."),
        ("Summary", "summary", "Executive verdict, risk score, coverage score and chain of custody."),
        ("Snapshot Provenance", "provenance", "6-layer snapshot creation-time verification and snapshot tool exclusions."),
        ("Findings (4 Tiers)", "findings4", "Confirmed threats, needs review, analyst-reviewed and likely-noise findings."),
        ("MITRE ATT&CK Heatmap", "heatmap", "Cyber Kill Chain / MITRE ATT&CK 12-tactic technique heatmap."),
        ("MITRE Techniques", "attack", "Techniques backed by real findings, with related finding IDs."),
        ("Key Evidence Files", "files", "Clickable links to every primary output file produced by the scan."),
        ("Module Execution", "modules", "Status (OK / WARN / FAIL / SKIP) of each audit module."),
        ("Extended Modules 30-37", "extended", "Elastic behavior, secrets, physical location, persistence, identity, SBOM/CVE, obfuscated scripts, desktop artifacts."),
        ("Attack Timeline", "timeline", "Chronological reconstruction of suspicious events."),
        ("Action Plan", "action", "Prioritized 0-24h / 1-7d / prevention recommendations."),
        ("Glossary", "glossary", "Plain-language definitions of terms used in this report."),
        ("Methodology & Versions", "method", "How the analysis was performed plus tool and rule versions."),
    ]
    P.append("<div class='sidebar'><h3>Navigation</h3>")
    P.append("<a href='#toc'>Table of Contents</a>")
    for label, anchor, _desc in SECTIONS:
        P.append(f"<a href='#{anchor}'>{esc(label)}</a>")
    P.append("</div>")

    P.append("<div class='content'>")

    # ------------------------------------------------------------ header ----
    case_id = triage.get("Case") or meta.get("case_id") or "CASE"
    evidence_id = triage.get("Evidence") or meta.get("evidence_id") or "—"
    P.append("<header><h1>DFIR Evidence Report</h1>")
    P.append("<div class='muted' style='color:#cbd5e1'>Digital forensics overview report "
             "(ISO/IEC 27037:2012, ISO/IEC 27042:2015, NIST SP 800-86)</div>")
    P.append("<div style='margin-top:12px'>")
    for b in [f"Case: {esc(case_id)}", f"Evidence: {esc(evidence_id)}",
              f"Analyst: {esc(examiner)}",
              f"Generated: {esc(datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'))} UTC"]:
        P.append(f"<span class='badge'>{b}</span>")
    P.append("</div>")
    P.append(f"<div style='margin-top:14px'>Detection severity: {_sev_badge(severity)}</div>")
    P.append("</header>")

    P.append("<main>")

    # ------------------------------------------------------- cover page ----
    P.append("<div class='cover' id='cover'>")
    P.append("<h1>DFIR Evidence Report</h1>")
    P.append(f"<div class='sub'>Case {esc(case_id)} — Evidence {esc(evidence_id)}</div>")
    P.append(f"<div class='sub'>Examiner: {esc(examiner)}"
             + (f" &lt;{esc(examiner_email)}&gt;" if examiner_email else "") + "</div>")
    P.append(f"<div class='sub'>Generated (UTC): {esc(datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'))}</div>")
    P.append(f"<div class='sub'>Toolkit: {GENERATOR} | Author: {AUTHOR}</div>")
    P.append(f"<div style='margin-top:18px'>{_sev_badge(severity)}</div>")
    P.append("</div>")

    # ------------------------------------------------------- TOC -----------
    P.append("<div class='toc' id='toc'><b>Table of Contents</b><ol>")
    for label, anchor, desc in SECTIONS:
        P.append(f"<li><a href='#{anchor}'>{esc(label)}</a>"
                 f"<div class='desc'>{esc(desc)}</div></li>")
    P.append("</ol></div>")

    # ------------------------------------------------------ summary --------
    P.append("<h2 id='summary'>Summary</h2>")
    if infected:
        P.append("<div class='verdict infected'>⚠ CONFIRMED INFECTION DETECTED</div>")
        P.append("<p class='small'>At least one finding met the <b>confirmed</b> bar: a real malware "
                 "signature (not PUA/Heuristics), a reverse-shell pattern, or a VirusTotal MALICIOUS "
                 "verdict. Confirmed findings are listed in Tier 1 below.</p>")
    else:
        P.append("<div class='verdict clean'>✔ No confirmed infection detected</div>")
        P.append("<p class='small'>No finding met the <b>confirmed</b> bar (real malware signature, "
                 "reverse-shell pattern or VirusTotal MALICIOUS). Suspicious signals are reported "
                 "separately under <a href='#findings4'>Findings (4 Tiers)</a> and require analyst review.</p>")
    P.append(f"<p>Scan performed by: <b>{esc(examiner)}</b>"
             + (f" &lt;{esc(examiner_email)}&gt;" if examiner_email else "") + ".</p>")
    P.append(f"<p>Chain of custody: <b>{esc(coc_status)}</b>. The disk image was analyzed in read-only "
             "mode and its integrity was verified with SHA-512 hashing before and after analysis.</p>")
    P.append("<p><b>Detection severity: " + _sev_badge(severity) + "</b> — this report classifies "
             "findings at the " + severity + " threshold.</p>")

    # Key numbers
    P.append("<div class='cards'>")
    def card(n: Any, l: str, c: str = "#16a34a") -> None:
        P.append(f"<div class='card'><div class='num' style='color:{c}'>{esc(n)}</div>"
                 f"<div class='lbl'>{esc(l)}</div></div>")
    card(confirmed_n + vt_mal + apt_conf, "Confirmed threats", "#dc2626" if infected else "#16a34a")
    card(f"{overall}/100", "Risk score", "#dc2626" if overall >= 85 else "#16a34a")
    card("PASS" if coc_ok else "FAIL", "Chain of custody", "#16a34a" if coc_ok else "#dc2626")
    card(vt_mal, "VirusTotal MALICIOUS", "#dc2626" if vt_mal else "#16a34a")
    card(severity, "Detection severity", "#dc2626" if severity == "HIGH" else ("#ea580c" if severity == "MEDIUM" else "#16a34a"))
    P.append("</div>")

    # Recovered metrics (from the triage summary).
    P.append("<div class='box'><b>Recovered Metrics</b><table>"
             "<tr><th>Metric</th><th>Value</th></tr>")
    for label, value in (
        ("Plaso timeline rows", plaso_rows),
        ("Recovered MS Teams messages", teams_msgs),
        ("Recovered Ásbrú CM sessions", asbru_sessions),
        ("YARA hits (all layers)", yara_hits),
        ("ClamAV hits", clamav_hits),
    ):
        P.append(f"<tr><td>{esc(label)}</td><td class='mono'>{esc(value)}</td></tr>")
    P.append("</table></div>")

    # --------------------------------------- forensic coverage score -------
    coverage_items: List[Tuple[str, str, bool]] = []  # (label, status, covered)
    def cov(label: str, status: str, covered: bool) -> None:
        coverage_items.append((label, status, covered))

    clamav_ok = (_L.find_artifact("antivirus", "clamav_hits.txt") is not None
                 or _L.find_artifact("antivirus", "01_clamav_full_scan.txt") is not None)
    yara_ok = (_L.find_artifact("antivirus", "yara_builtin_hits.txt") is not None
               or _L.find_artifact("antivirus", "02_yara_full_scan.txt") is not None)
    cov("Malware scan (ClamAV)", "OK" if clamav_ok else "Not run", clamav_ok)
    cov("YARA rules", "OK" if yara_ok else "Not run", yara_ok)
    cov("VirusTotal lookup", "OK" if vt_queried > 0 else "Missing input: VT_API_KEY", vt_queried > 0)

    mem = opt.get("memory") or {}
    pcap = opt.get("pcap") or {}
    second_av = opt.get("second_av") or {}
    threat_intel = opt.get("threat_intel") or {}
    cov("Memory analysis (Volatility)", "OK" if mem.get("done") else "Missing input: RAM image / Volatility", bool(mem.get("done")))
    cov("Network capture (Zeek/Suricata)", "OK" if pcap.get("done") else "Missing input: PCAP / Zeek / Suricata", bool(pcap.get("done")))
    cov("Second antivirus (maldet)", "OK" if second_av.get("done") else "Not run (maldet missing)", bool(second_av.get("done")))
    cov("Threat intel (OTX)", "OK" if threat_intel.get("done") else "Missing input: OTX_API_KEY", bool(threat_intel.get("done")))
    cov("UEFI / bootkit", "N/A (chipsec inspects the analyst host — disabled)", True)

    image_type = str(meta.get("image_type") or triage.get("Image type") or triage.get("Image") or "").lower()
    carved_dir = _L.raw_subdir("carved")
    not_run_marker = carved_dir / "NOT_RUN.txt"
    carved_outputs = []
    if carved_dir.is_dir() and not carved_dir.is_symlink():
        for f in carved_dir.iterdir():
            if f.is_file() and not f.is_symlink() and f.name != "NOT_RUN.txt":
                carved_outputs.append(f)
    if "squashfs" in image_type:
        cov("Deleted-file carving", "N/A (SquashFS image)", True)
    elif carved_outputs and not not_run_marker.exists():
        cov("Deleted-file carving", "OK", True)
    else:
        cov("Deleted-file carving", "Not run", False)

    cov("Snapshot provenance (6-layer)", "OK" if bool(snap) else "Not run", bool(snap))

    covered = sum(1 for _, _, ok in coverage_items if ok)
    coverage_score = round(100 * covered / len(coverage_items)) if coverage_items else 0
    P.append("<h3 id='coverage'>Forensic Coverage Score</h3>")
    P.append("<div class='box'>")
    P.append(f"<p><b>Coverage score: {coverage_score}%</b> "
             f"({covered} of {len(coverage_items)} analysis areas available). "
             "Missing areas require external inputs (RAM image, PCAP, API keys) and are never "
             "guessed or fabricated.</p>")
    P.append("<table><tr><th>Analysis area</th><th>Status</th></tr>")
    for label, status, _ok in coverage_items:
        P.append(f"<tr><td>{esc(label)}</td><td>{_status_pill(status)}</td></tr>")
    P.append("</table></div>")

    # ------------------------------------------- 6-layer provenance --------
    P.append("<h2 id='provenance'>Snapshot Creation Time Verification</h2>")
    if snap:
        layers = snap.get("layers", {}) or {}
        l1 = layers.get("1_container_superblock", {}) or {}
        l2 = layers.get("2_gpg_apt_mirrors", {}) or {}
        l3 = layers.get("3_anchor_packages", {}) or {}
        l4 = layers.get("4_signed_artifacts", {}) or {}
        l5 = layers.get("5_null_anachronism", {}) or {}
        l6 = layers.get("6_external_anchor", {}) or {}
        rows = [
            ("1. Container / superblock", (l1.get("superblock_text") or "No superblock text collected")[:400]),
            ("2. GPG-signed APT mirrors", f"found={l2.get('found')} latest_date={_fmt_ts(l2.get('latest_date_utc'))}"),
            ("3. Anchor package ecosystem", f"found={l3.get('found')} latest_install={_fmt_ts(l3.get('latest_install_utc'))}"),
            ("4. Signed operational artifacts", f"certificates={bool(l4.get('certificates'))} timesyncd={_fmt_ts(l4.get('timesyncd_clock_utc'))} adjtime={_fmt_ts(l4.get('adjtime_utc'))}"),
            ("5. Null-anachronism / monotonicity", f"anachronisms={l5.get('anachronism_count', 0)} rollbacks={l5.get('rollback_count', 0)} newest_mtime={_fmt_ts(l5.get('newest_reliable_mtime_utc'))}"),
            ("6. External RFC 3161 anchor", f"status={l6.get('status', l6.get('found', 'absent'))}"),
        ]
        P.append("<table><tr><th>Layer</th><th>Evidence</th></tr>")
        for name, val in rows:
            P.append(f"<tr><td>{esc(name)}</td><td class='mono small'>{esc(str(val))}</td></tr>")
        P.append("</table>")
        P.append("<p class='small'><b>Window:</b> "
                 f"Terminus Post Quem (lower bound) <span class='mono'>{_fmt_ts(snap.get('terminus_post_quem_utc'))}</span> — "
                 f"Terminus Ante Quem (upper bound) <span class='mono'>{_fmt_ts(snap.get('terminus_ante_quem_utc'))}</span>. "
                 "The snapshot cannot credibly be older than the latest signed artifact it contains.</p>")
    else:
        P.append("<p class='zero-result'>No 6-layer snapshot provenance data was collected for this run.</p>")

    # Snapshot tool exclusions notice box
    if excl:
        tools = excl.get("snapshot_tool") or []
        note = excl.get("note") or "Missing logs may be attributable to the snapshot tool's own exclusions."
        P.append("<div class='notice'><b>Snapshot Tool Exclusions</b>")
        P.append(f"<p class='small'>Detected snapshot tool: <b>{esc(', '.join(tools))}</b>. {esc(note)}</p>")
        excl_files = excl.get("exclusion_files") or {}
        if excl_files:
            P.append("<p class='small'>Exclusion files found:</p><ul class='small'>")
            for fname, entries in list(excl_files.items())[:12]:
                joined = "; ".join(str(e) for e in (entries or [])[:6])
                P.append(f"<li><span class='mono'>{esc(fname)}</span>: {esc(joined)}</li>")
            P.append("</ul>")
        P.append("</div>")

    # ----------------------------------------------------- 4-tier findings -
    P.append("<h2 id='findings4'>Findings (4 Tiers)</h2>")
    g1, g2, g3, g4 = _group_findings(findings)

    def finding_rows(group: List[Dict[str, Any]], tier_cls: str, with_preview: bool = False,
                     fp: bool = False) -> None:
        for f in group:
            fp_file = f.get("file", "")
            run_file = _run_rel(audit_dir, fp_file)
            fid = f.get("finding_id", "F-???")
            sev = f.get("severity", "LOW")
            disp = f.get("disposition")
            row_cls = "finding-row" + (" fp-row" if fp else "")
            P.append(f"<tr class='{row_cls}' data-tier='{tier_cls}'>"
                     f"<td class='mono'>{esc(fid)}</td>"
                     f"<td>{_pill(sev)}</td>"
                     f"<td>{esc(f.get('category', ''))}</td>"
                     f"<td class='mono'>{esc(f.get('score', ''))}/100</td>"
                     f"<td class='mono'>{_link(run_file, audit_dir)}</td></tr>")
            P.append(f"<tr class='finding-row technical' data-tier='{tier_cls}'><td></td><td colspan='4'>")
            P.append(f"<span class='meaning'><b>What does this mean?</b> {esc(_meaning(f.get('category', '')))}</span>")
            if disp:
                P.append(f"<br><span class='small muted'>Analyst disposition: {esc(disp)}"
                         + (f" — {esc(f.get('analyst_note', ''))}" if f.get("analyst_note") else "") + "</span>")
            if with_preview:
                preview = _file_preview(audit_dir, run_file)
                if preview:
                    P.append(f"<details class='technical'><summary>Preview: {esc(run_file)}</summary>"
                             f"<pre class='mono-log'>{preview}</pre></details>")
            P.append("</td></tr>")

    # Tier 1 — Confirmed Threats (kept visible in the executive view).
    P.append("<div class='group g1'><b>Tier 1 — Confirmed Threats</b> "
             f"<span class='pill HIGH'>{len(g1)}</span>")
    if g1:
        P.append("<table><thead><tr><th>ID</th><th>Severity</th><th>Category</th><th>Score</th><th>File</th></tr></thead><tbody>")
        finding_rows(g1, "g1", with_preview=True)
        P.append("</tbody></table>")
    else:
        P.append("<p class='zero-result'>No confirmed threats.</p>")
    P.append("</div>")

    # Tier 2 — Needs Analyst Review (technical detail).
    P.append("<div class='group g2 technical'><b>Tier 2 — Needs Analyst Review</b> "
             f"<span class='pill MEDIUM'>{len(g2)}</span>")
    if g2:
        P.append("<input id='fsearch' class='searchbox' type='text' placeholder='Search findings (ID, category, file)…' oninput='filterFindings(this.value)'>")
        P.append("<table id='findingsTable'><thead><tr><th>ID</th><th>Severity</th><th>Category</th><th>Score</th><th>File</th></tr></thead><tbody>")
        finding_rows(g2, "g2", with_preview=True)
        P.append("</tbody></table>")
    else:
        P.append("<p class='zero-result'>No findings currently need analyst review.</p>")
    P.append("</div>")

    # Tier 3 — Analyst-Reviewed / Dismissed (technical detail).
    P.append("<div class='group g3 technical'><b>Tier 3 — Analyst-Reviewed / Dismissed</b> "
             f"<span class='pill SKIP'>{len(g3)}</span>")
    if g3:
        P.append("<table><thead><tr><th>ID</th><th>Severity</th><th>Category</th><th>Score</th><th>File</th></tr></thead><tbody>")
        finding_rows(g3, "g3")
        P.append("</tbody></table>")
    else:
        P.append("<p class='zero-result'>No findings have been reviewed or dismissed yet.</p>")
    P.append("</div>")

    # Tier 4 — Likely Noise / False Positives (collapsed by default, fp-row).
    P.append("<details class='group g4 technical' id='tier4'>"
             f"<summary><b>Tier 4 — Likely Noise / False Positives</b> "
             f"<span class='pill SKIP'>{len(g4)}</span> — click to expand</summary>")
    if g4:
        P.append("<table><thead><tr><th>ID</th><th>Severity</th><th>Category</th><th>Score</th><th>File</th></tr></thead><tbody>")
        finding_rows(g4, "g4", fp=True)
        P.append("</tbody></table>")
    else:
        P.append("<p class='zero-result'>No likely-noise findings.</p>")
    P.append("</details>")

    # ------------------------------------------------- MITRE heatmap --------
    techs: Dict[str, List[str]] = {}
    for f in findings:
        for t in (f.get("attack") or []):
            techs.setdefault(str(t), []).append(str(f.get("finding_id", "")))
    P.append("<h2 id='heatmap'>Cyber Kill Chain / MITRE ATT&CK Tactics Heatmap</h2>")
    if techs:
        P.append("<p class='small muted'>12 core tactics (columns) × techniques backed by real findings (rows). "
                 "Cell color reflects the highest finding severity for that technique.</p>")
        sev_color = {"HIGH": "#dc2626", "MEDIUM": "#ea580c", "LOW": "#16a34a"}
        P.append("<div class='heatmap'><table><thead><tr><th class='tactic'>Technique</th>")
        for tac in CORE_TACTICS:
            P.append(f"<th>{esc(tac)}</th>")
        P.append("</tr></thead><tbody>")
        for t in sorted(techs):
            info = mitre.get(t) or {}
            tactics = [_norm_tactic(x) for x in
                       (info.get("tactics") or TECHNIQUE_TACTICS.get(t) or ["Execution"])]
            # highest severity across findings mapped to this technique
            sevs = [str(f.get("severity", "LOW")).upper() for f in findings if t in (f.get("attack") or [])]
            sev = "CONFIRMED" if any(f.get("confirmed") for f in findings if t in (f.get("attack") or [])) else (
                "HIGH" if "HIGH" in sevs else "MEDIUM" if "MEDIUM" in sevs else "LOW")
            color = "#7c3aed" if sev == "CONFIRMED" else sev_color.get(sev, "#16a34a")
            P.append(f"<tr><td class='mono tactic'>{esc(t)}</td>")
            for tac in CORE_TACTICS:
                if tac in tactics:
                    P.append(f"<td class='on' style='background:{color}'>■</td>")
                else:
                    P.append("<td></td>")
            P.append("</tr>")
        P.append("</tbody></table></div>")
    else:
        P.append("<p class='zero-result'>No ATT&CK techniques are backed by findings in this run.</p>")

    # ------------------------------------------------- MITRE table ----------
    P.append("<h2 id='attack'>MITRE ATT&CK Techniques (backed by findings)</h2>")
    if techs:
        P.append("<table><tr><th>Technique</th><th>Name</th><th>Description</th><th>Related Finding</th></tr>")
        for t in sorted(techs):
            info = mitre.get(t) or {}
            name = info.get("name") or ATTACK_LOCAL.get(t, ("", ""))[0] or t
            desc = _first_sentences(info.get("description") or ATTACK_LOCAL.get(t, ("", ""))[1], 2)
            url = f"https://attack.mitre.org/techniques/{t.replace('.', '/')}"
            related = ", ".join(sorted({fid for fid in techs[t] if fid}))
            P.append(f"<tr><td class='mono'><a href='{esc(url)}' target='_blank'>{esc(t)}</a></td>"
                     f"<td>{esc(name)}</td><td class='small muted'>{esc(desc)}</td>"
                     f"<td class='mono'>{esc(related) or '—'}</td></tr>")
        P.append("</table>")
        P.append("<p class='small muted'>Technique names and descriptions are from the offline "
                 "rules/intel/mitre_attack_compact.json (MITRE ATT&CK). Only techniques with real "
                 "findings are listed.</p>")
    else:
        P.append("<p class='zero-result'>No ATT&CK techniques mapped.</p>")

    # -------------------------------------------- key evidence files --------
    P.append("<h2 id='files' class='links'>Key Evidence Files (click to open)</h2><table>")
    outputs = [
        ("Triage Summary", _L.reports_files["triage"]),
        ("Chain of Custody", _L.integrity_files["chain_of_custody"]),
        ("Final Summary", _L.reports_files["final_summary"]),
        ("Findings Index", _L.reports_files["findings_txt"]),
        ("Module Execution Audit", _L.integrity_files["module_audit"]),
        ("Evidence manifest (SHA-512)", _L.manifest_file),
        ("APT Indicators", _L.artifact_dir("apt_indicators") / "apt_indicators.txt"),
        ("IOCs (STIX/MISP)", _L.artifact_dir("apt_indicators") / "iocs.json"),
        ("Attack Timeline", _L.artifact_dir("apt_indicators") / "attack_timeline.txt"),
        ("VirusTotal Results", _L.artifact_dir("apt_indicators") / "virustotal_results.txt"),
        ("Compromise Indicators", _L.artifact_dir("compromise_hunt")),
        ("MS Teams Logs", _L.find_artifact("user_apps", "teams_chats_forensic.json") or _L.artifact_dir("user_apps")),
        ("Asbru CM Logs", _L.find_artifact("user_apps", "asbru_sessions_forensic.json") or _L.artifact_dir("user_apps")),
        ("Suspicious Files", _L.find_artifact("filesystem", "suspicious_files.txt")
             or (_L.artifact_dir("filesystem") / "suspicious_files.txt")),
        ("Antivirus", _L.find_artifact("antivirus", "01_clamav_full_scan.txt")
             or (_L.artifact_dir("antivirus") / "01_clamav_full_scan.txt")),
        ("Plaso Timeline", _L.raw_subdir("timelines") / "timeline.csv"),
    ]
    P.append("<tr><th>Output</th><th>File</th></tr>")
    for label, path in outputs:
        path = Path(path)
        try:
            run_path = _L.rel_to_run(path)
        except ValueError:
            run_path = path.as_posix()
        target = _L.run_dir / run_path
        if target.is_dir():
            run_path = run_path.rstrip("/") + "/"
        exists = target.is_file() or target.is_dir()
        mark = "✔" if exists else "—"
        P.append(f"<tr><td>{esc(label)}</td><td class='mono'>{mark} "
                 f"{_link(run_path, audit_dir)}</td></tr>")
    P.append("</table>")

    # --------------------------------------------------- module audit -------
    P.append("<h2 id='modules' class='technical'>Module Execution</h2>")
    P.append("<div class='technical'><table><tr><th>Module</th><th>Check</th><th>Status</th><th>Detail</th></tr>")
    try:
        with (_L.integrity_files["module_audit"]).open(newline="", encoding="utf-8", errors="ignore") as fh:
            for r in csv.DictReader(fh):
                P.append(f"<tr><td>{esc(r.get('module', ''))}</td><td>{esc(r.get('check_name', ''))}</td>"
                         f"<td>{_status_pill(r.get('status', ''))}</td>"
                         f"<td class='muted small'>{esc(r.get('detail', ''))}</td></tr>")
    except OSError:
        P.append("<tr><td colspan='4' class='zero-result'>No module execution audit found.</td></tr>")
    P.append("</table></div>")

    # ---------------------------------------- extended modules 30..37 -------
    P.append("<h2 id='extended' class='technical'>Extended Module Findings (30–37)</h2>")
    P.append("<div class='technical'>")
    EXTENDED = [
        ("30_elastic_behavior", "elastic_behavior", "Elastic behavior matches", ["elastic_behavior_matches.json", "elastic_behavior_matches.txt"]),
        ("31_exposed_secrets", "auth_identity", "Exposed secrets hygiene", ["exposed_secrets.json", "exposed_secrets.txt"]),
        ("32_physical_location", "user_apps", "Physical location artifacts", ["physical_location_artifacts.json"]),
        ("33_hidden_persistence", "persistence", "Hidden persistence", ["hidden_persistence.json"]),
        ("34_enterprise_identity", "auth_identity", "Enterprise identity", ["enterprise_identity.json"]),
        ("35_sbom_cve", "binaries_elf", "SBOM / CVE report", ["sbom_cve_report.json", "sbom.cyclonedx.json"]),
        ("36_obfuscated_scripts", "filesystem", "Obfuscated scripts", ["obfuscated_scripts.json"]),
        ("37_desktop_artifacts", "user_apps", "Desktop artifacts", ["desktop_artifacts.json"]),
    ]
    any_extended = False
    for legacy_name, domain, label, fnames in EXTENDED:
        d = (_L.artifact_dir(domain) if not _L.is_legacy else (audit_dir / legacy_name))
        dname = str(d.relative_to(_L.run_dir))
        if not d.is_dir():
            continue
        files = [d / fn for fn in fnames if (d / fn).is_file()]
        if not files:
            continue
        any_extended = True
        P.append(f"<h3>{esc(label)} <span class='muted small'>({esc(dname)}/)</span></h3>")
        P.append("<table><tr><th>File</th><th>Preview</th></tr>")
        for fp in files:
            relp = f"{dname}/{fp.name}"
            preview = _file_preview(audit_dir, relp, 1500)
            P.append(f"<tr><td class='mono'>{_link(relp, audit_dir)}</td><td>")
            if preview:
                P.append(f"<details class='technical'><summary>Preview</summary><pre class='mono-log'>{preview}</pre></details>")
            else:
                P.append("<span class='zero-result'>No readable preview</span>")
            P.append("</td></tr>")
        P.append("</table>")
    if not any_extended:
        P.append("<p class='zero-result'>No extended module (30–37) outputs were produced for this run.</p>")
    P.append("</div>")

    # ---------------------------------------- Teams / Asbru PDF links -------
    pdf_search_dirs = [d for d in ([_L.app_reports_dir] + list(_L.artifact_dirs("user_apps")))
                       if d.is_dir() and not d.is_symlink()]
    teams_pdfs: List[Path] = []
    asbru_pdfs: List[Path] = []
    for d in pdf_search_dirs:
        for pdf in sorted(d.glob("ms-teams-*.pdf")):
            if pdf not in teams_pdfs:
                teams_pdfs.append(pdf)
        for pdf in sorted(d.glob("asbrucm-*.pdf")):
            if pdf not in asbru_pdfs:
                asbru_pdfs.append(pdf)
    if teams_pdfs or asbru_pdfs:
        P.append("<h3 id='pdfs' class='technical'>Teams / Ásbrú Court-Ready PDFs</h3>")
        P.append("<div class='technical'><table><tr><th>Report</th><th>SHA-256</th></tr>")
        for label, pdfs in (("MS Teams", teams_pdfs), ("Ásbrú CM", asbru_pdfs)):
            for pdf in pdfs:
                relp = str(pdf.relative_to(_L.run_dir))
                sidecar = Path(str(pdf) + ".sha256")
                digest = _sha256(pdf)
                if sidecar.is_file():
                    m = re.match(r"^([0-9a-fA-F]{64})\b", _read(sidecar))
                    if m:
                        digest = m.group(1).lower()
                P.append(f"<tr><td>{esc(label)}</td><td class='mono'>{_link(relp, audit_dir)}<br>"
                         f"<span class='small muted'>{esc(digest)}</span></td></tr>")
        P.append("</table></div>")

    # ------------------------------------------------------ timeline --------
    tl_path = _L.find_artifact("apt_indicators", "attack_timeline.json")
    tl = _json(tl_path) if tl_path is not None else {}
    tl_events = tl.get("events", []) or []
    P.append("<h2 id='timeline' class='technical'>Attack Timeline</h2>")
    P.append("<div class='technical'>")
    if tl_events:
        P.append(f"<p class='small muted'>Total {len(tl_events)} events (chronological order).</p>")
        for e in tl_events[:60]:
            P.append(f"<div class='tl-item'><span class='ts'>{esc(e.get('ts', ''))}</span> "
                     f"<b>{esc(e.get('event', ''))}</b><br><span class='mono'>{esc(e.get('detail', ''))}</span>"
                     f"<br><span class='muted small'>source: {esc(e.get('source', ''))}</span></div>")
    else:
        P.append("<p class='zero-result'>No timeline events found.</p>")
    P.append("</div>")

    # --------------------------------------------------- workflow results ----
    if final:
        P.append("<h2 id='results' class='technical'>Workflow Results</h2>")
        P.append(f"<div class='technical'><pre class='mono-log'>{esc(final)}</pre></div>")

    # ------------------------------------------------------ action plan -----
    secrets_rel = _L.rel_to_run(_L.artifact_dir("auth_identity"))
    apt_rel = _L.rel_to_run(_L.artifact_dir("apt_indicators"))
    iocs_rel = _L.rel_to_run(_L.artifact_dir("apt_indicators") / "iocs.json")
    sbom_rel = _L.rel_to_run(_L.artifact_dir("binaries_elf"))
    P.append("<h2 id='action'>Prioritized Action Plan</h2>")
    P.append("<div class='action'><h4>0–24 hours — contain and preserve</h4><ul class='small'>")
    if infected:
        P.append("<li>Isolate the affected system from the network immediately; preserve the evidence image offline.</li>")
        P.append("<li>Block the command-and-control and reverse-shell indicators listed in the findings at the firewall/DNS layer.</li>")
    else:
        P.append("<li>Preserve the evidence image offline; no containment is required yet, but keep the system quarantined until review completes.</li>")
    if _L.find_artifact("auth_identity", "exposed_secrets.json") is not None:
        P.append(f"<li>Revoke every exposed credential/token reported in <span class='mono'>{esc(secrets_rel)}/</span> and rotate related secrets.</li>")
    if apt_conf or apt_susp:
        P.append(f"<li>Treat the APT indicators in <span class='mono'>{esc(apt_rel)}/</span> as active leads and hunt for the same patterns across the estate.</li>")
    P.append("</ul></div>")

    P.append("<div class='action'><h4>1–7 days — verify and scope</h4><ul class='small'>")
    P.append(f"<li>Review the {len(g2)} Tier-2 findings and either confirm, explain or dismiss each one in the analyst review workflow.</li>")
    if tl_events:
        P.append(f"<li>Correlate the {len(tl_events)} timeline events with the findings to reconstruct the incident narrative.</li>")
    P.append("<li>Re-run the scan with a RAM image (Volatility) and a packet capture (Zeek/Suricata) if they were missing.</li>")
    P.append(f"<li>Share the STIX/MISP IOCs (<span class='mono'>{esc(iocs_rel)}</span>) with your SOC and threat-intel partners.</li>")
    P.append("</ul></div>")

    P.append("<div class='action'><h4>Prevention</h4><ul class='small'>")
    P.append(f"<li>Apply the security updates identified in <span class='mono'>{esc(sbom_rel)}/</span> and re-image any system with confirmed malware.</li>")
    P.append("<li>Enable multi-factor authentication, SSH key hardening and centralized logging on rebuilt systems.</li>")
    P.append("<li>Deploy the MITRE ATT&CK mitigations for every technique listed in the heatmap above.</li>")
    P.append("</ul></div>")

    # -------------------------------------------------------- glossary ------
    P.append("<h2 id='glossary'>Plain-Language Glossary</h2><div class='glossary box'>")
    GLOSSARY = [
        ("Confirmed threat", "A finding that met the confirmed bar: a real malware signature (not PUA/Heuristics), a reverse-shell pattern, or a VirusTotal MALICIOUS verdict."),
        ("Heuristic finding", "A suspicion raised by a detection rule that still needs a human analyst to decide whether it is real."),
        ("IOC", "Indicator of Compromise — an IP address, hash, domain or other artifact that points to malicious activity."),
        ("STIX / MISP", "Standard machine-readable formats for sharing threat intelligence between organizations."),
        ("MITRE ATT&CK", "A public knowledge base of attacker techniques and tactics used to describe what happened on a system."),
        ("Cyber Kill Chain", "A model of the stages of an attack, from initial access through impact."),
        ("Terminus Post Quem / Ante Quem", "The earliest and latest possible time a snapshot could have been created, based on signed evidence inside it."),
        ("Chain of custody", "The documented trail showing who handled the evidence and when, and that its hash never changed."),
        ("PUA", "Potentially Unwanted Application — software that is not clearly malware but is often unwanted; it is excluded from the confirmed bar."),
        ("YARA", "A pattern-matching engine used to detect and classify malware and other files by textual or binary signatures."),
        ("ClamAV", "An open-source antivirus engine used to scan the evidence for known malware signatures."),
        ("SHA-512 / SHA-256", "Cryptographic hash functions used to fingerprint evidence files so any tampering is detectable."),
    ]
    for term, definition in GLOSSARY:
        P.append(f"<dt>{esc(term)}</dt><dd>{esc(definition)}</dd>")
    P.append("</div>")

    # -------------------------------------- methodology & versions ---------
    P.append("<h2 id='method'>Methodology &amp; Tool/Rule Versions</h2>")
    P.append("<div class='box'><p class='small'><b>Methodology:</b> The disk image was analyzed in read-only "
             "mode (ISO/IEC 27037:2012) and mounted with write-blocking, without executing its contents. "
             "Integrity was verified with SHA-512 hashing before and after analysis.</p>")
    P.append("<p class='small'><b>Limitations:</b> A snapshot does not contain live processes or active network "
             "connections. Those require a RAM capture (Volatility) or a packet capture (Zeek/Suricata). "
             "Encrypted data (LUKS, eCryptfs, fscrypt) cannot be analyzed without the key.</p></div>")

    P.append("<h3>Toolkit &amp; environment</h3><table>")
    meta_rows = [
        ("Toolkit version", meta.get("toolkit_version") or "unknown"),
        ("Git commit", meta.get("git_commit") or "unknown"),
        ("Working tree", meta.get("git_dirty") or "unknown"),
        ("Host kernel", meta.get("host_kernel") or "unknown"),
        ("Image type", meta.get("image_type") or "unknown"),
        ("Profile", meta.get("profile") or "default"),
        ("CPUs", (meta.get("environment") or {}).get("nproc") if isinstance(meta.get("environment"), dict) else "unknown"),
        ("Severity threshold", meta.get("severity") or severity),
        ("Command line (masked)", meta.get("command_line") or "n/a"),
    ]
    for k, v in meta_rows:
        P.append(f"<tr><td>{esc(k)}</td><td class='mono'>{esc(str(v))}</td></tr>")
    mods = meta.get("modules") or []
    if mods:
        P.append("<tr><td>Modules (SHA-512)</td><td class='mono small'>")
        P.append("<br>".join(f"{esc(m.get('module', '?'))} {esc(str(m.get('sha512', 'unknown'))[:16])}…" for m in mods[:40]))
        P.append("</td></tr>")
    P.append("</table>")

    rm = _json(RULES_MANIFEST)
    P.append("<h3>Rule &amp; intel versions</h3>")
    if rm:
        P.append("<table><tr><th>Source / layer</th><th>Version / commit</th><th>Rules</th><th>SHA-256</th></tr>")
        for name, src in (rm.get("sources") or {}).items():
            P.append(f"<tr><td>{esc(name)}</td><td class='mono'>{esc(src.get('commit', '?'))}</td>"
                     f"<td>—</td><td>—</td></tr>")
        for name, layer in (rm.get("layers") or {}).items():
            P.append(f"<tr><td>{esc(name)}</td><td class='mono'>{esc(layer.get('file', '?'))}</td>"
                     f"<td>{esc(layer.get('rules', 0))}</td>"
                     f"<td class='mono small'>{esc(layer.get('sha256', '—'))}</td></tr>")
        P.append("</table>")
    else:
        P.append("<p class='zero-result'>No rules_manifest.json found — rule versions unavailable.</p>")

    # ------------------------------------------------------- footer ---------
    P.append("</main>")
    P.append("<footer style='max-width:1100px;margin:30px auto 50px;padding:24px 32px;border-top:3px solid #e2e8f0;text-align:center;color:#334155'>"
             f"<div style='font-size:16px;font-weight:700'>{esc(examiner)}</div>"
             f"<div style='font-size:13px;color:#64748b'>{esc(examiner_email)}</div>"
             f"<div style='font-size:12px;color:#94a3b8'>Generated {esc(datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'))} UTC "
             f"| {GENERATOR} | Author: {AUTHOR}</div>"
             "</footer></div></div></body></html>")
    return "\n".join(P)


def _portable_bundle(html_path: Path, audit_dir: Path, zip_path: Path) -> None:
    """Zip the report plus every locally referenced file for portable sharing."""
    html_text = _read(html_path)
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(html_path, html_path.name)
        seen = {html_path.name}
        from modules.core.layout import CaseLayout
        base = CaseLayout(audit_dir).run_dir
        max_bytes = 25 * 1024 * 1024
        for href in re.findall(r'href=["\']([^"\']+)["\']', html_text):
            href = html.unescape(href).strip()
            if not href or href.startswith(("#", "http://", "https://", "mailto:", "data:", "//")):
                continue
            p = (base / href).resolve(strict=False)
            try:
                p.relative_to(base)
            except ValueError:
                continue
            candidates: List[Path] = []
            if p.is_dir():
                candidates = [f for f in p.rglob("*") if f.is_file()]
            elif p.is_file():
                candidates = [p]
            for f in candidates:
                if f.is_symlink():
                    continue
                try:
                    if f.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
                arcname = str(f.relative_to(base))
                if arcname in seen:
                    continue
                seen.add(arcname)
                zf.write(f, arcname)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    ap.add_argument("--out", default=None, type=Path)
    ap.add_argument("--examiner", default="")
    ap.add_argument("--examiner-email", default="")
    ap.add_argument("--domain", default="dfir")
    ap.add_argument("--annotations", default=None, type=Path)
    ap.add_argument("--portable-bundle", default=None, type=Path)
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {args.audit_dir}", file=sys.stderr)
        return 2

    html_text = build(args.audit_dir, args.examiner, args.examiner_email, args.annotations)

    # Zero-broken-link validator: never write a report with dangling local links.
    broken = _validate_links(html_text, args.audit_dir)
    if broken:
        print(f"[ERROR] Refusing to write report: {len(broken)} broken link(s) detected:", file=sys.stderr)
        for b in broken[:20]:
            print(f"  - {b}", file=sys.stderr)
        return 2

    from modules.core.layout import CaseLayout
    layout = CaseLayout(args.audit_dir)
    out = args.out or layout.html_report
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_text, encoding="utf-8")
    print(f"HTML report written: {out}")

    if args.portable_bundle is not None:
        _portable_bundle(out, args.audit_dir, args.portable_bundle)
        print(f"Portable bundle written: {args.portable_bundle}")

    # --------------------------------------------------- two PDFs -----------
    from modules.core.pdf_report import (esc as pesc, pdf_filename, render_full_html_pdf,
                                         render_html_pdf, uniqueness, write_sha256_sidecar)

    try:
        fi = json.loads((layout.reports_files["findings_json"]).read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        fi = {}
    overall = int(fi.get("overall_score", 0) or 0)
    infected = any(f.get("confirmed") for f in fi.get("findings", []))
    verdict = "CONFIRMED INFECTION DETECTED" if infected else "No confirmed infection detected"
    try:
        case_id = json.loads(_read(layout.integrity_files["case_metadata"])).get("case_id") or args.audit_dir.name
    except Exception:
        case_id = args.audit_dir.name

    body = (f"<h1>DFIR — Executive Summary</h1>"
            f"<p><b>Case:</b> {pesc(case_id)}</p>"
            f"<p><b>Threat Verdict:</b> {pesc(verdict)}</p>"
            f"<p><b>Risk Score:</b> {pesc(overall)}/100</p>"
            f"<p><b>Examiner:</b> {pesc(args.examiner)}</p>"
            f"<p>The analysis was performed in a write-protected, read-only mode "
            f"(ISO/IEC 27037). The full technical report is in the accompanying "
            f"DFIR_REPORT.html file and its full-report PDF.</p>")

    uniq = uniqueness()
    pdf_dir = layout.pdf_reports_dir
    pdf_dir.mkdir(parents=True, exist_ok=True)
    exec_pdf = pdf_dir / pdf_filename("summary", args.domain, "dfir-executive-summary", args.examiner)
    full_pdf = pdf_dir / pdf_filename("report", args.domain, "dfir-full-report", args.examiner)
    if render_html_pdf("DFIR executive summary", body, exec_pdf, uniq,
                       author=AUTHOR, generator=GENERATOR,
                       description=META_DESCRIPTION, keywords=META_KEYWORDS):
        write_sha256_sidecar(exec_pdf)
        print(f"Executive PDF: {exec_pdf}")
    else:
        print("Executive PDF skipped (WeasyPrint missing).")
    uniq2 = uniqueness()
    if render_full_html_pdf(out, full_pdf, uniq2, author=AUTHOR):
        write_sha256_sidecar(full_pdf)
        print(f"Full report PDF: {full_pdf}")
    else:
        print("Full report PDF skipped (WeasyPrint missing).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
