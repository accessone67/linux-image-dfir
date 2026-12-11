#!/usr/bin/env python3
"""Consolidated findings index and risk score (v1.0.0).

Reads the whole forensic_audit_v4_* directory, scores each artifact and builds
a prioritized FINDINGS_INDEX.txt + findings_index.json. Scoring is 2-D
(Severity x Confidence): only structured counters count, and only CONFIRMED
evidence may reach the 85+ "confirmed infection" band.

Changelog:
  6.0.0 (2026-12-04) — 2D Severity x Confidence matrix; structured counters
                        only (ClamAV " FOUND", UID==0 && user!="root", CSV
                        NR>1, apt_indicators.json only, VT SKIPPED w/o key);
                        non-confirmed findings hard-capped below 85.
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
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

MODULE_SIGNAL: Dict[str, Tuple[str, int]] = {
    "auditd_attack_vectors.json": ("auditd", 90),
    "ssh_keys_changes.json": ("SSH keys", 90),
    "deep_reverse_shell_yara_hits.txt": ("reverse shells (YARA)", 90),
    "04_deep_reverse_shell_yara_hits.txt": ("reverse shells (YARA)", 90),
    "shell_hijack_indicators.txt": ("shell hijack", 85),
    "user_shell_hijack.txt": ("shell hijack", 85),
    "systemd_exec_audit.csv": ("systemd ExecStart", 80),
    "unpackaged_elf.csv": ("unpackaged ELF", 80),
    "high_entropy_elf.csv": ("high-entropy ELF", 85),
    "suspicious_rpath_elf.csv": ("RPATH anomalies", 75),
    "elf_anomalies.csv": ("ELF anomalies", 80),
    "dpkg_md5_anomalies.csv": ("dpkg md5 anomalies", 85),
    "timestomp_suspicious.csv": ("timestomping", 75),
    "custom_root_ca.csv": ("rogue Root CA", 80),
    "python_persistence_hooks.txt": ("Python persistence", 80),
    "rsyslog_logrotate_sabotage.txt": ("log sabotage", 75),
    "reverse_tunnel_and_c2_hits.txt": ("C2 / reverse tunnel", 85),
    "out_of_tree_or_unsigned_lkms.txt": ("unsigned LKM", 80),
    "uid_or_gid0_accounts.txt": ("UID 0 accounts", 75),
    "pam_suspicious_rules.txt": ("PAM suspicious rules", 75),
    "01_rmm_rat_and_tunnel_artifacts.txt": ("RMM/RAT", 80),
    "02_hidden_ssh_incron_xinetd_pm2.txt": ("hidden SSH/incron", 80),
    "01_ssh_bruteforce.txt": ("SSH brute-force", 70),
    "suspicious_files.json": ("suspicious files", 85),
    "01_clamav_full_scan.txt": ("ClamAV", 90),
    "02_yara_full_scan.txt": ("YARA", 90),
    "03_rootkit_scan.txt": ("rootkit scanners", 80),
    "01_process_accounting.txt": ("process accounting (pacct)", 70),
    "yara_builtin_hits.txt": ("YARA", 90),
    "yara_external_hits.txt": ("YARA", 90),
    "clamav_hits.txt": ("ClamAV", 90),
    "apt_indicators.txt": ("APT indicators", 90),
    "apt_indicators.json": ("APT indicators", 90),
    "virustotal_results.txt": ("VirusTotal threat intel", 95),
    "reverse_shells.json": ("reverse shells", 90),
    "elastic_behavior_matches.json": ("Elastic behavior", 90),
    "exposed_secrets.json": ("exposed secrets", 85),
    "physical_location_artifacts.json": ("physical location", 70),
    "hidden_persistence.json": ("hidden persistence", 80),
    "enterprise_identity.json": ("enterprise identity", 75),
    "sbom_cve_report.json": ("SBOM/CVE", 70),
    "obfuscated_scripts.json": ("obfuscated scripts", 85),
    "desktop_artifacts.json": ("desktop artifacts", 65),
}

ATTACK_MAP: Dict[str, List[str]] = {
    "auditd": ["T1059", "T1070"], "SSH keys": ["T1098", "T1021.004"],
    "reverse shells (YARA)": ["T1059", "T1071"], "shell hijack": ["T1546.004"],
    "systemd ExecStart": ["T1543.002"], "unpackaged ELF": ["T1105"],
    "high-entropy ELF": ["T1027"], "RPATH anomalies": ["T1574.006"],
    "dpkg md5 anomalies": ["T1554"], "timestomping": ["T1070.006"],
    "rogue Root CA": ["T1553.004"], "Python persistence": ["T1546"],
    "log sabotage": ["T1070"], "C2 / reverse tunnel": ["T1572", "T1071"],
    "unsigned LKM": ["T1547.006"], "UID 0 accounts": ["T1078"],
    "PAM suspicious rules": ["T1556.003"], "RMM/RAT": ["T1219"],
    "suspicious files": ["T1105", "T1204"], "ClamAV": ["T1204"],
    "YARA": ["T1204"], "rootkit scanners": ["T1014"],
    "process accounting (pacct)": ["T1059"], "APT indicators": ["T1059", "T1071"],
    "VirusTotal threat intel": ["T1204"],
    "reverse shells": ["T1059", "T1071"], "Elastic behavior": ["T1059", "T1071"],
    "exposed secrets": ["T1552"], "physical location": ["T1016", "T1091"],
    "hidden persistence": ["T1547"], "enterprise identity": ["T1556", "T1078"],
    "SBOM/CVE": ["T1190"], "obfuscated scripts": ["T1027", "T1140"],
    "desktop artifacts": ["T1213"],
}

SEV_COUNT_RE = re.compile(r"SUMMARY:\s*HIGH=(\d+)\s*MEDIUM=(\d+)\s*LOW=(\d+)", re.I)

# Known text finding outputs: one non-empty line == one structured entry.
TEXT_FINDING_FILES = {
    "out_of_tree_or_unsigned_lkms.txt", "pam_suspicious_rules.txt",
    "01_rmm_rat_and_tunnel_artifacts.txt", "02_hidden_ssh_incron_xinetd_pm2.txt",
    "01_ssh_bruteforce.txt", "03_rootkit_scan.txt",
    "python_persistence_hooks.txt", "rsyslog_logrotate_sabotage.txt",
    "reverse_tunnel_and_c2_hits.txt", "deep_reverse_shell_yara_hits.txt",
    "04_deep_reverse_shell_yara_hits.txt",
    "shell_hijack_indicators.txt", "user_shell_hijack.txt",
}

# 2D score matrix caps: a finding's confidence caps how high it may score.
# Only CONFIRMED evidence may reach 85+ (the "confirmed infection" band).
CONFIDENCE_CAP = {"confirmed": 100, "high": 84, "medium": 59, "low": 39}

_PUA_RE = re.compile(r"(?:^|\.)(PUA|UNOFFICIAL|SANDBOX|HEURISTICS?)\b", re.I)


def _clamav_hit_signature(line: str) -> Optional[str]:
    """Return the signature name of a real clamscan/clamdscan FOUND line, else None."""
    m = re.search(r":\s*([^:]+?)\s+FOUND\s*$", line)
    if not m:
        # --infected output may omit the path prefix: "Signature FOUND"
        m = re.search(r"^([^:]+?)\s+FOUND\s*$", line)
    if not m:
        return None
    return m.group(1).strip()


def _clamav_is_real(line: str) -> bool:
    sig = _clamav_hit_signature(line)
    return bool(sig) and not _PUA_RE.search(sig)


def _structured_counts(path: Path, text: str) -> Tuple[int, int, int, int]:
    """Return (high, medium, low, lines) from STRUCTURED counters only.

    Never scores on file size / non-empty lines alone.
    """
    name = path.name
    lines = [l for l in text.splitlines() if l.strip()]

    # Rootkit scanners: only real "INFECTED" lines are findings. chkrootkit's
    # clean "not infected" / "nothing found" prose must never count.
    if name == "03_rootkit_scan.txt":
        n = sum(1 for l in lines
                if re.search(r"\bINFECTED\b", l)
                and not re.search(r"(?i)\bnot\s+infected\b", l))
        return n, 0, 0, len(lines)

    # APT indicators: the JSON is authoritative; the .txt is a duplicate and
    # is never scored independently.
    if name == "apt_indicators.json":
        try:
            d = json.loads(text)
            c = d.get("counts", {}) if isinstance(d, dict) else {}
            return (int(c.get("confirmed", 0) or 0),
                    int(c.get("suspicious", 0) or 0),
                    int(c.get("yara_false_positives", 0) or 0),
                    len(lines))
        except (json.JSONDecodeError, AttributeError, TypeError):
            return 0, 0, 0, 0
    if name == "apt_indicators.txt":
        return 0, 0, 0, 0

    # VirusTotal: SKIPPED / NOT RUN when no API key was set.
    if name == "virustotal_results.txt":
        if (re.search(r"API key:\s*(MISSING|NOT SET|NONE)", text, re.I)
                or re.search(r"queried:\s*0\b", text, re.I)):
            return 0, 0, 0, 0
        m = re.search(r"MALICIOUS=(\d+).*?SUSPICIOUS=(\d+)", text, re.I)
        if m:
            return int(m.group(1)), int(m.group(2)), 0, len(lines)
        return 0, 0, 0, len(lines)

    # YARA: count ONLY real match lines "<rule_name> /path/..." — never the
    # "=== LAYER ===", "=== YARA VERSION ===" or "(missing ...)" header lines.
    if "yara" in name:
        hits = sum(1 for l in lines if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s+/\S+", l))
        return hits, 0, 0, len(lines)

    # ClamAV: only real " FOUND" hits count (PUA / heuristic signatures excluded).
    if "clamav" in name:
        found = sum(1 for l in lines if _clamav_is_real(l))
        return found, 0, 0, len(lines)

    # UID/GID 0 accounts: only UID==0 with a user other than "root".
    if name == "uid_or_gid0_accounts.txt":
        n = 0
        for l in lines:
            if not l.startswith("UID0:"):
                continue
            parts = l.split(":")
            # "UID0: <user>:<pw>:<uid>:..." -> parts[0]="UID0", parts[1]=user, parts[3]=uid
            if len(parts) >= 4 and parts[3] == "0" and parts[1].strip() != "root":
                n += 1
        return n, 0, 0, len(lines)

    # CSV: data rows only (NR > 1 — the first line is a header).
    if path.suffix == ".csv":
        return max(0, len(lines) - 1), 0, 0, len(lines)

    # JSON finding outputs: count real entries, never file size.
    if path.suffix == ".json":
        try:
            d = json.loads(text)
        except json.JSONDecodeError:
            return 0, 0, 0, len(lines)
        if not isinstance(d, dict):
            return 0, 0, 0, len(lines)
        # reverse_shells.json: confirmed_lines are confirmed reverse shells,
        # suspicious_lines are medium-severity signals.
        if name == "reverse_shells.json":
            c = int(d.get("confirmed_lines", 0) or 0)
            s = int(d.get("suspicious_lines", 0) or 0)
            return c, s, 0, len(lines)
        # Structured JSON counterparts are authoritative over their .txt prose.
        if name == "auditd_attack_vectors.json":
            return (int(d.get("HIGH", 0) or 0), int(d.get("MEDIUM", 0) or 0), 0,
                    len(d.get("findings", []) or []))
        if name == "ssh_keys_changes.json":
            n = len(d.get("findings", []) or []) + len(d.get("suspicious_options", []) or [])
            return n, 0, 0, len(lines)
        if name == "suspicious_files.json":
            fs = d.get("findings", []) or []
            h = sum(1 for f in fs if (f or {}).get("severity") == "HIGH")
            m = sum(1 for f in fs if (f or {}).get("severity") == "MEDIUM")
            lo = len(fs) - h - m
            return h, m, lo, len(fs)
        # Secondary-scanner JSONs: sum only their curated signal lists so clean
        # systems (empty lists) never produce a finding.
        if name == "hidden_persistence.json":
            keys = ("grub_security_params", "modprobe_install_hooks", "udev_run_rules",
                    "php_auto_prepend", "sudoers_nopasswd", "gpg_agent_pinentry")
            n = sum(len(d.get(k, []) or []) for k in keys)
            return 0, 0, n, len(lines)
        if name == "enterprise_identity.json":
            n = len(d.get("gpg_agent_pinentry", []) or [])
            return n, 0, 0, len(lines)
        if name == "desktop_artifacts.json":
            n = sum(len(d.get(k, []) or []) for k in
                    ("recently_used", "trash", "remmina", "filezilla", "thunderbird"))
            return 0, 0, n, len(lines)
        if name == "physical_location_artifacts.json":
            # Informational telemetry (USB/Wi-Fi/DHCP history) — never a HIGH.
            net = d.get("network_location") or {}
            n = sum(len(d.get(k, []) or []) for k in
                    ("usb_history", "bluetooth_pairings"))
            n += len(net.get("wifi_connections", []) or [])
            n += len(net.get("dhcp_leases", []) or [])
            return 0, 0, n, len(lines)
        for key in ("findings", "matches", "connections", "messages", "usb_history",
                    "cisa_kev_matches", "bluetooth_pairings", "cups_print_history"):
            if isinstance(d.get(key), list):
                return len(d[key]), 0, 0, len(lines)
        for key in ("exposed_secrets_count", "obfuscated_scripts_count",
                    "connection_count", "rules_evaluated", "anachronism_count"):
            if key in d:
                return int(d.get(key) or 0), 0, 0, len(lines)
        return 0, 0, 0, len(lines)

    # Known text finding outputs: each non-empty line is one structured entry.
    if name in TEXT_FINDING_FILES:
        n = sum(1 for l in lines if l and not l.startswith(("===", "---", "#", "Generated")))
        return n, 0, 0, len(lines)

    # Structured HIGH=/MEDIUM=/LOW= summary block.
    m = SEV_COUNT_RE.search(text)
    if m:
        return int(m.group(1)), int(m.group(2)), int(m.group(3)), len(lines)

    # No structured counters: the file contributes no severity signal.
    return 0, 0, 0, len(lines)


def _structured_confirmed(path: Path, text: str, high: int) -> bool:
    """Structured confirmation only (no loose substring heuristics)."""
    name = path.name
    if name == "apt_indicators.json":
        return high > 0
    if name == "reverse_shells.json":
        try:
            d = json.loads(text)
            return int(d.get("confirmed_lines", 0) or 0) > 0
        except (json.JSONDecodeError, AttributeError, TypeError, ValueError):
            return False
    if "clamav" in name:
        for l in text.splitlines():
            if _clamav_is_real(l):
                return True
        return False
    # `[MALICIOUS]` is authoritative ONLY in VirusTotal output — never let
    # arbitrary text containing the marker trigger CONFIRMED INFECTION.
    if name in ("virustotal_results.txt", "virustotal_results.json"):
        return bool(re.search(r"\[MALICIOUS\]", text))
    return False


def _confidence(confirmed: bool, high: int, med: int, low: int) -> str:
    if confirmed:
        return "confirmed"
    if high > 0 or med > 0:
        return "high"
    if low > 0:
        return "medium"
    return "low"


def _compute_score(base: int, high: int, med: int, confidence: str) -> int:
    counter = min(high * 3, 30) + min(med, 10)
    if confidence == "confirmed":
        return max(85, min(100, base + counter))
    # Discount the heuristic base by confidence so a low-confidence artifact can
    # never enter the confirmed band (85+).
    if confidence == "high":
        base = (base * 3) // 4
    elif confidence == "medium":
        base = base // 2
    else:  # low
        base = base // 3
    return min(CONFIDENCE_CAP[confidence], base + counter)


def _signal_score(path: Path) -> Tuple[int, int, int, int, int, bool, str, str]:
    # Direct filename lookup (never substring-scan the full path, which could
    # accidentally match a directory or unrelated file).
    hit = MODULE_SIGNAL.get(path.name)
    base = 0
    cat = "other"
    if hit:
        cat, base = hit
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        text = ""
    high, med, low, lines = _structured_counts(path, text)
    confirmed = _structured_confirmed(path, text, high)
    conf = _confidence(confirmed, high, med, low)
    # An artifact with zero structured findings contributes nothing, no matter
    # how high its base weight is — "Findings: 0" / "nothing found" must score 0.
    if not confirmed and high == 0 and med == 0 and low == 0:
        score = 0
    else:
        score = _compute_score(base, high, med, conf)
    return score, high, med, low, lines, confirmed, cat, conf


def _classify(confirmed: bool, confidence: str, severity: str) -> str:
    """Map a finding to HIGH/MEDIUM/LOW from confidence + severity aggressiveness."""
    sev = (severity or "HIGH").upper()
    if confirmed:
        return "HIGH"
    if confidence == "high":
        return "HIGH" if sev != "LOW" else "MEDIUM"
    if confidence == "medium":
        return "MEDIUM" if sev != "LOW" else "LOW"
    return "LOW"


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    ap.add_argument("--severity", default="HIGH", help="Detection severity: HIGH (default), MEDIUM, LOW")
    args = ap.parse_args(argv)
    audit_dir = args.audit_dir
    if not audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {audit_dir}", file=sys.stderr)
        return 2
    from modules.core.layout import CaseLayout
    _L = CaseLayout(audit_dir)
    # v6.1 scans ONLY the canonical artifacts/ tree; legacy scans the audit dir.
    # (When a fresh run dir has no artifacts/ yet, fall back to the audit dir.)
    scan_root = _L.artifacts_dir if _L.artifacts_dir.is_dir() else _L.audit_dir
    index_dir = _L.artifact_dir("index")
    base_for_rel = _L.run_dir if not _L.is_legacy else _L.audit_dir
    # Raw/telemetry dirs and inventory files that can contain the pattern text
    # of a real finding but are NOT findings themselves.
    SKIP_DIRS = {"14_timelines", "22_carved_files"}
    SKIP_DIR_PARTS = {
        ("07_logs_antiforensics", "logs"),
        ("01_integrity", "logs"),
    }
    SKIP_FILES = {
        "MODULE_EXECUTION_AUDIT.csv", "collection.log", "dpkg_files_inventory.txt",
        "isoinfo_listing.txt", "offline_journald.txt", "volatile_carving_hits.csv",
    }
    MAX_BYTES = 16 * 1024 * 1024  # 16 MiB — never read_text() anything bigger

    findings: List[Dict[str, Any]] = []
    for p in sorted(scan_root.rglob("*")):
        try:
            if not (p.is_file() and p.suffix in (".txt", ".csv", ".log", ".json")): continue
            if p.stat().st_size > MAX_BYTES: continue
            if not _L.is_legacy and p.is_relative_to(index_dir): continue
            parts = p.relative_to(scan_root).parts
            if any(part in SKIP_DIRS for part in parts): continue
            if any(all(seg in parts for seg in combo) for combo in SKIP_DIR_PARTS): continue
            if p.name in SKIP_FILES: continue
        except OSError: continue
        if "evidence_manifest" in p.name or p.name.startswith("."): continue
        # The index must never score its own outputs or run metadata.
        if p.name in {"FINDINGS_INDEX.txt", "findings_index.json", "AI_CONTEXT_COMPACT.json",
                      "case_metadata.json", "run_metrics.json", "analyst_review_summary.json",
                      "TRIAGE_SUMMARY.txt", "FINAL_SUMMARY.txt"}: continue
        score, high, med, low, lines, confirmed, cat, conf = _signal_score(p)
        if score >= 40 or confirmed:
            sev = _classify(confirmed, conf, args.severity)
            findings.append({"file": str(p.relative_to(base_for_rel)), "category": cat,
                             "severity": sev, "score": score, "high": high, "medium": med,
                             "low": low, "lines": lines, "confirmed": confirmed,
                             "confidence": conf,
                             "attack": ATTACK_MAP.get(cat, [])})
    findings.sort(key=lambda x: (-int(x.get("confirmed", False)), -x["score"], x["file"]))
    for i, f in enumerate(findings, 1):
        f["finding_id"] = f"F-{i:03d}"
    confirmed_n = sum(1 for f in findings if f.get("confirmed"))
    # 2D matrix: only CONFIRMED findings lift the overall score into the 85+
    # band. Heuristics alone can never reach "CONFIRMED INFECTION".
    if confirmed_n > 0:
        overall = min(100, 85 + confirmed_n * 5)
    else:
        overall = max([f["score"] for f in findings], default=0)
    now = datetime.now(timezone.utc).isoformat()
    lines = ["=" * 92, " CONSOLIDATED FINDINGS INDEX AND RISK SCORE", "=" * 92,
             f" Generated (UTC): {now}", f" Audit dir: {_L.audit_dir}",
             f" Findings: {len(findings)}",
             f" OVERALL RISK SCORE: {overall}/100  "
             f"({'CONFIRMED INFECTION' if overall >= 85 else 'NO CONFIRMED INFECTION (heuristic signals only)'})", ""]
    for sev in ("HIGH", "MEDIUM", "LOW"):
        group = [f for f in findings if f["severity"] == sev]
        if not group: continue
        lines.append(f"[{sev}] ({len(group)})")
        for f in group:
            lines.append(f"  {f['score']:>3}/100  {f['category']:<28} {f['file']}  "
                         f"H={f['high']} M={f['medium']} L={f['low']} {'[CONFIRMED]' if f['confirmed'] else ''}")
        lines.append("")
    _L.reports_files["findings_txt"].parent.mkdir(parents=True, exist_ok=True)
    _L.reports_files["findings_json"].parent.mkdir(parents=True, exist_ok=True)
    _L.reports_files["findings_txt"].write_text("\n".join(lines) + "\n", encoding="utf-8")
    _L.reports_files["findings_json"].write_text(json.dumps(
        {"generated_utc": now, "schema_version": "1.0.0", "toolkit_version": "1.0.0",
         "overall_score": overall, "severity": (args.severity or "HIGH").upper(),
         "findings": findings},
        ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"status": "OK", "overall_score": overall, "findings": len(findings),
                      "confirmed": confirmed_n}))
    return 0

if __name__ == "__main__":
    sys.exit(main())
