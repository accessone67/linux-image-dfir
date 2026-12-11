#!/usr/bin/env python3
"""APT-specific indicators (v1.0.0).

Reads already-collected DFIR artifacts from the audit directory and detects APT
attack patterns:

  1) LOLBin / download-and-execute  (curl|bash, wget|sh, /dev/tcp, nc -e, base64 -d)
  2) Reverse shell / C2 commands
  3) Data exfiltration (archives, large files, browser downloads)
  4) Beacon / repeated connections (IP statistics)
  5) Timeline correlation (suspicious file mtime vs Plaso events)
  6) Credential exfiltration (SSH private keys, browser credentials)

Results are split into:
  - "confirmed"  = strong, confirmable indicators (e.g. /dev/tcp, nc -e)
  - "suspicious" = heuristic, require manual review

Output: <audit>/25_apt_indicators/apt_indicators.json + apt_indicators.txt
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
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from modules.core.dfir_core import iter_evidence_files

# Strong (100% confirmable) patterns — ONLY clear reverse-shell commands.
# NOTE: curl|sh and wget|sh are also used by legitimate installers (sdkman, nvm,
# rvm ...), so they are NOT confirmed indicators, only heuristics.
CONFIRMED_PATTERNS = [
    (re.compile(r"/dev/tcp/", re.I), "reverse shell (/dev/tcp)"),
    (re.compile(r"bash\s+-i\s*>&\s*/dev/tcp", re.I), "interactive reverse shell"),
    (re.compile(r"\bnc\s+-[a-z]*e\s+\S+\s+\S+", re.I), "netcat reverse shell"),
    (re.compile(r"\bncat\s+-[a-z]*e\s", re.I), "ncat reverse shell"),
]

SUSPICIOUS_PATTERNS = [
    (re.compile(r"curl\s+[^|]*\|\s*(ba)?sh", re.I), "LOLBin curl|sh"),
    (re.compile(r"wget\s+[^|]*-O\s*-\s*\|\s*(ba)?sh", re.I), "LOLBin wget|sh"),
    (re.compile(r"base64\s+-d|base64\s+--decode", re.I), "base64 decode"),
    (re.compile(r"chmod\s+\+x\s+/tmp|chmod\s+777\s+/tmp", re.I), "execution in /tmp"),
    (re.compile(r"useradd|usermod\s+-aG\s+sudo|adduser", re.I), "user creation / privilege escalation"),
    (re.compile(r"crontab\s+-|@reboot", re.I), "cron persistence"),
    (re.compile(r"ssh-keygen|ssh-keyscan", re.I), "SSH key activity"),
    (re.compile(r"meterpreter|msfvenom|msfconsole", re.I), "Metasploit artifact"),
    (re.compile(r"cobalt\s*strike", re.I), "Cobalt Strike"),
    (re.compile(r"mimikatz|procmon|procdump", re.I), "known APT tool"),
]

EXFIL_ARCHIVE = (".zip", ".tar", ".tar.gz", ".tgz", ".7z", ".rar", ".gz", ".bz2", ".xz")
LARGE_FILE_MIN = 10 * 1024 * 1024  # 10 MB


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _scan_texts(audit_dir: Path, patterns, kind: str) -> List[Dict[str, str]]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    hits: List[Dict[str, str]] = []
    seen: set = set()
    max_size = 5 * 1024 * 1024

    if L.is_legacy:
        scan_root = L.audit_dir
        skip_domains: set = set()
        skip_names: set = set()
    else:
        scan_root = L.artifacts_dir if L.artifacts_dir.is_dir() else L.audit_dir
        skip_domains = {"antivirus", "apt_indicators", "compromise_hunt",
                        "elastic_behavior", "index"}
        skip_names = {"obfuscated_scripts.json", "confirmed_reverse_shells.txt",
                      "suspicious_reverse_shells.txt", "reverse_shell_report.txt"}

    for p in scan_root.rglob("*"):
        if p.suffix.lower() not in (".txt", ".csv", ".log", ".json", ".sh"):
            continue
        if "evidence_manifest" in p.name or "suspicious_files.json" in p.name:
            continue
        if p.name == "timeline.csv" or "22_carved_files" in p.parts:
            continue
        if not L.is_legacy:
            rel_parts = p.relative_to(scan_root).parts
            if rel_parts and rel_parts[0] in skip_domains:
                continue
            if p.name in skip_names:
                continue
        else:
            # skip report/output files that merely QUOTE the patterns (self-reference)
            if any(x in p.parts for x in ("01_integrity", "07_logs_antiforensics", "13_yara_clamav",
                                          "24_antivirus", "25_apt_indicators", "26_compromise_hunt",
                                          "27_reverse_shells", "30_elastic_behavior",
                                          "36_obfuscated_scripts")):
                continue
        if p.name in ("FINDINGS_INDEX.txt", "apt_indicators.txt", "attack_timeline.txt",
                      "suspicious_files.txt", "iocs.json", "virustotal_results.txt"):
            continue
        try:
            if not p.is_file() or p.stat().st_size > max_size:
                continue
        except OSError:
            continue
        for line_no, line in enumerate(_read(p).splitlines(), 1):
            for rx, desc in patterns:
                m = rx.search(line)
                if m:
                    key = (str(p), desc, line.strip()[:200])
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append({"kind": kind, "pattern": desc,
                                 "file": str(p.relative_to(L.audit_dir)),
                                 "line": line_no, "match": line.strip()[:300]})
                    break
    return hits


# YARA rule names that indicate a REAL threat vs generic string noise.
YARA_CONFIRMED_RULES = re.compile(
    r"(?i)(ReverseShell|WebShell|Ransomware|Cryptominer|Miner|Botnet|Backdoor|CobaltStrike|Sliver|Mimikatz)"
)
# Known false-positive targets: binaries with built-in features, crypto tools.
YARA_FP_TARGETS = re.compile(
    r"(?i)(/usr/bin/bash|/bin/bash|flatpak|testssl|libccid|gtkhash|conky|cipher-mapping|tls_data|exim4|grub\.d|asciidoc|graphviz|libreoffice|GOST)"
)

def _parse_yara_hits(audit_dir: Path) -> Tuple[List[Dict[str, str]], Dict[str, int], List[Tuple[str, int]]]:
    """Parse YARA hit files; classify each hit and compute noise telemetry.

    Returns (hits, noisy_rules, top_noisiest):
      - hits: list of hit dicts (kind = suspicious | false_positive)
      - noisy_rules: {rule_name: distinct_file_count} for rules matching >100 files
      - top_noisiest: [(rule_name, count), ...] top 10 by distinct file count

    YARA ``-s`` output is parsed line-by-line: a new block starts with a line
    ``RuleName /path``; the ``0x<hex>:$<var>: content`` offset lines belong to
    the previous block and are NEVER mistaken for ``/path`` file headers.
    """
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    hits: List[Dict[str, str]] = []
    rule_files: Counter = Counter()
    for ad in L.artifact_dirs("antivirus"):
        for fname in ("yara_builtin_hits.txt", "yara_external_hits.txt", "02_yara_full_scan.txt"):
            p = ad / fname
            if not p.is_file():
                continue
            current_rule = None
            current_path = None
            current_strings: List[str] = []
            for line in _read(p).splitlines():
                line = line.rstrip()
                # Offset/string line: "0x4a:$p2: credential" — belongs to current block.
                if re.match(r"^0x[0-9a-fA-F]+:\$", line):
                    if current_rule is not None:
                        content = re.sub(r"^0x[0-9a-fA-F]+:\$[^:]*:\s*", "", line)
                        current_strings.append(content)
                    continue
                # New block header: "RuleName /path" (rule name is never "0x...").
                m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s+(/\S.*)$", line)
                if m:
                    if current_rule is not None and current_path is not None:
                        hits.append(_yara_hit(current_rule, current_path, current_strings))
                    current_rule = m.group(1)
                    current_path = m.group(2)
                    current_strings = []
                    rule_files[current_rule] += 1
                    continue
                if current_rule is not None and line.strip():
                    current_strings.append(line.strip())
            if current_rule is not None and current_path is not None:
                hits.append(_yara_hit(current_rule, current_path, current_strings))

    # Noise telemetry: a rule matching >100 distinct files is NOISY_RULE.
    noisy = {r: n for r, n in rule_files.items() if n > 100}
    top = rule_files.most_common(10)
    return hits, noisy, top


def _yara_hit(rule: str, path: str, strings: List[str]) -> Dict[str, str]:
    is_fp_target = bool(YARA_FP_TARGETS.search(path)) or bool(YARA_FP_TARGETS.search(" ".join(strings)))
    # YARA string matches are heuristic — they go to "suspicious", never "confirmed".
    verdict = "false_positive" if is_fp_target else "suspicious"
    return {
        "kind": verdict,
        "pattern": rule,
        "file": path.lstrip("/"),
        "line": 0,
        "match": " | ".join(strings[:8]),
    }


def _find_exfil(audit_dir: Path) -> List[Dict[str, str]]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    hits: List[Dict[str, str]] = []
    scan_dirs = list(L.artifact_dirs("user_apps")) + [L.raw_subdir("carved"), L.raw_subdir("swap")]
    for base in scan_dirs:
        if not base.is_dir() or base.is_symlink():
            continue
        for p in iter_evidence_files(L.audit_dir, base):
            try:
                sz = p.stat().st_size
            except OSError:
                continue
            name = p.name.lower()
            if name.endswith(EXFIL_ARCHIVE) or sz >= LARGE_FILE_MIN:
                hits.append({"kind": "exfil", "pattern": "archive/large file",
                             "file": str(p.relative_to(L.audit_dir)),
                             "line": 0, "match": f"size={sz}"})
    return hits


def _find_beacon(audit_dir: Path) -> List[Dict[str, str]]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    hits: List[Dict[str, str]] = []
    ip_re = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
    cnt: Counter = Counter()
    ip_base: Dict[str, Path] = {}
    for base in L.artifact_dirs("network"):
        if not base.is_dir() or base.is_symlink():
            continue
        for p in iter_evidence_files(L.audit_dir, base):
            if p.suffix.lower() not in (".txt", ".log", ".csv"):
                continue
            for line in _read(p).splitlines():
                for ip in ip_re.findall(line):
                    if ip.startswith("127.") or ip == "0.0.0.0" or ip.startswith("255."):
                        continue
                    cnt[ip] += 1
                    ip_base.setdefault(ip, base)
    for ip, n in cnt.most_common(20):
        if n >= 5:
            b = ip_base.get(ip, L.audit_dir)
            hits.append({"kind": "beacon", "pattern": "repeated connection",
                         "file": str(b.relative_to(L.audit_dir)) + "/", "line": 0,
                         "match": f"{ip} appeared {n} times"})
    return hits


def _timeline_correlation(audit_dir: Path) -> List[Dict[str, str]]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    hits: List[Dict[str, str]] = []
    susp = L.find_artifact("filesystem", "suspicious_files.json")
    if susp is None:
        susp = L.audit_dir / "23_suspicious_files" / "suspicious_files.json"
    if not susp.is_file():
        return hits
    data = {}
    try:
        data = json.loads(_read(susp))
    except Exception:
        return hits
    findings = data.get("findings", []) or []
    tl_dates = set()
    tl = L.raw_subdir("timelines") / "timeline.csv"
    if tl.is_file():
        try:
            with tl.open(encoding="utf-8", errors="ignore") as fh:
                for i, line in enumerate(fh):
                    if i > 50000:
                        break
                    m = re.match(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})", line)
                    if m:
                        tl_dates.add(m.group(1))
        except OSError:
            pass
    for f in findings[:500]:
        mt = (f.get("mtime") or "")[:10]
        if mt and mt in tl_dates:
            hits.append({"kind": "timeline", "pattern": "mtime matches timeline",
                         "file": f.get("path", ""), "line": 0, "match": f"mtime={mt}"})
    return hits


def _credential_exfil(audit_dir: Path) -> List[Dict[str, str]]:
    from modules.core.layout import CaseLayout
    L = CaseLayout(audit_dir)
    hits: List[Dict[str, str]] = []
    creds: List[Tuple[Path, str]] = []
    for net in L.artifact_dirs("network"):
        d = net / "01_ssh_remote_access"
        if d.is_dir():
            creds.append((d, "SSH private keys"))
    for d in L.artifact_dirs("user_apps"):
        creds.append((d, "browser data"))
    for d in L.artifact_dirs("auth_identity"):
        creds.append((d, "auth/PAM artifacts"))
    for d, label in creds:
        if not d.is_dir() or d.is_symlink():
            continue
        n = sum(1 for _ in iter_evidence_files(L.audit_dir, d))
        if n:
            hits.append({"kind": "credential", "pattern": label,
                         "file": str(d.relative_to(L.audit_dir)), "line": 0, "match": f"{n} files"})
    return hits


def run(audit_dir: Path) -> Dict[str, Any]:
    confirmed = _scan_texts(audit_dir, CONFIRMED_PATTERNS, "confirmed")
    suspicious = _scan_texts(audit_dir, SUSPICIOUS_PATTERNS, "suspicious")
    suspicious += _find_exfil(audit_dir)
    suspicious += _find_beacon(audit_dir)
    suspicious += _timeline_correlation(audit_dir)
    suspicious += _credential_exfil(audit_dir)

    yara_hits, noisy_rules, top_noisiest = _parse_yara_hits(audit_dir)
    yara_fp = [h for h in yara_hits if h["kind"] == "false_positive"]
    yara_suspicious = [h for h in yara_hits if h["kind"] != "false_positive"]
    # YARA hits are heuristic string matches → suspicious, never confirmed
    suspicious += yara_suspicious

    return {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "confirmed": confirmed,
        "suspicious": suspicious,
        "yara_false_positives": yara_fp,
        "yara_noise": {
            "noisy_rules": noisy_rules,
            "top_noisiest": [list(t) for t in top_noisiest],
        },
        "counts": {"confirmed": len(confirmed), "suspicious": len(suspicious),
                   "yara_false_positives": len(yara_fp),
                   "noisy_rules": len(noisy_rules)},
    }


def _write(audit_dir: Path, data: Dict[str, Any]) -> None:
    from modules.core.layout import CaseLayout
    outdir = CaseLayout(audit_dir).artifact_dir("apt_indicators")
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "apt_indicators.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = ["APT-SPECIFIC INDICATORS",
             f"Generated (UTC): {data['generated_utc']}",
             f"Confirmed: {data['counts']['confirmed']} | Suspicious: {data['counts']['suspicious']}",
             ""]
    if data["confirmed"]:
        lines.append("=" * 90)
        lines.append("[CONFIRMED] strong indicators")
        lines.append("=" * 90)
        for h in data["confirmed"]:
            lines.append(f"  {h['pattern']}")
            lines.append(f"    file: {h['file']}:{h['line']}")
            lines.append(f"    content: {h['match']}")
            lines.append("")
    else:
        lines.append("[CONFIRMED] No 100% confirmed APT indicators detected.")
        lines.append("")
    if data["suspicious"]:
        lines.append("=" * 90)
        lines.append("[SUSPICIOUS] heuristic indicators")
        lines.append("=" * 90)
        for h in data["suspicious"][:200]:
            lines.append(f"  {h['pattern']}")
            lines.append(f"    file: {h['file']}:{h['line']}")
            lines.append(f"    content: {h['match']}")
            lines.append("")

    if data.get("yara_false_positives"):
        lines.append("=" * 90)
        lines.append("[YARA FALSE POSITIVES] matched binaries/crypto tools — NOT a compromise")
        lines.append("=" * 90)
        for h in data["yara_false_positives"][:100]:
            lines.append(f"  {h['pattern']}  →  {h['file']}")
            lines.append(f"    matched: {h['match'][:200]}")
            lines.append("")

    noise = data.get("yara_noise", {})
    top = noise.get("top_noisiest", [])
    if top:
        lines.append("=" * 90)
        lines.append("[YARA NOISE] top 10 noisiest rules (>100 clean-file hits => NOISY_RULE)")
        lines.append("=" * 90)
        for rule, n in top:
            mark = "  [NOISY_RULE]" if n > 100 else ""
            lines.append(f"  {n:>6} hits  {rule}{mark}")
        lines.append("")

    (outdir / "apt_indicators.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {args.audit_dir}", file=sys.stderr)
        return 2
    data = run(args.audit_dir)
    _write(args.audit_dir, data)
    print(json.dumps(data["counts"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
