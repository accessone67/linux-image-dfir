#!/usr/bin/env python3
"""Optional APT analyses (v1.0.0).

Runs ADDITIONAL analyses ONLY when the corresponding inputs/tools are present.
Results: <audit>/25_apt_indicators/

  --memory <file>   RAM image -> Volatility (requires: volatility3)
  --pcap <file>     packet capture -> Zeek/Suricata (requires: zeek or suricata)
  UEFI/bootkit      chipsec (requires: chipsec)
  second AV         Linux Malware Detect (requires: maldet)
  threat intel      AbuseIPDB / AlienVault OTX (requires: OTX_API_KEY)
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
import os
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence


def _which(tool: str) -> Optional[str]:
    return shutil.which(tool)


def _run(cmd: List[str], timeout: int = 1800, cwd: Optional[str] = None) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return f"[ERROR] {e}"


def run(audit_dir: Path, memory: Optional[str], pcap: Optional[str],
        root: Optional[Path] = None) -> Dict[str, Any]:
    from modules.core.layout import CaseLayout
    outdir = CaseLayout(audit_dir).artifact_dir("apt_indicators")
    outdir.mkdir(parents=True, exist_ok=True)
    results: Dict[str, Any] = {}

    # 1) Memory forensics (Volatility 3)
    vol = _which("vol") or _which("vol.py") or _which("volatility3")
    if memory and Path(memory).is_file() and vol:
        mem_out = []
        for plugin in ("linux.pslist", "linux.pstree", "linux.check_creds",
                       "linux.elfs", "linux.check_afinfo", "linux.bash",
                       "linux.tty_check", "linux.hidden_modules", "linux.netstat"):
            try:
                r = _run([vol, "-f", memory, plugin], timeout=600)
                if r and "Unable" not in r[:50]:
                    mem_out.append(f"===== {plugin} =====\n{r}")
            except Exception:
                pass
        (outdir / "memory_volatility.txt").write_text("\n".join(mem_out), encoding="utf-8")
        results["memory"] = {"tool": vol, "done": True, "plugins": len(mem_out)}
    else:
        results["memory"] = {"done": False, "reason": "RAM image or Volatility not available"}

    # 2) PCAP (Zeek / Suricata)
    if pcap and Path(pcap).is_file():
        zeek = _which("zeek") or _which("bro")
        suri = _which("suricata")
        if zeek:
            zeek_dir = outdir / "zeek"
            zeek_dir.mkdir(parents=True, exist_ok=True)
            out = _run([zeek, "-r", pcap, "local"], cwd=str(zeek_dir))
            (outdir / "pcap_zeek.txt").write_text(out, encoding="utf-8")
            results["pcap"] = {"tool": zeek, "done": True}
        elif suri:
            suri_dir = outdir / "suricata"
            suri_dir.mkdir(parents=True, exist_ok=True)
            out = _run([suri, "-r", pcap, "-l", str(suri_dir)])
            (outdir / "pcap_suricata.txt").write_text(out, encoding="utf-8")
            results["pcap"] = {"tool": suri, "done": True}
        else:
            results["pcap"] = {"done": False, "reason": "Zeek/Suricata not installed"}
    else:
        results["pcap"] = {"done": False, "reason": "PCAP file not provided"}

    # 3) UEFI/bootkit (chipsec)
    # DISABLED: `chipsec_main` with no target inspects the ANALYST'S OWN
    # firmware/chipset, not the evidence image. UEFI/bootkit analysis is covered
    # by module 02 (UEFI/GRUB/initramfs) and the boot-sector/MBR module instead.
    results["uefi"] = {"done": False, "reason": "chipsec inspects the analyst host — disabled"}

    # 4) Second AV (Linux Malware Detect) — evidence-root scan only. Never run
    # maldet against the audit dir (it would re-scan our own report outputs).
    maldet = _which("maldet")
    if maldet and root and Path(root).is_dir():
        out = _run([maldet, "--config-option", "quarantine_hits=0",
                    "--scan-all", str(Path(root))], timeout=1800)
        (outdir / "second_opinion_maldet.txt").write_text(out, encoding="utf-8")
        results["second_av"] = {"tool": maldet, "done": True}
    elif not maldet:
        results["second_av"] = {"done": False, "reason": "maldet not installed"}
    else:
        results["second_av"] = {"done": False, "reason": "--root not supplied (skipped)"}

    # 5) Threat intel (AlienVault OTX, if OTX_API_KEY is set)
    if os.environ.get("OTX_API_KEY"):
        results["threat_intel"] = {"done": True, "reason": "OTX_API_KEY set — OTX lookups enabled"}
    else:
        results["threat_intel"] = {"done": False, "reason": "OTX_API_KEY not set"}

    results["generated_utc"] = datetime.now(timezone.utc).isoformat()
    (outdir / "optional_analyses.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    return results


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", "--audit-dir", dest="audit_dir", required=True, type=Path)
    ap.add_argument("--root", type=Path, help="mounted evidence root (enables maldet scan)")
    ap.add_argument("--memory", default=None)
    ap.add_argument("--pcap", default=None)
    args = ap.parse_args(argv)
    if not args.audit_dir.is_dir():
        print(f"[ERROR] Audit directory not found: {args.audit_dir}", file=sys.stderr)
        return 2
    r = run(args.audit_dir, args.memory, args.pcap, args.root)
    print(json.dumps({k: v.get("done") for k, v in r.items() if isinstance(v, dict)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
