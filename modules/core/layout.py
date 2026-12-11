#!/usr/bin/env python3
# ==============================================================================
# modules/core/layout.py — v6.1.0 single source of truth for the run layout.
#
# One canonical path contract consumed by BOTH Python and Bash:
#   * Python:  from modules.core.layout import CaseLayout; L = CaseLayout(run_dir)
#   * Bash:    eval "$(python3 "$TOOLKIT_ROOT/modules/core/layout.py" --emit-sh "$RUN_DIR" --mkdir)"
#
# Canonical v6.1.0 layout (no nested forensic_audit_v4_* directory):
#   runs/<CASE_ID>_<UTC>/
#     DFIR_REPORT.html
#     evidence_manifest.sha512
#     reports/          integrity/      artifacts/      raw/
#     quarantine/       logs/           delivery/
#
# Legacy v6.0 runs (forensic_audit_v4_*) are auto-detected and every property
# maps back to the old paths so verification/report/diff tools keep working.
# ==============================================================================

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path
from typing import Dict, List, Optional

VERSION = "1.0.0"

# 13 semantic domains under artifacts/.
ARTIFACT_DOMAINS = (
    "antivirus", "apt_indicators", "auth_identity", "background_execution",
    "binaries_elf", "boot_kernel", "compromise_hunt", "elastic_behavior",
    "filesystem", "index", "network", "persistence", "user_apps",
)

# Legacy v6.0 directories (in priority order) that back each semantic domain.
# ``index`` maps to the audit directory root (".") where the consolidated
# findings index / case metadata live in v6.0.
LEGACY_DOMAIN_DIRS: Dict[str, tuple] = {
    "antivirus": ("24_antivirus", "13_yara_clamav"),
    "apt_indicators": ("25_apt_indicators",),
    "auth_identity": ("03_auth_pam_enterprise", "31_exposed_secrets", "34_enterprise_identity"),
    "background_execution": ("19_background_execution",),
    "binaries_elf": ("05_binaries_elf_rootkit", "29_packages_cve", "35_sbom_cve"),
    "boot_kernel": ("02_boot_kernel_efi", "09_containers_ebpf", "21_containers_boot", "28_vm_analysis"),
    "compromise_hunt": ("26_compromise_hunt",),
    "elastic_behavior": ("30_elastic_behavior",),
    "filesystem": ("06_filesystem_timestomp", "23_suspicious_files", "36_obfuscated_scripts"),
    "index": (".",),
    "network": ("08_network_physical", "16_intrusion_vm_timeline", "17_network_traffic_logs"),
    "persistence": ("04_persistence", "15_deep_scan_hidden", "20_persistence_autoruns", "27_reverse_shells", "33_hidden_persistence"),
    "user_apps": ("10_user_browser", "11_ms_teams", "11b_asbru_sessions", "32_physical_location", "37_desktop_artifacts"),
}

# Legacy raw/ telemetry directories mapped back from v6.1 raw/ subdirectories.
LEGACY_RAW_DIRS = {
    "timelines": "14_timelines",
    "logs": "07_logs_antiforensics",
    "carved": "22_carved_files",
    "swap": "12_volatile_remainders",
}

# Direct markers that identify a legacy v6.0 audit directory even when its
# directory name is not ``forensic_audit_v4_*``.
LEGACY_MARKERS = (
    "01_integrity", "24_antivirus", "25_apt_indicators", "13_yara_clamav",
    "14_timelines", "TRIAGE_SUMMARY.txt", "findings_index.json",
    "case_metadata.json",
)


class CaseLayout:
    """Resolve every output path for a run directory.

    Args:
        run_dir: The run directory. May be a v6.1 case dir or a legacy
            ``forensic_audit_v4_*`` directory (auto-detected).
    """

    def __init__(self, run_dir: Path) -> None:
        run_dir = Path(run_dir).resolve(strict=False)

        # 1) The path given is the legacy audit dir itself.
        if run_dir.name.startswith("forensic_audit_v4_"):
            self.is_legacy = True
            self.audit_dir = run_dir
            self.run_dir = run_dir.parent
            return

        # 2) A run dir that still wraps a single legacy audit dir and has not
        #    yet been migrated to the flat v6.1 layout.
        legacy_child = next(
            (p for p in run_dir.glob("forensic_audit_v4_*") if p.is_dir()),
            None,
        )
        if legacy_child is not None and not (run_dir / "integrity").is_dir():
            self.is_legacy = True
            self.run_dir = run_dir
            self.audit_dir = legacy_child
            return

        # 3) Canonical v6.1 flat layout markers.
        if (
            (run_dir / "integrity").is_dir()
            or (run_dir / "artifacts").is_dir()
            or (run_dir / "reports").is_dir()
        ):
            self.is_legacy = False
            self.audit_dir = run_dir
            self.run_dir = run_dir
            return

        # 4) A legacy audit dir whose name is not forensic_audit_v4_*.
        if any((run_dir / marker).exists() for marker in LEGACY_MARKERS):
            self.is_legacy = True
            self.run_dir = run_dir
            self.audit_dir = run_dir
            return

        # 5) Fresh v6.1 run dir (directories not created yet).
        self.is_legacy = False
        self.run_dir = run_dir
        self.audit_dir = run_dir

    # ------------------------------------------------------------------ roots
    @property
    def html_report(self) -> Path:
        return self.run_dir / "DFIR_REPORT.html"

    @property
    def manifest_file(self) -> Path:
        return self.run_dir / "evidence_manifest.sha512"

    @property
    def reports_dir(self) -> Path:
        if self.is_legacy:
            return self.audit_dir
        return self.run_dir / "reports"

    @property
    def pdf_reports_dir(self) -> Path:
        if self.is_legacy:
            return self.run_dir
        return self.reports_dir

    @property
    def app_reports_dir(self) -> Path:
        if self.is_legacy:
            return self.audit_dir
        return self.reports_dir / "app_pdfs"

    @property
    def integrity_dir(self) -> Path:
        if self.is_legacy:
            return self.audit_dir / "01_integrity"
        return self.run_dir / "integrity"

    @property
    def artifacts_dir(self) -> Path:
        if self.is_legacy:
            return self.audit_dir
        return self.run_dir / "artifacts"

    @property
    def raw_dir(self) -> Path:
        if self.is_legacy:
            return self.audit_dir
        return self.run_dir / "raw"

    @property
    def quarantine_dir(self) -> Path:
        if self.is_legacy:
            return self.audit_dir
        return self.run_dir / "quarantine"

    @property
    def logs_dir(self) -> Path:
        if self.is_legacy:
            return self.audit_dir
        return self.run_dir / "logs"

    @property
    def delivery_dir(self) -> Path:
        return self.run_dir / "delivery"

    @property
    def module_logs_dir(self) -> Path:
        if self.is_legacy:
            return self.audit_dir / "01_integrity" / "logs"
        return self.logs_dir / "modules"

    # ------------------------------------------------------------ properties
    @property
    def integrity_files(self) -> Dict[str, Path]:
        d = self.integrity_dir
        files = {
            "chain_of_custody": d / "CHAIN_OF_CUSTODY_VERIFICATION.txt",
            "image_pre": d / "image_pre.sha512",
            "image_post": d / "image_post.sha512",
            "image_stat": d / "image_stat.txt",
            "image_file_type": d / "image_file_type.txt",
            "machine_id": d / "machine_id.txt",
            "snapshot_provenance": d / "snapshot_timestamp_provenance.json",
            "snapshot_provenance_txt": d / "snapshot_timestamp_provenance.txt",
            "snapshot_exclusions": d / "snapshot_exclusions.json",
            "module_audit": d / "MODULE_EXECUTION_AUDIT.csv",
            "tool_versions": d / "tool_versions_and_env.txt",
            "case_metadata": d / "case_metadata.json",
            "run_metrics": d / "run_metrics.json",
            "run_state": d / "run_state.json",
        }
        if self.is_legacy:
            files["case_metadata"] = self.audit_dir / "case_metadata.json"
            files["run_metrics"] = self.audit_dir / "run_metrics.json"
            files["run_state"] = self.run_dir / "run_state.json"
        return files

    @property
    def reports_files(self) -> Dict[str, Path]:
        return {
            "final_summary": self.reports_dir / "FINAL_SUMMARY.txt",
            "triage": self.reports_dir / "TRIAGE_SUMMARY.txt",
            "findings_txt": self.reports_dir / "FINDINGS_INDEX.txt",
            "findings_json": self.artifact_dir("index") / "findings_index.json",
            "ioc_summary": self.artifact_dir("index") / "ioc_summary.json",
            "artifacts_db": self.artifact_dir("index") / "case_artifacts.sqlite",
            "review_summary": self.artifact_dir("index") / "analyst_review_summary.json",
            "navigator_layer": self.artifact_dir("index") / "attack_navigator_layer.json",
            "ai_prompt": self.reports_dir / "AI_AUDIT_PROMPT.txt",
            "ai_context": self.reports_dir / "AI_CONTEXT_COMPACT.json",
        }

    @property
    def vault_zip(self) -> Path:
        if self.is_legacy:
            return self.audit_dir / "artifact_triage_vault.zip"
        return self.quarantine_dir / "artifact_triage_vault.zip"

    # ------------------------------------------------------------- artifacts
    def artifact_dir(self, domain: str) -> Path:
        if self.is_legacy:
            return self.audit_dir / LEGACY_DOMAIN_DIRS[domain][0]
        return self.artifacts_dir / domain

    def artifact_dirs(self, domain: str) -> List[Path]:
        if self.is_legacy:
            return [self.audit_dir / d for d in LEGACY_DOMAIN_DIRS[domain]]
        return [self.artifacts_dir / domain]

    def find_artifact(self, domain: str, *rel_candidates: str) -> Optional[Path]:
        """Return the first existing file/dir among the candidates in a domain."""
        for d in self.artifact_dirs(domain):
            for cand in rel_candidates:
                p = d / cand
                if p.exists():
                    return p
        return None

    def raw_subdir(self, name: str) -> Path:
        if self.is_legacy:
            return self.audit_dir / LEGACY_RAW_DIRS[name]
        return self.raw_dir / name

    def rel_to_run(self, p: Path) -> str:
        """POSIX path of ``p`` relative to the run directory."""
        return Path(p).resolve(strict=False).relative_to(self.run_dir).as_posix()

    # ------------------------------------------------------------- dirs
    def ensure_dirs(self) -> "CaseLayout":
        # Legacy v6.0 runs are read-only from a layout perspective: never
        # create v6.1 directories inside a legacy audit directory.
        if self.is_legacy:
            return self
        for d in (
            self.reports_dir,
            self.app_reports_dir,
            self.integrity_dir,
            self.raw_subdir("timelines"),
            self.raw_subdir("logs"),
            self.raw_subdir("carved"),
            self.raw_subdir("swap"),
            self.quarantine_dir,
            self.logs_dir,
            self.module_logs_dir,
            self.delivery_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        for dom in ARTIFACT_DOMAINS:
            self.artifact_dir(dom).mkdir(parents=True, exist_ok=True)
        return self

    # ------------------------------------------------------------- emit bash
    def emit_sh(self) -> str:
        mapping = {
            "DFIR_DIR_RUN": self.run_dir,
            "DFIR_DIR_AUDIT": self.audit_dir,
            "DFIR_DIR_HTML": self.html_report,
            "DFIR_DIR_MANIFEST": self.manifest_file,
            "DFIR_DIR_REPORTS": self.reports_dir,
            "DFIR_DIR_APP_REPORTS": self.app_reports_dir,
            "DFIR_DIR_INTEGRITY": self.integrity_dir,
            "DFIR_DIR_ARTIFACTS": self.artifacts_dir,
            "DFIR_DIR_RAW": self.raw_dir,
            "DFIR_DIR_RAW_TIMELINES": self.raw_subdir("timelines"),
            "DFIR_DIR_RAW_LOGS": self.raw_subdir("logs"),
            "DFIR_DIR_RAW_CARVED": self.raw_subdir("carved"),
            "DFIR_DIR_RAW_SWAP": self.raw_subdir("swap"),
            "DFIR_DIR_QUARANTINE": self.quarantine_dir,
            "DFIR_DIR_LOGS": self.logs_dir,
            "DFIR_DIR_MODULE_LOGS": self.module_logs_dir,
            "DFIR_DIR_DELIVERY": self.delivery_dir,
            "DFIR_LAYOUT_IS_LEGACY": "1" if self.is_legacy else "0",
            "DFIR_LAYOUT_VERSION": VERSION,
        }
        for dom in ARTIFACT_DOMAINS:
            key = "DFIR_DIR_" + dom.upper()
            mapping[key] = self.artifact_dir(dom)
        lines = [f"export {k}={shlex.quote(str(v))}" for k, v in sorted(mapping.items())]
        return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="DFIR run-layout path contract")
    ap.add_argument("--emit-sh", metavar="RUN_DIR", help="print shell exports")
    ap.add_argument("--mkdir", action="store_true", help="create directories")
    args = ap.parse_args(argv)

    if args.emit_sh:
        layout = CaseLayout(Path(args.emit_sh))
        if args.mkdir:
            layout.ensure_dirs()
        sys.stdout.write(layout.emit_sh())
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
