# CHANGELOG — linux-image-dfir

## [1.0.0] — 2026-12-11

First public release. The project was previously versioned 6.x internally;
this release renumbers it to 1.0.0 for the public launch.

### Added
- GitHub community files: `CONTRIBUTING.md`, `SECURITY.md`, issue templates
  (`bug_report`, `feature_request`) and a pull-request template.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running shell syntax
  checks, Python byte-compilation and the unit/regression suite on every push
  and pull request.
- Anonymized example report (`example/DFIR_REPORT.html`) with `example/README.md`.
- Expanded GitHub wiki (`Configuration`, `Workflow`, `Scoring`,
  `Troubleshooting`, `FAQ`, `_Footer`).

### Changed
- Renumbered version to `1.0.0` across code, output metadata, banners and docs.
- Professional rewrite of `README.md` with a table of contents, security and
  contributing sections.
- `NOTICE` now lists the license of every third-party component and downloaded
  YARA rule set.
- Modernized `pyproject.toml` metadata (PEP 639 SPDX license expression,
  `master`-branch documentation URL).
- Expanded `.gitignore` (test/tooling caches, coverage, env files, logs, build
  artifacts).

---

> **Pre-release history.** Versions 4.3.0 through 6.1.0 below were released
> during internal development and are preserved for reference.

## [6.1.0] — 2026-12-05

### Changed
- Reorganized `modules/` into six subdirectories (`core`, `rules`, `scanners`,
  `analyzers`, `intel`, `reporting`); maintenance scripts moved to `scripts/`
  and config to `config/`.
- New single-source-of-truth run layout via `modules/core/layout.py`
  (`CaseLayout` + `--emit-sh`): flat 7-folder `runs/<CASE_ID>_<UTC>/` with
  `DFIR_REPORT.html` at the case root — no more nested `forensic_audit_v4_*`.
- Legacy v6.0 runs are auto-detected and remain fully supported by
  `--verify-run`, `regenerate_report.sh`, `diff_runs.py` and
  `compare_snapshots.py`.

### Added
- `.E01` Expert Witness image support via `ewfmount` (`ewf-tools`).
- Maintenance passthrough flags: `--check-deps`, `--check-config`,
  `--setup-rules`, `--regenerate`.
- Docker `verify` / `rescore` / `test` entrypoint subcommands.

### Fixed
- Parallel ClamAV scanning via `clamdscan` (multithreaded) instead of
  single-threaded `clamscan`, with graceful fallback when `clamd` is
  unavailable.
- `qemu-nbd` double-mount and `ewfmount`/NBD ordering for `.E01` images.
- Python 3.11 PDF-generation syntax, v6.1 report links and
  toolkit/environment values, and dual-layout (v6.1/legacy) fallbacks.
- `config.local.conf`/secrets template handling and config gitignore safety.

---
All notable changes to this repository are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/) and versioning
follows [SemVer](https://semver.org/).

---

## [6.0.1] — 2026-12-04

Release-readiness, containerization and full-English rebrand.

### Fixed
- Critical runtime bugs: duplicate `python3` in `run_py_module()`, missing
  semicolon in `run_stage()`, stage output directory numbering (15–24).
- `_SecretFilter.filter()` `NameError` (`redact_text`), `audit_exposed_secrets`
  two-group regex secret leak, `dfir_deep_engine` missing `import hashlib`.
- YARA line counting (only real `rule /path` lines), structured counters for
  all text/JSON finding outputs, snapshot Layer 3 (no more fake
  `Install-Date`), Layer 5 anachronism threshold (24h + log monotonicity).
- `offline_sbom_cve` naive substring matching, `attack_timeline` dead code,
  `elastic_behavior_matcher` input paths + signal threshold, `sigma_export`
  STIX 2.0 pattern parsing.
- RFC 3161 timestamping, `digidoc-tool` invocation, `--redact` ordering.
- `freshclam` log-lock error (stop/restart `clamav-freshclam` around update).
- Live console output: `tee` streaming + 15 s heartbeat in `run_module()` /
  `run_py_module()`; `[Stage N]` labels.
- `$SUDO_USER` ownership of `runs/` from start to finish (`fix_run_ownership`).
- Evidence manifest no longer self-references delivery ZIPs.
- Finding-index OOM guards (16 MiB cap) and raw/telemetry skips.
- Rootkit `not infected` false positives; MITRE kebab-case tactic matching.
- ELF scan speedup (usr-merge symlink skip, one SHA-256, `Counter` entropy,
  single `readelf` fork).

### Added
- `--skip-*` flags and `--profile triage|standard|deep`.
- Docker support: `Dockerfile`, `docker-compose.yml`, `.dockerignore`,
  `docker-entrypoint.sh`.
- `CITATION.cff` (CFF 1.2.0) and `pyproject.toml` with full metadata.
- Author attribution (Tambet Paide) and OCI/SEO metadata.
- Automatic two-tier delivery ZIPs: `*_report_bundle.zip` (management/legal)
  and `*_cert_forensic_package.zip` (CERT/SOC handoff), each with `.sha256`
  sidecars; `--no-bundle` / `--no-cert-bundle` flags.
- `--skip-plaso`, `--no-prompt` (dependency check), `--portable-bundle`.
- SonarQube Cloud CI (`.github/workflows/sonarcloud.yml`) + README badges.
- `docs/` documentation set and GitHub wiki source (`wiki/`).
- Strict host-isolation helpers: `dfir_core.resolve_in_root()` /
  `safe_read_text()`, evidence-scoped LVM discovery, offline chkrootkit static
  tests, symlink guards in Bash scanners, `clamscan --follow-*-symlinks=0`.

### Changed
- Rebranded to `linux-image-dfir`.
- 100% English codebase, UI, reports and documentation.
- Report filenames: `DFIR_REPORT.html`, `summary-<date>-<domain>-dfir-executive-summary_<Examiner>.pdf`,
  `report-<date>-<domain>-dfir-full-report_<Examiner>.pdf`; PDF footer
  `Uniqueness: <16-hex>`.
- Chain-of-custody label `VERIFICATION:` (backward-compatible regex keeps
  parsing older runs).

---

## [6.0.0] — 2026-12-04

Full rebuild into a court-ready DFIR platform (ISO/IEC 27037:2012,
ISO/IEC 27042:2015, ISO/IEC 27043, NIST SP 800-86, NIST CFTT, MITRE ATT&CK).

### Added
- Core: `dfir_core.py` (safe path resolution, 1 MiB streaming hash, RFC 4180
  CSV, defang/redact, secret masking, SQLite `ArtifactStore`),
  `mount_evidence.sh` (read-only mount-once), `verify_run_integrity.py`.
- Rules: 3-layer `yarac` system (linux_core / scripts_webshells /
  windows_pe_targeted), noisy-rule exclusions, collision resolution,
  yara-forge Core/Extended, offline intel, `rules_manifest.json`.
- Analysis: 2D Severity×Confidence scoring, `baseline_whitelist.py` (dpkg +
  usr-merge + NSRL), YARA parser + noise telemetry, IOC validation, VirusTotal
  rate-limit/status, valid Sigma v2 + retro-hunt, `dfir_deep_engine.py` fixes.
- Provenance: 6-layer snapshot creation-time verification, snapshot-tool
  exclusion detection, multi-snapshot comparison.
- Artifacts: `case_artifacts.sqlite`, analyst `--annotations`, Teams/Ásbrú
  extractors, XSS-safe PDFs, SquashFS-aware routing, Artifact Triage Vault,
  `run_metrics.json`.
- Behavioral engine: Elastic Linux Behavioral Engine, auditd hex-EXECVE
  decoder, SSH option audit.
- Deep DFIR: secrets hygiene (masked), physical location artifacts, hidden
  persistence, enterprise identity/eID, offline SBOM + CISA KEV.
- Reporting: role-based HTML view toggle, MITRE ATT&CK Navigator layer,
  NIST CFTT-style validation suite.

### Fixed
- Scoring bug `3b7920e`: false-positive 100/100 + 3 CONFIRMED (YARA noise) →
  correct 2D score.
- `--root` passed to Python modules that did not accept it (all would have
  failed silently).
- Post-unmount TRIAGE reads, LKM signer/intree audit, `record_audit()` CSV,
  `pam_systemd` flagging, UTC timestamps, YARA silent crash, noisy
  `malware_rules.yar` rules.

### Removed
- `rkhunter` (outdated), Estonian `[VANUS]` label, insecure `guestfish sh "..."`,
  `/proc/cpuinfo` VM detection.

---

## [4.3.0] — earlier

- 16-module `auto_forensic_audit_v4.sh`, MS Teams + Ásbrú PDFs,
  VirusTotal/APT/IOC/Sigma modules, HTML report.
