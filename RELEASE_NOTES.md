# Release Notes — linux-image-dfir v1.0.0

## v1.0.0 — first public release (2026-12-11)

This is the **first public release** of linux-image-dfir. The project was
developed internally through versions 4.x–6.x; this release renumbers it to
1.0.0 for the public launch and hardens the repository for public use:

- **GitHub community & CI** — `CONTRIBUTING.md`, `SECURITY.md`, issue/PR
  templates, and a CI workflow (shell syntax + byte-compile + unit tests).
- **Documentation** — professional `README.md`, expanded GitHub wiki
  (Configuration, Workflow, Scoring, Troubleshooting, FAQ) and an anonymized
  `example/DFIR_REPORT.html`.
- **License clarity** — `NOTICE` now lists the license of every third-party
  component and downloaded YARA rule set.
- **Packaging** — modernized `pyproject.toml` (PEP 639 SPDX license), expanded
  `.gitignore`.

All functionality described in the v6.1.0 notes below is included in 1.0.0.

---

## v6.1.0 — modular architecture + flat run layout (pre-release)

- **Six subdirectories in `modules/`** (`core`/`rules`/`scanners`/`analyzers`/`intel`/`reporting`),
  `scripts/` maintenance entrypoints and `config/` configuration.
- **`modules/core/layout.py`** is the single source of truth for run paths,
  consumed by both Python (`CaseLayout`) and Bash (`--emit-sh`).
- **Flat 7-folder run layout** with `DFIR_REPORT.html` at the case root and a
  single authoritative `evidence_manifest.sha512`:
  `reports/` · `integrity/` · `artifacts/` · `raw/` · `quarantine/` · `logs/` · `delivery/`.
- **Parallel ClamAV** — the scan now prefers multithreaded `clamdscan` over
  single-threaded `clamscan` (via `clamav-daemon`), cutting the AV/YARA stage
  from ~1 hour to a few minutes.
- **`.E01` support** — Expert Witness images are mounted with `ewfmount`
  (`ewf-tools`) before the normal read-only analysis.
- **Unified script paths** — maintenance entrypoints live under `scripts/`:
  `scripts/check_requirements.sh`, `scripts/check_config.sh`,
  `scripts/setup_rules.sh`, `scripts/regenerate_report.sh`; configuration lives
  under `config/` (`config/config.conf`, `config/config.local.conf`).
- Legacy `forensic_audit_v4_*` runs are auto-detected and still verified/reported.

---

## v6.0.1 — final release polish

- **Automatic delivery packaging** — every run produces a shareable
  `*_report_bundle.zip` (management/legal/court) and a full
  `*_cert_forensic_package.zip` (CERT/SOC technical handoff), both with
  `.sha256` sidecars. `--no-bundle` / `--no-cert-bundle` control them.
- **Strict host isolation** — `resolve_in_root()` / `safe_read_text()` rebase
  evidence symlinks, LVM discovery is scoped to the evidence loop device,
  chkrootkit runs offline static tests only, and `clamscan` never follows
  symlinks.
- **Live console progress** — module output is tee'd to console + log with a
  15-second heartbeat; `[Stage N]` labels; `fix_run_ownership()` keeps `runs/`
  owned by the invoking `$SUDO_USER` throughout.
- **`--skip-plaso`** — run a full `standard` scan (ClamAV + YARA) without the
  slow Plaso super-timeline.
- **Finding-index hardening** — 16 MiB per-file cap, raw/telemetry directory
  skips, rootkit `not infected` fix, and a ~6× faster ELF scan.
- **SonarQube Cloud CI** — `sonar-project.properties` + GitHub workflow + README
  badges.
- **Complete documentation** — `docs/` documentation set and a professional
  GitHub wiki page.

## v6.0.0 — court-ready DFIR platform (Stages 1–8)

### Core (Stage 1)
- Shared core `modules/lib/dfir_core.py` (safe_resolve_under_root, 1 MiB stream_hash,
  RFC 4180 CSV, defang/redact, ArtifactStore) + `mount_evidence.sh` (read-only
  mount-once, ro/noexec/nosuid/nodev, trap cleanup).
- `run_full_forensics.sh` v6.0: mount once, `--root`/`--image-type` to all modules,
  strict CLI validation, `secrets.local.conf` (0600), `case_metadata.json`,
  `evidence_manifest.sha512`, RFC 3161 `--tsa-url`, `--seal-asice`, `--verify-run`.
- UTC logging, RFC 4180 audit CSV, fixed post-unmount TRIAGE, LKM signer/intree
  audit, deduped AV/YARA, Python modules no longer receive invalid `--root`.

### Rules (Stage 2)
- 3-layer `yarac` compiled rules (`linux_core` / `scripts_webshells` /
  `windows_pe_targeted`), noisy-rule exclusions, collision resolution,
  yara-forge Core/Extended, offline intel (MITRE compact, CISA KEV, Debian/Ubuntu
  trackers, MalwareBazaar, ThreatFox, LOLRMM), `rules_manifest.json`.

### Analysis (Stage 3)
- 2D Severity×Confidence scoring (structured counters only), `baseline_whitelist.py`
  (dpkg + usr-merge + NSRL), YARA offset-parse fix + noise telemetry, IOC
  validation/defanging, VirusTotal rate-limit/status, valid Sigma v2 + retro-hunt,
  `dfir_deep_engine.py` 6+ fixes (usr-merge, stream hash, RPATH, Go/Rust, SQLite, lstat).

### Provenance (Stage 4)
- 6-layer snapshot creation-time verification, snapshot-tool exclusion detection,
  multi-snapshot comparison.

### Artifacts & workflow (Stage 5)
- Unified `case_artifacts.sqlite`, analyst `--annotations`, real Teams/Ásbrú
  extractors + XSS-safe PDFs, SquashFS-aware routing, Artifact Triage Vault,
  `run_metrics.json`.

### Behavioral engine & scanners (Stage 6)
- Elastic Linux Behavioral Engine (`elastic_behavior_matcher.py`), auditd hex-EXECVE
  decoder, SSH option audit, safe find-loops, VM guestfish read-only, real network
  report, VM detection, RMM noise exclusion, classic syslog timestamps.

### Deep DFIR (Stage 7)
- Secrets hygiene (`audit_exposed_secrets.py`, masked), physical location artifacts,
  hidden persistence, enterprise identity/eID, offline SBOM + CISA KEV.

### Reporting & validation (Stage 8)
- MITRE ATT&CK Navigator layer export, NIST CFTT-style `tests/run_validation_suite.sh`.

---

## What's new (v4.3.0)

### Project structure (official release)
- Every run creates a dedicated **`runs/<case>_<UTC>/`** directory containing both
  `run_full_forensics_<UTC>.log` and `forensic_audit_v4_<UTC>/`.
- Added `--out`, `--memory` and `--pcap` flags.

### APT-specific additions
- **APT indicators** (`apt_indicators.py`): reverse shell, LOLBin, exfiltration,
  beaconing, timeline correlation and credential extraction.
- **VirusTotal** (`virustotal_lookup.py`): hash lookup + optional upload.
- **IOC extraction** (`extract_iocs.py`): STIX 2.0 + MISP JSON + human-readable list.
- **Attack timeline** (`attack_timeline.py`): chronological narrative.
- **Sigma rules** (`sigma_export.py`): SIEM export.
- **Optional analyses** (`optional_analyses.py`): Volatility, Zeek/Suricata and
  Linux Malware Detect (activated only when the corresponding inputs are present).
- **Run comparison** (`diff_runs.py`).

### Reporting and risk scoring
- **MITRE ATT&CK mapping** for every finding.
- **Confirmed vs. heuristic** distinction: the HTML report shows a prominent
  verdict banner — "100% confirmed infection NOT detected" or "CONFIRMED INFECTION".
- Risk score is 0 when nothing is confirmed; 85+ only for confirmed indicators.

### Fixes
- `utmpdump` → `wtmpdb` (Debian 13).
- rkhunter database path.
- SquashFS `linuxfs` detection (antiX/MX live-ISO) in all scanners.
- YARA single-pass scanning (previously 2123+ separate passes) + `-N` symlinks.
- Plaso hybrid-ISO fix (scans the mounted root).
- Suspicious-file classifier calibration (11277 → 632 findings).
- Dependency check: ClamAV engine version + automatic `python3-snappy` install.
- `iso_stage target is busy` unmount ordering.
- Duplicate `setup_rules.sh` invocation removed.

### Forensic integrity and safety hardening
- **Evidence-only scanning**: the swap module, `blkid`, `vnstat`, `sadf`, the
  MBR reader and the dpkg-md5sums engine are now strictly confined to the
  evidence image — the analyst's own host devices/logs are never touched.
- **rkhunter removed from the image scan**: `--rootdir` is a deprecated no-op in
  rkhunter ≥ 1.4.6 and would scan the analyst's host; `chkrootkit -r` covers
  rootkit detection on the mounted image.
- **chipsec removed**: it inspects the analyst's own firmware, not the evidence.
- **MISP upload is now opt-in** (`--push-misp` flag) — evidence IOCs are never
  auto-uploaded from environment variables alone.
- **MITRE ATT&CK cache** is now stored in the run directory, not `~/.cache`.
- **Evidence-derived temp files** are written inside the run directory, not `/tmp`.

### Performance
- **Multithreaded ClamAV**: `clamdscan` is preferred over single-threaded
  `clamscan`; `setup_rules.sh` now enables and starts `clamav-daemon` so the
  ~10× speedup is applied automatically.
- **Parallel YARA**: `--threads` auto-scaled to the host's CPU cores and
  combined external rule files (single invocation per directory instead of
  N×M passes).
- **Parallelized hot loops**: kernel-module `modinfo` checks and `sha512sum`
  hashing now run with one worker per CPU core.
- **Plaso in Docker**: raised the container file-descriptor limit
  (`--ulimit nofile=65536:65536`) and auto-scaled the worker count to the
  host's CPU cores — fixes the
  `OSError: [Errno 24] Too many open files` failure.

### CLI additions
- `--severity <high|medium|low>` — detection severity for the findings index
  (default: `high`).
- `--auto-install-deps` — auto-install missing packages and update AV/YARA
  databases during the run (default dependency check is now **check-only**).
- `regenerate_report.sh --list` — list available runs instead of guessing.

## Requirements

- Debian 12/13 (or Ubuntu 22.04/24.04), root privileges.
- `sudo ./scripts/check_requirements.sh --install`

## Usage

```bash
sudo ./run_full_forensics.sh <image.iso> --case-id CASE-1 --examiner "Tambet Paide"
```

Result: `runs/CASE-1_<UTC>/DFIR_REPORT.html` (open in a browser). The two
court-ready PDFs are written into `runs/CASE-1_<UTC>/reports/`, and the two
delivery ZIPs into `runs/CASE-1_<UTC>/delivery/`.
