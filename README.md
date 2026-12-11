# linux-image-dfir

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=accessone67_linux-image-dfir&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=accessone67_linux-image-dfir)
[![Bugs](https://sonarcloud.io/api/project_badges/measure?project=accessone67_linux-image-dfir&metric=bugs)](https://sonarcloud.io/summary/new_code?id=accessone67_linux-image-dfir)
[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=accessone67_linux-image-dfir&metric=vulnerabilities)](https://sonarcloud.io/summary/new_code?id=accessone67_linux-image-dfir)
[![Code Smells](https://sonarcloud.io/api/project_badges/measure?project=accessone67_linux-image-dfir&metric=code_smells)](https://sonarcloud.io/summary/new_code?id=accessone67_linux-image-dfir)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=accessone67_linux-image-dfir&metric=coverage)](https://sonarcloud.io/summary/new_code?id=accessone67_linux-image-dfir)
[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=accessone67_linux-image-dfir&metric=sqale_rating)](https://sonarcloud.io/summary/new_code?id=accessone67_linux-image-dfir)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=accessone67_linux-image-dfir&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=accessone67_linux-image-dfir)
[![License](https://img.shields.io/badge/license-Apache--2.0-green.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/accessone67/linux-image-dfir)
[![Platform](https://img.shields.io/badge/platform-Linux-orange.svg)](#)

**Automated, read-only digital forensics and incident response (DFIR) for Linux
disk images.**

`linux-image-dfir` turns a Linux disk image (`.iso`, `.img`, `.qcow2`, `.vmdk`,
`.vdi`, `.E01`) into a cross-referenced, court-ready incident report in a single
command — from chain-of-custody hashing through a 16-module deep audit, 9
secondary scanners, APT indicators, VirusTotal/OSINT, IOC (STIX/MISP)
extraction and 2-D risk scoring to HTML + PDF reports and tiered delivery
bundles.

**Standards:** ISO/IEC 27037:2012 · ISO/IEC 27042:2015 · NIST SP 800-86 · MITRE ATT&CK

---

## Contents

- [Why linux-image-dfir?](#why-linux-image-dfir)
- [Quick start](#quick-start)
- [Docker](#docker)
- [Configuration](#configuration)
- [Workflow phases](#workflow-phases)
- [Risk scoring](#risk-scoring-severity--confidence)
- [Output layout](#output-layout)
- [Documentation](#documentation)
- [Verification & testing](#verification--testing)
- [Comparing two runs](#comparing-two-runs)
- [Security](#security)
- [Contributing](#contributing)
- [Repository layout](#repository-layout)
- [Citing](#citing)
- [License](#license)

---

## Why linux-image-dfir?

- **One command, full workflow** — chain-of-custody hashing → 16-module deep
  audit → 9 secondary scanners → APT indicators → VirusTotal/OSINT → IOC
  (STIX/MISP) extraction → risk scoring → HTML + PDF report.
- **Evidence-safe by design** — evidence is mounted read-only
  (`ro,noexec,nosuid,nodev`) exactly once; loop/LVM/LUKS devices are torn down
  on exit; absolute symlinks inside the evidence are rebased back inside the
  evidence root so the analyst's host is never touched.
- **Defensible scoring** — only real malware signatures, reverse shells and
  VirusTotal `MALICIOUS` verdicts count as *confirmed*; everything else is
  capped to heuristic and requires analyst review. A clean system is never
  reported as compromised.
- **Court-ready output** — `DFIR_REPORT.html`, two English WeasyPrint PDFs with
  `Author` metadata and per-page `Uniqueness` footers, `.sha256` sidecars and a
  final `evidence_manifest.sha512`.
- **Offline-first** — MITRE ATT&CK, CISA KEV, Debian/Ubuntu trackers and
  compiled YARA layers are read from local files; no large download on every run.
- **Containerized** — a Debian 12 Docker image with air-gapped rule/database
  transfer and read-only `./evidence:/evidence:ro` mounts.

---

## Quick start

```bash
git clone https://github.com/accessone67/linux-image-dfir
cd linux-image-dfir

# 1) Install dependencies + YARA rules + ClamAV databases (once)
sudo ./scripts/check_requirements.sh --install

# 2) Optional: set examiner identity and case defaults
cp config/config.conf config/config.local.conf && $EDITOR config/config.local.conf
./scripts/check_config.sh

# 3) Run the full workflow against an image
sudo ./run_full_forensics.sh /path/to/evidence.iso \
  --case-id CASE-2026-004 \
  --examiner "Tambet Paide" \
  --examiner-email "analyst@example.com"
```

Open `runs/<CASE_ID>_<UTC>/DFIR_REPORT.html` for the executive/technical report.

> **Performance tip:** enable the multithreaded ClamAV daemon
> (`sudo systemctl enable --now clamav-daemon`) so the scan uses `clamdscan`
> instead of single-threaded `clamscan` — the single largest speedup (the
> ClamAV/YARA stage drops from ~1 hour to a few minutes).

### Useful flags

```text
--severity high|medium|low        detection severity (default: high)
--profile triage|standard|deep    scan depth (default: standard)
--auto-install-deps               install missing packages + update DBs during the run
--memory ram.dump                 Volatility analysis of a RAM capture
--pcap traffic.pcap               Zeek/Suricata analysis of a packet capture
--skip-antivirus                  skip the (slow) ClamAV/YARA full scan
--skip-plaso                      skip the Plaso super-timeline stage
--verify-run <dir>                independent re-verification of a completed run
--resume <dir>                    resume report generation from an existing run
--annotations <json>              apply analyst per-finding dispositions
--redact                          redact host/analyst paths from reports
--tsa-url <url>                   RFC 3161 time-stamp the evidence manifest
--seal-asice                      seal the run into a .asice container (digidoc-tool)
--portable-bundle <zip>           zip the report + linked evidence files
--no-bundle                       skip the report + CERT delivery ZIPs
--no-cert-bundle                  build only the report bundle (skip CERT package)
--vt-upload                       opt in to VirusTotal hash upload
```

---

## Docker

```bash
docker compose build
docker compose --profile setup run --rm setup-rules   # one-time rules + ClamAV DB

docker compose run --rm dfir /evidence/disk.iso \
  --case-id CASE-2026-004 --examiner "Tambet Paide"
```

Evidence is mounted `./evidence:/evidence:ro` at the container boundary. See
[DOCKER.md](DOCKER.md) for air-gapped rule transfer, `VT_API_KEY` passthrough,
and the `verify` / `rescore` subcommands.

---

## Configuration

Identity and defaults are read from `config/config.local.conf` (falling back to
`config/config.conf`); any missing value is prompted interactively at startup —
nothing is hard-coded.

| Key | Purpose |
|---|---|
| `examiner` | Analyst name |
| `examiner_email` | Analyst email |
| `case_id` | Case / investigation number |
| `evidence_id` | Evidence identifier |
| `org_slug` | Organization slug used in report filenames |

Secrets (API keys) are environment variables and are **never** committed:

```bash
export VT_API_KEY=...    # VirusTotal hash lookup + optional upload
export OTX_API_KEY=...   # AlienVault OTX
```

Run `./scripts/check_config.sh` to validate configuration security (permissions,
hard-coded secrets, unsafe slugs).

---

## Workflow phases

The workflow is grouped into six numbered phases, each printing a single
`[PHASE N/6]` header with sequential `X.Y` step IDs.

| Phase | Steps | Produces |
|---|---|---|
| **1/6** Pre-flight & evidence acquisition | `1.1` config/dependency check · `1.2` read-only evidence mount | readiness report, single mount point |
| **2/6** Core 16-module audit & super-timeline | `2.1` main audit · `2.2` Plaso super-timeline (async, or SKIP) | `artifacts/*` domains, `raw/timelines/` |
| **3/6** Deep host & persistence scanners | `3.1`–`3.8` hidden access, intrusion/VM, network, background, persistence, containers/boot, carving, suspicious files | `artifacts/*`, `raw/*` |
| **4/6** Malware & compromise hunt | `4.1`–`4.5` antivirus/YARA/rootkit, compromise indicators, reverse shells, nested VM images, packages/CVE | `artifacts/antivirus/`, `artifacts/compromise_hunt/` |
| **5/6** Provenance, deep analyzers & threat intelligence | `5.1` snapshot provenance · `5.2` live-root analyzers · `5.3` threat intel & correlation · `5.4` artifact triage vault | `integrity/`, `artifacts/*`, `quarantine/` |
| **6/6** Chain of custody, scoring, reporting & delivery | `6.1` unmount + SHA-512 · `6.2` findings index + SQLite + ATT&CK Navigator · `6.3` metadata/summaries/HTML+PDF · `6.4` manifest + `.tsr` + `.asice` + delivery ZIPs | `reports/`, `DFIR_REPORT.html`, `delivery/` |

---

## Risk scoring (Severity × Confidence)

Every finding is scored on two axes so a clean system is never reported as
compromised:

- **Confirmed (85–100)** — reverse shells (`/dev/tcp`, `nc -e`), ClamAV malware
  signatures (excluding `PUA.` / `Heuristics.`), VirusTotal `MALICIOUS`, or
  `confirmed_lines` reverse-shell hits.
- **Heuristic (0–84)** — everything else (PUA, suspicious locations, `curl|sh`,
  large archives, …). Never auto-confirmed; always requires analyst review.
- **0** — no findings exist.

Only structured counters contribute to the score — file sizes and prose headers
never do. See [docs/SCORING.md](docs/SCORING.md) for the full matrix.

---

## Output layout

```text
runs/<CASE_ID>_<UTC>/
├── DFIR_REPORT.html                 # executive / technical HTML report
├── evidence_manifest.sha512         # authoritative chain-of-custody manifest
├── reports/                         # summaries, findings index, PDFs, app_pdfs/
├── integrity/                       # chain of custody, hashes, metadata
├── artifacts/                       # 13 semantic analysis domains
├── raw/                             # timelines, logs, carved, swap
├── quarantine/                      # artifact triage vault
├── logs/                            # run_full_forensics.log + modules/
└── delivery/                        # report bundle + CERT package ZIPs
```

An [anonymized example report](example/DFIR_REPORT.html) is included so you can
see the output format before running a scan.

---

## Documentation

The full English documentation set lives in [`docs/`](docs/README.md):

| Document | Contents |
|---|---|
| [Installation](docs/INSTALLATION.md) | Host prerequisites, dependency install, YARA/ClamAV setup, air-gapped operation |
| [Usage](docs/USAGE.md) | Full CLI reference, profiles, flags, configuration, output layout |
| [Docker](docs/DOCKER.md) | Building the image, read-only evidence mounts, air-gapped transfer, Plaso |
| [Architecture](docs/ARCHITECTURE.md) | Repository layout, workflow stages, scanner inventory, scoring model |
| [Scoring](docs/SCORING.md) | Severity × Confidence matrix and confirmed-vs-heuristic banding |
| [Verification & delivery](docs/VERIFICATION-AND-DELIVERY.md) | `--verify-run`, tests, validation suite, report bundle + CERT package |

Top-level guides: [INSTALL.md](INSTALL.md) · [DOCKER.md](DOCKER.md) ·
[RELEASE_NOTES.md](RELEASE_NOTES.md) · [CHANGELOG.md](CHANGELOG.md)

---

## Verification & testing

```bash
python3 -m unittest discover -s tests/unit -v   # 150+ unit + regression tests
./tests/run_validation_suite.sh                 # NIST CFTT-style validation (root-less)
```

Every completed run can be independently re-verified:

```bash
./run_full_forensics.sh --verify-run runs/<CASE_ID>_<UTC>
```

CI runs shell syntax checks, Python byte-compilation and the unit suite on
every push and pull request (`.github/workflows/ci.yml`).

---

## Comparing two runs

```bash
python3 modules/intel/diff_runs.py \
  --a runs/<A> \
  --b runs/<B>
```

Reports new/removed/changed files and TRIAGE metric changes — useful for
tracking APT progression between snapshots.

---

## Security

This tool runs with root privileges and must only be used for **authorized**
forensic analysis. To report a vulnerability privately, see
[SECURITY.md](SECURITY.md).

---

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for the
development workflow, host-isolation checklist and pull-request process.

---

## Repository layout

```text
.
├── run_full_forensics.sh            # single entry point
├── scripts/                         # maintenance + container entrypoints
│   ├── check_requirements.sh        # dependency check / install
│   ├── check_config.sh              # configuration security check
│   ├── setup_rules.sh               # YARA layers + offline intel + ClamAV
│   ├── regenerate_report.sh         # regenerate HTML/PDF from an existing run
│   └── docker-entrypoint.sh         # container verify / rescore / test subcommands
├── config/                          # config.conf + config.conf.example
├── Dockerfile / docker-compose.yml  # containerized execution
├── docs/                            # full documentation set
├── wiki/                            # GitHub wiki source
├── example/                         # anonymized example report
├── modules/
│   ├── core/                        # dfir_core.py, layout.py, mount_evidence.sh, pdf_report.py
│   ├── rules/                       # malware_rules.yar (built-in)
│   ├── scanners/                    # Bash evidence collectors
│   ├── analyzers/                   # Python evidence parsers
│   ├── intel/                       # correlation, threat intel, SIEM, diffing
│   └── reporting/                   # scoring, SQLite, HTML/PDF, delivery, verify
├── tests/                           # unit + regression + NIST CFTT validation
├── rules/                           # downloaded YARA rules + intel (git-ignored)
└── runs/                            # per-case output (git-ignored)
```

---

## Citing

If you use linux-image-dfir in research or incident response, cite it via the
machine-readable [`CITATION.cff`](CITATION.cff) (CFF 1.2.0):

```text
Tambet Paide. linux-image-dfir. Version 1.0.0.
https://github.com/accessone67/linux-image-dfir
```

---

## License

**Apache-2.0** — see [LICENSE](LICENSE) and [NOTICE](NOTICE). Provided as-is
for authorized forensic analysis and incident response. Ensure you have legal
authority before analyzing any image.
