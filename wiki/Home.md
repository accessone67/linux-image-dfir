# linux-image-dfir — DFIR Toolkit

**Automated, read-only Linux disk-image digital forensics and incident response.**

[![Version](https://img.shields.io/badge/version-1.0.0-blue)](https://github.com/accessone67/linux-image-dfir)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/accessone67/linux-image-dfir/blob/master/LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux-orange)](#)
[![Standards](https://img.shields.io/badge/standards-ISO%2FIEC%2027037%20%7C%20NIST%20SP%20800--86-lightgrey)](#)

linux-image-dfir turns a Linux disk image (`.iso`, `.img`, `.qcow2`, `.vmdk`,
`.vdi`, `.E01`) into a court-ready, cross-referenced incident report in a single
command. It is engineered around **read-only acquisition**,
**chain-of-custody integrity**, and **defensible scoring** so a clean system is
never reported as compromised.

> Author: **Tambet Paide** — https://github.com/accessone67/linux-image-dfir

---

## Wiki contents

- [Configuration](Configuration) — identity, defaults, secrets, precedence
- [Workflow & phases](Workflow) — six phases, step detail, profiles
- [Risk scoring](Scoring) — confirmed vs. heuristic, confidence bands
- [Troubleshooting](Troubleshooting) — common issues and fixes
- [FAQ](FAQ) — frequently asked questions

---

## Why linux-image-dfir?

- **One command, full workflow** — chain-of-custody hashing → 16-module deep
  audit → 9 secondary scanners → APT indicators → VirusTotal/OSINT → IOC
  (STIX/MISP) extraction → risk scoring → HTML + PDF report.
- **Evidence-safe by design** — mounts are read-only (`ro,noexec,nosuid,nodev`),
  loop devices and LVM/LUKS are torn down on exit, and the evidence root is
  never written to.
- **Confirmed vs. heuristic** — only real malware signatures, reverse shells and
  VirusTotal `MALICIOUS` verdicts count as *confirmed*; everything else is
  capped to heuristic and requires analyst review.
- **Court-ready output** — `DFIR_REPORT.html`, two English WeasyPrint PDFs with
  `Author: Tambet Paide` metadata and per-page `Uniqueness: <16-hex>` footers,
  plus `.sha256` sidecars and a final `evidence_manifest.sha512`.
- **Offline-first** — MITRE ATT&CK metadata, CISA KEV, Debian/Ubuntu trackers
  and compiled YARA layers are read from local files; no 40 MB GitHub download
  on every run.
- **Containerized** — a Debian 12 Docker image with air-gapped rule/database
  transfer and read-only `./evidence:/evidence:ro` mounts.

**Standards:** ISO/IEC 27037:2012 · ISO/IEC 27042:2015 · NIST SP 800-86 · MITRE ATT&CK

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

### Docker quick start

```bash
docker compose build
docker compose --profile setup run --rm setup-rules   # one-time rules + ClamAV DB

docker compose run --rm dfir /evidence/disk.iso \
  --case-id CASE-2026-004 --examiner "Tambet Paide"
```

Evidence is mounted `./evidence:/evidence:ro` at the container boundary. See
[Docker Guide](https://github.com/accessone67/linux-image-dfir/blob/master/DOCKER.md)
for air-gapped transfer, `VT_API_KEY` passthrough and Plaso notes.

---

## Workflow phases

| Phase | Steps | Produces |
|-------|-------|----------|
| 1/6 Pre-flight & evidence acquisition | `1.1` config/dependency check · `1.2` read-only evidence mount | readiness report, single mount point |
| 2/6 Core 16-module audit & super-timeline | `2.1` main audit · `2.2` Plaso super-timeline (async, or SKIP) | `artifacts/*` domains, `raw/timelines/` |
| 3/6 Deep host & persistence scanners | `3.1`–`3.8` hidden access, intrusion/VM, network, background, persistence, containers/boot, carving, suspicious files | `artifacts/*` + `raw/*` |
| 4/6 Malware & compromise hunt | `4.1`–`4.5` antivirus/YARA/rootkit, compromise indicators, reverse shells, nested VM images, packages/CVE | `artifacts/antivirus/`, `artifacts/compromise_hunt/` |
| 5/6 Provenance, deep analyzers & threat intelligence | `5.1` snapshot provenance · `5.2` live-root analyzers · `5.3` threat intel & correlation · `5.4` artifact triage vault | `integrity/`, `artifacts/*`, `quarantine/` |
| 6/6 Chain of custody, scoring, reporting & delivery | `6.1` unmount + SHA-512 · `6.2` findings index + SQLite DB + ATT&CK Navigator · `6.3` metadata/summaries/AI/redaction/HTML+PDF · `6.4` manifest + `.tsr` + `.asice` + delivery ZIPs | `reports/`, `DFIR_REPORT.html`, `delivery/` |

---

## Risk scoring (Severity × Confidence)

Every finding is scored on two axes so clean systems stay clean:

- **Confirmed (85–100)** — reverse shells (`/dev/tcp`, `nc -e`), ClamAV malware
  signatures (not `PUA.`/`Heuristics.`), VirusTotal `MALICIOUS`, or
  `confirmed_lines` reverse-shell hits.
- **Heuristic (0–84)** — PUA, suspicious locations, `curl|sh`, large archives,
  etc. These are never auto-confirmed and require analyst review.
- **0** — no findings exist.

Only structured counters contribute; file sizes and prose headers never do.

---

## Output artifacts

```
runs/<CASE_ID>_<UTC>/
├── DFIR_REPORT.html                 # executive / technical report
├── evidence_manifest.sha512         # authoritative chain-of-custody manifest
├── reports/                         # summaries, findings index, PDFs, app_pdfs/
├── integrity/                       # chain of custody, hashes, metadata
├── artifacts/                       # 13 semantic analysis domains
├── raw/                             # timelines, logs, carved, swap
├── quarantine/                      # artifact triage vault
├── logs/                            # workflow + module logs
└── delivery/                        # report bundle + CERT package ZIPs
```

---

## Useful flags

```bash
--severity high|medium|low        # detection severity (default: high)
--profile triage|standard|deep    # scan depth (default: standard)
--auto-install-deps               # install missing packages during the run
--memory ram.dump                 # Volatility analysis of a RAM capture
--pcap traffic.pcap               # Zeek/Suricata analysis of a packet capture
--skip-antivirus                  # skip the full ClamAV/YARA scan
--skip-plaso                      # skip the Plaso super-timeline stage
--verify-run <dir>                # independent re-verification of a completed run
--resume <dir>                    # resume report generation from an existing run
--annotations <json>              # apply analyst per-finding dispositions
--redact                          # redact host/analyst paths from reports
--tsa-url <url>                   # RFC 3161 time-stamp the evidence manifest
--seal-asice                      # seal the run into a .asice container
--portable-bundle <zip>           # zip the report + linked evidence files
--no-bundle                       # skip the report + CERT delivery ZIPs
--no-cert-bundle                  # build only the report bundle (skip CERT package)
--vt-upload                       # opt in to VirusTotal hash upload
```

---

## Configuration

Identity and defaults come from `config/config.local.conf` (falling back to
`config/config.conf`); missing values are prompted interactively:

| Key | Purpose |
|---|---|
| `examiner` | Analyst name |
| `examiner_email` | Analyst email |
| `case_id` | Case / investigation number |
| `evidence_id` | Evidence identifier |
| `org_slug` | Organization slug used in report filenames |

API keys are environment variables and are **never** committed:

```bash
export VT_API_KEY=...    # VirusTotal hash lookup + optional upload
export OTX_API_KEY=...   # AlienVault OTX
```

Run `./scripts/check_config.sh` to validate permissions, hard-coded secrets and
unsafe slugs.

---

## Verification & quality assurance

```bash
python3 -m unittest discover -s tests/unit   # unit + regression tests
./tests/run_validation_suite.sh              # NIST CFTT-style validation (root-less)
```

Every completed run can be independently re-verified:

```bash
./run_full_forensics.sh --verify-run runs/<CASE_ID>_<UTC>
```

The verifier checks the evidence manifest, PDF `.sha256` sidecars, RFC 3161
`.tsr` tokens, `case_metadata.json`, the findings index and the chain-of-custody
file.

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

## Repository layout

```
.
├── run_full_forensics.sh           # single entry point
├── scripts/                        # maintenance + container entrypoints
│   ├── check_requirements.sh       # dependency check + install
│   ├── check_config.sh             # configuration security check
│   ├── setup_rules.sh              # YARA rules + AV database updates
│   ├── regenerate_report.sh        # regenerate HTML/PDF from an existing run
│   └── docker-entrypoint.sh        # verify / rescore / test subcommands
├── config/                         # config.conf + config.conf.example
├── Dockerfile / docker-compose.yml # containerized execution
├── modules/
│   ├── core/                       # dfir_core.py, layout.py, mount_evidence.sh, pdf_report.py
│   ├── rules/                      # malware_rules.yar (built-in)
│   ├── scanners/                   # Bash evidence collectors
│   ├── analyzers/                  # Python evidence parsers
│   ├── intel/                      # correlation, threat intel, SIEM, diffing
│   └── reporting/                  # scoring, SQLite, HTML/PDF, delivery, verify
├── tests/                          # unit tests + NIST CFTT validation suite
├── rules/                          # downloaded YARA rules + offline intel (git-ignored)
└── runs/                           # per-run output directories (git-ignored)
```

---

## Documentation

The full English documentation set lives in
[`docs/`](https://github.com/accessone67/linux-image-dfir/tree/master/docs):

- [Installation](https://github.com/accessone67/linux-image-dfir/blob/master/docs/INSTALLATION.md)
- [Usage / CLI reference](https://github.com/accessone67/linux-image-dfir/blob/master/docs/USAGE.md)
- [Docker](https://github.com/accessone67/linux-image-dfir/blob/master/docs/DOCKER.md)
- [Architecture](https://github.com/accessone67/linux-image-dfir/blob/master/docs/ARCHITECTURE.md)
- [Scoring](https://github.com/accessone67/linux-image-dfir/blob/master/docs/SCORING.md)
- [Verification & delivery bundles](https://github.com/accessone67/linux-image-dfir/blob/master/docs/VERIFICATION-AND-DELIVERY.md)

## Citing

If you use linux-image-dfir in research or incident response, cite it via
[`CITATION.cff`](https://github.com/accessone67/linux-image-dfir/blob/master/CITATION.cff):

```text
Tambet Paide. linux-image-dfir. Version 1.0.0.
https://github.com/accessone67/linux-image-dfir
```

---

## License

Apache License 2.0. Provided as-is for **authorized** forensic analysis and
incident response — ensure you have legal authority before analyzing any image.
