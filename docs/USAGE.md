# Usage

## Run the full workflow

```bash
sudo ./run_full_forensics.sh /path/to/evidence.iso \
  --case-id CASE-2026-004 \
  --evidence-id EV-001 \
  --examiner "Tambet Paide" \
  --examiner-email "analyst@example.com" \
  --domain dfir
```

The image is mounted read-only **once** and every scanner works against that
single mount point. Output is written to `runs/<case>_<UTC>/`.

## CLI reference

### Identity & case

| Flag | Meaning |
|---|---|
| `--case-id <id>` | Case number (`^[A-Za-z0-9._-]+$`) |
| `--evidence-id <id>` | Evidence identifier |
| `--examiner <name>` | Analyst name |
| `--examiner-email <email>` | Analyst email |
| `--domain <slug>` | Organization slug for report filenames |

### Inputs & output

| Flag | Meaning |
|---|---|
| `--yara-dir <dir>` | External YARA rules directory |
| `--out <dir>` | Run directory (default `runs/<case>_<UTC>/`) |
| `--memory <file>` | RAM capture for Volatility |
| `--pcap <file>` | Packet capture for Zeek/Suricata |

### Detection

| Flag | Meaning |
|---|---|
| `--severity high\|medium\|low` | Detection severity (default `high`) |
| `--profile triage\|standard\|deep` | Scan depth (default `standard`) |

### Skip stages

| Flag | Skips |
|---|---|
| `--skip-dependency-check` | Dependency/rules check |
| `--skip-deep-scan` | Hidden-access deep scanner |
| `--skip-intrusion-scan` | Intrusion/VM/timeline |
| `--skip-network-scan` | Network/log analysis |
| `--skip-background-scan` | Background activity |
| `--skip-persistence-scan` | Persistence/autoruns |
| `--skip-containers-scan` | Containers/boot |
| `--skip-carving` | Deleted-file carving |
| `--skip-suspicious-files` | Suspicious-file detection |
| `--skip-antivirus` | ClamAV/YARA full scan |
| `--skip-plaso` | Plaso super-timeline |

### Integrity & sealing

| Flag | Meaning |
|---|---|
| `--verify-run <dir>` | Independently re-verify a completed run and exit |
| `--tsa-url <url>` | RFC 3161 time-stamp the manifest |
| `--seal-asice` | Seal into a `.asice` container (digidoc-tool) |
| `--external-anchor <file>` | Optional external `.tsr`/`.asice` anchor |

### Delivery bundles

| Flag | Meaning |
|---|---|
| `--no-bundle` | Skip both delivery ZIPs |
| `--no-cert-bundle` | Build only the report bundle |
| `--portable-bundle <zip>` | Legacy single-ZIP report export |

Other useful flags: `--annotations <json>`, `--redact`, `--vt-upload`,
`--resume <dir>`, `--luks-keyfile <file>`, `--auto-install-deps`.

Maintenance passthrough flags run a single script and exit:
`--check-deps`, `--check-config`, `--setup-rules`, `--regenerate [opts]`.

## Profiles

- `triage` — fastest: skips Plaso, full AV/YARA, carving and VM analysis.
- `standard` (default) — full ClamAV/YARA scan; skips carving and VM analysis.
- `deep` — everything, including deleted-file carving and VM image analysis.

## Output layout

```text
runs/<CASE_ID>_<UTC>/
├── DFIR_REPORT.html                 # executive/technical HTML report
├── evidence_manifest.sha512         # authoritative chain-of-custody manifest
├── reports/                         # TRIAGE_SUMMARY.txt, FINAL_SUMMARY.txt,
│                                    #   FINDINGS_INDEX.txt, PDFs, app_pdfs/
├── integrity/                       # chain of custody, hashes, metadata
├── artifacts/                       # 13 semantic analysis domains
├── raw/                             # timelines, logs, carved, swap
├── quarantine/                      # artifact triage vault
├── logs/                            # run_full_forensics.log + modules/
└── delivery/                        # *_report_bundle.zip + *_cert_forensic_package.zip
```

## Verify, rescore and annotate an existing run

```bash
./run_full_forensics.sh --verify-run runs/<CASE_ID>_<UTC>
./scripts/regenerate_report.sh --rescore --audit-dir runs/<CASE_ID>_<UTC>
./scripts/regenerate_report.sh --rescore --audit-dir runs/<CASE_ID>_<UTC> \
  --annotations analyst_annotations.json
```

## Compare two runs

```bash
python3 modules/intel/diff_runs.py \
  --a runs/<A> \
  --b runs/<B>
```
