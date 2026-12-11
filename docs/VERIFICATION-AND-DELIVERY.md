# Verification & delivery bundles

## Independent verification

```bash
./run_full_forensics.sh --verify-run runs/<CASE_ID>_<UTC>
```

The verifier checks:

- the authoritative `evidence_manifest.sha512`
- PDF `.sha256` sidecars (and skips evidence-source hash inventories such as
  `critical_binaries.sha256` that would otherwise be checked against the host)
- RFC 3161 `.tsr` tokens
- `integrity/case_metadata.json`, `artifacts/index/findings_index.json`,
  chain-of-custody file
- delivery-bundle `.sha256` sidecars

## Automated tests

```bash
python3 -m unittest discover -s tests/unit -v   # unit + regression tests
./tests/run_validation_suite.sh                 # NIST CFTT-style validation
```

## Delivery bundles

At the end of a successful run the toolkit automatically builds two tiered ZIP
archives (both with `sha256sum -c` sidecars):

### 1. Report bundle (`*_report_bundle.zip`)

Management / legal / court-friendly. Contains the report, PDFs, chain of
custody, triage/final summaries, findings index, `integrity/`, Teams/Ásbrú
PDFs and analysis outputs **up to 25 MB per file**. It includes
`BUNDLE_MANIFEST.txt` and explicitly excludes:

- `quarantine/artifact_triage_vault.zip` (password-protected suspected malware)
- Plaso `raw/timelines/timeline.plaso` / `timeline.csv` / mactime / bodyfile
- the whole `raw/` telemetry tree (`raw/carved/`, `raw/swap/swap_strings_*`, …)
- any file > 25 MB, SQLite `-wal`/`-shm`, and delivery archives themselves

### 2. CERT forensic package (`*_cert_forensic_package.zip`)

Full technical handoff for CERT/SOC/peer examiners: every artifact needed to
independently re-verify, run retro-hunts, inspect timelines, query the SQLite
artifact database and reverse the quarantined binaries — **without** transferring
the multi-GB source image. It includes `CERT_HANDOFF_README.txt` (case metadata,
verification command, entry-point index, malware-handling notice) and stores
`artifact_triage_vault.zip` uncompressed (`ZIP_STORED`, password `infected`).

### Flags

| Flag | Meaning |
|---|---|
| `--no-bundle` | skip both delivery ZIPs |
| `--no-cert-bundle` | build only the report bundle |
