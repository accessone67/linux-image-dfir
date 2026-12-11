# FAQ

## Is the evidence image modified?

No. The image is mounted **read-only** (`ro,noexec,nosuid,nodev`) exactly once,
and pre/post SHA-512 hashes are compared to prove bit-identical immutability.
The evidence root is never written to.

## Does it scan my own (analyst) machine?

No. Absolute symlinks inside the evidence are rebased back inside the evidence
root, LVM/RAID discovery is scoped to the evidence loop device, and rootkit
checks run offline static tests only. Host paths are never followed.

## Why does it need root?

Loop-device handling (`losetup`), read-only mounting and LVM/LUKS detection
require root privileges.

## What image formats are supported?

`.iso` (live/install ISOs, incl. hybrid and SquashFS), `.img` (raw dd), `.E01`
(Expert Witness via `ewfmount`), and virtual-disk formats `.qcow2`, `.vmdk`,
`.vdi` (via `qemu-nbd`). LUKS and LVM/RAID inside the image are detected
automatically.

## Can it run fully offline?

Yes. MITRE ATT&CK, CISA KEV, Debian/Ubuntu trackers and compiled YARA layers
are read from local files. Once `rules/` and the ClamAV database are prepared
(on a connected machine), scans run fully offline. VirusTotal lookups are
optional and require network.

## What does "confirmed" vs "heuristic" mean?

Confirmed findings (reverse shells, real ClamAV malware signatures, VirusTotal
`MALICIOUS`) can lift the risk score into 85–100. Everything else is heuristic
(0–84) and requires analyst review — it is never auto-confirmed. See
[Risk scoring](Scoring).

## How do I skip the slow stages?

```bash
--skip-plaso        # skip Plaso super-timeline
--skip-antivirus    # skip ClamAV/YARA full scan
--profile triage    # fastest profile (skips Plaso, AV/YARA, carving, VM)
```

## Can I re-score or regenerate the report later?

Yes:

```bash
./run_full_forensics.sh --verify-run runs/<CASE_ID>_<UTC>          # re-verify
./scripts/regenerate_report.sh --rescore --audit-dir runs/<CASE_ID>_<UTC>
./scripts/regenerate_report.sh --rescore --audit-dir runs/<CASE_ID>_<UTC> \
  --annotations analyst_annotations.json
```

## What delivery bundles are produced?

Two tiered ZIPs, both with `.sha256` sidecars:

1. `*_report_bundle.zip` — management/legal/court report package.
2. `*_cert_forensic_package.zip` — full technical handoff for CERT/SOC.

Control them with `--no-bundle` / `--no-cert-bundle`.

## How do I compare two snapshots?

```bash
python3 modules/intel/diff_runs.py --a runs/<A> --b runs/<B>
```

## Is it legal to use?

Only for **authorized** forensic analysis and incident response. Ensure you have
legal authority before analyzing any image.
