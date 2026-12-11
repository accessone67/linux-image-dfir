# Docker Guide — linux-image-dfir

Author: Tambet Paide — https://github.com/accessone67/linux-image-dfir

This guide covers building and running the **linux-image-dfir** container for
read-only Linux disk-image forensics. The image packages the full toolkit
(Debian 12 bookworm toolchain, Python modules, WeasyPrint for court-ready PDFs)
and uses `privileged: true` so the entrypoint can create loop devices and mount
evidence read-only inside the container.

---

## 1. Prerequisites

- Docker Engine 24+ with the Compose v2 plugin (`docker compose version`).
- `git` (to clone the repository).
- Enough free disk space for `./rules` (compiled YARA layers), the ClamAV
  database volume and your run output (`./runs`).

```bash
git clone https://github.com/accessone67/linux-image-dfir
cd linux-image-dfir
```

All commands below are run from the **repository root**.

---

## 2. Build the image

```bash
docker compose build
```

Or with plain Docker:

```bash
docker build -t linux-image-dfir:1.0.0 .
```

The image is tagged `linux-image-dfir:1.0.0` and its OCI labels carry the
author, source repository and license.

---

## 3. One-time setup (rules + ClamAV database)

The first run must populate `./rules` (3-layer pre-compiled YARA rules and
offline intel such as `rules/intel/mitre_attack_compact.json`) and the ClamAV
database volume. This step needs internet access **once**:

```bash
docker compose --profile setup run --rm setup-rules
```

What it does:

- Runs `./scripts/setup_rules.sh` inside the container.
- Writes downloaded/compiled rules into `./rules` (bind-mounted, so they persist
  on the host).
- Updates the ClamAV database in the named volume `clamav_db`.

Re-run it any time you want to refresh rules or virus definitions:

```bash
docker compose --profile setup run --rm setup-rules
```

---

## 4. Air-gapped (offline) transfer of rules and ClamAV DB

On an internet-connected machine, run `docker compose --profile setup run --rm setup-rules`
once, then export the two artifacts and copy them to the air-gapped host.

### 4.1 Export the ClamAV database volume

```bash
docker run --rm \
  -v linux-image-dfir_clamav_db:/var/lib/clamav:ro \
  -v "$PWD/clamav_db_export":/out \
  alpine sh -c 'tar czf /out/clamav_db.tar.gz -C /var/lib/clamav .'
```

This writes `clamav_db_export/clamav_db.tar.gz`.

### 4.2 Copy the rules directory

The `./rules` directory is a normal host directory. Archive it as-is:

```bash
tar czf rules.tar.gz rules
```

### 4.3 Import on the air-gapped host

Copy `rules.tar.gz` and `clamav_db.tar.gz` to the air-gapped host, then:

```bash
# 1) restore the rules directory into the repository root
tar xzf rules.tar.gz

# 2) restore the ClamAV database into the named volume
docker run --rm \
  -v linux-image-dfir_clamav_db:/var/lib/clamav \
  -v "$PWD/clamav_db_export":/in \
  alpine sh -c 'tar xzf /in/clamav_db.tar.gz -C /var/lib/clamav'

# 3) verify the restored artifacts are in place
ls rules/intel/mitre_attack_compact.json
ls clamav_db_export/clamav_db.tar.gz
```

After the import, scans run fully offline — no further network access is
required.

---

## 5. Read-only evidence scans

Place your evidence image under `./evidence` and run:

```bash
docker compose run --rm dfir \
  /evidence/disk.iso \
  --case-id CASE-2026-004 \
  --evidence-id EV-001 \
  --examiner "Tambet Paide" \
  --examiner-email "analyst@example.com" \
  --domain dfir
```

Key points:

- `docker-compose.yml` mounts `./evidence:/evidence:ro` — the evidence is
  **read-only at the container boundary**, enforcing ISO/IEC 27037.
- `./runs` is mounted read-write so the run output lands on the host under
  `./runs/<case>_<UTC>/`.
- The container runs `privileged: true` because loop-device handling
  (`losetup --read-only`) and `mount -o ro,noexec,nosuid,nodev` require it.

### 5.1 Passing API keys

API keys are read from environment variables and are **never** hardcoded in the
repository. Pass them through the Compose variable forwarding:

```bash
VT_API_KEY="your-virustotal-key" docker compose run --rm dfir \
  /evidence/disk.iso --case-id CASE-2026-004 --examiner "Tambet Paide"
```

`OTX_API_KEY`, `MISP_URL` and `MISP_API_KEY` are forwarded the same way (see
`docker-compose.yml`).

---

## 6. Verifying, rescoring and annotating an existing run

### 6.1 Re-verify a completed run

```bash
docker compose run --rm dfir verify runs/CASE-2026-004_*
```

This runs `./run_full_forensics.sh --verify-run` against the completed audit
directory.

### 6.2 Rescore and regenerate the report

```bash
docker compose run --rm dfir rescore \
  --audit-dir runs/CASE-2026-004_*
```

This runs `./scripts/regenerate_report.sh --rescore` and rebuilds
`DFIR_REPORT.html` plus the two court-ready PDFs.

### 6.3 Apply analyst annotations

Place `analyst_annotations.json` inside the run directory (or anywhere under
`./runs`), then:

```bash
docker compose run --rm dfir rescore \
  --audit-dir runs/CASE-2026-004_* \
  --annotations runs/CASE-2026-004_*/analyst_annotations.json
```

The report then groups findings into Confirmed Threats, Needs Analyst Review,
Analyst-Reviewed/Dismissed and Likely Noise.

---

## 7. Plaso super-timeline notes

Module 14 (Plaso) uses the `log2timeline/plaso` Docker image. **In container
mode, run Plaso on the host (or pass `--skip-plaso`):** the toolkit container
does not ship the Docker CLI, and even if the host Docker socket were mounted,
the host daemon cannot reach the container-internal `/mnt/dfir_mount_*` evidence
mounts. Plaso inside the container is therefore **not supported** — the stage
records `SKIP` when no Plaso image/daemon is reachable, and the rest of the
workflow continues.

On the **host**, the toolkit runs Plaso from the `log2timeline/plaso` Docker
image, raises the Plaso container file-descriptor limit
(`--ulimit nofile=65536:65536`) and auto-scales workers to the host CPU count
to avoid `OSError: [Errno 24] Too many open files`.

---

## 8. Output

```text
runs/<CASE_ID>_<UTC>/
├── DFIR_REPORT.html                 # executive/technical HTML report
├── evidence_manifest.sha512         # authoritative chain-of-custody manifest
├── reports/                         # summaries, findings index, PDFs, app_pdfs/
├── integrity/                       # chain of custody, hashes, metadata
├── artifacts/                       # 13 semantic analysis domains
├── raw/                             # timelines, logs, carved, swap
├── quarantine/                      # artifact triage vault
├── logs/                            # run_full_forensics.log + modules/
└── delivery/                        # report bundle + CERT package ZIPs
```

Open `DFIR_REPORT.html` in a browser for the executive/technical report.
