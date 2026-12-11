# Docker

The toolkit ships a Debian 12 (bookworm) container image. It requires
`privileged: true` because the entrypoint creates loop devices and mounts
evidence read-only inside the container.

## Build

```bash
docker compose build
# or: docker build -t linux-image-dfir:1.0.0 .
```

## One-time rules + ClamAV setup

```bash
docker compose --profile setup run --rm setup-rules
```

This runs `scripts/setup_rules.sh` inside the container, writes the compiled
YARA layers into `./rules` (bind-mounted) and updates the ClamAV database in
the named `clamav_db` volume. Re-run it any time to refresh rules/definitions.

## Read-only evidence scan

Place the image under `./evidence` and run:

```bash
docker compose run --rm dfir /evidence/disk.iso \
  --case-id CASE-2026-004 --examiner "Tambet Paide"
```

`docker-compose.yml` mounts `./evidence:/evidence:ro` — the evidence is
read-only at the container boundary (ISO/IEC 27037). `./runs` is mounted
read-write for output.

### API keys

```bash
VT_API_KEY="..." docker compose run --rm dfir /evidence/disk.iso --case-id CASE-2026-004
```

`OTX_API_KEY`, `MISP_URL` and `MISP_API_KEY` are forwarded the same way.

## Verify / rescore / annotate

```bash
docker compose run --rm dfir verify runs/CASE-2026-004_*
docker compose run --rm dfir rescore --audit-dir runs/CASE-2026-004_*
docker compose run --rm dfir rescore --audit-dir runs/CASE-2026-004_* \
  --annotations runs/CASE-2026-004_*/analyst_annotations.json
```

## Air-gapped transfer

On a connected machine run `docker compose --profile setup run --rm setup-rules`,
then export and copy the two artifacts:

```bash
docker run --rm -v linux-image-dfir_clamav_db:/var/lib/clamav:ro \
  -v "$PWD/clamav_db_export":/out alpine sh -c 'tar czf /out/clamav_db.tar.gz -C /var/lib/clamav .'
tar czf rules.tar.gz rules
```

On the offline host restore `rules/` and the volume:

```bash
tar xzf rules.tar.gz
docker run --rm -v linux-image-dfir_clamav_db:/var/lib/clamav \
  -v "$PWD/clamav_db_export":/in alpine sh -c 'tar xzf /in/clamav_db.tar.gz -C /var/lib/clamav'
```

## Plaso notes

- Plaso runs from the `log2timeline/plaso` Docker image on the **host**. The
  toolkit container omits the Docker CLI, and the host daemon cannot mount the
  container-internal `/mnt/dfir_mount_*` evidence paths — so run Plaso on the
  host, or pass `--skip-plaso` in container mode.
- The toolkit raises the Plaso container file-descriptor limit and auto-scales
  workers to avoid `OSError: [Errno 24] Too many open files`.
- Use `--skip-plaso` (or `--profile triage`) to skip the (slow) super-timeline
  while keeping the full ClamAV/YARA scan.

## Output

```text
runs/<CASE_ID>_<UTC>/
├── DFIR_REPORT.html                 # executive/technical HTML report
├── evidence_manifest.sha512         # authoritative chain-of-custody manifest
├── reports/          integrity/      artifacts/      raw/
├── quarantine/       logs/           delivery/
```
