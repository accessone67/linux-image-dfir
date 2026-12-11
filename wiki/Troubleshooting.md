# Troubleshooting

## The run says a tool is MISSING

Run the dependency check to see exactly what is missing and how to install it:

```bash
sudo ./scripts/check_requirements.sh            # check-only
sudo ./scripts/check_requirements.sh --install  # check + install
```

Missing tools do **not** abort the workflow — the affected stage records
`SKIP`/`MISSING` and the run continues.

## ClamAV/YARA scan is extremely slow

The scan uses single-threaded `clamscan` when the `clamav-daemon` is not
running. Enable the daemon for a large speedup (the stage drops from ~1 hour to
a few minutes):

```bash
sudo systemctl enable --now clamav-daemon
```

Then re-run; the scanner should report `clamdscan` instead of `clamscan`.
Verify the daemon has loaded signatures first (`sudo clamdscan --ping 30`).

## Plaso is SKIPPED (or too slow)

- Plaso needs the Docker service: `sudo systemctl start docker`.
- In **container** mode Plaso runs on the host, not in the container — pass
  `--skip-plaso` in container mode.
- To keep the full ClamAV/YARA scan but skip the slow super-timeline, pass
  `--skip-plaso` (or use `--profile triage`).

## API keys are not picked up under sudo

`sudo` strips the caller's environment. The orchestrator re-reads explicit
`export VT_API_KEY=...` / `export OTX_API_KEY=...` lines from the invoking
user's `~/.bashrc` automatically. If it still fails:

1. Confirm the key line is exactly `export KEY=value` (no quotes around the
   variable name, no inline comments after the value).
2. Pass the key inline: `sudo VT_API_KEY=... ./run_full_forensics.sh ...`.

## "target is busy" when unmounting

A process still holds a file descriptor in the evidence mount. This is handled
automatically by the orchestrator's unmount ordering; if it appears in manual
runs, close any terminal still `cd`-ed into the mount point and re-run the
unmount.

## Evidence mounts read-only but files still appear writable

Loop/LVM/LUKS mounting is read-only by construction. If a mount unexpectedly
succeeds read-write, the toolkit aborts before scanning. Check that the image
file itself is not mounted elsewhere and that `mount -o ro` is honoured.

## `check_config.sh` fails

Common causes:

- `config/config.local.conf` is world-readable — fix with
  `chmod 600 config/config.local.conf`.
- A secret or API key was accidentally committed — remove it and rely on
  environment variables / `secrets.local.conf` (0600).
- An unsafe `org_slug` (spaces or path separators) — use `[a-z0-9._-]+`.

## Report shows "0 confirmed" but I expected a detection

By design, only reverse shells, real ClamAV malware signatures (not `PUA.` /
`Heuristics.`) and VirusTotal `MALICIOUS` verdicts are *confirmed*. Everything
else is heuristic and requires analyst review — it is reported, but never
auto-confirmed. See [Risk scoring](Scoring).

## Where are the logs?

```text
runs/<CASE_ID>_<UTC>/logs/run_full_forensics.log      # orchestrator log
runs/<CASE_ID>_<UTC>/logs/modules/*.log               # per-module logs
```
