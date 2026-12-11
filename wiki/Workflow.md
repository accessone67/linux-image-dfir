# Workflow & phases

`run_full_forensics.sh` groups every step into **six numbered phases**, each
with sequential `X.Y` step IDs. Evidence is mounted read-only **once** and every
scanner works against that single mount point.

| Phase | Steps | Produces |
|---|---|---|
| **1/6** Pre-flight & evidence acquisition | `1.1` config/dependency check · `1.2` read-only evidence mount | readiness report, single mount point |
| **2/6** Core 16-module audit & super-timeline | `2.1` main audit · `2.2` Plaso super-timeline (async, or SKIP) | `artifacts/*` domains, `raw/timelines/` |
| **3/6** Deep host & persistence scanners | `3.1`–`3.8` hidden access, intrusion/VM, network, background, persistence, containers/boot, carving, suspicious files | `artifacts/*`, `raw/*` |
| **4/6** Malware & compromise hunt | `4.1`–`4.5` antivirus/YARA/rootkit, compromise indicators, reverse shells, nested VM images, packages/CVE | `artifacts/antivirus/`, `artifacts/compromise_hunt/` |
| **5/6** Provenance, deep analyzers & threat intelligence | `5.1` snapshot provenance · `5.2` live-root analyzers · `5.3` threat intel & correlation · `5.4` artifact triage vault | `integrity/`, `artifacts/*`, `quarantine/` |
| **6/6** Chain of custody, scoring, reporting & delivery | `6.1` unmount + SHA-512 · `6.2` findings index + SQLite + ATT&CK Navigator · `6.3` metadata/summaries/HTML+PDF · `6.4` manifest + `.tsr` + `.asice` + delivery ZIPs | `reports/`, `DFIR_REPORT.html`, `delivery/` |

## Step detail

### Phase 1 — Pre-flight & evidence acquisition
- `1.1` validates configuration security and dependencies
  (`scripts/check_config.sh`, `scripts/check_requirements.sh`).
- `1.2` mounts the evidence read-only (`ro,noexec,nosuid,nodev`) with automatic
  ISO/loop/LVM/LUKS/SquashFS detection.

### Phase 2 — Core 16-module audit & super-timeline
- `2.1` runs `modules/scanners/main_audit.sh` (16 modules: hashing, boot/kernel,
  auth/PAM, persistence, packages, timeline, journal, network, containers,
  Python deep engine, Teams/Ásbrú, swap, AV/YARA hand-off, Plaso hand-off,
  post-verification, reports).
- `2.2` launches the Plaso super-timeline asynchronously (skipped with
  `--skip-plaso` or when Plaso is unavailable).

### Phase 3 — Deep host & persistence scanners (`3.1`–`3.8`)
Hidden access & reverse shells, intrusion/VM/timeline, network/logs, background
execution (auditd + pacct), persistence/autoruns, containers/boot/memory,
deleted-file carving, suspicious files.

### Phase 4 — Malware & compromise hunt (`4.1`–`4.5`)
ClamAV/YARA/rootkit, compromise indicators, reverse shells, nested VM images,
package/CVE + critical-binary baseline.

### Phase 5 — Provenance, deep analyzers & threat intelligence (`5.1`–`5.4`)
Snapshot creation-time verification, live-root analyzers (exposed secrets,
physical location, hidden persistence, enterprise identity, SBOM/CVE, obfuscated
scripts, desktop artifacts), threat intel & correlation (APT → IOC → timeline →
Sigma → Elastic behavior → optional → VirusTotal), and the artifact triage vault.

### Phase 6 — Chain of custody, scoring, reporting & delivery (`6.1`–`6.4`)
Unmount + post-execution SHA-512, findings index + SQLite DB + ATT&CK Navigator
layer, case metadata/summaries/HTML+PDF reports, and the final SHA-512 manifest
with optional RFC 3161 `.tsr` + `.asice` + delivery ZIPs.

## Profiles

| Profile | Behaviour |
|---|---|
| `triage` | Fastest: skips Plaso, full AV/YARA, carving and VM analysis. |
| `standard` (default) | Full ClamAV/YARA scan; skips carving and VM analysis. |
| `deep` | Everything, including deleted-file carving and VM image analysis. |

## Skipping stages

Every phase-3/4 scanner has a `--skip-*` flag (e.g. `--skip-antivirus`,
`--skip-plaso`, `--skip-carving`, `--skip-network-scan`). See
[Usage](https://github.com/accessone67/linux-image-dfir/blob/master/docs/USAGE.md)
for the complete list.
