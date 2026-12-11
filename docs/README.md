# linux-image-dfir — Documentation

Author: Tambet Paide — https://github.com/accessone67/linux-image-dfir

Version: **1.0.0** · License: **Apache-2.0**

linux-image-dfir is an automated, read-only digital forensics and incident
response (DFIR) platform for Linux disk images (`.iso`, `.img`, `.qcow2`,
`.vmdk`, `.vdi`, `.E01`). It runs a complete, defensible workflow — from
chain-of-custody hashing through a 16-module deep audit, 9 secondary scanners,
APT indicators, VirusTotal/OSINT, IOC (STIX/MISP) extraction and 2-D risk
scoring to court-ready HTML + PDF reports and two tiered delivery ZIPs.

## Documentation index

| Document | Contents |
|---|---|
| [Installation](INSTALLATION.md) | Host prerequisites, dependency install, YARA/ClamAV setup, air-gapped operation |
| [Usage](USAGE.md) | Full CLI reference, profiles, flags, configuration, output layout |
| [Docker](DOCKER.md) | Building the image, read-only evidence mounts, air-gapped transfer, Plaso |
| [Architecture](ARCHITECTURE.md) | Repository layout, workflow stages, scanner inventory, scoring model |
| [Verification & delivery bundles](VERIFICATION-AND-DELIVERY.md) | `--verify-run`, tests, validation suite, report bundle + CERT package |
| [README](../README.md) | Project overview, quick start, badges |

## Quick start

```bash
git clone https://github.com/accessone67/linux-image-dfir
cd linux-image-dfir

sudo ./scripts/check_requirements.sh --install  # once: deps + rules + ClamAV DB
sudo ./run_full_forensics.sh /path/to/evidence.iso \
  --case-id CASE-2026-004 --examiner "Tambet Paide"
```

Open `runs/<case>_<UTC>/DFIR_REPORT.html` for the executive/technical report.
