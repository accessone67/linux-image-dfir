# Installation

linux-image-dfir targets **Debian 12/13** and **Ubuntu 22.04/24.04**. Root
privileges are required for loop-device handling and read-only mounting.

## 1. Install dependencies, YARA rules and AV databases

```bash
sudo ./scripts/check_requirements.sh --install
```

This installs the forensic toolchain (`sleuthkit`, `yara`, `clamav`,
`clamav-daemon`, `chkrootkit`, `foremost`, `binwalk`, `squashfs-tools`,
`btrfs-progs`, `lvm2`, `cryptsetup-bin`, `gdisk`, `mdadm`, `genisoimage`,
`xxd`, `zip`, `weasyprint`, Python tooling, …), downloads/compiles the YARA
layers, updates the ClamAV database and pulls the Plaso Docker image.

The check is safe to re-run at any time. Without `--install` it runs in
check-only mode and, when a terminal is attached, interactively offers to
install missing packages (`--no-prompt` suppresses the question).

## 2. Configuration

```bash
cp config/config.conf config/config.local.conf
$EDITOR config/config.local.conf
./scripts/check_config.sh
```

Identity/defaults (`examiner`, `examiner_email`, `case_id`, `evidence_id`,
`org_slug`) come from `config.local.conf`; any missing value is prompted
interactively at run start.

Secrets are environment variables and are never committed:

```bash
export VT_API_KEY=...    # VirusTotal (optional)
export OTX_API_KEY=...   # AlienVault OTX (optional)
```

## 3. Docker

The toolkit also ships a Debian 12 container image — see
[Docker](DOCKER.md). No host toolchain installation is required beyond
Docker Engine + the Compose v2 plugin.

## 4. Air-gapped operation

On an internet-connected machine run
`sudo ./scripts/check_requirements.sh --install` once, then copy `rules/` and
the ClamAV database to the offline host. The Docker guide documents
exporting/importing the `clamav_db` volume. Once rules and databases are
present, scans run fully offline.
