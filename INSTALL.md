# Installation Guide — DFIR Toolkit

This guide describes what must be installed for **all** scripts and modules to
work. It targets **Debian / Ubuntu**; equivalents for other distributions are
listed at the end.

See also the full documentation set in [`docs/`](docs/README.md).

## 1. Quick install (single command)

```bash
sudo apt update
sudo apt install -y \
  sleuthkit lvm2 cryptsetup-bin mdadm \
  gdisk e2fsprogs btrfs-progs squashfs-tools \
  debsums libcap2-bin util-linux binutils file \
  genisoimage xxd zip openssl kmod fdisk \
  qemu-utils libguestfs-tools ewf-tools \
  clamav clamav-daemon yara chkrootkit \
  python3 python3-pip python3-yaml python3-snappy docker.io \
  weasyprint openssh-client acct sysstat vnstat \
  foremost binwalk initramfs-tools-core \
  wtmpdb \
  coreutils findutils grep gawk sed tar gzip sudo
```

## 2. Automatic install (recommended)

```bash
# Run from the repository root.
# 1) Check + install missing packages (requires root).
#    At the end it ALSO runs setup_rules.sh automatically
#    (YARA community rules + freshclam + Plaso).
sudo ./scripts/check_requirements.sh --install

# (or run the rules/database update separately at any time:)
# sudo ./scripts/setup_rules.sh
```

`scripts/setup_rules.sh` downloads the following YARA rule sets into `rules/`:

- Neo23x0 `signature-base` (Florian Roth)
- YARA-Forge (compiled rules)
- ReversingLabs `reversinglabs-yara-rules`
- Elastic `protections-artifacts`

These rules are included in scans automatically (`scan_antivirus.sh` and
`--yara-dir`). `scripts/setup_rules.sh` also enables and starts `clamav-daemon`
so the multithreaded `clamdscan` scanner is used instead of slow
single-threaded `clamscan`.

## 3. Manual install (alternative)

```bash
# 3.1 Update the ClamAV virus databases
sudo systemctl stop clamav-freshclam 2>/dev/null || true
sudo freshclam
sudo systemctl enable --now clamav-daemon   # enable multithreaded scanning

# 3.2 Pull the Plaso super-timeline Docker image (Module 14)
sudo docker pull log2timeline/plaso
```

## 4. Why each package is required

| Package | Module / purpose |
|---|---|
| `sleuthkit` | `mmls`, `fls`, `fsstat`, `mactime` — partitions + deleted files |
| `lvm2` | Read-only LVM activation |
| `cryptsetup-bin` | LUKS encrypted partition detection |
| `mdadm` | Linux RAID detection |
| `gdisk` | GPT partition table |
| `e2fsprogs` | `tune2fs`, `debugfs` — ext filesystems |
| `btrfs-progs` | Btrfs subvolumes |
| `squashfs-tools` | `unsquashfs` — Live-ISO SquashFS |
| `debsums` | Package integrity (in addition to the built-in pure-Python check) |
| `libcap2-bin` | `getcap` — file capabilities |
| `util-linux` | `losetup`, `mount`, `blkid`, `blockdev` |
| `wtmpdb` | `last`/`wtmpdb` — login history and raw wtmp/btmp output (Debian 13 replaces `utmpdump`) |
| `binutils` | `readelf`, `objdump` — ELF analysis |
| `file` | File type detection |
| `genisoimage` | ISO9660/`mkisofs` inspection and repack helpers |
| `xxd` | Hex dumps for binary/signature analysis |
| `zip` | Delivery-bundle and portable-report ZIPs |
| `openssl` | RFC 3161 timestamp request, `.asice` signing, hashing |
| `kmod` | `modprobe`/`modinfo` — kernel-module analysis |
| `fdisk` | Partition-table parsing (`-l` on evidence images) |
| `qemu-utils` | `qemu-img`/`qemu-nbd` — `.qcow2`/`.vmdk`/`.vdi` conversion + NBD mount |
| `libguestfs-tools` | `virt-ls`/`guestfish` read-only VM inspection |
| `ewf-tools` | `ewfmount` — Expert Witness `.E01` images |
| `python3-yaml` | Sigma/YAML parsing |
| `python3-snappy` | Fast Snappy decompression for MS Teams LevelDB |
| `clamav` + `clamav-daemon` | Antivirus (`scan_antivirus.sh`) — `clamav-daemon` enables multithreaded `clamdscan` |
| `yara` | YARA signature scanning |
| `chkrootkit` | Rootkit detection |
| `python3` | All Python modules |
| `docker.io` | Plaso super-timeline |
| `weasyprint` | Court-admissible PDF generation |
| `openssh-client` | `ssh-keygen` — key fingerprints |
| `acct` | `lastcomm` — process accounting |
| `sysstat` | `sadf` — network time series |
| `vnstat` | Traffic counter databases |
| `foremost` | Deleted-file carving |
| `binwalk` | File carving (fallback) |
| `initramfs-tools-core` | `lsinitramfs` — initramfs contents |
| `coreutils`, `findutils`, `grep`, `gawk`, `sed`, `tar`, `gzip`, `sudo` | Base tools (usually preinstalled) |

## 5. Optional (better coverage, not required)

```bash
# digidoc-tool — Estonian eID software used only by --seal-asice to seal the
# run into a `.asice` container. Without it the run completes normally, just
# without a digital seal. See https://www.id.ee / https://github.com/open-eid.
sudo apt install -y digidoc-tool

# maldet (Linux Malware Detect) — optional second-opinion antivirus. It is
# auto-detected at runtime and run only when present; check_requirements.sh
# can install it from upstream (not an apt package).
```

## 6. Verify that everything is present

```bash
./scripts/check_requirements.sh
```

The script prints `OK` or `MISSING` for every tool, plus a fix suggestion.

## 7. Running

```bash
chmod +x run_full_forensics.sh scripts/*.sh modules/*/*.sh
sudo ./run_full_forensics.sh /path/to/hacked-system.iso \
  --case-id "CASE-2026-004" \
  --evidence-id "EV-001" \
  --examiner "Tambet Paide" \
  --examiner-email "analyst@example.com" \
  --domain "dfir"
```

To install missing packages automatically as part of the run, add
`--auto-install-deps`.

## 8. Other distributions

### Fedora / RHEL (dnf)
```bash
sudo dnf install -y \
  sleuthkit lvm2 cryptsetup mdadm gdisk e2fsprogs btrfs-progs squashfs-tools \
  debsums libcap binutils file genisoimage xxd zip openssl kmod \
  ewf-tools qemu-img libguestfs-tools python3-pyyaml python3-snappy \
  clamav clamav-update yara chkrootkit \
  python3 docker weasyprint openssh-clients psacct sysstat vnstat foremost \
  binwalk dracut
```
> On Fedora: `acct` is `psacct`; `initramfs-tools-core` is `dracut`;
> `qemu-utils` is `qemu-img`; `python3-yaml` is `python3-pyyaml`.

### Arch Linux (pacman)
```bash
sudo pacman -S --needed \
  sleuthkit lvm2 cryptsetup mdadm gptfdisk e2fsprogs btrfs-progs squashfs-tools \
  debsums libcap-ng binutils file genisoimage xxd zip openssl kmod \
  ewf-tools qemu-img libguestfs python-yaml python-snappy \
  clamav yara chkrootkit \
  python docker weasyprint openssh acct sysstat vnstat foremost binwalk \
  dracut
```
> On Arch: `xxd` is in `vim`; `qemu-utils` is `qemu-img`; `python3-yaml` is
> `python-yaml`; `python3-snappy` is `python-snappy`.

> `digidoc-tool` is Estonian eID software; if it is not in your repository, see
> https://www.id.ee or https://github.com/open-eid.

## 9. Notes

- The scripts require **root** privileges (`sudo`) — loop devices, read-only mounts.
- `scan_antivirus.sh` in ClamAV strict mode can take **hours** on large images;
  this is expected (whole-system + archive-internal scanning). Using `clamdscan`
  (multithreaded) reduces this dramatically.
- Plaso (Module 14) requires the Docker service: `sudo systemctl start docker`.
- If a tool is missing, the scripts **do not abort** — they record `SKIP`/`MISSING`
  and continue with the remaining analysis.
