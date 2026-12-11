# ==============================================================================
# linux-image-dfir — read-only Linux disk-image DFIR platform
# Author: Tambet Paide
# ==============================================================================
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    LC_ALL=C \
    TZ=UTC \
    DFIR_IN_DOCKER=1

# Forensic toolchain (Debian 12 bookworm). WeasyPrint pulls its own fonts.
RUN apt-get update && apt-get install -y --no-install-recommends \
        sleuthkit yara clamav clamav-daemon chkrootkit foremost binwalk \
        squashfs-tools e2fsprogs btrfs-progs lvm2 cryptsetup-bin gdisk mdadm \
        debsums libcap2-bin binutils file openssh-client acct sysstat vnstat \
        initramfs-tools-core qemu-utils genisoimage xxd systemd openssl curl \
        git unzip zip gpgv kmod fdisk ewf-tools python3 python3-pip python3-yaml python3-snappy \
        weasyprint fonts-dejavu-core ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/clamav /var/log/clamav \
    && chown -R clamav:clamav /run/clamav /var/log/clamav /var/lib/clamav

WORKDIR /opt/linux-image-dfir

# Copy toolkit (the .dockerignore excludes evidence/runs/rules/.git).
COPY . /opt/linux-image-dfir

# Ensure every shell entrypoint is executable regardless of host umask.
RUN find /opt/linux-image-dfir -name '*.sh' -exec chmod +x {} + \
    && chmod +x /opt/linux-image-dfir/scripts/*.sh /opt/linux-image-dfir/modules/*/*.sh

ENTRYPOINT ["/opt/linux-image-dfir/scripts/docker-entrypoint.sh"]

LABEL org.opencontainers.image.title="linux-image-dfir" \
      org.opencontainers.image.description="Automated, read-only Linux disk image DFIR platform (ISO/IEC 27037, NIST SP 800-86, MITRE ATT&CK)" \
      org.opencontainers.image.authors="Tambet Paide" \
      org.opencontainers.image.source="https://github.com/accessone67/linux-image-dfir" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.licenses="Apache-2.0"
