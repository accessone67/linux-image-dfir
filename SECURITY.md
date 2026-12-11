# Security Policy

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

To report a vulnerability, contact the maintainer privately:

- Email: ptamps@gmail.com
- Subject: `[SECURITY] linux-image-dfir`

Please include:

1. The affected version (or commit).
2. A description of the vulnerability and its impact.
3. Steps to reproduce, or a proof-of-concept if available.
4. Any suggested remediation.

You will receive an acknowledgement within 7 days and a status update within
30 days. We follow a coordinated-disclosure process: the fix is prepared in
private and released with an advisory before the issue is discussed publicly.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | ✅ Yes   |
| < 1.0   | ❌ No    |

## Security expectations

linux-image-dfir performs forensic analysis and therefore runs with root
privileges. The project is designed around several safety invariants:

- Evidence is mounted **read-only** (`ro,noexec,nosuid,nodev`).
- Absolute symlinks inside the evidence are **rebased** back inside the
  evidence root; host paths are never followed.
- LVM/RAID discovery is scoped to the evidence loop device.
- Secrets (API keys) are read from environment variables or a `0600`
  `secrets.local.conf` and are **never** committed.

These invariants are security-relevant. A change that violates them (for
example, a scanner that follows a host symlink, or mounts evidence writable)
is treated as a security regression. Please review any change against the
"Host isolation" checklist in [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Responsible use

This tool is intended for **authorized** forensic analysis and incident
response only. Ensure you have legal authority before analyzing any image.
