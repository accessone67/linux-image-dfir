# Example output — `example/`

This folder contains a single, anonymized example of the HTML report that
`run_full_forensics.sh` writes at the end of every run
(`runs/<case>_<UTC>/DFIR_REPORT.html`).

- [`DFIR_REPORT.html`](DFIR_REPORT.html) — the generated court-ready report.

To produce a real one yourself:

```bash
./run_full_forensics.sh /path/to/evidence.iso
```

## Anonymization notes

The example was produced from a real investigation and then scrubbed so no
evidence file, machine, or network can be identified:

| Type                        | Example value                                       |
| --------------------------- | --------------------------------------------------- |
| Evidence image path         | `/mnt/evidence/demo-disk-image.iso`                 |
| Evidence mount point        | `/mnt/dfir_mount_20261206T101850Z/dfir_mount.XXXXXX`|
| Toolkit install path        | `/opt/linux-image-dfir`                             |
| Home directory / usernames  | `home/user`, `user`                                 |
| Hostname                    | `demo-host`                                         |
| Internal IP addresses       | RFC 5737 ranges (`192.0.2.10`, `198.51.100.20`)     |
| Image SHA-512               | all-zero hex                                        |
| SSH key fingerprints/hashes | all-zero / placeholder hex                          |

The examiner name (`Tambet Paide`) and e-mail (`ptamps@gmail.com`) are kept
intentionally — they are the author's own contact details.
