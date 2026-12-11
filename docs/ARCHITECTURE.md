# Architecture

## Principles

1. **Read-only acquisition** — evidence is mounted `ro,noexec,nosuid,nodev` once
   and every scanner works against that single mount point.
2. **Zero host contamination** — absolute symlinks inside the evidence are
   rebased back inside the evidence root (`resolve_in_root()` /
   `safe_read_text()`); LVM discovery is scoped to the evidence loop device;
   chkrootkit runs offline static tests only; `clamscan` does not follow
   symlinks.
3. **Chain of custody** — pre/post SHA-512 of the image, per-run
   `evidence_manifest.sha512`, `.sha256` sidecars and RFC 3161 `.tsr` tokens.
4. **Structured, defensible scoring** — only structured counters contribute;
   prose headers and file sizes never do.

## Repository layout

```text
.
├── run_full_forensics.sh            # single entry point
├── scripts/                         # maintenance + container entrypoints
│   ├── check_requirements.sh        # dependency check / install (--no-prompt)
│   ├── check_config.sh              # configuration security check
│   ├── setup_rules.sh               # YARA layers + offline intel + ClamAV
│   ├── regenerate_report.sh         # regenerate HTML/PDF from an existing run
│   └── docker-entrypoint.sh         # container verify / rescore / test subcommands
├── config/                          # config.conf + config.conf.example
├── Dockerfile / docker-compose.yml  # containerized execution
├── sonar-project.properties         # SonarQube Cloud configuration
├── .github/workflows/sonarcloud.yml # SonarQube Cloud CI
├── docs/                            # this documentation set
├── wiki/                            # GitHub wiki source (Home + _Sidebar)
├── modules/
│   ├── core/                        # dfir_core.py, layout.py, mount_evidence.sh,
│   │                                #   pdf_report.py, baseline_whitelist.py, colors.sh
│   ├── rules/                       # malware_rules.yar (built-in)
│   ├── scanners/                    # Bash evidence collectors (--root / --iso)
│   ├── analyzers/                   # Python evidence parsers (e.g. dfir_deep_engine.py,
│   │                                #   ELF/RPATH engine, --root)
│   ├── intel/                       # correlation, threat intel, SIEM, diffing
│   └── reporting/                   # scoring, SQLite, HTML/PDF, delivery, verify
├── tests/                           # unit + regression + NIST CFTT validation
├── rules/                           # downloaded rules + intel (git-ignored)
└── runs/                            # per-case output (git-ignored)
```

The orchestrator also exposes maintenance passthrough flags — `--check-deps`,
`--check-config`, `--setup-rules` and `--regenerate [opts]` — which delegate to
the corresponding `scripts/` entrypoint and exit.

## Workflow phases

The orchestrator groups every step into six numbered phases with sequential
`X.Y` step IDs. Child scanners run with `DFIR_ORCHESTRATED=1`, so their
standalone `====` banners collapse to compact single lines beneath the
orchestrator's phase/step headers.

| Phase | Steps |
|---|---|
| 1/6 Pre-flight & evidence acquisition | `1.1` config/dependency check · `1.2` read-only evidence mount |
| 2/6 Core 16-module audit & super-timeline | `2.1` main audit · `2.2` Plaso super-timeline (async, or SKIP) |
| 3/6 Deep host & persistence scanners | `3.1` hidden access/reverse shell · `3.2` intrusion/VM/timeline · `3.3` network/logs · `3.4` background activity · `3.5` persistence/autoruns · `3.6` containers/boot/memory · `3.7` deleted file carving · `3.8` suspicious files |
| 4/6 Malware & compromise hunt | `4.1` antivirus/YARA/rootkit · `4.2` compromise indicators · `4.3` reverse shells · `4.4` nested VM images · `4.5` packages/CVE + critical binaries |
| 5/6 Provenance, deep analyzers & threat intelligence | `5.1` snapshot provenance + tool exclusions · `5.2` live-root analyzers (secrets, physical location, hidden persistence, enterprise identity, SBOM/CVE, obfuscated scripts, desktop) · `5.3` threat intel & correlation (APT → IOC → timeline → Sigma → Elastic behavior → optional → VirusTotal) · `5.4` artifact triage vault |
| 6/6 Chain of custody, scoring, reporting & delivery | `6.1` unmount + post-execution SHA-512 · `6.2` findings index + artifact SQLite DB + ATT&CK Navigator · `6.3` case metadata/summaries/AI context/redaction/HTML+PDF · `6.4` final manifest + `.tsr` + `.asice` + delivery ZIPs |

All analyzers and secondary scanners write into the 13 semantic domains under artifacts/ (and heavy raw outputs under raw/).

## Scoring model

See [Scoring](SCORING.md) for the Severity × Confidence matrix and the
confirmed-vs-heuristic banding.

## Host isolation highlights

- `modules/core/dfir_core.py::resolve_in_root()` rebases absolute symlinks and
  rejects host escapes (max 16 hops); `safe_read_text()` never reads the host.
- `modules/core/mount_evidence.sh` scopes LVM (`pvs`/`lvs`) strictly to the
  evidence loop.
- `modules/scanners/scan_antivirus.sh` runs chkrootkit offline static tests and
  `clamscan --follow-file-symlinks=0 --follow-dir-symlinks=0`.
- Bash scanners guard `cp`/`cat`/`grep` on evidence paths with
  `[[ -f "$f" && ! -L "$f" ]]` or an `ev_resolve`/`ev_read` rebasing helper.
