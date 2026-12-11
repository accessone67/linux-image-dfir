# Configuration

Identity and defaults are read from `config/config.local.conf` (falling back to
`config/config.conf`). Any missing value is prompted interactively at run start.

## Configuration keys

| Key | Purpose | Example |
|---|---|---|
| `examiner` | Analyst name (report author) | `Tambet Paide` |
| `examiner_email` | Analyst email | `analyst@example.com` |
| `case_id` | Case / investigation number | `CASE-2026-004` |
| `evidence_id` | Evidence identifier | `EV-001` |
| `org_slug` | Organization slug used in report filenames | `dfir` |

## Setting up

```bash
cp config/config.conf config/config.local.conf
$EDITOR config/config.local.conf
./scripts/check_config.sh
```

`config.local.conf` is git-ignored, so your identity and case defaults are never
committed.

## Secrets (API keys)

API keys are environment variables and are **never** committed:

```bash
export VT_API_KEY=...     # VirusTotal hash lookup + optional upload
export OTX_API_KEY=...    # AlienVault OTX
export MISP_URL=...       # MISP instance (optional)
export MISP_API_KEY=...   # MISP API key (optional)
```

> When running under `sudo`, the orchestrator re-reads explicit
> `export KEY=...` lines from the invoking user's `~/.bashrc` (never the whole
> file) so keys survive the environment strip.

## Configuration security check

`./scripts/check_config.sh` validates:

- file permissions (`config.local.conf` should not be world-readable)
- hard-coded secrets in tracked files
- unsafe slugs in `org_slug` / `case_id`
- consistent report filenames

## Precedence

CLI flags > `config/config.local.conf` > `config/config.conf` > interactive
prompt. For example, `--examiner "Jane Doe"` always overrides the file value.
