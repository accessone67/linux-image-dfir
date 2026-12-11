# Risk scoring

Every finding is scored on two axes — **Severity × Confidence** — so a clean
system is never reported as compromised.

## Confirmed vs. heuristic

- **Confirmed (85–100)**
  - Reverse-shell patterns (`/dev/tcp`, `nc -e`, …)
  - ClamAV malware signatures (excluding `PUA.` and `Heuristics.`)
  - VirusTotal `MALICIOUS` verdicts
  - `reverse_shells.json` `confirmed_lines`
- **Heuristic (0–84)**
  - Everything else: PUA, suspicious locations, `curl|sh`, large archives, etc.
  - Never auto-confirmed; always requires analyst review.
- **0** — no findings exist.

## Overall risk score

| Score | Meaning |
|---|---|
| **0** | No findings. |
| **1–84** | Only heuristic findings require review. |
| **85–100** | At least one confirmed threat. |

The score is derived from the 2-D matrix (Severity × Confidence). Only
structured counters contribute — file sizes and prose headers never do.

## Confidence bands

| Confidence | Trigger |
|---|---|
| `confirmed` | a structured confirmed signal (see above) |
| `high` | ≥1 high/medium structured hit |
| `medium` | ≥1 low structured hit |
| `low` | no structured hits |

Heuristic confidence is hard-capped below the 85 "confirmed infection" band.

## Finding tiers in the HTML report

1. **Confirmed Threats**
2. **Needs Analyst Review**
3. **Analyst-Reviewed / Dismissed** (`--annotations`)
4. **Likely Noise / False Positives** (collapsed by default)

Each finding carries an `F-###` id, a one-sentence "What does this mean?"
explanation, severity/confidence, MITRE ATT&CK techniques and an evidence-file
preview.

See also
[`docs/SCORING.md`](https://github.com/accessone67/linux-image-dfir/blob/master/docs/SCORING.md).
