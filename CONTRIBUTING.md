# Contributing to linux-image-dfir

Thank you for considering a contribution. This document describes how to set up
a development environment, run the tests, and propose changes.

## Code of conduct

Be respectful and constructive. Security researchers and incident responders
use this tool in legal and high-stakes contexts — keep discussions focused on
the code and the science.

## Getting started

```bash
git clone https://github.com/accessone67/linux-image-dfir
cd linux-image-dfir

# Install the forensic toolchain, YARA rules and ClamAV database
sudo ./scripts/check_requirements.sh --install

# Install Python dev dependencies
python3 -m pip install -r requirements.txt
```

The project is a mix of **Bash** (evidence collectors and the orchestrator) and
**Python** (analyzers, correlation, reporting). There is no build step.

## Development workflow

1. Fork the repository and create a feature branch:

   ```bash
   git checkout -b feat/my-change
   ```

2. Make your change. Follow the existing style:
   - Bash: `set -euo pipefail`, `shellcheck`-clean, UTC logging.
   - Python: stdlib-first, `typing` where useful, no new runtime dependencies
     without a strong reason.

3. Run the automated checks before committing:

   ```bash
   # Shell syntax check across the whole tree
   find . -name '*.sh' -not -path './runs/*' -not -path './rules/*' \
     -exec bash -n {} +

   # Python byte-compile check
   python3 -m compileall -q modules scripts

   # Unit + regression tests
   python3 -m unittest discover -s tests/unit -v

   # NIST CFTT-style validation (root-less)
   ./tests/run_validation_suite.sh
   ```

4. Commit with a clear, Conventional-Commits-style message
   (`fix(scanner): …`, `feat(analyzer): …`, `docs(README): …`, `test: …`).

5. Open a pull request against `master`. Describe the problem, the fix, and how
   it was tested.

## What we look for in a pull request

- **Host isolation** — any new code that reads the evidence must be rebased
  inside the evidence root and must never read the analyst's host filesystem.
- **Read-only evidence** — never write into the evidence mount.
- **No hardcoded paths** — derive paths from the toolkit root or
  `modules/core/layout.py`.
- **Tests** — add or update a unit test for behavioral changes.
- **Documentation** — update `README.md`, `docs/`, or `wiki/` when behavior or
  CLI changes.

## Security issues

Do **not** open a public issue for a vulnerability. See
[`SECURITY.md`](SECURITY.md) for the private reporting process.

## License

By contributing, you agree that your contribution will be licensed under the
project's [Apache-2.0](LICENSE) license.
