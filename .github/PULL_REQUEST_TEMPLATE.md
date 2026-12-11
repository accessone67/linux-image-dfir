## Summary

Describe what this PR changes and why.

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Documentation
- [ ] Test / CI
- [ ] Other (describe):

## Testing

Describe how you verified the change:

- [ ] `bash -n` on all shell scripts
- [ ] `python3 -m compileall` on `modules/` and `scripts/`
- [ ] `python3 -m unittest discover -s tests/unit -v`
- [ ] `./tests/run_validation_suite.sh`
- [ ] End-to-end run against a test image

## Host-isolation checklist

- [ ] Evidence is only ever read, never written.
- [ ] Evidence paths are rebased inside the evidence root; no host paths are followed.
- [ ] No hardcoded paths; paths derive from the toolkit root or `modules/core/layout.py`.
- [ ] No secrets or API keys are introduced into the repository.

## Documentation

- [ ] `README.md` / `docs/` / `wiki/` updated where behaviour changed.
