# Contributing to `antigravity-pr-review`

Thank you for contributing! Because this repository is a **public GitHub Action** that runs with access to callers' `GEMINI_API_KEY` and `GITHUB_TOKEN`, security and reliability are top priorities.

## Local Development

This project uses [`uv`](https://docs.astral.sh/uv/) and Python 3.11+.

### Run Unit Tests
```bash
uv run --frozen --only-group dev python -m unittest discover -s scripts -p "test_*.py" -v
```

### Update Lockfile
If you modify `pyproject.toml`, regenerate `uv.lock`:
```bash
uv lock
```

## Security Guidelines for Pull Requests

All PRs are checked by `.github/workflows/ci.yml` and must follow these rules:

1. **No inline GitHub expressions in `run:` blocks:** Always pass `${{ ... }}` values through `env:` variables to prevent shell injection from untrusted PR titles, branch names, or comment bodies.
2. **Pin third-party actions to full 40-character commit SHAs:** Include a trailing version comment (e.g. `actions/checkout@<40-char-sha> # v7.0.1`).
3. **Least-privilege permissions:** Declare explicit `permissions:` on every workflow/job.
4. **Never leak secrets or private keys:** Ensure any new error messages or logs pass through `sanitize_sensitive_text()` and never send API keys in URL query parameters.
5. **Preserve fork PR safety:** Never allow untrusted fork code to execute with repository secrets by default.

## Release Process

1. Merge PRs to `main` after CI and Antigravity self-review pass.
2. Tag the release (`v1.x.y`) and move the major tag (`v1`) as documented in [README.md](README.md#release-tagging-maintainers).
