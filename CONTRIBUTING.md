# Contributing to V-WISE

Thank you for contributing to V-WISE.

## Rules

- Keep the repository **table-free**: do not use Markdown pipe tables or HTML table elements in any `.md` or `.html` file. Use headings, bullet lists, and SVG diagrams instead.
- Never commit secrets, keys, certificates, `.env` files, raw pfSense `config.xml` exports, GCP project IDs, public IPs, or personal identifiers.
- Label any script, template, or workflow you could not execute end-to-end against real infrastructure with `STATUS: UNTESTED` in its header.
- Do not fabricate test output, logs, PCAPs, screenshots, or timings.
- Use Unix LF line endings (`\n`) for all `.sh`, `.cnf`, FreeRADIUS, `hostapd`, and `wpa_supplicant` files.
- Keep all diagrams synchronized with repository IPs, VLANs, BSSIDs, channels, ports, and VM allocations by editing `docs/assets/src/generate_diagrams.py` and re-exporting both SVG and 3200 px PNG assets.

## Local Checks Before Submitting a PR

Run these checks locally:

```bash
python -m compileall wids wifi-core pfsense radius pki docs/assets/src scripts
ruff check --config wids/pyproject.toml wids wifi-core pfsense radius pki docs/assets/src scripts
pytest wids/tests pfsense/tests radius/tests wifi-core/tests pki/tests
python scripts/check_repo.py
```

On Linux or macOS, also run:

```bash
find . -name '*.sh' -not -path './.venv/*' -print0 | xargs -0 shellcheck
gitleaks detect --source . --redact --verbose
```

## Pull Request Scope

- Keep changes focused on a single layer or bug fix.
- Update `CHANGELOG.md` and `docs/decisions.md` when changing versions, firewall order, or architectural defaults.
- State clearly in the PR description what you actually ran versus what remains `STATUS: UNTESTED`.
