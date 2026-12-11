# Contributing to `goodfence`

Thank you for helping make deterministic polyglot governance stronger.

## Core Design Constraints

- **Zero runtime dependencies:** `goodfence` uses the Python 3.11+ standard library exclusively (`dependencies = []`). Do not add runtime packages.
- **No silent weakening:** Never add lint suppressions (`# noqa`, `# type: ignore`) or unexplained test skips to pass CI. Every bug fix or security hardening PR should ship a failing-before reproducer and a negative control.
- **Keep files focused:** Production Python modules stay well below 1,000 lines; `scripts/verify_export.py` stays at or under 360 lines and imports zero `goodfence` modules.

## Local Development Setup

```bash
# Install dev dependencies (pytest) into a local virtual environment
uv sync

# Run the full test suite
uv run pytest -v

# Dogfood structural governance on this repository
uv run goodfence report --root .
uv run goodfence check --root . --target HEAD
```

## Release & Export Verification

Whenever you add, rename, or remove shipped files in `src/`, `tests/`, `scripts/`, `docs/`, or root metadata:

1. Update `export/INVENTORY.txt` to match the exact wheel and sdist member sets.
2. Build and verify both artifacts with the independent clean-room verifier:

```bash
uv build --out-dir dist
python3 -I -S scripts/verify_export.py \
  --wheel dist/goodfence-*.whl \
  --sdist dist/goodfence-*.tar.gz \
  --inventory export/INVENTORY.txt
```

> **Note:** On pull requests, `protected-gates` verifies candidate artifacts against the **base branch's** `export/INVENTORY.txt` so a PR cannot relax its own allowlist. A PR that adds or renames shipped files will fail the base-ref inventory check until both the file change and `export/INVENTORY.txt` land together (via a maintainer-pushed commit or an admin merge under branch protection).

## Policy-Change PR Discipline

In repositories using `--mode team` and `goodfence check --ci --target <branch>`:

- **Tightening** (lowering limits, retiring clones/cycles/suppressions, deleting waivers) may ride alongside code changes.
- **Loosening** (adding exclusions, raising limits, adding or extending waivers) must land in a standalone policy-only PR reviewed by repository owners before the code PR merges.
