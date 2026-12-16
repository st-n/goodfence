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

> **Note:** On pull requests, `protected-gates` verifies candidate artifacts against the **base branch's** `export/INVENTORY.txt` so a PR cannot relax its own allowlist. When changing archive membership (adding, renaming, or removing shipped modules, tests, scripts, or docs), coordinate a two-step landing sequence:
> 1. Independently rebuild the candidate artifacts and review the exact normalized inventory diff.
> 2. Land the `export/INVENTORY.txt` update on the protected base branch first (freezing unrelated merges and release publication in the window), and land the matching source/test changes immediately afterward so `goodfence check --ci --target <inventory-commit>` passes cleanly on the assembled revision.

## Policy-Change PR Discipline

In repositories using `--mode team` and `goodfence check --ci --target <branch>`:

- **Tightening** (lowering limits, retiring clones/cycles/suppressions, deleting waivers, disabling `[lockfiles.cargo]` permissions) may ride alongside code changes.
- **Loosening** (adding exclusions, raising limits, adding or extending waivers, activating `[lockfiles.cargo]`, changing monitored Cargo paths, or enabling any `[lockfiles.cargo]` permission such as `allow_version_change = true`) must land in a standalone owner-reviewed policy-only PR before the code or lockfile-update PR merges, and permissions should be restored to `false` once the intended update lands.
