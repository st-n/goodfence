# Contributing to `goodfence`

Thank you for helping improve predictable structural checks across languages.

## Core design constraints

- **Minimal runtime dependencies:** The Python CLI uses the Python 3.11+ standard library and Git (`dependencies = []`). Do not add Python runtime packages.
- **No silent weakening:** Never add lint suppressions (`# noqa`, `# type: ignore`) or unexplained test skips to pass CI. Every bug fix or security hardening pull request should include a failing-before reproducer and a negative control.
- **Keep files focused:** Production Python modules stay below `1,000` lines; `scripts/verify_export.py` stays at or under `360` lines and imports zero `goodfence` modules.

## Local development setup

```bash gf:norun=needs-build-tools
# Install dev dependencies (pytest) into a local virtual environment
uv sync

# Run the full test suite
uv run pytest -v

# Check module ranks and line limits
python3 -B scripts/check_architecture.py --check

# Run goodfence on this repository
uv run goodfence report --root .
uv run goodfence check --root . --target HEAD
```

## Rust crate notices

Whenever `rust/Cargo.lock` or `rust/deny.toml` changes, fetch the locked crate archives and regenerate or verify `docs/THIRD_PARTY_NOTICES.md`:

```bash gf:norun=needs-build-tools
(cd rust && cargo fetch --locked)
python3 -I -B packaging/native/gen_notices.py --root .
python3 -I -B packaging/native/gen_notices.py --root . --check
```

## Release, documentation, and export verification

Check documentation on **every release**, including patches. Run the Quickstart and version tests with the normal suite or use the focused command below.

```bash gf:norun=needs-build-tools
uv run --locked pytest -q tests/test_0100_release.py -k 'documentation or quickstart'
```

When changing an example, update its test and run it from a fresh clone. Keep local trials separate from team setup. Verify flags, rule IDs, exit codes and hook instructions against each supported build. Label features that require a source build.

Before publication, check rendered links, release downloads, support dates or versions, notices and packaged skills. Match benchmark tables to their original results. Ask a reader to follow the installation and recovery steps without additional instructions.

Whenever you add, rename or remove shipped files in `src/`, `tests/`, `scripts/`, `docs/` or root metadata:

1. Update `export/INVENTORY.txt` to match the exact wheel and sdist member sets.
2. Build and verify both artifacts with the independent clean-room verifier:

```bash gf:norun=maintainer-only
uv build --out-dir dist
python3 -I -S scripts/verify_export.py \
  --wheel dist/goodfence-*.whl \
  --sdist dist/goodfence-*.tar.gz \
  --inventory export/INVENTORY.txt
```

> **Note:** On pull requests, `protected-gates` verifies candidate artifacts against the **base branch's** `export/INVENTORY.txt` so a pull request cannot relax its own allowlist. When changing archive membership (adding, renaming or removing shipped modules, tests, scripts or docs), coordinate a two-step landing sequence:
> 1. Independently rebuild the candidate artifacts and review the exact normalized inventory diff.
> 2. Land the `export/INVENTORY.txt` update (and any release workflow update) on the protected base branch first while freezing unrelated merges and release publication, then land the matching source, docs and test changes immediately afterward so `goodfence check --ci --target <inventory-commit>` passes cleanly on the assembled revision.
> 3. **Activation-test freeze note:** A pure-policy PR updating `export/INVENTORY.txt` or `.goodfence/config.toml` alone temporarily disagrees with `test_0100_release.py` and `check_architecture.py` until the matching code PR lands right after it. Do not squash protected and ordinary changes together, and keep unrelated merges and release tagging frozen until both PRs have landed and CI is green.

## Policy-change pull request discipline

In repositories using `--mode team` and `goodfence check --ci --target <branch>`:

- **Tightening** (lowering limits, retiring clones/cycles/suppressions, deleting waivers, disabling `[lockfiles.cargo]` permissions) may ride alongside code changes.
- **Loosening** (adding exclusions, raising limits, adding or extending waivers, removing languages or script `gate_commands`, adding `allow_suppressions` or `[hooks] allow_orphan_refs`, loosening `[tests.integrity]` or `[ci]`/`[ci.required]`, editing canonical linter-config slices, activating `[lockfiles.cargo]`, changing monitored Cargo paths, or enabling any `[lockfiles.cargo]` permission such as `allow_version_change = true`) must land in a standalone owner-reviewed policy-only pull request before the code or lockfile-update pull request merges, and permissions should be restored to `false` once the intended update lands.
