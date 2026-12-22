# goodfence

`st-n/goodfence` is a deterministic polyglot structural, CI, and test-integrity gate (11 languages): Python 3.11+ CLI (`src/goodfence/`, stdlib + Git, `dependencies = []`) and Rust native engine (`rust/`, edition 2024, `publish = false`). Exit codes: `0` clean, `1` findings, `2` cannot decide (failure), `3` review refused/failed.

## Hard rules

- Never edit `.goodfence/` or add waivers/variants to pass checks.
- Never weaken tests/oracles, add suppressions (`# noqa`, `# type: ignore`, `#[allow(...)]`), or add skips without `reproducer:`.
- Never `git push`, tag, publish, `reset --hard`, or `stash`. Releases and policy-only PRs are owner actions.
- No secrets, internal host paths, or AI attribution trailers in commits or files.
- Keep `AGENTS.md` <= 3,200 B (UTF-8, LF) and `CLAUDE.md` a regular file equal to `@AGENTS.md\n` (not a symlink).

## Build and verify

- Python: `uv sync && uv run --locked pytest -v` (`-n auto` supported).
- Rust: `cargo test --manifest-path rust/Cargo.toml --locked` (CI also runs `--features failpoints`; never in releases).
- Architecture: `python3 -B scripts/check_architecture.py --check` (`src/goodfence/` < 1,000 lines; `scripts/verify_export.py` <= 360 guidance / 400 enforced, no `goodfence` imports).
- Gate: `goodfence check --root . --target <base>` or `goodfence check --ci --target <base>` (protected PR base with merge base, full history).
- Export: `uv build --out-dir dist && python3 -I -S scripts/verify_export.py --wheel dist/goodfence-*.whl --sdist dist/goodfence-*.tar.gz --inventory export/INVENTORY.txt`.
- Notices (on `rust/Cargo.lock` or `rust/deny.toml` edits): `(cd rust && cargo fetch --locked) && python3 -I -B packaging/native/gen_notices.py --root . --check`.

## Parity

- Python and Rust engines must agree on severity class and exit codes.
- Differential check (`python3.14` required): `cargo build --manifest-path rust/Cargo.toml --locked --bin goodfence`, `uv run --locked --no-sync pytest -v tests/ng/O tests/ng/Y tests/ng/F` (> 0 tests, 0 failures, 0 skips), and oracle `python3.14 -I -S tests/ng/Y/test_python_v2_parity.py`.
- Python CLI is the final authority in protected CI.

## Policy and packaging

- Tightening may ride with code. Loosening (exclusions, limits, waivers, languages, `[tests.integrity]`, `[ci]`, `[lockfiles.cargo]`) lands in a standalone owner-reviewed policy PR first (`goodfence-policy-mixed`).
- Guarded archive edits (`export/INVENTORY.txt`, `.github/workflows/*.yml`, `scripts/verify_export.py`) land before matching code/docs/tests PRs; never squash together.
- Keep `uv.lock` and `rust/Cargo.lock` pinned and honor `rust/deny.toml`. Do not add `AGENTS.md` or `CLAUDE.md` to `pyproject.toml` `sdist.include`.
- Tests use `tests/conftest.py` tripwire: no host config writes; non-loopback blocked except `built_dist` `uv build` Hatchling fetch (`GOODFENCE_TEST_OFFLINE=1` sets `UV_OFFLINE=1`).

## Docs

[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [THREAT_MODEL.md](docs/THREAT_MODEL.md) · [ARCHITECTURE.md](docs/ARCHITECTURE.md) · [HOOKS.md](docs/HOOKS.md) · [SCRIPTS.md](docs/SCRIPTS.md) · [THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md)
