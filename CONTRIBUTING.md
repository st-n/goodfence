# Contributing to `goodfence`

Thank you for helping improve predictable structural checks across languages.

## Core design constraints

- **Minimal dependencies:** The CLI is a single compiled Rust binary (`rust/Cargo.toml`) plus Git; no Python runtime is needed to run `goodfence`.
- **No silent weakening:** Never add lint suppressions (`#[allow(...)]`, `# noqa`, `# type: ignore`) or unexplained test skips to pass CI. Every bug fix or security hardening pull request should include a failing-before reproducer and a negative control.
- **Keep files focused:** Keep Rust modules focused and modular; `scripts/verify_export.py` stays at or under `400` lines (`360` guidance) and imports zero `goodfence` modules.

## Local development setup

```bash gf:norun=needs-build-tools
# Run the Rust test suite
cargo test --manifest-path rust/Cargo.toml --locked

# Build the CLI binary
cargo build --manifest-path rust/Cargo.toml --locked --bin goodfence

# Run goodfence on this repository
./rust/target/debug/goodfence report --root .
./rust/target/debug/goodfence check --root . --target origin/main
```

## Rust crate notices

Whenever `rust/Cargo.lock` or `rust/deny.toml` changes, fetch the locked crate archives and regenerate or verify `docs/THIRD_PARTY_NOTICES.md`:

```bash gf:norun=needs-build-tools
(cd rust && cargo fetch --locked)
python3 -I -B packaging/native/gen_notices.py --root .
python3 -I -B packaging/native/gen_notices.py --root . --check
```

CI also checks the crates. To run the same checks before you push, install [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) and [cargo-audit](https://github.com/rustsec/rustsec/tree/main/cargo-audit):

```bash gf:norun=needs-build-tools
(cd rust && cargo deny --locked check bans licenses sources)
(cd rust && cargo audit --deny warnings)
```

## Release, documentation, and export verification

Check documentation on **every release**, including patches. When changing an example, update its test and run it from a fresh clone. Keep local trials separate from team setup. Verify flags, rule IDs, exit codes and hook instructions against each supported build. Label features that require a source build.

Before publication, check rendered links, release downloads, support dates or versions, notices and packaged skills. Match benchmark tables to their original results. Ask a reader to follow the installation and recovery steps without additional instructions.

Whenever you add, rename or remove shipped files listed in `export/INVENTORY.txt` (today `src/`, `tests/`, `scripts/`, `docs/`, `export/` and root metadata), update `export/INVENTORY.txt` and build and verify the archives with `scripts/verify_export.py`:

```bash gf:norun=maintainer-only
uv build --out-dir dist
python3 -I -S scripts/verify_export.py \
  --wheel dist/goodfence-*.whl \
  --sdist dist/goodfence-*.tar.gz \
  --inventory export/INVENTORY.txt
```

> **Note:** On pull requests, `protected-gates` verifies candidate artifacts against the **base branch's** `export/INVENTORY.txt` so a pull request cannot relax its own allowlist. Land `export/INVENTORY.txt` and release workflow updates on the protected base branch first while freezing unrelated merges and release publication, then land the matching source, docs and test changes immediately afterward. Do not squash protected and ordinary changes together.

## Policy-change pull request discipline

In repositories using `schema = 2` with `mode = "team"` and `goodfence check --ci --target <branch>`:

- **Tightening** (lowering limits, retiring clones/cycles/suppressions, disabling `[lockfiles.cargo]` permissions) may ride alongside code changes.
- **Loosening** (adding exclusions, raising limits, removing languages or script `gate_commands`, adding `allow_suppressions` or `[hooks] allow_orphan_refs`, loosening `[tests.integrity]` (`oracle_globs`, `junit_enabled`) or `[ci]`/`[ci.required]`, activating `[lockfiles.cargo]`, changing monitored Cargo paths, or enabling any `[lockfiles.cargo]` permission such as `allow_version_change = true`) fails with `goodfence-policy-loosened` until approved by an owner (or landed in a standalone approved policy pull request). Restore temporary lockfile permissions to `false` once the intended update lands.
- **Changes to canonical linter settings** trigger `goodfence-policy-mixed`, even in a pull request of their own. An owner must approve the change.
