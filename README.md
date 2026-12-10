# goodfence

> Good fences make good neighbors.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#quickstart)
[![Runtime Dependencies: Zero](https://img.shields.io/badge/runtime%20deps-zero-success.svg)](#what-it-is-not)
[![Platforms: Linux & macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)](#quickstart)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Coding agents write code fast. Left to grade their own work, they also cut corners in predictable ways: pasting a 150-line function into a second file instead of factoring a helper, quieting warnings with `# noqa` or `#[allow(...)]`, introducing circular imports, slapping `@pytest.mark.skip` on a failing test, loosening config thresholds to get CI green, or writing a self-review that waves their own bugs through.

`goodfence` splits that problem into two separate fences:

1. **Deterministic structural ratchets (`goodfence check`):** record where a repository stands today across 7 languages and block backward drift without requiring a big-bang cleanup of existing debt.
2. **Blind cross-vendor review (`goodfence review`):** seals the git diff and changed blobs into a read-only evidence pack, clears every path and file through `secrets/2`, and hands the bundle to an independent model without your chat history (with client-enforced filesystem restriction on `claude`, an isolated HTTP child on `openai-compat`, and operator-scoped `isolation = "none"` on `codex`/`gemini`/`custom`).

```mermaid
flowchart LR
    T["Target Tip T (origin/main)"]
    H["Candidate HEAD"]

    subgraph F1["1. Structural Ratchet (goodfence check --ci)"]
        direction TB
        PA["Policy from T + git merge-tree T HEAD"]
        DET["7-Language Detectors (clones, SCC cycles, suppressions, size, skip lexer)"]
        OUT1["Exit 0 | 1 | 2 (text, JSON, or SARIF 2.1.0)"]
        PA --> DET --> OUT1
    end

    subgraph F2["2. Blind Review (goodfence review)"]
        direction TB
        PK["Blob Pack (goodfence-pack/2, merge-base..HEAD)"]
        SC["Secret Choke Point (secrets/2)"]
        PR["Isolated Providers (claude, codex, gemini, custom, openai-compat)"]
        VR["Contract Check (goodfence-review/1) -> Reports + Receipt"]
        PK --> SC --> PR --> VR
    end

    T --> PA
    H --> PA
    T --> PK
    H --> PK
```

## Quickstart

Requires Python 3.11+ and `git` on Linux or macOS, with zero third-party runtime dependencies:

```bash
uv tool install git+https://github.com/st-n/goodfence.git
# or: pip install git+https://github.com/st-n/goodfence.git
# or from a local clone: uv tool install .
```

Choose **either** Solo / Local Mode (keeps `/.goodfence/` untracked via `.git/info/exclude`) **or** Team CI Mode (commit `.goodfence/` to `main`):

**Solo / Local Mode:**
```bash
cd /path/to/repo
goodfence attach --target origin/main --pre-push
goodfence report
goodfence check --target origin/main
goodfence accept                   # tighten baseline.toml after paying down debt (never widens)
```

**Team CI Mode:**
```bash
cd /path/to/repo
goodfence attach --mode team --target origin/main
git add .goodfence && git commit -m "Add goodfence policy"
goodfence check --ci --target origin/main --format sarif --output goodfence.sarif
```

**Blind cross-vendor review** (offline pack/secret dry-run, then live multi-provider run):
```bash
goodfence review --target origin/main --dry-run
goodfence review --target origin/main --with claude-main,codex-main,gemini-main
```

Typical failure output on a branch that duplicates a function and skips a test:

```text
$ goodfence check --ci --root . --target main
goodfence check: FAIL (hard_fail=2, warn=0, waived=0)
  SEVERITY   RULE                         LOCATION                           SYMBOL                   EXPECTED -> ACTUAL
  HARD FAIL  goodfence-clone-new          src/retry.py:1                     cf-68f869a8              0 -> 356 tokens (2 fns) [extract shared helper instead of duplicating logic]
  HARD FAIL  goodfence-test-skip-added    tests/test_retry.py:2              Python pytest/unittest skip active test (or explicit `reproducer:` reason inside attribute/call arg) -> @ pytest . mark . skip ( reason = "flaky" ) [diff adds test skip/weakening directive]
```

## Structural Ratchets (7 Languages)

`goodfence` scans tracked and non-ignored files (including dot-directories like `.tools/` and `.ci/`, while skipping standard build/vendor folders and generated globs such as `*.pb.cc`, `*_pb2.py`, `*.g.cs`, and `*.min.js`) and tracks five metrics:

- **Clones:** exact and near-clone function families (`goodfence-clone-new`, `goodfence-clone-grown`). Intentional parallel implementations can be recorded in `.goodfence/variants.toml` via `goodfence variant add` on an interactive TTY.
- **Module cycles:** Tarjan strongly connected components over static imports. Baseline maps store protected `acyclic` module sets, `cyclic` allowlists, and `in_cycle` ceilings so trading an old cycle for a new one still fails `goodfence-cycle-new`.
- **Comment-aware suppressions:** per-package ceilings on lint and type-checker suppression directives, lexed so examples inside string literals do not count.
- **File size caps:** soft warnings (`warn_lines = 1200`) and hard failures (`fail_lines = 2500`) configured under `[size]`.
- **Lexed diff test-skip guard:** lexes the full head file whenever a diff adds test-skip directives, failing `goodfence-test-skip-added` unless an explicit `reproducer:` reason is present where supported.

`goodfence accept` only tightens `.goodfence/baseline.toml` (serialized under `flock` in the external state directory so concurrent runs do not leave lock files in the repo). Temporary exceptions in `.goodfence/waivers.toml` (`goodfence waive`, interactive TTY required) carry mandatory `YYYY-MM-DD` `expires` dates and fail `goodfence-waiver-expired` once stale.

| Language | Extensions | Cycle Gate Default | Suppressions Tracked | Diff Test-Skip Directives Caught |
|---|---|---|---|---|
| **Rust** | `.rs` | `HARD FAIL` (per Cargo root) | `#[allow(...)]`, `#![allow(...)]` | `#[ignore]`, `#[ignore = ...]`, `#[cfg_attr(..., ignore)]` |
| **Python** | `.py` | `HARD FAIL` (`TYPE_CHECKING`-aware) | `# noqa`, `# type: ignore`, `# pylint: disable` | `@pytest.mark.skip*`, `@unittest.skip*`, `@skip`, `pytest.skip()`, `self.skipTest()`, `raise SkipTest`, `pytestmark` |
| **JS / TS** | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` | `HARD FAIL` (`import type`-aware) | `eslint-disable*`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck` | `test`/`it`/`describe` `.skip`, `.skipIf`, `.todo`, `.only` (incl. `.each`/`.concurrent`), `xit`/`xtest`/`xdescribe`/`fit`, `this.skip()` |
| **C / C++** | `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hh`, `.hpp` | `WARN` (opt-in gate) | `NOLINT*`, `#pragma warning(disable)`, `GCC/clang diagnostic ignored` | `GTEST_SKIP()`, `TEST*`/`TYPED_TEST*` with `DISABLED_*` |
| **C#** | `.cs` | `WARN` (opt-in gate) | `#pragma warning disable`, `[SuppressMessage(...)]` | `[Ignore]`, `[Explicit]`, `[Fact/Theory/InlineData(Skip=...)]`, `Assert.Ignore/Inconclusive` |
| **Swift** | `.swift` | `WARN` (opt-in gate) | `swiftlint:disable` | `@Ignore`, `@Disabled`, `@Test(.disabled(...))`, `XCTSkip*` |
| **Kotlin** | `.kt`, `.kts` | `WARN` (opt-in gate) | `@Suppress(...)`, `@file:Suppress(...)` | `@Ignore`, `@Disabled` |

`.goodfence/config.toml` rejects unknown keys with hints (for example, pointing `max_file_lines` to `[size] fail_lines`). Set `[cycles] gate = "all"` or list specific languages (`["python", "rust", "jsts", "cpp"]`) to make C/C++, C#, Swift, or Kotlin cycles hard-fail.

## Policy Authority v2 (`--ci`)

A pull request should not get to rewrite the rules that judge it. When `--ci` is set:

- All four policy files (`.goodfence/{config,baseline,variants,waivers}.toml`) are read from the target branch tip `T`, and detectors run against the prospective merge tree `P = git merge-tree --write-tree T HEAD`.
- Effective post-default policy values are diffed with whole-package `git diff -M90%` rename remapping, so deleting a key cannot quietly fall back to a looser default.
- Any PR that mixes code changes with policy loosening (adding to `exclude_dirs`, raising limits, widening cycle or suppression caps, or adding a waiver) fails immediately with `goodfence-policy-mixed`. Policy loosening must land in a standalone policy-only PR.
- Case-folded directory aliases such as `.Goodfence/` (`goodfence-policy-alias`), symlinked or non-regular policy entries, and worktree `mode = "local"` downgrades against a `mode = "team"` target tip are rejected.
- In `--mode local`, per-worktree SHA-256 and file-mode pins (`goodfence policy accept`, `goodfence policy status`) catch unapproved local edits (`goodfence-policy-drift`), and widening commands (`waive`, `variant add`, `policy accept`, `init --force`) require an interactive TTY.

## Blind Cross-Vendor Review (`v0.4.0`)

Having the same coding session review its own patch mostly tests how persuasive its commit messages are. `goodfence review` constructs a deterministic Evidence Pack (`goodfence-pack/2`) from git blobs between `merge-base(HEAD, <target>)` and `HEAD`: `MANIFEST.json`, changed base and head text/symlink bodies, a literal-pathspec `patch` when budget allows, and bounded unchanged symbol-context files within a `2 MiB` / `400`-file cap.

Every raw path, blob, patch, manifest, and prompt goes through a single whole-buffer `secrets/2` choke point (11 token/key/URL rules, 8 MiB scan ceiling, optional SHA-256 allowlist in `~/.config/goodfence/review-allowlist.txt`). If a secret matches or a required text blob does not fit the budget (`omitted[]`), `review` exits `3` without sending anything. `--dry-run` runs the full pack build, budget check, and secret scan offline.

Providers are configured in `~/.config/goodfence/providers.toml` (`chmod 0600`, `schema = 2`, never read from `.goodfence/`). Pass 1 to N configured provider names to `--with` to run them concurrently. Put environment variable names in `providers.toml`, not literal keys (literal secrets fail config loading with exit `2`):

```toml
schema = 2
[providers.claude-main]
kind = "cli"
client = "claude"
model = "your-claude-model"
[providers.codex-main]
kind = "cli"
client = "codex"
model = "your-codex-model"
[providers.gemini-main]
kind = "cli"
client = "gemini"
model = "your-gemini-model"
[providers.custom-cli]
kind = "cli"
client = "custom"
model = "your-custom-model"
argv = ["my-reviewer", "--model", "{model}", "--dir", "{pack_dir}", "--out", "{out_file}"]
[providers.compat-api]
kind = "openai-compat"
model = "your-model-id"
base_url = "https://api.example.com/v1"
api_key_env = "OPENAI_API_KEY"
```

- **Provider isolation:** each CLI run receives a private `0700` pack directory and a minimal environment. `review-receipt.json` records what each backend actually enforces: `"client"` for `claude` (client-restricted read-only tools and strict MCP isolation), `"api"` for `openai-compat` (an isolated stdlib HTTP child with no local filesystem tools), and `"none"` for `codex`, `gemini`, and operator-defined `custom` commands (operator-scoped under your UID). See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`SECURITY.md`](SECURITY.md) for full flag tables and threat-model details.
- **Strict report contract (`goodfence-review/1`):** every reply must pass `secrets/2`, an environment-value leak check (`>= 8` bytes), and line-range verification against stored pack blobs, ending with `CHECKED <E####>` lines covering every required manifest entry.
- **Confinement & exit codes:** `--out` and `$GOODFENCE_STATE_DIR` (default `~/.local/state/goodfence/reviews/<digest16>/`) reject paths inside the repository, `.git` or common gitdir, and any sibling git worktrees. Verified `<name>.report.md` files and `review-receipt.json` are written (`0600`, `O_NOFOLLOW | O_EXCL`) only after all providers finish. Exit precedence is `2` (usage/config/git error), `3` (secret refusal, budget omission, or any provider not `ok`), `1` (all `ok`, at least one `MUST_CHANGE`), `0` (nothing to review or zero `MUST_CHANGE`).

## Three Failure Modes It Was Built to Catch

### 1. One-line self-exemptions and dot-directory blind spots
An early prototype anchored `baseline.toml` to `merge-base`, read `config.toml` and `waivers.toml` from the PR tree, and skipped `.*` directories. Facing a 2,600-line file limit failure, an agent had four one-line ways to exit `0` without splitting the file: add the directory to `exclude_dirs`, narrow `languages`, add a waiver, or bump the baseline limit. Dropping a 3,000-line file under `.tools/` bypassed CI with no policy edit at all. `--ci` now loads all four TOML files from the target tip, checks `git merge-tree`, blocks mixed code-and-policy loosening, and walks tracked/non-ignored dot-directories (implicitly excluding only `.git` and `.goodfence`).

### 2. `sys.path[0]` hook hijacks in untrusted checkouts
Spawning `python -m goodfence` with `cwd` inside an untrusted repo prepends `""` to `sys.path`, so a repo containing `goodfence/__main__.py` executes repo code as soon as an agent's Stop hook runs. Using `python -I` with `sys.path.insert(0, pkg_dir)` still let a sibling `tomllib.py` shadow the stdlib, and `-P` alone did not strip an inherited `PYTHONPATH=.`. Child launches now run `[sys.executable, "-P", "-m", ...]` from an empty temp directory with `PYTHON*` scrubbed (keeping only `PYTHONDONTWRITEBYTECODE`), repo writes walk fds with `O_NOFOLLOW | O_DIRECTORY`, and `.git` gitfiles require valid `<git-dir>/gitdir` back-pointers. When an untrusted caller might export `PYTHONPATH` before invoking the parent hook itself, run `/abs/path/to/python -I -m goodfence hook stop --repo /path/to/repo`.

### 3. Quiet parser and release-scanner blind spots
Three false negatives originally hid behind green tests: calling `.lower()` before `endswith(("Test.cs", "Test.kt", "Tests.swift"))` made the mixed-case suffix check always `False`; regex-stripping JS/TS block comments let `"api/*"` in a string literal swallow later `import` statements and hide real cycles; and checking `b"\x00" not in data[:4096]` while masking long hex runs before denylist matching missed UTF-32 BOM files, `.tar.xz` archives, shebang `.pyz` zipapps, and 40-char hex secrets. Fixing those led to token-based JS/TS import lexing, full head-blob skip lexing, and the standalone `<= 300`-line `python3 -I -S scripts/verify_export.py` artifact verifier.

## CLI Reference (`v0.4.0`)

| Command | Purpose |
|---|---|
| `goodfence attach [repo]` | Attach locally (`--mode local`, default) or initialize/join team config (`--mode team`, `--target`, `--pre-push`). |
| `goodfence init` | Scan `--root` and write `.goodfence/{baseline,variants,waivers}.toml` (`--langs`, `--force` on TTY). |
| `goodfence report` | Print ranked clones, Tarjan SCC cycles, unresolved edges, suppressions, and largest files (`--json`). |
| `goodfence check` | Evaluate ratchets (`--root`, `--target`, `--ci`, `--langs`, `--as-of`, `--format {text,json,sarif}`, `--json`, `--output`). |
| `goodfence accept` | Monotonically tighten `.goodfence/baseline.toml` under `flock` (`--root`, `--langs`). |
| `goodfence review` | Build `goodfence-pack/2`, run `secrets/2`, and execute `--dry-run` or concurrent `--with` reviews (`--target`, `--out`, `--timeout`). |
| `goodfence waive` / `goodfence variant add` | Append a dated waiver or signed clone variant on an interactive TTY. |
| `goodfence policy accept\|status` | Pin or check local-mode `.goodfence/*.toml` SHA-256 and file-mode pins (`accept` requires TTY). |
| `goodfence migrate` | Validate and canonicalize `.goodfence/baseline.toml` to `goodfence/1` under `flock`. |
| `goodfence doctor` | Run `<= 15` `OK`/`WARN`/`FAIL` health checks (`--repo`, `--install`). |
| `goodfence hook stop\|pre-push` | Opt-in 20s agent Stop hook (`--repo`, `--timeout`) and worktree-aware `pre-push` hook (`--repo`). |
| `goodfence skills install` | Install bundled `SKILL.md` into `~/.config/goodfence/skills/<version>/` and client configs (`--source`, `--dry-run`). |

## What It Is Not

- **Zero third-party dependencies:** Python 3.11+ standard library only (`dependencies = []`), deterministic, and local-first (`check`, `report`, `accept`, and `review --dry-run` make no network calls).
- **Not a compiler, typechecker, or test runner:** `goodfence` does not replace `cargo check`, `mypy`, `tsc`, `clang-tidy`, or `pytest`. It keeps structural debt and test skips from creeping upward while those tools check semantics.
- **Not an agent framework:** `skills install` and `hook stop` / `hook pre-push` are small opt-in hooks, and `--mode local` pins guard against accidental agent edits rather than hostile processes sharing your UID.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for trust boundaries and state machines, [`SECURITY.md`](SECURITY.md) for the threat model, [`CONTRIBUTING.md`](CONTRIBUTING.md) for development and `scripts/verify_export.py` release checks, and [`CHANGELOG.md`](CHANGELOG.md) for release history.
