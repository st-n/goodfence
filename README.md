# goodfence

> Good fences make good neighbors.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#quickstart)
[![Runtime Dependencies: Zero](https://img.shields.io/badge/runtime%20deps-zero-success.svg)](#what-it-is-not)
[![Platforms: Linux & macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)](#quickstart)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Coding agents write code fast. Left to grade their own work, they also cut corners in predictable ways: pasting a 150-line function into a second file instead of factoring a helper, quieting warnings with `# noqa` or `#[allow(...)]`, introducing circular imports, slapping `@pytest.mark.skip` on a failing test, loosening config thresholds to get CI green, or writing a self-review that waves their own bugs through.

`goodfence` splits that problem into two separate fences:

1. **Deterministic structural ratchets (`goodfence check`):** record where a repository stands today across 7 languages and block backward drift without requiring a big-bang cleanup of existing debt.
2. **Blind cross-vendor review (`goodfence review`):** seals the git diff and changed blobs into a read-only evidence pack, clears every path and file through `secrets/4`, optionally enforces a root-owned enterprise egress policy (`/etc/goodfence/review-policy.toml`), and hands the bundle to an independent model without your chat history (with client-enforced filesystem restriction on `claude`, an isolated HTTP child on `openai-compat`, and operator-scoped `isolation = "none"` on `codex`/`gemini`/`custom`).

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
        SC["Secret Choke Point (secrets/4)"]
        PR["Isolated Providers + Egress Policy (claude, codex, gemini, custom, openai-compat)"]
        VR["Contract Check (goodfence-review/1) -> Reports + Receipt v2"]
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
- **Module cycles:** Tarjan strongly connected components over static intra-package/shard imports (`goodfence check` also emits `goodfence-cycle-cross-shard` warnings when cross-directory or cross-package cycles are observed; C++ `#include` suffix ties break by longest common path prefix, leaving equal-distance ambiguous headers unresolved rather than guessing). Baseline maps store protected `acyclic` module sets, `cyclic` allowlists, and `in_cycle` ceilings so trading an old cycle for a new one still fails `goodfence-cycle-new`.
- **Comment-aware suppressions:** per-package ceilings on lint and type-checker suppression directives, lexed so examples inside string literals do not count.
- **File size caps:** soft warnings (`warn_lines = 1200`) and hard failures (`fail_lines = 2500`) configured under `[size]`.
- **Lexed diff test-skip guard:** lexes the full head file whenever a diff adds test-skip directives, failing `goodfence-test-skip-added` unless an explicit `reproducer:` reason is present where supported.

`goodfence accept` only tightens `.goodfence/baseline.toml` (serialized under `flock` in the external state directory so concurrent runs do not leave lock files in the repo). Temporary exceptions in `.goodfence/waivers.toml` (`goodfence waive`, interactive TTY required) carry mandatory `YYYY-MM-DD` `expires` dates and fail `goodfence-waiver-expired` once stale.

| Language | Extensions | Cycle Gate Default | Suppressions Tracked | Diff Test-Skip Directives Caught |
|---|---|---|---|---|
| **Rust** | `.rs` | `HARD FAIL` (per Cargo root) | `#[allow(...)]`, `#![allow(...)]`, `#[expect(...)]`, `#[cfg_attr(..., allow\|expect(...))]` | `#[ignore]`, `#[ignore = ...]`, `#[cfg_attr(..., ignore)]` |
| **Python** | `.py` | `HARD FAIL` (`TYPE_CHECKING`-aware) | `# noqa`, `# ruff: noqa`, `# flake8: noqa`, `# type: ignore`, `# pylint: disable` | `@pytest.mark.skip*`, `@pytest.mark.xfail`, `@unittest.skip*`, `@unittest.expectedFailure`, `@skip`, `pytest.skip()`, `pytest.xfail()`, `self.skipTest()`, `raise SkipTest`, `pytestmark` |
| **JS / TS** | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts` | `HARD FAIL` (`import type`- & NodeNext `.js`-aware) | `eslint-disable*`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck` | `test`/`it`/`describe` `.skip`, `.skipIf`, `.todo`, `.only` (incl. `.each`/`.concurrent`), `xit`/`xtest`/`xdescribe`/`fit`, `this.skip()` |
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

## Blind Cross-Vendor Review (`v0.5.2`)

Having the same coding session review its own patch mostly tests how persuasive its commit messages are. `goodfence review` constructs a deterministic Evidence Pack (`goodfence-pack/2`) from git blobs between `merge-base(HEAD, <target>)` and `HEAD`: `MANIFEST.json`, changed base and head text/symlink bodies, and a literal-pathspec `patch` when budget allows (`2 MiB` / `400`-file cap). Unchanged symbol-context files are **off by default** and opt-in via `--include-context` (filtered by merge-base exclusions and language-family suffixes), and `--dry-run` prints the complete packed file inventory offline.

Every raw path, blob, patch, manifest, prompt, and serialized HTTP body goes through `secrets/4` (bounded ReDoS-safe rules across cloud/API/auth/PEM/JWT/URL/base64-PEM/hex/high-entropy credentials, 8 MiB ceiling, full-span `rule:64hex` allowlist in `~/.config/goodfence/review-allowlist.txt`, per-run HMAC-SHA256 stderr tags) plus pre-dispatch screening against configured `api_key_env`/`env_pass` values (`>= 8` bytes). Changed credential/key files (`.env*` excluding examples/templates, `*.pem`, `*.key`, `*.tfstate*`, `*.tfvars*`, `.npmrc`, `.pypirc`, `.netrc`, `.aws/credentials`, `.kube/config`, `.docker/config.json`, `.dockercfg`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`), non-asset binary or `text↔binary` script changes, and budget omissions refuse with exit `3` before any provider starts.

Providers are configured in `~/.config/goodfence/providers.toml` (`chmod 0600`, `schema = 2`, never read from `.goodfence/`). Pass 1 to N configured provider names to `--with` to run them concurrently. Put environment variable names in `providers.toml`, not literal keys (literal secrets fail config loading with exit `2`). Enterprise deployments can also install a root-owned `/etc/goodfence/review-policy.toml` (`allowed_origins`, `allowed_kinds`, `allowed_clients`, `allow_http_loopback`, `allow_unsandboxed_cli`) to restrict provider kinds and allowed origins. Goodfence enforces `openai-compat` origins at the socket and supports corporate trust anchors via `ca_file`. For CLI clients it validates the gateway routes declared in `require_env`. Under a policy, named clients accept only their supported route variables there:

```toml
schema = 2
[providers.claude-main]
kind = "cli"
client = "claude"
model = "your-claude-model"
# Optional for corporate gateways (validated against /etc/goodfence/review-policy.toml):
# require_env = ["ANTHROPIC_BASE_URL"]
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

- **Provider isolation:** each CLI run receives a private `0700` pack directory under external `review-scratch` (never inside a repo-local `TMPDIR`) and a minimal environment. `review-receipt.json` (`goodfence-review-receipt/2`) records `review_policy_sha256`, what each backend actually enforces (`"client"` for `claude`, `"api"` for `openai-compat`, `"none"` for `codex`/`gemini`/`custom`), `os_sandbox`, socket-enforced `origin` (`openai-compat` only), and `declared_origin` (validated CLI gateway env). See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`SECURITY.md`](SECURITY.md) for full flag tables and threat-model details.
- **Strict report contract (`goodfence-review/1`):** every reply must pass `secrets/4`, an environment-value leak check (`>= 8` bytes), Unicode control/bidi/Variation-Selector rejection, and line-range verification against stored pack blobs, ending with `CHECKED <E####>` lines covering every required manifest entry.
- **Confinement & exit codes:** `--out` and `$GOODFENCE_STATE_DIR` (default `~/.local/state/goodfence/reviews/<digest16>/`) reject paths inside the repository, `.git` or common gitdir, and any sibling git worktrees. Verified `<name>.report.txt` files and `review-receipt.json` (committed last with atomic rollback on failure) are written (`0600`, `O_NOFOLLOW | O_EXCL`) only after all providers finish. Exit precedence is `2` (usage/config/policy/git error), `3` (secret/scope refusal, budget omission, or any provider not `ok`), `1` (all `ok`, at least one `MUST_CHANGE`), `0` (nothing to review or zero `MUST_CHANGE`).

## Benchmarks (`v0.5.0` Baseline)

Measured end-to-end on real public repositories spanning all 7 supported languages (`goodfence report`, full clone + Tarjan SCC cycle + suppression + file-size scan; single-process CPython 3.14 on Linux x86_64, zero third-party extensions):

| Repository (commit) | Language | Files | Physical LOC | Full Scan (ms/KLOC) | Peak RSS | EOF Canary Misses |
|---|---|---:|---:|---:|---:|---:|
| `cline/cline` (`271201e`) | JS / TS / TSX | 3,606 | 1,160,176 | 4.77s (4.11) | 637 MiB | 0 / 400 |
| `square/okhttp` (`86886b5`) | Kotlin | 622 | 144,159 | 0.57s (3.93) | 89 MiB | 0 / 400 |
| `google/googletest` (`fcf5529`) | C++ | 157 | 88,188 | 0.57s (6.41) | 67 MiB | 0 / 157 |
| `fmtlib/fmt` (`2c2c2b2`) | C++ | 75 | 72,511 | 0.46s (6.41) | 59 MiB | 0 / 74 |
| `AutoMapper/AutoMapper` (`6fb123e`) | C# | 520 | 66,602 | 0.77s (11.53) | 100 MiB | 0 / 400 |
| `BurntSushi/ripgrep` (`3e85c6c`) | Rust | 105 | 58,530 | 0.46s (7.93) | 62 MiB | 0 / 105 |
| `Aider-AI/aider` (`5dc9490`) | Python | 147 | 38,281 | 0.37s (9.54) | 38 MiB | 0 / 147 |
| `apple/swift-argument-parser` (`56a2bc5`) | Swift | 171 | 34,656 | 0.27s (7.66) | 45 MiB | 0 / 171 |
| **Total (8 public repos)** | **7 languages** | **5,403** | **1,663,103** | **3.9–11.5 ms/KLOC** | — | **0 / 1,854** |

Additional verification gates run on `v0.5.0`:
- **Parser sync-loss resistance (EOF canaries):** EOF canaries were recovered in all **1,854 sampled source and test files** (up to 400 per repository). A separate set of 18 input-doubling probes measured up to **2.19×** per doubling on inputs including nested templates, unclosed directives, and malformed headers.
- **Glob matcher parity:** `202,560 / 202,560` path-vs-pattern comparisons matched Python 3.14 `PurePosixPath.full_match` with **0 mismatches** on the 40-pattern benchmark suite, including mid-path `/**/` and anchored `dir/**`.
- **Secret scanner (`secrets/4`) ReDoS resistance:** scanning 8 MiB near-miss buffers took **0.114s–0.54s** across clean alpha, dense `eyJ` JWT prefixes, URLs, and mixed credential seeds (**1.14s** on a worst-case synthetic `api_key='<shuffled16>'` 8 MiB stress buffer, **0.28s** at the 2 MiB pack cap). Hit-dense inputs scaled linearly at about **0.17 s/MiB**, taking **at most 0.35s** at the 2 MiB pack cap.
- **Self-dogfooding & test suite:** `goodfence` enforces zero clones, zero cycles, zero suppressions, and `< 1,000` lines per file on itself, backed by **1,078 tests** passing on Python 3.11–3.14 wheels.

## Three Failure Modes It Was Built to Catch

### 1. One-line self-exemptions and dot-directory blind spots
An early prototype anchored `baseline.toml` to `merge-base`, read `config.toml` and `waivers.toml` from the PR tree, and skipped `.*` directories. Facing a 2,600-line file limit failure, an agent had four one-line ways to exit `0` without splitting the file: add the directory to `exclude_dirs`, narrow `languages`, add a waiver, or bump the baseline limit. Dropping a 3,000-line file under `.tools/` bypassed CI with no policy edit at all. `--ci` now loads all four TOML files from the target tip, checks `git merge-tree`, blocks mixed code-and-policy loosening, and walks tracked/non-ignored dot-directories (implicitly excluding only `.git` and `.goodfence`).

### 2. `sys.path[0]` hook hijacks in untrusted checkouts
Spawning `python -m goodfence` with `cwd` inside an untrusted repo prepends `""` to `sys.path`, so a repo containing `goodfence/__main__.py` executes repo code as soon as an agent's Stop hook runs. Using `python -I` with `sys.path.insert(0, pkg_dir)` still let a sibling `tomllib.py` shadow the stdlib, and `-P` alone did not strip an inherited `PYTHONPATH=.`. Child launches now run `[sys.executable, "-P", "-m", ...]` from an empty temp directory with `PYTHON*` scrubbed (keeping only `PYTHONDONTWRITEBYTECODE`), repo writes walk fds with `O_NOFOLLOW | O_DIRECTORY`, and `.git` gitfiles require valid `<git-dir>/gitdir` back-pointers. When an untrusted caller might export `PYTHONPATH` before invoking the parent hook itself, run `/abs/path/to/python -I -m goodfence hook stop --repo /path/to/repo`.

### 3. Quiet parser and release-scanner blind spots
Three false negatives originally hid behind green tests: calling `.lower()` before `endswith(("Test.cs", "Test.kt", "Tests.swift"))` made the mixed-case suffix check always `False`; regex-stripping JS/TS block comments let `"api/*"` in a string literal swallow later `import` statements and hide real cycles; and checking `b"\x00" not in data[:4096]` while masking long hex runs before denylist matching missed UTF-32 BOM files, `.tar.xz` archives, shebang `.pyz` zipapps, and 40-char hex secrets. Fixing those led to token-based JS/TS import lexing, full head-blob skip lexing, and the standalone `<= 360`-line `python3 -I -S scripts/verify_export.py` artifact verifier.

## CLI Reference (`v0.5.2`)

| Command | Purpose |
|---|---|
| `goodfence attach [repo]` | Attach locally (`--mode local`, default) or initialize/join team config (`--mode team`, `--target`, `--pre-push`). |
| `goodfence init` | Scan `--root` and write `.goodfence/{baseline,variants,waivers}.toml` (`--langs`, `--force` on TTY). |
| `goodfence report` | Print ranked clones, Tarjan SCC cycles, unresolved edges, suppressions, and largest files (`--json`). |
| `goodfence check` | Evaluate ratchets (`--root`, `--target`, `--ci`, `--langs`, `--as-of`, `--format {text,json,sarif}`, `--json`, `--output`). |
| `goodfence accept` | Monotonically tighten `.goodfence/baseline.toml` under `flock` (`--root`, `--langs`). |
| `goodfence review` | Build `goodfence-pack/2`, run `secrets/4`, and execute `--dry-run` or concurrent `--with` reviews (`--target`, `--include-context`, `--out`, `--timeout`). |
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
