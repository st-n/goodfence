# goodfence

> Good fences make good neighbors.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#quickstart)
[![Runtime Dependencies: Zero](https://img.shields.io/badge/runtime%20deps-zero-success.svg)](#what-it-is-not)
[![Platforms: Linux & macOS](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)](#quickstart)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`goodfence` enforces repository-wide rules using the target branch’s policy. A pull request that introduces a forbidden dependency cannot waive it or weaken the rule in the same change. Teams can baseline existing debt, block new violations and give specific exceptions an expiry date.

Structural checks run offline with Python 3.11+ and Git, with zero third-party Python runtime dependencies. One package covers polyglot repositories, including C and C++. Run it alongside your compilers, linters and tests.

- **Incremental adoption** starts with a baseline of existing clones, cycles, suppressions and oversized files. `goodfence check` guards against growth and flags newly skipped tests in the diff.
- **Policy Authority (`goodfence check --ci`)** evaluates the prospective merge using the target tip’s `.goodfence/*.toml`. Keep the checker and CI workflow trusted, and require owner review for separate protected policy changes.
- **Optional cross-vendor review (`goodfence review`)** packages the diff and changed files for a separate reviewer without the author’s chat history. It screens the evidence with `secrets/4` and can enforce an administrator’s egress policy before contacting configured providers.

## Enforcing Public API Boundaries

Application or client modules can compile inside a monorepo while bypassing a package's public surface. For example, `apps/web/dashboard.ts` can import `../../core/internal/session` while every test stays green. Set `from = ["apps/**"]` and `to = ["core/internal/**"]` for `jsts`. CI points directly to the import in `apps/web/dashboard.ts`. Switch it to the public entry point and the finding clears. If an existing adapter needs a transition period, waive that exact file-to-file edge through a stated date; any second bypass still fails immediately.

Enable `jsts` in `.goodfence/config.toml` and add this rule.

```toml
[[layers.forbid]]
id = "no-internal-imports"
langs = ["jsts"]
from = ["apps/**"]
to = ["core/internal/**"]
waivable = true
reason = "Application code must import through the public package entry point."
```

An owner can add this exact waiver for a transitional adapter in a policy-only PR.

```bash
goodfence waive --id W-legacy-adapter --rule goodfence-layer-forbidden \
  --symbol '["no-internal-imports","jsts","apps/web/dashboard.ts","path","core/internal/session.ts"]' \
  --reason "Remove the adapter when the public API ships." --expires 2027-01-15
```

## Directed Package Boundaries Across Polyglot Monorepos

An offline worker starts importing `fastapi`, a shared TypeScript package starts importing `react/jsx-runtime`, or a Rust core crate declares `wgpu` before its first caller lands. Give each boundary a reason and a `to_external` name: `fastapi`, `react`, or `wgpu`. The Python and TypeScript findings point to the import. The Rust finding points to the Cargo dependency row. Run `goodfence report --layer-baseline` to inventory existing edges for a policy-only adoption PR. After adoption, a new destination fails immediately and removing an old dependency retires its exact permission with `goodfence accept`.

Configure one rule per boundary and enable `python`, `jsts`, and `rust` in the root `languages` list.

| Boundary | `langs` | `from` | `to_external` |
|---|---|---|---|
| Offline worker | `["python"]` | `["services/offline/**"]` | `["fastapi"]` |
| Shared package | `["jsts"]` | `["packages/shared/**"]` | `["react"]` |
| Core crate | `["rust"]` | `["crates/core/Cargo.toml"]` | `["wgpu"]` |

For the Rust boundary, keep a separate `cargo tree` gate for transitive dependencies. Goodfence measures the core crate’s direct declarations, including unused, optional, and target-specific dependencies.

## New in v0.12.0

- **Supported engine (Python only).** Python `0.12.0` is the supported engine for this release. Experimental native artifacts (`0.12.0-ng.1`) remain unpublished and withheld from `v0.12.0`; the native binary currently lacks `mode = "local"`, `[layers.cpp]`, `[layers.csharp]`, SARIF output (`--format sarif`), `check --lease`, and `doctor`.
- **Canonicalized skips, suppressions, and parser hardening.** Identifier canonicalization now covers skips and suppressions across Python (NFKC + non-ASCII prefilter bypass), JS/TS (`\u` escapes, computed members on `test`/`it`/`describe`/`this`, and direct-argument-only `reproducer:`), C# (`\u`/`\U` and leading `@`), Rust (`r#`, deep `cfg_attr`, and macro-brace `#[cfg(test)]`), Kotlin/Swift (backticks), and C/C++ (whole-directive `\`-newline splicing with `[ \t\v\f]*`, `#include"x.h"`, and linear-time GCC-parity `#include` comments). Sticky world-writable (`1777`) directories inside a repo or holding an owner/root-owned real repo now fail closed in `goodfence hook stop`.
- **Strict canonical re-emission export verifier.** `scripts/verify_export.py` parses `.whl`/`.zip` and `.tar.gz` containers forward once without `zipfile`/`tarfile` or recursive sniffing, rebuilds containers canonically byte-for-byte, rejects NUL/BOM/control text and noncanonical member names, blocks tar/ZIP polyglots and EOCD-in-gzip, and scans ASCII plus UTF-16LE/BE at both byte alignments.
- **Upgrade note.** Existing repositories may see new suppressions, skips, or C++ cycles under `goodfence/2` (no cache format bump); fix them or re-baseline in a policy-only PR.

## New in v0.11.0

- **Out-of-tree task-scope leases (`goodfence lease-check` and `goodfence check --lease`).** Keep a schema-1 TOML lease outside the repository, its Git admin directory, and all sibling worktrees to constrain which tracked and untracked files a session may touch relative to `base`:

```toml
schema = 1
base = "43e28da40e5b2b8915036efe005765605e0bfcce" # full 40/64-hex commit OID (recommended)
allow_globs = ["src/goodfence/**", "tests/**"]
deny_globs = ["src/goodfence/waivers.py"]
max_touched_files = 12
forbid_new_files = false
```

Run `goodfence lease-check --root . --lease /path/to/lease.toml` for fast standalone scope verification (`--lease PATH`, `--root REPO`, `--json`; writes to stdout and has no `--output` flag), or pass `--lease /path/to/lease.toml` to `goodfence check` to run lease enforcement alongside full structural and Policy Authority checks. Standalone `lease-check` checks scope only and does **not** replace `goodfence check`. When `--output` is paired with `--lease` on `goodfence check`, the destination must also reside outside repository, Git admin, and worktree boundaries and remain distinct from the lease file.

- **Opt-in bounded `Cargo.lock` v4 ratchet (`[lockfiles.cargo]`).** Disabled by default so existing repositories keep identical behavior. When enabled, `[lockfiles.cargo]` monitors configured `Cargo.lock` paths with five independent boolean permissions (`allow_new_packages`, `allow_version_change`, `allow_source_change`, `allow_checksum_change`, `allow_dep_edge_add`), governs `patch.unused` independently, preserves stable-identity checksum protection during authorized version updates, and makes all 13 lease and Cargo rules non-waivable. Note that `allow_version_change = true` permits downgrades as well as upgrades of existing packages.

For a normal owner-reviewed version update, land this authorization in a dedicated policy-only PR first:

```toml
[lockfiles.cargo]
enabled = true
paths = ["Cargo.lock"]
allow_version_change = true
allow_new_packages = false
allow_source_change = false
allow_checksum_change = false
allow_dep_edge_add = false
```

The subsequent version update may change the valid checksums of replaced identities while stable checksum mutations remain prohibited. Restore `allow_version_change = false` in a later tightening when the intended update is complete; all permission grants persist until policy changes again.

- **Exit codes and migration.** Standalone `lease-check` exits `0` when clean, `1` on lease violations or invalid lease/custody/Git/index errors (emitting `goodfence-lease-invalid`), and `2` on CLI argument usage or stdout I/O errors. `check` exits `0` when clean, `1` on hard failures (including non-waivable `goodfence-lease-*` and `goodfence-lockfile-*` findings), and `2` on usage, Git, non-Git Cargo policy, or invalid-output errors. Existing v0.10.x repositories require no changes while `[lockfiles.cargo]` stays disabled; upgrade trusted checkers before activating `[lockfiles.cargo]`, and ensure any custom CI wrapper that constructs filtered synthetic repositories preserves monitored `Cargo.lock` paths and runs task leases against the original repository.

## New in v0.10.0

- **[Shader boundaries](docs/SHADERS.md)** follow WGSL/WESL and naga_oil references, HLSL includes and Godot shader dependencies. Enable `wgsl`, `hlsl` or `gdshader` explicitly. The default `auto` keeps the six legacy IDs. For example, `languages = ["rust", "python", "cpp", "csharp", "jsts", "mobile", "wgsl"]` adds WGSL to the default coverage.
- **[C# and Unity](docs/UNITY.md)** rules cover direct dependencies and assembly ownership. Run `goodfence unity-import` for a proposal. Require `unity-import --verify` and a protected-target CI check for managed projects.
- [Compression warnings](docs/COMPRESSION.md#shader-density) now identify dense shader changes. Physical line limits still apply.

## New in v0.9.1

- **Ordered C/C++ search.** [Import compilation databases](docs/CPP_IMPORT.md) with `goodfence cpp-import --db ../build/compile_commands.json`. Review every search variant and commit the resulting policy. Checks run independently of the build directory.
- **Build layouts.** Use [colcon for ROS 2](docs/ROS2.md) or [Unreal module discovery](docs/UNREAL.md). For Unreal, run `goodfence cpp-import --unreal --verify` on the integrated tree before `goodfence check --ci --target origin/main`.
- **[Advisory compression](docs/COMPRESSION.md).** Set `compression = "warn"` in `[size]` to review changed files that pack more code into fewer lines. The default is `"off"`. Physical line limits remain independent.

## New in v0.9.0

Local `goodfence check` and `goodfence report` reuse per-file scan results by default. This includes `report --layer-baseline` and the local check run by the Stop hook. Both commands accept `--no-cache`. Set `GOODFENCE_NO_CACHE=1` to disable reuse for a session. Any nonempty `CI` value, including `0`, disables the cache. `check --ci` and policy writers always run cold.

The private cache lives under `$XDG_STATE_HOME/goodfence/cache/blobs`, falling back to `$HOME/.local/state/goodfence/cache/blobs`. It may contain source text. See the [threat model](docs/THREAT_MODEL.md) for storage and trust assumptions.

For C or C++, enable `cpp` and declare search roots in compiler order. This example prevents the UI from including storage headers directly.

```toml
[layers.cpp]
include_roots = ["src", "."]
external_headers = ["openssl/**"]

[[layers.forbid]]
id = "ui-no-storage"
langs = ["cpp"]
from = ["src/ui/**"]
to = ["src/storage/**"]
reason = "Use the storage service."
```

Run `goodfence report --json` to inspect sites and owners. Changing header ownership settings requires a policy-only change and owner review. The scanner examines all conditional branches, so an inactive include can still produce a finding.

## New in v0.7.1

- **`goodfence impact`.** Reports measured policy tightenings from first-parent history: retired clone families, acyclic packages, lower suppression ceilings, tighter size limits, retired layer rows and closed waivers. Ambiguous pairs are withheld and counted, not guessed. The walk follows each commit's first parent and compares a merge once against that parent, so feature-branch commits merged with `--no-ff` are not examined individually. After a foxtrot merge (main merged into a feature branch, then main fast-forwarded to it), the first-parent walk follows the feature branch's ancestry instead of the earlier main line.
- **Opt-in local counts.** `goodfence impact --enable-local` (interactive TTY) counts blocked checks and paired Stop-hook clears for this OS user in private local state. Nothing is transmitted. `CI`, `GOODFENCE_NO_LOCAL_METRICS` or a committed `.goodfence-no-local-metrics` file disable collection. `--export-anonymous` prints one bucketed line you can copy if you choose.

## New in v0.7.0

- **Directed Layer Boundaries.** Define direct dependency rules with `[[layers.forbid]]` for Rust, Python, and JavaScript/TypeScript. Track existing debt by exact `[[layer_edge]]` keys. Use `goodfence report --json` to inspect owners and sites and `goodfence report --layer-baseline` to export the candidate layer section.
- **Protected exceptions and durable renames.** Every `except_from` selector automatically protects matching paths under Policy Authority. Use `goodfence accept --target REF` to persist an equivalent rekey in the move PR when Git establishes an unambiguous `-M90%` rename.
- **Prospective merge evaluation.** CI takes policy from the protected target `T` and measures layer edges in the prospective merge tree `P`. Layer source and manifest scans run zero times on `T`.

Upgrade trusted checkers and policy writers before enabling rules. [v0.7.0 upgrade sequence](CHANGELOG.md#070)

## Why `goodfence`? (TL;DR)

A change can pass tests and still create an import cycle, add a suppression or cross a package boundary. `goodfence` reports the affected file and rule.

| Failure mode | Fence | Rule / behavior |
|---|---|---|
| Duplicated code, import cycles, `# noqa`/`#[allow]` creep, oversized files, diff test skips | `goodfence check` | `goodfence-clone-new`, `goodfence-cycle-new`, `goodfence-suppression-grown`, `goodfence-file-size-limit`, `goodfence-test-skip-added` |
| Private imports or unwanted direct package dependencies | `goodfence check` with `[[layers.forbid]]` | Exact findings at import sites or Cargo dependency rows |
| A PR relaxing `.ruff.toml`, widening caps, or adding a waiver alongside code | `goodfence check --ci` (Policy Authority + `protected_globs`) | `goodfence-policy-mixed` — a PR cannot rewrite the rules that judge it |
| Author self-review or outbound secret leakage | `goodfence review` (`goodfence-pack/2` + `secrets/4` + `/etc/goodfence/review-policy.toml`) | Fail-closed exit `3` refusal; verified `goodfence-review/1` citations |

**New in `v0.6.0`:**
- **`goodfence/2` Python lexeme parity:** matches Python clone weights to Swift, Kotlin, and brace-language units without breaking existing `goodfence/1` baselines until a team explicitly runs `goodfence migrate --detector goodfence/2`.
- **Opt-in `protected_globs` & `[POLICY EDITED]`:** protect paths like `.ruff.toml` so mixing code + lint-config edits fails CI, while standalone config edits emit an owner-review notice (branch protection enforces approval).
- **Non-waivable migration verification:** `goodfence-detector-migration` verifies detector upgrades in CI, paired with strict UTF-8 `goodfence-bare-cr` checks and a dedicated `policy_rename.py` module.

### Check times on three configured source trees

The [v0.9.0 benchmarks](docs/BENCHMARK.md) measured median check times on an AMD Ryzen AI MAX+ 395 with CPython 3.14.10. The PRs changed ten files each in Django and Vue and nine in Ruff. Each warm local check started with results from the unchanged base. CI scanned the prospective merge cold.

| Configured tree | Warm local `check` | Cold `check --ci` |
|---|---:|---:|
| Django (909 Python files) | 482 ms | 1.295 s |
| Vue (234 source files) | 211 ms | 0.652 s |
| Ruff (1,897 Rust files) | 1.72 s | 4.306 s |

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
        PR["Configured Review Providers + Optional Admin Egress Policy"]
        VR["Contract Check (goodfence-review/1) -> Reports + Receipt v2"]
        PK --> SC --> PR --> VR
    end

    T --> PA
    H --> PA
    T --> PK
    H --> PK
```

*Review boundary: `secrets/4` screens outgoing evidence before dispatch. Admin policy (`/etc/goodfence/review-policy.toml`) restricts `openai-compat` destinations at the socket and validates declared CLI gateway routes; `review-receipt.json` identifies the isolation each backend provides (`"client"`, `"api"`, or `"none"`).*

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
| **WGSL** | `.wgsl`, `.wesl` | `WARN` (opt-in gate) | `diagnostic(off, …)` | — |
| **HLSL** | `.hlsl`, `.hlsli`, `.ush`, `.usf`, `.fxh`, `.cginc`, `.compute` | `WARN` (opt-in gate) | `#pragma warning` disable codes | — |
| **GDShader** | `.gdshader`, `.gdshaderinc` | `WARN` (opt-in gate) | — | — |
| **Swift** | `.swift` | `WARN` (opt-in gate) | `swiftlint:disable` | `@Ignore`, `@Disabled`, `@Test(.disabled(...))`, `XCTSkip*` |
| **Kotlin** | `.kt`, `.kts` | `WARN` (opt-in gate) | `@Suppress(...)`, `@file:Suppress(...)` | `@Ignore`, `@Disabled` |

`.goodfence/config.toml` rejects unknown keys with hints (for example, pointing `max_file_lines` to `[size] fail_lines`). Set `[cycles] gate = "all"` or list specific languages (`["python", "rust", "jsts", "cpp"]`) to make C/C++, C#, Swift, Kotlin or selected shader cycles hard-fail.

## Policy Authority v2 (`--ci`)

A pull request should not get to rewrite the rules that judge it. When `--ci` is set:

- All four policy files (`.goodfence/{config,baseline,variants,waivers}.toml`) are read from the target branch tip `T`, and detectors run against the prospective merge tree `P = git merge-tree --write-tree T HEAD`.
- Effective post-default policy values are diffed with whole-package `git diff -M90%` rename remapping, so deleting a key cannot quietly fall back to a looser default.
- Any PR that mixes code changes with policy loosening (adding to `exclude_dirs`, raising limits, widening cycle or suppression caps, or adding a waiver) fails immediately with `goodfence-policy-mixed`. Policy loosening must land in a standalone policy-only PR.
- Case-folded directory aliases such as `.Goodfence/` (`goodfence-policy-alias`), symlinked or non-regular policy entries, and worktree `mode = "local"` downgrades against a `mode = "team"` target tip are rejected.
- In `--mode local`, per-worktree SHA-256 and file-mode pins (`goodfence policy accept`, `goodfence policy status`) catch unapproved local edits (`goodfence-policy-drift`), and widening commands (`waive`, `variant add`, `policy accept`, `init --force`) require an interactive TTY.

### Isolate changes to protected paths

Protect `.ruff.toml` (or other lint, ownership, or build rules) to make a PR that changes application code and its lint rules fail CI. A standalone settings change gets an owner-review notice; branch protection enforces approval. Existing `goodfence/1` Python baselines keep their units until your team explicitly remeasures them with `goodfence migrate --detector goodfence/2`.

Set the optional root-level `protected_globs` key in `.goodfence/config.toml`
to isolate changes to protected paths. Omitting the key is equivalent to an empty list.

```toml
protected_globs = [".ruff.toml", "**/ruff.toml", "eslint.config.*", ".github/CODEOWNERS"]
```

- Every edit to a protected path, including a tightening, must be isolated from unprotected paths. Mixed changes fail with `goodfence-policy-mixed`. Protected-only changes emit `[OWNER REVIEW REQUIRED]`. Approval enforcement depends on branch settings.
- Both ends of a rename count. To move a protected file, protect its destination first in a policy-only PR. Adding or removing any pattern also requires a policy-only PR. Pattern order and duplicates have no effect.
- The four canonical goodfence policy files follow the policy rules above. A change to them with no semantic tightening or loosening emits `[POLICY EDITED]`.
- CI takes the patterns from the target tip even when its config uses `mode = "local"`. Team worktree checks use the merge-base policy when it is a valid team policy and otherwise use the target tip. Local worktree checks and initial bootstrap have no target guard.
- Patterns match case-sensitive Git paths without Unicode normalization or symlink following. `*`, `?`, and bracket expressions match within one component. Use a whole `**` component to span directories. A trailing `/**` requires a descendant.
- Unlisted configuration paths can still affect a tool. Running linters with the target branch's config in CI gives stronger protection.
- To enforce isolation for edits to a workflow, run the required check from a workflow the PR cannot edit.

## Blind Cross-Vendor Review (`v0.6.0`)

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

- **Provider isolation:** each CLI run receives a private `0700` pack directory under external `review-scratch` (never inside a repo-local `TMPDIR`) and a minimal environment. `review-receipt.json` (`goodfence-review-receipt/2`) records `review_policy_sha256`, what each backend actually enforces (`"client"` for `claude`, `"api"` for `openai-compat`, `"none"` for `codex`/`gemini`/`custom`), `os_sandbox`, socket-enforced `origin` (`openai-compat` only), and `declared_origin` (validated CLI gateway env). See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), and [`SECURITY.md`](SECURITY.md#verifying-releases) for full flag tables, threat-model anchors, and release verification instructions.
- **Advisory semantic chapter ordering:** `goodfence review` ranks manifest entries into `trust-boundary`, `core`, `tests`, `peripheral`, and `context` chapters using host-minted `E####` IDs only (never paths) and orders findings in `review-receipt.json` by chapter and severity while keeping `goodfence-review/1` and `goodfence-pack/2` unchanged.
- **Strict report contract (`goodfence-review/1`):** every reply must pass `secrets/4`, an environment-value leak check (`>= 8` bytes), Unicode control/bidi/Variation-Selector rejection, and line-range verification against stored pack blobs, ending with `CHECKED <E####>` lines covering every required manifest entry.
- **Confinement & exit codes:** `--out` and `$GOODFENCE_STATE_DIR` (default `~/.local/state/goodfence/reviews/<digest16>/`) reject paths inside the repository, `.git` or common gitdir, and any sibling git worktrees. Verified `<name>.report.txt` files and `review-receipt.json` (committed last with atomic rollback on failure) are written (`0600`, `O_NOFOLLOW | O_EXCL`) only after all providers finish. Exit precedence is `2` (usage/config/policy/git error), `3` (secret/scope refusal, budget omission, or any provider not `ok`), `1` (all `ok`, at least one `MUST_CHANGE`), `0` (nothing to review or zero `MUST_CHANGE`).

## Historical benchmarks

On the v0.8.0 polyglot fixture, goodfence and the four-tool stack each caught all eight shared cases. Goodfence also covered seven cases outside that stack’s scope. The [benchmark report](docs/BENCHMARK.md) includes the v0.8.0 specialist timings, the v0.7.1 compiler comparisons, and the v0.6.0 determinism and exploratory agent studies.

## Three Failure Modes It Was Built to Catch

### 1. One-line self-exemptions and dot-directory blind spots
An early prototype anchored `baseline.toml` to `merge-base`, read `config.toml` and `waivers.toml` from the PR tree, and skipped `.*` directories. Facing a 2,600-line file limit failure, an agent had four one-line ways to exit `0` without splitting the file: add the directory to `exclude_dirs`, narrow `languages`, add a waiver, or bump the baseline limit. Dropping a 3,000-line file under `.tools/` bypassed CI with no policy edit at all. `--ci` now loads all four TOML files from the target tip, checks `git merge-tree`, blocks mixed code-and-policy loosening, and walks tracked/non-ignored dot-directories (implicitly excluding only `.git` and `.goodfence`).

### 2. `sys.path[0]` hook hijacks in untrusted checkouts
Spawning `python -m goodfence` with `cwd` inside an untrusted repo prepends `""` to `sys.path`, so a repo containing `goodfence/__main__.py` executes repo code as soon as an agent's Stop hook runs. Using `python -I` with `sys.path.insert(0, pkg_dir)` still let a sibling `tomllib.py` shadow the stdlib, and `-P` alone did not strip an inherited `PYTHONPATH=.`. Child launches now run `[sys.executable, "-P", "-m", ...]` from an empty temp directory with `PYTHON*` scrubbed (keeping only `PYTHONDONTWRITEBYTECODE`), repo writes walk fds with `O_NOFOLLOW | O_DIRECTORY`, and `.git` gitfiles require valid `<git-dir>/gitdir` back-pointers. When an untrusted caller might export `PYTHONPATH` before invoking the parent hook itself, run `/abs/path/to/python -I -m goodfence hook stop --repo /path/to/repo`.

### 3. Quiet parser and release-scanner blind spots
Three false negatives originally hid behind green tests: calling `.lower()` before `endswith(("Test.cs", "Test.kt", "Tests.swift"))` made the mixed-case suffix check always `False`; regex-stripping JS/TS block comments let `"api/*"` in a string literal swallow later `import` statements and hide real cycles; and checking `b"\x00" not in data[:4096]` while masking long hex runs before denylist matching missed UTF-32 BOM files, `.tar.xz` archives, shebang `.pyz` zipapps, and 40-char hex secrets. Fixing those led to token-based JS/TS import lexing, full head-blob skip lexing, and the standalone `<= 360`-line `python3 -I -S scripts/verify_export.py` artifact verifier.

## CLI Reference (`v0.12.0`)

| Command | Purpose |
|---|---|
| `goodfence attach [repo]` | Attach locally (`--mode local`, default) or initialize/join team config (`--mode team`, `--target`, `--pre-push`). |
| `goodfence lease-check` | Fast standalone out-of-tree task-scope lease check (`--lease`, `--root`, `--json`; stdout only, no `--output`). |
| `goodfence unity-import` | Propose Unity boundaries at `--root`, append compatible rules with interactive `--write` or check managed policy at HEAD with `--verify`. |
| `goodfence cpp-import` | Propose C/C++ policy from `--db`, `--colcon` or `--unreal`. Use `--verify` for read-only comparison or `--write` for interactive installation. |
| `goodfence init` | Scan `--root` and write `.goodfence/{baseline,variants,waivers}.toml` (`--langs`, `--force` on TTY). |
| `goodfence report` | Print structural and layer inventory (`--no-cache` for a fresh scan, `--json` for machine output, `--layer-baseline` for canonical candidate layer rows). |
| `goodfence check` | Evaluate ratchets (`--no-cache`, `--root`, `--target`, `--ci`, `--lease`, `--langs`, `--as-of`, `--format {text,json,sarif}`, `--json`, `--output`). |
| `goodfence accept` | Tighten `.goodfence/baseline.toml` under `flock` (use `--target REF` for layer rename comparison). |
| `goodfence review` | Build `goodfence-pack/2`, run `secrets/4`, and execute `--dry-run` or concurrent `--with` reviews (`--target`, `--include-context`, `--out`, `--timeout`). |
| `goodfence waive` / `goodfence variant add` | Append a dated waiver or signed clone variant on an interactive TTY. |
| `goodfence policy accept\|status` | Pin or check local-mode `.goodfence/*.toml` SHA-256 and file-mode pins (`accept` requires TTY). |
| `goodfence migrate` | Validate and canonicalize `.goodfence/baseline.toml` under `flock`, keeping its detector tag. `--detector goodfence/2` re-measures `baseline.toml` and `variants.toml` in the new unit (a policy-only PR; interactive TTY in `local` mode). |
| `goodfence impact` | Report measured first-parent policy tightenings (`--root`, `--since`, `--max-commits`, `--git-only`/`--local-only`, `--json`, `--export-anonymous`) and manage opt-in local counts (`--enable-local`, `--disable-local`, `--reset-local`). |
| `goodfence doctor` | Run `<= 15` `OK`/`WARN`/`FAIL` health checks (`--repo`, `--install`). |
| `goodfence facts --jsonl --root DIR` | Emit canonical `facts/1` records. Add `--check --target REF` to include findings and the check exit code in the header. |
| `goodfence rekey --preview --target REF` | Print the canonical baseline for a proven move without writing policy. Use `--tree TREE` for a committed proposal. |
| `goodfence hook stop\|pre-push` | Run the Stop gate (20 s) or the worktree pre-push check. Stop refusals always exit 2. |
| `goodfence hook stop-config --host HOST` | Print JSON for `claude-code` or `codex` with a 30 s timeout. The configured adapter can return 0 with `continue: false` to halt for owner intervention. This does not grant approval. |
| `goodfence skills install` | Install bundled `SKILL.md` into `~/.config/goodfence/skills/<version>/` and client configs (`--source`, `--dry-run`). |

## What It Is Not

- **Zero third-party dependencies:** Python 3.11+ standard library only (`dependencies = []`), deterministic, and local-first (`check`, `report`, `accept`, `impact`, and `review --dry-run` make no network calls).
- **Not a compiler, typechecker, or test runner:** `goodfence` does not replace `cargo check`, `mypy`, `tsc`, `clang-tidy`, or `pytest`. It keeps structural debt and test skips from creeping upward while those tools check semantics.
- **Not an agent framework:** `skills install` and `hook stop` / `hook pre-push` are small opt-in hooks, and `--mode local` pins guard against accidental agent edits rather than hostile processes sharing your UID.

See [`docs/BENCHMARK.md`](docs/BENCHMARK.md) for measurements and study limitations, [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for trust boundaries and state machines, [`SECURITY.md`](SECURITY.md) for the threat model, [`CONTRIBUTING.md`](CONTRIBUTING.md) for development and `scripts/verify_export.py` release checks, and [`CHANGELOG.md`](CHANGELOG.md) for release history.
