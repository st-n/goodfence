# Architecture & Trust Boundaries

In protected CI, `goodfence` checks a proposed merge using policy and baseline blobs read from the protected target branch rather than the candidate working tree.

## Two engines

goodfence has two implementations that share the same policy files, rule IDs and structural model (Linux and macOS releases ship both the Python wheel and attested `linux-x64`, `linux-arm64`, and `macos-arm64` native archives; Windows ships `goodfence.exe` and `goodfence-<V>-win-x64.zip`):

| Engine | Implementation | Commands | Notes |
|---|---|---|---|
| Python CLI (`goodfence`) | Python 3.11+ standard library and Git (zero third-party runtime packages; POSIX) | All commands (`attach`, `init`, `check`, `facts`, `rekey`, `lease-check`, `hook`, `report`, `accept`, `migrate`, `waive`, `variant`, `policy`, `review`, `impact`, `doctor`, `cpp-import`, `unity-import`, `skills`, `upgrade`, `bug-report`, `allowlist-hash`) | Reference engine; supports all 11 language IDs, SARIF 2.1.0, local mode and offline importers |
| Native binary (`goodfence.exe` on Windows; `goodfence-native` / Unix tarballs on Linux `x86_64`/`arm64` and macOS `arm64`) | Compiled Rust binary (`rust/`) | `check` (including `--junit PATH`, `[tests.integrity]`, `[ci]`), `facts --jsonl`, `rekey --preview`, `lease-check`, `hook` (including `test`, `--shell`, `--repo`/`--root`, `--timeout`/`--deadline-ms`), `setup`, `doctor --install`, `upgrade`, local `impact` admin flags (`--enable-local`, `--disable-local`, `--reset-local`), and Windows `skills install` (`SKILL.md` only) | Runs without Python; exits `2` on unported commands (`init`, `attach`, full `doctor`, `report`, `accept`, `policy`, `migrate`, `waive`, `variant`, `review`), `[layers.cpp]`, `hlsl`, `gdshader`, `mode = "local"`, or `--format sarif`. Internal Rust modules for `uv.lock`, transitive reachability, K11 local authority, and `policy_status` are not wired into the CLI. |

New policies use the `goodfence/2` detector tag. Existing `goodfence/1` policies retain their original Python AST clone token units.

---

## Internal import ranks

[`scripts/architecture.toml`](../scripts/architecture.toml) assigns each of the 126 Python modules under `src/goodfence/` to one of 16 ranks with zero cycles. Every explicit internal import must point to a lower rank, even inside a function or a `TYPE_CHECKING` block. For example, `cli.py` dispatches fast-path `lease-check` directly to `lease.py` and `lease_git.py` without importing `cli_full.py`, while `cli_full.py` dispatches full subcommands such as `cpp_import.py`. No lower-rank module may import the CLI. Host adapter metadata is generated from `scripts/hosts.toml` into `src/goodfence/agent/hosts.py` and `rust/src/hosts.rs`; verify parity with `python3 -I -B scripts/gen_hosts.py --check`.

| Rank | Responsibilities and examples |
| --- | --- |
| 00 | Package initializers, shared models, config values, source reads, cache field validation, generated host registry (`agent/hosts.py`), strict Git record decoding (`git_records.py`), strict YAML subset parser (`yaml_subset.py`), review storage confinement (`review/storage.py`), and syntax primitives |
| 01 | Test integrity and CI config (`config_sections.py`), blob facts, cache encoding, clone and cycle detection, layer/engine/Cargo/script config (`lockfile_config.py`, `script_config.py`), strict JSON span splicer (`agent/jsonsplice.py`), next steps (`agent/next_steps.py`), arbitration contract (`review/arbitration_contract.py`), and lexers (`_shell_lex.py`, `_pwsh_lex.py`, `_cfamily_lex.py`) |
| 02 | Config parsing, workflow records (`gate_workflow_facts.py`), bounded engine lookup, C++ scanning, Kotlin expressions, script gate analyzers (`_shell_gate.py`, `_pwsh_gate.py`), task leases (`lease.py`), and Cargo.lock comparison (`lockfile_cargo.py`) |
| 03 | Git I/O, C-family expressions, manifests, canonical linter-config slices (`gate_slices.py`), policy layer comparison, and WGSL operations |
| 04 | Agent writes, cache storage, language resolution, C# extraction, Unity ownership, lease Git collection (`lease_git.py`), and Cargo lockfile snapshots (`lockfile_snapshot.py`) |
| 05 | Baseline handling, Stop session state (`agent/session_state.py`), agent drift (`agent/drift.py`), waiver evaluation (`waivers.py`), and language front ends including shell (`langs/shell.py`), PowerShell (`langs/pwsh.py`), and shaders |
| 06 | Verdict contracts (`verdict_contract.py`), layer collection, engine coordination, compression streams, CI-gate analysis (`gate_configs.py`), C++ resolution, ratchets (`ratchet.py`, `script_ratchet.py`), custody-safe host setup & `stop-config` (`agent/hostcfg.py`), policy paths, upgrade advisor (`upgrade.py`), and CLI argument parsing |
| 07 | Language dispatch (`langs/registry.py`), SARIF, test-integrity analysis (`test_integrity.py`), advisory compression, and compilation database parsing |
| 08 | Policy comparison, agent diagnostics and skills, review packs, and Unreal proposals |
| 09 | Policy pins, rename mapping, snapshot evaluation (`policy_eval.py`), lease/Cargo feature orchestration (`policy_changes.py`), guided setup & transport test (`agent/setup.py`), bug-report bundles (`bug_report.py`), impact, offline review pack CLI (`review/offline.py`), and review providers |
| 10 | Policy evaluation (`policy.py`), importer sessions, and the review runner |
| 11 | Repository initialization, C++ and Unity policy import, Round-2 arbitration (`review/arbitrate.py`), and pre-push ref protocol (`agent/prepush_refs.py`) |
| 12 | Agent attachment and Git pre-push hook evaluation (`agent/prepush.py`) |
| 13 | Agent Stop hook (`agent/hook.py`) and full CLI implementation (`cli_full.py`) |
| 14 | Thin fast-path CLI dispatch (`cli.py`) |
| 15 | The `python -m goodfence` entry point |

Run `python3 -B scripts/check_architecture.py --check` from the repository root. It compares the runtime tree against the manifest, enforces physical line ceilings in `scripts/loc_limits.toml`, verifies there are zero rank inversions or import cycles, and confirms that the checked-in `[[layers.forbid]]` section of `.goodfence/config.toml` matches the generated rank policy byte for byte.

---

## 1. Trust Boundary Architecture

A verification tool that reads policy configuration from the same mutable working directory an agent edits is easily bypassed. `goodfence` divides execution into three trust zones:

1. **Zone A — Untrusted Candidate Workspace (Same-UID Guardrails):** Mutable working copy where engineers and coding agents edit code and receive fast feedback from `goodfence hook stop` (`20 s` budget, `3` identical or `6` total correction blocks per turn, `R_MAX = 32` repo-level cycle re-arms, immediate host halt on infrastructure errors), `goodfence hook pre-push` (`120 s` budget), and per-worktree local SHA-256 + mode pins (`goodfence policy accept`). <!-- gf:limit -->
2. **Zone B — Protected Target-Tip CI Authority (Hard Merge Boundary):** `goodfence check --ci --target <ref>` loads all four `.goodfence/*.toml` policy files directly from the protected target branch tip `T`, constructs the prospective merge tree `P`, and reads source blobs straight from Git object storage without checking out candidate files or invoking Git filters. In pull-request CI, both the checker and the export verifier run from the protected base ref.
3. **Zone C — Clean-Room Export Verifier:** Standalone `350`-line `scripts/verify_export.py` (hard ceiling `360` lines) running under `python3 -I -S` with zero `goodfence` or third-party imports. It performs single-pass canonical re-emission of ZIP wheels and gzip+ustar sdists, defaults to `export/INVENTORY.txt`, runs its built-in denylist over raw bytes (including UTF-16 views) and unpacked members, verifies wheel `RECORD` SHA-256 digests and shared package and license bytes across both artifacts, and caps streaming reads at `32 MiB`. <!-- gf:limit -->

```mermaid
flowchart TD
    subgraph ZoneA["Zone A: Untrusted Candidate Workspace"]
        WT["Mutable Source Tree & Local .goodfence/* Edits"]
        SafeLaunch["Safe Subprocess Launcher (python -P -m, PYTHON* Scrubbed)"]
        Hooks["Stop Hook & Pre-Push Hook (Immutable Pushed Objects)"]
        LocalPin["Per-Worktree SHA-256 + Mode Pin"]
        WT --> SafeLaunch
        SafeLaunch --> Hooks
        WT --> LocalPin
    end

    subgraph ZoneB["Zone B: Protected Target-Tip CI Authority"]
        TargetTip["Protected Target Tip T (.goodfence/*.toml)"]
        MergeTree["Prospective Merge Tree P (git merge-tree or Native Myers Merge)"]
        AliasGate["Case-Alias & Regular-File Gate"]
        PolicyV2["Policy Authority v2 Gate (-M90% Renames + Post-Default Diff)"]
        Ratchet["Polyglot Ratchets (11 Language IDs)"]
        TargetTip --> MergeTree
        WT --> MergeTree
        TargetTip --> AliasGate
        MergeTree --> AliasGate
        AliasGate --> PolicyV2
        PolicyV2 --> Ratchet
    end

    subgraph ZoneC["Zone C: Clean-Room Export Verifier (python3 -I -S)"]
        Artifacts["Built Wheel (.whl) & Sdist (.tar.gz)"]
        Verifier["scripts/verify_export.py (350 LOC, Limit 360, Canonical Re-Emission)"]
        Artifacts --> Verifier
    end

    Ratchet -->|"Exit 0 + Policy Digest"| MergeOK["Branch Protection + CODEOWNERS"]
    Verifier -->|"0 Findings"| PublishOK["Draft Release & Attestations"]
```

---

## 2. How a Check Runs & Merge Semantics

`goodfence check --ci --target <ref>` requires an explicit `--target` (refusing to trust the PR-editable `target` key in `.goodfence/config.toml`) and refuses shallow clones (exit `2`). On non-CI checks, if the protected target tip `T` declares `mode = "team"`, worktree edits flipping `mode = "local"` are ignored and evaluated under team Policy Authority.

### Prospective merge difference between engines

- **Python CLI:** Computes `P = git merge-tree --write-tree T HEAD` directly in Git object storage without touching the working tree, neutralizing configured merge drivers and filters.
- **Native binary:** Reads Git objects directly and merges diverged files in memory using Myers diff plus a reverse-order check (`rust/src/git/merge.rs`). When a file merge is conflicting, exceeds size limits, involves rename-with-edits, or fails the ambiguity check, the native engine declines to guess and exits `2` in CI. For some highly repetitive files, it can still accept a clean merge whose result differs from Git’s `ort` merge; protected CI running the Python engine (`git merge-tree`) is authoritative. In `hook pre-push`, conflicting topic branches fall back to evaluating the topic's own changes at unresolved paths under the target-tip policy.

### Policy Authority v2 invariants

- **Effective post-default comparison:** Deleting a limit key from `.goodfence/config.toml` or `.goodfence/baseline.toml` restores its default (for example, `fail_lines = 2500`); comparing resolved effective values stops key deletion from silently widening a tighter limit.
- **Mixed policy-loosening rejection:** Combining any policy loosening (raising limits, removing languages or script `gate_commands`, adding `allow_suppressions`, adding/extending waivers or variants, enabling `[lockfiles.cargo]` permissions, loosening `[tests.integrity]` or `[ci]`/`[ci.required]`, editing canonical linter-config slices, changing `protected_globs` or `[hooks] allow_orphan_refs`) with any non-`.goodfence/` file change fails with `goodfence-policy-mixed`. Policy-only loosening PRs pass with `[OWNER REVIEW REQUIRED]`. Both engines also enforce `[tests.integrity]` (including `check --junit PATH` and monotonic `[tests."<pkg>"]` floors) and default-on `[ci]` gate analysis.
- **No expiry repair deadlock:** On non-loosening changes, `check(P, pT_eff)` excludes policy-state findings (`goodfence-waiver-expired`, `goodfence-variant-stale`) while `check(P, pP)` enforces them. A repair PR that fixes the code and deletes an expired waiver passes cleanly.
- **Whole-package rename preservation (`-M90%`):** Package-level suppression ceilings and cycle allowances transfer from `old_pkg` to `new_pkg` only when every file in `old_pkg` moved unambiguously into `new_pkg` with zero files remaining.
- **Protected path isolation:** `protected_globs` (and every `except_from` layer selector) partition non-policy changes; mixing protected and ordinary paths fails with `goodfence-policy-mixed`.

### Task-scope leases and Cargo lockfile authority

| Mode | Structural / Layer ratchet | Cargo.lock ratchet | Task-scope lease (`--lease`) |
| --- | --- | --- | --- |
| `lease-check --lease PATH` | Not run | Not run | Staged, working-copy and untracked changes vs lease `base` (`L`) |
| `check --ci --target T` | Target policy `pT` on prospective merge `P` | `T -> P` under `pT` (plus `pP` when tightening); retired paths proven unchanged | Optional: compares `T -> P`, requires `L == T` (`base-mismatch` otherwise), empty untracked set |
| `check` (local team, target `T`, merge-base `B`) | `p_mb` (or `pT` if `B` lacks valid team policy) on worktree | Single comparison `B -> worktree` under protected `pT_tip` plus proposed `pP` | Optional: worktree vs `L` |
| `check` (genuine local-only) | Pinned local policy on worktree | `merge_base -> worktree` under pinned local policy | Optional: worktree vs `L` |
| `check` (bootstrap, `T` lacks `.goodfence/`) | Proposed policy `pP` on `P` | Enabling Cargo in bootstrap requires owner review | Optional: worktree vs `L` |

Standalone `lease-check` runs on a fast path in `cli.py` (rank 14) that imports only `lease.py`, `lease_git.py`, `config_values.py`, `source_io.py`, `git_records.py`, and `terminal.py` (omitted in `--json` mode). Monitored `Cargo.lock` paths are preflighted under `4 MiB` per-file and `16 MiB` total caps before parsing, and all 13 lease and Cargo rule IDs (plus 6 v0.16 test-integrity/CI rules and 15 prior rules: `34` total in `NON_WAIVABLE_RULES`) are non-waivable. <!-- gf:limit -->

---

## 3. Algorithms and Detectors

The structural detectors rely on standard, deterministic algorithms (citations in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)):

- **Copy detection (`clones.py`):** Exact-body buckets hash normalized production functions (`>= 4` statements, `>= 80` tokens) with 16-byte **BLAKE2** (`blake2s`) for statement keys and family IDs in both engines. Near-clone candidates pass postings filtering and dynamic-programming statement alignment backed by a **Fenwick** tree (`min_density >= 0.40`, token similarity `>= 0.80`), then group via **Union-Find** (Galler & Fisher; Tarjan & van Leeuwen) into `cf-<8hex>` families when redundant tokens reach `>= 200`. <!-- gf:limit -->
- **Import cycles (`cycles.py`):** Non-recursive **Tarjan** strongly connected components (SCC) per package (and per Cargo target root in Rust). Any protected acyclic module entering an SCC (`len(scc) > 1`) or pushing `in_cycle` above baseline triggers `goodfence-cycle-new`.
- **Script line diffing and native merging:** A bounded **Myers** 1986 diff finds added lines in scripts (past an edit distance of `2,048`, the rest of the window counts as added), and the native engine uses Myers diff for three-way content merges. Other diffs come from `git diff`. <!-- gf:limit -->
- **Hashing:** **BLAKE2** (`blake2s`) produces statement keys and family IDs in both engines. **BLAKE3** is used in the native engine only (for cache keys and lease checks); Python's local cache uses **SHA-256**.

<!-- gf:related -->
Related literature such as Hunt & Szymanski, Winnowing, and Karp-Rabin is discussed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); goodfence does not implement those algorithms.
<!-- gf:related end -->

### Script front ends (`shell` and `powershell`)

Opt-in script analysis (`langs/shell.py`, `langs/_shell_lex.py`, `langs/_shell_gate.py`, `langs/pwsh.py`, `langs/_pwsh_lex.py`, `langs/_pwsh_gate.py`, `script_ratchet.py`) runs entirely on in-memory bytes without touching the filesystem:

- **Iterative lexers:** Both lexers avoid recursion and enforce a nesting depth limit of `64` (plus `4,096` nested heredoc/backtick/static-eval expansion jobs in shell), emitting `goodfence-parse-limit` instead of guessing on syntax errors or binary inputs. <!-- gf:limit -->
- **Gate-bypass analysis:** Tracks `errexit`/`pipefail`/`ERR`-trap state and variable guards in shell, and `$ErrorActionPreference`, `$PSNativeCommandUseErrorActionPreference`, `-ErrorAction`, `try`/`catch`/`finally`, `trap`, and `$LASTEXITCODE` flows across function SCCs in PowerShell.
- **Suppressions, layers and size:** Tracks ShellCheck and PSScriptAnalyzer suppressions (failing on widened directives via `goodfence-script-suppression-widened`), `source`/`.`/`Import-Module`/`using module`/`#Requires` edges, optional function line ceilings, and script function clones.

### Directed layer boundaries and C/C++ scanner details

`[[layers.forbid]]` governs direct declarations in Python, Rust, JS/TS, C/C++, C#, shaders, shell and PowerShell (`mobile` does not support layer rules). The durable identity is `(rule, lang, source, kind, target)`.

- **C and C++ (`langs/_cpp_scan.py`, `langs/_cpp_resolve.py`):** Requires `[layers.cpp]`. Each `[[layers.cpp.search]]` profile resolves independently, and reached headers inherit the profile and search slot of the translation unit that reached them. The lexical scanner handles backslash-newline splices, digraphs, raw strings, and header names, treating **Unicode whitespace**, `U+FEFF`, and `U+180E` as horizontal spacing before `#` or `%:`. It visits all conditional branches while tracking **brace depth**, parenthesis depth, attribute brackets, and declaration boundaries, reporting `cpp-ambiguous-directive`, `cpp-ambiguous-header`, and `cpp-incomplete-declaration` when preprocessor branches could hide a dependency. Lookahead is bounded to `64` operand tokens within `16,384` source characters. <!-- gf:limit -->
- **Shaders & Unity:** Explicit shader languages (`wgsl`, `hlsl`, `gdshader`) and Unity C# assembly ownership (`[layers.csharp] unity = true`) route through the shared engine coordinator (`langs/_engine_scan.py`). See [SHADERS.md](SHADERS.md), [UNITY.md](UNITY.md), [CPP_IMPORT.md](CPP_IMPORT.md), and [UNREAL.md](UNREAL.md).

---

## 4. Caches and Invalidation

Local checks and Stop hooks reuse per-file scan caches stored outside the repository and Git administration directories. Neither engine uses cache persistence in `check --ci`, when `CI` is nonempty, under `--no-cache`, or when `GOODFENCE_NO_CACHE=1`.

| Aspect | Python local replay cache (`GFB1`) | Native external cache (`GFKI01`/`GFKP01`) |
|---|---|---|
| Digest algorithm | SHA-256 | BLAKE3 |
| Invalidation inputs | Checker source build digest, Python implementation and minor version, integer conversion limit, language, extension, dialect, extraction/decoding modes, source length and digest | Engine build version, effective language/policy options, blob content digest, and file metadata checks |
| Concurrency & integrity | `256` shards (`4 MiB` / `256` entries each), non-blocking shard locks, atomic replacement; corrupted entries fall back to live extraction <!-- gf:limit --> | Owner-private external store; damaged or mismatched entries fall back to live scanning |
| Path-dependent facts | Excluded from cache; path, manifest, dependency, clone, cycle, policy and waiver evaluation always run live | Rebuilt live from cached extraction facts; unchanged warm checks open zero source files |

---

## 5. Git Execution, Hooks & Pre-Push Path

Goodfence selects a trusted absolute `git` executable outside the worktree and Git administration directories. Isolated Git calls drop inherited `GIT_*` overrides and disable hooks, fsmonitor, object replacement, lazy fetching, filters and transport.

- **Stop hook (`agent/hook.py`):** Validates worktree attachment before reading at most `1 MiB` on stdin, shares one `20 s` deadline across discovery, checker execution and state locking, binds team policy presence/modes/bytes against `HEAD`, index and target before and after checking, caps each turn at `3` identical or `6` total blocks, and enforces Termination Backstop `T2` (`R_MAX = 32` repo-level cycle re-arms in sibling `<state_dir>/hook-rearms/<repo_sha256>.json`). <!-- gf:limit -->
- **Pre-push hook (`agent/prepush.py`, `agent/prepush_refs.py`):** Uses a persistent absolute interpreter (or managed native binary), reads Git's pre-push ref-update lines on stdin (up to `16 MiB`, `8,192` bytes per line, `65,536` pending refs, `120 s` deadline), and evaluates **the immutable Git objects for the commits being pushed** in a private temporary object view rather than reading the working tree. Deletions (other than deleting the policy target branch) and `refs/notes/*` are skipped; shallow clones and unlisted orphan branches exit `2`. See [HOOKS.md](HOOKS.md). <!-- gf:limit -->

---

## 6. Blind Review Pipeline (`goodfence review`)

`goodfence review` (Python CLI only) builds a deterministic, blob-sourced evidence pack (`goodfence-pack/2`, capped at `2 MiB` and `400` files) from `merge-base..HEAD`, screens every byte through `secrets/4` (at most `8 MiB`, no override), and dispatches independent providers concurrently in separate `0700` working directories before verifying `goodfence-review/1` citations and publishing `review-receipt.json` (`goodfence-review-receipt/2`) strictly outside all Git worktree and admin roots. With `--arbitrate PROVIDER`, an advisory Round-2 adjudicator evaluates shuffled, scrubbed Round-1 findings under `goodfence-arbitration/1` and upgrades the receipt to `goodfence-review-receipt/3` without ever lowering the Round-1 exit code. Use `--dry-run` inside `--unshare-net` sandboxes; live `--with` reviews run on the host or CI under operator credentials and optional root-owned `/etc/goodfence/review-policy.toml`. <!-- gf:limit -->

---

## 7. Filesystem & Subprocess Safety Invariants

| Surface | Invariant enforced |
|---|---|
| **Subprocess execution (`agent/launch.py`)** | Spawns `[sys.executable, "-P", "-m", "goodfence", ...]` in an empty temporary working directory with all `PYTHON*` variables scrubbed except `PYTHONDONTWRITEBYTECODE`. |
| **Repository writes (`agent/safeio.py`)** | Walks every path component with `O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC`, rejects symlinks on targets, `fsync`s temp files, and publishes atomically via `os.replace` or exclusive `os.link`. |
| **Git admin & hooks (`agent/safeio.py`, `agent/attach.py`)** | Writes hooks and primary `info/exclude` only when `toplevel/.git` is a real directory owned by the effective UID; linked worktrees keep writes strictly inside their own verified `git_dir`. |
| **Clean-room export verifier (`scripts/verify_export.py`)** | Runs under `python3 -I -S` with zero `goodfence` imports, `350` lines (limit `360`), canonical ZIP/tar re-emission, exact `export/INVENTORY.txt` match, built-in denylist, and a `32 MiB` streaming read budget. <!-- gf:limit --> |

See [THREAT_MODEL.md](THREAT_MODEL.md) for code-anchored threat models across every execution surface and the release pipeline.
