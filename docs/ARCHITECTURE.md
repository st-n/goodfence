# Architecture & Trust Boundaries

In protected CI, `goodfence` checks a proposed merge using `.goodfence/config.toml` read from the protected target branch rather than the candidate working tree.

## Single engine

goodfence is a single compiled Rust binary (`rust/`) for Linux (`x86_64`/`arm64`), macOS (`arm64`) and Windows (`x64`), with no Python runtime:

- **Commands:** `init`, `attach`, `detach`, `check` (including `--junit PATH`, `--format text|json|sarif`, `[tests.integrity]`, `[ci]`, `[layers.cpp]`, `hlsl`, `gdshader`), `facts`, `migrate`, `lease-check`, `hook` (`stop`: `--repo`/`--root`, `--timeout`/`--deadline-ms`; `stop-config`/`test`: `--shell`; `pre-push`), `setup`, `report`, `accept`, `review` (`pack` / `--dry-run`), `allowlist-hash`, `bug-report`, `cpp-import`, `unity-import`, `doctor`, `upgrade`, `impact` (report and admin flags), and `skills`.
- **Policy format:** New policies use `schema = 2` (`config.toml`, team `.gitattributes`, no detector). `goodfence migrate` reads and converts older `schema = 1` policies.

## Module layout

Source lives under `rust/src/`:

- **CLI & commands:** `cli.rs`, `verbs/`, `setup.rs`, `upgrade.rs`, `skills/`, `hostcfg.rs`, and `hosts.rs` (generated from `scripts/hosts.toml`; verify with `python3 -I -B scripts/gen_hosts.py --check`).
- **Evaluation & law:** `check/`, `law/`, `authority/`, `gate_configs/`, and `lease/`.
- **Scanners & resolvers:** `cfamily/`, `python/`, `shell/`, `pwsh/`, `resolvers/`, `graph/`, and `myers.rs`.
- **Git, hooks & state:** `git/`, `stop/`, `prepush/`, `cache/`, `review/`, `impact/`, `custody/`, and `sys/`.

---

## 1. Trust Boundary Architecture

A verification tool that reads policy configuration from the same mutable working directory an agent edits is easily bypassed. `goodfence` divides execution into three trust zones:

1. **Zone A — Untrusted Candidate Workspace (Same-UID Guardrails):** Engineers and coding agents get local feedback from `goodfence hook stop` (`20 s` budget) and `goodfence hook pre-push` (`120 s` budget). Owners can approve findings with `goodfence accept`. If the same findings recur without a file change, Stop ends corrections immediately. With edits it allows up to `3` blocks per findings digest and `6` total per turn, with `R_MAX = 32` cycle re-arms per repository. [Host responses](HOOKS.md#when-the-stop-hook-cannot-check) vary when a check cannot run. <!-- gf:limit -->
2. **Zone B — Protected Target-Tip CI Authority (Hard Merge Boundary):** `goodfence check --ci --target <ref>` loads `.goodfence/config.toml` directly from the protected target branch tip `T`, constructs the prospective merge tree `P`, and reads source blobs straight from Git object storage without checking out candidate files or invoking Git filters.
3. **Zone C — Clean-Room Export Verifier:** Standalone `349`-line `scripts/verify_export.py` (limit `400` lines, `360` guidance) running under `python3 -I -S` with zero `goodfence` or third-party imports. It performs single-pass canonical re-emission of release archives, defaults to `export/INVENTORY.txt`, runs its built-in denylist over raw bytes (including UTF-16 views) and unpacked members, verifies digests and shared license bytes, and caps streaming reads at `32 MiB`. <!-- gf:limit -->

```mermaid
flowchart TD
    subgraph ZoneA["Zone A: Untrusted Candidate Workspace"]
        WT["Mutable Source Tree & Local .goodfence/config.toml Edits"]
        Supervise["Isolated Process Group / Job Object Supervision"]
        Hooks["Stop Hook & Pre-Push Hook (Immutable Pushed Objects)"]
        Accept["Owner Approval (goodfence accept)"]
        WT --> Supervise
        Supervise --> Hooks
        WT --> Accept
    end

    subgraph ZoneB["Zone B: Protected Target-Tip CI Authority"]
        TargetTip["Protected Target Tip T (.goodfence/config.toml)"]
        MergeTree["Prospective Merge Tree P (git merge-tree)"]
        AliasGate["Case-Alias & Regular-File Gate"]
        PolicyGate["Schema-2 Policy Authority (Post-Default Diff)"]
        Ratchet["Polyglot Ratchets (11 Language IDs)"]
        TargetTip --> MergeTree
        WT --> MergeTree
        TargetTip --> AliasGate
        MergeTree --> AliasGate
        AliasGate --> PolicyGate
        PolicyGate --> Ratchet
    end

    subgraph ZoneC["Zone C: Clean-Room Export Verifier (python3 -I -S)"]
        Artifacts["Built Release Archives"]
        Verifier["scripts/verify_export.py (349 LOC, Limit 400, Canonical Re-Emission)"]
        Artifacts --> Verifier
    end

    Ratchet -->|"Exit 0 + Policy Digest"| MergeOK["Branch Protection + CODEOWNERS"]
    Verifier -->|"0 Findings"| PublishOK["Draft Release & Attestations"]
```

---

## 2. How a Check Runs & Merge Semantics

`goodfence check --ci --target <ref>` requires an explicit `--target` (refusing to trust the PR-editable `target` key in `.goodfence/config.toml`) and exits `2` when a shallow clone lacks a needed commit or merge base. In a partial clone, it names the missing object and the recovery step (`git fetch --refetch --no-filter`). Later fetches omit objects again until `git config --unset remote.<name>.partialclonefilter`. On non-CI checks against a `mode = "team"` target, worktree edits flipping `mode = "local"` fail with `goodfence-policy-drift`.

### The prospective merge

- **`check --ci`:** Starts a verified Git 2.38+ executable outside the repository and runs `git merge-tree --write-tree T HEAD` inside a private copy of the needed objects without touching the working tree, configured merge drivers, or filters, and without writing objects into the project. Exits `2` without Git 2.38+. Live and Stop checks run Git only on reftable.
- **Merge attributes do not decide:** Merges once with and once without `.gitattributes` in the private directory so `.git/info/attributes` and clone settings do not apply there. If the results differ, `check --ci` exits `2`. Merge the target into the branch and resolve the conflict there.
- **`hook pre-push`:** Judges the same merge from the private Git directory without changing the repository. At a conflict it checks the topic's own changes at those paths under the target-tip policy. Without a trusted Git 2.38+ it merges in memory (`rust/src/git/merge.rs`) and refuses where a file or folder may have been renamed. `check --ci` decides.
- **Several merge bases:** Live checks merge them in memory, their own merge bases first, and compare with the result. Where they contradict each other, the target version wins. Commit dates decide nothing.

### Policy Authority invariants

- **Effective post-default comparison:** Deleting a limit key from `.goodfence/config.toml` restores its default (for example, `fail_lines = 2500`); comparing resolved effective values stops key deletion from silently widening a tighter limit.
- **Policy loosening:** On `check --ci` (and a pre-push to the target branch), any policy loosening (raising limits, removing languages or script `gate_commands`, adding `allow_suppressions`, enabling `[lockfiles.cargo]` permissions, loosening `[tests.integrity]` or `[ci]`/`[ci.required]`, changing `protected_globs` or `[hooks] allow_orphan_refs`) fails with `goodfence-policy-loosened` until approved by an owner, whether alone or combined with code changes; local `check` prints `[OWNER REVIEW REQUIRED]` and keeps enforcing the stricter target rule. Changed canonical linter-config slices fail with `goodfence-policy-mixed` instead, also in a local `check`; with `schema = 2` an owner can approve them. Checks also enforce `[tests.integrity]` (`oracle_globs`, `junit_enabled` with `check --junit PATH`) and default-on `[ci]` gate analysis.
- **Protected path isolation:** A change that mixes paths under `protected_globs` or a rule's `except_from` with other paths fails with `goodfence-policy-mixed`.

### Task-scope leases and Cargo lockfile authority

| Mode | Structural / Layer ratchet | Cargo.lock ratchet | Task-scope lease (`--lease`) |
| --- | --- | --- | --- |
| `lease-check --lease PATH` | Not run | Not run | Staged, working-copy and untracked changes vs lease `base` (`L`) |
| `check --ci --target T` | Target policy `pT` on prospective merge `P` | `T -> P` under `pT` (plus `pP` when tightening); retired paths proven unchanged | Optional: compares `T -> P`, requires `L == T` (`base-mismatch` otherwise), empty untracked set |
| `check` (local team, target `T`, merge-base `B`) | `p_mb` (or `pT` if `B` lacks valid team policy) on worktree | Single comparison `B -> worktree` under protected `pT_tip` plus proposed `pP` | Optional: worktree vs `L` |
| `check` (genuine local-only) | Accepted local policy on worktree | `merge_base -> worktree` under accepted local policy | Optional: worktree vs `L` |
| `check` (bootstrap, `T` lacks `.goodfence/`) | Proposed policy `pP` on `P` | Enabling Cargo in bootstrap requires owner approval | Optional: worktree vs `L` |

Standalone `lease-check` runs in `rust/src/lease/cli.rs`. Monitored `Cargo.lock` paths are preflighted under `4 MiB` per-file and `16 MiB` total caps before parsing. Not approvable: warnings, `goodfence-lease-*`, settings that goodfence cannot reach. <!-- gf:limit -->

---

## 3. Algorithms and Detectors

The structural detectors rely on standard, deterministic algorithms (citations in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)):

- **Copy detection (`rust/src/graph/clones.rs`):** Exact-body buckets hash normalized production functions (`>= 4` statements, `>= 80` tokens) with 8-byte **BLAKE2** (`blake2s`) statement keys and 4-byte `cf-<8hex>` family IDs (`rust/src/graph/id.rs`). Near-clone candidates pass postings filtering and dynamic-programming statement alignment backed by a **Fenwick** tree (`min_density >= 0.40`, token similarity `>= 0.80`), then group via **Union-Find** (Galler & Fisher; Tarjan & van Leeuwen) when redundant tokens reach `>= 200`. <!-- gf:limit -->
- **Import cycles (`rust/src/graph/mod.rs`):** Non-recursive **Tarjan** strongly connected components (SCC) per package (and per Cargo target root in Rust). Any protected acyclic module entering an SCC (`len(scc) > 1`) triggers a cycle finding.
- **Line diffing and merging (`rust/src/myers.rs`):** A bounded **Myers** 1986 diff finds added lines in scripts (past an edit distance of `2,048`, the whole window counts as added) and performs in-memory three-way merges when Git is not started. <!-- gf:limit -->
- **Hashing:** **BLAKE2** (`blake2s`) produces statement keys and family IDs; **BLAKE3** produces cache keys and lease hashes; **SHA-256** produces policy digests, review pack digests, and impact hashes.

<!-- gf:related -->
Related literature such as Hunt & Szymanski, Winnowing, and Karp-Rabin is discussed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); goodfence does not implement those algorithms.
<!-- gf:related end -->

### Script front ends (`shell` and `powershell`)

Opt-in script analysis (`rust/src/shell/`, `rust/src/pwsh/`) runs entirely on in-memory bytes without touching the filesystem:

- **Iterative lexers:** Both lexers avoid recursion and enforce a nesting depth limit of `64` (plus `4,096` nested heredoc/backtick/static-eval expansion jobs in shell), emitting `goodfence-parse-limit` instead of guessing on syntax errors or binary inputs. <!-- gf:limit -->
- **Gate-bypass analysis:** Tracks `errexit`/`pipefail`/`ERR`-trap state and variable guards in shell, and `$ErrorActionPreference`, `$PSNativeCommandUseErrorActionPreference`, `-ErrorAction`, `try`/`catch`/`finally`, `trap`, and `$LASTEXITCODE` flows across function SCCs in PowerShell.
- **Suppressions, layers and size:** Tracks ShellCheck and PSScriptAnalyzer suppressions (`goodfence-suppression-grown`), `source`/`.`/`Import-Module`/`using module`/`#Requires` edges, optional function line ceilings, and script function clones.

### Directed layer boundaries and C/C++ scanner details

`[[layers.forbid]]` governs direct declarations in Python, Rust, JS/TS, C/C++, C#, shaders, shell and PowerShell (`mobile` does not support layer rules). The durable identity is `(rule, lang, source, kind, target)`.

- **C and C++ (`rust/src/resolvers/cpp/`):** Requires `[layers.cpp]`. Each `[[layers.cpp.search]]` profile resolves independently, and reached headers inherit the profile and search slot of the translation unit that reached them. The lexical scanner handles backslash-newline splices, digraphs, raw strings, and header names, treating **Unicode whitespace**, `U+FEFF`, and `U+180E` as horizontal spacing before `#` or `%:`. It visits all conditional branches while tracking **brace depth**, parenthesis depth, attribute brackets, and declaration boundaries, reporting `cpp-ambiguous-directive`, `cpp-ambiguous-header`, and `cpp-incomplete-declaration` when preprocessor branches could hide a dependency. Lookahead is bounded to `64` operand tokens within `16,384` source characters. <!-- gf:limit -->
- **Cargo (`rust/src/resolvers/cargo/`):** Layer rules follow `[patch]`, `[replace]`, `paths` and `[source]` in the manifests and `.cargo` configurations of the repository; settings outside it (home folder, environment variables, parent folders) are never read, and a file requesting them is reported as `cargo-config-outside`.
- **Shaders & Unity:** Explicit shader languages (`wgsl`, `hlsl`, `gdshader`) and Unity C# assembly ownership (`[layers.csharp] unity = true`) resolve in `rust/src/resolvers/wgsl_layers.rs`, `rust/src/resolvers/includes.rs`, and `rust/src/resolvers/unity/`. See [SHADERS.md](SHADERS.md), [UNITY.md](UNITY.md), [CPP_IMPORT.md](CPP_IMPORT.md), and [UNREAL.md](UNREAL.md).

---

## 4. Caches and Invalidation

Local checks and Stop hooks reuse an owner-private external fact cache (`GFKI01`/`GFKP01` in `rust/src/cache/mod.rs`) stored outside the repository and Git administration directories. Cache persistence is disabled in `check --ci`, when `CI` is nonempty, under `--no-cache`, or when `GOODFENCE_NO_CACHE=1`.

| Aspect | External fact cache (`GFKI01`/`GFKP01`) |
|---|---|
| Digest algorithm | BLAKE3 |
| Invalidation inputs | Engine version, extractor revision, language dialect, file role, blob content digest, and file metadata checks |
| Concurrency & integrity | Owner-private external store (`256 MiB` and `200,000` entries max), generation-checked index and pack; damaged or mismatched entries fall back to live scanning <!-- gf:limit --> |
| Path-dependent facts | Rebuilt live from cached extraction facts; unchanged warm checks open zero source files |

---

## 5. Git Execution, Hooks & Pre-Push Path

Goodfence selects a trusted absolute `git` executable outside the worktree and Git administration directories. Isolated Git calls drop inherited `GIT_*` overrides and disable hooks, fsmonitor, object replacement, lazy fetching, filters and transport.

- **Stop hook (`rust/src/stop/`):** Validates worktree attachment before reading at most `1 MiB` on stdin, shares one `20 s` deadline across discovery, checker execution and state locking, binds team policy presence/modes/bytes against `HEAD`, index and target before and after checking, and ends the correction loop immediately if the same findings recur on an unchanged tree. With edits it allows up to `3` blocks for the same findings and `6` total per turn. It enforces Termination Backstop `T2` (`R_MAX = 32` repo-level cycle re-arms in sibling `<state_dir>/hook-rearms/<repo_sha256>.json`). <!-- gf:limit -->
- **Pre-push hook (`rust/src/prepush/`):** Uses the managed binary, reads Git's pre-push ref-update lines on stdin (up to `16 MiB`, `8,192` bytes per line, `65,536` pending refs, `120 s` deadline), and evaluates **the immutable Git objects for the commits being pushed** in a private temporary object view rather than reading the working tree. Deletions (other than deleting the policy target branch) and `refs/notes/*` are skipped; shallow clones missing required commits and unlisted orphan branches exit `2`. See [HOOKS.md](HOOKS.md). <!-- gf:limit -->

---

## 6. Offline Evidence Pack (`goodfence review pack`)

`goodfence review pack` (`goodfence review --dry-run` remains as a compatibility alias) builds a deterministic, blob-sourced evidence pack (`goodfence-pack/2`, capped at `2 MiB` and `400` files) from `merge-base..HEAD`. `rust/src/review/secrets.rs` screens included text for secrets (at most `8 MiB`, no override). `goodfence allowlist-hash` prints entries for fixture exceptions. A detected secret or a missing required text body gives exit `3`. Non-text assets and submodules appear under `not shown` without a body scan and can pass with exit `0`. This includes non-program UTF-16 files without a byte order mark when an early zero byte makes them look binary and the other side is also binary or absent. See [Review](REVIEW.md) for encoding limits. <!-- gf:limit -->

The command can write the cleared pack to an owner-private `0700` `--out` directory strictly outside all Git worktree and admin roots (`rust/src/review/folder.rs`). Goodfence has zero network crates in `rust/Cargo.toml`, and `rust/src/impact/tests.rs` scans local-impact sources for forbidden network and process tokens. <!-- gf:limit -->

---

## 7. Filesystem & Subprocess Safety Invariants

| Surface | Invariant enforced |
|---|---|
| **Subprocess supervision (`rust/src/sys/proc.rs`)** | Runs child processes in isolated Unix process groups or Windows kill-on-close Job Objects bound to the shared deadline. |
| **Safe file writes (`rust/src/sys/`)** | Walks path components with `O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC` (or Windows handle/ACL verification), rejects symlinks on targets, `fsync`s temp files, and publishes atomically. |
| **Git admin & hooks (`rust/src/verbs/attach/`)** | Verifies repository ownership and layout (`Main`, `Linked`, `Separate`), locks the Git directory, and keeps linked worktree writes confined to their verified Git directory. |
| **Clean-room export verifier (`scripts/verify_export.py`)** | Runs under `python3 -I -S` with zero `goodfence` imports, `349` lines (limit `400`, guidance `360`), canonical archive re-emission, exact `export/INVENTORY.txt` match, built-in denylist, and a `32 MiB` streaming read budget. <!-- gf:limit --> |

See [THREAT_MODEL.md](THREAT_MODEL.md) for code-anchored threat models across every execution surface and the release pipeline.
