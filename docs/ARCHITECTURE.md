# Architecture & Trust Boundaries

`goodfence` separates **untrusted candidate work** (an AI coding agent's working tree or pull request) from **trusted verification authority** (protected target-tip `.goodfence/*.toml` blobs evaluated against the prospective merge tree `git merge-tree --write-tree T HEAD`).

Goodfence uses the Python 3.11+ standard library with zero runtime dependencies. New policies use the `goodfence/2` detector tag. Existing `goodfence/1` policies retain their original clone token units.

---

## Internal import ranks

[`scripts/architecture.toml`](../scripts/architecture.toml) assigns each of the 94 Python modules under `src/goodfence/` to one of 16 ranks. An explicit internal import must point to a lower rank, even inside a function or a type-checking block. For example, `cli.py` dispatches fast-path `lease-check` directly to `lease.py` and `lease_git.py` without importing `cli_full.py`, while `cli_full.py` dispatches full subcommands such as `cpp_import.py`. An importer cannot call back into the CLI.

| Rank | Responsibilities and examples |
| --- | --- |
| 00 | Package initializers, shared models, config values, source reads, cache field validation, strict Git record decoding (`git_records.py`) and syntax primitives |
| 01 | Blob facts, cache encoding, clone and cycle detection, layer/engine/Cargo lockfile config (`lockfile_config.py`) and lexers |
| 02 | Config parsing, bounded engine lookup, C++ scanning, Kotlin expressions, task leases (`lease.py`) and Cargo.lock v4 comparison (`lockfile_cargo.py`) |
| 03 | Git I/O, C-family expressions, manifests, policy layer comparison and WGSL operations |
| 04 | Agent writes, cache storage, language resolution, C# extraction, Unity ownership, lease Git collection (`lease_git.py`) and Cargo lockfile snapshots (`lockfile_snapshot.py`) |
| 05 | Baseline handling, waiver evaluation (`waivers.py`) and language frontends including structural shader extraction |
| 06 | Layer collection, engine coordination, compression streams, C++ resolution, ratchets, policy paths and CLI argument parsing |
| 07 | Language dispatch, SARIF, advisory compression and compilation database parsing |
| 08 | Policy comparison, agent diagnostics and skills, review packs and Unreal proposals |
| 09 | Policy pins, rename mapping, snapshot evaluation (`policy_eval.py`), lease/Cargo feature orchestration (`policy_changes.py`), impact and review providers |
| 10 | Policy evaluation (`policy.py`), importer sessions and the review runner |
| 11 | Repository initialization, C++ and Unity policy import |
| 12 | Agent attachment |
| 13 | Agent hooks and full CLI implementation (`cli_full.py`) |
| 14 | Thin fast-path CLI dispatch (`cli.py`) |
| 15 | The `python -m goodfence` entry point |

Run `python3 -B scripts/check_architecture.py --check` from the repository root. The checker compares the runtime tree with the manifest, checks physical line ceilings in `scripts/loc_limits.toml` and walks the Python AST for imports and cycles. Use `--graph` to inspect explicit imports and implicit package initialization separately. All initializers sit at rank 00. Python runs ancestor initializers before their children, and the only allowed initializer import is from `__future__`. The language initializer is empty. `langs/registry.py` owns language dispatch and the file and repository scan entry points.

The check also compares the output of `--generate` with the checked-in section of `.goodfence/config.toml`, both as TOML and as exact text. Each of 16 rules forbids imports into the same or a higher rank. Five more rules forbid direct imports between `agent/` and `langs/` in either direction and from `langs/` into policy, CLI or ratchet modules. These rules have no baseline allowances or waivers.

## Engine dispatch

The registry routes explicit [shader selections](SHADERS.md) and layered [C# and Unity](UNITY.md) through a shared snapshot. The engine coordinator binds Unity roles before registering sources and resolves dependencies from portable facts. Shader workspaces use physical paths, including reached dependency-only files. C# retains its separate production namespace graph. The six legacy IDs remain the entire automatic selection.

The coordinator has no dependency on the layer collector. Both receive the same lower-ranked engine context, so resolver and selector work share one budget. The collector evaluates every concrete candidate and independent uncertainty once per physical reference and applicable rule. CI can run both target and proposed policy against the same prospective tree.

## Local replay

Local checks and reports read and verify the current source before looking up a GFB1 record. Its SHA-256 key includes the checker sources, Python implementation and minor version, integer conversion limit, language, extension, dialect, extraction and decoding modes, and source length and digest. Matching LF UTF-8 views can share records across worktrees and trees. An unavailable build digest disables persistence.

Records store path-independent extraction facts. Both hits and misses flow through live path, manifest, dependency, clone, cycle, policy and waiver evaluation. Rust stores both lexical views when normalization changes the tokens. On CPython 3.14, large independent Cargo crates can replay concurrently in isolated interpreters. The parent merges results in sorted order and resolves layer dependencies against the full snapshot. The worker threads finish before the shared store descriptor closes.

Rust replay keeps compact graph requests and replays guarded layer tokens one file at a time. A failed worker batch falls back to a serial scan of all groups. C++ extraction streams each file and retains the facts needed for subsequent layer resolution.

`compression.py` compares changed files with target blobs when [compression warnings](COMPRESSION.md) are enabled. Policy evaluation supplies the effective line limits and verified rename pairs. The result is advisory. Physical line checks still run independently.

A local policy check retains verified parent descriptors during each listing walk, reads files through fresh descriptors, and independently verifies the listing and read identities before returning results. Reports and writers keep their immediate verification checkpoints.

## 1. Trust Boundary Architecture

A verification tool that reads policy configuration from the same mutable working directory an agent edits is trivially bypassed. `goodfence` divides execution into three explicit trust zones:

1. **Zone A — Untrusted Candidate Workspace (Same-UID Guardrails):** Mutable working copy where engineers and coding agents edit code and receive fast feedback from `goodfence hook stop` (20 s budget, 3 identical or 6 total correction requests, immediate host halt on infrastructure errors) and fail-closed per-worktree local SHA-256 + mode pins (`goodfence policy accept`).
2. **Zone B — Protected Target-Tip CI Authority (Hard Merge Boundary):** `goodfence check --ci --target <ref>` loads all four `.goodfence/*.toml` policy files directly from the protected target branch tip `T`, constructs the prospective merge tree `P = git merge-tree --write-tree T HEAD`, and reads source blobs straight from git object storage without checking out candidate files or invoking git filters. In pull-request CI, both the checker and the export verifier run from the protected base ref.
3. **Zone C — Clean-Room Export Verifier:** Standalone `<= 400`-line `scripts/verify_export.py` running under `python3 -I -S` with zero package or third-party imports, defaulting to `export/INVENTORY.txt`, always enforcing its built-in denylist (plus optional `--denylist`) over raw container bytes and unpacked members, parsing wheel `METADATA` headers via `email.message_from_string`, binding filenames, archive roots and release versions to wheel `METADATA` and root sdist `PKG-INFO`, verifying wheel `RECORD` SHA-256 digests and shared package and license bytes across both artifacts, and charging reads across archive layers to a single 32 MiB budget.

```mermaid
flowchart TD
    subgraph ZoneA["Zone A: Untrusted Candidate Workspace (Same-UID Guardrail)"]
        WT["Mutable Source Tree & Local .goodfence/* Edits"]
        SafeLaunch["Safe Subprocess Launcher (python -P -m, PYTHON* Scrubbed, Empty Temp CWD)"]
        StopHook["Stop Hook State Machine (Check First, Cap 3 Identical Blocks, Error Once)"]
        LocalPin["Per-Worktree SHA-256 + Mode Pin (.git/goodfence-policy-pin.json)"]
        WT --> SafeLaunch
        SafeLaunch --> StopHook
        WT --> LocalPin
    end

    subgraph ZoneB["Zone B: Protected Target-Tip CI Authority (Hard Gate)"]
        TargetTip["Protected Target Tip T (.goodfence/{config,baseline,variants,waivers}.toml)"]
        MergeTree["Prospective Merge Tree P (git merge-tree --write-tree T HEAD)"]
        AliasGate["Case-Alias & Regular-File Gate (Reject .Goodfence/ & 120000 Symlinks)"]
        PolicyV2["Policy Authority v2 Gate (Whole-Package Rename Map -M90% + Post-Default Diff)"]
        Ratchet["Polyglot Ratchets (Clones, Tarjan SCC, Suppressions, Size, Skip Lexer)"]
        TargetTip --> MergeTree
        WT --> MergeTree
        TargetTip --> AliasGate
        MergeTree --> AliasGate
        AliasGate --> PolicyV2
        PolicyV2 --> Ratchet
    end

    subgraph ZoneC["Zone C: Clean-Room Export Verifier (python3 -I -S)"]
        Artifacts["Built Wheel (.whl) & Sdist (.tar.gz)"]
        Verifier["scripts/verify_export.py (<= 400 LOC, Default Inventory, Built-in Denylist, 32 MiB Budget)"]
        Artifacts --> Verifier
    end

    Ratchet -->|"Exit 0 + Policy SHA-256 Digest"| MergeOK["Safe to Merge (Branch Protection + CODEOWNERS)"]
    Verifier -->|"0 Findings"| PublishOK["Safe to Tag & Publish"]
```

---

## 2. Policy Authority v2 State Machine

`goodfence check --ci --target <ref>` requires an explicit `--target` (refusing to trust the PR-editable `target` key in `.goodfence/config.toml`) and refuses shallow clones (`--is-shallow-repository=true`, exit `2`). On non-CI checks, if the protected target tip `T` declares `mode = "team"`, worktree edits flipping `mode = "local"` are ignored and evaluated under team Policy Authority.

```mermaid
flowchart TD
    Start["Inputs: Target Tip T & Prospective Merge Tree P"]
    AliasCheck{"Any .goodfence case alias or non-regular policy file?"}
    FailAlias["HARD FAIL: goodfence-policy-alias"]
    HasTarget{"Does T contain .goodfence/ policy?"}

    BootCheck{"Bootstrap check(P, pP) clean & matches fresh init (0 waivers/variants)?"}
    BootPass["PASS + [BOOTSTRAP] Owner Review Notice"]
    BootFail["HARD FAIL: goodfence-bootstrap-inconsistent"]

    RenameMap["Compute git diff -M90% T..P, Remap pT -> pT_eff, Diff Post-Default Values"]
    IsLoosened{"Any policy loosening in pT_eff -> pP?"}
    HasCode{"Any non-.goodfence/ files changed?"}

    FailMixed["HARD FAIL: goodfence-policy-mixed (Loosening requires standalone policy PR)"]
    PolicyOnly["Run check(P, pP): PASS + [OWNER REVIEW REQUIRED] Notice"]
    DualCheck["Non-Loosening: check(P, pT_eff) excl. policy-state (if code changed) + check(P, pP)"]
    Done["Emit Sorted Findings, Policy Digest & Exit Code"]

    Start --> AliasCheck
    AliasCheck -->|"Yes"| FailAlias
    AliasCheck -->|"No"| HasTarget
    HasTarget -->|"No (First Onboarding)"| BootCheck
    BootCheck -->|"Yes"| BootPass
    BootCheck -->|"No"| BootFail
    HasTarget -->|"Yes"| RenameMap
    RenameMap --> IsLoosened
    IsLoosened -->|"Yes"| HasCode
    HasCode -->|"Yes"| FailMixed
    HasCode -->|"No (Policy-Only PR)"| PolicyOnly
    IsLoosened -->|"No (Code / Tightening / Rename)"| DualCheck
    DualCheck --> Done
    PolicyOnly --> Done
    BootPass --> Done
    BootFail --> Done
    FailMixed --> Done
    FailAlias --> Done
```

### Key Policy Authority Invariants

- **Effective post-default comparison:** Deleting a limit key from `.goodfence/config.toml` or `.goodfence/baseline.toml` restores its default (e.g., `fail_lines = 2500`); comparing resolved effective values ensures key deletion can never silently widen a tighter limit (e.g., `800 -> 2500`).
- **Mutation-resistant waivers, variants, and clone families:** Editing `rule`, `symbol`, or extending `expires` on an existing waiver ID, mutating/duplicating a `[[variant]]` row, or changing `[[clone_family]]` member sets (additions, swaps, duplicates, or partial subsets) is classified as loosening. Retiring/deleting a waiver, variant, or full clone family is tightening.
- **No expiry repair deadlock:** In the non-loosening dual-check path, `check(P, pT_eff)` excludes policy-state findings (`goodfence-waiver-expired`, `goodfence-variant-stale`) while `check(P, pP)` enforces them in full. Consequently, an unrelated PR fails when a waiver on `main` expires, whereas a repair PR that fixes the code and deletes the expired waiver passes cleanly, and a policy-only PR extending expiry passes with an owner-review notice.
- **Whole-package rename preservation (`-M90%`):** Package-level suppression ceilings and cycle allowances transfer from `old_pkg` to `new_pkg` **only** when every file belonging to `old_pkg` in `T` moved unambiguously into `new_pkg` in `P` with zero files remaining in `old_pkg`. Moving a single helper file (`alpha/display.py -> beta/display.py`) never transfers `alpha`'s allowances.
- **Protected path isolation.** The optional `protected_globs` patterns partition changed non-policy paths. A change touching both groups fails with `goodfence-policy-mixed`. A change touching only protected paths emits owner-review notices. Both rename endpoints count, and changing the patterns requires a policy-only PR. A canonical policy file edit with no semantic tightening or loosening emits `[POLICY EDITED]`.

This repository protects `scripts/verify_export.py`, `export/INVENTORY.txt` and `.github/workflows/*.yml`. For changes to archive membership, independently rebuild the proposed source and review the exact normalized inventory delta. Coordinate the inventory-only change first and the matching source change immediately afterward. Freeze unrelated merges and publication between them. The protected PR comparison uses the base inventory, while the live export test and push job use the checkout inventory. The intermediate inventory therefore fails against the old archives. If the host requires every revision to pass, maintainers must resolve the landing process before merging the pair.

| Module | Responsibility |
| --- | --- |
| `policy.py` | Orchestrates worktree and CI evaluation, local pins, and protected path isolation. |
| `policy_eval.py` | Evaluates snapshots against loaded policies and builds mixed-policy findings. |
| `policy_changes.py` | Plans and evaluates Cargo lockfile checks, retirement proofs, and integrated lease sessions. |
| `policy_diff.py` | Loads policy bundles, compares effective values (including dormant Cargo settings), and reports policy transitions. |
| `policy_rename.py` | Remaps policy members and package allowances across recognized renames. |
| `waivers.py` | Loads dated waivers and enforces the non-waivable rule registry (including all 13 lease and Cargo rules). |

### Task-scope leases and Cargo lockfile authority (v0.11.0)

**Comparison matrix.** Every v0.11.0 mode binds each active check to an explicit baseline and candidate tree:

| Mode | Structural / Layer ratchet | Cargo.lock ratchet | Task-scope lease (`--lease`) |
| --- | --- | --- | --- |
| `lease-check --lease PATH` | Not run | Not run | Staged, working-copy and untracked changes vs lease `base` (`L`) |
| `check --ci --target T` | Target policy `pT` on prospective merge `P = merge-tree(T, HEAD)` | `T -> P` under `pT` (plus `pP` when tightening); retired paths proven unchanged in `T..P` | Optional: compares `T -> P` (prospective merge), requires `L == T` (`base-mismatch` otherwise), and passes an empty untracked set |
| `check` (local team, target `T`, merge-base `B`) | `p_mb` (or `pT` when `B` lacks valid team policy) on worktree | Single comparison `B -> worktree` under protected target tip `pT_tip` plus proposed policy `pP` (diffed against `p_mb` for loosening) | Optional: worktree vs `L` (independent of `B` and `T`) |
| `check` (genuine local-only) | Pinned local policy on worktree | `merge_base -> worktree` under pinned local policy (drifted pin falls back to `p_mb` or `pT` as protected policy and emits pin findings) | Optional: worktree vs `L` |
| `check` (bootstrap, `T` lacks `.goodfence/`) | Proposed policy `pP` on `P` | Proposed Cargo config diffed as loosening; enabling Cargo in bootstrap requires owner review | Optional: worktree vs `L` |
| `check` (non-Git directory) | Local worktree scan | Fatal exit `2` if Cargo monitoring is enabled | `goodfence-lease-invalid` finding if `--lease` is passed |

**Policy Authority v2 Cargo semantics.** `[lockfiles.cargo]` stays disabled by default and keeps the four-file policy digest, baseline schema, and detector tags unchanged. Activating monitoring, adding/removing paths, or widening any of the five independent permissions (`allow_new_packages`, `allow_version_change`, `allow_source_change`, `allow_checksum_change`, `allow_dep_edge_add`) classifies as policy loosening—even while dormant (`enabled = false`)—and fails `goodfence-policy-mixed` if combined with non-policy changes. On stale team branches where `pT_tip` on `T` differs from `p_mb` at `B`, local evaluation runs a single comparison `B -> worktree` with `cargo_protected = pT_tip` (conjoined with proposed `pP` when valid) while diffing proposed policy changes against `p_mb` (`cargo_diff_before`), requiring target anchoring even when a stale branch drops monitoring. Removing or retiring monitored paths requires `prove_retired_unchanged` across `T..P` (CI) or verified absence/regular/symlink worktree checkpoints (local). Monitored Cargo paths are excluded from generic diff/head-source readers (`exclude_paths`) and preflighted directly under byte limits (4 MiB per file, 16 MiB total), while captured changed candidate bytes still feed `goodfence-bare-cr`. Cargo-only config edits preserve single-scan structural reuse (`unlayered_scan_matches`).

**Fast-path dependency isolation (`lease-check`).** `cli.py` (rank 14) handles `lease-check` before importing `cli_full.py` (rank 13). Its runtime closure consists solely of `goodfence` (`__init__.py`), `cli.py`, `lease_git.py`, `lease.py`, `config_values.py`, `source_io.py`, `git_records.py`, `terminal.py` (text formatting only, omitted in `--json` mode), and Python stdlib modules. It never imports `cli_full`, `cli_parser`, `policy`, `langs`, `ratchet`, `sarif`, `git_io`, `config`, `review`, or `agent`.

---

## 3. Polyglot Governance Pipeline

All language frontends operate strictly on Python standard-library primitives (`ast`, `tokenize`, `tomllib`, `hashlib.blake2s`, and purpose-built comment/string/regex-aware lexers):

```mermaid
flowchart LR
    subgraph Ingest["Source & Tree Ingestion"]
        Walk["Dot-Dir-Aware Walker / Batched git ls-tree + cat-file --batch"]
        Diff["git -c core.quotePath=false diff --text --unified=0 + Head Blobs"]
    end

    subgraph Frontends["Standard-library frontends"]
        Py["Python (ast + tokenize Alpha-Norm, TYPE_CHECKING-Aware)"]
        Rs["Rust (Nested-Comment Lexer, #[cfg(test)] Excluded, Per-Cargo-Root)"]
        JS["JS / TypeScript (Regex-Literal & Token-Based Imports, import type-Aware)"]
        CFam["C/C++, C#, Swift, Kotlin and shaders (brace lexers)"]
    end

    subgraph Detectors["Structural Detectors"]
        Clones["Two-Phase Clone Engine (Exact Blake2s Buckets + Seeded DP Alignment)"]
        Cycles["Tarjan SCC Cycle Engine (Acyclic Set + in_cycle Cap + Unresolved Edges)"]
        Supps["Comment-Aware Suppression Ratchet & File-Size Backstops (1200 / 2500)"]
        Skips["7-Language Structural Skip Lexer (Full Head Blob, Strict reproducer: Args)"]
    end

    subgraph Output["Verdict & Receipts"]
        Eval["Policy Comparator & Dated Waiver Filter"]
        Emit["CLI Table / --json / --format sarif (SARIF 2.1.0 + Stable Fingerprints)"]
    end

    Walk --> Py
    Walk --> Rs
    Walk --> JS
    Walk --> CFam
    Py --> Clones
    Rs --> Clones
    JS --> Clones
    CFam --> Clones
    Py --> Cycles
    Rs --> Cycles
    JS --> Cycles
    CFam --> Cycles
    Py --> Supps
    Rs --> Supps
    JS --> Supps
    CFam --> Supps
    Diff --> Skips
    Clones --> Eval
    Cycles --> Eval
    Supps --> Eval
    Skips --> Eval
    Eval --> Emit
```

### Core Algorithmic Mechanics

- **Two-Phase Clone Clustering (`clones.py`):** First, every production function (`>= 4` normalized statements, `>= 80` tokens) is hashed with 16-byte `blake2s` into exact-body buckets so even 17+ copy-pasted functions collapse into one family before near-clone seed filtering. Second, bucket representatives run postings filtering (`2 <= freq <= 16`) and dynamic-programming statement alignment (`min_density >= 0.40`, token similarity `>= 0.80`), grouped via Union-Find into deterministic `cf-<8hex>` families when redundant tokens reach `>= 200`.
- **Per-Module Acyclic & `in_cycle` Ratchet (`cycles.py`):** Records both the exact sorted `acyclic` module set and `in_cycle` count per package (and per Cargo target root in Rust: `lib.rs`, `main.rs`, `bin/*`). Any protected acyclic module entering a Tarjan SCC (`len(scc) > 1`) OR any new cyclic module pushing `len(summary.cyclic)` above the baseline `in_cycle` cap (including brand-new modules in a gated package with `in_cycle = 0`) triggers `goodfence-cycle-new` (`HARD FAIL` for gated languages, `WARN` report otherwise).
- **Monotonic Tightening (`baseline.py`):** `goodfence accept` runs under `flock` (`safe_rmw_repo_file`), verifies existing local pins before modifying `.goodfence/baseline.toml`, takes `min(old_cap, current)` for suppression and cycle counts, unions newly acyclic modules into `acyclic`, shrinks or retires reduced clone families, and updates only the `baseline.toml` entry in local pins.
- **Detector units.** `goodfence/1` counts Python AST events and `goodfence/2` counts Python source lexemes. Each policy is evaluated in its baseline's unit. Tagged variants must use that same unit, and legacy untagged rows use `goodfence/1`. Plain `goodfence migrate` canonicalizes the baseline under `flock` and preserves its tag. `goodfence migrate --detector goodfence/2` re-measures the baseline and variants, which CI verifies under the non-waivable `goodfence-detector-migration` rule in a policy-only PR. Unknown detector tags fail validation.
- **Deterministic SARIF 2.1.0 Emission (`sarif.py`):** `goodfence check --format sarif --output PATH` emits timestamp-free SARIF 2.1.0 with percent-encoded `%SRCROOT%` URIs, sorted rules, stable producer-supplied `Finding.anchor` values hashed into `partialFingerprints["goodfence/v1"]`, clean emitter-side merging of identical `(rule, anchor)` pairs, and valid `executionSuccessful: false` logs with `toolExecutionNotifications` on fatal `rc=2` errors.

---

### Directed Layer Boundaries

`[[layers.forbid]]` governs direct declarations in Rust, Python, and JavaScript/TypeScript. Each rule selects physical importers with `from` and destinations with either path selectors in `to` or exact names in `to_external`. Resolution uses the paths, source, and metadata in the measured snapshot. The importer set respects configured exclusions. The destination listing includes excluded paths, so an alias into a vendored directory can still resolve to an owner. Reports distinguish matched selectors from owners that resolution actually encountered.

C and C++ rules use `cpp` and require `[layers.cpp]`. Flat lookup considers all hits in `include_roots` plus the importing directory for quoted headers. It follows generated, extensionless and excluded headers too. External header selectors support a final `/**`, while debt and waivers name exact headers.

Each matching `[[layers.cpp.search]]` profile resolves independently. Quotes try the importing directory and quote roots before include and system roots. Angle includes start at the include roots. The first hit wins and the reached header inherits its profile and search position. With a known position, `#include_next` resumes at the following slot. The resolver finishes profile traversal before seeding unmatched files for flat lookup. A physical site can have several forbidden owners. Uncertainty in another context cannot erase any of them.

Only [`cpp-import`](CPP_IMPORT.md) reads external compilation databases. `compdb.py` parses a bounded set of commands as data and maps their ordered search paths into the repository snapshot. `ue.py` uses [Unreal module inventories](UNREAL.md) and optional database evidence to propose boundaries and check drift. `cpp_import.py` coordinates proposals, read-only verification and explicit interactive writes. Normal policy checks consume the committed tables without running build tools.

The scanner handles splices, digraphs, raw strings and header names before resolving ownership. It treats Unicode whitespace, U+FEFF and U+180E as horizontal spacing before `#` or `%:`. Only normalized physical line breaks can end a directive. U+2028 and U+2029 preserve the logical line.

Compilers can disagree on whether the text following `#warning`, `#error` or `#pragma mark` opens a comment or raw string. If either token spans a logical newline there, the scanner reports `cpp-ambiguous-directive`. This prevents the token from hiding a dependency on a later line. A spliced physical newline alone does not trigger the error.

The scanner visits all conditional branches. Each sibling arm starts with the group's entry state, including brace, parenthesis and attribute bracket depths, the preceding token, the declaration boundary and any pending `export`. At `#endif` the scanner restores the pending `export`, takes the lowest exit depth for each delimiter and keeps a boundary if any exit has one. Without an `#else`, the entry state also counts as a possible exit. The group sets `open_exit` if any arm ends with a token outside `_NON_MODULE` other than `export`. A boundary or an open exit clears the preceding token. Otherwise the scanner restores the entry token. This lets a macro call ending in `)` expose an import even when the group began after `static` or a comma.

For C++20 `import` and `module`, a top-level boundary starts a tentative declaration. The scanner tracks nested delimiters so semicolons in attribute expressions do not end it. It discards ordinary identifier uses such as `import = 1;` and `module f();`. A second header or declaration keyword outside nested delimiters invalidates the first literal.

The scanner records the conditional depth at the declaration keyword. It reports `cpp-incomplete-declaration` at that keyword if an unfinished declaration crosses into a sibling arm or leaves the group where it started. A deeper arm cannot cancel the declaration. It can supply the operand followed by an outer semicolon, or supply the semicolon for an operand already started at the keyword's depth. A semicolon in a deeper arm with no operand is ignored. The scanner fails closed if a deeper arm supplies the entire operand and terminator, if a sibling follows a conditional terminator, or if more operand tokens follow a conditional operand at the keyword's depth. These checks prevent an inactive header from taking the place of a later dependency.

Elsewhere the preceding token and bounded lookahead help recover declarations after macros that obscure a boundary. Recognized forms include quoted and angle header units, dotted names and partitions, computed imports and exported module names such as `export module MOD(1);`, and attributes written with `[[` or `<:<:`. A declaration may have multiple trailing macro identifiers. A suffix may take arguments or supply a semicolon before a same-line keyword. An angle operand followed directly by `(` in lookahead can be a template call such as `import<1>(2);`.

Lookahead skips directive lines, whitespace and comments. A quote starting an import operand is decisive. The budget is 64 operand tokens within 16,384 source characters. Exhaustion at brace depth zero or after an operand has begun reports `cpp-incomplete-declaration`. Inside braces, exhaustion before recognizing an operand leaves ordinary assignments and comparisons alone.

Existence probes in `#if` and `#elif` use header-name parsing. Macro replacement lists use ordinary tokenization. In a branch the compiler could skip, the two interpretations of a header name can disagree. The scanner reports `cpp-ambiguous-header` for comment openers or quotes inside angle brackets and for an odd run of backslashes before a closing double quote. This also applies to probes in nested `#if` directives and in `#elif`. Top-level includes and probes in an outermost `#if` retain literal header spelling.

Named modules and computed dependencies remain unresolved. Recognition is lexical. Ordinary declarations using types named `import` or `module` can resemble dependencies, and macros can obscure a keyword or change the meaning of an unchanged operand. A macro that supplies a semicolon can extend the recorded operand to the next visible terminator. Protect relevant build settings and macro definitions separately.

The zero-dependency Python lexer for JavaScript and TypeScript uses token context to distinguish division from regex literals. It can misclassify a slash after a brace or a semicolon-free statement or type declaration (such as `type T = { a: 1 }` or `import z from "z"` followed on the next line by a regex literal) where the distinction requires a full grammar. Such a misclassification can hide or expose apparent dependency tokens on that line or subsequent lines.

Rust package edges belong to the consuming `Cargo.toml` dependency row, including inherited workspace dependencies, aliases, optional declarations, and target-specific tables. A package-directed selector that fails to cover a required manifest causes a fatal `cargo-selector-granularity` error (exit 2). Cargo's underscore dependency tables and `[project]` package metadata are supported. `dev = false` excludes dev-dependency rows while retaining build dependencies. Same-package module references and literal source inclusions use physical file paths. Qualified `std` and `core` inclusions, including their prelude forms, record physical inclusions at the `include` token. A crate declaring `wgpu` is visible at its manifest before any call site exists. Keep a separate `cargo tree` gate for transitive package dependencies.

The durable identity is `(rule, lang, source, kind, target)`, with one `[[layer_edge]]` row or exact dated waiver per edge. Repeated imports share the key. Findings use the earliest physical site and reports retain every distinct site. An uncertain owner can produce exact unresolved debt. An unsafe, unreadable, or unparseable required input produces a non-waivable integrity finding and blocks debt export. Replacing an old edge with a different destination produces both stale debt and a new finding.

CI loads protected policy from target `T` and measures layer inputs in prospective merge tree `P`. Policy-only adoption attests new debt with the measured edge set on `P`. A non-loosening code change can evaluate both policies on `P`. Layer processing performs zero source or manifest scans on `T`. An unambiguous regular-file `-M90%` rename transports both concrete endpoints for comparison. The PR persists the rekey with `goodfence accept --target REF`, or explicitly edits the waiver symbol. Subsequent PRs use the persisted key.

Every `except_from` selector joins the effective protected path set. Moving a file from ordinary code into a protected exception crosses both partitions. Policy Authority also checks the proposed partition when a PR first introduces an exception. Protected-only changes emit an owner-review notice for the repository’s review system.

### Git execution and local publication

Goodfence selects an executable from trusted absolute PATH entries outside the worktree and admin directories, then checks standard install directories. Isolated calls disable inherited Git overrides, hooks, fsmonitor, object replacement, lazy fetching and transport. Read-only lookups of protected `safe.directory` rules, ignore configuration and the effective hooks directory use the real system and user configuration. Only the exact matching worktree path is forwarded as a trust override.

Worktree discovery stays on the probe filesystem and verifies the containing `.git` against Git's toplevel. Git paths retain byte identity. Git tree reads preflight blob sizes and frame bounded reads, while dirty diffs and merge-tree neutralize configured filters and merge drivers. CI verifies the prospective merge without checking out candidate files.

Attachment validates linked worktree pointers, retains directory descriptors through publication and publishes the marker after pin and hook work. Stop checks attachment before reading at most 1 MiB on stdin. It shares a deadline across discovery, the checker and state locking. Pre-push uses a persistent absolute interpreter and checks the current worktree. Both cap captured checker output. Text findings and SARIF messages escape control characters while machine identities remain stable.

## 4. Blind Review Pipeline (`goodfence review`)

`goodfence review` builds a deterministic, blob-sourced Evidence Pack (`goodfence-pack/2`) directly from git objects (`base = merge-base(head, target)`), clears every byte through `secrets/4`, and dispatches independent providers concurrently in separate working directories before validating `goodfence-review/1` contracts and publishing `review-receipt.json` (`goodfence-review-receipt/2`):

```mermaid
flowchart LR
    GitObjs["Git Blobs (merge-base..HEAD, cat-file --batch-check Preflight)"]
    Pack["Evidence Pack v2 (2 MiB / 400 Files, Literal Patch, grep -a Context)"]
    Secrets["Whole-Buffer secrets/4 Choke Point (<= 8 MiB, Opaque Cleared, No Override)"]
    DryRun["Offline --dry-run (Deterministic SHA-256 Digest, Zero Network)"]

    subgraph BlindDispatch["Concurrent Blind Dispatch (Host / CI, Single Monotonic Deadline + SIGKILL)"]
        Claude["claude --restricted (Private 0700 Pack Copy, isolation: client)"]
        Codex["codex exec -s read-only (Private 0700 Pack Copy, isolation: none)"]
        Gemini["gemini --approval-mode=plan (Private 0700 Pack Copy, isolation: none)"]
        Custom["custom argv (0600 Config Only, shell=False, isolation: none)"]
        HttpChild["python -P -m goodfence.review.http_child (Pure http.client, Nonce-Framed, Peer IP Check)"]
    end

    Verify["Post-Completion Clear + Env-Canary Check + goodfence-review/1 Contract Verification"]
    Publish["Atomic O_NOFOLLOW|O_EXCL Publish Outside Repo/Gitdirs (goodfence-review-receipt/2 + .report.txt)"]

    GitObjs --> Pack
    Pack --> Secrets
    Secrets -->|"--dry-run"| DryRun
    Secrets -->|"--with"| Claude
    Secrets -->|"--with"| Codex
    Secrets -->|"--with"| Gemini
    Secrets -->|"--with"| Custom
    Secrets -->|"--with"| HttpChild
    Claude --> Verify
    Codex --> Verify
    Gemini --> Verify
    Custom --> Verify
    HttpChild --> Verify
    Verify --> Publish
```

- Changed policy files are review evidence. Unchanged context is opt-in via `--include-context`. Pack budgets include the serialized manifest, and contents that cannot fit cause a review refusal.
- Live provider authorization uses `/etc/goodfence/review-policy.toml`. Review records the effective isolation controls and applies outbound secret scanning and report environment-leak checks. Fixture allowlist identities use rule-qualified hashes generated locally from stdin.
- **Host vs. sandbox operation:** Run `goodfence review --dry-run` inside `--unshare-net` agent sandboxes to verify pack sealing, secret scanning, and budget completeness (`omitted[]`). Run live `--with` reviews on the host or CI where credentials and `~/.config/goodfence/providers.toml` (`0600`) are controlled by the operator.
- Claude records client isolation. Codex, Gemini and custom CLI adapters record no client isolation. Each current CLI runs with the caller's OS authority and reports `os_sandbox: false`. An admin policy must authorize the selected CLI and unsandboxed execution when that policy is present. Custom providers read argv from private user configuration, expand only the supported placeholders and run with `shell=False`. HTTP providers use verified TLS and the receipt records their authorized origin.
- **Zero-trust publication:** Output directories (`--out` or `~/.local/state/goodfence/reviews/<digest16>/`) must resolve strictly outside all repository worktree toplevels (`git worktree list --porcelain -z`) and git admin paths (`--show-toplevel`, `--absolute-git-dir`, `--git-common-dir`). After providers finish, the runner publishes validated `*.report.txt` files and the receipt at mode `0600`, with the receipt as the final publication marker. A provider failure can still yield validated sibling reports and exit `3`.
- **Advisory semantic chapter ordering:** Before dispatch, `review/contract.py` ranks manifest entries deterministically into five chapters (`trust-boundary`, `core`, `tests`, `peripheral`, `context`) and prepends an advisory chapter order listing only host-minted `E####` entry IDs (never attacker-controlled paths). `review/runner.py` stably sorts parsed findings in `review-receipt.json` by `(chapter, severity, entry, side, start, end, title, body)` while preserving verbatim provider `*.report.txt` bytes and keeping `goodfence-review/1`, `goodfence-pack/2`, and `goodfence-review-receipt/2` unchanged. See [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) for code-anchored threat models across all five execution surfaces.

---

## 5. Filesystem, Git Admin & Subprocess Safety Invariants

| Surface | Invariant Enforced |
|---|---|
| **Subprocess execution (`agent/launch.py`)** | Spawns `[sys.executable, "-P", "-m", "goodfence", ...]` inside an empty temporary cwd with all `PYTHON*` environment variables stripped (preserving only `PYTHONDONTWRITEBYTECODE`) and zero `sys.path` edits. Callers inside hostile-`PYTHONPATH` environments should invoke `<abs-python> -I -m goodfence hook stop`. |
| **Repository & `.goodfence/` writes (`agent/safeio.py`)** | Traverses every directory component via `O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC`, rejects symlinks on the target entry, writes complete buffers to temp files with `os.fsync`, and publishes atomically via `os.replace` (or exclusive `os.link` for git hooks, never partial direct writes). |
| **Git admin & hooks (`agent/safeio.py`, `agent/attach.py`)** | Writes hooks and primary `info/exclude` **only** when `toplevel/.git` is a real directory owned by `getuid()`. A linked-worktree `.git` gitfile is trusted only when `<git-dir>/gitdir` points back to `toplevel/.git`, keeping all writes strictly inside that worktree's own `git_dir` (never mutating shared hooks or shared `common_dir/info/exclude`). |
| **Home client configs (`agent/safeio.py`, `agent/skills.py`)** | Follows symlinks under `~/.claude`, `~/.codex`, `~/.gemini`, and `~/.config/goodfence` when the link and target are owned by root or the effective UID. The installer preserves unrelated skill links. Updates use held directory descriptors and preserve the file mode under an exclusive lock. |
| **Stop hook loop safety (`agent/hook.py`)** | Resolves `git rev-parse --show-toplevel`, checks attachment via tracked `HEAD`/target baselines independently of admin-path validation (so submodules and `--separate-git-dir` checkouts still enforce), validates checker JSON even on `rc=0`, treats `rc=1` with empty findings as an error, caps each turn at three identical or six total finding blocks, and persists one infrastructure block per turn when state is available. |
| **Clean-room export verification (`scripts/verify_export.py`)** | Runs under `python3 -I -S` with zero `goodfence` imports, defaults `--inventory` to `export/INVENTORY.txt`, exits `2` on no artifacts, always runs its built-in denylist (+ optional `--denylist`), checks exact inventory membership, one sdist root and matching wheel and sdist release identities, validates regular ZIP/TAR modes, parses `METADATA` headers with `email.message_from_string`, decodes text strictly, and enforces a single 32 MiB streaming byte budget. |
