# Architecture & Trust Boundaries

`goodfence` separates **untrusted candidate work** (an AI coding agent's working tree or pull request) from **trusted verification authority** (protected target-tip `.goodfence/*.toml` blobs evaluated against the prospective merge tree `git merge-tree --write-tree T HEAD`).

Everything in `goodfence` `v0.4.0` runs on the **Python 3.11+ standard library with zero runtime dependencies**. Detector tag remains `goodfence/1` (Detector `/2` is scheduled for `v0.5.0`).

---

## 1. Trust Boundary Architecture

A verification tool that reads policy configuration from the same mutable working directory an agent edits is trivially bypassed. `goodfence` divides execution into three explicit trust zones:

1. **Zone A — Untrusted Candidate Workspace (Same-UID Guardrails):** Mutable working copy where engineers and coding agents edit code and receive fast feedback from `goodfence hook stop` (20 s budget, 3-identical-block loop cap, 1-shot error block independent of `stop_hook_active`) and fail-closed per-worktree local SHA-256 + mode pins (`goodfence policy accept`).
2. **Zone B — Protected Target-Tip CI Authority (Hard Merge Boundary):** `goodfence check --ci --target <ref>` loads all four `.goodfence/*.toml` policy files directly from the protected target branch tip `T`, constructs the prospective merge tree `P = git merge-tree --write-tree T HEAD`, and reads source blobs straight from git object storage without checking out candidate files or invoking git filters. In pull-request CI, both the checker and the export verifier run from the protected base ref.
3. **Zone C — Clean-Room Export Verifier:** Standalone `<= 300`-line `scripts/verify_export.py` running under `python3 -I -S` with zero package or third-party imports, defaulting to `export/INVENTORY.txt`, always enforcing its built-in denylist (plus optional `--denylist`) over raw container bytes and unpacked members, parsing wheel `METADATA` headers via `email.message_from_string`, validating a single sdist root and wheel `.dist-info` version binding, and enforcing a single 32 MiB streaming budget.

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
        Ratchet["7-Language Polyglot Ratchets (Clones, Tarjan SCC, Suppressions, Size, Skip Lexer)"]
        TargetTip --> MergeTree
        WT --> MergeTree
        TargetTip --> AliasGate
        MergeTree --> AliasGate
        AliasGate --> PolicyV2
        PolicyV2 --> Ratchet
    end

    subgraph ZoneC["Zone C: Clean-Room Export Verifier (python3 -I -S)"]
        Artifacts["Built Wheel (.whl) & Sdist (.tar.gz)"]
        Verifier["scripts/verify_export.py (<= 300 LOC, Default Inventory, Built-in Denylist, 32 MiB Budget)"]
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

---

## 3. Polyglot Governance Pipeline

All seven language frontends operate strictly on Python standard-library primitives (`ast`, `tokenize`, `tomllib`, `hashlib.blake2s`, and purpose-built comment/string/regex-aware lexers):

```mermaid
flowchart LR
    subgraph Ingest["Source & Tree Ingestion"]
        Walk["Dot-Dir-Aware Walker / Batched git ls-tree + cat-file --batch"]
        Diff["git -c core.quotePath=false diff --text --unified=0 + Head Blobs"]
    end

    subgraph Frontends["Seven Stdlib Frontends"]
        Py["Python (ast + tokenize Alpha-Norm, TYPE_CHECKING-Aware)"]
        Rs["Rust (Nested-Comment Lexer, #[cfg(test)] Excluded, Per-Cargo-Root)"]
        JS["JS / TypeScript (Regex-Literal & Token-Based Imports, import type-Aware)"]
        CFam["C/C++, C#, Swift, Kotlin (Raw/Verbatim/Extended-String Brace Lexers)"]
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
- **Strict Detector Tag Validation:** `goodfence/1` remains the canonical detector tag in `v0.4.0`. Unknown detector tags (such as `goodfence/9`) fail closed immediately in both `check` and `migrate`; `goodfence migrate` validates and canonicalizes `.goodfence/baseline.toml` in place under `flock`.
- **Deterministic SARIF 2.1.0 Emission (`sarif.py`):** `goodfence check --format sarif --output PATH` emits timestamp-free SARIF 2.1.0 with percent-encoded `%SRCROOT%` URIs, sorted rules, stable producer-supplied `Finding.anchor` values hashed into `partialFingerprints["goodfence/v1"]`, clean emitter-side merging of identical `(rule, anchor)` pairs, and valid `executionSuccessful: false` logs with `toolExecutionNotifications` on fatal `rc=2` errors.

---

## 4. Blind Review Pipeline (`goodfence review`)

`goodfence review` builds a deterministic, blob-sourced Evidence Pack (`goodfence-pack/2`) directly from git objects (`base = merge-base(head, target)`), clears every byte through `secrets/2`, and dispatches independent providers concurrently in blind isolation before validating `goodfence-review/1` contracts and publishing `review-receipt.json` (`goodfence-review-receipt/1`):

```mermaid
flowchart LR
    GitObjs["Git Blobs (merge-base..HEAD, cat-file --batch-check Preflight)"]
    Pack["Evidence Pack v2 (2 MiB / 400 Files, Literal Patch, grep -a Context)"]
    Secrets["Whole-Buffer secrets/2 Choke Point (<= 8 MiB, Opaque Cleared, No Override)"]
    DryRun["Offline --dry-run (Deterministic SHA-256 Digest, Zero Network)"]

    subgraph BlindDispatch["Concurrent Blind Dispatch (Host / CI, Single Monotonic Deadline + SIGKILL)"]
        Claude["claude --restricted (Private 0700 Pack Copy, isolation: client)"]
        Codex["codex exec -s read-only (Private 0700 Pack Copy, isolation: none)"]
        Gemini["gemini --approval-mode=plan (Private 0700 Pack Copy, isolation: none)"]
        Custom["custom argv (0600 Config Only, shell=False, isolation: none)"]
        HttpChild["python -P -m goodfence.review.http_child (Pure http.client, Nonce-Framed, Peer IP Check)"]
    end

    Verify["Post-Completion Clear + Env-Canary Check + goodfence-review/1 Contract Verification"]
    Publish["Atomic O_NOFOLLOW|O_EXCL Publish Outside Repo/Gitdirs (review-receipt/1 + .report.md)"]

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

- **Host vs. sandbox operation:** Run `goodfence review --dry-run` inside `--unshare-net` agent sandboxes to verify pack sealing, secret scanning, and budget completeness (`omitted[]`). Run live `--with` reviews on the host or CI where credentials and `~/.config/goodfence/providers.toml` (`0600`) are controlled by the operator.
- **CLI adapter boundaries:** `claude` runs with `isolation = "client"`; `codex`, `gemini` (`--approval-mode=plan --output-format text -p ""`, setting `GEMINI_CLI_TRUST_WORKSPACE=true` so Gemini CLI trusts the freshly materialized `0700` pack directory containing only `MANIFEST.json`, `patch`, and `b/*`), and `custom` all record `isolation = "none"`. `custom` reads `argv` strictly from `0600`/`0400` `~/.config/goodfence/providers.toml` (never `.goodfence/`), executes with `shell=False` and process-group `SIGKILL` reaping, forbids placeholders in `argv[0]`, rejects NUL bytes and unknown or unmatched `{...}` tokens, expands only `{model}`, `{pack_dir}`, and `{out_file}` via single-pass regex substitution (never `str.format`), and reads `{out_file}` back via `O_NOFOLLOW | O_NONBLOCK` regular-file capped I/O (or captures capped stdout when `{out_file}` is omitted).
- **Zero-trust publication:** Output directories (`--out` or `~/.local/state/goodfence/reviews/<digest16>/`) must resolve strictly outside all repository worktree toplevels (`git worktree list --porcelain -z`) and git admin paths (`--show-toplevel`, `--absolute-git-dir`, `--git-common-dir`). Verified reports for `ok` providers (passing `secrets.clear()`, `check_no_env_leak()`, and `verify_report()`) and `review-receipt.json` are written once all providers finish; if any sibling provider fails, the command still writes verified `ok` reports and the receipt (omitting failed reports) and exits `3`.

---

## 5. Filesystem, Git Admin & Subprocess Safety Invariants

| Surface | Invariant Enforced |
|---|---|
| **Subprocess execution (`agent/launch.py`)** | Spawns `[sys.executable, "-P", "-m", "goodfence", ...]` inside an empty temporary cwd with all `PYTHON*` environment variables stripped (preserving only `PYTHONDONTWRITEBYTECODE`) and zero `sys.path` edits. Callers inside hostile-`PYTHONPATH` environments should invoke `<abs-python> -I -m goodfence hook stop`. |
| **Repository & `.goodfence/` writes (`agent/safeio.py`)** | Traverses every directory component via `O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC`, rejects symlinks on the target entry, writes complete buffers to temp files with `os.fsync`, and publishes atomically via `os.replace` (or exclusive `os.link` for git hooks, never partial direct writes). |
| **Git admin & hooks (`agent/safeio.py`, `agent/attach.py`)** | Writes hooks and primary `info/exclude` **only** when `toplevel/.git` is a real directory owned by `getuid()`. A linked-worktree `.git` gitfile is trusted only when `<git-dir>/gitdir` points back to `toplevel/.git`, keeping all writes strictly inside that worktree's own `git_dir` (never mutating shared hooks or shared `common_dir/info/exclude`). |
| **Home client configs (`agent/safeio.py`, `agent/skills.py`)** | Follows symlinks under `~/.claude`, `~/.codex`, `~/.gemini`, and `~/.config/goodfence` only when both link and target have `st_uid == getuid()`. Writes the resolved file under an exclusive `flock`, re-reads inside the lock, preserves existing file mode, and never clobbers symlinks. |
| **Stop hook loop safety (`agent/hook.py`)** | Resolves `git rev-parse --show-toplevel`, checks attachment via tracked `HEAD`/target baselines independently of admin-path validation (so submodules and `--separate-git-dir` checkouts still enforce), validates checker JSON even on `rc=0`, treats `rc=1` with empty findings as an error, caps identical `HARD FAIL` blocks at 3 per session, and exits `2` once then `0` on timeout, `rc=2`, or malformed JSON independently of `stop_hook_active`. |
| **Clean-room export verification (`scripts/verify_export.py`)** | Runs under `python3 -I -S` with zero `goodfence` imports, defaults `--inventory` to `export/INVENTORY.txt`, exits `2` on no artifacts, always runs its built-in denylist (+ optional `--denylist`), enforces exact wheel/sdist equality and single sdist root, validates regular ZIP/TAR modes, parses `METADATA` headers with `email.message_from_string`, decodes text strictly, and enforces a single 32 MiB streaming byte budget. |
