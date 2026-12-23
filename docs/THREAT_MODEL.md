# Threat Model

This document covers Goodfence's execution surfaces and its release supply chain. Each surface section follows the same template: entry points, assets, trust boundary, attacker model, mitigations, evidence and explicit non-goals.

The three trust zones are defined once, in [ARCHITECTURE.md §1](ARCHITECTURE.md#1-trust-boundary-architecture). This document refers to them as **Zone A** (untrusted candidate workspace), **Zone B** (protected target-tip CI authority) and **Zone C** (clean-room export verifier). For supported versions and private reporting, see [SECURITY.md](../SECURITY.md).

Code anchors are `path:line` against the source tree this document ships with. Evidence names the test modules under `tests/` that exercise each control.

## Known static-analysis and engine boundaries

The list below collects the known misses and accepted boundaries in this release so operators know which controls must remain alongside goodfence:

- **Conditional test skips and guard removal:** The lexical skip ratchet compares directive tokens, their targets and membership of skipped scopes without evaluating control flow. Deleting `if False:` and `else:` lines around an existing `pytest.skip(...)` or `self.skipTest(...)`, deleting `and False` from a surrounding guard, or changing a distant condition in another module can activate an unchanged skip call. Review guard changes and check runtime test-skip reports.
- **Collection-time test deselection:** `collect_ignore`, `conftest.py` hooks (`pytest_collection_modifyitems`, `pytest_ignore_collect`), and framework skip helpers outside the recognized vocabulary (`pytest.importorskip`, `{skip: true}`, `Assert.Skip`) are outside single-file lexical skip tracking. Opt-in `--junit PATH` (`goodfence-test-unexecuted`) raises the bar by cross-checking declared active tests against a workspace JUnit XML report (requiring executed status, qualified identity/multiplicity reconciliation, and non-empty coverage; failing tests still count as executed), but JUnit files produced by untrusted candidates remain forgeable unless emitted by a protected CI runner. `[tests.integrity] junit_enabled = true` is enforced fail-closed on `goodfence check` (CI and local) and intentionally bypassed by immutable `goodfence hook pre-push` checks, which evaluate Git objects without running test suites or accepting `--junit`.
- **Expected-value rewriting in tests:** `goodfence-test-gutted` catches empty/no-op test bodies, unconditional early-return dead assertions, literal tautologies (`assert True`, `assert_eq!(x, x)`, `expect(x).toBe(x)`), and constant-false dead-branch guards (`if False:`, `if 1 == 0`, `#if 0`, `if constexpr (false)`, `#[cfg(any())]`) across changed test-lexed files (matching skip-ratchet diff scope), and `[tests."<pkg>"]` floors in `.goodfence/baseline.toml` (`goodfence-test-surface-dropped`) stop test or assertion deletion below the floor. A deletion that stays at or above the floor passes, for example after new tests until `goodfence accept` raises it. Rewriting a non-tautological expected value (`assert x == 5` -> `assert x == 6`) is not statically detectable without an independent oracle or `[tests.integrity] oracle_globs` isolation.
- **Tests that no longer test, without a skip marker:** These kinds of change pass in both programs: ending the test process early or changing its exit status; a skip marker whose name is computed at run time; an empty list of test parameters; removing or hiding a test after its definition; renaming a test file so that the runner no longer collects it; catching the failed assertion; and switching tests off in the build settings. goodfence reads the text of tests and does not run them. Run the tests in protected CI, compare how many ran, and let a person review changes to tests, `conftest.py` and build settings.
- **Aliased test-skip helpers and shared test helpers:** Goodfence canonicalizes direct syntactic forms of test-skip directives (escape sequences, Unicode NFKC identifiers, C/C++ line splices, Rust inner `#![ignore]`, Kotlin `@[...]` annotation arrays, and JS/TS parenthesized, non-null, type-asserted, computed and global-qualified callees), and detects active tests moved into an existing skip container by declaration name and kind. It does not perform cross-statement alias resolution or macro expansion (`#define`, `const skip = it.skip`, `from pytest import mark as m; m.skip`, `import pytest as p`, C# `using` aliases, Kotlin `import ... as`, Swift `typealias`), nor interprocedural call-graph analysis across shared helper functions.
- **Computed JS keys and Python module names:** JS computed member keys containing no literal skip name and dynamically computed Python module names (`importlib.import_module(var)`, `__import__(var)`) remain outside static coverage. Deeply nested JS computed-member folding (`it[it[...]]`) remains a known quadratic slow path (it fails closed rather than bypassing checks).
- **Rust attribute macros rewriting `#[cfg(test)]`:** Goodfence runs lexical and syntactic analysis without procedural macro expansion; custom attribute macros synthesizing or rewriting `#[cfg(test)]` are outside static coverage.
- **Shell, PowerShell, and CI-gate static limits:** Standalone script analysis covers `.sh`/`.bash` and `.ps1`/`.psm1` files, while CI-gate analysis extends the same bypass engine to GitHub Actions `.github/workflows/*.{yml,yaml}` `run:` blocks (using a strict fail-closed YAML subset parser rejecting anchors, aliases, merge keys, custom tags, duplicate keys, tabs, and `> 2 MiB`), `package.json` `scripts` entries, `Makefile`/`justfile` recipes, and canonical linter-config slices (`pyproject.toml` `[tool.ruff|mypy|pyright|pytest|coverage]`, `Cargo.toml` `[lints]`/`[workspace.lints]`, `tsconfig*.json` (`extends`, `files`, `include`, `exclude`, and `compilerOptions` excluding `paths`, `baseUrl`, `rootDir`, `rootDirs`, `outDir`, `outFile`, `declarationDir`, `tsBuildInfoFile`, `incremental`, `composite`), `clippy.toml`/`.clippy.toml`, `deny.toml`, `.eslintrc*`/`eslint.config.*`), plus opt-in `required_commands` under `[ci]` or `[ci.required]` (mutually exclusive; requires `workflows = true`; note `[shell]` and `[powershell]` `gate_commands` also feed `[ci]`). Dockerfiles, extensionless scripts, `Makefile` `SHELL := pwsh.exe` overrides, `env FOO=${{ ... }}` prefixes (conservatively rejected as dynamic command verbs), and dynamically assembled shell/workflow commands remain static boundaries (workflow `${{ ... }}` expressions in command-verb position and unknown custom shell templates fail closed with `goodfence-parse-limit`). A script with a `#!/bin/bash` shebang invoked explicitly via `sh` is scanned as Bash only; dynamic `eval "$c"`, dynamic command substitution, backgrounded gates (`cmd &`, `coproc`) followed by bare `wait`, `exit $?`, or end of file, wrapper chains beyond the static wrapper-depth limit, and running a file as a subprocess (`bash lib/a.sh`, not `source`) remain static boundaries (and conservative function summaries can occasionally produce a false positive). PowerShell analysis does not resolve dynamic parameter splatting (`Invoke-Pester @params`), `Invoke-Expression`/`iex`, indirect dispatch (`& (Get-Command ...)`), runtime `$PSDefaultParameterValues`, parenthesized parameter-default expressions at call sites, standalone native resets such as plain `cmd /c exit 0`, or `catch` blocks calling a non-no-op error cmdlet without rethrowing. Combining `$PSNativeCommandUseErrorActionPreference = $true` with `$ErrorActionPreference = 'Stop'` follows PowerShell 7.3+ semantics; older runtimes are a documented runtime-version boundary. Top-level `[SuppressMessage]` attributes count as narrow (`pssa`) only when `Scope = 'Function'` and `Target` is strictly anchored as `^name$`.
- **Pre-push and native merge residuals:** Pre-push evaluates conflicting topics under the target-tip policy using the topic's own changes at unresolved paths; limits dependent on final merged text may surface only in CI. Local pre-push without an attach marker cannot stop an operator with write access to `.git/refs/` from rewriting a local tracking ref before pushing; attached repos and protected CI enforce the canonical target. Remote identity canonicalizes standard Git URLs (including local `url.<base>.insteadOf`/`pushInsteadOf` rewrites) and local paths/inodes, but server-side branch symref aliases, SSH host aliases, raw IP literals and custom proxies are out of scope. Native object-only merging uses Myers diff plus a reverse-order check and declines rename-with-edits or ambiguous highly repetitive merges (exit `2` in CI; target-policy fallback in pre-push). On some repetitive files it can still accept a clean merge whose result differs from Git’s `ort` merge (including cases where native passes while Python fails); protected CI running the Python engine or evaluating the actual merge ref is authoritative.
- **Hostile `.git` metadata:** Crafted `.git` metadata, including adversarial packfiles and pack-index counts, remains a trust boundary on untrusted repositories; evaluate untrusted Git metadata only on isolated runners without credentials or network access.
- **Platform runtime boundary:** The Python reference engine is POSIX-only (`fcntl` file locking); Windows support is provided by the native `goodfence.exe` binary.

## Host custody and Python vs. native differences

- **Sticky-directory Stop boundary:** When repository discovery crosses a sticky world-writable (`1777`) directory, `src/goodfence/git_io.py:50` (`_nearest_worktree`) delegates to `src/goodfence/git_io.py:927` (`_after_sticky_boundary`), which probes remaining non-sticky ancestors and fails closed if a `.git` marker exists above the sticky directory. A sticky directory's own `.git` blocks Stop only when owned by root or the effective UID and backed by a real repository (`HEAD` or a valid `gitdir: ` file); empty, malformed, dangling, or foreign-owned planted markers stay ignored.
- **Native external Stop cache (`GFKI01`/`GFKP01`):** The native engine keeps its owner-private external Stop cache enabled by default. Anyone able to forge cache entries already runs as the operator UID and can alter the hook, binary, policy pins, or Git index directly; a keyed checksum does not close a same-UID boundary because the same UID can read the key. Disabling the cache (`--no-cache`) increases local Stop latency; Zone B CI remains authoritative and cacheless.
- **Windows child-directory ACLs and Authenticated Users exception:** Native Windows custody checks the repository root, its ancestors, and the lease leaf and immediate parent, but does not walk child directories beneath the repository root. Any foreign write allow ACE (explicit or inherited) fails closed. The sole exception is Authenticated Users (`S-1-5-11`), restricted strictly to volume roots (such as `C:\` or `D:\`), where it warns unless `--strict-host` is set; inherited `S-1-5-11` write grants on non-root directories fail closed.
- **Python vs. native group-write and foreign-ancestor custody:** Python accepts any repository directory owned by root or the effective UID that is not world-writable (`src/goodfence/source_io.py:58` (`_trusted`)), whereas native accepts group-write on a repository root or ancestor only for a verified user-private group (and never on lease paths). Native also fails closed when a repository sits under an ancestor directory owned by another non-root user, whereas Python permits traversing foreign-owned non-world-writable ancestors.
- **Native binary verification:** Capability probes detect missing commands or flags, not tampering. Verify `goodfence.exe` authenticity using GitHub build attestations, Authenticode signature checks, and `SHA256SUMS-win.txt`, and verify Unix native archives (`linux-x64`, `linux-arm64`, `macos-arm64`) using GitHub build provenance attestations and `SHA256SUMS-native.txt`, as documented in [SECURITY.md](../SECURITY.md#verify-a-release).

## Task-scope leases and Cargo lockfile ratchets

**External lease custody.** `goodfence lease-check --lease PATH` and `goodfence check --lease PATH` load a schema-1 TOML lease exclusively from outside the checked repository, its Git administration directories, and all sibling worktrees. Every path component is walked with no-follow directory descriptors (`O_NOFOLLOW | O_DIRECTORY`). Ancestors must be owned by root or the effective UID without untrusted group or world write (world-writable sticky directories are permitted only when the leaf itself is trusted and owned by root or the effective UID). The leaf must be a single-link regular file (`nlink == 1`, mode without group/world write) bounded to `64 KiB`, opened from the held parent directory descriptor, and re-verified at the end of the run. Same-UID limits still apply, so Zone B CI remains the hard merge boundary. <!-- gf:limit -->

**Git evidence and leased output custody.** Lease collection pins a trusted `git` executable outside repository, admin and worktree roots, drops inherited `GIT_*` overrides, validates repo-local Git config and binary `.git/index` (v2/v3/v4) against `assume-unchanged`, `skip-worktree`, unmerged stages, split-index and sparse-index extensions, decodes NUL-delimited records within entry/byte/deadline caps, tracks both endpoints of renames and copies, and verifies exact base membership. When `--output` is supplied alongside `--lease`, `open_leased_output` validates the destination outside repository/admin/worktree boundaries and distinct from the lease inode, and `_replace_at` re-verifies parent and leaf immediately before atomic `os.replace`.

**Bounded `Cargo.lock` v4 profile.** `[lockfiles.cargo]` is disabled by default. Activating monitoring or loosening any of the five independent permissions (`allow_new_packages`, `allow_version_change`, `allow_source_change`, `allow_checksum_change`, `allow_dep_edge_add`) requires a dedicated owner-reviewed policy PR; dormant edits still diff under Policy Authority. Monitored paths are preflighted (`4 MiB` per file, `16 MiB` total) before parsing, and all 13 lease and Cargo rule IDs are listed in `NON_WAIVABLE_RULES`. <!-- gf:limit -->

| Control | Anchor |
|---|---|
| Lease schema parsing and evaluation | `src/goodfence/lease.py:208` (`parse_lease`), `:242` (`evaluate_lease`) |
| External directory, leaf and output custody | `src/goodfence/lease.py:342` (`open_external_parent`), `:366` (`read_external_lease`), `:430` (`open_leased_output`) |
| Lease Git isolation, admin verification and quiescence checks | `src/goodfence/lease_git.py:323` (`_inspect_repo_admin`), `:423` (`_resolve_git_config`), `:751` (`open_lease_session`) |
| Strict NUL Git record decoding and binary index validation | `src/goodfence/git_records.py:79` (`decode_name_status`), `:97` (`decode_untracked`), `:136` (`decode_tree`), `:153` (`decode_raw_numstat`), `:209` (`validate_git_index`) |
| Atomic replacement pre-publish hook | `src/goodfence/agent/safeio.py:273` (`_replace_at`) |
| Cargo policy parsing and diffing | `src/goodfence/lockfile_config.py:50` (`parse_cargo_policy`), `:77` (`diff_cargo_policy`) |
| Bounded Cargo.lock v4 parser and comparator | `src/goodfence/lockfile_cargo.py:338` (`parse_cargo_lock`), `:543` (`compare_cargo_locks`) |
| Bounded snapshot preflight and worktree checkpoints | `src/goodfence/lockfile_snapshot.py:206` (`read_cargo_pairs`) |
| Stale-branch enforcement, retirement proofs and finding cap | `src/goodfence/policy_changes.py:170` (`plan_cargo`), `:280` (`prove_retired_unchanged`), `:418` (`run_cargo_check`) |
| Non-waivable lease and Cargo rule registry | `src/goodfence/waivers.py:17` (`NON_WAIVABLE_RULES`) |
| Test-integrity scanning and JUnit reconciliation | `src/goodfence/test_integrity.py:665` (`scan_diff_test_integrity`), `src/goodfence/policy_eval.py:346` (`evaluate_test_floors`), `:385` (`evaluate_oracle_globs`), `:444` (`evaluate_junit`) |
| CI-gate analysis, linter slices, and strict YAML parser | `src/goodfence/gate_configs.py:795` (`evaluate_gate_configs`), `src/goodfence/gate_slices.py:836` (`canonical_linter_slice_hash`), `src/goodfence/yaml_subset.py:790` (`parse_yaml_subset`) |

Evidence includes `test_0110_contracts.py`, `test_0110_lease.py`, `test_0110_lease_git.py`, `test_0110_lease_cli.py`, `test_0110_cargo.py`, `test_0110_cargo_diff.py`, `test_0110_cargo_snapshots.py`, `test_0110_authority.py`, `test_0110_integration.py`, `test_test_integrity.py`, and `test_gate_configs.py`.

## Shader, Unity, cache, and offline import controls

**Shader and Unity inputs.** Shader and C# front ends receive snapshot paths and bounded readers (`100,000` entries and `128 MiB` distinct consumed paths; resolution caps `250,000` states, `20,000,000` probes, `1,000,000` contributions). They never read host include directories, Unity package caches or execute project code. With Unity active on the target, protected role losses require isolated edits and a first-line config receipt bound to the exact target commit and loss rows. <!-- gf:limit -->

| Control | Entry point |
| --- | --- |
| Engine dispatch | `src/goodfence/langs/_engine_scan.py:254` (`scan_engine`) |
| Ownership and loss comparison | `src/goodfence/langs/_unity_index.py:448` (`unity_index`), `:456` (`role_losses`) |
| Receipt and isolation | `src/goodfence/policy_layers.py:229` (`unity_transition`) |
| Offline import and locked publication | `src/goodfence/unity_import.py:139` (`run_unity_import`), `src/goodfence/import_session.py:98` (`publish`) |

**Local cache custody.** Treat the local scan cache as private source material. Checksums detect accidental corruption, not same-UID tampering, so protected CI and policy writers veto cache use before opening storage (`check --ci`, nonempty `CI`, `GOODFENCE_NO_CACHE=1`, `--no-cache`). Storage must be external to checkouts, Git administration and policy directories; Python shards (`256` shards, up to `4 MiB` and `256` entries each) use no-follow walks, private permissions and atomic replacement under non-blocking locks. <!-- gf:limit -->

**Offline C++/Unreal import and advisory compression.** `cpp-import` treats compilation databases, Unreal descriptors and source operands as untrusted data, reading only explicit inputs and the checked repository via bounded no-follow opens. Commands, launchers, response files, SDK paths and C# build scripts never execute. `--verify` checks `HEAD` and matching worktree policy bytes without writing; interactive `--write` rechecks inputs under lock before replacing config alone. Advisory compression (`compression.py`) bounds target reads and never weakens physical limits.

| Control | Anchor |
|---|---|
| Offline input reduction | `src/goodfence/compdb.py:543` (`import_db`) |
| Descriptor inventory and drift | `src/goodfence/ue.py:331` (`propose_unreal`), `:389` (`verify_unreal`) |
| Append-only comparison and command boundary | `src/goodfence/cpp_import.py:131` (`_merge`), `:267` (`run_cpp_import`) |
| Locked replacement | `src/goodfence/agent/safeio.py:338` (`safe_rmw_repo_file`) |
| Target reads and advisory results | `src/goodfence/compression.py:177` (`_targets`), `:242` (`evaluate_compression`) |

Evidence includes `test_0100_crossings.py`, `test_0100_integration.py`, `test_0100_authority.py`, `test_0100_unity_import.py` and `test_gf091_s09_integration.py`.

## Cross-cutting assumptions

- **Same-UID trust.** Every local control assumes the workstation operator controls writes under their UID. A process running as that UID can rewrite pins, hook state, settings and the interpreter. Local guardrails give fast feedback to cooperative and semi-cooperative agents; they are not a sandbox.
- **Git is data, not code.** Every Git call runs through one spawner that drops inherited `GIT_*` variables and pins an isolated configuration. Repository content never selects a hook, filter, external diff, text conversion or transport.
- **Minimal runtime supply chain.** The Python CLI uses only the Python standard library and Git. The native binaries (`goodfence.exe` and the Unix native archives) embed their locked Rust crates (listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
- **Fail closed.** Unreadable, oversized, ambiguous or non-regular inputs produce a refusal rather than a pass (including an unreadable blob, or one whose bytes no longer match its recorded digest, during extra skip collection, which fails closed with exit `2`).

---

## 1. Offline `goodfence check` (worktree / local)

**Entry points.** `goodfence check [--root DIR]` on a working tree. The pre-push hook checks the proposed ref updates (surface 3).

**Assets.** The four `.goodfence/*.toml` policy files, the ratchet baseline, and the per-worktree pin file (`goodfence-policy-pin.json` under the Git admin dir or private external state).

**Trust boundary.** Zone A. The working tree and its policy files are writable by the agent; the pin and the Git spawner are the local trust anchors.

**Attacker model.** A coding agent editing the worktree. It may loosen policy files, add suppressions or skips, plant symlinks or special files, or add repository Git configuration that tries to run code during a Git read.

**Mitigations.**

| Control | Anchor |
|---|---|
| Check entry point | `src/goodfence/cli_full.py:277` (`cmd_check`) |
| Snapshot evaluation against the loaded policy | `src/goodfence/policy_eval.py:149` (`evaluate_snapshot_against_policy`) |
| Per-worktree pin over policy paths, SHA-256 and mode | `src/goodfence/policy_pins.py:27` (`PIN_REL`), `:55` (`snapshot_worktree_policy_pin`) |
| Pin verification before policy use | `src/goodfence/bootstrap.py:91` (`_verify_policy_snapshot`) |
| Git spawner drops `GIT_*`, sets `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ALLOW_PROTOCOL=""`, no replace objects | `src/goodfence/git_io.py:127` (`_spawn_git`), `:133-139` |
| Isolated flags: `core.hooksPath=/dev/null`, `diff.external=`, `protocol.allow=never` | `src/goodfence/git_io.py:42-45` |
| Preflight rejects system, global and local includes before Git runs; local checks reject unsafe drivers and alternates | `src/goodfence/git_records.py:315` (`audit_git_admin`) |
| Tree, index and working views reject filters and working-tree encodings for monitored sources, policy and lockfiles | `src/goodfence/git_io.py:355` (`_audit_attributes`), `src/goodfence/lease_git.py:560` (`_audit_attributes`) |
| Group or world write disqualifies Git executables, candidate directories and non-sticky ancestors | `src/goodfence/git_io.py:101` (`_pinned_git`), `src/goodfence/lease_git.py:89` (`_pinned_git`) |
| Sticky world-writable directories bound discovery and probe remaining ancestors | `src/goodfence/source_io.py:45` (`sticky_temp`), `:48` (`git_ceiling`), `src/goodfence/git_io.py:50` (`_nearest_worktree`), `:927` (`_after_sticky_boundary`) |
| Reject nonportable components and case or NFKC collisions before projection; fold guards on every platform | `src/goodfence/git_records.py:115` (`validate_portable_paths`), `src/goodfence/config_values.py:145` (`guard_key`) |
| No-follow, close-on-exec directory and file opens | `src/goodfence/source_io.py:40-41` |
| Widening verbs (`policy accept`, `waive`, `variant add`, `init --force`) need an interactive TTY | `src/goodfence/terminal.py:8` (`_require_interactive_tty`) |

**Evidence.** `test_ratchet_and_cli.py`, `test_hardening.py`, `test_appsec_git_hooks_supply.py`, `test_safe_launch_safeio_hooks.py`, `test_skip_lexer_and_parser_fixes.py`, `test_config_alternates_paths.py`, `test_sticky_and_sec02.py`.

**Non-goals.**
- A same-UID attacker that rewrites the pin, the state directory or the interpreter. Zone B is the hard boundary.
- Detecting semantic weakening that keeps every ratchet metric unchanged.

---

## 2. `goodfence check --ci` (Policy Authority v2)

**Entry points.** `goodfence check --ci --target <ref>` in the bundled CI workflow. Pull-request jobs take the checker, the export verifier and `export/INVENTORY.txt` from the protected base ref. Push jobs use the checked-out revision's tools.

**Assets.** The protected target tip `T` and its `.goodfence/*.toml` blobs, the merge decision, and the packaged-file inventory.

**Trust boundary.** Zone B. The target `T` sets protected limits. The proposal must also pass its own committed policy on the same date. Candidate content is read as Git objects from the prospective merge tree `P`; candidate files are never checked out and no filters run.

**Attacker model.** A malicious pull-request author who controls every candidate byte: policy files, case-folded aliases such as `.Goodfence/`, symlinked or non-regular policy entries, renames, and mixed policy-plus-code changes.

**Mitigations.**

| Control | Anchor |
|---|---|
| `--ci` flag | `src/goodfence/cli_parser.py:54` |
| Protected-target evaluation | `src/goodfence/policy.py:404` (`evaluate_policy_check`) |
| Independent proposal check with an empty diff, active waivers and no rename transport | `src/goodfence/policy_eval.py:316` (`_self_check`) |
| Persisted clone, cycle, suppression and layer rekeys require exact preview bytes | `src/goodfence/clones.py:27` (`content_moves`), `src/goodfence/policy_diff.py:595` (`canonical_rekey`) |
| Bootstrap of an initial policy on a target without `.goodfence/` | `src/goodfence/policy.py:212` (`_evaluate_bootstrap`) |
| Prospective merge tree from objects | `src/goodfence/git_io.py:576` (`compute_prospective_merge_tree`), `:580` (runs `merge-tree --write-tree`) |
| `protected_globs` changes count as loosening in either direction | `src/goodfence/policy_diff.py:661-662` |
| Protected paths mixed with other paths: `goodfence-policy-mixed` | `src/goodfence/policy_layers.py:131` (`_protected_changes`), `:145` |
| Recognized loosening plus any non-`.goodfence/` change: `goodfence-policy-mixed` | `src/goodfence/policy.py:836-838` |

**Evidence.** `test_policy_authority_v2.py`, `test_layers_authority.py`, `test_detector_migration.py`, `test_appsec_git_hooks_supply.py`, `test_export_verifier.py`, `test_d6_merge_closure.py`.

**Non-goals.**
- **Hosting-service configuration.** Operators must enable branch protection on `main`, tag protection rulesets for `v*`, required checks and CODEOWNERS review on the hosting service. Goodfence emits `[OWNER REVIEW REQUIRED]` notices for policy-only PRs; code alone cannot enforce repository settings.
- **Object-store growth.** Computing `P` in Python writes Git objects. Use a disposable checkout when the original object store matters.
- Untrusted Git metadata on a credentialed runner. Use runner-created metadata, or an isolated worker without network or credentials.

---

## 3. `goodfence hook stop`

**Entry points.** The agent Stop hook (`goodfence hook stop`, JSON on stdin) and the opt-in pre-push hook (`goodfence hook pre-push`).

**Assets.** The agent's ability to end a turn with `HARD FAIL` findings outstanding, the per-turn hook state file, and the workstation's time budget.

**Trust boundary.** Zone A. The hook runs as the operator; the checker runs in a separate interpreter launched by a safe launcher.

**Attacker model.** A looping or adversarial agent sending oversized or malformed hook input, retrying the same failing state to exhaust loop caps, or planting a hostile `PYTHONPATH`, cwd module or slow input to subvert or stall the checker.

**Mitigations.**

| Control | Anchor |
|---|---|
| `20 s` overall budget with up to `3` identical or `6` total correction requests per turn <!-- gf:limit --> | `src/goodfence/cli_parser.py:9` (`DEFAULT_STOP_TIMEOUT_S`), `src/goodfence/agent/session_state.py:15-16` |
| Host timeout reserves `10 s` to kill the checker process group, reap it and deliver a halt <!-- gf:limit --> | `src/goodfence/agent/attach.py:11` (`stop_config`) |
| `1 MiB` payload and state caps <!-- gf:limit --> | `src/goodfence/agent/hook.py:41` (`_MAX_PAYLOAD`), `src/goodfence/agent/session_state.py:19` (`_MAX_STATE`) |
| One deadline for discovery, input, checker and state; the Antigravity transport starts it before reading stdin (at most `2 s` of it), so a custom `--timeout` is never spent twice <!-- gf:limit --> | `src/goodfence/agent/hook.py:388` (`_supervise`), `src/goodfence/agent/hook.py:349` (`_json_record`) |
| Attachment checked before stdin is read; the Antigravity transport must first read its payload (same `1 MiB` cap and deadline) to learn the workspace, because Antigravity runs hooks from the directory of `hooks.json` | `src/goodfence/agent/hook.py:59` (`_check_worktree_attachment`), `src/goodfence/agent/hook.py:349` (`_json_record`) |
| Cap enforcement on the recorded digest and total counts | `src/goodfence/agent/session_state.py:96` (`_record_block_counts`) |
| Stop binds the team marker and verifies policy presence, modes and bytes against HEAD, index and protected target before and after checking | `src/goodfence/agent/hook.py:158` (`_team_authority`) |
| Private per-session counters locked and atomically replaced outside worktrees and Git administration | `src/goodfence/agent/safeio.py:326` (`mutate_private_state`) |
| Without `--host` every refusal, also a correction block, exits `2`; only a host adapter may exit `0`, after writing one complete record: for Claude Code and Codex, `decision=block` for a correction block and `continue=false` for a terminal halt; for Antigravity, which fails open on any non-zero exit, `decision=continue` for a correction block and `{}` (stop allowed, cause on stderr) for a pass or a terminal halt. The other hosts get their own record, listed in `scripts/hosts.toml`; of them only Gemini CLI also halts | `src/goodfence/agent/hook.py:281` (`stop_transport`), `src/goodfence/agent/hook.py:349` (`_json_record`) |
| **Antigravity fails open.** Antigravity treats a non-zero exit or unparsable stdout as "allow", so this transport cannot refuse a stop: a malformed payload (including a non-boolean `continuationActive`, non-UTF-8 input or a lone surrogate), an infrastructure or authority refusal and the loop cap all write `{}` and log the cause to stderr (a closed or broken stderr never costs the record). The local hook only asks the agent to keep fixing; Zone B CI on the protected target remains the authority | `src/goodfence/agent/hook.py:349` (`_json_record`), `rust/src/stop/adapter.rs` (`antigravity_with`) |
| Antigravity's `continuationActive` is forwarded as `stop_hook_active`, so `false` on the same `conversationId` starts a new turn and re-arms the loop caps; absent stays absent (no reset) | `src/goodfence/agent/hook.py:306` (`_wire_payload`), `rust/src/stop/adapter.rs` (`parse_antigravity_payload`) |
| **Repository text cannot release a refused stop.** Claude Code takes exit `2` with a blank stdout and `no such file` or `can't open` on stderr for a missing script, and Codex exit `2` with a blank stderr for a broken hook; both then let the agent stop. A refusal is therefore written to stdout before any finding, path or system error reaches stderr, and if that write fails, or on Linux and macOS stdout is the null device, stderr gets one fixed sentence with exit `2` | `src/goodfence/agent/hook.py:259` (`_emit`), `rust/src/stop/adapter.rs` (`deliver_with`) |
| Claude Code and Codex block and halt records fit in `4096` ASCII bytes including the newline. Truncation preserves complete JSON escapes and UTF-16 surrogate pairs. <!-- gf:limit --> | `src/goodfence/agent/hook.py:377` (`_bounded_record`), `rust/src/stop/adapter.rs` (`format_bounded_record`, `format_halt_json`) |
| One Antigravity record of at most `4096` bytes, with whole findings only, written completely <!-- gf:limit --> | `src/goodfence/agent/hook.py:349` (`_json_record`), `rust/src/stop/adapter.rs` (`antigravity_record`) |
| Termination Backstop `T2`: `R_MAX = 32` repo-level cycle re-arms stored in sibling `<state_dir>/hook-rearms/<repo_sha256>.json` with closed schema `{"schema":1,"rearms":0..=33}\n`, failing closed on corrupt/unknown/out-of-range state and resetting only on a validated attached-repo clean verdict <!-- gf:limit --> | `src/goodfence/agent/session_state.py:17` (`R_MAX`), `src/goodfence/agent/session_state.py:72` (`_rearm`), `rust/src/stop/state.rs` (`MAX_REARMS_PER_REPO`, `observe_rearm`, `reset_rearms`) |
| Strict-JSON byte-span splicing (`out = in[:i] + ins + in[j:]`) preserves all non-Goodfence bytes verbatim and fails closed on invalid UTF-8, BOM, unpaired surrogates, JSONC comments, trailing commas/data, duplicate keys, empty files, non-object roots, wrong container types, depth `> 64`, size `> 1 MiB`, ambiguous ownership (`>= 2` entries), owned-but-disabled entries, and mixed handler groups <!-- gf:limit --> | `src/goodfence/agent/jsonsplice.py:52` (`runs_goodfence_stop`), `src/goodfence/agent/jsonsplice.py:300` (`splice_apply`), `src/goodfence/agent/jsonsplice.py:327` (`splice_remove`) |
| Hook-config custody enforces `follow_leaf=False`, single-link (`nlink == 1`), `0600` POSIX permissions / Windows `PRIVATE_FILE` (`D:P(A;;FA;;;OW)`) DACL, and CAS pre-image checks before replacing | `src/goodfence/agent/safeio.py:562` (`safe_rmw_home_file_strict`), `rust/src/sys/unix.rs` (`atomic_write_private_checked`), `rust/src/sys/windows.rs` (`PRIVATE_FILE`, `atomic_write_private_checked`) |
| Consent-gated `setup`: interactive TTY prompts `[y/N]`, non-TTY refuses without matching `--accept-plan <sha256>` (enforces plan consistency/CAS, **not** human identity); private pre-image backups and journals live outside host config dirs under `<state_dir>/host-backups/` | `src/goodfence/agent/setup.py:148` (`run_setup_cli`), `src/goodfence/agent/hostcfg.py:200` (`plan_setup`), `src/goodfence/agent/hostcfg.py:273` (`_backup`), `src/goodfence/agent/hostcfg.py:283` (`apply_plan`), `src/goodfence/agent/hostcfg.py:320` (`rollback_setup`) |
| Transport check re-reads the literal serialized command, verifies grammar and executable identity, and probes in an isolated temporary Git repository | `src/goodfence/agent/setup.py:229` (`run_hook_test`) |
| Pre-push checks Git objects for the proposed refs within a `120 s` deadline <!-- gf:limit --> | `src/goodfence/agent/prepush.py:648` (`run_hook_pre_push`) |
| `PYTHON*` scrubbed except `PYTHONDONTWRITEBYTECODE` | `src/goodfence/agent/launch.py:18` (`build_safe_python_env`) |
| `python -P -m goodfence`, no `sys.path` edits | `src/goodfence/agent/launch.py:28` (`build_safe_cmd`) |
| Empty temporary cwd for the child | `src/goodfence/agent/launch.py:34` (`run_goodfence_subprocess`) |
| Nested deadlines only shrink | `src/goodfence/agent/launch.py:58` (`subprocess_deadline`) |

**Evidence.** `test_safe_launch_safeio_hooks.py`, `test_agent_and_packaging.py`, `test_hook_stop_fail_closed.py`, `test_appsec_git_hooks_supply.py`, `test_hardening.py`, `test_prepush_push.py`, `test_prepush_refs.py`, `test_v017_hosts_and_splice.py`, `test_v017_setup_and_t2.py`, `test_v017_e2e_installed.py`.

**Non-goals.**
- An agent that edits hook settings, removes the hook, or kills the hook process.
- Same-UID tampering with hook state or the recorded interpreter.
- Overriding the host's final decision. A terminal halt requests owner intervention and carries no approval; Zone B gates the merge.

---

## 4. `goodfence review pack`

**Entry points.** `goodfence review pack [--root DIR] [--target REF] [--include-context] [--out DIR] [--dry-run]`, `goodfence review --dry-run` (one-release compatibility alias), and `goodfence allowlist-hash`.

**Assets.** Secrets in the diff or repository, the sealed evidence pack and its digest, and the confidentiality and confinement of materialized `--out` directories.

**Trust boundary.** Local-only (Zone A). Goodfence ships no network transport modules; `tests/test_k13_zero_network.py` enforces zero stdlib network imports (`socket`, `_socket`, `ssl`, `_ssl`, `http`, `ftplib`, `smtplib`, `xmlrpc`, `socketserver`, `imaplib`, `poplib`, `wsgiref`, `webbrowser`, `asyncio`, `urllib.request`, `urllib.error`, `urllib.robotparser`, bare `urllib`, and string-literal `__import__`/`import_module` calls to them) across `src/goodfence/` (allowing `urllib.parse`), paired with `tests/test_review_offline.py` fresh-process `sys.modules` checks and zero runtime dependencies.

**Attacker model.**
- Hostile diff content, sensitive paths (`.env`, private keys, credentials), non-UTF-8 or oversized blobs, or prompt-injection payloads in commit history.
- Untrusted or world-writable ancestors, foreign-owned directories, symlink swaps, or `--out` targets pointing inside a Git worktree or admin directory.

**Mitigations.**

| Control | Anchor |
|---|---|
| `goodfence-pack/2` schema and deterministic digest | `src/goodfence/review/pack.py:28`, `:166` (`compute_pack_digest`), `:643` (`build_evidence_pack`) |
| `secrets/4` choke point with redacted HMAC diagnostics | `src/goodfence/review/secrets.py:21`, `:503` (`clear`) |
| Owner-safe path walk rejecting world-writable dirs, foreign UIDs, and leaf symlinks | `src/goodfence/review/storage.py:16` (`_check_trust`), `:121` (`open_storage_dir`) |
| `--out` confined outside Git worktree/admin roots and owned by effective UID | `src/goodfence/review/storage.py:152` (`validate_out_dir`), `src/goodfence/review/offline.py:69` (`validate_out_dir`) |
| Guarded execution with secret/omitted refusal exit `3` and signal-safe write rollback | `src/goodfence/review/offline.py:104` (`run_guarded`), `:124` (`_write_pack_to_dir_fd`), `:173` (`run_offline_pack`) |
| Untrusted-data review prompt and strict `goodfence-review/1` grammar/citation verifier (`verify_report` is a library helper, not invoked by the CLI) | `src/goodfence/review/contract.py:27`, `:156` (`build_review_prompt`), `:228` (`verify_report`) |

**Evidence.** `test_review_pack.py`, `test_review_secrets.py`, `test_review_appsec_data.py`, `test_review_contract.py`, `test_review_offline.py`, `test_k13_zero_network.py`.

**Non-goals.**
- Networked provider dispatch or remote LLM transport (removed; operators feed sealed packs to external tools outside goodfence).
- Semantic correctness of external review findings. The contract checks format and citations, not truth.

---

## 5. `goodfence impact`

**Entry points.** `goodfence impact` (Git history report), `--enable-local`, `--disable-local`, `--reset-local`, and `--export-anonymous`. Local counting also observes `goodfence check` when consent is on.

**Assets.** Repository history read locally, and opt-in local counts under the state directory (`~/.local/state/goodfence/impact` by default, or `$XDG_STATE_HOME` / `$GOODFENCE_STATE_DIR`).

**Trust boundary.** Zone A, entirely local. Goodfence has no network path for impact data. The anonymous export is a line on stdout that the operator copies by hand.

**Attacker model.** A repository or environment trying to enable counting without consent, grow history reads without bound, plant counts state inside a checked tree, or leak paths or host details through export errors.

**Mitigations.**

| Control | Anchor |
|---|---|
| Bounds: `256` default and `1024` max commits, `1 MiB` blob, `16 MiB` total, `10 s` <!-- gf:limit --> | `src/goodfence/impact.py:51` |
| History through the isolated Git spawner (no network transport) | `src/goodfence/impact.py:61` (`_git`), `:96` (`history`) |
| `CI` or `GOODFENCE_NO_LOCAL_METRICS` vetoes local counts | `src/goodfence/impact.py:295-296` (`env_veto`) |
| `.goodfence-no-local-metrics` marker in the worktree or HEAD vetoes | `src/goodfence/impact.py:50`, `:298` (`repo_veto`) |
| `--enable-local` needs an interactive TTY | `src/goodfence/impact.py:396` |
| State resolved outside worktrees; never inside the checked root | `src/goodfence/agent/safeio.py:143` (`state_dir_path`), `src/goodfence/impact.py:315` (`_open`) |
| Anonymous card is bucketed and at most `128` bytes | `src/goodfence/impact.py:449-456` (`card`) |
| Every export failure prints one fixed line with no paths | `src/goodfence/impact.py:54` (`CARD_FAIL`), `:510`, `:529` |

**Evidence.** `test_impact_history.py`, `test_impact_local.py`.

**Non-goals.**
- Any network transmission. None exists; the export is a manual copy.
- Hiding the existence of local counts from a same-UID process.

---

## Release supply chain

### Entry points

Pushing a `v*` tag triggers the release pipeline in `.github/workflows/release.yml`. A manual `workflow_dispatch` runs only the Python and four native builds as a dry run, skipping tag verification, Windows signing, attestation and publication.

### Attacker model

A contributor may try to release an unreviewed commit, substitute a build dependency, slip unexpected files into a distribution, or ship `goodfence.exe` without its license notices. An attacker who alters a download may replace both artifacts and checksums. Consumers rely on the workflow identity, signed tag, Windows Authenticode signature, and attested digests to authenticate the release files.

### Artifacts

Each GitHub Release carries fourteen uploaded release assets (in addition to GitHub's automatic source archives):

| File | Content |
|---|---|
| `goodfence-<V>-py3-none-any.whl` | Python wheel (includes `LICENSE` and `docs/THIRD_PARTY_NOTICES.md`) |
| `goodfence-<V>.tar.gz` | Source distribution |
| `goodfence-<V>.cdx.json` | CycloneDX 1.6 JSON SBOM covering the wheel and source archive only (not the native binaries), listing zero runtime dependencies and the hashed build closure as `excluded` components |
| `SHA256SUMS.txt` | SHA-256 of the three files above |
| `goodfence-<V>-linux-x64.tar.gz` | Reproducible native Linux `x86_64` archive (glibc 2.28 baseline) + notices |
| `goodfence-<V>-linux-arm64.tar.gz` | Reproducible native Linux `aarch64` archive (glibc 2.28 baseline) + notices |
| `goodfence-<V>-macos-arm64.tar.gz` | Reproducible native macOS `arm64` archive (ad-hoc signed) + notices |
| `SHA256SUMS-native.txt` | SHA-256 of the three Unix native archives above |
| `goodfence.exe` | Authenticode-signed Windows `x86_64` native binary |
| `goodfence-<V>-win-x64.zip` | Deterministic ZIP containing the signed `goodfence.exe` and its three notice files |
| `LICENSE` | Apache-2.0 license text shipped beside `goodfence.exe` |
| `THIRD_PARTY_NOTICES.md` | Byte-identical third-party notices shipped beside `goodfence.exe` |
| `COPYRIGHT-library.html` | Rust standard-library notices from the build toolchain |
| `SHA256SUMS-win.txt` | SHA-256 of `goodfence.exe`, `goodfence-<V>-win-x64.zip`, and the three notice files |

### Pipeline

1. **Tag.** Requires a signed, annotated `v<MAJOR>.<MINOR>.<PATCH>` tag whose version matches the package and whose commit is reachable from `main`.
2. **`build` & native builders** (`contents: read`, no OIDC token). Builds wheel and sdist twice from hash-pinned build constraints with `SOURCE_DATE_EPOCH` set and requires byte-identical output. Runs the Zone C verifier against `export/INVENTORY.txt`, generates the SBOM twice and compares the results, and writes `SHA256SUMS.txt`. Separate jobs double-build the reproducible `linux-x64`, `linux-arm64`, `macos-arm64`, and unsigned `win-x64` native binaries and collect `LICENSE`, `THIRD_PARTY_NOTICES.md` (via `git show HEAD:...` to preserve LF line endings), and `COPYRIGHT-library.html`.
3. **Windows signing (`sign-windows`, `release` environment).** Verifies the unsigned binary and that `notices.sha256` lists the exact three distinct non-empty notice files with valid digests before signing `goodfence.exe` via Azure Artifact Signing with an RFC 3161 timestamp, then verifies Authenticode + timestamp and writes `SHA256SUMS-win.txt`.
4. **WinGet ZIP packing (`package-win-zip`, no signing credentials).** Re-verifies the signed Windows set on Ubuntu, packs `goodfence-<V>-win-x64.zip` twice deterministically, re-extracts and checks every file against `SHA256SUMS-win.txt`, and appends the ZIP digest.
5. **`attest`** (`id-token: write`, `attestations: write`; no checkout and no repository code). Re-checks `SHA256SUMS.txt`, `SHA256SUMS-win.txt`, and the per-archive native digests, generates `SHA256SUMS-native.txt`, verifies all fourteen uploaded assets, then records GitHub build provenance attestations for the wheel, sdist, checksums, Unix native archives, `goodfence.exe`, `goodfence-<V>-win-x64.zip`, and the three notice files, plus the CycloneDX SBOM attestation for the wheel and sdist. We claim no SLSA level.
6. **`publish-release`** (`contents: write` only, no OIDC token). Re-checks all fourteen files and creates a **draft** release (`gh release create --draft`). The owner verifies and publishes the draft by hand.
7. **`publish-pypi`** (`id-token: write`, `pypi` environment with required owner reviewer, no checkout). Fails closed unless the GitHub Release for the tag is published (not draft), verifies the wheel, sdist, and `SHA256SUMS.txt` attestations, and publishes to PyPI via Trusted Publishing (`pypa/gh-action-pypi-publish`) with PEP 740 attestations.

### Verifying a release

Verification requires GitHub CLI 2.102 or later (`--source-ref` with the `GHSA-4mq3-hpgx-9cx8` fix). Complete Linux, macOS, Windows PowerShell, and signed-tag commands live in [SECURITY.md](../SECURITY.md#verify-a-release).

### Export verifier scope

`scripts/verify_export.py` reads `.whl` as ZIP and `.tar.gz` as gzip+ustar, re-emitting canonical archive bytes and requiring an exact match to the input. ZIP end-of-central-directory records are prohibited inside gzip sdists. Data hidden solely in DEFLATE encoding choices is covered by the double-build `cmp`.

### Evidence

`tests/test_release_supply_chain.py` checks the release workflow, SBOM generation, and locked-crate notices. `tests/test_export_verifier.py` exercises the inventory, canonical re-emission, and denylist checks on built and modified distributions.

### Repository-level controls (outside the code tree)

Operators must enable these controls on the hosting service:
- branch protection on `main`: required pull requests and checks, CODEOWNERS review, and no force-push or deletion;
- a tag ruleset on `v*`: owner-only creation, with update and deletion blocked;
- a `release` environment limited to `v*` tags (for Azure Artifact Signing; no extra reviewer gate sits on `sign-windows` or `attest`, so human release checkpoints are the SSH-signed `v*` tag push, manual review and publication of the draft GitHub Release, and the `pypi` environment below) and a `pypi` environment with a required owner reviewer limited to `v*` tags;
- the owner's tag-signing SSH key registered with the hosting service.

**Non-goals.** Compromise of the hosting service, PyPI, their OIDC issuers or transparency logs, or the owner's account and signing key.
