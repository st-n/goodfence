# Threat Model

This document covers Goodfence's execution surfaces and its release supply chain. Each surface section follows the same template: entry points, assets, trust boundary, attacker model, mitigations, evidence and explicit non-goals.

The three trust zones are defined once, in [ARCHITECTURE.md §1](ARCHITECTURE.md#1-trust-boundary-architecture). This document refers to them as **Zone A** (untrusted candidate workspace), **Zone B** (protected target-tip CI authority) and **Zone C** (clean-room export verifier). For supported versions and private reporting, see [SECURITY.md](../SECURITY.md).

Code anchors name modules and symbols under `rust/src/`. Evidence names the test suites under `rust/tests/` that exercise each control.

## Known static-analysis and engine boundaries

The list below collects the known misses and accepted boundaries in this release so operators know which controls must remain alongside goodfence:

- **Conditional test skips and guard removal:** The lexical skip ratchet compares directive tokens, their targets and membership of skipped scopes without evaluating control flow. Deleting `if False:` and `else:` lines around an existing `pytest.skip(...)` or `self.skipTest(...)`, deleting `and False` from a surrounding guard, or changing a distant condition in another module can activate an unchanged skip call. Under `schema = 2`, goodfence only warns about a **new** JavaScript or TypeScript test, with its code written in that call, that a plain condition keeps off one system, if no test of the target is gone. Any other condition, such as a key or a tool, blocks, and so does each condition in Python, where another file can give its names another meaning. Nobody checks that a machine runs the test. Review guard changes and check runtime test-skip reports.
- **Collection-time test deselection:** `collect_ignore`, `conftest.py` hooks (`pytest_collection_modifyitems`, `pytest_ignore_collect`), and framework skip helpers outside the recognized vocabulary (`pytest.importorskip`, `Assert.Skip`) are outside single-file lexical skip tracking. Opt-in `--junit PATH` (`goodfence-test-unexecuted`) raises the bar by cross-checking declared active tests against a workspace JUnit XML report (requiring executed status, qualified identity/multiplicity reconciliation, and non-empty coverage; failing tests still count as executed), but JUnit files produced by untrusted candidates remain forgeable unless emitted by a protected CI runner. `[tests.integrity] junit_enabled = true` is enforced fail-closed on `goodfence check` (CI and local) and intentionally bypassed by immutable `goodfence hook pre-push` checks, which evaluate Git objects without running test suites or reading `--junit`.
- **Expected-value rewriting in tests:** `goodfence-test-gutted` catches empty/no-op test bodies, unconditional early-return dead assertions, literal tautologies (`assert True`, `assert_eq!(x, x)`, `expect(x).toBe(x)`), and constant-false dead-branch guards (`if False:`, `if 1 == 0`, `#if 0`, `if constexpr (false)`, `#[cfg(any())]`) across changed test-lexed files (matching skip-ratchet diff scope). Deleted tests warn by default (`[tests] removed = "notice"`, `WARN goodfence-test-removed`) or block with `[tests] removed = "block"`. Rewriting a non-tautological expected value (`assert x == 5` -> `assert x == 6`) is not statically detectable without an independent oracle or `[tests.integrity] oracle_globs` isolation.
- **Tests that no longer test, without a skip marker:** These kinds of change pass: ending the test process early or changing its exit status; a skip marker whose name is computed at run time; an empty list of test parameters; removing or hiding a test after its definition; renaming a test file so that the runner no longer collects it; catching the failed assertion; and switching tests off in the build settings. goodfence reads the text of tests and does not run them. Run the tests in protected CI, compare how many ran, and let a person review changes to tests, `conftest.py` and build settings.
- **Aliased test-skip helpers and shared test helpers:** Goodfence canonicalizes direct syntactic forms of test-skip directives (escape sequences, Unicode NFKC identifiers, C/C++ line splices, Rust inner `#![ignore]`, Kotlin `@[...]` annotation arrays, and JS/TS parenthesized, non-null, type-asserted, computed and global-qualified callees), and detects active tests moved into an existing skip container by declaration name and kind. It does not perform cross-statement alias resolution or macro expansion (`#define`, `const skip = it.skip`, `from pytest import mark as m; m.skip`, `import pytest as p`, C# `using` aliases, Kotlin `import ... as`, Swift `typealias`), nor interprocedural call-graph analysis across shared helper functions.
- **Computed JS keys and Python module names:** JS computed member keys containing no literal skip name and dynamically computed Python module names (`importlib.import_module(var)`, `__import__(var)`) remain outside static coverage. Deeply nested JS computed-member folding (`it[it[...]]`) remains a known quadratic slow path (it fails closed rather than bypassing checks).
- **Rust attribute macros rewriting `#[cfg(test)]`:** Goodfence runs lexical and syntactic analysis without procedural macro expansion; custom attribute macros synthesizing or rewriting `#[cfg(test)]` are outside static coverage.
- **Shell, PowerShell, and CI-gate static limits:** Standalone script analysis covers `.sh`/`.bash` and `.ps1`/`.psm1` files, while CI-gate analysis extends the same bypass engine to GitHub Actions `.github/workflows/*.{yml,yaml}` `run:` blocks (using a strict fail-closed YAML subset parser supporting block anchors and aliases up to `2 MiB` and depth `64`, and rejecting flow or malformed anchors, bad aliases, merge keys, custom tags, duplicate keys, tabs, and `> 2 MiB`), `package.json` `scripts` entries, `Makefile`/`justfile` recipes, and canonical linter-config slices (`pyproject.toml` `[tool.ruff|mypy|pyright|pytest|coverage]`, `Cargo.toml` `[lints]`/`[workspace.lints]`, `tsconfig*.json` (`extends`, `files`, `include`, `exclude`, and `compilerOptions` excluding `paths`, `baseUrl`, `rootDir`, `rootDirs`, `outDir`, `outFile`, `declarationDir`, `tsBuildInfoFile`, `incremental`, `composite`), `clippy.toml`/`.clippy.toml`, `deny.toml`, `.eslintrc*`/`eslint.config.*`), plus opt-in `required_commands` under `[ci]` or `[ci.required]` (mutually exclusive; requires `workflows = true`; note `[shell]` and `[powershell]` `gate_commands` also feed `[ci]`). Dockerfiles, extensionless scripts, `Makefile` `SHELL := pwsh.exe` overrides, `env FOO=${{ ... }}` prefixes (conservatively rejected as dynamic command verbs), and dynamically assembled shell/workflow commands remain static boundaries (workflow `${{ ... }}` expressions in command-verb position and unknown custom shell templates fail closed with `goodfence-parse-limit`). A script with a `#!/bin/bash` shebang invoked explicitly via `sh` is scanned as Bash only; dynamic `eval "$c"`, dynamic command substitution, backgrounded gates (`cmd &`, `coproc`) followed by bare `wait`, `exit $?`, or end of file, wrapper chains beyond the static wrapper-depth limit, and running a file as a subprocess (`bash lib/a.sh`, not `source`) remain static boundaries (and conservative function summaries can occasionally produce a false positive). PowerShell analysis does not resolve dynamic parameter splatting (`Invoke-Pester @params`), `Invoke-Expression`/`iex`, indirect dispatch (`& (Get-Command ...)`), runtime `$PSDefaultParameterValues`, parenthesized parameter-default expressions at call sites, standalone native resets such as plain `cmd /c exit 0`, or `catch` blocks calling a non-no-op error cmdlet without rethrowing. Combining `$PSNativeCommandUseErrorActionPreference = $true` with `$ErrorActionPreference = 'Stop'` follows PowerShell 7.3+ semantics; older runtimes are a documented runtime-version boundary. Top-level `[SuppressMessage]` attributes count as narrow (`pssa`) only when `Scope = 'Function'` and `Target` is strictly anchored as `^name$`.
- **Pre-push and merge residuals:** Pre-push evaluates conflicting topics under the target-tip policy using the topic's own changes at unresolved paths; limits dependent on final merged text may surface only in CI. Local pre-push without an attach marker cannot stop an operator with write access to `.git/refs/` from rewriting a local tracking ref before pushing; attached repos and protected CI enforce the canonical target. Remote identity canonicalizes standard Git URLs (including local `url.<base>.insteadOf`/`pushInsteadOf` rewrites) and local paths/inodes, but server-side branch symref aliases, SSH host aliases, raw IP literals and custom proxies are out of scope. `hook pre-push` uses Git's own `merge-tree`, like `check --ci`; only without a trusted Git 2.38 does it merge internally with a Myers diff plus a reverse-order check, refusing a possible rename; `check --ci` is authoritative.
- **The target branch is the record of old code:** a file over the size limit may stay as long as it is on the target branch, and an unreadable workflow may stay unchanged. Whatever is merged past a failed check is old code from then on. If the target is a branch of your own clone, everybody who commits there approves, also an agent. Use the branch of the server as target. On the very first push there is no such branch: the last commit before the policy is the record, so nobody reviews what is older.
- **A policy for one clone alone (`mode = "local"` with `schema = 2`):** its target is the copy that a person accepted at a terminal. The copy lies in the state folder, and its digest in `.git/goodfence-own-policy`, so a change of only one of them, another state folder, a link, or an older copy stops every check; a linked worktree without `.goodfence/config.toml` uses the accepted copy. A process of the same user can change both, make a false terminal or work in a second clone; see [HOOKS.md](HOOKS.md#a-policy-for-one-clone-alone). No CI checks such a policy.
- **Hostile `.git` metadata:** Crafted `.git` metadata, including adversarial packfiles and pack-index counts, remains a trust boundary on untrusted repositories; evaluate untrusted Git metadata only on isolated runners without credentials or network access.

## Host custody

- **Sticky-directory Stop boundary:** When repository discovery crosses a sticky world-writable (`1777`) directory, `rust/src/stop/authority.rs` (`discover_git_toplevel`) probes remaining non-sticky ancestors and fails closed if a `.git` marker exists above the sticky directory. A sticky directory's own `.git` blocks Stop only when owned by root or the effective UID and backed by a real repository (`HEAD` or a valid `gitdir: ` file); empty, malformed, dangling, or foreign-owned planted markers stay ignored.
- **External Stop cache (`GFKI01`/`GFKP01`):** The owner-private external cache is enabled by default. Anyone able to forge cache entries already runs as the operator UID and can alter the hook, binary, policy pins, or Git index directly; a keyed checksum does not close a same-UID boundary because the same UID can read the key. Disabling the cache (`--no-cache`) increases local Stop latency; Zone B CI remains authoritative and cacheless.
- **Repository custody on Unix.** `rust/src/custody/open.rs` selects the checks by command and by what a file supplies. It checks the owner and mode of the open handle that provides the bytes. Trusted files belong to root or the effective user and deny writes by others. This covers Git settings and includes, worktree pointers, attachment markers used by hooks and attach, and local pins used by checks and hooks. The next entries say what happens at a symbolic link.
- **Symbolic links in the repository.** goodfence never follows a committed link on the disk. It reads the path that is written in the link. A new link blocks with `goodfence-entry-unreadable` if it has the name of a source file, a script, a workflow, or a file with build steps or settings, such as `Makefile`, `package.json`, `pyproject.toml`, `Cargo.toml`, `tsconfig.json`, `clippy.toml`, `.eslintrc.json` or `eslint.config.js`. So does a new link in a folder under a layer rule, one in place of a folder whose tests are then found nowhere, and, without `--ci`, one named `.gitignore` or `.gitattributes`. A link that is on the target branch already at most warns, as long as it stays the same. A link in place of `config.toml`, `baseline.toml`, `variants.toml` or `waivers.toml` in `.goodfence/` ends the check with `2`; any other link there blocks. Other links pass, also to a folder, and goodfence does not look behind them.
- **Settings behind a symbolic link.** Only settings of Python tools, such as `ruff.toml`, `mypy.ini`, `pytest.ini`, `setup.cfg` and `tox.ini`, but not `pyproject.toml`, are read through a link, and only from the files of the repository. There, an edit of the file behind the link counts like an edit of the settings, and a new link with such a name blocks with `goodfence-policy-mixed`. **Known misses:** a link that leads out of the repository and is on the target branch already passes without a word. And if `clippy.toml`, `.eslintrc.json`, `tsconfig.json`, `pyproject.toml` or a similar file is a link on the target branch already, a change that loosens the file behind it passes with exit code `0`. Only the warning `goodfence-entry-unreadable` says that the link is not read. Put the file itself in its place.
- **Symbolic links outside the repository.** On Unix, goodfence follows a link on the way to your Git settings, such as a `~/.gitconfig` kept in another folder, and in the path that a `.git` file names. Root or you must own the link, and the folders and the file behind it must pass the checks above. Otherwise the check ends with `2`.
- **A checkout of another user.** `check --ci`, `doctor` and `review pack` can read a checkout that Git trusts through `safe.directory`. A foreign settings file cannot grant that trust. The exception does not cover a foreign `.git/config` on a mounted clone or the foreign common Git folder of a linked worktree. A trusted checkout owner can replace `.git` and choose which branches you see. Trust only a user who may decide what gets checked.
- **Folders that supply a decision.** Local checks, attach and Stop check the policy folder. Attach also checks the policy files it reads from disk. Attach and Stop require the current user to own the common Git folder. They check each component written in `.git` and `commondir`, including a folder left through `..`. A sticky shared folder can allow others to add names, but attach and Stop refuse a shared parent owned by another non-root account. A push checks `info/attributes` and its folder when it needs attributes. A folder on the way that the user may pass through but not list, such as a home folder with mode `0751`, is judged by its owner and mode like any other. Under layer rules an untrusted source folder gives a local finding and blocks Stop. Source files themselves have no ownership requirement.
- **Group write.** Attach, Stop and the hook check in `doctor` accept group write on the checkout, its parents and `.git` only for a verified private group without an access list. The sticky temporary directory ends the ancestor probe. A Git from `PATH` has a separate rule that rejects group write even for a private group, except on sticky ancestors.
- **Limits.** A Git child can reopen a path by name. A change after the final comparison can also escape detection. Windows retains its existing handle and access-list checks. Lease files, private state and host settings keep their separate, stricter rules.
- **Windows child-directory ACLs and Authenticated Users exception:** Windows custody checks the repository root, its ancestors, and the lease leaf and immediate parent, but does not walk child directories beneath the repository root. Any foreign write allow ACE (explicit or inherited) fails closed. The sole exception is Authenticated Users (`S-1-5-11`), restricted to volume roots (like `C:\` or `D:\`), where it warns unless `lease-check --strict-host` is set; inherited `S-1-5-11` write grants on non-root directories fail closed.
- **Binary verification:** Capability probes detect missing commands or flags, not tampering. Verify `goodfence.exe` authenticity using GitHub build attestations, Authenticode signature checks, and `SHA256SUMS-win.txt`, and verify Unix native archives (`linux-x64`, `linux-arm64`, `macos-arm64`) using GitHub build provenance attestations and `SHA256SUMS-native.txt`, as documented in [SECURITY.md](../SECURITY.md#verify-a-release).

## Task-scope leases and Cargo lockfile ratchets

**External lease custody.** `goodfence lease-check --lease PATH` and `goodfence check --lease PATH` load a schema-1 TOML lease exclusively from outside the checked repository, its Git administration directories, and all sibling worktrees. Every path component is walked with no-follow directory descriptors (`O_NOFOLLOW | O_DIRECTORY`). Ancestors must be owned by root or the effective UID without untrusted group or world write (world-writable sticky directories are permitted only when the leaf itself is trusted and owned by root or the effective UID). The leaf must be a single-link regular file (`nlink == 1`, mode without group/world write) bounded to `64 KiB`, opened from the held parent directory descriptor, and re-verified at the end of the run. Same-UID limits still apply, so Zone B CI remains the hard merge boundary. <!-- gf:limit -->

**Git evidence and leased output custody.** Lease collection pins a trusted `git` executable outside repository, admin and worktree roots, drops inherited `GIT_*` overrides, validates repo-local Git config and binary `.git/index` (v2/v3/v4) against `assume-unchanged`, `skip-worktree`, unmerged stages, split-index and sparse-index extensions, decodes NUL-delimited records within entry/byte/deadline caps, tracks both endpoints of renames and copies, and verifies exact base membership. When `--output` is supplied alongside `--lease`, `rust/src/lease/engine.rs` (`admit_output`) validates the destination outside repository/admin/worktree boundaries and distinct from the lease inode before atomic replacement.

**Bounded `Cargo.lock` v3/v4 profile.** `[lockfiles.cargo]` is disabled by default. Activating monitoring or loosening any of the five independent permissions (`allow_new_packages`, `allow_version_change`, `allow_source_change`, `allow_checksum_change`, `allow_dep_edge_add`) requires owner approval. Monitored paths are preflighted (`4 MiB` per file, `16 MiB` total) before parsing; the 4 `goodfence-lease-*` rules cannot be approved, while the 9 `goodfence-lockfile-*` rules require owner approval (`goodfence accept` or PR approval). <!-- gf:limit -->

| Control | Anchor |
|---|---|
| Lease schema parsing and evaluation | `rust/src/lease/engine.rs` (`parse`, `evaluate`) |
| External directory, leaf and output custody | `rust/src/lease/engine.rs` (`external`, `admit_output`, `recheck`) |
| Git admin verification and index validation | `rust/src/git/admin.rs` (`Admin::open`, `vet_lease`), `rust/src/git/index.rs` (`Index::load`) |
| Cargo lockfile parser and comparator | `rust/src/authority/lockfiles/parse.rs` (`Lockfile::parse`), `rust/src/authority/lockfiles/mod.rs` (`compare`) |
| Unapprovable lease rule filter | `rust/src/law/approval.rs` (`sort`) |
| Test-integrity scanning and JUnit reconciliation | `rust/src/authority/test_integrity.rs` (`evaluate_diff_gutted`, `evaluate_oracle_globs`, `evaluate_junit`) |
| CI-gate analysis, linter slices, and strict YAML parser | `rust/src/gate_configs/mod.rs` (`evaluate_gate_configs`), `rust/src/gate_configs/slices.rs` (`canonical_linter_slice_hash`), `rust/src/gate_configs/yaml.rs` (`parse_yaml_subset`) |

Evidence includes `rust/tests/lease.rs`, `rust/tests/cargo_layers.rs`, `rust/tests/law.rs`, `rust/tests/honest_cheats.rs`, `rust/tests/config_takeover.rs`, and `rust/tests/git_settings.rs`.

## Shader, Unity, cache, and offline import controls

**Shader and Unity inputs.** Shader and C# front ends receive snapshot paths and bounded readers (shaders cap `250,000` states, `20,000,000` probes, `1,000,000` contributions; Unity caps `1 MiB` per file, `16 MiB` total, `4,096` files, `1,024` assemblies, `1,000,000` references; JS/TS manifests cap `128 MiB` total). They never read host include directories, Unity package caches or execute project code. Under `schema = 2`, a moved script changes role silently; `.asmdef`, `.asmref`, or `Packages/manifest.json` edits that take files from a role rule fail with `goodfence-layer-forbidden`. <!-- gf:limit -->

| Control | Anchor |
| --- | --- |
| Shader bounded tree and caps | `rust/src/resolvers/shader_ctx.rs` (`Tree::charge`, `Tree::lookup`) |
| Unity ownership index | `rust/src/resolvers/unity/mod.rs` (`index`, `check`) |
| Offline import and locked publication | `rust/src/verbs/unity_import.rs` (`execute`), `rust/src/verbs/import_session.rs` (`open`, `finish`) |

**Local cache custody.** Treat the local scan cache as private source material. Checksums detect accidental corruption, not same-UID tampering, so protected CI and policy writers veto cache use before opening storage (`check --ci`, nonempty `CI`, `GOODFENCE_NO_CACHE=1`, `--no-cache`). Storage must be external to checkouts, Git administration and policy directories; `facts.idx` (`GFKI01`) and `facts.pack` (`GFKP01`) cap `256 MiB` total and `200,000` entries using no-follow walks, private permissions and atomic replacement under locks (`rust/src/cache/mod.rs`). <!-- gf:limit -->

**Offline C++/Unreal import and advisory compression.** `cpp-import` treats compilation databases, Unreal descriptors and source operands as untrusted data, reading only explicit inputs and the checked repository via bounded no-follow opens. Commands, launchers, response files, SDK paths and C# build scripts never execute. `--verify` checks `HEAD` and matching worktree policy bytes without writing; interactive `--write` rechecks inputs under lock before replacing config alone. Advisory compression (`rust/src/graph/compress.rs`) bounds target reads and never weakens physical limits.

| Control | Anchor |
|---|---|
| Offline compilation-database reduction | `rust/src/verbs/cpp_import/compdb.rs` (`read`, `verify`) |
| Unreal descriptor proposal | `rust/src/verbs/cpp_import/unreal.rs` (`propose`) |
| Locked import session | `rust/src/verbs/import_session.rs` (`open`, `finish`) |
| Advisory compression evaluation | `rust/src/graph/compress.rs` (`findings`) |

Evidence includes `rust/tests/shaders_b.rs`, `rust/tests/unity_import.rs`, `rust/tests/cpp_import.rs`, `rust/tests/layer_languages.rs`, and `rust/tests/cache.rs`.

## Cross-cutting assumptions

- **Same-UID trust.** Every local control assumes the workstation operator controls writes under their UID. A process running as that UID can rewrite local state, hook settings and the binary. Local guardrails give fast feedback to cooperative and semi-cooperative agents; they are not a sandbox.
- **Git is data, not code.** Git objects and settings are read directly or through an isolated spawner that drops inherited `GIT_*` variables and pins safe config. Repository content never selects a hook, filter, external diff, text conversion or transport.
- **Minimal runtime supply chain.** The Rust binaries embed their locked crates (listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)) and ship no network transport.
- **Fail closed.** Unreadable, oversized, ambiguous or non-regular inputs produce a refusal rather than a pass (including an unreadable blob, or one whose bytes no longer match its recorded digest, during extra skip collection, which fails closed with exit `2`). Live `check`, `check --ci` and `hook pre-push` name such a path in a hard finding, or in a warning if the target already has it unchanged, and check everything else.

---

## 1. Offline `goodfence check` (worktree / local)

**Entry points.** `goodfence check [--root DIR]` on a working tree. The pre-push hook checks the proposed ref updates (surface 3).

**Assets.** `.goodfence/config.toml`, `.goodfence/.gitattributes`, and (in local mode) `.git/goodfence-own-policy` and the accepted copy in the private state folder.

**Trust boundary.** Zone A. The working tree and its policy files are writable by the agent; the private state folder, Git custody checks, and target ref are the local trust anchors.

**Attacker model.** A coding agent editing the worktree. It may loosen policy files, add suppressions or skips, plant symlinks or special files, or add repository Git configuration that tries to run code during a Git read.

**Mitigations.**

| Control | Anchor |
|---|---|
| Check entry point and evaluation | `rust/src/check/mod.rs` (`check`, `evaluate`, `run_check`) |
| Schema-2 law evaluation and loosening detection | `rust/src/law/judge.rs` (`judge`), `rust/src/law/policy2.rs` (`loosened`) |
| Local-mode accepted copy and worktree checks | `rust/src/authority/local.rs` (`Own::read`, `Own::proposed`, `Own::remember`) |
| Git admin custody and config audit (allows local `core.hooksPath`; rejects unsafe drivers, filters, alternates) | `rust/src/git/admin.rs` (`Admin::open`, `Admin::vet`) |
| Tree, index and working views reject filters and working-tree encodings for monitored sources, policy and lockfiles | `rust/src/git/convert.rs` (`converts`) |
| Sticky world-writable directory discovery and ancestor probing | `rust/src/stop/authority.rs` (`discover_git_toplevel`, `discover_ancestors`), `rust/src/custody/open.rs` (`check_posix_bits`, `check_rights`) |
| Reject nonportable components and case or NFKC collisions; fold guards on every platform | `rust/src/custody/paths.rs` (`validate_repo_path_component`, `validate_siblings`, `fold_key`) |
| No-follow directory and file walks | `rust/src/custody/walk.rs` (`walk_worktree`) |
| Owner verbs (`accept`, `detach`, `impact --enable-local`, `cpp-import --write`, `unity-import --write`, and `migrate --write` on local version 1) require an interactive TTY | `rust/src/verbs/accept.rs`, `rust/src/verbs/detach.rs`, `rust/src/impact/cli.rs`, `rust/src/verbs/migrate.rs` |

**Evidence.** `rust/tests/law.rs`, `rust/tests/own_policy.rs`, `rust/tests/git_settings.rs`, `rust/tests/repository_custody.rs`, `rust/tests/odd_entries.rs`, `rust/tests/writes_nothing.rs`, `rust/tests/migrate.rs`.

**Non-goals.**
- A same-UID attacker that rewrites the state directory, `.git/goodfence-own-policy` or the binary. Zone B is the hard boundary.
- Detecting semantic weakening that keeps every ratchet metric unchanged.

---

## 2. `goodfence check --ci` (Policy Authority)

**Entry points.** `goodfence check --ci --target <ref>` runs in two different settings.

- This repository's `.github/workflows/ci.yml` runs on `pull_request` with the proposed workflow and a checkout of the candidate. Its protected gates take the Python checker, export verifier, `export/INVENTORY.txt` and policy from the target branch. The native supply-chain checks also take `rust/deny.toml` and `packaging/native/` from there.
- `goodfence init --workflow --apply` generates `goodfence.yml` for `pull_request_target` and `merge_group`. It runs a pinned binary. Its companion `goodfence-again.yml` handles `issue_comment` and requests a rerun.

**Assets.** The protected target tip `T` and its `.goodfence/config.toml` blob, the merge decision, and the packaged-file inventory.

**Trust boundary.** Zone B. The target `T` sets protected limits. The native checker reads candidate content as Git objects from the prospective merge tree `P` without checking out files or running filters. Other jobs in this repository build and test a checkout.

**Attacker model.** A malicious pull-request author who controls every candidate byte: policy files, case-folded aliases such as `.Goodfence/`, symlinked or non-regular policy entries, renames, and mixed policy-plus-code changes.

**Mitigations.**

| Control | Anchor |
|---|---|
| `--ci` option parsing and check dispatch | `rust/src/check/options.rs`, `rust/src/check/mod.rs` (`run_check`) |
| Law evaluation against target tip and PR approvals | `rust/src/law/judge.rs` (`judge`), `rust/src/law/approval.rs` (`parse`, `sort`) |
| Policy loosening check (`goodfence-policy-loosened`) | `rust/src/law/policy2.rs` (`loosened`) |
| Protected paths (`protected_globs`) mixed with other paths: `goodfence-policy-mixed` | `rust/src/authority/diff.rs` (`protected`), `rust/src/law/policy2.rs` (`loosened`) |
| Prospective merge tree from Git objects (`merge-tree --write-tree`) | `rust/src/git/prospective.rs` (`merge`, `clean_merge`) |
| Protected workflow and config takeover guards | `rust/src/gate_configs/takeover.rs`, `rust/src/gate_configs/mod.rs` (`evaluate_gate_configs`) |

**Evidence.** `rust/tests/law.rs`, `rust/tests/weaker_policy.rs`, `rust/tests/approve_workflow.rs`, `rust/tests/config_takeover.rs`, `rust/tests/first_push.rs`.

**Non-goals.**
- **The workflow that runs the check.** For `pull_request`, require CODEOWNERS review on `/.github/workflows/` via branch protection. The generated pull-request check runs from the default branch with read-only permissions and passes no token to the step that reads pull-request content. The [comment workflow](APPROVE.md) can write statuses and request reruns. It checks out no code.
- **Hosting-service configuration.** Operators must enable branch protection on `main`, tag protection rulesets for `v*`, required checks and CODEOWNERS review on the hosting service. Goodfence emits `[OWNER REVIEW REQUIRED]` notices for policy loosening; code alone cannot enforce repository settings.
- Untrusted Git metadata on a credentialed runner. Use runner-created metadata, or an isolated worker without network or credentials.

---

## 3. `goodfence hook stop`

**Entry points.** The agent Stop hook (`goodfence hook stop`, JSON on stdin) and the opt-in pre-push hook (`goodfence hook pre-push`).

**Assets.** The agent's ability to end a turn with `HARD FAIL` findings outstanding, the per-turn hook state file, and the workstation's time budget.

**Trust boundary.** Zone A. The hook runs as the operator and supervises the checker subprocess with bounded deadlines and process-group teardown.

**Attacker model.** A looping or adversarial agent sending oversized or malformed hook input, retrying the same failing state to exhaust loop caps, or planting a hostile environment or slow input to subvert or stall the checker.

**Mitigations.**

| Control | Anchor |
|---|---|
| `20 s` overall budget. The same findings on an unchanged tree end corrections immediately. With edits, at most `3` blocks for the same findings and `6` total per turn <!-- gf:limit --> | `rust/src/stop/adapter.rs` (`DEFAULT_STOP_TIMEOUT_S`), `rust/src/stop/gate.rs` (`MAX_IDENTICAL_BLOCKS_PER_SESSION`, `MAX_TOTAL_BLOCKS_PER_CYCLE`) |
| Host timeout reserves `10 s` to kill the checker process group, reap it and deliver a halt <!-- gf:limit --> | `rust/src/stop/adapter.rs` (`HOST_KILL_TREE_MARGIN_S`) |
| `1 MiB` payload and state caps <!-- gf:limit --> | `rust/src/stop/gate.rs` (`MAX_HOOK_PAYLOAD_BYTES`), `rust/src/stop/state.rs` (`MAX_STATE_BYTES`) |
| One deadline for discovery, input, checker and state; the Antigravity transport starts it before reading stdin (at most `2 s` of it), so a custom `--timeout` is never spent twice <!-- gf:limit --> | `rust/src/stop/gate.rs` (`worker_deadline`, `read_stdin_bounded`), `rust/src/stop/adapter.rs` (`json_protocol_reply`) |
| Attachment checked before stdin is read; JSON-protocol transports read their bounded payload first to learn the workspace folder | `rust/src/stop/authority.rs` (`inspect_and_snapshot`), `rust/src/stop/adapter.rs` (`json_protocol_reply`) |
| Cap enforcement on the recorded digest and total counts | `rust/src/stop/state.rs` (`record_block`) |
| Stop verifies `.goodfence/config.toml` presence and bytes against HEAD, index and protected target before and after checking | `rust/src/stop/authority.rs` (`inspect_and_snapshot`, `verify_unchanged`) |
| Private per-session counters locked and atomically replaced outside worktrees and Git administration | `rust/src/stop/state.rs` (`open_with_base`, `outside_git`) |
| Without `--host` every refusal exits `2`; host adapters exit `0` after writing one complete record (`stop_exit2`, `agy_continue`, `after_agent_deny`, `cursor_followup`, `agent_stop_block`, `cascade_post` in `rust/src/hosts.rs`) | `rust/src/stop/adapter.rs` (`json_protocol_reply`, `turn_record`) |
| **Not covered: hosts that cannot hold a refusal.** Antigravity, Cursor, and VS Code Copilot cannot keep refusing across stops, and Windsurf only logs; Zone B CI decides | `rust/src/stop/adapter.rs` (`json_protocol_reply`) |
| **A check that could not run is an answer of its own.** The causes and texts are a closed list without text from the repository. Hosts that can end the turn do so with the reason. Antigravity, Cursor and VS Code Copilot tell the agent once per cause, paid for with the exclusive create of a note before the answer goes out, so a lasting fault makes no loop | `rust/src/stop/outcome.rs` (`Cause`, `Verdict`), `rust/src/stop/conversation.rs` (`claim`) |
| **A policy change cannot judge itself.** The tree is judged with the policy of the protected branch, and of the conversation's first compared commit; with `schema = 2` only a deleted, second-spelled or moved target policy is `goodfence-policy-drift` | `rust/src/stop/authority.rs` (`PolicyChange`), `rust/src/stop/gate.rs` (`judge`), `rust/src/stop/conversation.rs` (`first_base`) |
| **Not covered: a moved target.** An agent can move the local ref of the protected branch, for example `origin/main`, onto its own commit and start a new conversation; the hook then finds nothing, because it cannot tell this from a fetch. CI compares with the branch on the server | `rust/src/stop/authority.rs` (`protected_by`) |
| **Not covered: a forged Git index.** A process of the same user can write an index with the right times that says a file is unchanged after an edit of the same length; the hook then skips that file, as `git status` does, because reading every file would slow down each stop. CI judges the committed objects, not the index | `rust/src/git/index.rs` (`unchanged`) |
| **A program that dies or hangs answers** from the panic hook, a handler for every signal that would end it (not for one that was ignored at the start) or an alarm, with a prepared record and raw system calls. Its check ends with it, also one that is just starting; on Windows both are in one job. A `SIGKILL` and a missing program stay unanswered; Windows has only the panic hook | `rust/src/sys/last_word.rs` (`speak`), `rust/src/stop/dying.rs` (`prepare`), `rust/src/sys/proc.rs` (`family`) |
| Antigravity's `continuationActive` is forwarded as `stop_hook_active`, so `false` on the same `conversationId` starts a new turn and re-arms the loop caps; absent stays absent (no reset) | `rust/src/stop/adapter.rs` (`parse_antigravity_payload`) |
| **Repository text cannot release a refused stop.** Claude Code takes exit `2` with a blank stdout and `no such file` or `can't open` on stderr for a missing script, and Codex exit `2` with a blank stderr for a broken hook; both then let the agent stop. A refusal is therefore written to stdout before any finding, path or system error reaches stderr, and if that write fails, or on Linux and macOS stdout is the null device, stderr gets one fixed sentence with exit `2` | `rust/src/stop/adapter.rs` (`send`, `UNDELIVERED`), `rust/src/stop/record.rs` (`stdout_is_read`) |
| Claude Code and Codex block and halt records fit in `4096` ASCII bytes including the newline. Truncation preserves complete JSON escapes and UTF-16 surrogate pairs. <!-- gf:limit --> | `rust/src/stop/record.rs` (`format_bounded_record`, `format_halt_json`) |
| One Antigravity record of at most `4096` bytes, with whole findings only, written completely <!-- gf:limit --> | `rust/src/stop/adapter.rs` (`json_protocol_reply`), `rust/src/stop/record.rs` (`format_bounded_record`) |
| Termination Backstop `T2`: `R_MAX = 32` repo-level cycle re-arms stored in sibling `<state_dir>/hook-rearms/<repo_sha256>.json` with closed schema `{"schema":1,"rearms":0..=33}\n`, failing closed on corrupt/unknown/out-of-range state and resetting only on a validated attached-repo clean verdict <!-- gf:limit --> | `rust/src/stop/state.rs` (`MAX_REARMS_PER_REPO`, `observe_rearm`, `reset_rearms`) |
| Strict-JSON byte-span splicing (`out = in[:i] + ins + in[j:]`) preserves all non-Goodfence bytes verbatim and fails closed on invalid UTF-8, BOM, unpaired surrogates, JSONC comments, trailing commas/data, duplicate keys, empty files, non-object roots, wrong container types, depth `> 64`, size `> 1 MiB`, ambiguous ownership (`>= 2` entries), owned-but-disabled entries, and mixed handler groups <!-- gf:limit --> | `rust/src/jsonsplice.rs` (`runs_goodfence_stop`, `splice_apply`, `splice_remove`) |
| Hook-config custody enforces `follow_leaf=False`, single-link (`nlink == 1`), `0600` POSIX permissions / Windows `PRIVATE_FILE` (`D:P(A;;FA;;;OW)`) DACL, and CAS pre-image checks before replacing | `rust/src/hostcfg.rs` (`read_host_config_strict`, `write_host_config_cas`), `rust/src/sys/unix.rs` (`atomic_write_checked_with`), `rust/src/sys/windows.rs` (`PRIVATE_FILE`, `atomic_write_checked_with`) |
| Consent-gated `setup`: interactive TTY prompts `[y/N]`, non-TTY refuses without matching `--accept-plan <sha256>` (enforces plan consistency/CAS, **not** human identity); private pre-image backups and journals live outside host config dirs under `<state_dir>/host-backups/` | `rust/src/setup.rs` (`run_setup_with_io`), `rust/src/hostcfg.rs` (`build_plan`, `execute_plan`) |
| Transport check re-reads the literal serialized command, verifies grammar and executable identity, and probes in an isolated temporary Git repository | `rust/src/setup.rs` (`run_hook_test_in`, `verify_hook_test_outcome`) |
| Pre-push checks Git objects for the proposed refs within a `120 s` deadline <!-- gf:limit --> | `rust/src/prepush/mod.rs` (`prepare`), `rust/src/cli.rs` |
| Isolated checker subprocess with shrinking nested deadlines and process-group teardown | `rust/src/supervisor/process.rs` (`command`), `rust/src/sys/proc.rs` (`family`) |

**Evidence.** `rust/tests/stop_causes.rs`, `rust/tests/stop_states.rs`, `rust/tests/stop_wire.rs`, `rust/tests/stop_faults.rs`, `rust/tests/hostile_push.rs`, `rust/tests/push_target.rs`, `rust/tests/remote_refs.rs`, `rust/tests/setup_like_old.rs`, `rust/tests/windows.rs`.

**Non-goals.**
- An agent that edits hook settings, removes the hook, or kills the hook process.
- Same-UID tampering with hook state or the recorded binary.
- Overriding the host's final decision. A terminal halt requests owner intervention and carries no approval; Zone B gates the merge.

---

## 4. `goodfence review pack`

**Entry points.** `goodfence review pack [--root DIR] [--target REF] [--include-context] [--out DIR] [--dry-run]`, `goodfence review --dry-run` (compatibility alias), and `goodfence allowlist-hash`.

**Assets.** Secrets in the diff or repository, the sealed evidence pack and its digest, and the confidentiality and confinement of materialized `--out` directories.

**Trust boundary.** Local-only (Zone A). Goodfence ships no network transport modules.

**Attacker model.**
- Hostile diff content, sensitive paths (`.env`, private keys, credentials), non-UTF-8 or oversized blobs, or prompt-injection payloads in commit history.
- Untrusted or world-writable ancestors, foreign-owned directories, symlink swaps, or `--out` targets pointing inside a Git worktree or admin directory.

**Mitigations.**

| Control | Anchor |
|---|---|
| `goodfence-pack/2` assembly and deterministic digest | `rust/src/review/pack.rs` (`Pack::build`, `Pack::digest`) |
| Secret scanner with per-run HMAC-SHA256 diagnostics and env-leak check | `rust/src/review/secrets.rs` (`clear`, `check_no_env_leak`, `allowed`) |
| Owner-safe `--out` walk confined outside Git worktree/admin roots and rejecting existing packs | `rust/src/review/folder.rs` (`find`, `check_fresh`, `write`) |
| Exit `3` for detected secrets or missing required bodies. Non-text assets and submodules can pass as `not shown` (see [Review](REVIEW.md)). Diagnostics redact arguments | `rust/src/verbs/review.rs` (`run`, `Options::unnamed`) |

**Evidence.** `rust/tests/review_pack.rs`.

**Non-goals.**
- Networked provider dispatch or remote LLM transport (operators feed sealed packs to external tools outside goodfence).
- Semantic correctness of external review findings.

---

## 5. `goodfence impact`

**Entry points.** `goodfence impact [--root DIR] [--all] [--json]`, `--enable-local`, `--disable-local`, and `--reset-local`. Local recording also observes `goodfence check`, `hook stop`, and `hook pre-push` when consent is on.

**Assets.** Opt-in local finding episodes under the private state directory (`~/.local/state/goodfence/impact` by default, or `$XDG_STATE_HOME` / `$GOODFENCE_STATE_DIR`).

**Trust boundary.** Zone A, entirely local. Goodfence has no network path for impact data.

**Attacker model.** A repository or environment trying to enable counting without consent, grow history reads without bound, or plant state inside a checked tree.

**Mitigations.**

| Control | Anchor |
|---|---|
| Bounds: `256` first-parent commits and `64 MiB` per file <!-- gf:limit --> | `rust/src/impact/files.rs` (`HISTORY`, `MAX_FILE`, `history`) |
| `CI` or `GOODFENCE_NO_LOCAL_METRICS` vetoes local recording | `rust/src/impact/state.rs` (`env_veto`) |
| `.goodfence-no-local-metrics` marker in the worktree or HEAD vetoes | `rust/src/impact/state.rs` (`MARKER`, `repo_veto`) |
| `--enable-local` needs an interactive TTY | `rust/src/impact/cli.rs` (`run`) |
| State resolved outside worktrees and checked roots; no-follow private directories | `rust/src/impact/state.rs` (`open_state`, `open_state_in`) |
| Salted episode anchors store no paths or symbol names in clear | `rust/src/impact/episodes.rs` (`observe`, `episodes`) |

**Evidence.** `rust/tests/impact_oracle.rs`, `rust/tests/impact_parity.rs`.

**Non-goals.**
- Any network transmission. None exists.
- Hiding the existence of local counts from a same-UID process.

---

## Release supply chain

### Entry points

Pushing a `v*` tag triggers the release pipeline in `.github/workflows/release.yml`. A manual `workflow_dispatch` runs only the builds as a dry run, skipping tag verification, Windows signing, attestation and publication.

### Attacker model

A contributor may try to release an unreviewed commit, substitute a build dependency, slip unexpected files into a distribution, or ship `goodfence.exe` without its license notices. An attacker who alters a download may replace both artifacts and checksums. Consumers rely on the workflow identity, signed tag, Windows Authenticode signature, and attested digests to authenticate the release files.

### Artifacts

Each GitHub Release carries eighteen uploaded release assets (in addition to GitHub's automatic source archives):

| File | Content |
|---|---|
| `goodfence-<V>-py3-none-<system>.whl` (four) | The program of the archive for this system, its three notices, and a module that only starts it for `python -m goodfence` |
| `goodfence-<V>.tar.gz` | Source package for PyPI without any program. Its build ends with "there is no program for this system"; without it, installers would take an older version there |
| `goodfence-<V>-native.cdx.json` | CycloneDX 1.6 JSON SBOM with the Rust crates and the runtime libraries that are linked into the native programs |
| `SHA256SUMS.txt` | SHA-256 of the six files above |
| `goodfence-<V>-linux-x64.tar.gz` | Reproducible native Linux `x86_64` archive (glibc 2.28 baseline) + notices |
| `goodfence-<V>-linux-arm64.tar.gz` | Reproducible native Linux `aarch64` archive (glibc 2.28 baseline) + notices |
| `goodfence-<V>-macos-arm64.tar.gz` | Reproducible native macOS `arm64` archive (ad-hoc signed) + notices |
| `SHA256SUMS-native.txt` | SHA-256 of the three Unix native archives above |
| `goodfence-<V>.sigstore.json` | The signed build provenance of the files in this table, for checks without the GitHub CLI |
| `goodfence.exe` | Authenticode-signed Windows `x86_64` native binary |
| `goodfence-<V>-win-x64.zip` | Deterministic ZIP containing the signed `goodfence.exe` and its three notice files |
| `LICENSE` | Apache-2.0 license text shipped beside `goodfence.exe` |
| `THIRD_PARTY_NOTICES.md` | Byte-identical third-party notices shipped beside `goodfence.exe` |
| `COPYRIGHT-library.html` | Rust standard-library notices from the build toolchain |
| `SHA256SUMS-win.txt` | SHA-256 of `goodfence.exe`, `goodfence-<V>-win-x64.zip`, and the three notice files |

### Pipeline

1. **Tag.** Requires a signed, annotated `v<MAJOR>.<MINOR>.<PATCH>` tag whose version matches the package and whose commit is reachable from `main`.
2. **`build` & native builders** (`contents: read`, no OIDC token). `build` generates the SBOM twice, compares the results and takes the release notes from the change log. Separate jobs double-build the reproducible `linux-x64`, `linux-arm64`, `macos-arm64`, and unsigned `win-x64` native binaries and collect `LICENSE`, `THIRD_PARTY_NOTICES.md` (via `git show HEAD:...` to preserve LF line endings), and `COPYRIGHT-library.html`. The Windows program is linked by llvm-mingw, in one fixed release whose SHA-256 is compared before it is unpacked. Like the Rust toolchain, llvm-mingw is trusted: the digest shows which file it is, not that its makers are honest. The C startup code of MinGW-w64, which it puts into the program, comes without stack cookies, unlike Microsoft's. Each native job then runs `verify_release.py` on its finished program: digest, version, no failpoints and no private paths, and a Windows program may itself name only the listed DLLs that Windows brings, and must have `HIGH_ENTROPY_VA`, `DYNAMIC_BASE`, `NX_COMPAT`, relocations, and no section that is both writable and executable. What those DLLs load, or what the program loads by name while it runs, is not checked.
3. **Windows signing (`sign-windows`, `release` environment).** Verifies the unsigned binary and that `notices.sha256` lists the exact three distinct non-empty notice files with valid digests before signing `goodfence.exe` via Azure Artifact Signing with an RFC 3161 timestamp, then verifies Authenticode + timestamp and writes `SHA256SUMS-win.txt`.
4. **WinGet ZIP packing (`package-win-zip`, no signing credentials).** Re-verifies the signed Windows set on Ubuntu, packs `goodfence-<V>-win-x64.zip` twice deterministically, re-extracts and checks every file against `SHA256SUMS-win.txt`, and appends the ZIP digest.
5. **`verify-native`** (`contents: read`, on Windows, no credentials). Accepts only the fixed list of native files: these names and no others, each checksum list with exactly the lines of its files, and archives that are byte for byte what our packer writes for one program and three notices. Each program must be a 64-bit program for its system, carry the version of the tag, contain no failpoints and no private paths, and on Windows have the publisher's valid signature and a timestamp. From the accepted archives `wheels.py` then writes the packages for PyPI, twice, with the same bytes; it builds no program. The job hands the digests of all these files to `attest` and `publish-release`. **`try-packages`** reads every package again with the `verify_export.py` of `main`. It takes the program out of the package, lets the tagged commit pack it again, and compares the whole: every name, their order, modes, dates and contents. Only the compressed form is left out, because it differs between versions of zlib. The program and the notice of its compiler must have the digests that `verify-native` accepted. On each system it installs the wheel with pip, starts the program both ways, and sees that the source package refuses.
6. **`attest`** (`id-token: write`, `attestations: write`; no checkout and no repository code). Goes on only if the folder holds exactly the expected names, as plain files that are not empty and no links, and the component list has the checksum from `build`. Re-checks `SHA256SUMS-win.txt` and the per-archive native digests, compares the packages and the native files with the digests that `verify-native` accepted, completes `SHA256SUMS.txt`, writes `SHA256SUMS-native.txt`, then records GitHub build provenance attestations for the packages, checksums, Unix native archives, `goodfence.exe`, `goodfence-<V>-win-x64.zip`, and the three notice files, plus an SBOM attestation for everything that holds a program. It puts the signed provenance beside the files. We claim no SLSA level.
7. **`publish-release`** (`contents: write` only, no OIDC token). Compares the eighteen files with a list written out in the workflow, with their checksum lists, with the accepted digests and with the files that the provenance names. Then it creates a **draft** release (`gh release create --draft`). The owner verifies and publishes the draft by hand.
8. **`publish-pypi`** (`id-token: write`, `pypi` environment with required owner reviewer, no checkout). Fails closed unless the GitHub Release for the tag is published (not draft), verifies the attestations of the five packages and `SHA256SUMS.txt`, and publishes to PyPI via Trusted Publishing (`pypa/gh-action-pypi-publish`) with PEP 740 attestations.

### Verifying a release

Verification uses GitHub CLI 2.102 or later (`--source-ref` with the `GHSA-4mq3-hpgx-9cx8` fix), or cosign with the provenance file. Complete Linux, macOS, Windows PowerShell, and signed-tag commands live in [SECURITY.md](../SECURITY.md#verify-a-release).

### Export verifier scope

`scripts/verify_export.py` reads `.whl` as ZIP and `.tar.gz` as gzip+ustar, re-emitting canonical archive bytes and requiring an exact match to the input. ZIP end-of-central-directory records are prohibited inside gzip sdists. Data hidden solely in DEFLATE encoding choices is covered by the double-build `cmp`. With `--platform-wheel` it runs the packing code of the checkout named by `--source` in a process of its own and compares the packages; it does not judge that code.

### Evidence

`rust/tests/release_form.rs`, `tools/qual/tests/test_release_acceptance.py`, and `trials.yml` verify release artifacts, signatures, and failure refusal.

### Repository-level controls (outside the code tree)

Operators must enable these controls on the hosting service:
- branch protection on `main`: required pull requests and checks, CODEOWNERS review, and no force-push or deletion;
- a tag ruleset on `v*`: owner-only creation, with update and deletion blocked;
- a `release` environment limited to `v*` tags (for Azure Artifact Signing; no extra reviewer gate sits on `sign-windows` or `attest`, so human release checkpoints are the SSH-signed `v*` tag push, manual review and publication of the draft GitHub Release, and the `pypi` environment below) and a `pypi` environment with a required owner reviewer limited to `v*` tags;
- the owner's tag-signing SSH key registered with the hosting service.

**Non-goals.** Compromise of the hosting service, PyPI, their OIDC issuers or transparency logs, or the owner's account and signing key.
