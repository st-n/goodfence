# Threat Model

This document covers Goodfence's execution surfaces and its release supply chain. Each surface section follows the same template: entry points, assets, trust boundary, attacker model, mitigations, evidence and explicit non-goals.

The three trust zones are defined once, in [ARCHITECTURE.md §1](ARCHITECTURE.md#1-trust-boundary-architecture). This document refers to them as **Zone A** (untrusted candidate workspace), **Zone B** (protected target-tip CI authority) and **Zone C** (clean-room export verifier) and does not restate them. For supported versions and private reporting, see [SECURITY.md](../SECURITY.md).

Code anchors are `path:line` against the source tree this document ships with. Evidence names the test modules under `tests/` that exercise each control.

## Hardening and trust boundaries in 0.12.0

**Sticky-directory Stop boundary and linear C/C++ include parity.** When repository discovery crosses a sticky world-writable (`1777`) directory, `src/goodfence/git_io.py:48` (`_nearest_worktree`) delegates to `src/goodfence/git_io.py:942` (`_after_sticky_boundary`), which probes remaining non-sticky ancestors and fails closed if a `.git` marker exists above the sticky directory. A sticky directory's own `.git` blocks Stop only when it is owned by root or the effective UID and is a real repository (`HEAD` or a valid `gitdir: ` file); empty, malformed, dangling, or foreign-owned planted `.git` markers in sticky directories stay ignored. C/C++ `#include` preprocessing keeps multiline `/* ... */` comments inside the directive only before the operand of `#` or `#include` and splices `\` followed by `[ \t\v\f]*` before LF/CRLF in O(N) linear time, matching GCC while preserving trailing comments as separate tokens.

**Native Stop cache (`GFKI01`/`GFKP01`, DB3-1 ruling).** The unpublished native engine (`0.12.0-ng.1`) keeps its owner-private external Stop cache (`GFKI01`/`GFKP01`) enabled. Anyone able to forge cache entries already runs as the operator UID and can alter the hook, binary, policy pins, or Git index directly; a keyed checksum does not close this boundary because the same UID can read the key. Disabling the cache (`--no-cache`) raises Win11 p95 Stop latency from 1.83 s to 10.89 s against the 2.0 s budget. Zone B CI remains authoritative and cacheless.

**Static-analysis boundaries.**
- **Computed JS keys and computed Python module names.** JS computed member keys that contain no literal skip name and dynamically computed Python module names (`importlib.import_module(var)`, `__import__(var)`) are documented static-analysis boundaries.
- **Rust attribute macros rewriting `#[cfg(test)]`.** Goodfence runs lexical and syntactic analysis without procedural macro expansion; custom attribute macros that synthesize or rewrite `#[cfg(test)]` are outside static coverage.
- **Hostile `.git` metadata.** Crafted `.git` metadata, including adversarial packfiles and pack-index counts, remains a trust boundary on untrusted repositories; evaluate untrusted Git metadata only on isolated runners without credentials or network access.

**Host custody boundaries and Python vs. native divergences.**
- **Windows child-directory ACLs and Authenticated Users exception.** Native Windows custody checks the repository root, its ancestors, and the lease leaf and immediate parent, but does not walk child directories beneath the repository root (matching POSIX default mode and avoiding O(directories) ACL queries per Stop). Any foreign write allow ACE (explicit or inherited) fails closed. The sole exception is Authenticated Users (`S-1-5-11`), restricted strictly to volume roots (such as `C:\` or `D:\`), where it warns unless `--strict-host` is set; inherited `S-1-5-11` write grants on non-root directories fail closed.
- **Python vs. native group-write divergence.** Python accepts any repository directory owned by root or the effective UID that is not world-writable (`src/goodfence/source_io.py:58` (`_trusted`)), whereas native accepts group-write on a repository root or ancestor only for a verified user-private group (UPG: `getpwuid_r` and `getgrgid_r` both succeed, the group is the owner's primary group carrying the owner's name, it lists no other members, and no other user shares it as primary; lease paths receive no UPG relief). This divergence is intentional and documented so differential testing does not report it as drift.
- **Foreign non-root ancestors (D3).** Native fails closed when a repository sits under an ancestor directory owned by another non-root user, whereas Python accepts traversing foreign-owned non-world-writable ancestors.
- **Native binary capability probe.** The capability probe detects wrong or incomplete binaries, not malicious ones. Authenticity comes only from the operator's `--expected-sha256`, obtained from a trusted release channel.

## Task-scope leases and Cargo lockfile ratchets in 0.11.0

**External lease custody.** `goodfence lease-check --lease PATH` and `goodfence check --lease PATH` load a schema-1 TOML lease exclusively from outside the checked repository, its Git administration directories, and all sibling worktrees. Every path component is walked with no-follow directory descriptors (`O_NOFOLLOW | O_DIRECTORY`). Ancestors must be owned by root or the effective UID without untrusted group or world write (world-writable sticky directories are permitted only when the leaf itself is trusted and owned by root or the effective UID). The leaf must be a single-link regular file (`nlink == 1`, mode without group/world write) bounded to 64 KiB, opened from the held parent directory descriptor, and re-verified against its held identity and ancestor chain at the end of the run. Same-UID limits still apply: a process running as the workstation operator can modify an external lease or the working tree between runs, so Zone B CI remains the hard merge boundary. Custody checks assume POSIX single-host filesystem semantics; shared network mounts or bind mounts can weaken device/inode invariants, and working-tree lease checks assume a quiescent worktree (mid-run edits are caught by final lease and index verification rather than prevented by OS locking).

**Git evidence and leased output custody.** Lease collection pins a trusted `git` executable outside repository, admin and worktree roots, drops inherited `GIT_*` overrides, validates repo-local Git config and enforces POSIX isolation overrides (`core.fileMode=true`, `core.ignoreCase=false`, `core.symlinks=true`, `core.checkStat=default`, `core.trustctime=true`, neutralized local `core.excludesFile`, and disabled filter/diff/hook/merge drivers), validates the binary `.git/index` (v2/v3/v4) against `assume-unchanged`, `skip-worktree`, unmerged stages, split-index, and sparse-index extensions, resolves `base` uniquely across 40- and 64-hex OIDs, decodes NUL-delimited staged, working-copy (`--raw --numstat`) and untracked records strictly within entry/byte/deadline caps, tracks both endpoints of renames and copies, and verifies exact file-like membership in `base`. When `--output` is supplied alongside `--lease`, `open_leased_output` validates the destination outside repository/admin/worktree boundaries and distinct from the lease inode before evaluation begins, and `_replace_at(..., before_replace=...)` re-verifies the destination parent and leaf immediately prior to atomic `os.replace`.

**Bounded Cargo.lock v4 profile.** `[lockfiles.cargo]` is disabled by default. Activating monitoring or loosening any of the five independent permissions (`allow_new_packages`, `allow_version_change`, `allow_source_change`, `allow_checksum_change`, `allow_dep_edge_add`) requires a dedicated owner-reviewed policy change; dormant permission or path edits still diff under Policy Authority. Monitored paths are preflighted for size (4 MiB per file, 16 MiB total) and regular-file identity before generic source/diff reads and before parsing. The parser accepts only bounded Cargo.lock v4 syntax (strict UTF-8, key/record/line/package limits, no duplicate or unsupported fields), enforces unique path-package precedence and projected Git-source matching, governs `patch.unused` independently, preserves stable-identity checksum protection even while `allow_version_change = true`, and handles cross-dimension ambiguity conservatively. All 13 new lease and Cargo rule IDs are listed in `NON_WAIVABLE_RULES`.

| Control | Anchor |
|---|---|
| Lease schema parsing and evaluation | `src/goodfence/lease.py:208` (`parse_lease`), `:242` (`evaluate_lease`) |
| External directory, leaf and output custody | `src/goodfence/lease.py:342` (`open_external_parent`), `:366` (`read_external_lease`), `:430` (`open_leased_output`) |
| Lease Git isolation, admin verification and quiescence checks | `src/goodfence/lease_git.py:323` (`_inspect_repo_admin`), `:423` (`_resolve_git_config`), `:751` (`open_lease_session`) |
| Strict NUL Git record decoding and binary index validation | `src/goodfence/git_records.py:79` (`decode_name_status`), `:97` (`decode_untracked`), `:132` (`decode_tree`), `:149` (`decode_raw_numstat`), `:205` (`validate_git_index`) |
| Atomic replacement pre-publish hook | `src/goodfence/agent/safeio.py:295` (`_replace_at`) |
| Cargo policy parsing and diffing | `src/goodfence/lockfile_config.py:50` (`parse_cargo_policy`), `:77` (`diff_cargo_policy`) |
| Bounded Cargo.lock v4 parser and comparator | `src/goodfence/lockfile_cargo.py:338` (`parse_cargo_lock`), `:543` (`compare_cargo_locks`) |
| Bounded snapshot preflight and worktree checkpoints | `src/goodfence/lockfile_snapshot.py:206` (`read_cargo_pairs`) |
| Stale-branch enforcement, retirement proofs and 4,096 finding cap | `src/goodfence/policy_changes.py:164` (`plan_cargo`), `:274` (`prove_retired_unchanged`), `:412` (`run_cargo_check`) |
| Non-waivable lease and Cargo rule registry | `src/goodfence/waivers.py:17` (`NON_WAIVABLE_RULES`) |

Evidence includes `test_0110_contracts.py`, `test_0110_lease.py`, `test_0110_lease_git.py`, `test_0110_lease_cli.py`, `test_0110_cargo.py`, `test_0110_cargo_diff.py`, `test_0110_cargo_snapshots.py`, `test_0110_authority.py` and `test_0110_integration.py`.

## Shader and Unity inputs in 0.10.0

Shader and C# frontends receive snapshot paths and bounded readers. They cannot discover dependencies through host include directories, a Unity package cache or project execution. Extraction records carry lexical facts only. Package roots, mounts, assembly roles, resolutions and rule decisions are rebuilt on every scan. The snapshot caps input at 100,000 entries and 128 MiB of distinct consumed paths. Resolution caps include 250,000 states, 20 million probes and one million contributions. Exhaustion stops the scan.

A shader include through an excluded bridge still contributes edges. Blocked paths and malformed required inputs fail integrity. Missing or computed operands can remain unresolved. All conditional arms contribute candidates. Search unions may include owners absent in one build. Embedded ShaderLab and scene code, application string concatenation and macro expansion remain outside [shader coverage](SHADERS.md).

[Unity ownership](UNITY.md) uses assembly metadata and all visible project scripts, including generated sources. Descriptor changes can remove protected roles even when script bytes stay fixed. With Unity active on the target, a metadata-only pass compares roles across the target and prospective trees under target options. Losses require isolated edits and a first-line config receipt bound to the exact target commit and loss rows. A receipt cannot authorize another policy change. Require host-enforced owner approval of config, assembly descriptors, GUID sidecars and the package manifest. Run both `unity-import --verify` and `check --ci --target <protected-ref>` with trusted tools.

| Control | Entry point |
| --- | --- |
| Engine dispatch | `src/goodfence/langs/_engine_scan.py:254` (`scan_engine`) |
| Ownership and loss comparison | `src/goodfence/langs/_unity_index.py:448` (`unity_index`), `:456` (`role_losses`) |
| Receipt and isolation | `src/goodfence/policy_layers.py:229` (`unity_transition`) |
| Offline import and locked publication | `src/goodfence/unity_import.py:139` (`run_unity_import`), `src/goodfence/import_session.py:98` (`publish`) |

Evidence includes `test_0100_crossings.py`, `test_0100_integration.py`, `test_0100_authority.py` and `test_0100_unity_import.py`.

## Local cache custody in 0.9.0

Treat the local scan cache as private source material. Rust records contain token spellings. GFB1 checksums detect accidental corruption. A process with the same UID can replace a record and recompute its checksum, so protected CI and policy writers never use this state. `check --ci`, nonempty `CI`, `GOODFENCE_NO_CACHE=1` and `--no-cache` veto storage before opening the cache. The CLI tests include an intentionally re-signed record that changes a local result and has no effect on CI.

An absolute XDG state home or home directory is required even with an explicit `GOODFENCE_STATE_DIR` override. Cache storage must be external to checkouts, Git administration and policy directories. The store walks with no-follow descriptors, checks private directory and single-link file ownership and modes, and publishes by atomic replacement under a nonblocking shard lock. The 256 shards each hold up to 4 MiB and 256 entries. Invalid records and storage failures fall back to live extraction. Source and policy failures still surface.

## Offline import and advisory measurement in 0.9.1

**Import.** `cpp-import` treats compilation databases, Unreal descriptors and source operands as untrusted data. Only explicit input locations and the checked repository supply files. Bounded no-follow reads pin database and descriptor inputs. Commands, launchers, response files, SDK paths and C# build scripts cannot authorize execution or external reads. Diagnostics omit commands and definition values and identify host roots by class and digest. A malicious or stale export can still misrepresent the build. Regenerate in a trusted job and require owner review.

**Authority.** `--verify` checks HEAD and matching worktree policy pins without writing to the repository or cache. The Unreal marker detects inventory drift and confers no authority. Interactive `--write` validates the proposed semantic change and rechecks inputs and the original policy under lock before replacing config alone. Review local pins separately. Ordinary checks never consult the importer.

**Compression.** Bounded target blob reads and captured candidate sources support advisory comparisons. A lexical or work-budget failure yields an unavailable warning. Physical limits and mandatory integrity checks remain independent. No measurements are persisted across PRs.

| Control | Anchor |
|---|---|
| Offline input reduction | `src/goodfence/compdb.py:543` (`import_db`) |
| Descriptor inventory and drift | `src/goodfence/ue.py:331` (`propose_unreal`), `:389` (`verify_unreal`) |
| Append-only comparison and command boundary | `src/goodfence/cpp_import.py:131` (`_merge`), `:267` (`run_cpp_import`) |
| Locked replacement | `src/goodfence/agent/safeio.py:357` (`safe_rmw_repo_file`) |
| Target reads and advisory results | `src/goodfence/compression.py:177` (`_targets`), `:242` (`evaluate_compression`) |

**Evidence.** `test_gf091_s09_integration.py` exercises read-only verification, interrupted edits, policy drift, cache parity and waiver isolation.

## Cross-cutting assumptions

- **Same-UID trust.** Every local control assumes the workstation operator controls writes under their UID. A process running as that UID can rewrite pins, hook state, settings and the interpreter. Local guardrails give fast feedback to cooperative and semi-cooperative agents; they are not a sandbox.
- **Git is data, not code.** Every Git call runs through one spawner that drops inherited `GIT_*` variables and pins an isolated configuration (see the mitigations for surface 1). Repository content never selects a hook, filter, external diff, text conversion or transport.
- **Zero runtime dependencies.** The package imports only the Python standard library, so the runtime supply chain is the interpreter plus Git.
- **Fail closed.** Unreadable, oversized, ambiguous or non-regular inputs produce a refusal, not a pass.

---

## 1. Offline `goodfence check` (worktree / local)

**Entry points.** `goodfence check [--root DIR]` on a working tree; the pre-push hook runs the same check (surface 3).

**Assets.** The four `.goodfence/*.toml` policy files, the ratchet baseline, and the per-worktree pin file (`goodfence-policy-pin.json` under the Git admin dir or private external state).

**Trust boundary.** Zone A. The working tree and its policy files are writable by the agent; the pin and the Git spawner are the local trust anchors.

**Attacker model.** A coding agent editing the worktree. It may loosen policy files, add suppressions or skips, plant symlinks or special files, or add repository Git configuration that tries to run code during a Git read.

**Mitigations.**

| Control | Anchor |
|---|---|
| Check entry point | `src/goodfence/cli_full.py:274` (`cmd_check`) |
| Snapshot evaluation against the loaded policy | `src/goodfence/policy_eval.py:116` (`evaluate_snapshot_against_policy`) |
| Per-worktree pin over policy paths, SHA-256 and mode | `src/goodfence/policy_pins.py:27` (`PIN_REL`), `:55` (`snapshot_worktree_policy_pin`) |
| Pin verification before policy use | `src/goodfence/bootstrap.py:90` (`_verify_policy_snapshot`) |
| Git spawner drops `GIT_*`, sets `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ALLOW_PROTOCOL=""`, no replace objects | `src/goodfence/git_io.py:125` (`_spawn_git`), `:132-138` |
| Isolated flags: `core.hooksPath=/dev/null`, `diff.external=`, `protocol.allow=never` | `src/goodfence/git_io.py:41-44` |
| Preflight rejects system, global and local includes before Git runs. Local checks reject unsafe drivers and alternates and disable configured filter commands | `src/goodfence/git_records.py:311` (`audit_git_admin`) |
| Tree, index and working views reject filters and working-tree encodings for monitored sources, policy and lockfiles. Candidate leases check the complete tree | `src/goodfence/git_io.py:355` (`_audit_attributes`), `src/goodfence/lease_git.py:560` (`_audit_attributes`) |
| Group or world write disqualifies Git executables, candidate directories and non-sticky ancestors | `src/goodfence/git_io.py:99` (`_pinned_git`), `src/goodfence/lease_git.py:89` (`_pinned_git`) |
| Sticky world-writable directories bound discovery and probe remaining ancestors; a sticky dir's own `.git` blocks Stop only when euid/root-owned and backed by a real repo | `src/goodfence/source_io.py:45` (`sticky_temp`), `:48` (`git_ceiling`), `src/goodfence/git_io.py:48` (`_nearest_worktree`), `:942` (`_after_sticky_boundary`) |
| Reject nonportable components and case or NFKC collisions before projection. Fold protected, deny and lockfile guards on every platform | `src/goodfence/git_records.py:111` (`validate_portable_paths`), `src/goodfence/config_values.py:143` (`guard_key`) |
| No-follow, close-on-exec directory and file opens | `src/goodfence/source_io.py:40-41` |
| Widening verbs (`policy accept`, `waive`, `variant add`, `init --force`) need an interactive TTY | `src/goodfence/terminal.py:6` (`_require_interactive_tty`) |

**Evidence.** `test_ratchet_and_cli.py`, `test_hardening.py`, `test_appsec_git_hooks_supply.py`, `test_safe_launch_safeio_hooks.py`, `test_skip_lexer_and_parser_fixes.py`, `test_config_alternates_paths.py`, `test_sticky_and_sec02.py`.

**Non-goals.**
- A same-UID attacker that rewrites the pin, the state directory or the interpreter. Zone B is the hard boundary.
- Detecting semantic weakening that keeps every ratchet metric unchanged.

---

## 2. `goodfence check --ci` (Policy Authority v2)

**Entry points.** `goodfence check --ci --target <ref>` in the bundled CI workflow. Pull-request jobs take the checker, the export verifier and `export/INVENTORY.txt` from the protected base ref (workflow steps "Verify clean-room export inventory & denylist from protected base ref" and "Enforce Policy Authority v2 structural gate"). Push jobs use the checked-out revision's tools.

**Assets.** The protected target tip `T` and its `.goodfence/*.toml` blobs, the merge decision, and the packaged-file inventory.

**Trust boundary.** Zone B. The target `T` sets protected limits. The proposal must also pass its own committed policy on the same date. Candidate content is read as Git objects from the prospective merge tree `P = git merge-tree --write-tree T HEAD`; candidate files are never checked out and no filters run.

**Attacker model.** A malicious pull-request author who controls every candidate byte: policy files, case-folded aliases such as `.Goodfence/`, symlinked or non-regular policy entries, renames, and mixed policy-plus-code changes.

**Mitigations.**

| Control | Anchor |
|---|---|
| `--ci` flag | `src/goodfence/cli_parser.py:56` |
| Protected-target evaluation | `src/goodfence/policy.py:379` (`evaluate_policy_check`) |
| Independent proposal check with an empty diff, active waivers and no rename transport | `src/goodfence/policy_eval.py:266` (`_self_check`) |
| Persisted clone, cycle, suppression and layer rekeys require exact preview bytes. Clone moves also require unique normalized content, consistent roles, stable cycle components and a protected cap | `src/goodfence/clones.py:27` (`content_moves`), `src/goodfence/policy_diff.py:596` (`canonical_rekey`) |
| Bootstrap of an initial policy on a target without `.goodfence/` | `src/goodfence/policy.py:210` (`_evaluate_bootstrap`) |
| Prospective merge tree from objects | `src/goodfence/git_io.py:581` (`compute_prospective_merge_tree`), `:585` (runs `merge-tree --write-tree`) |
| `protected_globs` changes count as loosening in either direction | `src/goodfence/policy_diff.py:663-664` |
| Protected paths mixed with other paths: `goodfence-policy-mixed` | `src/goodfence/policy_layers.py:131` (`_protected_changes`), `:145` |
| Recognized loosening plus any non-`.goodfence/` change: `goodfence-policy-mixed` | `src/goodfence/policy.py:803-805` |

**Evidence.** `test_policy_authority_v2.py`, `test_layers_authority.py`, `test_detector_migration.py`, `test_appsec_git_hooks_supply.py`, `test_export_verifier.py`, `test_d6_merge_closure.py`.

**Non-goals.**
- **Hosting-service configuration.** Operators must enable branch protection on `main`, tag protection rulesets for `v*`, required checks and CODEOWNERS review on the hosting service. Goodfence emits `[OWNER REVIEW REQUIRED]` notices for policy-only PRs. Code alone cannot enforce these settings or the review.
- **Object-store growth.** Computing `P` writes Git objects. Use a disposable checkout when the original object store matters.
- Untrusted Git metadata on a credentialed runner. Use runner-created metadata, or an isolated worker without network or credentials.

---

## 3. `goodfence hook stop`

**Entry points.** The agent Stop hook (`goodfence hook stop`, JSON on stdin) and the opt-in pre-push hook (`goodfence hook pre-push`).

**Assets.** The agent's ability to end a turn with HARD FAIL findings outstanding, the per-turn hook state file, and the workstation's time budget.

**Trust boundary.** Zone A. The hook runs as the operator; the checker runs in a separate interpreter launched by a safe launcher.

**Attacker model.** A looping or adversarial agent. It may send oversized or malformed hook input, retry the same failing state to exhaust the loop caps, or plant a hostile `PYTHONPATH`, cwd module or slow input to subvert or stall the checker.

**Mitigations.**

| Control | Anchor |
|---|---|
| 20 s overall budget with up to 3 identical or 6 total correction requests per turn | `src/goodfence/cli_parser.py:12` (`DEFAULT_STOP_TIMEOUT_S`), `src/goodfence/agent/hook.py:40-41` |
| Host timeout includes ten seconds to kill the checker process group, reap it and deliver a halt | `src/goodfence/agent/attach.py:94` (`stop_config`) |
| 1 MiB payload and state caps | `src/goodfence/agent/hook.py:45-46` |
| One deadline for discovery, input, checker and state | `src/goodfence/agent/hook.py:366` (`run_hook_stop`) |
| Attachment checked before stdin is read | `src/goodfence/agent/hook.py:98` (`_check_worktree_attachment`) |
| Cap enforcement on the recorded digest and total counts | `src/goodfence/agent/hook.py:225` (`_record_block_counts`) |
| Stop binds the team marker and verifies policy presence, modes and bytes against HEAD, index and protected target before and after checking | `src/goodfence/agent/hook.py:289` (`_team_authority`) |
| Private per-session counters locked and atomically replaced outside worktrees and Git administration | `src/goodfence/agent/safeio.py:345` (`mutate_private_state`) |
| Gate refusal remains exit 2 at the cap and on infrastructure failures. Only the host adapter may exit 0 on denial, after writing and flushing the complete `continue=false` response | `src/goodfence/agent/hook.py:371` (`stop_transport`) |
| Pre-push: current worktree only, 120 s deadline | `src/goodfence/agent/hook.py:518` (`run_hook_pre_push`) |
| `PYTHON*` scrubbed except `PYTHONDONTWRITEBYTECODE` | `src/goodfence/agent/launch.py:18` (`build_safe_python_env`) |
| `python -P -m goodfence`, no `sys.path` edits | `src/goodfence/agent/launch.py:28` (`build_safe_cmd`) |
| Empty temporary cwd for the child | `src/goodfence/agent/launch.py:34` (`run_goodfence_subprocess`) |
| Nested deadlines only shrink | `src/goodfence/agent/launch.py:58` (`subprocess_deadline`) |

**Evidence.** `test_safe_launch_safeio_hooks.py`, `test_agent_and_packaging.py`, `test_hook_stop_fail_closed.py`, `test_appsec_git_hooks_supply.py`, `test_hardening.py`.

**Non-goals.**
- An agent that edits hook settings, removes the hook, or kills the hook process.
- Same-UID tampering with hook state or the recorded interpreter.
- Overriding the host’s final decision. A terminal halt requests owner intervention and carries no approval. Zone B still gates the merge.

---

## 4. `goodfence review`

**Entry points.** `goodfence review [--dry-run] [--with <providers>] [--include-context] [--out DIR]`, the operator's private provider configuration, and the optional root-owned `/etc/goodfence/review-policy.toml`.

**Assets.** Credentials in the operator's environment, secrets in the diff or repository, the sealed evidence pack and its digest, the egress destinations, and the integrity of published reports and receipts.

**Trust boundary.** The pack is sealed and secret-cleared locally. Provider processes and remote endpoints sit across the boundary. Their output returns as untrusted data and must pass a strict contract before publication.

**Attacker model.**
- Prompt injection in diff content, file names or comments.
- A hostile or compromised provider response (forged citations, control characters, leaked credentials).
- An attacker who redirects requests through a misconfigured endpoint, DNS rebinding or downgraded TLS. Operator-configured, authenticated HTTPS providers on private or loopback addresses are intentionally supported. They remain subject to TLS certificate verification and administrator origin policy.
- An unprivileged local user who tries to plant the administrator policy.

**Mitigations.**

| Control | Anchor |
|---|---|
| `goodfence-pack/2` schema and deterministic digest | `src/goodfence/review/pack.py:28`, `:166` (`compute_pack_digest`), `:643` (`build_evidence_pack`) |
| `secrets/4` choke point with redacted HMAC diagnostics | `src/goodfence/review/secrets.py:21`, `:503` (`clear`) |
| Credential environment values screened in outbound and inbound bytes | `src/goodfence/review/secrets.py:559` (`check_no_env_leak`), `src/goodfence/review/runner.py:217`, `:225` (`_prepare_outbound`) |
| Administrator policy at `/etc/goodfence/review-policy.toml`: root-owned path chain without group or world write, leaf opened without following symlinks | `src/goodfence/review/egress_policy.py:18`, `:50-59` (`_check_trust`), `:157-165` |
| Strict policy schema; canonical origins only | `src/goodfence/review/egress_policy.py:193` (`load_policy`) |
| Per-provider kind, client and origin authorization | `src/goodfence/review/egress_policy.py:36` (`authorize`) |
| Endpoint validation; forbidden IP ranges | `src/goodfence/review/http_child.py:49` (`_is_forbidden_ip`), `:61` (`validate_endpoint_url`) |
| Connected peer IP rechecked at the socket | `src/goodfence/review/http_child.py:108` (`check_peer_ip`) |
| Verified TLS at 1.2 or higher | `src/goodfence/review/http_child.py:122-124` |
| HTTP requests in an isolated `python -P -m` child | `src/goodfence/review/providers.py:750` |
| Minimal provider environments; credential copied to a fixed slot | `src/goodfence/review/providers.py:310` (`build_cli_env`), `:322` (`build_http_child_env`) |
| Per-pack framing nonce; refusal if a blob contains it | `src/goodfence/review/providers.py:387`, `:392` |
| Provider dispatch | `src/goodfence/review/providers.py:706` (`run_provider`) |
| Untrusted-data system prompt | `src/goodfence/review/contract.py:28` |
| Strict report grammar and citation verifier | `src/goodfence/review/contract.py:224` (`verify_report`) |
| `--out` confined outside Git worktree and admin roots | `src/goodfence/review/runner.py:61` (`_validate_out_dir`) |

**Evidence.** `test_review_pack.py`, `test_review_secrets.py`, `test_review_appsec_egress.py`, `test_review_appsec_data.py`, `test_review_providers.py`, `test_review_contract.py`, `test_review_runner.py`.

**Non-goals.**
- Retention, training or logging on the provider side once a request is sent.
- Same-UID filesystem reads by CLI providers. Client isolation labels describe the execution controls in use; client options alone do not restrict arbitrary same-UID access (see SECURITY.md).
- Semantic correctness of findings. The contract checks format and citations, not truth.

---

## 5. `goodfence impact`

**Entry points.** `goodfence impact` (Git history report), `--enable-local`, `--disable-local`, `--reset-local`, and `--export-anonymous`. Local counting also observes `goodfence check` when consent is on.

**Assets.** Repository history read locally, and opt-in local counts under the state directory (`~/.local/state/goodfence/impact` by default, or `$XDG_STATE_HOME` / `$GOODFENCE_STATE_DIR`).

**Trust boundary.** Zone A, entirely local. Goodfence has no network path for impact data. The anonymous export is a line on stdout that the operator copies by hand.

**Attacker model.** A repository or environment that tries to enable counting without consent, to grow history reads without bound, to plant counts state inside a checked tree, or to leak paths or host details through export errors.

**Mitigations.**

| Control | Anchor |
|---|---|
| Bounds: 256 default and 1024 max commits, 1 MiB blob, 16 MiB total, 10 s | `src/goodfence/impact.py:41` |
| History through the isolated Git spawner (no network transport) | `src/goodfence/impact.py:50`, `:85` (`history`) |
| `CI` or `GOODFENCE_NO_LOCAL_METRICS` vetoes local counts | `src/goodfence/impact.py:284-285` (`env_veto`) |
| `.goodfence-no-local-metrics` marker in the worktree or HEAD vetoes | `src/goodfence/impact.py:40`, `:287` (`repo_veto`) |
| `--enable-local` needs an interactive TTY | `src/goodfence/impact.py:385` |
| State resolved outside worktrees; never inside the checked root | `src/goodfence/agent/safeio.py:165` (`state_dir_path`), `src/goodfence/impact.py:304` (`_open`) |
| Anonymous card is bucketed and at most 128 bytes | `src/goodfence/impact.py:438-445` (`card`) |
| Every export failure prints one fixed line with no paths | `src/goodfence/impact.py:43` (`CARD_FAIL`), `:500`, `:517` |

**Evidence.** `test_impact_history.py`, `test_impact_local.py`.

**Non-goals.**
- Any transmission. None exists; the export is a manual copy.
- Hiding the existence of local counts from a same-UID process.

---

## Release supply chain

### Entry points

Pushing a `v*` tag triggers the release pipeline in `.github/workflows/release.yml`. A manual `workflow_dispatch` runs only the build as a dry run. It skips tag verification, CI, attestation and publication.

### Attacker model

A contributor may try to release an unreviewed commit, substitute a build dependency, or slip unexpected files into a distribution. An attacker who can alter a download may replace both artifacts and checksums. Consumers rely on the workflow identity and attested digests to authenticate the wheel and sdist.

### Artifacts

Each GitHub Release carries exactly four files:

| File | Content |
|---|---|
| `goodfence-<V>-py3-none-any.whl` | Wheel |
| `goodfence-<V>.tar.gz` | Source distribution |
| `goodfence-<V>.cdx.json` | CycloneDX 1.6 JSON SBOM. It lists both artifacts with hashes, zero runtime dependencies, and the hashed build closure as `excluded` components. |
| `SHA256SUMS.txt` | SHA-256 of the three files above |

### Pipeline

1. **Tag.** The workflow requires a signed, annotated `v<MAJOR>.<MINOR>.<PATCH>` tag whose version matches the package and whose commit is reachable from `main`.
2. **`build`** (`contents: read`, no OIDC token). Builds wheel and sdist twice from hash-pinned build constraints with `SOURCE_DATE_EPOCH` set and requires byte-identical output. Runs the Zone C verifier against `export/INVENTORY.txt`, generates the SBOM twice and compares the results, then writes `SHA256SUMS.txt`.
3. **`attest`** (`id-token: write`, `attestations: write`; no checkout and no repository code). Re-checks the four-file set and `SHA256SUMS.txt`, then uses `actions/attest@v4.2.2` to record SLSA build provenance and the CycloneDX SBOM for the wheel and sdist.
4. **`publish`** (`contents: write` only, no OIDC token). Re-checks the sums and creates a **draft** release (`gh release create --draft`). The owner publishes the draft by hand.

Only `attest` can mint an OIDC token, and it cannot write repository contents. Only `publish` can write contents, and it cannot mint tokens.

### Verifying a release

GitHub CLI 2.49 or later is required; older versions lack `gh attestation`.

```sh
sha256sum -c --strict SHA256SUMS.txt

# Build provenance (repeat for the sdist)
gh attestation verify goodfence-<V>-py3-none-any.whl \
  --repo st-n/goodfence \
  --signer-workflow st-n/goodfence/.github/workflows/release.yml

# SBOM attestation
gh attestation verify goodfence-<V>-py3-none-any.whl \
  --repo st-n/goodfence \
  --signer-workflow st-n/goodfence/.github/workflows/release.yml \
  --predicate-type https://cyclonedx.org/bom
```

`SHA256SUMS.txt` detects corruption only; it is not signed. Authenticity comes from the attestations, which bind the wheel and sdist digests to the release workflow.

### Export verifier scope

Artifacts are read by the format their extension names: `.whl` as ZIP, `.tar.gz` as gzip then tar. ZIP readers that search from the end of any file are also covered. Data hidden in DEFLATE encoding choices that no such reader extracts is out of scope; the double-build `cmp` covers it.

### Evidence

`tests/test_release_supply_chain.py` checks the release workflow and SBOM generation. `tests/test_export_verifier.py` exercises the inventory and denylist checks on built and modified distributions.

### Repository-level controls (outside the code tree)

Operators must enable these controls on the hosting service. Repository code alone cannot enforce or verify the branch and tag protection rulesets.

- branch protection on `main`: required pull requests and checks, CODEOWNERS review, and no force-push or deletion;
- a tag ruleset on `v*`: owner-only creation, with update and deletion blocked;
- a `release` environment with a required reviewer, limited to `v*` tags. For a solo owner, "Prevent self-review" stays off so the owner can approve their own release;
- the owner's tag-signing key registered with the hosting service, so signed tags show as verified.

**Non-goals.** Compromise of the hosting service, of its OIDC issuer or transparency log, or of the owner's account and signing key. Package-index publication is not part of this pipeline.
