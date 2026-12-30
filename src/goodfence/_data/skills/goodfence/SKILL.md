---
name: goodfence
description: Polyglot structural gate, SARIF 2.1.0 checker, and offline review-pack CLI (`goodfence`) across 11 language IDs.
---

# Goodfence Skill

Run `goodfence` (`goodfence doctor` to verify health) before judging code quality, gating a branch, or refactoring structural debt.

## 1. Non-Negotiable Rules
- **NEVER edit any file in `.goodfence/`** to pass a check. Policy loosening (removing languages or `gate_commands`, adding `allow_suppressions` or `[hooks] allow_orphan_refs`, loosening `[tests.integrity]`, `[ci]`, `[ci.required]`, or `[lockfiles.cargo]`) emits `goodfence-policy-loosened`; linter-config edits emit `goodfence-policy-mixed`. `goodfence-lease-*` cannot be approved. Owners approve findings via `goodfence accept` at a TTY or a CI approval comment, and an approval ends when the finding changes (for settings and the like, with any later change); never run `goodfence accept` yourself.
- **Task leases do not replace full checks:** `goodfence lease-check --lease PATH` checks touched paths against an out-of-tree lease only. Always run `goodfence check` (or `goodfence check --lease PATH`) for full structural enforcement.
- **Git history:** `goodfence check` uses an explicit `--target` first and requires it with `--ci`. Otherwise, if the change or the remote's default branch uses `schema = 2`, the remote's fetched default branch counts. With `schema = 1` or no remote, goodfence tries the target from `goodfence attach` first, then the remote’s team policy, then the policy in the change. A shallow clone missing the needed commit gives exit `2`. If `check` says that it compares with another branch than the policy names, tell the owner: for a policy that is only on `develop`, `git remote set-head origin develop` helps. With several remotes, the one to merge into has to be called `origin` or `upstream`.
- **No silent test skips or hidden script failures.** Never skip an existing test. Only a newly added test in Python, Rust, C#, Kotlin or Swift may be skipped, with a reason that begins with `reproducer:` in the mark right above it (e.g. `#[ignore = "reproducer: ..."]`, `@pytest.mark.skip(reason="reproducer: ...")`, `[Ignore("reproducer: ...")]`, `@Disabled("reproducer: ...")`); comments do not qualify. A skip in the body of a test, on its class, module or one of its rows, and each skip in JavaScript, TypeScript or C++, needs the owner. Never use `DISABLED_` (GoogleTest) or focused JS/TS tests (`.only`, `fit`, `fdescribe`). In enabled `shell`/`powershell` scripts, never mask failing gate commands (`|| true`, `exit 0`, `-ErrorAction SilentlyContinue`, empty `catch` -> `goodfence-gate-bypass-added`) or widen suppressions (`goodfence-suppression-grown`).
- **Test integrity and default-on CI gates.** `[tests.integrity]` (`oracle_globs`, `junit_enabled`) enforces `goodfence-test-oracle-touched` and `goodfence-test-unexecuted` (with `--junit PATH`; skipped on `pre-push`, Stop omits `--junit`), alongside `goodfence-test-gutted`, `goodfence-test-weakened` and `goodfence-test-removed`. Default-on `[ci]` (`workflows`, `scripts_json`, `makefiles`, `config_slices`; optional `required_commands` under `[ci]` or `[ci.required]`, never both) checks workflows, `package.json` `scripts`, `Makefile`/`justfile`, and canonical linter configs (`goodfence-ci-gate-removed`, `goodfence-ci-required-missing`, `goodfence-policy-mixed`).
- **Refactor, never silence:** Never add `#[allow(...)]`, `# noqa`, `// NOLINT`, `@ts-ignore`, `# shellcheck disable=...`, or `[SuppressMessage(...)]`; new suppressions fail against the target branch (`goodfence-suppression-grown`).
- **Sticky Stop fail-closed rule.** Inside a sticky world-writable (`1777`) directory, `goodfence hook stop` fails closed in repositories that use goodfence and stays silent in repositories that do not.

## 2. Routing by Task

| Task | Command | Notes |
|---|---|---|
| Check install & repo health | `goodfence doctor [--install]` | Prints `OK`/`WARN`/`FAIL`; exits `1` on `FAIL`. `--install` checks install and packaged resources only. |
| Set up Stop hooks | `goodfence setup [--host ID] [--scope user\|project] [--apply\|--remove\|--rollback] [--accept-plan SHA256]` | Defaults to a read-only plan (`plan-sha256`); mutating requires `[y/N]` or `--accept-plan`. Auto-splices Tier 1 hooks (`claude-code`, `codex`, `antigravity`); for Tier 2 it prints a new entry and completes or renews one that is there. On Linux and macOS run `goodfence skills install` separately. Windows user setup also installs or updates the skill for selected hosts. |
| Test Stop hook | `goodfence hook test --host ID [--preview] [--shell SHELL]` | Verifies the configured command in an isolated temp repo (clean → planted skip → block → fix → allow). |
| Attach a repo locally | `goodfence attach . --target origin/main` | Writes local `schema = 2` `.goodfence/config.toml` and excludes `/.goodfence/` in `.git/info/exclude`; blocks checks with `goodfence-policy-drift` until an owner runs `goodfence accept` (or joins tracked policy). |
| Check task scope (fast) | `goodfence lease-check --root . --lease PATH` | Scope check only (staged, unstaged, untracked vs lease `base`); skips structural and lockfile checks. |
| Gate branch quality | `goodfence check --root . [--lease PATH] [--junit PATH]` | Checks copies, cycles (`python`/`rust`/`jsts` gated by default), suppressions, file size, test skips/integrity, `[ci]` gates/slices, opt-in scripts/layers/`[lockfiles.cargo]`, and optional lease. |
| Enforce CI authority | `goodfence check --ci --target origin/main [--junit PATH] [--approvals FILE]` | Evaluates the prospective merge tree against target-branch policy. All commands in `goodfence --help` run in this one program. |
| Check commit as pre-push | `goodfence hook pre-push --head` | Evaluates `HEAD` as an immutable commit against the target branch. |
| Emit SARIF 2.1.0 | `goodfence check --ci --target origin/main --format sarif --output out.sarif` | Deterministic SARIF 2.1.0 with `goodfence/v1` fingerprints (atomic write, refuses symlinks/dirs). |
| Build offline review pack | `goodfence review pack --root . --target origin/main [--out DIR] [--dry-run]` | Screens included text for secrets (exit `3` on detection or a missing required body). Check `not shown` even on exit `0`. Non-text assets and submodules have no body scan. This includes non-program UTF-16 without a byte order mark if an early zero byte looks binary and the other side is binary or absent. Prints the `goodfence-pack/2` digest and optionally writes `0400` files in a private `0700` directory outside Git roots. No network calls. |
| Upgrade advisor | `goodfence upgrade` | Offline: prints matching upgrade steps and `goodfence skills install`; never downloads or sends anything; exits `2` for a binary inside a Git checkout or unknown install. |
| Prepare bug report | `goodfence bug-report [--crash] [--repro FILE]` | Prints redacted `goodfence-bug/1` JSON (`--repro` adds SHA-256 only) and an issue URL; sends and opens nothing. Show the user the text and let them decide whether to submit. |
| Inspect hotspots | `goodfence report --root .` | Ranked clones, cycles, unresolved edges, suppressions, and largest files. |
| Owner commit approval | `goodfence accept [--forget]` | Owner TTY approves findings of the last commit or a local policy; `--forget` clears approvals. Never run it yourself. |
| Upgrade v1 policy | `goodfence migrate [--root DIR] [--write]` | Previews or (`--write`) converts a `schema = 1` policy to `schema = 2`. Never run `--write` yourself. |

## 3. Escalation to Owner
- If `goodfence check` flags a finding that should stand (for example an authorized `Cargo.lock` change or policy edit), stop and report `rule`, `file:line`, and `symbol` to the owner rather than editing any file in `.goodfence/`.

## 4. Owner-Only Features
- Stop hooks: `goodfence hook stop-config --host claude-code`, `goodfence hook stop-config --host codex` or `goodfence hook stop-config --host antigravity`.
- Pre-push gate: see `goodfence attach --help` (`--pre-push`).
- Local impact counts: `goodfence impact --enable-local` is off by default, never uploaded, and requires an interactive terminal; never run it yourself.
- Public CI Scoreboard: separate opt-in (`.goodfence/scoreboard.toml` plus manual `workflow_dispatch`); local counts never feed it. Never create `.goodfence/scoreboard.toml` or dispatch its workflow yourself.
