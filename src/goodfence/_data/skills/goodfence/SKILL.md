---
name: goodfence
description: Polyglot structural ratchet, SARIF 2.1.0 gate, and blind multi-provider review CLI (`goodfence`) across 11 language IDs.
---

# Goodfence Skill

Use the installed `goodfence` CLI (`goodfence doctor` to verify health) before judging code quality, gating a branch, or refactoring structural debt.

## 1. Non-Negotiable Rules
- **NEVER edit `.goodfence/` files** (`config.toml`, `baseline.toml`, `variants.toml`, `waivers.toml`) or add waivers/variants to make a check pass. Policy loosening (including removing languages or script `gate_commands`, adding `allow_suppressions` or `[hooks] allow_orphan_refs`, enabling `[lockfiles.cargo]` permissions, or changing monitored lockfile paths) is blocked when mixed with code or lockfile changes (`goodfence-policy-mixed`), all `goodfence-lease-*` and `goodfence-lockfile-*` rules are non-waivable, and local policy overrides require an interactive owner TTY (`goodfence waive` / `goodfence variant add` / `goodfence policy accept`).
- **Task leases do not replace full structural checks:** `goodfence lease-check --lease PATH` is a fast, standalone scope check that verifies only touched files against an out-of-tree lease; it does **not** run clone, cycle, suppression, layer, skip, script, or Cargo lockfile ratchets. Always run `goodfence check` (or `goodfence check --lease PATH`) for full structural enforcement.
- **Fail closed on git history:** `goodfence check` requires a protected target ref (`--target`, `.goodfence/config.toml`, or `origin/HEAD`) and refuses shallow clones (exit 2). In CI (`--ci`), `--target` must be explicit.
- **No silent test skips or hidden script failures.** Added skip directives such as `#[ignore]`, `@pytest.mark.skip`, `test.skip`, `[Ignore]`, and `@Disabled` need a `reproducer:` string in the attribute or call to pass `goodfence-test-skip-added`. In JS/TS, `reproducer:` must be a string literal passed as a direct call argument. For `GTEST_SKIP`, the scanner accepts a string in the call or in the streamed message, e.g. `GTEST_SKIP() << "reproducer: issue-123";`. Comments do not qualify. In enabled `shell` and `powershell` scripts, never mask failing test/lint commands (`|| true`, `exit 0`, `-ErrorAction SilentlyContinue`, empty `catch`), which fail `goodfence-gate-bypass-added`, or widen suppressions (`goodfence-script-suppression-widened`).
- **Canonicalized skips and suppressions.** Skip and suppression scanners canonicalize Python NFKC/fullwidth names, JS/TS `\u` escapes and computed members on `test`/`it`/`describe`/`this` (e.g. `test['skip']`, `this['skip']()`), C# `\u`/`\U` escapes and leading `@`, Rust raw `r#` identifiers, and Kotlin/Swift backtick names.
- **Sticky Stop fail-closed rule.** Running `goodfence hook stop` inside a sticky world-writable (`1777`) subdirectory of a Git repo—or a sticky directory containing an owner/root-owned real repository (`HEAD` or `gitdir:`)—fails closed rather than treating the directory as outside Git.
- **Keep tests active.** GoogleTest `DISABLED_` suite or test names and focused JS/TS tests (`.only` on `test`, `it`, or `describe` chains, plus `fit` and `fdescribe`) always fail the added-skip check.
- **Refactor, never silence:** Never add `#[allow(...)]`, `# noqa`, `// NOLINT`, `@ts-ignore`, `# shellcheck disable=...`, or `[SuppressMessage(...)]` to turn checks green; suppression ceilings ratchet monotonically downward.

## 2. Routing by Task

| Task | Command | Notes |
|---|---|---|
| Check install & repo health | `goodfence doctor` | Prints concise `OK/WARN/FAIL` lines; exits `1` on `FAIL`. |
| Attach a repo locally | `goodfence attach . --target origin/main` | Writes local `.goodfence/config.toml`, excludes `/.goodfence/` in `.git/info/exclude`, pins policy, and runs `init` (or joins an existing tracked baseline). |
| Check task scope (fast path) | `goodfence lease-check --root . --lease /path/to/lease.toml` | Fast out-of-tree scope check only (staged, unstaged, untracked vs lease `base`); does **not** run structural or Cargo ratchets. |
| Gate branch quality (+ optional lease) | `goodfence check --root . [--lease /path/to/lease.toml]` | Enforces clones, Tarjan SCC cycles (`python`/`rust`/`jsts` gated by default), suppressions, file size, dated waivers, diff test-skips, opt-in script and `[lockfiles.cargo]` ratchets, and optional task-scope lease. |
| Enforce CI policy authority | `goodfence check --ci --target origin/main` | Evaluates the prospective merge tree against target-tip policy; rejects mixed code + policy loosening. |
| Check current commit as pre-push | `goodfence hook pre-push --head` | Evaluates `HEAD` as an immutable pushed commit against the target branch. |
| Emit SARIF 2.1.0 | `goodfence check --ci --target origin/main --format sarif --output out.sarif` | Deterministic SARIF 2.1.0 with `goodfence/v1` fingerprints (atomic write, refuses symlinks/dirs). |
| Dry-run evidence pack (sandbox-safe) | `goodfence review --root . --target origin/main --dry-run` | Seals `goodfence-pack/2`, runs `secrets/4`, checks budget/omitted, prints deterministic digest, sends nothing (works offline / `--unshare-net`). |
| Run blind multi-provider review (host/CI) | `goodfence review --root . --target origin/main --with NAME[,NAME...]` | Dispatches providers from `~/.config/goodfence/providers.toml` (`0600`) in blind isolation and writes `review-receipt.json` outside git dirs. |
| Blind review plus Round-2 adjudication (host/CI) | `goodfence review --root . --target origin/main --with A,B[,C] --arbitrate NAME` | Needs at least two distinct `--with` providers and an `openai-compat` adjudicator that egress policy authorizes. Candidates are shuffled, scrubbed of provider identity and quoted as untrusted lines (`goodfence-arbitration/1`); the adjudicator can adopt, modify or reject but can never lower the exit code, and the receipt becomes `receipt/3` with an `arbitration` object. Same-model self-arbitration is refused unless `--allow-self-arbitration`. |
| Choose the upgrade path | `goodfence upgrade` | Offline advisor: detects uv, pipx, Scoop, WinGet, Homebrew or a standalone build, prints the matching upgrade steps and ends with `goodfence skills install`. Never downloads, spawns or sends anything; exits `2` in a Git checkout or unknown install. |
| Prepare a bug report | `goodfence bug-report [--crash] [--repro FILE]` | Prints a redacted, closed-schema `goodfence-bug/1` bundle (no paths, messages or source; `--repro` adds only a SHA-256) and a pre-filled issue URL. It sends nothing and opens nothing: show the user the bytes and let them decide whether to submit. |
| Inspect structural hotspots | `goodfence report --root .` | Ranked clones, SCC cycle paths, unresolved edges, suppressions, and largest files. |
| Lock in structural wins | `goodfence accept --root .` | Monotonically tightens `.goodfence/baseline.toml` — never loosens any bound. |
| Canonicalize baseline | `goodfence migrate --root .` | Validates and canonicalizes `.goodfence/baseline.toml`, keeping its detector tag (rejects unknown detector tags). Changing the unit (`--detector goodfence/2`) is an owner act: never run it yourself. |

## 3. Escalation to Owner
- If `goodfence check` flags a genuine intentional clone variant, temporary migration waiver, or authorized `Cargo.lock` dependency update (for example enabling `allow_version_change = true` under `[lockfiles.cargo]`), stop and report the exact `rule`, `file:line`, and `symbol` to the owner rather than editing `.goodfence/`.
- In team CI workflows, legitimate policy loosening (including `[lockfiles.cargo]` permission grants) lands in a standalone owner-reviewed policy PR first, followed by the code or lockfile update PR, then a tightening PR restoring stricter permissions.

## 4. After `goodfence attach` (next steps)
`goodfence attach` and `goodfence skills install` print this to stderr; some agents discard stderr, so it is repeated here:
- Stop hook: `goodfence hook stop-config --host claude-code`, `goodfence hook stop-config --host codex`, or `goodfence hook stop-config --host antigravity` prints the host configuration to add.
- Pre-push gate: see `goodfence attach --help` (`--pre-push`).
- Local counts: `goodfence impact --enable-local` is optional, off by default and never uploaded. A person must run it in a terminal; never run it yourself. It has no network code path.
- The public CI Scoreboard is a separate opt-in: it needs a committed `.goodfence/scoreboard.toml` **and** a manual `workflow_dispatch`, and neither setting turns on the other. Local counts never feed it, and enabling or disabling local counts never changes it. Never create the scoreboard file, dispatch the workflow or run `scoreboard-delete` yourself; those are owner acts.
