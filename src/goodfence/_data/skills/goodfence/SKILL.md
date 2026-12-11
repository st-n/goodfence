---
name: goodfence
description: Zero-dependency polyglot structural ratchet, SARIF 2.1.0 gate, and blind multi-provider review CLI (`goodfence`) across Rust, Python, C/C++, C#, JS/TS, Swift, and Kotlin.
---

# Goodfence Skill

Use the installed `goodfence` CLI (`goodfence doctor` to verify health) before judging code quality, gating a branch, or refactoring structural debt.

## 1. Non-Negotiable Rules
- **NEVER edit `.goodfence/` files** (`config.toml`, `baseline.toml`, `variants.toml`, `waivers.toml`) or add waivers/variants to make a check pass. Policy loosening is blocked when mixed with code changes (`goodfence-policy-mixed`), and local policy overrides require an interactive owner TTY (`goodfence waive` / `goodfence variant add` / `goodfence policy accept`).
- **Fail closed on git history:** `goodfence check` requires a protected target ref (`--target`, `.goodfence/config.toml`, or `origin/HEAD`) and refuses shallow clones (exit 2). In CI (`--ci`), `--target` must be explicit.
- **No silent test skips.** Added skip directives such as `#[ignore]`, `@pytest.mark.skip`, `test.skip`, `[Ignore]`, and `@Disabled` need a `reproducer:` string in the attribute or call to pass `goodfence-test-skip-added`. For `GTEST_SKIP`, the scanner accepts a string in the call or in the streamed message, e.g. `GTEST_SKIP() << "reproducer: issue-123";`. Comments do not qualify.
- **Keep tests active.** GoogleTest `DISABLED_` suite or test names and focused JS/TS tests (`.only` on `test`, `it`, or `describe` chains, plus `fit` and `fdescribe`) always fail the added-skip check.
- **Refactor, never silence:** Never add `#[allow(...)]`, `# noqa`, `// NOLINT`, or `@ts-ignore` to turn checks green; suppression ceilings ratchet monotonically downward.

## 2. Routing by Task

| Task | Command | Notes |
|---|---|---|
| Check install & repo health | `goodfence doctor` | Prints `<= 15` `OK/WARN/FAIL` lines; exits `1` on `FAIL`. |
| Attach a repo locally | `goodfence attach . --target origin/main` | Writes local `.goodfence/config.toml`, excludes `/.goodfence/` in `.git/info/exclude`, pins policy, and runs `init` (or joins an existing tracked baseline). |
| Gate branch quality | `goodfence check --root .` | Enforces clones, Tarjan SCC cycles (`python`/`rust`/`jsts` gated by default), suppressions, file size, dated waivers, and diff test-skips. |
| Enforce CI policy authority | `goodfence check --ci --target origin/main` | Evaluates the prospective merge tree against target-tip policy; rejects mixed code + policy loosening. |
| Emit SARIF 2.1.0 | `goodfence check --ci --target origin/main --format sarif --output out.sarif` | Deterministic SARIF 2.1.0 with `goodfence/v1` fingerprints (atomic write, refuses symlinks/dirs). |
| Dry-run evidence pack (sandbox-safe) | `goodfence review --root . --target origin/main --dry-run` | Seals `goodfence-pack/2`, runs `secrets/4`, checks budget/omitted, prints deterministic digest, sends nothing (works offline / `--unshare-net`). |
| Run blind multi-provider review (host/CI) | `goodfence review --root . --target origin/main --with NAME[,NAME...]` | Dispatches providers from `~/.config/goodfence/providers.toml` (`0600`) in blind isolation and writes `review-receipt.json` outside git dirs. |
| Inspect structural hotspots | `goodfence report --root .` | Ranked clones, SCC cycle paths, unresolved edges, suppressions, and largest files. |
| Lock in structural wins | `goodfence accept --root .` | Monotonically tightens `.goodfence/baseline.toml` — never loosens any bound. |
| Canonicalize baseline | `goodfence migrate --root .` | Validates and canonicalizes `.goodfence/baseline.toml`, keeping its detector tag (rejects unknown detector tags). Changing the unit (`--detector goodfence/2`) is an owner act: never run it yourself. |

## 3. Escalation to Owner
- If `goodfence check` flags a genuine intentional clone variant or temporary migration waiver, stop and report the exact `rule`, `file:line`, and `symbol` to the owner rather than editing `.goodfence/`.
- In team CI workflows, legitimate policy loosening lands in a standalone owner-reviewed policy PR first, followed by the code PR.
