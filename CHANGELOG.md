# Changelog

All notable changes to `goodfence` are documented in this file.

## [0.4.0] - 2026-12-10

Zero-dependency Python 3.11+ stdlib release adding blind multi-provider `goodfence review` (Evidence Pack v2, `secrets/2`, strict `goodfence-review/1` contract verification) and deterministic SARIF 2.1.0 output (`goodfence check --format sarif --output`). Detector tag remains `goodfence/1` (Detector `/2` moves to `v0.5.0`).

### Added
- **Secret scanner (`goodfence.review.secrets`, `secrets/2`):**
  - Whole-buffer unchunked scan with opaque `Cleared` wrapper and hard 8 MiB refusal ceiling (zero override flag).
  - 11 possessive-quantifier rules (`aws`, `github`, `anthropic`, `openai`, `google`, `stripe`, `slack`, `pem`, `age`, `jwt`, and `url-cred` with exact placeholder and `user == pass` filtering).
  - Redacted `SecretRefusal` diagnostics (rule, entry, line, match SHA-256 — never secret bytes), optional `0600` open-fd SHA-256 allowlist (`~/.config/goodfence/review-allowlist.txt`), and `check_no_env_leak()` rejecting reports containing configured env values `>= 8` bytes.
- **Deterministic Evidence Pack v2 (`goodfence.review.pack`, `goodfence-pack/2`):**
  - Blob-built between `merge-base(head, target)` and `head` via `git diff --raw -z --no-renames --no-abbrev`, sorted by raw path with context entries after.
  - Per-side classification (`absent`, `gitlink`, `text`, `symlink`, `binary`), `same_blob` deduplication, size preflight via `git cat-file --batch-check` with bounded 8 KiB streaming peek classifying oversize binaries into `non_text[]` (`exit 0`) while oversize text lands in `omitted[]` (`exit 3`, never fully read; empty required set -> exit `0`).
  - Budgeted phases (`2 MiB`, `400` files including `MANIFEST.json`): head bodies, base bodies (smallest first), literal-pathspec `-c core.quotePath=false --text` patch (whole or absent), and bounded text-filtered `git grep -a` symbol context (overriding `.gitattributes -diff`; `40` symbols, `> 25` text hits dropped, `3` files/symbol, cap `20` files / `256 KiB`).
  - Single choke point passing every raw path, stored body, `patch`, and `MANIFEST.json` through `secrets.clear()`, sealed with a deterministic length-prefixed SHA-256 digest.
- **Strict report contract (`goodfence.review.contract`, `goodfence-review/1`):**
  - CRLF-folded strict line grammar (`<= 64 KiB`, strict UTF-8) with `FINDING ... END_FINDING` blocks (`<= 4000` bytes; nested `FINDING`/`RESULT:` treated as literal text), citation validation (including `same_blob` base -> head and `0-0` on 0-line files), mandatory `CHECKED` coverage in both `FINDINGS` and `NO_FINDINGS` branches, and fixed untrusted-data review prompt with recorded SHA-256.
- **Private provider loader, CLI adapters & isolated HTTP child (`goodfence.review.{providers,http_child}`):**
  - Loads `~/.config/goodfence/providers.toml` (`schema = 2`) strictly via `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + `fstat` `0600`/`0400` + owner-safe parent check + `secrets.clear()` over both raw bytes and decoded `model`/`argv`/`base_url` fields (literal keys -> exit `2`, unknown keys rejected, nothing read from `.goodfence/`).
  - Locked `claude` (`isolation = "client"`), `codex` (`isolation = "none"`), and `gemini` (`--approval-mode=plan --output-format text -p ""`, setting `GEMINI_CLI_TRUST_WORKSPACE=true` for the fresh `0700` pack directory, `isolation = "none"`) invocations plus hardened `custom` CLI adapters (`argv` strictly from `0600`/`0400` `~/.config/goodfence/providers.toml`, `shell=False`, fixed `argv[0]`, single-pass `{model}` / `{pack_dir}` / `{out_file}` validation without `str.format`, NUL-byte rejection, stdout or `O_NOFOLLOW | O_NONBLOCK` regular-file `{out_file}` readback, `isolation = "none"`), all with minimal env allowlists (`CLAUDECODE` never leaked), private `0700` pack copies with read-only-safe teardown, single `time.monotonic()` deadline with `os.killpg(SIGKILL)`, `64 KiB + 1` cap, and clean `client-not-found` diagnostics.
  - Pure `http.client` child (`python -P -m goodfence.review.http_child` via `agent/launch.py`, env adding only `api_key_env`): no redirects, no proxies, default TLS, strict HTTPS / loopback-IP URL checks + post-connect peer IP recheck, nonce-framed pack blobs, `read1(16384)` 256 KiB cap, and enum-only diagnostics.
- **Concurrent blind review runner & CLI (`goodfence.review.runner`, `goodfence review`):**
  - `goodfence review --with NAME[,NAME...] [--root DIR] [--target REF] [--out DIR] [--timeout SEC=120] [--dry-run]`.
  - Offline `--dry-run`, `--out` and default state-dir confinement strictly outside all worktree toplevels, worktree gitdir, and common gitdir (`0700`, `O_NOFOLLOW | O_EXCL` `0600` files, defaulting to state dir `reviews/<digest16>/`), concurrent blind `ThreadPoolExecutor` dispatch, post-completion clearing & verification, `goodfence-review-receipt/1` output, and exact `2, 3, 1, 0` exit-code precedence.
- **SARIF 2.1.0 output & stable producer anchors (`goodfence.sarif`, `goodfence check --format sarif --output`):**
  - Full SARIF 2.1.0 schema with percent-encoded `%SRCROOT%` URIs, sorted rules, `goodfence/v1` fingerprints built from distinct producer `Finding.anchor` values across all ratchets, clean emitter-side merging of identical `(rule, anchor)` pairs, atomic symlink-safe `--output` via `safeio.safe_write_output_file`, and valid `executionSuccessful: false` SARIF output on fatal `rc=2` errors (with `--json` alias and v0.3.0 text/JSON schemas preserved).

### Changed
- SCC cycles render as `{a, b, c} (N modules)` without fabricating import edges, and `goodfence report --json` drops `cycles.<pkg>.paths`.
- CI isolates candidate artifact builds into `build-artifacts`, runs `protected-gates` on a fresh runner without executing candidate build metadata or bootstrap fallbacks (failing closed if the base ref lacks trusted verifier/checker files), uses version-normalized `export/INVENTORY.txt` entries (`<VERSION>`), and scans raw archive/container bytes plus ZIP directory payload headers in `scripts/verify_export.py` (`<= 300` lines, unjoined).

### Fixed
- Gate `_can_start_js_regex` self-closing `/>` guard on `jsx=True` so `.ts` regex literals beginning with `/>` are lexed as `REGEX`.
- Use injective `os.fsdecode` (`surrogateescape`) keys in `walk_repo_files` and raw-byte percent-encoding (`quote_from_bytes`) in SARIF URIs so distinct invalid-UTF-8 and literal-backslash POSIX filenames never collide or alias.

### Planned (`0.5.0`)
- Detector `goodfence/2` migration path, LIS alignment, k-gram seeds with content-sorted chains, and parser refinements.

## [0.3.0] - 2026-12-09

Initial public open-source release under the Apache-2.0 license as a single, zero-dependency, Python stdlib-only distribution (`goodfence`).

### Added
- **Single-package zero-dependency CLI (`goodfence`):** Consolidated structural ratchet (`init`, `check`, `accept`, `waive`, `variant`, `policy`, `report`, `migrate`) and agent integration (`attach`, `doctor`, `hook`, `skills`) into one stdlib-only package with bundled `SKILL.md` loaded via `importlib.resources`.
- **Policy Authority v2 (`--ci` & local team enforcement):**
  - Loads protected 4-file policy (`.goodfence/{config,baseline,variants,waivers}.toml`) in one batched git lookup from target tip `T` and evaluates the prospective merge tree `P` via `git merge-tree --write-tree T HEAD`; non-CI `check` diffs working-tree changes against `git merge-base HEAD <target>` so stale-branch commits on `main` never produce reverse diffs while still enforcing team Policy Authority against local tampering.
  - Ignores worktree `mode = "local"` overrides whenever the protected target tip declares `mode = "team"`.
  - Enforces case-folding `.goodfence` alias checks (`goodfence-policy-alias`) and regular-file-only policy entries (`100644`/`100755`), failing closed on unreadable directories or missing git blobs.
  - Validates first-time onboarding bootstrap against fresh `init` (`goodfence-bootstrap-inconsistent`).
  - Compares effective post-default policy values with whole-package `git diff -M90%` rename remapping (tolerating small self-import updates inside whole-package directory moves while ensuring single-file moves never transfer package-level caps); classifies any clone-family member change as loosening while allowing full family retirement; hard-fails mixed code + loosening (`goodfence-policy-mixed`), emits owner-review notices for policy-only loosening, and dual-checks non-loosening changes against both `pT` and `pP`.
  - Tracks fail-closed per-worktree SHA-256 + mode pins in `--mode local` (`goodfence-policy-drift` on missing, malformed, or mismatched pins) via one unified pin path resolver (`goodfence-policy-pin.json` inside validated worktree git dir, or owner-safe `0700` `$XDG_STATE_HOME/goodfence/pins/` fallback for submodules and `--separate-git-dir` checkouts), with interactive TTY `goodfence policy accept`, `policy status`, and per-file pin updates in `accept`/`migrate`/`waive`/`variant add`.
- **Monotonic cycle & suppression ratchets:**
  - Enforces per-module protected `acyclic` sets, baseline `in_cycle` caps, and explicit `cyclic = [...]` baseline allowlists so both newly introduced cycles and count-neutral cycle swaps hard-fail `goodfence-cycle-new`.
- **Strict config, git diff & dot-dir walker:**
  - Unknown config keys fail closed with actionable hints (`max_file_lines -> [size] fail_lines`), leading `./` prefix removal preserves dot-directory names (`.github/`), and source discovery scans tracked/non-ignored dot-directories (`.tools/`, `.ci/`), implicitly excluding only `.git` and `.goodfence`.
  - Diff inspection passes `-c core.quotePath=false --text --no-ext-diff --no-textconv --unified=0`, decodes Git C-quoted `+++ "b/..."` headers (octal UTF-8 and C escapes) while failing closed on any unparseable `+++ ` header, splits strictly on `\n`, tracks hunk line counters so added `++` lines are preserved, and fails closed if any binary diff remains.
- **Strict detector tags & locked RMW:** Uses `goodfence/1` as the canonical detector tag, fails closed on unknown tags (such as `goodfence/9`), and locks `accept`/`migrate`/`waive`/`variant add` RMW updates under `flock` in an external owner-safe `0700` state `locks/` directory (zero worktree lock-file litter) while preserving CRLF line endings byte-for-byte.
- **Hardened agent runtime:**
  - Safe subprocess launch (`[sys.executable, "-P", "-m", "goodfence"]`, `PYTHON*` scrubbed except `PYTHONDONTWRITEBYTECODE`, empty neutral cwd).
  - Symlink-safe `O_NOFOLLOW | O_DIRECTORY` repo writes, atomic `os.link` exclusive hook publishing, git admin ownership + linked-worktree `gitdir` back-pointer validation, linked-worktree local `.goodfence/.gitignore` isolation (never modifying primary `common_dir/info/exclude`), and owner-UID symlink-preserving `flock` RMW (with CRLF line-ending preservation) for home client configs (`claude`, `codex`, `gemini`) using external lock files.
  - `attach` baseline joining without overwrite, per-worktree `goodfence-attached.json` markers, and `hook pre-push` isolation on unattached sibling worktrees.
  - Hardened Stop hook state machine (`--show-toplevel` resolution, attachment check independent of admin-path validation for submodules and `--separate-git-dir` with owner-safe `0700` external state fallback `goodfence-hook-state.json`, JSON schema validation even on `rc=0`, JSON `"error"` detail extraction on `rc=2`, per-turn counter reset on `stop_hook_active=false` or clean pass, 3-identical-digest & 6-total-block per-cycle caps with `stop_hook_active` fallback on persistence errors, zero env bypasses).
- **7-language structural test-skip lexer & P0 parser fixes:** Full head-blob structural skip lexing across Python (incl. 3.12+ f-string `reproducer:`, `self.skipTest`, `pytestmark`, `SkipTest`, imported `@skip`), Rust (`#[ignore]`, `#[cfg_attr(..., ignore)]`), JS/TS/JSX/TSX (single-line non-raw quotes, JSX text/tag awareness for apostrophes & self-closing `/>`, regex-literal state, chained `.skip`/`.skipIf`/`.todo`/`.only`, `.each`, `this.skip()`), C/C++ (raw-string prefixes, digit separators, `GTEST_SKIP()`, `DISABLED_*` in suite or case), C# (`[Ignore]`, `[Fact/Theory/InlineData(Skip=...)]`, `Assert.Ignore/Inconclusive`), Swift (`#+"..."#+` extended strings, `XCTSkip*`, `@Test(.disabled)`), and Kotlin (`@Ignore`/`@Disabled`); PascalCase test suffix fix in `_cfamily.py`; and token-based statement-aware static import extraction in `jsts.py` (excluding dynamic `import()` from static cycle edges).
- **Independent clean-room export verifier & hardened CI:** Stdlib-only `<= 250`-line `scripts/verify_export.py` (`python3 -I -S`) with default `export/INVENTORY.txt`, always-on built-in denylist (+ optional `--denylist`), single sdist root enforcement (`goodfence-<version>/`), strict ZIP/TAR regular-file modes, strict UTF-8/BOM decoding, RFC-822 `email.message_from_string` `Requires-Dist` header check, single 32 MiB streaming budget, `.github/CODEOWNERS`, and base-ref CI verification jobs (with bootstrap fallback for pre-v0.3.0 base refs [removed in 0.4.0 in favor of fail-closed base-ref checks], `--ci` push parity, and explicit timeouts).

### Planned (`0.4.0`)
- Deterministic blob-built cross-vendor `review` (Evidence Pack v2) with outgoing secret scanning and strict report contract checks.
- `--format sarif` output with stable rule-specific fingerprints.
- Detector `/2` parser refinements behind failing fixtures.
