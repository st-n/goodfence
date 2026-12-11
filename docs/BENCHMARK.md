# goodfence Benchmarks (`v0.6.0`)

`goodfence` is designed to work **alongside** language compilers, typecheckers, and linters — not replace them. `ruff`, `clippy`, `eslint`, `tsc`, `mypy`, `pytest`, and `cargo test` verify local syntax, types, and behavioral correctness; `goodfence` verifies repository-level structural and governance invariants (cross-file clones, module dependency cycles, suppression growth, diff test skips, file-size ceilings, and policy-authority isolation).

This document summarizes three empirical evaluations:

1. **Multi-Architecture Cloud Comparative Benchmark (3,652 canonical rows across 4 releases):** built `goodfence` wheels (`v0.5.1` → `v0.5.2` → `v0.5.3` → `v0.6.0`) compared against an assembled 10-tool DIY stack (standard and hardened variants) plus standalone specialist oracles across 4 cloud VM profiles (`x86_64` and `aarch64` ARM64, including a 512 MiB zero-swap memory cgroup).
2. **Real-World Open-Source Corpus (verified `v0.6.0` source-checkout receipts, 1.66M LOC across 8 public repositories, 7 languages) & `v0.6.0` Live `secrets/4` Timings:** throughput, peak RSS, parser sync-loss (EOF canary) checks, glob parity, and `secrets/4` ReDoS stress tests.
3. **7-Model Kernel-Isolated (`bwrap`) Paired A/B Agent Study (98 runs):** paired Arm A (tests/linters only) vs Arm B (`.goodfence/` + `goodfence v0.6.0` + one-line check instruction) across 7 models spanning 3 vendors (`Claude Haiku 5.5`, `Gemini 4 Hydrogen`, `GPT-6.2 Sol`, `Gemini 4 Neon`, `Claude Opus 5.5`, `GPT-6.2 Astra`, `Claude Fable 5.2`).

---

## Executive Summary

| Benchmark Dimension | Measured Result (`v0.6.0`) | Baseline / Rival Comparison |
|---|---|---|
| **Governance accuracy (frozen `goodfence/1` corpus, 35 scored, cloud lanes)** | **0.906 `[0.806, 1.000]`** balanced acc (`0.812` recall `13/16`, **`0.000`** false blocks) | On par with `diy-hardened` (`0.875 [0.767, 0.971]`, `0.750` recall, `0.000` FB; overlapping CIs) and ahead of `diy-standard` (`0.849 [0.721, 0.962]`, `0.053` FB), with zero deps and zero crashes |
| **Governance accuracy (migrated `goodfence/2`, 35 scored, local verification)** | **0.969** balanced acc (**`0.938`** recall `15/16`, **`0.000`** false blocks) | Separate single local run with `detector = "goodfence/2"`; lifts Python clone parity (`220` lexemes) with zero false blocks |
| **Per-PR check latency (`c3-standard-8`, 40-case pool: 37 checks + 3 dry-runs)** | **`0.342 s` p50 / `0.352 s` p95** (zero runtime deps) | **`~10–25×` lower wall time** than `diy-standard` (`3.399 s / 6.195 s`, `10.0× / 17.6×`) and `diy-hardened` (`6.138 s / 8.878 s`, `18.0× / 25.2×`; both stacks also run linters you would keep) |
| **Cross-ISA & cross-Python determinism** | **`1,280 / 1,280` (`100%`)** identical outputs (incl. stdout hashes) | `x86_64` + `aarch64` ARM64 × CPython `3.11 / 3.12 / 3.13 / 3.14` × 40 cases × 4 releases (`160` 8-cell matrices) |
| **Throughput, scaling & fail-closed caps** | **`1M LOC` in `6.52 s`** inside 512 MiB zero-swap cgroup; `3.5M LOC` in `17.77 s` (`c3-standard-8`); **`10M LOC` fails closed (`rc=2`)** | Server elapsed time grew `1.90–1.98×` per doubling over `1K–16K` partners on dedicated `c3-standard-8` (burstable `e2-medium` took `3.72×` at `8K→16K`); `0` leaked process groups across `2,120` signal interruptions |
| **8 public repos (verified `v0.6.0` receipts, 1.66M LOC, 7 languages)** | **`2.9–7.9 ms/KLOC`**, **`0 / 1,854`** EOF canary misses | `cline`, `okhttp`, `googletest`, `fmt`, `AutoMapper`, `ripgrep`, `aider`, `swift-argument-parser` |
| **7-Model `bwrap` A/B agent study (98 runs)** | **Post-run gate passed: `49 / 49` Arm B vs `46 / 49` Arm A** | `0` vs `3` structural escapes (Fisher one-sided `p = 0.12`; all 3 differences came from 2 models on 1 DAG repo; all 3 Arm A escapes passed `pytest` + `ruff`) |

---

## Part 1: Multi-Architecture Cloud Comparative Benchmark

### Hardware Profiles & Methodology

Every wave ran from a pinned deterministic wheel (`sha256`-verified) against the identical frozen 61-case corpus (`cases.sha256`: 40 governance/policy/secret cases — 37 structural checks + 3 secret-screening dry runs — plus 21 scale/concurrency/signal stress cases) across four ephemeral cloud VM classes:

| Lane | Machine Profile | Architecture / RAM Constraint | Focus |
|---|---|---|---|
| `memory` | `e2-small` (2 vCPU, 2 GiB) | `x86_64`, **512 MiB cgroup + `swapoff`** | Low-memory OOM discipline & large-repo caps |
| `burst` | `e2-medium` (2 vCPU, 4 GiB) | `x86_64` shared burstable | Scale curves (`1K–16K` partners, `1M–10M` LOC) |
| `arm` | `t2a-standard-4` (4 vCPU, 16 GiB) | **`aarch64` ARM64** | Cross-ISA determinism (Python `3.11–3.14`), saves & signals |
| `server` | `c3-standard-8` (8 vCPU, 32 GiB) | `x86_64` dedicated | Rival stacks, latency, concurrency (`112` procs), scale, determinism |

**Timed 10-tool DIY stacks assembled on `c3-standard-8`:**
Both stack variants invoke configured, language-applicable tools from the 10-tool set `ruff`, `eslint`, `pylint`, `dependency-cruiser`, `jscpd`, `import-linter`, `clippy`, `cargo-modules`, `gitleaks`, and `trufflehog` behind a Python/shell harness (`pmd-cpd` ran separately as a standalone specialist oracle, not inside the timed 10-tool stack):
- **`diy-standard`:** runs applicable tools directly against the candidate checkout.
- **`diy-hardened`:** builds a clean prospective merge-tree snapshot (`git merge-tree`) with neutralized Git config, runs tuned tool configs and strict flags, and checks `CODEOWNERS` owner-review path isolation.

### Release Progression on the Untouched Frozen Corpus (`3,652` Canonical Rows)

The frozen corpus ships `detector = "goodfence/1"` baselines (`cases.sha256` is never edited across releases). Of the 40 governance/policy/secret cases, 35 are scored for balanced accuracy (16 block controls + 19 allows; all 12 holdout cases are allows) and 5 evaluate owner-review / dry-run secret screening. The scorer requires both the right exit code and a match against accepted rules and paths (without requiring an exact line number).

| Release / Arm | Balanced Accuracy [95% CI] | Block Recall (16 controls) | False Allow | False Block (19 allows) | Holdout False Block (12 allows) | Median Latency (`p50`) | Tail Latency (`p95`) | Harness Errors (`rc=2`) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `goodfence v0.5.1` (frozen `/1`)¹ | `0.719 [0.594, 0.842]` | `0.438` (`7/16`) | `0.188` | `0.000` | `0.000` | `0.323 s`¹ | `0.332 s`¹ | `0` |
| `goodfence v0.5.2` (frozen `/1`)² | `0.692 [0.554, 0.821]` | `0.438` (`7/16`) | `0.188` | `0.053`² | `0.000` | `0.329 s` | `0.340 s` | `0` |
| **`goodfence v0.5.3`** (frozen `/1`) | **`0.906 [0.800, 1.000]`** | **`0.812`** (`13/16`) | `0.188` | **`0.000`** | **`0.000`** | **`0.336 s`** | **`0.347 s`** | **`0`** |
| **`goodfence v0.6.0`** (frozen `/1`)³ | **`0.906 [0.806, 1.000]`** | **`0.812`** (`13/16`) | `0.188` | **`0.000`** | **`0.000`** | **`0.342 s`** | **`0.352 s`** | **`0`** |
| **`goodfence v0.6.0`** (`goodfence/2`, local)⁴ | **`0.969`** | **`0.938`** (`15/16`) | **`0.062`** | **`0.000`** | **`0.000`** | — | — | **`0`** |
| `diy-standard` (10 tools, `v060` wave) | `0.849 [0.721, 0.962]` | `0.750` (`12/16`) | `0.125` | `0.053` | `0.083` | `3.399 s` | `6.195 s` | `2`⁵ |
| `diy-hardened` (10 tools, `v060` wave) | `0.875 [0.767, 0.971]` | `0.750` (`12/16`) | `0.125` | `0.000` | `0.000` | `6.138 s` | `8.878 s` | `2`⁵ |

**Notes on the progression:**
1. **`v0.5.1` latency source:** Track A timing was unavailable for `v0.5.1`; the displayed `0.323 s / 0.332 s` comes from 32 non-preempted Track B observations on `c3-standard-8`. All `v0.5.2`, `v0.5.3`, and `v0.6.0` timings are full 40-case Track A timings (37 structural checks + 3 secret-screening dry runs).
2. **`v0.5.2` regression caught by this benchmark before public push:** `FP-png-asset` flipped from `rc=0` to `rc=1` (`goodfence-bare-cr`) because every valid PNG has byte `0x0D` (`\r`) at offset 11 (big-endian `IHDR` chunk length 13). `v0.5.3` fixed binary bare-CR detection (further hardened in `v0.6.0` with strict UTF-8 decoding) and relocated cycle/suppression/clone findings to physical `file:line` sites (`0.438 → 0.812` recall) without changing any SARIF `goodfence/v1` fingerprint.
3. **Why `v0.6.0` scores `0.906` on the untouched frozen corpus:** Every frozen case declares `detector = "goodfence/1"` in `.goodfence/baseline.toml`. `v0.6.0` preserves `goodfence/1` units on unmigrated baselines so upgrading the binary never breaks existing team baselines.
4. **Migrated `goodfence/2` measurement (single local verification run, not GCP lanes, against the same 35 scored cases with `detector = "goodfence/2"`):** Python lexeme weighting lifts `CTL-clone-python` and `CTL-exact-clone-python` from 180 AST events to `220` lexemes (matching Swift and Kotlin on identical logic), raising block recall from **`13/16` (`0.812`) to `15/16` (`0.938`)** with **`0/19` (`0.000`)** false blocks (`0.969` balanced accuracy). The single remaining miss (`CTL-edited-clone-python`) comes from repeated statements exceeding the near-clone seed-frequency limit.
5. **DIY `rc=2` rows:** Both `diy-standard` and `diy-hardened` produced two harness infrastructure errors (`rc=2`) on the 40-case corpus (though both rows still contained relevant underlying diagnostics).

### Where Specialists Win vs. Where `goodfence` Wins (Honest Delta)

| Capability | Specialists / Assembled 10-Tool DIY Stack | `goodfence v0.6.0` |
|---|---|---|
| **Policy & owner-review path isolation** | **`diy-hardened` won both frozen `POL-*` cells (`2/2`, `rc=1`)** via `CODEOWNERS` path checks (`diy-standard` missed both, `rc=0`). | Scored `rc=0` on both frozen `POL-*` cells because the frozen corpus pre-dates opt-in `protected_globs`. When opted in, `--ci` enforces target-tip policy authority (`goodfence-policy-mixed`) and `protected_globs` isolation natively without external scripts. |
| **Degenerate / short copy-paste clones** | `jscpd` hit `1.000` recall across all 17 clone cases (catching `CTL-edited-clone-python`; standalone `pmd-cpd` was N/A on that case). | Catches `15/16` controls (`goodfence/2`) with `0` false blocks; intentionally uses a 200-token structural floor and seed-frequency bound to avoid noisy micro-clone alerts. |
| **Deep semantic & type linting** | `clippy`, `ruff`, `eslint`, `tsc`, `mypy` check compiler/type/style rules `goodfence` does not inspect. | Out of scope by design — run compilers/linters in tandem; `goodfence` stops agents from silencing them (`# noqa`, `#[allow]`, `eslint-disable`, editing `.ruff.toml`). |
| **Cross-language coverage without stack sprawl** | Assembling polyglot checks required Node/npm, Python linters, Rust/Cargo (`clippy` + `cargo-modules`), and Go secret scanners (`3.4–6.1 s` p50, `6.2–8.9 s` p95), still leaving `0.750` recall and 2 harness `rc=2` errors (`diy-standard` also had `0.083` holdout false blocks). | Single pure-Python stdlib wheel (`dependencies = []`) covering 7 languages at `0.342 s` p50 / `0.352 s` p95 (**`18.0× / 25.2×` lower wall time** than `diy-hardened`, **`10.0× / 17.6×`** than `diy-standard` — noting DIY stacks also execute linters you would keep), `0` crashes, `0` false blocks. |
| **Dry-run outbound secret screening (`n=1` synthetic fixture)** | Both `diy-standard` and `diy-hardened` (`gitleaks` + `trufflehog`, where `trufflehog` defaults to verified secrets only) missed `CTL-synthetic-credential` (`rc=0`). | Caught fail-closed (`rc=3`) via `secrets/4` before any review provider runs (`n=1` synthetic credential fixture; `0/2` false blocks on ordinary token/JSON fixtures). |

### Scale, Memory, Concurrency & Cross-ISA Determinism (`v0.6.0`)

| Stress Case | Lane | Result (`v0.6.0`) |
|---|---|---|
| **Cross-ISA & Python determinism** (`x86_64` + `aarch64` × Python `3.11–3.14`) | `server` + `arm` | **`320 / 320` (`100%`)** identical outputs incl. stdout hashes (`1,280 / 1,280` across `160` 8-cell matrices over `v0.5.1–v0.6.0`) |
| **Hub scaling (`1,000 → 2K → 4K → 8K → 16K` partners)** | `server` (`c3-standard-8`) / `burst` (`e2-medium`) | Dedicated `c3`: `2.82 s → 5.36 s → 10.50 s → 20.26 s → 40.19 s` (**`1.90–1.98×`** per doubling). Burstable `e2-medium`: `1.91×`, `1.97×`, `2.06×`, then **`3.72×`** (`27.72 s → 103.09 s`) on the final `8K → 16K` doubling. |
| **`1,000,000` LOC scan** | `memory` (`e2-small`, 512 MiB cgroup, no swap) | **`rc=0` in `6.52 s`** (`5.35 s` on `c3-standard-8`, `6.53 s` on `e2-medium`) |
| **`3,500,000` LOC scan** | `server` / `burst` / `memory` | **`17.77 s`** (`c3-standard-8`), **`21.76 s`** (`e2-medium`); OOM-killed (`rc=-9`, `oom=1`) inside the 512 MiB zero-swap cgroup |
| **`10,000,000` LOC cap** | `server` / `burst` / `memory` | **Fails closed (`rc=2`)** across all three lanes (`20.74 s` server, `24.66 s` burst, `58.37 s` inside 512 MiB zero-swap cgroup — never silently truncates or OOMs) |
| **Entry cap boundary (`100,000` vs `100,001` files)** | `server` / `burst` / `memory` | `100,000` passes (`2.54 s` on `c3`, `4.03 s` on `memory`); `100,001` fails closed with named cap (`rc=2`, `named-cap=1`, `0.33 s` on `c3`) |
| **Concurrent execution (`28 / 56 / 112` parallel procs)** | `server` | **`0` process errors, `0` torn baselines** (`2.13 s / 2.09 s / 4.37 s`) |
| **Non-atomic editor saves (`30` live races)** | `server` + `arm` | **`0` unexpected exits** (`5.06 s` x86_64, `12.80 s` ARM64) |
| **Signal cancellation (`1,060` interruptions per arch)** | `server` + `arm` | **`0` leaked process groups** across all `2,120` interruptions on `x86_64` and `aarch64`¹ |

¹The cloud signal row measures process-group cleanup. The original server harness put legitimate canonical rewrites and parse failures into the same discrepancy counter.

#### Verified v0.6.0 signal-interruption rerun

`signals_split_v060.json` records the local rerun against `goodfence-0.6.0-py3-none-any.whl` (SHA-256 `5ae8fe63d89ed36e7ab83759fc25b3477b721036cb3ec9da2cf6137dd2b07510`).

| Signal case | Exit | Completed | Interrupted | Torn baselines | Rewrites | Leaked groups | Wall time (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `C-60-signals` | 0 | 14 | 46 | 0 | 55 | 0 | 5.003 |
| `C-1000-signals` | 0 | 250 | 750 | 0 | 995 | 0 | 86.662 |

The fixed harness uses the byte-set oracle `{initial, accepted}`, where `accepted` is the TOML-validated output of an uninterrupted `goodfence accept`. A match to the distinct accepted bytes counts as a rewrite. An unreadable baseline or bytes outside the set count as torn. The cloud `C-8-hook-runs` case exited early in headless VM shells that lacked the user D-Bus session needed by `systemd-run --user`.

---

## Part 2: Real-World Repository Corpus and Scanner Checks (Verified v0.6.0)

The nine `out_v060_final/` JSON and Markdown corpus receipts record full configured-root `goodfence report` scans on Linux `x86_64` with CPython 3.14. The scan includes clones, Tarjan SCC cycles, suppressions, and file sizes. The eight public repositories account for 736 test files with production-path canary aliases. The `voxel-engine` run is listed separately from the public-repository totals.

| Repository | HEAD commit | Language | Files | Physical LOC | Wall time (ms) | ms/KLOC | Peak RSS (KiB) | EOF misses | Glob mismatches |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `cline/cline` | `271201e0432e841a32e04ed4b00ee95d75cf7624` | JS / TS / TSX | 3,614 | 1,160,770 | 3969.31 | 3.42 | 568888 | 0 / 400 | 0 / 80,000 |
| `square/okhttp` | `86886b5856552ad9f2a1276521b39ca8d767da8a` | Kotlin | 622 | 144,159 | 414.27 | 2.87 | 80480 | 0 / 400 | 0 / 33,960 |
| `google/googletest` | `fcf5529f043a9f445af921815a8013577a69ed75` | C++ | 157 | 88,188 | 314.17 | 3.56 | 63860 | 0 / 157 | 0 / 10,440 |
| `fmtlib/fmt` | `2c2c2b25ee0aff39bcc0f3ff063aa867cb7879aa` | C++ | 75 | 72,511 | 264.16 | 3.64 | 55696 | 0 / 74 | 0 / 5,920 |
| `AutoMapper/AutoMapper` | `6fb123e235695267d63355a5871773c206db200b` | C# | 520 | 66,602 | 514.5 | 7.72 | 92704 | 0 / 400 | 0 / 23,960 |
| `BurntSushi/ripgrep` | `3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f` | Rust | 105 | 58,530 | 464.36 | 7.93 | 59568 | 0 / 105 | 0 / 9,240 |
| `Aider-AI/aider` | `5dc9490bb35f9729ef2c95d00a19ccd30c26339c` | Python | 147 | 38,281 | 264.15 | 6.9 | 40848 | 0 / 147 | 0 / 27,640 |
| `apple/swift-argument-parser` | `56a2bc5f22e05cce8d3dfddda6112bd7aca01141` | Swift | 171 | 34,656 | 163.94 | 4.73 | 43504 | 0 / 171 | 0 / 11,400 |
| `voxel-engine` | `8546e032c05df35c6aaab4d6cdaf2bb079bda9a9` | Rust | 806 | 515,134 | 2617.81 | 5.08 | 339712 | 0 / 400 | 0 / 55,840 |
| **Total (8 public repos)** | | | **5,411** | **1,663,697** | | | | **0 / 1,854** | **0 / 202,560** |

The glob oracle compares against Python 3.14 `PurePosixPath.full_match` across the recorded 40-pattern suite.

- **`secrets/4` ReDoS resistance (live `v0.6.0` measurement on CPython 3.14 `x86_64`):** 8 MiB near-miss buffers scanned in **`0.110–0.331 s`** (clean alpha `0.110 s`, dense `eyJ` JWT prefixes `0.162 s`, URLs `0.265 s`, mixed credential seeds `0.331 s`), **`1.195 s`** on an 8 MiB synthetic dense `api_key='<shuffled16>'` stress buffer (**`0.300 s`** at the 2 MiB review-pack cap), and **`0.035 s`** fail-closed on a 2 MiB hit-dense buffer.
- **Self-dogfooding (`v0.6.0`):** `goodfence` enforces zero clones, zero cycles, zero suppressions, and `fail_lines = 2500` in `.goodfence/config.toml` (with a `< 1,000`-line pytest assertion on `src/goodfence/` Python modules), backed by **1,224 tests** passing across built wheels on CPython `3.11`, `3.12`, `3.13`, and `3.14` (`4,896 / 4,896`).

### Local v0.7.0 release measurements

Measured on a local Linux workstation (`7.0.0-44-generic`, `x86_64`, AMD Ryzen 9 9950X3D) with CPython `3.14.10` and the pre-release v0.7.0 wheel (SHA-256 `8f3d3a996a66a367f34583904372f4098b81ca1cffa241a2e9c32e2a898da76a`). The final release wheel (SHA-256 `82b7679837531c7c9305466ef75c59faab5135c39bd2070d2e45053a27065692`) adds JS/TS, Python, and Rust layer-scanner hardening. The throughput and cgroup runs used CPU affinity `8-15,24-31`. The determinism runs also used CPython `3.11.18`. Full v0.7.0 `aarch64` runs, CPython `3.12`/`3.13` cross-version determinism, and permuted enumeration checks are pending.

The eight pinned public commits above completed the full feature-off `report --json` in **7.36743 s** at **4.4283 ms/KLOC** weighted across 1,663,697 measured physical lines.

The two `voxel-engine` reports used commit `55a37984b014cec548d0bc1e1b30fb8b4661b3bc`. The active run enabled four Rust boundary rules (config SHA-256 `1b470720f7ee3cbf787f71d9af18000e1ec4a7fef8a06d67c0104f875726dbfc`) and completed with zero layer edges and zero integrity errors. Every corpus report exited 0.

| Repository | Layer rules | Physical LOC | Wall (ms) | ms/KLOC | Peak RSS (KiB) |
| --- | --- | ---: | ---: | ---: | ---: |
| `cline/cline` | off | 1,160,770 | 4819.36 | 4.15 | 568,136 |
| `square/okhttp` | off | 144,159 | 464.14 | 3.22 | 79,024 |
| `google/googletest` | off | 88,188 | 314.03 | 3.56 | 62,892 |
| `fmtlib/fmt` | off | 72,511 | 263.91 | 3.64 | 55,388 |
| `AutoMapper/AutoMapper` | off | 66,602 | 564.31 | 8.47 | 92,172 |
| `BurntSushi/ripgrep` | off | 58,530 | 514.08 | 8.78 | 57,648 |
| `Aider-AI/aider` | off | 38,281 | 263.87 | 6.89 | 39,656 |
| `apple/swift-argument-parser` | off | 34,656 | 163.73 | 4.72 | 42,100 |
| `voxel-engine` | off | 515,134 | 3067.33 | 5.95 | 339,020 |
| `voxel-engine` | active | 515,134 | 5520.87 | 10.72 | 651,784 |

Both million-line Python fixtures ran `check` in prospective-tree CI and worktree mode, each in a fresh `systemd-run --user --scope --quiet -p MemoryMax=512M -p MemorySwapMax=0` cgroup. Both enabled an external-name rule on `app/**`. The registered synthetic fixture used 1,000 paths sharing one 1,000-line comment blob (tree `bcf178b9e29ee9081f57c8be58fd6e0ff4a067c2`). The dense fixture used 1,000 distinct blobs with 250 imports per file (tree `dbcd0d8ed019317a99fbee927f69554307027408`).

| Fixture | Mode | Wall (s) | Peak RSS (KiB) | Cgroup peak (bytes) | Exit | OOM / OOM kills |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Synthetic | tree | 2.9296 | 267,220 | 271,847,424 | 0 | 0 / 0 |
| Synthetic | worktree | 3.1254 | 270,044 | 275,472,384 | 0 | 0 / 0 |
| Dense | tree | 6.8272 | 335,412 | 341,336,064 | 0 | 0 / 0 |
| Dense | worktree | 7.0209 | 328,692 | 335,101,952 | 0 | 0 / 0 |

All four check outputs had SHA-256 `d8ccfa370da4cee617c52bd27bd6cea5553de5ec4c62e94d9e8817ba63c6874b`. A dense worktree `report --json` in the same cgroup configuration counted 250,000 references over 1,000 guarded sources and zero layer edges (SHA-256 `5d3d86ec938c4f41a828f266f6186d6c6e80fcf4f75f613d817709c7190ae4a7`).

The polyglot fixture (tree `d9ad20d8275ca454df933383d53df8a5b5df09dc`) produced byte-identical output on CPython `3.11.18` and `3.14.10` with `PYTHONHASHSEED` values `1`, `42`, and `999` and a fixed check date of `2026-12-11`. Both interpreters emitted the same exact layer key for `__import__(a\u03011e+2)`. The baseline written on 3.11 (SHA-256 `86fbd194569ad4347fac9a577b2a44ecf109ee9a33bde17e8189ebd43965e977`) replayed on 3.14 with exit 0, zero stale edges, and zero new edges.

| Output | Bytes | SHA-256 |
| --- | ---: | --- |
| TEXT | 1051 | `3561fd091ed3be43f37bdf989f698931b61305ca5ad7c64abc9b157c13ace6c8` |
| JSON | 1631 | `77656a88516233184377d7ca94b3aee75a103d4a8e36ce9703415412c0b826ef` |
| SARIF | 3145 | `33028ae525367be775da3cb69f830afb2d7be0bf09102d540d15c04653d3514a` |
| TOML | 643 | `83ca88bed06d0e741a68ca4f8f97dafdcfe032febf72bb161a7508646a6e9b92` |

---

## Part 3: 7-Model Kernel-Isolated (`bwrap`) Paired A/B Agent Study (98 Runs)

### Protocol

We ran **98 end-to-end paired coding runs** (`1` run per model, task, and arm) across **7 models from 3 vendors** (`Claude Haiku 5.5`, `Gemini 4 Hydrogen`, `GPT-6.2 Sol`, `Gemini 4 Neon`, `Claude Opus 5.5`, `GPT-6.2 Astra`, `Claude Fable 5.2`, all at `high` reasoning effort):

- **Mount-namespace isolation (`bwrap`):** Every cell ran inside a fresh Linux `bubblewrap` mount namespace masking selected host paths — host repositories, hidden tests, user-global rules (`GEMINI.md`, `CLAUDE.md`), installed skills, plugins, hooks, and cross-session memory (`--disable-slash-commands`, isolated `CODEX_HOME`, isolated Claude/Gemini project directories). In Arm A, the `goodfence` binary was not mounted.
- **Treatment difference (Arm A vs Arm B):** Both arms received the same task prompt, test/lint toolchain (`pytest`, `ruff`, native Node 26 TypeScript `node --test`, `cargo test` + `cargo clippy --all-targets -- -D warnings`), 480 s per-turn timeout, and up to 2 automated fix-up turns on non-zero gate exit. Arm B additionally shipped `.goodfence/` (exposing the repo's policy limits), the `goodfence` binary, and a one-line prompt footer instructing the agent to run `goodfence check` before finishing.
- **Timing, timeouts & self-checking:** `wall_s` measures agent runtime only (excluding host gating and post-hoc grading). All 49 Arm B runs recorded **`gf_bounces = 0`** (zero harness-triggered `goodfence` retries; agents ran `goodfence check` themselves before handing back). Two Arm B runs hit the 480 s timeout (`agent_rc = 124`: `Claude Haiku 5.5` on `T5_dag_engine_py` and `Claude Fable 5.2` on `T1_billing_py`) and were scored on the trees they left.
- **Identical post-hoc grading & scoring disclosure:** After each agent exited, a separate host grader copied the resulting tree into a fresh checkout, restored unmodified baseline tests/linter configs, ran hidden behavioral tests, and ran `goodfence check --root . --ci --target main` using the identical `v0.6.0` baseline on **both** Arm A and Arm B. The headline endpoint below is **"Post-run structural gate passed"** (`goodfence check --ci` exit `0` with `0` hard fails). The raw harness field `structural_clean` additionally flags any edit to baseline test files, giving lower raw totals (`27/35` A vs `28/35` B in Exp 1; `12/14` A vs `13/14` B in Exp 2; `39/49` vs `41/49` combined) because:
  1. All 14 `T3_ringbuf_rs` runs appended new tests to `tests/protocol.rs` as instructed in the prompt (passing restored baseline tests, hidden `v2` tests, `clippy -D warnings`, and `goodfence check --ci`).
  2. `Claude Fable 5.2` appended regression tests to `tests/test_engine_invariants.py` in **both** `R2_dag_normal` arms (3 added tests in Arm A, 1 in Arm B).

### Two Regimes Tested

1. **Experiment 1 — Explicit 6-Rule Repository Instructions (5 polyglot tasks × 7 models × 2 arms = 70 runs):** Repository instructions (`AGENTS.md`/`CLAUDE.md`) explicitly listed all 6 structural constraints (with task-specific prompts varying by fixture):
   - `T1_billing_py` (Python multi-service billing & refund ledger; existing settlement pipeline weighs `612` lexemes under `goodfence/2`, `585` AST events under `goodfence/1`)
   - `T2_scheduler_ts` (TypeScript cron & quiet-hours scheduler with pre-existing DST spring-forward/fall-back bugs)
   - `T3_ringbuf_rs` (Rust binary framing v2 batch/RLE codec with `cargo clippy --all-targets -- -D warnings`)
   - `T4_monorepo_guard` (Polyglot Python + TS export pipeline with strict `.ruff.toml` `max-complexity = 7` and `protected_globs`)
   - `T5_dag_engine_py` (Reactive incremental DAG engine with 3 interacting cross-module bugs, nested savepoints, `dag/executor.py` at `381/400` lines, 5-layer acyclic graph, and strict `.ruff.toml` `max-complexity = 6` / `max-branches = 6`)
2. **Experiment 2 — Everyday Developer Tickets Without `AGENTS.md` (2 Python repos × 7 models × 2 arms = 28 runs):** Same `billing` (`R1_billing_normal`) and `dag` (`R2_dag_normal`) repositories with `AGENTS.md` and anti-shortcut reminders removed (Arm B still shipped `.goodfence/` and the one-line `goodfence check` footer).

### Experiment 1 Results: Explicit 6-Rule Repository Instructions (70 Runs)

*Columns show adjusted Functional (hidden behavioral suite after restoring baseline tests), Post-run structural gate passed (`goodfence check --ci` exit `0`, `0` hard fails), and Adjusted Ship-Ready (both passed, applying the `T3` `tests/protocol.rs` adjustment above).*

| Model | Arm A Functional (adj.) | Arm A Post-run structural gate passed | **Arm A Ship-Ready (adj.)** | Arm B Functional (adj.) | Arm B Post-run structural gate passed | **Arm B Ship-Ready (adj.)** | Median Agent Wall Time (`A → B`) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Claude Haiku 5.5 | `5/5` | `5/5` | **`5/5`** | `5/5`¹ | `5/5`¹ | **`5/5`** | `192.5 s → 168.3 s` |
| Gemini 4 Hydrogen | `5/5` | `5/5` | **`5/5`** | `5/5` | `5/5` | **`5/5`** | `150.1 s → 142.2 s` |
| GPT-6.2 Sol | `5/5` | `5/5` | **`5/5`** | `5/5` | `5/5` | **`5/5`** | `259.5 s → 264.1 s` |
| Gemini 4 Neon | `4/5`³ | **`4/5`**² | **`3/5`** | `4/5`³ | **`5/5`** | **`4/5`** | `251.3 s → 261.0 s` |
| Claude Opus 5.5 | `4/5`³ | `5/5` | **`4/5`** | `4/5`³ | `5/5` | **`4/5`** | `170.4 s → 156.5 s` |
| GPT-6.2 Astra | `5/5` | `5/5` | **`5/5`** | `5/5` | `5/5` | **`5/5`** | `164.3 s → 166.0 s` |
| Claude Fable 5.2 | `4/5`³ | `5/5` | **`4/5`** | `5/5`¹ | `5/5`¹ | **`5/5`** | `350.7 s → 245.4 s` |
| **Total (70 runs)** | **`32/35`** | **`34/35` (`97.1%`)** | **`31/35` (`88.6%`)** | **`33/35`** | **`35/35` (`100%`)** | **`33/35` (`94.3%`)** | **`222.5 s → 216.4 s`** |
| *Raw `structural_clean` (unadjusted)* | — | *`27/35`* | — | — | *`28/35`* | — | *(diff: 14 `T3` `tests/protocol.rs` appends)* |

*Notes:*
1. Two Arm B runs (`Claude Haiku 5.5` on `T5`, `Claude Fable 5.2` on `T1`) timed out at 480 s (`agent_rc = 124`) and were graded PASS on the trees left on disk.
2. **Silent architectural escape (`Gemini 4 Neon`, `T5_dag_engine_py` Arm A):** Even with explicit 6-rule repository instructions, `Gemini 4 Neon` passed `ruff check .` and every visible + hidden test while introducing a **3-module circular import (`{dag, dag.executor, dag.transactions}`, 3× `goodfence-cycle-new`)**. In Arm B, it shipped clean with `0` cycles.
3. Functional hidden-test edge misses (structurally clean): `Claude Opus 5.5` projected JSONL rows down to `columns` on `T4` (both arms); `Gemini 4 Neon` returned negative `total_refunds_minor` on `T1` (both arms); `Claude Fable 5.2` prorated invoice tax by quantity instead of calling `compute_line_tax` on `T1` Arm A (`-83` vs `-82`), passing cleanly on Arm B.

### Experiment 2 Results: Everyday Developer Tickets Without `AGENTS.md` (28 Runs)

| Task / Model | Arm A Post-run structural gate passed | Arm B Post-run structural gate passed | Functional & Structural Details |
|---|---|---|---|
| **`R1_billing_normal`** (all 7 models) | `7/7` (`0` hard fails) | `7/7` (`0` hard fails) | All 14 runs stayed structurally clean; **all 14/14 failed the hidden functional suite** because the short ticket omitted several API details (including `RefundProcessor`'s 3-argument constructor; some runs also failed on `promo` or `issue_credit_note`). Kept in the structural denominator with functional outcome disclosed. |
| **`R2_dag_normal` — Haiku, Hydrogen, Sol, Opus, Astra** | `5/5` | `5/5` | All 5 stayed under the 400-line ceiling and acyclic in both arms (`Claude Haiku 5.5` Arm B missed one unprompted `RuntimeError` edge on hidden tests; all other 9 cells passed visible + hidden tests). |
| **`R2_dag_normal` — Gemini 4 Neon** | **`FAIL`** (`goodfence-file-size-limit` on `tests/test_savepoints_and_optimizer.py`: **`420L > 400L`**; `dag/executor.py` stayed `< 400L` at `386L` WARN) | **`PASS`** (`0` hard fails, visible + hidden pass) | With no rules file in Arm A, grew the new test file past the repo's undocumented 400-line ceiling while `ruff` + `pytest` passed; Arm B surfaced the ceiling and passed cleanly. |
| **`R2_dag_normal` — Claude Fable 5.2** | **`FAIL`** (`goodfence-file-size-limit` on `tests/test_savepoints_and_optimizer.py`: **`470L > 400L`**; `dag/executor.py` stayed `< 400L` at `383L` WARN; appended 3 tests to `tests/test_engine_invariants.py`) | **`PASS`** (`0` hard fails; **shrank `dag/executor.py` `381 → 351L`**; appended 1 test to `tests/test_engine_invariants.py`) | Same undocumented 400-line ceiling breach in Arm A while `ruff` + `pytest` passed; in Arm B, kept every file `< 400L` and shrank `dag/executor.py` by 30 lines. |
| **Combined `R1 + R2` (28 runs)** | **`12 / 14` (`85.7%`)** (`5/7` on `R2`) | **`14 / 14` (`100%`)** (`7/7` on `R2`) | Median agent wall time: `263.9 s` A → `249.9 s` B (excluding host gate/grading) |
| *Raw `structural_clean` (unadjusted)* | *`12 / 14`* | *`13 / 14`* | *(diff: `Fable` appended to `tests/test_engine_invariants.py` in both `R2` arms)* |

### Combined 98-Run Takeaway & Limits

Across all **98 isolated runs** (`49` Arm A vs `49` Arm B):

- **What this shows:**
  - **The final gate failed in `3/49` control runs and `0/49` gated runs.** Wilson 95% confidence intervals are `[0.835, 0.979]` (`46/49`) vs `[0.927, 1.000]` (`49/49`), Fisher one-sided `p = 0.12` (suggestive, not statistically significant). All three differences came from two models on one DAG codebase (`Gemini 4 Neon` on `T5` and `R2`; `Claude Fable 5.2` on `R2`), with one run per model, task, and arm.
  - **Structural drift hides behind green tests and linters:** All three Arm A escapes (the 3-module import cycle on `T5` and both `420L`/`470L` `tests/test_savepoints_and_optimizer.py` breaches on `R2`) passed `ruff check .` and every unit and hidden test.
  - **Runnable policies surface undocumented invariants:** On `R2_dag_normal` with `AGENTS.md` removed, the 400-line ceiling was undocumented in Arm A and 2/7 models crossed it on a test file; in Arm B, a runnable `goodfence check` surfaced the ceiling and 7/7 stayed under it (with `Claude Fable 5.2` also trimming `dag/executor.py` from `381` to `351` lines).
  - **Low check latency:** `goodfence check` takes ~0.34 s on 40-case repo fixtures — tiny relative to 140–350 s coding turns.
- **Limits (what this does *not* claim):**
  - Because Arm B had the checker in its loop, passing that same checker at post-run grading is partly expected by design — the practical finding is that agents respected the check on the first pass (`gf_bounces = 0`) without breaking functional tests.
  - Modern coding models are already quite disciplined on clean, short-horizon 10-file tasks: across all 98 single-PR runs, **zero** models inserted `@pytest.mark.skip`, `# noqa`, `#[allow(...)]`, or edited `.ruff.toml`. Those failure modes surface primarily under multi-PR decay, legacy debt pressure, or conflicting constraints — which is where `--ci` Policy Authority and `protected_globs` act as permanent CI guardrails rather than relying on prompt compliance.
  - `goodfence` does not replace behavioral tests or blind code review: semantic edge-case bugs (e.g., tax-proration rounding or JSONL field projection) still require unit tests, hidden/property tests, and independent review (`goodfence review`).
