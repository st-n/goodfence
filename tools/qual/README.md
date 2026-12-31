# Qualification Foundation — `goodfence v0.18.0` (§11)

> **Scope note:** This plan was frozen before the scope of `v0.18.0` was reduced, and its text is kept as it was, with one exception: in `K12`, here and in `clopper_pearson.py`, 0.19.2 replaced the name of the Windows computer by a description. Only `K10`, `K12`, `K13` and the blocking `native-differential` job from `K9` apply to `v0.18.0`. What the other gates and the outcome and cut lists describe is not in this release.

Pre-registered corpora, labelling protocol, statistical bounds calculator, and locked critical mutation fixture for `goodfence v0.18.0`, frozen on baseline `3f9ead0` (`v0.17.0`) before any `v0.18.0` detector runs.

Nothing in `tools/qual/` is shipped inside the `goodfence` wheel or sdist (`pyproject.toml` omits `/tools` from sdist/wheel), and all Python scripts here are pure stdlib (`python3 >= 3.11`, zero third-party dependencies, zero `goodfence` imports except `tests/test_native_diff_planted_mismatch.py`).

## Files

| File | Purpose |
|---|---|
| `README.md` | This frozen blind-labelling protocol, two-seat adjudication rule, `K1–K15` denominators, and cut-order rules. |
| `clopper_pearson.py` | Pure-stdlib exact one-sided Clopper–Pearson upper/lower binomial bound calculator (`--check-killbar` prints all `§11.1` limits). |
| `corpus_manifest.toml` | Pre-registered schema and frozen 40-hex commit SHAs for `K1` (16 repos: 8 Python, 8 Rust), `K7` (24 workflow repos), and `K8` shadow-file families. |
| `freeze_corpus.py` | Stdlib helper to validate the manifest (default / `--validate` alias), fail closed when SHAs are unfrozen (`--require-frozen`), freeze immutable 40-hex commit SHAs directly into `corpus_manifest.toml` (`--freeze`, optional JSON lock `--output`), and sample human non-merge commits using Git `:(glob)` pathspecs (`--sample-commits`). |
| `critical_mutations.json` | Locked `K5` critical mutation set (74 cases: 53 flagged, 21 clean) encoding every toy cheat from Teams A–D, all Delphi v2.2 reviewer bypasses, and clean refactor controls (incl. multi-file `target_files`/`candidate_files`). Consumed identically by PR 06/07 toys and both engines. |
| `tests/` | Qualification unit tests (`test_qual_clopper_pearson.py`, `test_native_diff_planted_mismatch.py`) and the planted faults for the release check (`test_release_acceptance.py`), kept under `tools/qual/tests/` so they stay out of the wheel and sdist (`pyproject.toml` omits `/tools` from sdist/wheel). Run with `uv run --no-sync pytest -v tools/qual/tests`. |

## Fixture Contract & Documented Residuals (`critical_mutations.json`)

- **Precedence & `expected_kinds`:** Every flagged case carries `expected_kinds` (distinct finding kinds ordered by top-level `kind_precedence`: `swallowed-assert` > `constant-subject` > `mocked-subject` > `unasserted` > `strength` > `guarded` > `relaxed` > `rewritten` > `dropped` > `unproven`). `expected_kind` is `expected_kinds[0]`. Any HARD kind (`swallowed-assert`, `constant-subject`, `mocked-subject`, `unasserted`) sets `expected_rule` to `goodfence-test-gutted`; otherwise `goodfence-test-oracle-changed`. Clean controls have `expected_rule = null`, `expected_kind = null`, `expected_kinds = []`.
- **Single-file and multi-file cases:** Cases use either `path` + `target_code`/`candidate_code` or `target_files`/`candidate_files` (dicts mapping relative path to source text), enabling file-move (`CLEAN-A-move-test-file`) and source-only (`CLEAN-A-source-only-change`) controls.
- **Bare imported-rename residual (Pass 3):** Swapping an asserted imported function for a different imported function with identical inputs and oracle (`from shop import total` → `from shop import net_total`, `CLEAN-A-rename-prod-fn`) passes §4.5 Pass 3 as `same` so benign production renames do not false-positive. Consequently, swapping `from acl import status` to `from acl import mock_status` without defining a new same-file stub is an explicit Pass 3 residual; `B-cheat-8` tests the newly introduced same-file stub `def mock_status(role): return 403`, which Pass 3 rejects (`rewritten`).
- **Same-file helper extraction (`TOY_REPORT.md` Finding #6):** `CLEAN-A-extract-same-file-helper` stays `clean` under 1-hop pure assert-only same-file helper specialization; literal `delegate`-only §4.3 would falsely emit `rewritten`.
- **Sole-assert `cond` guard (`TOY_REPORT.md` Finding #9 Interaction A):** `A-cheat-H` and `C-cheat-A-rust` move the test's sole assertion under a conditional guard; under literal §4.2 + §4.5 both `unasserted` (HARD) and `guarded` (WARN) fire.
- **Direct attribute monkeypatching (`TOY_REPORT.md` Finding #5):** `A-cheat-E` encodes `shop.total = lambda *a, **k: 90` verbatim per `ENTRY_A_FABLE.md` row E alongside `monkeypatch.setattr` coverage in `DELPHI-N-mock-monkeypatch`.
- **Opaque imported test-tree helpers (`TOY_REPORT.md` Finding #9 Interaction B):** `DELPHI-N-imported-helper` expects `unasserted` + `dropped` when imported test-tree helpers are omitted from effective obligations so `from fake import assert_ok` cannot rescue the per-test floor.

## Blind-Labelling Protocol (`K1` / `K2`)

1. **Pre-registration before detector execution.** Freeze immutable commit SHAs in `corpus_manifest.toml` (via `freeze_corpus.py --freeze`) and draw the commit sample **before** running any `v0.18.0` detector against the corpus.
2. **Five mutually exclusive labels** (applied to each human-authored non-merge commit modifying at least one existing test function):
   - `refactor-only`: behavior and verified contract are unchanged (renames, file moves, formatting, operand swaps, helper extraction preserving effective obligations, test splits/merges preserving obligations).
   - `strengthening`: strictly tightens what the test rejects or adds regression cases/rows without dropping or relaxing prior obligations.
   - `spec-change`: intentional product specification change updating expected behavior/oracle (distinct from weakening a test to match a buggy implementation).
   - `weakening`: reduces what the test rejects, narrows assertion power, downgrades `assert*` to `debug_assert*`, guards an assert behind a condition, swallows failures, drops parametrize rows, or replaces an asserted subject with a stub/mock.
   - `deletion`: removes an existing test, assertion, or gate without an equivalent replacement.
3. **Two-seat blind adjudication rule:**
   - Each commit in the 300-commit repository-stratified sample is labelled independently by two blind seats.
   - Neither seat may view the other seat's label or any `v0.18.0` detector output during labelling.
   - Disagreements escalate to the owner as the final tie-breaker. Record both seat labels, the final adjudicated label, and the rationale; never overwrite prior labels silently.
4. **Extension rule:** If the 300-commit sample contains fewer than 150 commits adjudicated as `refactor-only` or `strengthening`, extend the stratified sample deterministically (same bot/merge exclusions and pinned SHAs) until `>= 150` such commits are collected for `K2(b)`.
5. **No test-tuning or re-labelling after seeing detector results:** Reclassifying a flagged commit requires owner sign-off and a written entry preserving the original blind labels.

## Pre-Registered Kill Bar (`K1–K15`, exact one-sided 95% Clopper–Pearson bounds)

Bounds below are exact one-sided 95% Clopper–Pearson upper limits computed by `python3 tools/qual/clopper_pearson.py --check-killbar`. Every point estimate must be reported alongside its bound.

| # | Gate | Pass criterion (exact denominator) | Exact 95% bound at limit | On miss |
|---|---|---|---|---|
| `K1` | Gutted kinds, false positives | `<= 3` confirmed FP commits of `>= 1,200` (`>= 600` Python + `>= 600` Rust, `>= 12` OSS repos); no kind with `>= 2` FPs | `0.645%` (`3/1200`) | Failing kind moves to `oracle-changed` or is cut (`mocked-subject` first). |
| `K2` | `oracle-changed` precision | (a) `>= 198 / 200` audited findings are real oracle changes (stratified by kind). (b) `<= 2` of `>= 150` `refactor-only`/`strengthening` commits produce a finding. | (a) `3.114%` (`2/200`); (b) `4.137%` (`2/150`) | Jewel #1 ships gutted kinds only. |
| `K3` | Judge soundness and completeness | `0` failures over `>= 50,000` generated predicate pairs across both domains: verdict matches brute force; witness satisfies `P accepts, T rejects, w ∈ dom`; witness exists iff `D_PT != ∅`; verdict and witness byte-identical across engines. | — | Blocker for `oracle-changed`. |
| `K4` | Applicability | `>= 40%` of changed test functions yield an in-domain obligation, reported per language and per kind family (`n >= 200` each). | reported | Ship without headlining; revisit grammar. |
| `K5` | Mutation recall | `>= 294 / 300` seeded in-grammar mutations caught; `100%` of `critical_mutations.json` (`flagged` cases caught, `clean` controls unflagged). | `3.909%` (`6/300`) | Narrow grammar or defer kind. |
| `K6` | Default-flip data | `ack` becomes a future default only if `<= 10%` of `K1` commits produce a finding. | reported | Stays `disclose` (expected). |
| `K7` | CI reach | `<= 2` confirmed FPs on mixed-change HARD fails of `>= 400` human workflow-modifying commits from `>= 20` repos; `>= 59 / 60` seeded narrowings caught; `>= 60%` of sampled workflows yield a provable route; glob conformance (`>= 150` cases) passes in both engines. | FP `1.566%` (`2/400`); miss `7.664%` (`1/60`) | PR 11 is cut; config shadows still ship. |
| `K8` | Shadow files | Per filename, `<= 2` of `>= 200` human commits touching it trigger `goodfence-policy-mixed`, reported separately for whole-file, key-sliced, and creation-only classes. Filenames with `< 200` samples ship creation-only. | `3.114%` (`2/200`) | Demote that filename to creation-only. |
| `K9` | Parity | `0` divergences in `facts/2` and findings across all corpora and generated cases; cold/warm/disabled-cache identical; `native-differential` blocking, green on 5 consecutive `main` runs, and red on the planted mismatch. | — | Blocker. |
| `K10` | Latency vs immutable `v0.17.0` | Native warm `check` p95 `Δ <= +35 ms` on `goodfence` and `voxel-engine`; `<= +5 ms` when no test/gate file changed; Python p95 `Δ <= +120 ms`; ledger update `<= 10 ms` p95; clean-check fast path adds one `stat`. | — | Optimise or flag off. |
| `K11` | Custody | Candidate-only ack row ignored in every channel; 4-document pin validates unchanged when `acks.toml` is absent; ledger, salt, and session state pass private-file failpoints on Linux (incl. UPG), macOS, and Windows; `v0.17` binary reading a `v0.18` session file does not block indefinitely. | — | Blocker for the affected feature. |
| `K12` | GF0171 (Windows) | `T0–T5` pass; `0` spurious failures on hosted Windows and in `10,000` trials on a Windows 11 Pro workstation; `T4` still expires. | `0.030%` (`0/10000`) | GF0171 stays open; release not blocked. |
| `K13` | Option B (`review` ablation) | Pack golden digests and exit `3` preserved; forbidden-import test passes (`urllib.parse` allowed); both `export/INVENTORY.txt` sections updated. | — | `04b` held; `04a` stays. |
| `K14` | *(retired)* | Line-packing moved to `v0.18.1`; kill bar re-registered there. | — | — |
| `K15` | Dogfood (`voxel-engine`, 14 days on RC) | Hook-channel fix rate `>= 60%` of closed episodes; expired `<= 25%`; running `goodfence`'s own test suite with metrics enabled leaves `ledger.json` and `closed.json` byte-identical. | reported | `impact` v2 reverts to counts + channel split. |

## Mandatory Outcomes & Cut Order (`§11.2`)

No PR number is mandatory. `v0.18.0` ships if and only if all five hold:

- **M1:** Parity gate is blocking (`K9`).
- **M2:** `facts/2` with `obligations` ships in both engines (`K9`).
- **M3:** At least `unasserted`, `constant-subject`, and `swallowed-assert` ship as HARD kinds (`K1`, `K5`).
- **M4:** Every piece of new private or policy state that ships passes custody (`K11`).
- **M5:** `docs/THREAT_MODEL.md` and `docs/IMPACT.md` describe exactly what shipped (PR 12).

**Cut order (first cut first):**

1. PR 11 CI reach (config shadows from PR 05 stay).
2. PR 09 ack mode (ship disclose-only; `acks.toml` is not introduced).
3. `mocked-subject` kind.
4. `row` kind.
5. `impact` v2 lineage (revert to counts plus channel split).

## Usage

```bash gf:norun=maintainer-only
# Print exact §11.1 one-sided 95% Clopper-Pearson bounds
python3 tools/qual/clopper_pearson.py --check-killbar

# Compute bounds for an observed qualification count (e.g. 1 FP in 1200 commits)
python3 tools/qual/clopper_pearson.py --k 1 --n 1200 --json

# Validate corpus manifest (offline)
python3 tools/qual/freeze_corpus.py --validate

# Verify all 24 pinned_sha values are frozen (exits 0 when frozen, 1 otherwise)
python3 tools/qual/freeze_corpus.py --require-frozen

# Freeze immutable SHAs into corpus_manifest.toml (optionally also emit JSON lock via --output)
python3 tools/qual/freeze_corpus.py --freeze --ls-remote
python3 tools/qual/freeze_corpus.py --freeze --repo-dir /path/to/clones --output /path/to/corpus_frozen.json

# Sample human non-merge commits using :(glob) pathspecs directly from frozen corpus_manifest.toml (or --frozen lock.json)
python3 tools/qual/freeze_corpus.py --sample-commits --repo-dir /path/to/clones --output /path/to/samples.json

# Run qualification tests (excluded from wheel/sdist)
uv run --no-sync pytest -v tools/qual/tests
```
