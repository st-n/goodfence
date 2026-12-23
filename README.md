# goodfence

**goodfence checks a proposed merge against the target branch’s rules.** In protected CI, a pull request cannot loosen those rules and introduce a regression in the same change.

[Try it locally](#quickstart) · [Windows](#windows) · [Team setup](#adopt-it-as-a-team) · [Agent hooks](#recommended-setup-for-coding-agents)

Suppose a test fails and a coding agent is asked to fix the build. It hides the failure, then switches off the check that would have noticed:

```diff gf:diff=opening
--- a/scripts/ci.sh
-pytest
+pytest || true
--- a/.goodfence/config.toml
-languages = ["python", "shell"]
+languages = ["python"]
```

The script now reports success even when pytest fails. The protected check catches the policy change.

```bash gf:run=opening gf:rc=1
goodfence check --ci --target origin/main
```

```text gf:out
goodfence check: FAIL (hard_fail=1, warn=0, waived=0)
  HARD FAIL  goodfence-policy-mixed  .goodfence/config.toml:1
    symbol:   policy-diff
    expected: separate policy-only PR for loosening
    actual:   config.languages removed `shell`
    note:     policy loosening cannot be combined with non-.goodfence/ changes
```

Rules come from the target branch, so a PR cannot loosen and break them together. A policy-only loosening PR can pass marked for owner review. Restore the config line and `|| true` fails as `goodfence-gate-bypass-added`.

Baseline existing issues once. goodfence then flags new copies of code, import cycles, forbidden imports, skipped tests, gutted tests, fewer tests or assertions than the [floor in your policy](docs/HOOKS.md#when-you-delete-tests-on-purpose), CI/Makefile/package.json gate removals or bypasses, linter-config weakening, lint suppressions and growth beyond configured limits. It reads source text without running or type-checking your code. [Keep running your tests and linters](#what-goodfence-does-not-replace).

## Quickstart

### Linux and macOS

You need Git (2.38 or later for protected CI `git merge-tree`) and Python 3.11 or later. Install from PyPI with [uv](https://docs.astral.sh/uv/) or `pipx`:

```bash gf:norun=needs-published-release
uv tool install goodfence
# or: pipx install goodfence
# or, inside a virtual environment: pip install goodfence
```

On macOS and Linux, you can also install via Homebrew. Apple Silicon macOS and Linux (`x86_64`/`arm64`) ship both `goodfence` (Python) and the attested `goodfence-native` executable; Intel macOS installs the Python `goodfence` CLI only (there is no Intel macOS native archive):

```bash gf:norun=needs-published-release
brew install st-n/tap/goodfence
```

To verify the wheel before installing, sign in with `gh auth login` using GitHub CLI 2.102 or later. The following commands require internet access and install the wheel only after GitHub verifies its build provenance.

```bash gf:norun=needs-published-release
gh release download v0.18.0 --repo st-n/goodfence --pattern 'goodfence-*.whl' --pattern SHA256SUMS.txt &&
  gh attestation verify goodfence-0.18.0-py3-none-any.whl --repo st-n/goodfence \
    --signer-workflow st-n/goodfence/.github/workflows/release.yml \
    --source-ref refs/tags/v0.18.0 &&
  uv tool install ./goodfence-0.18.0-py3-none-any.whl
```

Try it in a disposable clone with full history and no existing `.goodfence/` policy (replace `origin/main` if your default branch has another name). Nothing is committed or pushed:

```bash gf:run=trial
goodfence attach . --target origin/main
goodfence check --target origin/main
```

`goodfence check: OK` means the check found no blocking regression under the active policy (warnings and waived findings may remain). Skip a test or paste a large function twice, and run the check again.

`check --ci` does not work with this trial, whatever its message says about `goodfence init`. It needs a [team policy](#adopt-it-as-a-team) on the target branch.

### Windows

**The Windows x64 binary needs a committed team policy.** If your repository has no `.goodfence/` yet, [set it up once](#adopt-it-as-a-team) with the Python CLI on Linux, macOS or WSL.

Use `goodfence.exe` for checks and hooks. The [command comparison](docs/HOOKS.md#python-and-goodfenceexe-differences) lists unsupported options and merge limitations. Keep the Python check in protected CI as the final authority on merges.

Sign in with `gh auth login` using GitHub CLI 2.102 or later. Download the signed executable, the archive, license files and checksums.

```powershell gf:norun=needs-published-release
gh release download v0.18.0 --repo st-n/goodfence --dir goodfence-0.18.0 `
  --pattern goodfence.exe --pattern 'goodfence-*-win-x64.zip' --pattern SHA256SUMS-win.txt `
  --pattern LICENSE --pattern THIRD_PARTY_NOTICES.md --pattern COPYRIGHT-library.html
```

[Verify the signature, attestations and checksums](SECURITY.md#windows) in `goodfence-0.18.0`. In PowerShell, open that verified directory and run `$env:Path = "$($PWD.Path);$env:Path"` to add it for this session. Switch to the root of a full clone with `origin/main` in the same terminal. Confirm `(Get-Command goodfence.exe).Source` points to the verified file. Windows Defender can take a few seconds on first launch.

```powershell gf:winrun
goodfence.exe check --ci --target origin/main
```

For agent hooks, follow [Windows setup](docs/HOOKS.md#windows-setup) (`--shell`: `pwsh`, `powershell`, `git-bash`, `cmd`).

### Update

Use the command for your installation:

```bash gf:norun=needs-published-release
uv tool install --upgrade goodfence
# or: pipx upgrade goodfence
# or: brew upgrade st-n/tap/goodfence
# or, in its virtual environment: pip install --upgrade goodfence
```

`uv tool upgrade` and `pipx upgrade` stay on the old version if you installed from a downloaded wheel. `goodfence upgrade` prints these two commands too; after a wheel installation, do not use them. With uv, use the command above. With pipx, run `pipx uninstall goodfence` and then `pipx install goodfence`.

On Windows, download and verify the new files as above. If your hook runs a downloaded native binary, download and verify the new one. If you keep it in a new folder, [replace the path in your hook entry](docs/HOOKS.md#agent-stop-hook).

If you installed the agent skill, run `goodfence skills install` after the update.

If you use a Stop hook, run the program named in your hook entry with `--version` and check that it prints `0.18.0`. `goodfence --version` and `doctor` do not prove this. Then run `hook test --host <id>` with that same program, because the Python and the native program each refuse an entry of the other. Only `0.18.x` gets [security fixes](SECURITY.md#supported-versions).

Change your own scripts if they look for [exit code `2` of `goodfence hook stop`](docs/HOOKS.md#read-the-answer-in-your-own-script) or call [`goodfence review`](docs/REVIEW.md#moving-from-v0170).

### Adopt it as a team

Before staging team policy, [preserve its line endings on checkout](docs/HOOKS.md#preserve-team-policy-on-checkout), especially if anyone uses `core.autocrlf=true`.

Use a **fresh, full clone** with no existing policy. Keep the disposable local trial separate. If your team already committed `.goodfence/`, use that policy and go straight to [agent setup](#recommended-setup-for-coding-agents).

```bash gf:run=team
git switch -c add-goodfence origin/main
goodfence attach . --mode team --target origin/main
git add .goodfence
git commit -m "Add goodfence policy"
```

Open a pull request and merge it after review. From then on, run `goodfence check --ci --target origin/main` in CI, with full history and from a workflow that pull requests cannot edit.

### Recommended setup for coding agents

1. Preview `goodfence setup`, then run `goodfence setup --apply` to install Stop hooks and agent instructions ("skills") for Claude Code, Codex, and Antigravity. It asks `[y/N]`; without a terminal, pass `--accept-plan <sha256>` with the digest from the preview. For Antigravity, run it once more with `--host antigravity`: setup can miss a new installation.
2. **Codex only: trust the hook.** Start `codex` once in a terminal. It says `Hooks need review`. Look at the hook and trust it. Until then Codex skips it, `codex exec` does not say so, and nothing is checked, although `goodfence hook test` passes. Codex asks again when the hook entry changes.
3. To configure manually, print your [Stop hook configuration](docs/HOOKS.md#agent-stop-hook) with `goodfence hook stop-config --host codex` (or any supported hook host) and merge the JSON into the settings file listed for your host.
4. Run `goodfence hook test --host <id>` to try the configured command in a temporary repository. Then try your own repository: skip a test, let the agent end its turn, and see whether it is told to undo the skip. `goodfence doctor` does [not show this](docs/HOOKS.md#check-that-the-hook-really-checks). For Git checks, see [pre-push setup](docs/HOOKS.md#git-pre-push-hook).

The hooks of the native binary check only team policy that is on the target branch. For a local trial, use the Python hook, which `goodfence setup` installs. Without a remote, use `main` as the target.

**Husky:** goodfence does not work in a clone in which Husky or a similar tool has set `core.hooksPath`. The Stop hook then stops the agent there, also if the repository does not use goodfence. See [what works](docs/HOOKS.md#husky-and-other-local-corehookspath-settings).

To leave again, see [Remove goodfence](docs/HOOKS.md#remove-goodfence).

[Local impact tracking](docs/IMPACT.md) is optional and off by default. Ask the user before enabling it. Only an interactive user can run `goodfence impact --enable-local`.

For `check`, exit code `0` is clean, `1` means findings, and `2` means goodfence could not decide (treat it as a failure). [`goodfence review pack`](docs/REVIEW.md) returns `0` if the pack is complete, `2` for an error and `3` if it refuses, for example because it found a secret. For a test fixture that only looks like a secret, use `goodfence allowlist-hash`. The older form `goodfence review --dry-run` still works in this release.

## Measurements

Both tables come from sealed result files. [Benchmarks](docs/BENCHMARK.md) has the method, every workload, discarded or incomplete runs, and the cases where it got slower.

<!-- gf:receipt id=readme-speed -->
| Machine and workload | Runs | Median, v0.12.0 tag (unreleased native) | Median, v0.13.0 | p95 (95% upper bound) |
|---|---:|---:|---:|---:|
| Linux workstation, `check --ci` on goodfence (repeat run) | 60 | 499.8 ms | 460.6 ms | 472.0 ms (476.5 ms) |
| Linux workstation, local `check` on goodfence | 60 | 247.3 ms | 265.0 ms | 275.5 ms (279.1 ms) |
| Linux workstation, `check --ci` on generated large repo (repeat run) | 60 | 2845.1 ms | 1065.4 ms | 1086.5 ms (1104.9 ms) |
| Linux workstation, `hook stop` (single-file fixture, interleaved) | 498 | 13.2 ms | 13.3 ms | 13.6 ms (13.7 ms) |
| Windows workstation (Defender on), warm `check` (small sample repo) | 60 | — | 29.1 ms | 38.5 ms (42.4 ms) |
| Windows workstation (Defender on), `hook stop` (small sample repo) | 500 | — | 85.3 ms | 115.8 ms (118.3 ms) |

Repeated native-engine runs on unchanged repos, including process start. Linux rows time the source-built native binary (not shipped; Linux/macOS ship the Python wheel, not timed here). Windows rows time shipped `goodfence.exe` on a three-file sample repo. Versus the unreleased v0.12.0 native build: local `check` is +7.1% on goodfence (+1.7% on the large repo); `check --ci` is -7.8% to -62.6%. Single first Windows `--version` launch with Mark-of-the-Web: 6781 ms (no v0.12.0 baseline). Archived receipts: `68d13c2d8632`, `0ed622d36c46`.
<!-- gf:receipt end -->

*Note: locked `v0.13.0` result; Linux/macOS native archives ship since `v0.14.0` ([Benchmarks](docs/BENCHMARK.md)).*

<!-- gf:receipt id=readme-corpus -->
| Corpus check | Shell | PowerShell | Total |
|---|---:|---:|---:|
| Distinct script blobs (91 public repos) | 18,243 | 16,114 | 34,357 |
| Python and Linux native engine agreement | — | — | 34,357 (0 diffs) |
| Bypasses we planted, caught (our generator, any finding) | 2,000 / 2,000 | 2,000 / 2,000 | none missed (0 shell, 0 PowerShell) |
| Seeded random mutations | — | — | 1,689 (0 crashes, 0 diffs) |

Ran with the Linux native binary (not `goodfence.exe`). Agreement shows parity between our two engines, not external ground truth; ShellCheck, `pwsh` and PSScriptAnalyzer were unavailable. Receipts: `1667c75f2030`, `2aa6889d195e` (shards `15ee93c80c60, 61ea79b84fb1, 663658aa7fca, c08837bdcfc4`).
<!-- gf:receipt end -->

## How it decides

```mermaid
flowchart LR
  T["Target branch<br/>policy and baseline"] --> M["The merge that would result"]
  H["Your branch"] --> M
  T --> D{"Compare"}
  M --> D
  D -->|no worse| Z["exit 0"]
  D -->|worse| O["exit 1"]
  D -->|cannot tell| U["exit 2"]
```

This holds only if the workflow and the goodfence version that run the check are trusted too. The [threat model](docs/THREAT_MODEL.md) says what is covered and what is not.

## Languages

goodfence has 11 language IDs. `mobile` covers Swift and Kotlin.

| ID | Copies | Cycles | Forbidden imports | Suppressions | Test integrity & skips | Windows program |
|---|---|---|---|---|---|---|
| `python` | yes | fails | yes | yes | yes | yes |
| `rust` | yes | fails | yes | yes | yes | yes |
| `jsts` | yes | fails | yes | yes | yes | yes |
| `cpp` | yes | warns | yes | yes | yes | not with import rules |
| `csharp` | yes | warns | yes | yes | yes | yes |
| `mobile` | yes | warns | no | yes | yes | yes |
| `wgsl` | yes | warns | yes | yes | no | yes |
| `hlsl` | yes | warns | yes | yes | no | no |
| `gdshader` | yes | warns | yes | no | no | no |
| `shell` | yes | warns | yes | yes | no | yes |
| `powershell` | yes | warns | yes | yes | no | yes |

List a language under `[cycles] gate` to turn `warns` into `fails`. The first six are on by default. Default CI analysis checks workflow and build gates (`[ci]`) and test integrity (`[tests.integrity]`, optional `check --junit PATH`). Standalone shell, PowerShell and shaders are opt-in. [Scripts](docs/SCRIPTS.md) explains how goodfence finds build steps whose failure is hidden.

## Verify a release

The optional verified install in the Quickstart checks online that our release workflow built the wheel from the `v0.18.0` tag. PyPI distributions carry the same wheel and source-archive bytes listed in `SHA256SUMS.txt`, together with PEP 740 attestations from the same Trusted Publisher workflow (you can compare a `pip download` against the attested `SHA256SUMS.txt`). To verify checksums locally (`SHA256SUMS.txt` covers the wheel, sdist and SBOM; `SHA256SUMS-native.txt` covers the `linux-x64`, `linux-arm64` and `macos-arm64` native archives), pass only the checksum file that lists the asset(s) you downloaded:

```bash gf:norun=needs-published-release
# Linux (Python wheel/sdist/SBOM, or replace with SHA256SUMS-native.txt for Unix native archives)
sha256sum -c --strict --ignore-missing SHA256SUMS.txt
# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
```

On Windows, the [PowerShell check](SECURITY.md#windows) compares every file with `SHA256SUMS-win.txt` and stops unless `goodfence.exe`'s Authenticode signature is valid, names the expected publisher and has a timestamp. The [security policy](SECURITY.md#verify-a-release) also covers the signed Git tag. We claim no SLSA level, and the component list (SBOM) covers the wheel and source archive only, not the native binaries (`goodfence.exe` or Unix native tarballs).

## What goodfence does not replace

- **Compilers, type checkers and tests.** goodfence does not know whether your code is correct.
- **Linters.** It notices new suppressions of Ruff, Clippy, ESLint, ShellCheck and others. It does not run them.
- **Secret and vulnerability scanners.** `goodfence review pack` checks only the changes that it packs.
- **Human review.** A clean result means "no worse by these rules", not "good".

It has blind spots. A test removed by a runtime condition, an import whose name is computed, or a shell command assembled at run time can pass. The [threat model](docs/THREAT_MODEL.md) and [Scripts](docs/SCRIPTS.md) list the misses we know about.

## Documentation

| You want to | Read |
|---|---|
| Check CI workflows, Makefiles, linter configs, shell and PowerShell | [Scripts](docs/SCRIPTS.md) |
| Add or remove a hook | [Hooks](docs/HOOKS.md) |
| Pack a change for a reviewer, offline | [Review](docs/REVIEW.md) |
| Understand local impact counts and the CI Scoreboard | [Impact](docs/IMPACT.md), [Scoreboard](docs/SCOREBOARD.md) |
| Import C++, ROS 2, Unreal, Unity or shader boundaries | [C++](docs/CPP_IMPORT.md), [ROS 2](docs/ROS2.md), [Unreal](docs/UNREAL.md), [Unity](docs/UNITY.md), [Shaders](docs/SHADERS.md) |
| Catch source packed onto a few long lines | [Compression](docs/COMPRESSION.md) |
| See how it was measured | [Benchmarks](docs/BENCHMARK.md) |
| Understand the design or its limits | [Architecture](docs/ARCHITECTURE.md), [Threat model](docs/THREAT_MODEL.md) |
| Report a problem or send a change | [Security policy](SECURITY.md), [Contributing](CONTRIBUTING.md) |

## Prior art

goodfence builds on ideas from these tools. [ArchUnit](https://github.com/TNG/ArchUnit) (Java), [import-linter](https://github.com/import-linter/import-linter) (Python) and [dependency-cruiser](https://github.com/sverweij/dependency-cruiser) (JavaScript/TypeScript) check architecture rules in the build, and each knows its own ecosystem in more depth. [jscpd](https://github.com/kucherenko/jscpd) finds copies in far more languages. [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) checks Rust licenses, advisories, bans and sources, which goodfence does not.

If one of them covers your repository, use it. goodfence is for repositories with several languages, or where you want protected CI to read rules from the target branch built in (the tools above can also be run from a protected workflow, though setting that up is up to you). It runs beside any of them.

[Third-party notices](docs/THIRD_PARTY_NOTICES.md) credits the papers, standards and Rust crates we build on. goodfence is licensed under [Apache-2.0](LICENSE).
