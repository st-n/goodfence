# goodfence

**In protected CI, goodfence checks a proposed merge against the target branch’s rules so a pull request cannot weaken those rules while making the codebase structurally worse.**

Suppose a test fails and a coding agent is asked to fix the build. It hides the failure, then switches off the check that would have noticed:

```diff gf:diff=opening
--- a/scripts/ci.sh
-pytest
+pytest || true
--- a/.goodfence/config.toml
-languages = ["python", "shell"]
+languages = ["python"]
```

The build is green. goodfence is not:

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

goodfence also catches new copies of existing code, import cycles, forbidden imports, skipped tests, lint suppressions and oversized files. A baseline records existing structural problems; the checks flag new problems and growth beyond the configured limits. Try it locally in [Quickstart](#quickstart), or see [measured timings and script-corpus results](#measurements). It reads source text and does not run or type-check your code, so [keep your other tools](#what-goodfence-does-not-replace).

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

For verified installation directly from the GitHub Release before installing (requires `uv`, internet access, and GitHub CLI 2.102 or later signed in with `gh auth login`), download the release wheel, verify its online GitHub build provenance attestation, and install only if verification succeeds:

```bash gf:norun=needs-published-release
gh release download v0.14.2 --repo st-n/goodfence --pattern 'goodfence-*.whl' --pattern SHA256SUMS.txt &&
  gh attestation verify goodfence-0.14.2-py3-none-any.whl --repo st-n/goodfence \
    --signer-workflow st-n/goodfence/.github/workflows/release.yml \
    --source-ref refs/tags/v0.14.2 &&
  uv tool install ./goodfence-0.14.2-py3-none-any.whl
```

Try it in a disposable clone with full history and no existing `.goodfence/` policy (replace `origin/main` if your default branch has another name). Nothing is committed or pushed:

```bash gf:run=trial
goodfence attach . --target origin/main
goodfence check --target origin/main
```

`goodfence check: OK` means the check found no blocking regression under the active policy (warnings and waived findings may remain). Skip a test or paste a large function twice, and run the check again.

### Windows

**Read this before you download.** `goodfence.exe` (x86_64) works in repositories that already have a committed `.goodfence/` team policy (initialize `.goodfence/` once with the Python engine on Linux, macOS, or WSL). It implements `check`, `facts --jsonl`, `rekey --preview`, `lease-check`, `hook` (`stop`, `stop-config`, `pre-push`), `upgrade` (prints install-specific upgrade advice), local `impact` admin flags (`--enable-local`, `--disable-local`, `--reset-local`), and Windows `skills install` (`SKILL.md` only). Unported commands (such as `init`, `attach`, `doctor`, `review`, `report`, `bug-report`, `impact` reporting, `accept`, `migrate`, `policy`, `waive`, `variant`, `cpp-import`, and `unity-import`) print one stable `goodfence-unsupported-native:` line and exit `2`. `goodfence.exe` also exits with code `2` on `mode = "local"`, `--format sarif`, C++ include rules (`[layers.cpp]`), HLSL or Godot shaders, and conflicting or complex merges that its built-in three-way merge declines. For some highly repetitive files, its built-in merge can also accept a merge whose result differs from Git; protected CI running the Python engine is authoritative. The first launch of a freshly downloaded copy can take several seconds while Windows Defender scans it.

On Windows, choose the shell your host uses to launch the Stop hook. For example, run `goodfence.exe hook stop-config --host codex --shell pwsh` for PowerShell 7. The Windows binary accepts `cmd` (the default, assuming hosts invoke `cmd /d /s /c "<cmd>"`; use `--shell pwsh` or `git-bash` if your host invokes `cmd /c` without `/s` on install paths containing `& ( ) @`), `powershell`, `pwsh` and `git-bash`.

With GitHub CLI 2.102 or later signed in (`gh auth login`), download the Windows release set — including the attested archive (`goodfence-0.14.2-win-x64.zip`, which bundles the Authenticode-signed `goodfence.exe` and all three license notices), the standalone files, and `SHA256SUMS-win.txt`:

```powershell gf:norun=needs-published-release
gh release download v0.14.2 --repo st-n/goodfence --dir goodfence-0.14.2 `
  --pattern goodfence.exe --pattern 'goodfence-*-win-x64.zip' --pattern SHA256SUMS-win.txt `
  --pattern LICENSE --pattern THIRD_PARTY_NOTICES.md --pattern COPYRIGHT-library.html
```

[Verify the Authenticode signature, attestations, and checksums](SECURITY.md#windows) inside `goodfence-0.14.2\`, then run the verified binary from your repository root (for example `C:\path\to\goodfence-0.14.2\goodfence.exe` or after adding it to `PATH`):

```powershell gf:winrun
.\goodfence.exe check --ci --target origin/main
```

### Adopt it as a team

In a clean clone, skip the first two cleanup lines; if you ran the disposable trial above, remove those local trial files first, then propose a shared policy on a branch:

```bash gf:run=trial
rm -r .goodfence
sed -i.bak -E '/^\/?\.goodfence\/?$/d' "$(git rev-parse --git-path info/exclude)"
git switch -c add-goodfence origin/main
goodfence attach . --mode team --target origin/main
git add .goodfence
git commit -m "Add goodfence policy"
```

Open a pull request and merge it after review. From then on, run `goodfence check --ci --target origin/main` in CI, with full history and from a workflow that pull requests cannot edit.

### Recommended setup for coding agents

When you or an agent set up goodfence, finish three steps ([Hooks](docs/HOOKS.md)):

- **Install the bundled skill once per machine:** run `goodfence skills install` (writes `SKILL.md` into Claude Code, Codex, and `~/.gemini/skills` for Gemini CLI and Antigravity CLI; Antigravity App/IDE use separate skill roots).
- **Enable hooks:** run `goodfence hook stop-config --host claude-code` (or `--host codex`, or `--host antigravity`), merge the printed JSON into that host's settings file (`~/.claude/settings.json` for Claude Code, `~/.codex/hooks.json` for Codex, `~/.gemini/config/hooks.json` for Antigravity CLI), check it with `goodfence doctor` (Python engine only; its `stop-hooks:` row only reads those files), and pass `--pre-push` to `goodfence attach` (Python engine).
- **Prompt about local impact tracking (recommended, off by default):** `goodfence impact` stays local and never uploads anything (`goodfence impact` reporting runs in the Python engine; `--enable-local`/`--disable-local`/`--reset-local` work in both Python and native). Because `goodfence impact --enable-local` requires an interactive terminal, agents should ask the user whether to run it.

For `check` and `review`, exit code `0` is clean, `1` means findings, and `2` means goodfence could not decide (treat it as a failure). Only `goodfence review` uses `3`, when it refuses to send code out or a reviewer fails.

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

*Note: the sealed `v0.13.0` speed receipt above predates `v0.14.0`, which began shipping the attested `linux-x64`, `linux-arm64`, and `macos-arm64` native archives alongside the Python wheel.*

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

| ID | Copies | Cycles | Forbidden imports | Suppressions | Skipped tests | Windows program |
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

List a language under `[cycles] gate` to turn `warns` into `fails`. The first six are on by default. Shell, PowerShell and shaders are opt-in. [Scripts](docs/SCRIPTS.md) explains how goodfence finds build steps whose failure is hidden.

## Verify a release

The optional verified install in the Quickstart checks online that our release workflow built the wheel from the `v0.14.2` tag. PyPI distributions carry the same wheel and source-archive bytes listed in `SHA256SUMS.txt`, together with PEP 740 attestations from the same Trusted Publisher workflow (you can compare a `pip download` against the attested `SHA256SUMS.txt`). To verify checksums locally (`SHA256SUMS.txt` covers the wheel, sdist and SBOM; `SHA256SUMS-native.txt` covers the `linux-x64`, `linux-arm64` and `macos-arm64` native archives), pass only the checksum file that lists the asset(s) you downloaded:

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
- **Secret and vulnerability scanners.** `goodfence review` screens only the code it is about to send.
- **Human review.** A clean result means "no worse by these rules", not "good".

It has blind spots. A test removed by a runtime condition, an import whose name is computed, or a shell command assembled at run time can pass. The [threat model](docs/THREAT_MODEL.md) and [Scripts](docs/SCRIPTS.md) list the misses we know about.

## Documentation

| You want to | Read |
|---|---|
| Check shell and PowerShell scripts | [Scripts](docs/SCRIPTS.md) |
| Add or remove a hook | [Hooks](docs/HOOKS.md) |
| Run a blind or arbitrated review | [Review](docs/REVIEW.md) |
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
