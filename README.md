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

The script now reports success even when pytest fails. The protected check catches both changes:

```bash gf:run=opening gf:rc=1
goodfence check --ci --target origin/main
```

```text gf:out
[NOT JUDGED] not switched on in `languages` of .goodfence/config.toml: shell (1 file)
goodfence check: FAIL (2 blocking, 0 warnings, 0 waived)
HARD FAIL goodfence-gate-bypass-added scripts/ci.sh:1 or-noop:pytest: pytest || true, expected preserve gate failure
    script masks a gate failure. Let the command fail when it finds something.
HARD FAIL goodfence-policy-loosened .goodfence/config.toml:1 languages: without "shell", expected as strict as on the target
    `languages` without "shell": this allows more than the target does. Only an owner can approve that.
Next: repair what HARD FAIL names, then run `goodfence check` again.
```

Rules come from the target branch, so a PR cannot loosen and break them together. Policy loosening fails until an owner approves it (`goodfence accept` or a CI approval comment). Restore the config line and only `goodfence-gate-bypass-added` fails. Existing `schema = 1` policies upgrade with `goodfence migrate --write`.

Compare against the target branch without storing a baseline. goodfence flags new copies of code, import cycles, forbidden imports, skipped or weakened tests, deleted tests (when blocked), CI/Makefile/package.json gate removals or bypasses, linter-config weakening, new lint suppressions and growth beyond configured limits. It reads source text without running or type-checking your code. [Keep running your tests and linters](#what-goodfence-does-not-replace).

## Quickstart

### Linux and macOS

You need Git, for the check in CI version 2.38 or later. goodfence is one program and needs no Python. Install it with [uv](https://docs.astral.sh/uv/) or `pipx`, via Homebrew, or from a [release archive](#systems):

```bash gf:norun=needs-published-release
uv tool install goodfence
# or: pipx install goodfence
# or, inside a virtual environment: pip install goodfence
```

On Apple Silicon macOS and Linux (`x86_64`/`arm64`), you can also install via Homebrew:

```bash gf:norun=needs-published-release
brew install st-n/tap/goodfence
```

To verify the release asset before installing, sign in with `gh auth login` using GitHub CLI 2.102 or later. The following commands require internet access and install only after GitHub verifies build provenance.

```bash gf:norun=needs-published-release
# on ARM64: manylinux_2_28_aarch64, on a Mac: macosx_13_0_arm64
wheel=goodfence-0.19.1-py3-none-manylinux_2_28_x86_64.whl
gh release download v0.19.1 --repo st-n/goodfence --pattern "$wheel" &&
  gh attestation verify "$wheel" --repo st-n/goodfence \
    --signer-workflow st-n/goodfence/.github/workflows/release.yml \
    --source-ref refs/tags/v0.19.1 &&
  uv tool install "./$wheel"
```

Try it in a disposable clone with full history and no existing `.goodfence/` policy (replace `origin/main` if your default branch has another name). Nothing is committed or pushed:

```bash gf:run=trial
goodfence attach . --target origin/main
goodfence check --target origin/main
```

Run `goodfence accept` at a terminal between the two: `attach` creates a local `schema = 2` policy that blocks checks with `goodfence-policy-drift` until a person accepts it. `goodfence check: OK` means no blocking regression under the active policy (warnings or approved findings may remain). Skip a test or paste a large function twice, and run the check again.

To create a team policy from scratch, run `goodfence init` to preview and `goodfence init --apply` to write `.goodfence/config.toml`.

`attach` writes a local `.goodfence/config.toml` and excludes `/.goodfence/` in `.git/info/exclude`. `goodfence detach` undoes the trial.

`check --ci` does not work with this trial: it reads only what is committed, and the policy of the trial is not. It needs a [team policy](#adopt-it-as-a-team) on the target branch.

### Windows

You need Windows x64 and Git for Windows. Python, the GitHub CLI and a GitHub account are not needed. Paste this into PowerShell. It downloads the program, checks it, and puts it into a folder of your own:

```powershell gf:norun=needs-published-release
& {
  $ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
  $from = 'https://github.com/st-n/goodfence/releases/download/v0.19.1'
  $zip = 'goodfence-0.19.1-win-x64.zip'
  $names = 'goodfence.exe', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'COPYRIGHT-library.html'
  $publisher = 'CN=Austin Speelman, O=Austin Speelman, L=Monroe, S=wa, C=US'
  $temp = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
  New-Item -ItemType Directory $temp | Out-Null
  foreach ($file in $zip, 'SHA256SUMS-win.txt') { Invoke-WebRequest "$from/$file" -OutFile "$temp\$file" -UseBasicParsing }
  $sums = @{}
  foreach ($line in Get-Content "$temp\SHA256SUMS-win.txt") { $sums[$line.Substring(66)] = $line.Substring(0, 64) }
  function Test-Sum($folder, $name) {
    if ((Get-FileHash "$folder\$name" -Algorithm SHA256).Hash -ne $sums[$name]) { throw "Wrong SHA-256: $name" }
  }
  Test-Sum $temp $zip
  Expand-Archive "$temp\$zip" "$temp\files"
  $found = @(Get-ChildItem "$temp\files" -Recurse -Force | ForEach-Object { $_.Name })
  if (Compare-Object $names $found) { throw "Unexpected files in ${zip}: $found" }
  foreach ($name in $names) { Test-Sum "$temp\files" $name }
  $sig = Get-AuthenticodeSignature "$temp\files\goodfence.exe"
  if ($sig.Status -ne 'Valid') { throw "Signature: $($sig.Status)" }
  if ($sig.SignerCertificate.Subject -cne $publisher) { throw "Signed by: $($sig.SignerCertificate.Subject)" }
  if ($null -eq $sig.TimeStamperCertificate) { throw 'No timestamp' }
  $version = & "$temp\files\goodfence.exe" --version
  if ($zip -ne "$($version -replace ' ', '-')-win-x64.zip") { throw "This is another version: $version" }
  $folder = Join-Path $env:LOCALAPPDATA 'Programs\goodfence'
  New-Item -ItemType Directory -Force $folder | Out-Null
  foreach ($name in $names) { Copy-Item "$temp\files\$name" "$folder\$name" -Force }
  Remove-Item $temp -Recurse
  # Add the folder to your Path. Entries like %USERPROFILE%\bin stay as they are.
  $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
  $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
  if (($path -split ';') -notcontains $folder) {
    $key.SetValue('Path', "$path;$folder".TrimStart(';'), 'ExpandString')
    [Environment]::SetEnvironmentVariable('GOODFENCE_NOT_SET', $null, 'User')  # changes nothing, but tells Windows to read Path again
  }
  "Installed: $version in $folder"
}
```

The signature shows who published the program. The checksum alone shows only that the download is complete, because the list comes from the same page. [More checks](SECURITY.md#windows).

Open a new terminal, so that it finds `goodfence`, and go to the root of your repository. Windows Defender can take a few seconds on the first start.

```powershell gf:norun=needs-published-release
goodfence init
goodfence init --apply
goodfence setup
goodfence setup --apply
```

`init` previews and `init --apply` writes `.goodfence/`. Commit and merge it (local: `init --local --apply`, then `goodfence accept`). `setup` previews, `--apply` installs your agent's hook; run `goodfence skills install` for agent instructions. If `.goodfence/` already exists, skip `init`.

Check a branch like this:

```powershell gf:winrun
goodfence.exe check --ci --target origin/main
```

[Windows setup](docs/HOOKS.md#windows-setup) explains the hooks (`--shell`: `pwsh`, `powershell`, `git-bash`, `cmd`).

### Systems

| System | Native binary | Notes |
|---|---|---|
| Windows x64 | yes | |
| Windows on ARM | not yet | x64 binary runs under Windows 11 emulation (untested) |
| Linux x64 and ARM64 with glibc 2.28 or later | yes | |
| Alpine and other systems with musl | not yet | |
| macOS 13 or later on Apple silicon | yes | |
| macOS on Intel | no | |

The packages on PyPI hold the same programs. On a system without one, `pip`, `pipx` and `uv` say so and install nothing, unless you allow only wheels (`--only-binary`): then they take an old version with the former Python engine.

To download the standalone Linux or macOS binary directly and check its SHA-256 (uninstall a `goodfence` from `uv` or `pipx` first):

```bash gf:norun=needs-published-release
(
  set -euo pipefail
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) name=goodfence-0.19.1-linux-x64 ;;
    Linux-aarch64) name=goodfence-0.19.1-linux-arm64 ;;
    Darwin-arm64) name=goodfence-0.19.1-macos-arm64 ;;
    *) echo "There is no native program for this system"; exit 1 ;;
  esac
  from=https://github.com/st-n/goodfence/releases/download/v0.19.1
  cd "$(mktemp -d)"
  curl --proto '=https' -fsSL -O "$from/$name.tar.gz" -O "$from/SHA256SUMS-native.txt"
  if command -v sha256sum > /dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
  grep -F "  $name.tar.gz" SHA256SUMS-native.txt | "${sum[@]}" -c -
  tar -xzf "$name.tar.gz"
  "$name/goodfence" --version || { echo "There is no native program for this system"; exit 1; }
  mkdir -p "$HOME/.local/bin"
  mv -f "$name/goodfence" "$HOME/.local/bin/goodfence"
  echo "The archive is still in $PWD"
  case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "Add this line to the settings of your shell: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;; esac
)
```

This shows that the download is complete, not where it came from. For that, [check the provenance](SECURITY.md#without-the-github-cli). The signature inside the macOS program is an ad-hoc one and names nobody.

### Update

Before updating from 0.18, [check for policy values that can never match](CHANGELOG.md#when-you-update-from-0180). Correct them while the old version still checks your pull requests.

Use the command for your installation:

```bash gf:norun=needs-published-release
uv tool install --upgrade goodfence
# or: pipx upgrade goodfence
# or: brew upgrade st-n/tap/goodfence
# or, in its virtual environment: pip install --upgrade goodfence
```

`uv tool upgrade` and `pipx upgrade` stay on the old version if you installed from a downloaded wheel. `goodfence upgrade` prints these two commands too; after a wheel installation, do not use them. With uv, use the command above. With pipx, run `pipx uninstall goodfence` and then `pipx install goodfence`.

On Windows, or with a downloaded native program, run the download block above again with the new version. The folder stays the same, so the hook entry does too. If you use another folder, [replace the path in your hook entry](docs/HOOKS.md#agent-stop-hook).

**From 0.18 or older, update every computer and CI before migrating to version 2.** Run `goodfence doctor` in each repository after the update.

- **Stop hook.** An old entry runs `python -I -m goodfence`. If Python or the module is gone, the agent can stop unchecked. For entries goodfence wrote, doctor reports `FAIL` (exit `1`) if the program is missing and `WARN` if the old program is still there. Renew it with `goodfence setup --host <id> --apply`. Renew existing Cursor entries too (`goodfence setup --host cursor --apply`) for `"loop_limit": 7`. `goodfence hook test` exits `2` on old Python entries. [Test custom entries in the agent](docs/HOOKS.md#check-that-the-hook-really-checks).
- **Git hook.** With `schema = 1` for this clone alone, the hook refuses every push until you run `goodfence migrate --write` in a terminal. Renew the managed hook with `goodfence attach --pre-push`. In a custom hook, replace `python -m goodfence hook pre-push "$@"` with `goodfence hook pre-push "$@"`.
- **Skill and local counts.** If you use the skill, run `goodfence skills install`. If you enabled local impact counts, run `goodfence impact --enable-local` again.

Version 1 team policies still work. `goodfence migrate` previews the move to version 2. `goodfence migrate --write` applies it. Merge that change on its own. After migration, deleted tests warn by default (`removed = "notice"`). To keep blocking them, set `removed = "block"` under `[tests]`. Adding the first [`owners` list](docs/APPROVE.md#set-it-up) to an existing policy fails CI once. An owner must merge it past the check. See the [changelog](CHANGELOG.md) for other changes.

If you use a Stop hook, run the program named in your hook entry with `--version` and check that it prints `0.19.1`, then run `hook test --host <id>` with that same program. `goodfence --version` and `doctor` do not prove this. Only `0.19.x` gets [security fixes](SECURITY.md#supported-versions).

### Adopt it as a team

Before staging team policy, [preserve its line endings on checkout](docs/HOOKS.md#preserve-team-policy-on-checkout), especially if anyone uses `core.autocrlf=true`.

Use a **fresh, full clone** with no existing policy. Keep the disposable local trial separate. If your team already committed `.goodfence/`, use that policy and go straight to [agent setup](#recommended-setup-for-coding-agents).

```bash gf:run=team
git switch -c add-goodfence origin/main
goodfence attach . --mode team --target origin/main
git add .goodfence
git commit -m "Add goodfence policy"
```

Open a pull request and merge it after review. From then on, run `goodfence check --ci --target origin/main` in CI, with full history and from a workflow that pull requests cannot edit. On GitHub, `goodfence init --workflow --apply` writes such workflows, in which [owners approve findings by comment](docs/APPROVE.md).

If your policy is on another branch than the default one, for example on `develop` while `main` has none, run `git remote set-head origin develop` in each clone. Until then, a check without `--target` compares with `main`. If a clone has several remotes, call the one that you merge into `origin` or `upstream`.

### Recommended setup for coding agents

1. Preview `goodfence setup`, then run `goodfence setup --apply` to install Stop hooks for Claude Code, Codex, and Antigravity. It asks `[y/N]`; without a terminal, pass `--accept-plan <sha256>` with the digest from the preview. Run `goodfence skills install` after it to install the agent instructions. For Antigravity, run `setup --apply --host antigravity` as well: auto-detection can miss a new install.
2. **Codex only: trust the hook.** Start `codex` once in a terminal. It says `Hooks need review`. Look at the hook and trust it. Until then Codex skips it, `codex exec` does not say so, and nothing is checked, although `goodfence hook test` passes. Codex asks again when the hook entry changes.
3. To configure manually, print your [Stop hook configuration](docs/HOOKS.md#agent-stop-hook) with `goodfence hook stop-config --host codex` (or any supported hook host) and merge the JSON into the settings file listed for your host.
4. Run `goodfence hook test --host <id>` to try the configured command in a temporary repository. Then try your own repository: skip a test, let the agent end its turn, and see whether it is told to undo the skip. `goodfence doctor` does [not show this](docs/HOOKS.md#check-that-the-hook-really-checks). For Git checks, see [pre-push setup](docs/HOOKS.md#git-pre-push-hook).

Hooks check both team policy on the target branch and a local policy after `goodfence accept`. Without a remote, use `main` as the target.

**Husky, simple-git-hooks, lefthook:** goodfence works beside them. Its `pre-push` check needs [one line in your own hook](docs/HOOKS.md#husky-and-other-hook-managers).

To leave again, see [Remove goodfence](docs/HOOKS.md#remove-goodfence).

[Local impact tracking](docs/IMPACT.md) is optional and off by default. Ask the user before enabling it. Only an interactive user can run `goodfence impact --enable-local`.

For `check`, exit code `0` is clean, `1` means findings, and `2` means goodfence could not decide (treat it as a failure). [`goodfence review pack`](docs/REVIEW.md) returns `0` if the pack is complete, `2` for an error and `3` if it refuses, for example because it found a secret. For a test fixture that only looks like a secret, use `goodfence allowlist-hash`. The older form `goodfence review --dry-run` still works in this release.

## Measurements

These tables compare 0.18.0 as shipped with 0.19.0 on Goodfence itself, our game engine (`voxel-engine`, not public), Home Assistant and a large generated project. The new one is the release candidate, built before its version number was raised. At default settings, 0.19.0 is faster in the first run, the repeated run and `--ci`, except in the repeated run on the generated project on Windows. It is slower on Linux with two threads on four processors (on Windows measured only on Goodfence itself) in the first run and `--ci`: clearly on our game engine, where those runs also need more processor work, and slightly in some other runs. The Stop hook takes a little longer on Home Assistant, and on the generated project on Windows. Peak memory is higher on the generated project and in some other runs on Windows. The program file is much larger, and the first check after the update fills the cache anew. [Benchmarks](docs/BENCHMARK.md) says how this was measured and shows every row.

<!-- bench:speed-short -->
Linux: goodfence 0.18.0 (5.4 MiB) against goodfence 0.19.0 (candidate) (11.8 MiB), 30 runs each on AMD Ryzen 9 9950X3D 16-Core Processor, 2026-12-26.

Windows: goodfence 0.18.0 (4.9 MiB) against goodfence 0.19.0 (candidate) (10.1 MiB), 30 runs each on Intel64 Family 6 Model 85 Stepping 4, GenuineIntel, 2026-12-26. Windows Search paused.

| System | Project | Run | Old | New | Time | Instructions | Memory | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Linux | goodfence | first run | 470 (473) | 280 (284) | -40 % | +4 % | 129 → 97 | valid |
| Linux | goodfence | first run, two threads, four processors | 472 (478) | 486 (489) | +3 % | +3 % | 130 → 89 | valid |
| Linux | goodfence | repeated run | 231 (234) | 130 (132) | -44 % | -32 % | 116 → 61 | valid |
| Linux | goodfence | `--ci` | 400 (403) | 212 (219) | -47 % | +5 % | 129 → 92 | valid |
| Linux | goodfence | `--ci`, two threads, four processors | 402 (404) | 413 (415) | +3 % | +5 % | 129 → 83 | valid |
| Linux | goodfence | Stop hook | 272 (273) | 207 (207) | -24 % | -19 % | 116 → 60 | valid |
| Linux | voxel-engine | first run | 1,182 (1,191) | 838 (850) | -29 % | +19 % | 310 → 293 | valid |
| Linux | voxel-engine | first run, two threads, four processors | 1,191 (1,196) | 1,403 (1,407) | +18 % | +19 % | 310 → 284 | valid |
| Linux | voxel-engine | repeated run | 611 (613) | 467 (470) | -24 % | -12 % | 265 → 195 | valid |
| Linux | voxel-engine | `--ci` | 1,091 (1,096) | 699 (704) | -36 % | +24 % | 313 → 269 | valid |
| Linux | voxel-engine | `--ci`, two threads, four processors | 1,095 (1,098) | 1,284 (1,288) | +17 % | +24 % | 314 → 259 | valid |
| Linux | voxel-engine | Stop hook | 666 (667) | 575 (585) | -14 % | -8 % | 265 → 193 | valid |
| Linux | home-assistant | first run | 3,893 (3,919) | 2,177 (2,209) | -44 % | -7 % | 732 → 726 | valid |
| Linux | home-assistant | first run, two threads, four processors | 3,908 (3,926) | 3,957 (3,991) | +1 % | -7 % | 734 → 712 | valid |
| Linux | home-assistant | repeated run | 1,775 (1,788) | 1,478 (1,507) | -17 % | -1 % | 538 → 484 | valid |
| Linux | home-assistant | `--ci` | 4,016 (4,031) | 1,849 (1,870) | -54 % | -9 % | 741 → 693 | valid |
| Linux | home-assistant | Stop hook | 1,904 (1,914) | 2,021 (2,052) | +6 % | +8 % | 538 → 467 | valid |
| Linux | home-assistant | Stop hook, four processors | 1,893 (1,903) | 2,013 (2,044) | +6 % | +8 % | 539 → 468 | valid |
| Linux | generated | first run | 1,393 (1,407) | 1,067 (1,080) | -23 % | -10 % | 218 → 284 | valid |
| Linux | generated | first run, two threads, four processors | 1,397 (1,406) | 1,230 (1,234) | -12 % | -10 % | 219 → 285 | valid |
| Linux | generated | repeated run | 1,202 (1,226) | 970 (983) | -19 % | -12 % | 217 → 278 | valid |
| Linux | generated | repeated run, two threads, four processors | 1,204 (1,216) | 1,016 (1,022) | -16 % | -13 % | 218 → 279 | valid |
| Linux | generated | `--ci` | 1,146 (1,151) | 750 (763) | -35 % | -10 % | 215 → 274 | valid |
| Linux | generated | `--ci`, two threads, four processors | 1,146 (1,153) | 976 (980) | -15 % | -11 % | 215 → 275 | valid |
| Linux | generated | Stop hook | 1,348 (1,369) | 1,338 (1,350) | -1 % | +5 % | 214 → 278 | valid |
| Linux | generated | Stop hook, four processors | 1,348 (1,367) | 1,337 (1,341) | -1 % | +6 % | 214 → 279 | valid |
| Linux | generated (noise: new against itself) | first run | 1,069 (1,083) | 1,070 (1,078) | +0 % | +0 % | 284 → 284 | valid |
| Windows | goodfence | first run | 1,244 (1,299) | 759 (805) | -39 % | not measured | 112 → 91 | valid |
| Windows | goodfence | repeated run | 689 (757) | 431 (475) | -37 % | not measured | 97 → 59 | valid |
| Windows | goodfence | `--ci` | 1,199 (1,238) | 689 (771) | -43 % | not measured | 113 → 81 | valid |
| Windows | goodfence | Stop hook | 841 (880) | 733 (779) | -13 % | not measured | 97 → 56 | valid |
| Windows | voxel-engine | first run | 3,014 (3,060) | 2,288 (2,575) | -24 % | not measured | 283 → 312 | valid |
| Windows | voxel-engine | repeated run | 1,702 (1,745) | 1,419 (1,456) | -17 % | not measured | 231 → 204 | valid |
| Windows | voxel-engine | `--ci` | 2,990 (3,052) | 2,101 (2,361) | -30 % | not measured | 290 → 273 | valid |
| Windows | voxel-engine | Stop hook | 1,862 (1,942) | 1,738 (1,777) | -7 % | not measured | 231 → 199 | valid |
| Windows | home-assistant | first run | 11,298 (12,196) | 7,227 (7,333) | -36 % | not measured | 696 → 762 | valid |
| Windows | home-assistant | repeated run | 5,699 (5,825) | 5,085 (5,176) | -11 % | not measured | 513 → 494 | valid |
| Windows | home-assistant | `--ci` | 12,548 (12,711) | 6,890 (7,200) | -45 % | not measured | 708 → 711 | valid |
| Windows | home-assistant | Stop hook | 6,137 (6,257) | 6,388 (6,461) | +4 % | not measured | 512 → 487 | valid |
| Windows | generated | first run | 6,145 (6,197) | 4,861 (5,039) | -21 % | not measured | 223 → 296 | valid |
| Windows | generated | repeated run | 3,786 (3,871) | 3,977 (4,135) | +5 % | not measured | 232 → 307 | valid |
| Windows | generated | `--ci` | 5,840 (5,934) | 3,774 (3,848) | -35 % | not measured | 221 → 293 | valid |
| Windows | generated | Stop hook | 4,255 (4,572) | 4,405 (4,603) | +4 % | not measured | 233 → 305 | valid |
| Windows | generated (noise: new against itself) | first run | 4,910 (5,013) | 4,878 (4,962) | -1 % | not measured | 296 → 296 | valid |
| Mac | all | — | — | — | — | — | — | not measured |

Plus means that the new version is slower or needs more, minus that it is faster or needs less. "generated" is a made-up project of 50,000 small Python files with one short function each.

Times in milliseconds, in brackets the time that 95 of 100 runs stay within. Memory: the peak of the largest process in MiB, on Windows peak process memory reported by the job object. Rows on fewer processors stand here if any number of the new version is worse there or the row is void; left out are 10 in which none is worse and 12 that were not measured.

No benefit for coding agents has been proven. The first check without a cache can cost more than with 0.18.0, and the first check after the update fills the cache anew.
<!-- bench:end -->

**Other tools**

The project is tiny, about 50 files with fewer than 2,000 lines, so these times say little about a real one. Seven of the 15 planted faults (file size, suppressions, the cycle in Rust) are asked only of Goodfence.

<!-- bench:compete -->
AMD RYZEN AI MAX+ 395 w/ Radeon 8060S, on 16 of its 32 processors, Linux 7.0.0-56-generic, 2026-12-26. Kept busy by other programs: 0.43 processors before, 0.19 after.

The makers of Goodfence made the project and planted 15 faults in it. Each tool is asked only for the faults that its settings cover. Goodfence looks at the change and compares it with the target branch, the others at the whole tree. The order says nothing about rank.

First run: median of 3 runs, each in a fresh copy. Repeated run: median of 10 repeated runs in one copy. Times in milliseconds, in brackets the slowest run. Memory: the peak of the largest process in MiB. Size in MiB as installed, without Python and Node.js. False alarms are counted on one change without a planted fault. No tool has a network.

| Tool | Found | Missed | False alarms | First run | Repeated run | Processors kept busy | Memory | Size | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| goodfence 0.19.0 (candidate) | 15 of 15 | none | 0 | 9 (10) | 8 (8) | 1.2 | 13 | 11.8 | valid |
| import-linter 2.18 | 2 of 2 | none | 0 | 69 (71) | 70 (72) | 1.0 | 30 | 15.3 | valid |
| tach 0.35.3 | 2 of 2 | none | 0 | 95 (95) | 94 (98) | 1.0 | 39 | 36.9 | valid |
| dependency-cruiser 18.9.1 | 2 of 2 | none | 0 | 136 (136) | 159 (175) | 1.3 | 98 | 38.1 | valid |
| cargo-deny 0.22.3 | 1 of 1 | none | 0 | 45 (45) | 45 (46) | 1.1 | 34 | 8.6 | valid |
| jscpd 5.4.4 | 3 of 3 | none | 0 | 23 (26) | 24 (26) | 1.3 | 52 | 51.4 | valid |

- goodfence 0.19.0 (candidate): `goodfence check --target main --json`
- import-linter 2.18: `lint-imports .importlinter`, in the first run with `--no-cache`
- tach 0.35.3: `tach check --output json`
- dependency-cruiser 18.9.1: `depcruise src --config .dependency-cruiser.cjs --output-type json`
- cargo-deny 0.22.3: `cargo-deny --format json --log-level error --offline check bans`
- jscpd 5.4.4: `jscpd --config .jscpd.json --silent .`
- SHA-256 of the goodfence program: `74552f58afd9862683037cf8eb3f12e60b032996ba11a36d671f76573a1b592c`
<!-- bench:end -->

**Script files (measured on v0.13.0)**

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
  T["Target branch<br/>policy and code"] --> M["The merge that would result"]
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

| ID | Copies | Cycles | Forbidden imports | Suppressions | Test integrity & skips |
|---|---|---|---|---|---|
| `python` | yes | fails | yes | yes | yes |
| `rust` | yes | fails | yes | yes | yes |
| `jsts` | yes | fails | yes | yes | yes |
| `cpp` | yes | warns | yes | yes | yes |
| `csharp` | yes | warns | yes | yes | yes |
| `mobile` | yes | warns | no | yes | yes |
| `wgsl` | yes | warns | yes | yes | no |
| `hlsl` | yes | warns | yes | yes | no |
| `gdshader` | yes | warns | yes | no | no |
| `shell` | yes | warns | yes | yes | no |
| `powershell` | yes | warns | yes | yes | no |

List a language under `[cycles] gate` to turn `warns` into `fails`. The first six are on by default. Default CI analysis checks workflow and build gates (`[ci]`) and test integrity (`[tests.integrity]`, optional `check --junit PATH`). Standalone shell, PowerShell and shaders are opt-in. [Scripts](docs/SCRIPTS.md) explains how goodfence finds build steps whose failure is hidden.

## Verify a release

The optional verified install in the Quickstart checks online that our release workflow built the wheel from the `v0.19.1` tag. The packages on PyPI are the same files as listed in `SHA256SUMS.txt`, together with PEP 740 attestations from the same Trusted Publisher workflow (you can compare a `pip download` against the attested `SHA256SUMS.txt`). To verify checksums locally (`SHA256SUMS.txt` covers the packages for PyPI and the component list; `SHA256SUMS-native.txt` covers the `linux-x64`, `linux-arm64` and `macos-arm64` native archives), pass only the checksum file that lists the asset(s) you downloaded:

```bash gf:norun=needs-published-release
# Linux (packages for PyPI and SBOM, or replace with SHA256SUMS-native.txt for Unix native archives)
sha256sum -c --strict --ignore-missing SHA256SUMS.txt
# macOS
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
```

On Windows, the [PowerShell check](SECURITY.md#windows) compares every file with `SHA256SUMS-win.txt` and stops unless `goodfence.exe`'s Authenticode signature is valid, names the expected publisher and has a timestamp. The [security policy](SECURITY.md#verify-a-release) also covers the signed Git tag. We claim no SLSA level. The component list (SBOM) `goodfence-<version>-native.cdx.json` names the Rust crates in each program.

## What goodfence does not replace

- **Compilers, type checkers and tests.** goodfence does not know whether your code is correct.
- **Linters.** It notices new suppressions of Ruff, Clippy, ESLint, ShellCheck and others. It does not run them.
- **Secret and vulnerability scanners.** `goodfence review pack` checks only what it packs.
- **Human review.** A clean result means "no worse by these rules", not "good".

It has blind spots. A test removed by a runtime condition, an import whose name is computed, or a shell command assembled at run time can pass. The [threat model](docs/THREAT_MODEL.md) and [Scripts](docs/SCRIPTS.md) list the misses we know about.

## Documentation

| You want to | Read |
|---|---|
| Check CI workflows, Makefiles, linter configs, shell and PowerShell | [Scripts](docs/SCRIPTS.md) |
| Add or remove a hook | [Hooks](docs/HOOKS.md) |
| Approve a finding in a pull request at GitHub | [Approve](docs/APPROVE.md) |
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
