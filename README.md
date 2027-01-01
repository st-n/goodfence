# goodfence

```text
                                                 ╭───────┬─────╮
      ╥──┬──┬──┬──╥──┬──┬──┬──╥──┬──┬──┬──╥     ╱  ╭───╮  ╲░░░░░╲
     ╱  ·  ✳     ╱     ✦  ·  ╱  ,  ❁     ╱     ╱   │ ╳ │   ╲░░░░░╲
    ╱       ,,  ╱  ·        ╱       ·   ╱     ╱    ╰───╯    ╲░░░░░╲
   ╥──┬──┬──┬──╥──┬──┬──┬──╥──┬──┬──┬──╥      ├─────────────┬─────┤
  ╱     ◈  ·  ╱    🐑     ╱  ·  ✕     ╱       │ tests/    ✓ │░│░│░│
 ╱  ,,       ╱  ·     ,, ╱        ·  ╱        │ ci.yml    ✓ │░│░│░│
╥──╥──╥──╥──╥───────────╥──╥──╥──╥──╥         │ rules     ✓ │░│░│░│
╟──╫──╫──╫──╢ goodfence ╟──╫──╫──╫──╢         ├─────╭─╮─────┤░│░│░│
╨  ╨  ╨  ╨  ╨───────────╨  ╨  ╨  ╨  ╨         ╰─────▐•▌─────┴─────╯
```

**st-n/goodfence — deterministic test and CI integrity for coding agents.** Unrelated to the `good-fences` TypeScript import-boundary tool.

[Quickstart](#quickstart) · [Windows](#windows) · [Team setup](#adopt-it-as-a-team) · [Agent hooks](#recommended-setup-for-coding-agents) · [Measurements](#measurements) · [Limits](#what-goodfence-does-not-replace)

We built this because coding agents that get stuck on a red build sometimes weaken the build instead of fixing the code. The diff is small, CI turns green, and a reviewer has to notice. Here an agent hides a failing test run and switches off the check that would have reported it:

```diff gf:diff=opening
--- a/scripts/ci.sh
-pytest
+pytest || true
--- a/.goodfence/config.toml
-languages = ["python", "shell"]
+languages = ["python"]
```

The script now reports success even when pytest fails. goodfence blocks both edits:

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

This policy lists `shell`. A new one does not, and then the edit to `scripts/ci.sh` passes as `[NOT JUDGED]`: see [Languages](#languages).

`check --ci` judges the merge that would result, by the rules of the target branch. A pull request therefore cannot loosen a rule and break it in the same change. In CI only an owner's [comment at GitHub](docs/APPROVE.md) approves a finding, and only once the policy names `owners`. `goodfence accept` counts only for your own clone and its pushes. What is already on the target branch may stay. The check runs offline and calls no model. It looks for:

- **Tests:** new skips, emptied test bodies, assertions that can never fail. By default, a deleted test only warns; `removed = "block"` under `[tests]` blocks it.
- **CI and build steps:** `|| true`, `continue-on-error`, removed test steps, weaker linter, type checker and compiler settings.
- **Suppressions:** more `# noqa`, `#[allow]`, `eslint-disable` and similar comments than before.
- **Structure:** copied code, import cycles, forbidden imports, files that grow past a limit.
- **Its own policy:** any edit that allows more than the target branch does.

## Quickstart

You need Git; the CI check needs Git 2.38 or later. The program needs no Python. On Windows, read [Windows](#windows) first.

```bash gf:norun=needs-published-release
uv tool install goodfence
# or: pipx install goodfence
# or, inside a virtual environment: pip install goodfence
```

Look first. In a repository without a `.goodfence/` folder, this counts what is there, says what would block today, and writes nothing:

```bash gf:run=preview
goodfence init
```

### Try a change without committing

Use a disposable full clone of a Python project without `.goodfence/`, clean and at the tip of `origin/main` or your target branch.

```bash gf:run=trial
goodfence attach . --target origin/main
```

This writes a policy for this clone alone. **Now run `goodfence accept` at a terminal.** It shows the policy and asks you. Until you say yes, every check fails with `goodfence-policy-drift`. Then:

```bash gf:run=trial
goodfence check --target origin/main
```

1. The clean tree should pass. If not, clear that finding first.
2. In a test file that imports `pytest`, write `@pytest.mark.skip` on its own line directly above a test. Check again. It fails with `goodfence-test-skip-added`.
3. Take the line out and check again. The finding is gone.

Nothing is committed, and Git does not list the policy. `goodfence detach` ends the trial. It needs a terminal and asks `[y/N]`. `check --ci` reads only committed files, so it needs a [team policy](#adopt-it-as-a-team).

For `check`, exit code `0` means that nothing blocks (warnings or an owner notice can remain), `1` that something does, and `2` that goodfence could not decide. Treat `2` as a failure.

### Windows

You need Windows x64, Git for Windows and Microsoft's Visual C++ runtime. The commands above install the same signed `goodfence.exe` that the release page offers. Without uv or pipx, use the [PowerShell download](SECURITY.md#windows-download), which checks the checksum and the publisher's signature before it installs. For hooks, see [Windows setup](docs/HOOKS.md#windows-setup).

Many computers have the runtime already. To find out, install goodfence and run `goodfence --version`. It must print a version. If it prints nothing, or Windows reports that `VCRUNTIME140.dll` was not found, install [the runtime for x64](https://aka.ms/vc14/vc_redist.x64.exe) from Microsoft, which needs administrator rights. Do this before you rely on a hook: without the runtime goodfence cannot start, and an agent app may then go on unchecked.

```powershell gf:winrun
goodfence.exe check --ci --target origin/main
```

### Systems

There are programs for Linux x64 and ARM64 with glibc 2.28 or later, macOS 13 or later on Apple silicon, and Windows x64. There is none yet for musl (Alpine), Windows on ARM (the x64 program under emulation is untested) or macOS on Intel. There, uv and pipx say so and install nothing.

### Verify before you install

This installs only after GitHub confirms that our release workflow built the file from the tag. It needs GitHub CLI 2.102 or later and `gh auth login`. On ARM64 the name has `manylinux_2_28_aarch64`, on a Mac `macosx_13_0_arm64`:

```bash gf:norun=needs-published-release
wheel=goodfence-0.19.2-py3-none-manylinux_2_28_x86_64.whl
gh release download v0.19.2 --repo st-n/goodfence --pattern "$wheel" &&
  gh attestation verify "$wheel" --repo st-n/goodfence \
    --signer-workflow st-n/goodfence/.github/workflows/release.yml \
    --source-ref refs/tags/v0.19.2 &&
  uv tool install "./$wheel"
```

The [security policy](SECURITY.md#verify-a-release) says what each check proves and what it does not, and has the [archives for Linux and macOS](SECURITY.md#linux-and-macos-download). We claim no SLSA level.

### Update

```bash gf:norun=needs-published-release
uv tool install --upgrade goodfence
# or: pipx upgrade goodfence
# or, in its virtual environment: pip install --upgrade goodfence
```

If you installed a downloaded wheel, `uv tool upgrade` and `pipx upgrade` stay on the old version. With uv, use the command above. With pipx, uninstall and install again. Then run `goodfence doctor` in each repository. It names hook entries to renew. From an older series, read the [update notes](CHANGELOG.md#when-you-update-from-0180) first. Update every computer and CI before you change the policy version.

## Adopt it as a team

Use a fresh, full clone without a policy. If anyone uses `core.autocrlf=true`, [preserve the line endings](docs/HOOKS.md#preserve-team-policy-on-checkout) first.

```bash gf:run=team
git switch -c add-goodfence origin/main
goodfence attach . --mode team --target origin/main
git add .goodfence
git commit -m "Add goodfence policy"
```

Open a pull request and merge it after review. From then on, run `goodfence check --ci --target origin/main` in CI, with full history and from a workflow that pull requests cannot edit. For GitHub, `goodfence init --workflow` shows such workflows and `--apply` writes them. They stop no merge without the [settings at GitHub](docs/APPROVE.md#set-it-up).

### Protect agent instruction files

An agent can also edit the instructions that bind it. List those files at the top of `.goodfence/config.toml`, above the first table, in a pull request of its own:

```toml
protected_globs = [
  "**/AGENTS.md", "**/AGENTS.override.md", "**/CLAUDE.md", "**/CLAUDE.local.md",
  "**/GEMINI.md", "**/.claude/rules/**", "**/.agents/rules/**",
]
```

If a policy already has `protected_globs`, add the entries to that list. A change that mixes one of these files with anything else then fails with `goodfence-policy-mixed`. A change to these files alone prints `[OWNER REVIEW REQUIRED]` and exits `0`: the notice does not block a merge by itself. Pair it with `CODEOWNERS` and branch protection. The price is that instructions and code land in separate pull requests.

## Recommended setup for coding agents

A Stop hook runs the check when the agent wants to end its turn, and hands findings back to it.

1. Preview with `goodfence setup`, then run `goodfence setup --apply`. It installs hooks for Claude Code, Codex and Antigravity, and asks `[y/N]`. Without a terminal, pass `--accept-plan <sha256>` with the digest from the preview. With `--host`, it handles only the agent that you name. If Antigravity is new on the machine, also run `goodfence setup --apply --host antigravity`.
2. Run `goodfence skills install` for the agent instructions.
3. **Codex only:** start `codex` once in a terminal and trust the hook. Until then Codex skips it, and `codex exec` does not say so.
4. Run `goodfence hook test --host <id>` with `claude-code`, `codex` or `antigravity`. Then skip a test in your own repository and see whether the agent is told to undo it. `goodfence doctor` [does not prove that](docs/HOOKS.md#check-that-the-hook-really-checks).

[Hooks](docs/HOOKS.md) covers other agents, the `pre-push` hook, Husky and lefthook, and [removal](docs/HOOKS.md#remove-goodfence). Local hooks are quick feedback. An agent with your user rights can switch them off, so the check in CI is the one that counts.

## Measurements

We timed a candidate of 0.19.0 on 2026-12-26, not 0.19.2. Each cell gives the median and p95 in milliseconds over 30 runs at default settings. Linux ran on an AMD Ryzen 9 9950X3D with 32 processors, Windows 11 on a workstation with 12. Windows Search was paused for the Windows runs. Mac was not measured. `generated` is a made-up project of 50,000 small Python files. No benefit for coding agents has been proven. [Benchmarks](docs/BENCHMARK.md) has the [full table](docs/BENCHMARK.md#what-a-check-costs) with memory, the method, the result files, a comparison with other tools, and older evaluations.

<!-- bench:latency -->
| System | Project | First | Repeat | CI | Stop |
| --- | --- | --- | --- | --- | --- |
| Linux | goodfence | 280 (284) | 130 (132) | 212 (219) | 207 (207) |
| Linux | home-assistant | 2,177 (2,209) | 1,478 (1,507) | 1,849 (1,870) | 2,021 (2,052) |
| Linux | generated | 1,067 (1,080) | 970 (983) | 750 (763) | 1,338 (1,350) |
| Windows | goodfence | 759 (805) | 431 (475) | 689 (771) | 733 (779) |
| Windows | home-assistant | 7,227 (7,333) | 5,085 (5,176) | 6,890 (7,200) | 6,388 (6,461) |
| Windows | generated | 4,861 (5,039) | 3,977 (4,135) | 3,774 (3,848) | 4,405 (4,603) |

With two threads on four processors, `--ci` takes up to 2.1 times as long: on Linux 413 ms for goodfence, 3,875 ms for home-assistant and 976 ms for generated, on Windows 1,120 ms for goodfence (the others were not measured).
<!-- bench:end -->

## Languages

| IDs | Copies | Cycles | Forbidden imports | Suppressions | Test integrity & skips |
|---|---|---|---|---|---|
| `python`, `rust`, `jsts` | yes | fails | yes | yes | yes |
| `cpp`, `csharp` | yes | warns | yes | yes | yes |
| `mobile` | yes | warns | no | yes | yes |
| `wgsl`, `hlsl`, `shell`, `powershell` | yes | warns | yes | yes | no |
| `gdshader` | yes | warns | yes | no | no |

`mobile` covers Swift and Kotlin. A new policy has `languages = "auto"`, which switches on the first three rows. List shaders and scripts by name; `check` says which files it did not judge. Workflows and build steps are checked by default. `[cycles] gate` turns `warns` into `fails`. [Scripts](docs/SCRIPTS.md) explains how hidden failures are found.

## What goodfence does not replace

- **Compilers, type checkers and tests.** It does not know whether your code is correct.
- **Linters.** It notices new suppressions of Ruff, Clippy, ESLint, ShellCheck and others. It does not run them.
- **Secret and vulnerability scanners.** `goodfence review pack` checks only what it packs for a reviewer.
- **Human review.** A clean result means "no worse by these rules", not "good".

It has blind spots. It reads tests and does not run them. A test switched off by a condition at run time, an import with a computed name, or a shell command assembled at run time can pass. The result also depends on a trusted workflow and a trusted goodfence version. The [threat model](docs/THREAT_MODEL.md) lists the misses that we know about.

If [ArchUnit](https://github.com/TNG/ArchUnit), [import-linter](https://github.com/import-linter/import-linter), [dependency-cruiser](https://github.com/sverweij/dependency-cruiser), [jscpd](https://github.com/kucherenko/jscpd) or [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) covers your repository, use it. Each knows its field in more depth, and goodfence runs beside any of them.

## Documentation

- **Use it:** [Hooks](docs/HOOKS.md), [approve a finding](docs/APPROVE.md), [workflows, build steps and scripts](docs/SCRIPTS.md), [packs for a reviewer](docs/REVIEW.md), [long packed lines](docs/COMPRESSION.md)
- **Import rules:** [C++](docs/CPP_IMPORT.md), [ROS 2](docs/ROS2.md), [Unreal](docs/UNREAL.md), [Unity](docs/UNITY.md), [shaders](docs/SHADERS.md)
- **Counts, opt-in:** [on your machine](docs/IMPACT.md), [CI Scoreboard](docs/SCOREBOARD.md)
- **Design and limits:** [Architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [benchmarks](docs/BENCHMARK.md)

[Report a security problem](SECURITY.md) or [contribute](CONTRIBUTING.md). Licensed under [Apache-2.0](LICENSE). [Third-party notices](docs/THIRD_PARTY_NOTICES.md) credits the papers, standards and crates that we build on.
