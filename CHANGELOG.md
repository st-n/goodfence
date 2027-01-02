# Changelog

All notable changes to `goodfence` are documented in this file.

## [Unreleased]

### Fixed

- **Repositories below a folder that you may pass through but not list** are checked now on Linux and macOS. An example is a parent folder with mode `0711`. Before, `check` ended with `Permission denied`, and the Stop hook let the agent go and called the Git data damaged. The owner and the mode of such a folder count as before: one that belongs to another user, except root, is still refused, and the message now names that folder and no longer advises to take it over with `chown`.
- **Missing rights are named.** If goodfence may not open a folder or file on Linux or macOS, the message names it under the new code `goodfence-io-access`. The Stop hook reports missing rights, not damaged Git data or a change during the check, also where it cannot even find the repository.
- **Stop hook, folders that it cannot look into:** the answer names the first one. A closed folder that the message of the app names is no longer taken for one that is gone. A folder of yours that you may pass through but not list is now told whatever its age, because work below it does not change it. Below the folder that the agent is in, a repository counts as changed if goodfence may not read what would show a change, and so does one with a new commit in a submodule.
- **Stop hook, large folders:** an agent that starts above its repositories is no longer told that its work was not checked because there are more than 20,000 folders or 200,000 files. The search for repositories now ends by time, after at most five seconds or a third of what the hook has left. Several start folders share this time, so that a large one hides no small one. If the time is not enough, the hook still says so.
- **Windows:** `goodfence.exe` starts on a computer without Microsoft's Visual C++ runtime. Up to 0.19.2, Windows reported there that `VCRUNTIME140.dll` was not found. The program is now linked with the free toolchain llvm-mingw and contains no runtime library of Microsoft; the [third-party notices](docs/THIRD_PARTY_NOTICES.md#runtime-libraries-in-the-programs) name the parts that it contains instead. The release check refuses a program that itself names a DLL outside a fixed list, or that lacks one of the usual protections of Windows, such as a random address in memory. It does not follow the DLLs that those DLLs load.

### Documentation

- **Windows:** the README, the hook guide and the security policy say that version 0.19.2 and older need Microsoft's Visual C++ runtime, and what to do if it is missing. The README states which versions of Windows the program needs.
- The third-party notices and the component list of a release name compiler_builtins, a part of the Rust toolchain that every program contains.

## [0.19.2] - 2026-12-31

This release repairs one fault in the program and two in the Python engine, makes the check cheaper and renews the documentation. The Python engine is only in the source repository. No package or program of 0.19 contains it.

### Fixed

- **Workflows:** an event name with a capital letter, such as `on: Push`, starts nothing at GitHub. Both engines counted it as a trigger. If required commands run only in such a workflow, `goodfence-ci-required-missing` now fires.
- **Python engine only, waivers:** a waiver ends with the day in UTC, as in the program. Before, the two disagreed for some hours on its last day.
- **Python engine only, leases:** the time limit of two seconds counts only the work on the lease. On a busy computer, a change outside the lease was reported as `goodfence-lease-invalid`.

### Faster

- **`check --ci` needs about a fifth fewer processor instructions than 0.19.1.** This was measured on the repository of goodfence, on Linux with two threads. There, 0.19.1 had needed about a quarter more than 0.18.0, and this wins most of it back. These speed changes alter no finding.
- **Rust tests with deeply nested parentheses** no longer take time that grows with the square of the depth.

### Changed

- **The README is shorter and describes what goodfence does today.** It begins with `goodfence init`, which writes nothing, and stops before the first check of the local trial, because a person has to accept its policy. Homebrew is no longer named as a way to install: its package is still an old version. The downloads without a package manager are now in the [security policy](SECURITY.md#download-the-program-without-a-package-manager).
- **Agent instruction files.** The README shows how `protected_globs` keeps edits to `AGENTS.md`, `CLAUDE.md` and `GEMINI.md` in pull requests of their own.
- **Threat model.** It now says what happens at a [symbolic link](docs/THREAT_MODEL.md#host-custody), and names a miss: a change that loosens the file behind a linked `clippy.toml` or `tsconfig.json` passes with a warning.
- **Benchmarks.** The [report](docs/BENCHMARK.md) begins with what a check costs in 0.19. The two sides of its noise rows were swapped; that is corrected. Pages and result files describe two of our computers in general words. No measured number changed.

## [0.19.1] - 2026-12-30

*(First published `0.19.x` release; supersedes the unpublished `v0.19.0` tag after macOS CI timing and sharding fixes.)*

goodfence is now one program that needs no Python. It compares each change with the target branch itself, so a new policy stores no numbers. Some changes stop that passed before, and old code stops fewer people. Policies come in two versions: `schema = 1` in `.goodfence/config.toml`, or no such file, is version 1, which 0.18.0 wrote. `schema = 2` is version 2, which is new.

### When you update from 0.18.0

1. **First look for values that can never match,** such as `exclude_dirs = ["build/"]` or `gate = ["all"]`. 0.18.0 let some of them pass; now they stop every change. In each repository, run `goodfence doctor` of the new version, for example on one computer that you update first: it fails and names the file, the key and the reason, one value at a time, so run it again after each correction. Correct them while 0.18.0 still checks your pull requests, in a pull request of their own, and merge it. Until the merge, `doctor` may still name what the target branch holds.
2. **Update goodfence everywhere:** on every computer, and in the workflow that checks your pull requests. A policy of version 2 is refused by 0.18.0 with exit code `2`.
3. **Run `goodfence doctor` in each repository.** Stop hooks of 0.18 and older start `python -I -m goodfence`. Where that module or its Python is gone, the agent app sees an ordinary error and lets every stop pass without a check. goodfence cannot tell you by itself, because nothing starts it. `doctor` names each hook entry of an older version that goodfence wrote, and the command that renews it: `goodfence setup --host <id> --apply`. If the program of an entry is gone, `doctor` ends with exit code `1`. An entry that you wrote yourself is not judged: try it. `goodfence hook test` passed such an entry before; now it ends with `2` until you renew it.
4. **Renew the `pre-push` hook** with `goodfence attach --pre-push`. The old one that goodfence wrote refuses the push if its Python or module is gone. With a policy of version 1 for your clone alone, it refuses every push until you run `goodfence migrate --write` at a terminal, and only then does `attach` renew it. In a hook that you wrote yourself, put `goodfence hook pre-push "$@"` in place of `python -m goodfence hook pre-push "$@"`; it may let everything pass otherwise.
5. **Run `goodfence skills install`** if you use the instructions for agents.
6. **Your policy goes on working,** unless it has a value as in step 1. Version 1 is still read, and `check` and `doctor` say that there is a newer one. But no command changes its stored numbers or adds exceptions any more. To move on, run `goodfence migrate`: it shows what changes and what gets weaker, and writes nothing. `goodfence migrate --write` does it. Merge that after everybody has updated, and without other changes: beside them it stops, in a push only if the old rules stop them too or the move loosens something. A deleted test then only warns; to block it as before, write `removed = "block"` under `[tests]`. A change that adds the first `owners` to the policy on the target branch stops in CI, also if it is the move itself, because it allows more: the owner merges it past the check.
7. **If your rules are on another branch than the default one,** for example on `develop` while `main` has none, run `git remote set-head origin develop` in each clone. Until then goodfence compares with `main`, so old skipped tests count as new. `check` says with which branch it compares. Work for a release branch with rules of its own is compared with `main` too, except in a push to that branch itself; `goodfence check --target origin/release` judges it by those rules. If they name `origin/release` as their `target`, `check`, the Stop hook and the push name the way out: that command, and for all hooks in that clone `git remote set-head origin release` (delete `.git/goodfence-attached.json` too, if it is there), back with `git remote set-head origin main`. If a clone has several remotes and none is called `origin` or `upstream`, a `check` without `--target` ends with `2` until you rename the one that you merge into.

### What stops now

With every policy:

- **Changed settings of a linter, type checker or compiler, also in a pull request of their own, and also stricter ones.** Before, such a change alone was only a line for the owner, so a weaker setting could be merged first and the code after it passed. With version 2, an owner approves it. Version 1 knows no such approval: put the change into a pull request of its own, and the owner merges that one past the check.
- **A new settings file that a tool reads instead of the old one,** for example `ruff.toml` beside `[tool.ruff]`. goodfence compares the settings before and after the change. If they are equal, it passes, also beside code. See [Scripts](docs/SCRIPTS.md#ci-workflows-build-recipes-and-linter-config-slices-ci) for the files and the gaps.
- **More steps that run tests, if you remove them or hide their failure:** `node --test`, `npx playwright test`, `mvn package` and `mvn install` (not with `-DskipTests`), the wrapper `mvnw`, `xcodebuild test-without-building`, a script in a `tests` folder such as `python tests/run.py`, and names such as `yarn test:unit` or `make race-test`. `npm test` and `npm run test:unit` counted before.
- **A goodfence step in a workflow that begins to compare the change with itself,** such as `--target HEAD` or `--target ${{ github.sha }}` in place of `--target origin/main`. It would find nothing from then on. A step that did so before stays.
- **Skipped tests and ignored warnings in C, C++ and C# files that are saved as UTF-16.** They were not seen.
- **Files that only an ignore file for the whole machine hides,** set with `git config --system core.excludesFile`. goodfence checks these files now, except with the Git of a Linux system in `/usr/bin`. A note names the ignore file; `git config --global core.excludesFile <that file>` makes it count again.
- **A folder, a link or a submodule in `.goodfence/`.** Before, CI passed it, and after the merge the check failed for everybody. A pull request that removes it passes.
- **Values in `config.toml` that can never match,** such as `gate = ["all"]` or `exclude_dirs = ["build/"]`. The message names the file, the key, the reason and the next step.
- **Cargo settings that lead outside the repository, under a rule for Rust:** `paths` or a `[source]` folder such as `/opt/x`. A new one stops. One that is on the target branch warns, until a change edits its file.
- **A new Python or Rust import that leads through a symbolic link to a forbidden file or folder,** if goodfence finds no other match. 0.18.0 let the import pass if the rule named only the destination. Emptying the forbidden folder or making it unreadable does not let the import pass.
- **An include in C or C++ that a link may hide,** also if its folder holds nothing but that link and no rule names the path. 0.18.0 let it pass there.
- **A Swift test that two traits switch off,** such as `@Test(.disabled("reproducer: slow clock"), .enabled(if: false))`, if one of them has no reason of its own.
- **A Rust crate with more than 65,536 places for its modules.** Only a file that `#[path]` puts into the crate again and again gets there. The check ends with `2`: mount shared files once.
- **A merge conflict that `merge=union` in `.gitattributes` hides.** `check --ci` ends with `2`: merge the target branch and resolve it.
- **A `.git` file, or the `commondir` file of a worktree, whose path leads through a link that others can replace.** Each check ends with `2`. On Linux, a link of your own works, as before.
- **`goodfence setup` with a home folder below a folder that a group of other users can write to.** It ends with `2`, because a member could put another home folder in its place.

Only with version 2:

- **A policy that allows more, also in a pull request of its own.** CI stops it until an owner approves it. A local `check` says that it has no effect yet.
- **One more use of a forbidden import in a file that has one.** A version 1 policy whose stored numbers list the import allows any number of them.
- **Skipped tests.** Only a new test in Python, Rust, C#, Kotlin or Swift may be skipped, with a reason that begins with `reproducer:` in the mark right above it. A skip on an old test, inside a test, on a class or on a single row of a test needs an owner, and so does every skip in C++, JavaScript and TypeScript, with or without that word. The one exception is a new test that is skipped only on some systems, see below.
- **A test that checks less than before.** Asserts that move from a test into a helper function count as gone, because goodfence does not follow the call. If the title of a changed test is a variable, the changed tests of its package count together, so a test that you delete beside them stops too.
- **A workflow with tests that no pull request, push or merge queue starts any more.**
- **Folders named `vendor`, `build` or `third_party`, under a new policy.** They are checked like any other folder. Before, their name alone left them out, and so did a few others such as `target`, `dist` and `external`. To leave one out, add its name to `exclude_dirs` in `.goodfence/config.toml` before the policy is merged; later an owner approves it. `goodfence migrate` writes the old list down, so the same folders stay left out.
- **Ignored warnings:** a comment that reaches further than before, comments such as `# pyright: basic` for a whole file, and `_Pragma` in C and C++.

### What no longer stops

With every policy:

- **Old code that was too long.** A file over the hard limit blocks only if it is new or grows. Before, one such file stopped every change.
- **Old workflows that goodfence cannot read.** They warn as long as nobody changes them. With version 2, the repair of a workflow that GitHub refused to load passes.
- **Husky, simple-git-hooks and lefthook.** The Git setting `core.hooksPath` no longer stops `check`, `attach`, the Stop hook or `hook pre-push`. For the check before a push, [add one line to your own hook](docs/HOOKS.md#husky-and-other-hook-managers).
- **Repositories that do not use goodfence.** The Stop hook says nothing there, whatever their Git settings are.
- **Pushes before the first policy is merged,** and pushes that repair a policy.
- **A Git repository inside your repository.** It no longer ends the whole check. If it has files, it is one finding with its path, and the rest is checked.
- **The newest Python.** Nested quotes in f-strings, t-strings, `type` statements and `except A, B:` are read as Python 3.14 reads them.
- **False alarms:** your own function called `fit`, Qt translation files that end in `.ts`, most one-line `shell: cmd` steps, and `shell: msys2 {0}`.
- **Imports between the packages of a JavaScript or TypeScript project.** goodfence finds the source behind more built type files, such as `dist/foo.js.d.ts`, so fewer imports stop as unresolved under a rule for imports.
- **What is on the target branch but not in the stored numbers of a version 1 policy.** A forbidden or unresolved import only warns, and one more in the same file stops. An import circle is not mentioned. Before, each stopped every change.
- **A new JavaScript or TypeScript `import` or `require` of a file that is not there,** such as `./gone`, if its path does not lead into a forbidden folder: a build may make that file. 0.18.0 stopped it.
- **One-dot imports in a Python file that lies directly in `src/`,** such as `from . import name` or `from .name import x`. 0.18.0 stopped them as unresolved, even if the file was there. Now goodfence follows them.
- **A link in place of a file that goodfence checks.** Before, it ended every check with `2`. Now a link that is on the target branch only warns, and one that is new or leads somewhere else stops with `1`, in every folder and also without a rule. For settings such as `package.json` in an excluded folder, that holds only for `check --ci` and the `pre-push` hook, as in 0.18.0. goodfence does not read through it, so a new import through it in Python or Rust stops if any rule for imports holds for the file with the import. In C# this holds for a name that a file behind the link declares, and for one that goodfence finds nowhere if nobody reads what is behind the link. While such a link stands where a rule forbids something, a new `using` line for a library stops too, because the link could declare that name. The message names the link and the rule. Lines that were there are not listed, only the link.
- **Other links, such as one to a folder.** They count only if a rule for imports names files that could be in their place or below it: a new link then stops, an old one warns, and a new import through it in Python, Rust or C# stops. Any other link changes nothing for C#, and in Python and Rust it only shows which forbidden file an import leads to, see above.
- **A home folder behind a link of your own.** `goodfence setup --apply` ended with `2` there. Now `setup` and `hook test` work.
- **A missing folder in the include settings for C, C++ and HLSL,** such as one of `include_roots`, that is missing on the target branch too. It stops only a new include that may need the folder. 0.18.0 stopped every change.
- **A Swift trait that never holds,** such as `.disabled("later") { false }`. That test runs.
- **New Rust import circles that only re-exports close.** Each gives one warning listing the files. For example, a child calls `crate::g()`, and the parent calls the child but only passes on `g` from another module.
- **`check --ci` in a bare repository.** It judges the last commit. 0.18.0 ended with `2`.

Only with version 2:

- **Deleted tests.** They warn, except beside changed tests without a fixed title, see above. The Stop hook asks once and then lets the agent stop. A test that moves to another package with all its checks passes.
- **Long files that grow a little.** Old files over the limit may grow by less than a tenth of it, 250 lines with the usual limit of 2,500, all of them together. A deleted long file still makes no room for a new one, as in 0.18.0.
- **Ignored warnings and copied functions that only move,** and those in test files. The length of test files does not count either.
- **A new JavaScript or TypeScript test that is skipped only on some systems,** by a plain condition such as `test.skipIf(process.platform === 'win32')`, with its code written in that call. It warns, unless the same change deletes a JavaScript or TypeScript test.
- **Unity:** a script that moves into an `Editor` assembly, unless a rule for roles no longer covers it. Before, this needed a proof in the policy. See [Unity](docs/UNITY.md#reviewing-ownership-changes).

With every policy, a file that was not in an import circle before still may not enter one, except in Rust where only re-exports close it, see above. An old circle may lose files or fall apart.

### Commands and options that are gone

Each ends with exit code `2`; the table says what takes its place.

| Gone | What takes its place |
|---|---|
| `goodfence waive` | An owner approves the finding, with `goodfence accept` or in a pull request comment. Exceptions in the `waivers.toml` of a version 1 policy count until they run out. |
| `goodfence variant` | Nothing for old copies: what is on the target branch may stay. An owner approves a new one. |
| `goodfence policy` | Commit and merge the policy. A policy for your clone alone is accepted with `goodfence accept`. |
| `goodfence rekey` | Nothing. With version 2, files move freely, but a new name in an old import circle needs an owner. |
| `--langs` | `languages` in `.goodfence/config.toml` |
| `goodfence init --force` | The owner edits the policy in a pull request. |
| `goodfence impact` with `--since`, `--max-commits`, `--git-only`, `--local-only` or `--export-anonymous` | `goodfence impact [--all] [--json]` |

Three commands keep their name and do something else:

- **`goodfence init` only shows what it would do.** `goodfence init --apply` writes the policy.
- **`goodfence accept` approves findings,** one by one, and asks a person at a terminal. Before, it lowered the stored numbers.
- **`goodfence migrate` makes version 2 of a policy.** Before, it tidied up the stored numbers.

### Added

- **A new C# `using` for an undeclared namespace.** With C# layer rules active, goodfence warns once per file and namespace if it cannot match the name to a declaration, known library or package. It recognizes `<PackageVersion>` and `<GlobalPackageReference>` in Central Package Management. If the package has a different name, add the namespace to `external_namespaces` under `[layers.csharp]`.
- **One program for every system.** The packages on PyPI and the downloads hold the same program, now with a package for Windows too, and every command works in it. In 0.18.0 the downloaded program had no `init`, `attach`, `report`, `review`, `cpp-import` or `unity-import`, and no rules for imports in C++. `python -m goodfence` still starts the program where pip installed it; `import goodfence` gives nothing any more. On a [system](README.md#systems) without a program, `pip`, `pipx` and `uv` say so and install nothing.
- **Policy version 2.** It is one settings file, with no list of numbers, exceptions or allowed copies. A new policy warns above 1,200 lines in a file and blocks above 2,500, and leaves out only `.git`, `node_modules`, `__pycache__`, `.venv` and what Git ignores. `goodfence migrate` keeps your own settings.
- **Approval in a pull request comment, new in this release.** An owner copies a line from the check into a comment, and the check passes. It works on github.com and needs version 2 with a list of `owners`. `init --workflow --apply` writes the two workflows. See [Approve a finding at GitHub](docs/APPROVE.md).
- **`goodfence init`** shows what is in the repository today and what would block. It never replaces a policy. `init --local --apply` makes one for your clone alone.
- **`goodfence detach`** undoes `goodfence attach` in one clone. A policy that the repository tracks stays. See [Remove goodfence](docs/HOOKS.md#remove-goodfence).
- **Files without rules are named.** `init` and `check` say which languages goodfence does not judge, for example Go, or one that is not switched on.
- **`goodfence <command> --help`** shows the options of one command.

### Security

- **Stop hook: a check that could not run no longer looks like a clean one.** With some agent apps, the hook let the agent stop without a word, for example with an unsupported Git setting or a home folder behind a link. It now tells the agent once that nothing was checked, and why. The table in [Hooks](docs/HOOKS.md#when-the-stop-hook-cannot-check) says what each app does.
- **Stop hook: a changed or deleted policy is a finding.** The work is judged with the policy of the target branch. This also holds if the policy is turned into a local one with `mode = "local"`, if only a local `main` has it, or if the next commit would take a looser one than the file on the disk.
- **Stop hook: a moved or deleted target hides nothing from the same conversation.** The hook also compares with the first commit that it used there.
- **Stop hook: every repository that the conversation changed is checked,** not only the first folder that the agent app names. If the hook could not look at everything, it says so. See [Which repositories the Stop hook checks](docs/HOOKS.md#which-repositories-the-stop-hook-checks).
- **A change cannot choose what it is compared with.** Without `--target`, version 2 takes the default branch of the remote. With version 1, or without a remote, the target from `goodfence attach` counts first, then the policy of the remote, and only then the policy in the change. `check` ends with `2` there if the policy names `HEAD` or a place such as `HEAD~1` as its target.
- **Nothing to compare is said aloud.** If the target is the commit that you are on, the line `[NOT COMPARED]` says what was left out.
- **A policy that was deleted still counts.** A branch cannot delete it, make the code worse and set it up again.
- **`check --output` and `facts --output` write no file that Git tracks,** none in `.git` or `.goodfence`, and none behind a link in the repository. They end with `2`.
- **`goodfence hook test`** ignores Git settings from the environment, and no longer fails if the folder for temporary files is behind a link, as on macOS. On Windows it now ends with an error in a damaged checkout.

### Changed

- **`goodfence check` is shorter.** With version 2 it shows three places for each rule and the number of all. Findings show the measured and expected value, often with a way to repair. `--format json` and `--format sarif` list everything.
- **Stop hook: the same findings on the same files end the turn.** The agent changes nothing more and stops, and you see what is left. Before, it was asked three times. The last block says that it is the last one, and the next Stop, `hook pre-push` and `doctor --install` name what stayed open.
- **Stop hook: it answers also if it fails, hangs or is ended,** and leaves no check running.
- **The hook entry for `--host cursor` has `"loop_limit": 7`.** Without it, that app stops before the last block arrives. `goodfence setup --host cursor --apply` completes an older entry.
- **A policy with a mistake** gives exit code `1` with `--ci`, with the file and the key or line. A local check ends with `1` or `2`.
- **`compression = "warn"`** did nothing in the downloaded program. It now warns, and `compression = "fail"` blocks. See [Advisory line compression](docs/COMPRESSION.md).
- **`goodfence impact`** counts each finding once and says how it ended, not each run that failed. If you had switched it on, run `goodfence impact --enable-local` again. See [Impact](docs/IMPACT.md).
- **`goodfence review pack`** finds keys in more forms, also inside base64 or hex. A password made of plain words, such as `admin_secret_password`, now passes, because it cannot be told from a placeholder. Files that are no text are only named, under `not shown`. See [Review](docs/REVIEW.md).
- **`goodfence setup --remove`** names the entries that call goodfence and that it did not write. They stay.
- **`setup --rollback` after an update** removes the Stop hook. Before, it put back the entry of the older version.
- **A checkout that belongs to another user.** `check --ci`, `doctor` and `review pack` still honor `safe.directory`, including values from a trusted include, `git -c` and `GIT_CONFIG_COUNT`. A mounted clone with another user's `.git/config` or a linked worktree with another user's common Git folder is refused even then. A refusal names both users and what to do.
- **Git settings on Unix.** The ownership check uses the same handle that reads the file. If `~/.gitconfig` or your XDG Git settings file is a symbolic link you own, goodfence follows it when it trusts the path and the destination file.
- **Shared folders on Unix.** Attach and the Stop hook refuse a shared parent folder or `.git/worktrees` owned by another non-root user, even with the sticky bit set (`1777`). The hook check in `doctor` reports them only if the group can write there, as with `1777`. All three accept group write on the checkout, its parents and `.git` only for a verified private group without an access list.
- **A forbidden import in a file that you rename** still stops the change, as in 0.18.0. The message now says that the import is an old one, and what to do.
- **If no Git can be trusted,** the message names the one that was skipped, and why.
- **More ways to write a target:** `--target=main`, `--target HEAD~1` and `--base main`. With `--ci`, only `--target` counts.
- **`goodfence facts` says other things about Rust.** An import through `pub use` points to where the name is defined, a line that only passes a name on is no import, and Cargo decides what is a test: a program that `Cargo.toml` declares in `tests/` is none. The first line can name another Python version than 0.18.0 wrote; `facts --compare` then needs `--ignore-python-version`.

### Known limits

- **A removed policy and unreadable Git settings.** The Stop hook says nothing about a removed policy if it cannot read the settings of Git. `goodfence check`, the check in CI and the `pre-push` hook refuse the same change.
- **Tests that swap their titles.** goodfence compares a test with the one that had its title, so a test that takes the title of a larger one can stop.
- **Tests without a fixed title.** If the title of a test is a variable, goodfence counts it together with the other changed tests of its package. Within one package a check can then move from one test to another without a finding, as in 0.18.0. An old test that only checks something always true counts like any other there, so such a package can stop when you delete it.
- **Tests that skip themselves while they run.** goodfence does not notice `t.skip()` inside a JavaScript or TypeScript test, as in 0.18.0.
- **A new name for a file in an old import circle** counts as a new member and stops, as in 0.18.0, even if nothing else changes. Take out one of the imports that close the circle. With version 2, an owner can approve the circle instead. `goodfence rekey`, which wrote the new name into the stored numbers, is gone. With version 1, this holds only for a circle that the stored numbers list; any other passes without a word, although 0.18.0 stopped it.
- **`use K::*` on an imported enum in Rust** counts as unresolved, as in 0.18.0. Write `use self::K::*;`.
- **A C# name behind a link.** If only the link is a C# file, goodfence does not know what it declares. A new name that it finds nowhere stops there under a rule. A `using` line for a name that looks like one of a library, such as `System.Secret`, stops only if the link stands where a rule for the file forbids something. The same name without a `using` line, such as `System.Secret.F()`, passes, and so does a name such as `P.Q` in a file or project that opens a library.
- **Old faults of others in the Stop hook.** If you merge the target branch during a conversation, the hook can name faults that came with it. The other checks pass, and so does a new conversation.
- **A merge that is not committed yet.** After `git merge --no-commit`, old faults of the target count as yours in `goodfence check` and in the Stop hook until you commit the merge, as in 0.18.0.
- **ESLint settings in several files.** If your ESLint settings load rules from another file, a change of that other file is not noticed.

## [0.18.0] - 2026-12-24

**Update if you use the goodfence Stop hook with Claude Code.** This release fixes a case in which the hook did not hold the agent. **Update too if you use `check --output` or `facts --output` in a project that somebody else wrote.** A link in that project could lead the report to another of your files. Only `0.18.x` gets security fixes; `0.17.x` and older do not. The release also removes the part of `goodfence review` that contacted model providers.

### Security

- **Stop hook on Claude Code: some findings did not hold the agent.** The hook found a problem and asked Claude Code to block the stop. If its text contained `no such file` or `can't open`, in upper or lower case, Claude Code took it for a missing hook program and let the agent stop. File names, test names and system errors appear in this text, so any ordinary name was enough, also one that the agent wrote. Every version with a Stop hook up to `v0.17.0` answers in this form. We ran nine of them, from `v0.4.0` to `v0.17.0`, and the native binary of `v0.17.0`. `goodfence check`, the `pre-push` hook and CI are not affected: they still report the finding. The hook now sends its request as a JSON record, in which Claude Code does not look for these words. Updating goodfence is enough. The hook entry in your settings stays the same, unless you install the new version in another folder. See [Update](README.md#update).
- **Stop hook on Windows, started through PowerShell: it never held the agent.** This concerns hook entries for Claude Code and Codex made with `--shell pwsh` or `--shell powershell`. PowerShell reports exit code `1` for every program that fails, so the old answer with exit code `2` reached the agent as a hook error. The new answer has exit code `0`, so it arrives. Updating goodfence is enough here too.
- **`check --output` and `facts --output` could overwrite a file outside the project.** This matters if you write a report into a project that somebody else wrote, for example a pull request in CI. A repository can contain links. If a folder in the output path was such a link, both commands followed it and wrote where it led. `facts --output` also followed a link in place of the file itself. The project could so choose which of your files was overwritten, and a report contains names from the project. `check` is affected from `v0.4.0` and `facts` from `v0.12.0`, both up to `v0.17.0`. The native binary has no `--output`. Both commands now exit with `2` and write nothing if a link on the way lies in the checked project. That is everything below `--root` and below the Git worktree around it, and also the outer project if that worktree is a submodule or a second worktree inside of it. It makes no difference whether the project has a `.git` folder. Your own links outside of the project work as before, such as a linked home folder or `/var` on macOS.

### Breaking changes

- **The Stop hook answers in a new form.** This matters if your own script starts `goodfence hook stop` and reads its answer. With `--host claude-code` or `--host codex`, a block is now a JSON record on standard output, `{"decision":"block","reason":"..."}`, with exit code `0`. Before, it was exit code `2` with the text on error output only. **A script that looks only for exit code `2` lets every block through after the update.** Without `--host`, the exit code is still `2`, and standard output now has one short line. If the record cannot be written, or on Linux and macOS standard output is the null device, the exit code is `2`. See [how to read the answer](docs/HOOKS.md#read-the-answer-in-your-own-script).
- **`goodfence review` no longer contacts model providers.** The options `--with`, `--arbitrate`, `--allow-self-arbitration` and `--timeout` are removed and stop with exit code `2`. So does `goodfence review` without `--dry-run`. `providers.toml` and `/etc/goodfence/review-policy.toml` are no longer read. Use the new `goodfence review pack --out DIR` to write the checked changes to a folder, and start your own reviewer on it. `goodfence review --dry-run` still works in this release and gives the same pack digest. See [the migration table](docs/REVIEW.md#moving-from-v0170).
- **The native binary reports a missing target in a new way.** `check` now reports a missing target with the code `goodfence-target-missing` in place of `goodfence-lease-invalid` or `goodfence-baseline-invalid`. With `--json`, it prints the error as JSON on standard output, where it printed nothing before, and nothing on error output. The JSON has the message in `error`, not the code. The exit code is still `2`.

### Changed

- **A policy from a later release.** `.goodfence/config.toml` may have a `schema` above `1` or the key `requires`, in your checkout or on the target branch. `check`, the `pre-push` hook and `doctor` then stop with exit code `2` and say: update goodfence, do not edit the policy. The Stop hook asks for the owner. Before, the message named the allowed keys, and the Python `check` accepted a policy-only change that turned `schema` back to `1`.
- **Long lists in the Stop answer.** The answer of the Stop hook now holds only whole findings: at most 17, and only as many as fit into about 4 KB. The last line says how many more there are. This also applies without `--host`. `goodfence check` lists them all.
- **`goodfence hook test` is stricter.** It could pass a hook that does not block. It now needs exit code `0`, a reason that is text, and no `continue: false`.
- **`goodfence hook stop --host claude` works in the Python CLI too.** Before, it exited with `2` and stopped clean work. It now does the same as `--host claude-code`.
- **Windows: longer wait for busy files.** If another program holds a file that `setup` or `skills install` replaces, goodfence now waits up to about 2.5 seconds without progress, before 0.6. State files of the Stop hook now use the time limit of the hook.
- **For contributors.** The repository has an `AGENTS.md`. A difference between the Python and the native engine now fails CI. Before, that job only reported it.

### Known limits

- `goodfence doctor` can say `OK` although a Stop hook checks nothing, for example if Codex has not trusted the hook yet or hooks are switched off in the agent settings. To be sure, run `goodfence hook test`, then skip a test in your repository and see whether the agent is told to undo it. See [Hooks](docs/HOOKS.md#check-that-the-hook-really-checks). This is the same in `v0.17.0`.
- **Native binary and Windows line ends.** In a clone with `core.autocrlf=true`, `check` and the Stop hook can report old skipped tests as new, and protected files as changed. Use a new clone with `core.autocrlf=input`, or the Python program. See [Hooks](docs/HOOKS.md#preserve-team-policy-on-checkout). This is the same in `v0.17.0`.
- **Native binary and Git LFS.** In a repository that uses Git LFS, `ident` or `working-tree-encoding`, `check` exits with `2` and the Stop hook stops the agent. Use the Python program. It does the same only if a filter or an encoding applies to source files. See [the differences](docs/HOOKS.md#preserve-team-policy-on-checkout). This is the same in `v0.17.0`.
- **Native binary and folders behind a link.** If Antigravity or Cursor names the repository by a path with a link, such as `/tmp/repo` on macOS, the Stop hook checks nothing and lets the agent stop. Gemini CLI stops clean work. Open the repository by its real path (`pwd -P`) or use the Python program. If your home folder is behind a link, this affects every repository: with Antigravity and Cursor, the Stop hook checks nothing and lets the agent stop; with Claude Code and Codex, it stops clean work. Use the Python program. In an ordinary shell on macOS, `goodfence hook test` fails with `open_child_dir: symlink` also when the hook works. Run `TMPDIR="/private$TMPDIR" goodfence hook test --host <id>`. This is the same in `v0.17.0`.

### Not measured

- We ran no live A/B test with agents for this release. There are no new benchmark results. The latest published ones are from `v0.13.0`.

## [0.17.0] - 2026-12-21

- **Declarative 13-host adapter registry (`scripts/hosts.toml`, Python + Rust parity).** Generated `src/goodfence/agent/hosts.py` (Rank 00) and `rust/src/hosts.rs` from `scripts/hosts.toml` via `scripts/gen_hosts.py --check`, covering Tier 1 (`claude-code`, `codex`, `antigravity` shared CLI/IDE/App) and Tier 2 (`gemini-cli` with `30000` ms timeout, `cursor`, `vscode-copilot`, `windsurf`, `t3code` passthrough, `cline`, `roo`, `opencode`, `zed`, `aider`) across six wire protocols (`stop_exit2`, `agy_continue`, `after_agent_deny`, `cursor_followup`, `agent_stop_block`, `cascade_post`).
- **Consent-gated `goodfence setup`, byte-level `jsonsplice`, and `goodfence hook test`.** Added read-only-by-default `goodfence setup` (`--plan` default, interactive TTY `[y/N]` or non-TTY `--accept-plan <sha256>`, `--apply`, `--remove`, `--rollback`), byte-level strict-JSON span splicing (`agent/jsonsplice.py` / `rust/src/jsonsplice.rs`) preserving non-Goodfence bytes and failing closed on malformed/ambiguous configs, strict `follow_leaf=False` / single-link / `0600` / Windows `PRIVATE_FILE` custody, private backups and journals in `<state_dir>/host-backups/`, Stop-Line `R2` auto-write guard (Tier 1 user scope only), and `goodfence hook test --host <id>` literal-command transport verification in an isolated temp repository.
- **Termination Backstop `T2` (`R_MAX = 32`).** Added a repo-level cycle re-arm cap stored in sibling `<state_dir>/hook-rearms/<repo_sha256>.json` (closed schema `{"schema":1,"rearms":0..=33}\n`, reset only on a validated attached-repo clean verdict) to bound repeated re-arm cycles across sessions.
- **Multi-IDE skills, `doctor --install`, and Windows native parity.** Expanded `skills install` to support Antigravity (`~/.gemini/config/skills/goodfence` plus legacy `~/.gemini/antigravity/skills/goodfence` detection), Codex (`~/.agents/skills/goodfence` plus legacy `~/.codex/skills/goodfence` detection), and `opencode` (`~/.config/opencode/skills/goodfence`); added native parity for `setup`, `hook test`, and `doctor --install`; and added Windows `goodfence.exe` `commandWindows` support for Codex plus integrated skills setup.
- **Tier A/B/C E2E verification pyramid & architecture expansion.** Added installed-artifact contract tests (`tests/test_v017_e2e_installed.py`), loopback mock-LLM `bwrap --unshare-net` real-CLI harness and Windows E2E script (`tools/e2e/`), opt-in Spot VM dry-run Terraform harness (`infra/gcp/e2e/`), and schema-drift canary (`tools/e2e/schema_canary.py`). Expanded the runtime rank table from 116 to 120 Python modules across 16 ranks.
- **Version.** `0.17.0`.

## [0.16.0] - 2026-12-20

*`v0.15.0` was never published; `v0.16.0` ships all work since `v0.14.2`, including the unreleased `v0.15.0` Windows custody, CI, and Stop ergonomics wave.*

- **Test-integrity ratchet (`[tests.integrity]`, Python + Rust).** Added four non-waivable rules across six languages (`python`, `rust`, `jsts`, `cpp`, `csharp`, `mobile`): `goodfence-test-gutted`, `goodfence-test-surface-dropped` (monotonic `[tests."<pkg>"]` floors for `active_tests` and `assert_calls` in `.goodfence/baseline.toml`, raised by `accept`), `goodfence-test-oracle-touched` (`oracle_globs`), and `goodfence-test-unexecuted` (`check --junit PATH` / `junit_enabled = true`, 16 MiB XML cap, depth 256, DTDs rejected).
- **Default-on CI-gate & linter-slice analysis (`[ci]`, Python + Rust).** Scans `.github/workflows/*.{yml,yaml}` with a strict fail-closed YAML subset parser (2 MiB / depth 64), `package.json` `scripts`, and `Makefile`/`GNUmakefile`/`justfile` recipes for bypasses (`goodfence-gate-bypass-added`) and removals (`goodfence-ci-gate-removed`); supports `[ci]` / `[ci.required]` `required_commands` (`goodfence-ci-required-missing`, mutually exclusive, requires `workflows = true`); and isolates canonical linter slices (`pyproject.toml`, `Cargo.toml`, `tsconfig*.json`, `clippy.toml`/`.clippy.toml`, `deny.toml`, `.eslintrc*`/`eslint.config.*`) via `goodfence-policy-mixed`. All six new rules enter SARIF 2.1.0 and local `impact` (`18` tracked rules; `34` `NON_WAIVABLE_RULES`).
- **Windows custody, `--shell` & Stop hook parity.** Added Windows `hook stop-config --shell <cmd|powershell|pwsh|git-bash>`, native `hook stop` `--repo`/`--root` and `--timeout`/`--deadline-ms` aliases, handle-relative Win32 custody (`NtCreateFile`), Job-object cleanup, handle-relative Windows `skills install`, console consent checks, Homebrew `opt/` hook paths, and Windows CI failpoints.
- **Stop diagnostics, `doctor` & reliability fixes.** Stop names the repository, commits, and `origin/HEAD -> <branch>` on `goodfence-policy-mixed`; `doctor` warns on stale or mismatched `origin/HEAD`; Antigravity joins next steps; halt records are capped at 4,096 bytes. Unlocked `StateLock::File` unconditionally on drop (`rust/src/sys/private_dir.rs`) to avoid Linux `flock`-vs-`fork` races across `O_CLOEXEC`.
- **Architecture & internal fixes.** Expanded the runtime rank table from 106 to 116 Python modules across 16 ranks, registered all six v0.16 rule IDs in `goodfence bug-report --rule`, and gated script linearity checks on step counts. Includes internal unwired Rust foundation modules for `uv.lock` v1, transitive reachability, K11 local authority, and `policy status`.
- **Version.** `0.16.0`.

## [0.14.2] - 2026-12-18

- **Native Antigravity Stop hook (`--host antigravity`, Python + Rust).** `goodfence hook stop --host antigravity` and `goodfence hook stop-config --host antigravity` now support Antigravity's `~/.gemini/config/hooks.json` flat `Stop` handler layout, camelCase payload (`terminationReason`, `workspacePaths`, `conversationId`), bounded stdin deadline (including non-tty character devices), and strict single-line protojson output (`{"decision":"continue","reason":...}` on block, `{}` with rc `0` on allow/cap/unattached so Antigravity does not fail open on non-zero exit). Both engines emit byte-identical records and enforce the 3-identical / 6-total session caps.
- **`goodfence doctor` stop-hooks health row (Python CLI).** Added a read-only `stop-hooks` row checking installed Claude Code (`~/.claude/settings.json`), Codex (`~/.codex/hooks.json`), and Antigravity (`~/.gemini/config/hooks.json`) harnesses for enabled `goodfence hook stop` wiring with exact executable/module prefix validation (accepting `goodfence`, `goodfence-native`, `uvx goodfence`, and safe `python3 -I -m goodfence` invocations while rejecting substring false positives and `-c`/`-` flags).
- **Security & release-verification floor (`gh >= 2.102`).** Bumped the GitHub CLI minimum version in `goodfence upgrade` (Python + Rust), `README.md`, `SECURITY.md`, and `docs/THREAT_MODEL.md` from `2.68` to `2.102` to exclude `GHSA-4mq3-hpgx-9cx8` (case-insensitive `--source-ref` matching in `gh 2.68..2.101`).
- **Quickstart & security documentation.** Updated `README.md`, `SECURITY.md`, `docs/HOOKS.md`, and `docs/THREAT_MODEL.md` for PyPI (`uv tool install goodfence` / `pipx`), Homebrew (`brew install st-n/tap/goodfence`), the 14-file attested release pipeline, and per-host Stop-hook setup.
- **Rust clippy 1.99 fix.** Removed needless `.as_bytes()` in the native `pre-push` file URL check.
- **Version.** `0.14.2`.

## [0.14.1] - 2026-12-17

- **Release workflow fix (first published `0.14.x` release).** Fixed Windows `sign-windows` verification in `.github/workflows/release.yml` to pin binary-mode `sha256sum -b` and accept canonical GNU `sha256sum` binary-mode lines (`<sha256> *<name>`) in `notices.sha256` alongside text-mode lines. The `v0.14.0` tag remains untouched and unpublished; `v0.14.1` ships the complete `0.14.0` feature set with zero code changes beyond the version bump.
- **Version.** `0.14.1`.

## [0.14.0] - 2026-12-17 (unpublished; aborted in `sign-windows`)

- **`goodfence review --arbitrate PROVIDER`.** Advisory Round 2: one adjudicator rules `ADOPTED`, `MODIFIED` or `REJECTED` on every verified Round-1 finding under `goodfence-arbitration/1`, with quoted evidence, a scrubbed and randomized dossier, and a receipt upgraded to `goodfence-review-receipt/3`. It never lowers the Round-1 exit code. Without the flag the receipt is unchanged. See [Review](docs/REVIEW.md).
- **`goodfence upgrade` and `goodfence bug-report`.** `upgrade` is an offline install advisor (Python and native) that never downloads or spawns anything. `bug-report` prints a redacted, closed-schema `goodfence-bug/1` bundle plus a pre-filled issue URL and sends nothing; an internal error also saves one local crash file unless `CI`, `GOODFENCE_NO_LOCAL_METRICS` or the repository marker vetoes it.
- **Native local impact, next steps and drift.** The native binary now counts local impact and pairs Stop blocks with clears in the same store as Python. `attach` and `skills install` print next steps, `doctor` warns on stale skill links, and native Windows gets `skills install`. Commands the native binary lacks print one stable `goodfence-unsupported-native:` line.
- **`goodfence impact --enable-local` copy.** It now prints the three-line notice in [Impact](docs/IMPACT.md), identical in both engines, and the local counts are kept strictly separate from the opt-in [CI Scoreboard](docs/SCOREBOARD.md). Neither setting turns on the other. A static test pins that `--enable-local` has no network code path.
- **Warm `check` reads less.** Extra test-skip scanning reads only what it needs and binds those reads to the scanned BLAKE3 digests; the join repository stays at or under 606 `openat` calls. The default Windows refusal now happens before `fcntl` is imported.
- **Scoreboard settlement core (not deployed).** `services/scoreboard_settle/` verifies the receipt-bound GitHub token and scores a private inbox. `link = "owner"` is honored only when the token says `repository_visibility` is exactly `"public"`; anything else publishes `anon-<hmac>`. The receipt's `repository_id` must equal the token's. It is not part of the wheel or the native binary.
- **Fixes.** PowerShell word characters now include the eight Unicode 16.0 BMP letters on CPython 3.11-3.13, matching 3.14 and the native engine. Differential parity tests accept any CPython 3.14.x with Unicode 16.0.0 instead of exactly 3.14.4. A `cli` / `skills` module cycle in the native engine was removed.
- **Final security-review fixes.** The scoreboard settlement core now freezes a transferred repository (the new owner cannot score it and the former owner cannot delete it by name), erases rows 12 months after their last score, keeps token IDs for a day past expiry so a replay is refused on the next run, cancels a pending deletion only for a submission that was actually scored, keeps the day's owner quota across a run that crosses midnight, and reads only the objects it will process, oldest first. The native engine now applies the bare-CR rule to symlink targets like the Python engine does, `bug-report --crash` refuses a malformed `rules` list with the closed-schema error instead of an internal error, and native `skills install` no longer writes through a symlinked `skills/` directory. `cargo test` compiles on Windows again. See [CI Scoreboard](docs/SCOREBOARD.md).
- **Version.** `0.14.0`.

## [0.13.0] - 2026-12-16

- **Opt-in Shell and PowerShell ratchets (`shell`, `powershell`).** Added static analyzers for `.sh`/`.bash` and `.ps1`/`.psm1` scripts (plus `.psd1` module edges) in both the Python CLI and the native binary. Catches newly added gate bypasses (`goodfence-gate-bypass-added`), error-trap warnings (`goodfence-gate-trap-warn`), widened ShellCheck and PSScriptAnalyzer suppressions (`goodfence-script-suppression-widened`), suppression growth, dependency layer violations, function clones, optional function size ceilings (`goodfence-function-size-warn`, `goodfence-function-size-limit`), and iterative parse-limit refusals (`goodfence-parse-limit`). See [docs/SCRIPTS.md](docs/SCRIPTS.md).
- **Git `pre-push` hook checking immutable pushed commits (`goodfence hook pre-push`).** Reads Git's pre-push ref-update protocol on stdin and evaluates the commits being pushed in a private object view rather than reading the working tree. Skips deletions (except deleting the policy target branch) and `refs/notes/*`, refuses shallow clones and unlisted orphan branches unless configured under `[hooks] allow_orphan_refs`, supports manual checks via `goodfence hook pre-push --head`, and fixes `goodfence hook pre-push --help`. See [docs/HOOKS.md](docs/HOOKS.md).
- **Signed Windows binary (`goodfence.exe`) and third-party notices.** Ships Authenticode-signed `goodfence.exe` alongside `LICENSE`, `THIRD_PARTY_NOTICES.md`, `COPYRIGHT-library.html`, and `SHA256SUMS-win.txt` (keep these files together). Adds `packaging/native/gen_notices.py` and includes `docs/THIRD_PARTY_NOTICES.md` in both the wheel and source archive. The native binary supports `check`, `facts`, `rekey`, `lease-check`, and `hook`, includes a built-in Myers three-way merge for diverged files (exiting `2` on conflicting or complex merges it declines), and exits `2` on `[layers.cpp]`, `hlsl`, `gdshader`, `mode = "local"`, or `--format sarif`.
- **Multi-line text finding format.** `goodfence check` now prints each finding field (`symbol`, `expected`, `actual`, `note`) on its own indented line so diagnostics fit cleanly in standard terminals.
- **Test-skip and architecture updates.** Detects active tests moved into existing skip containers by declaration name and kind, canonicalizes parenthesized, type-asserted, non-null and global-qualified JS/TS test callees without exponential blowup (deeply nested computed-member folding remains quadratic), and expands the internal import-rank manifest to 106 modules across 16 ranks with zero cycles.
- **Testing note.** Verified on Linux `x86_64` and Windows `x86_64` (Windows Defender real-time protection enabled, no exclusions); macOS ran in CI (`macos-latest`); the Quickstart was not run by hand on macOS.

## [0.12.0] - 2026-12-15 (unreleased internal baseline)

- **Parser, test-skip, and suppression canonicalization (Python engine).** Unified identifier canonicalization across both test skips and lint/type suppressions (matching, alias binding, and alias lookup): Python NFKC normalization with a non-ASCII prefilter bypass (including Python 3.11 combining-mark parity), JS/TS `\uXXXX`/`\u{…}` escapes, C# `\u`/`\U` escapes and leading `@` (`[@SuppressMessage]`, `[@Ignore]`), Rust raw `r#` identifiers (`#[r#allow]`, `#[r#ignore]`), and Kotlin/Swift backtick identifiers (``@`Suppress` ``, ``@`Disabled` ``), emitted as single identifier tokens by the lexers.
- **JS/TS computed members and direct-argument `reproducer:`.** On `test`, `it`, `describe` chains and `this` (with `this[` added to the JS skip prefilter), computed member expressions now decode string and no-substitution template keys (including `\x` and octal escapes), evaluate template interpolation expressions, fold literal `+` concatenation, handle optional chaining, and report any literal skip name inside non-constant keys. The JS `reproducer:` exemption now accepts only a string literal passed as a direct call argument; strings inside arrow functions, function bodies, or blocks no longer qualify.
- **Rust and C/C++ scanner hardening.** Rust `#[cfg_attr(..., allow|expect(...))]` now collects suppressions at arbitrary nesting depth while never counting `allow`/`expect` inside `cfg_attr` predicates, and `#[cfg(test)]` stripping tracks braces opened by macro calls and `macro_rules!` so code inside macro braces is never stripped. C/C++ preprocessing splices `\`-newline (LF and CRLF, accepting `[ \t\v\f]*` before newlines) across the whole directive before reading keywords, accepts `#include"x.h"` with no space before the quote, and keeps multiline `/* ... */` comments in the directive only before the operand of `#` or `#include` in O(N) linear time (matching GCC while preserving trailing comments as separate tokens).
- **Sticky-directory Stop fail-closed discovery.** After hitting a sticky world-writable (`1777`) directory, repository discovery now probes remaining non-sticky ancestors and fails closed if a `.git` marker exists above it so `goodfence hook stop` blocks rather than treating the tree as outside Git. A sticky directory's own `.git` also blocks Stop when owned by root or the effective UID and backed by a real repository (`HEAD` or a valid `gitdir: ` file), while empty, malformed, dangling, or foreign-owned planted `.git` markers in sticky directories stay ignored.
- **Strict canonical re-emission export verifier (`scripts/verify_export.py`).** Replaced `zipfile`/`tarfile` and recursive archive sniffing with single-pass canonical re-emission (`<= 360` lines, stdlib-only): ZIP and gzip+ustar archives are parsed forward once, rebuilt from constants plus captured fields, and required to equal the input byte-for-byte; any grammar, member-name, or external-attribute finding yields no members. Enforces strict UTF-8 text (rejecting NUL bytes, U+FEFF/UTF-16/32 BOMs, `0x7F`, and C0 controls except `\t`, `\n`, `\r`), canonical path segments (rejecting `\`, `//`, `.`/`..`, drive prefixes, leading `/`, and trailing dots or spaces), a strict ZIP external-attribute allowlist (rejecting directory entries, symlinks, FIFOs, and DOS volume labels), single-EOCD and tar-checksum ambiguity checks (covering signed/unsigned octal, Python `tarfile.nti` underscored octal, base-256, and GNU base-64), no `PK\5\6` EOCD in gzip sdists, five-view raw scanning (ASCII plus UTF-16LE/BE at even and odd byte alignments), and single no-follow input opens (`O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY`) with `fstat` and capped streaming reads.
- **Upgrade impact and compatibility.** Existing repositories may see **new suppressions, test skips, or C++ cycles** surfaced by the stricter canonicalization and `#include` parsing. The detector tag stays `goodfence/2` and no cache format bump is required (Python cache keys hash the checker build). Repository owners should fix newly surfaced violations or re-baseline them in a dedicated policy-only PR.
- **Internal baseline (not published).** `v0.12.0` was tagged as an internal baseline and was never published as a GitHub Release; native artifacts were withheld and `v0.13.0` is the first public release with downloadable artifacts.

## [0.11.0] - 2026-12-13

- **Out-of-tree task-scope leases (`goodfence lease-check` and `goodfence check --lease`).** Added schema-1 external task leases (`base`, `allow_globs`, optional `deny_globs`, `max_touched_files`, and `forbid_new_files`) with no-follow ancestor/leaf custody, repository/admin/worktree boundary exclusion, isolated Git evidence collection across 40- and 64-hex OIDs (staged, working-copy, untracked, both rename/copy endpoints, and exact base membership), leased `--output` custody verified immediately prior to atomic `os.replace`, and final lease/index re-verification. Standalone `goodfence lease-check` runs on a dedicated fast path isolated from structural, language, review, and agent imports.
- **Opt-in bounded `Cargo.lock` v4 ratchet (`[lockfiles.cargo]`).** Added strict, disabled-by-default Cargo lockfile monitoring under Policy Authority v2 with five independent boolean permissions (`allow_new_packages`, `allow_version_change`, `allow_source_change`, `allow_checksum_change`, `allow_dep_edge_add`; `allow_version_change` permits downgrades as well as upgrades). Enforces bounded preflight limits (4 MiB per file, 16 MiB total) before generic content reads, exact v4 record/dependency grammar, unique path-package precedence, projected Git-source lookup, independent `patch.unused` governance, stable-identity checksum protection during authorized version changes, unique SemVer track correspondence, conservative cross-dimension ambiguity handling, and an invocation-wide 4,096 finding cap.
- **Policy Authority v2 and architecture updates.** Expanded the internal rank manifest to 94 modules across 16 ranks (`git_records.py`, `lease.py`, `lease_git.py`, `lockfile_config.py`, `lockfile_cargo.py`, `lockfile_snapshot.py`, `waivers.py`, `policy_eval.py`, `policy_changes.py`, `cli_full.py`). All 13 new lease and Cargo rules are non-waivable. Dormant Cargo policy edits still diff under Policy Authority; stale team branches enforce protected target-tip Cargo policy against `T` separately from merge-base policy; retiring monitored paths requires proof that retired paths did not change; bootstrap, local, and non-Git modes fail closed appropriately.
- **Compatibility.** Both features are disabled unless explicitly configured (`[lockfiles.cargo]`) or invoked (`--lease`). Existing four-file policy digests, baseline schemas, detector tags (`goodfence/1` and `goodfence/2`), and disabled-feature outputs remain unchanged.

## [0.10.1] - 2026-12-13

- Fixed Rust layer checks and production module graphs for files loaded through `#[path]`. A test wrapper that loads `foo.rs` now resolves its `mod common;` beside `foo.rs`, so forbidden dependencies there are detected.

## [0.10.0]

- Added opt-in [WGSL, HLSL and GDShader](docs/SHADERS.md) analysis for clones, physical dependency cycles, layer rules and [dense shader warnings](docs/COMPRESSION.md#shader-density). Automatic selection keeps its previous coverage.
- Added C# layer rules and [Unity assembly ownership](docs/UNITY.md). `goodfence unity-import` proposes, installs and verifies four runtime boundaries. Protected role losses require an isolated change and a target-bound receipt.
- Local cache replay rebuilds shader and C# ownership against the current snapshot. Excluded Unity scripts and reached shader headers retain dependency coverage.
- Fixed C++ imports and module declarations whose operands could change inside an optional conditional arm.

## [0.9.1]

- C and C++ layer rules support ordered search profiles. Headers inherit the search context of the translation unit that reached them. A forbidden dependency in any profile still counts.
- [`goodfence cpp-import`](docs/CPP_IMPORT.md) proposes and verifies policy from offline compilation databases, colcon exports and [Unreal module inventories](docs/UNREAL.md). Ordinary checks use the reviewed policy alone.
- Opt into [line compression warnings](docs/COMPRESSION.md) with `compression = "warn"` under `[size]`. Physical line limits still apply independently.
- Fixed C and C++ conditional declaration handling and TypeScript assertion scanning. C++ extraction now streams files, and Rust cache replay bounds outstanding work.
- The repository checks 16 internal import ranks and isolates changes to release workflows, the export verifier and the archive inventory.

## [0.9.0]

- Local `check`, `report` and the Stop hook reuse validated per-file scan results. Use `--no-cache` on check or report, or set `GOODFENCE_NO_CACHE=1`. CI checks and policy writes always scan cold.
- C and C++ layer rules now follow direct header dependencies through generated and excluded headers. Ordered include roots, external header selectors and standard header shadow notices help explain ownership.
- Rust replay rebuilds Cargo graphs from complete token streams. Large multi-crate scans can use isolated interpreters on CPython 3.14.
- TypeScript analysis preserves runtime loads after parenthesized return types and assertion predicates. Worktree checks also reduce repeated directory opens and diff-skip analysis.
- The scanner recognizes C++20 imports after conditional macro calls and reports incomplete declarations that cross mutually exclusive branches. It also reports ambiguous multiline comments and raw strings in `#warning`, `#error` and `#pragma mark`. The v0.9.0 wheel passed 4,062 tests on each CPython version from 3.11 through 3.14. Separate `clang -std=c++20 -c -MMD` regressions check module imports and includes that trigger `-Wunicode-whitespace`.
- With the final v0.9.0 scanner (`15b6f1440315`), the Clang 21.1.8 oracle completed 2,040/2,254 contexts across 64/66 repositories. It recorded 0 missed active preprocessor sites and 0 wrong owners among eligible comparisons. The archive lacks a count of eligible ownership comparisons.
- On the configured Django, Vue and Ruff trees, warm local checks were 3.87×–5.93× faster than v0.8.0 on the same 16-core / 32-thread Linux x86_64 workstation. Cold `--ci` times fell by 15.3%–56.0%. See the [benchmark report](docs/BENCHMARK.md) for wheel hashes, scopes and output comparisons.

## [0.8.0]

- **Release supply chain and reproducible builds:** Added `.github/workflows/release.yml` with isolated `build`, `attest`, and `publish` jobs (draft GitHub Releases on `v*` tags + `workflow_dispatch`), full-SHA pinned Node 24 Actions across `ci.yml` and `release.yml`, hash-pinned `.github/release/build-constraints.txt`, committed `uv.lock` (`uv sync --locked` / `uv run --locked --no-sync` in CI), `.github/CODEOWNERS`, build-provenance and SBOM attestations (`actions/attest@v4.2.2`), and deterministic stdlib-only CycloneDX 1.6 SBOM generation (`scripts/gen_sbom.py`). Added `tests/test_release_supply_chain.py` with negative workflow and SBOM controls.
- **Threat model and release verification policy:** Added [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) documenting entry points, assets, trust boundaries, attacker models, code-anchored mitigations, test evidence, and explicit non-goals across all five execution surfaces (`check`, `check --ci`, `hook stop`, `review`, `impact`) plus the release supply chain. Updated [`SECURITY.md`](SECURITY.md) with current version support (`0.8.x`), `gh attestation verify` instructions, and a forward-only signed-tag release policy.
- **Hermetic test suite tripwire:** Extended `tests/conftest.py` with an irremovable `sys.addaudithook` blocking non-loopback network calls, unexpected subprocesses (including `os.system`), and real-home config/state reads, plus a session sentinel verifying real-home state is untouched. Added `tests/test_hermetic_hygiene.py` enforcing static AST hygiene across `tests/*.py`.
- **Advisory semantic chapter ordering in `goodfence review`:** Manifest entries are ranked deterministically into five review chapters (`trust-boundary`, `core`, `tests`, `peripheral`, `context`). The prompt includes host-minted `E####` entry IDs only (never attacker-controlled paths), `review-receipt.json` findings are stably ordered by chapter and severity without changing `goodfence-review/1`, `goodfence-pack/2`, or `goodfence-review-receipt/2`, and `prompt_sha256` now varies per pack when chapters are present (byte-identical to v0.7.1 when empty).
- **Cargo `cfg(...)` canonicalization and JS/TS parser hardening:** Cargo `[target.'cfg(...)']` target scopes now canonicalize to `cargo metadata` spacing while leaving target triples and quoted strings verbatim. Closed case-body erasure after generic (`Map<K, V>`) or object (`{ a: string }`) return types in `js_in_case_label`, tightened nested `<...>` statement and template-hole runtime detection, preserved runtime loads across TypeScript return-type predicates and unary type operators (`asserts`, `keyof`, `readonly`, `infer`, `typeof`), and eliminated false positives on generic-parameter and implicit-return TypeScript interface declarations plus parenthesized template type parameters.
- **Benchmarks (`docs/BENCHMARK.md`):** Added `v0.8.0` head-to-head competitive numbers against `import-linter`, `tach`, `dependency-cruiser`, `cargo-deny`, and `jscpd`, committed-PR scaling numbers on `django/django`, `vuejs/core`, and `astral-sh/ruff`, and the v0.7.1 compiler-oracle results (262,422 raw matches out of 262,556 scored heterogeneous observations across 50/60 planned repositories).

## [0.7.1]

- `goodfence impact` reports policy tightenings measured along first-parent history. It counts retired clone-family allowances, decreases in cyclic modules, packages that became acyclic, suppression units, tightened size limits, retired forbidden and unresolved layer rows, and closed waivers. `closed_already_expired` is a subset of `waivers_closed`. `open_expired_at_tip` counts expired waivers still present at the tip. The default window is 256 commits (`--max-commits 1-1024`, `--since YYYY-MM-DD`). History reads at most 128 distinct policy trees and 16 MiB of policy blobs, rejects any policy blob over 1 MiB and must finish within 10 seconds. It never checks out, scans sources or fetches.
- Measurements are conservative. Root commits, adoption, removal and invalid snapshots break comparison epochs. Scope narrowing, detector migrations, overlapping successor families, signed-variant or active waiver transfers, newly added replacement waivers and new layer rows in the same group withhold the affected retirements. Each withheld class is counted under `coverage.git.omitted`.
- Optional local counts are off until `goodfence impact --enable-local` runs on an interactive TTY. Once enabled, blocking `check` runs and paired Stop-hook clears are counted by month, language and rule in an owner-private state file that is never transmitted. `--disable-local` keeps counts; `--reset-local` deletes them. `CI`, `goodfence check --ci`, `GOODFENCE_NO_LOCAL_METRICS` and a `.goodfence-no-local-metrics` file at the repository root each disable collection. Azure Pipelines and Jenkins may not set `CI`, so set `GOODFENCE_NO_LOCAL_METRICS=1` there.
- `--export-anonymous` prints one bucketed JSON line (counts rounded down to 0, 1, 5 or 20) for voluntary copying. `impact` has no network, clipboard or browser integration.
- JS/TS layer scanning now:
  - counts `import defer * as ns` as a value import
  - treats `{ type as }` specifiers as type-only
  - records type-position `import("x")` (including `import("x", { with: ... })`) as a type-only import; comparisons and other ambiguous positions stay runtime loads
  - unwraps `(<T>require)`, `(<A<B>>require)`, `(0, <T>require)` and `(require satisfies T)` in `.ts` files
- Manifest ancestor lookup now stops at the filesystem root.
- Relative `XDG_STATE_HOME` values (including unexpanded `~/...`) are ignored for all goodfence state.

## [0.7.0]

- Directed Layer Boundaries check direct dependencies in Rust, Python, and JavaScript/TypeScript. Configure `[[layers.forbid]]` with `to` or `to_external`. Findings point to imports, physical Rust source references, or the consuming Cargo dependency row. `except_from` selectors automatically protect matching paths under Policy Authority.
- `report --json` inventories measured edges, all physical sites, and encountered owners. `report --layer-baseline` exports exact `[[layer_edge]]` rows for a policy-only adoption PR. `accept` retires stale debt and can persist a verified `-M90%` rename with `--target REF`. Both migration paths preserve layer rows. CI measures layer inputs only on the prospective merge tree.
- Baseline parsing now rejects unknown fields. Reserved layer finding IDs require valid exact waivers under the applicable rule. Existing conforming policies without layer rules keep their detector and output behavior apart from the release version.
- Cargo selectors that omit a required manifest fail validation with exit 2. Layer rules support underscore dependency tables and legacy `[project]` metadata. Qualified `std::include!` and `core::include!` count as physical inclusions at the `include` token.

### Upgrade from v0.6.0

1. Check the baseline for unknown fields and remove any inert wildcard or omitted-symbol waiver using a reserved layer ID in a policy-only PR. If the checker has already been upgraded, land a policy-only repair. An invalid protected target blocks ordinary code PRs until repaired.
2. Upgrade every trusted checker **and** policy writer to v0.7.0. The v0.6.0 CLI rejects layer config and its standalone baseline canonicalizer can discard layer rows.
3. Submit `[[layers.forbid]]` and any adoption rows together in a policy-only PR. Generate the candidate rows with `goodfence report --layer-baseline` after configuring the rules.

## [0.6.0] - 2026-12-10

- `goodfence/2` counts Python clone weights in source lexemes, matching the units used by Swift, Kotlin, and the other brace-language frontends. Clone results are deterministic across CPython 3.11–3.14. On Python 3.11, `file_token_counts` for identifiers split by the older tokenizer now match Python 3.12+ counts.
- Existing `goodfence/1` policies retain their units. `goodfence migrate --detector goodfence/2` re-measures the baseline and tags any existing `variants.toml` with the new unit. Variant membership expands until it includes every live family that shares at least two members, and changed rows require a new signature. The non-waivable `goodfence-detector-migration` rule verifies the re-measurement in CI. `accept` and detector migrations refuse scans with skipped parses.
- Opt-in `protected_globs` uses strictly validated patterns to isolate changes to protected paths, including both ends of a rename. Adding or removing patterns requires a policy-only PR because either operation can change which combinations pass. Policy edits with no semantic change emit a factual `[POLICY EDITED]` notice. Recognized renames and equivalent delete/add pairs get the same treatment, and displays escape Unicode format characters (`Cf`).
- Extracted rename remapping from `policy_diff.py` into `policy_rename.py`. The `goodfence-bare-cr` rule now uses strict UTF-8 decoding to distinguish invalid bytes from a literal replacement character in files outside the lexed extensions.
- Added [`docs/BENCHMARK.md`](docs/BENCHMARK.md) documenting the 4-release multi-architecture cloud comparative benchmark (`v0.5.1–v0.6.0` on `x86_64` and `aarch64` ARM64), `goodfence/2` parity verification, `secrets/4` ReDoS timings, and the 98-run 7-model kernel-isolated (`bwrap`) paired A/B agent study.

## [0.5.3] - 2026-12-10

- Cycle, cross-shard cycle, suppression-growth, and clone findings report physical `file:line` locations. Graph edges carry import sites, and clone families carry the first member's declaration site. The schema stays at `goodfence/1`, with byte-identical SARIF `goodfence/v1` fingerprints.
- Fixed `goodfence-bare-cr` false positives on binary assets such as PNG, JPEG, and PDF. The check still covers all lexed sources and UTF-8 text without binary markers. Skip detection now uses the canonical extension tables and recognizes TypeScript generics in `.mts` and `.cts`.
- Suppressions in multiline TypeScript, C++, and Swift block comments and Rust lint attributes report the physical directive lines.
- Look up SCC import sites in linear time and group suppression hits once across packages.

## [0.5.2] - 2026-12-10

Secret-screening improvements (`secrets/4`, fail-closed binary-script & bare-CR guards), POSIX concurrency & torn-read hardening, architectural seam fixes under `goodfence/1`, and polyglot parser accuracy upgrades.

### Security & AppSec (`secrets/4`)
- **Expanded secret scanner (`goodfence.review.secrets`, `secrets/4`):** Matches prefixed/qualified credential keys (`MY_DB_PASSWORD`, `SECRET_KEY`, `AUTH_TOKEN`, `passwd` prefilter seed), unquoted `export`/`-` assignments, 16+ char hex secrets (`>= 8` distinct hex digits) without flagging checksums, and base64-encoded PEM private keys (`b64-pem`).
- **Fail-closed non-asset binary & `text↔binary` review packs (`goodfence.review.{pack,runner}`):** Genuine static assets (`mode 100644`, NUL in first 8 KiB, non-code suffix, no `#!`/UTF-16/32 BOM) remain `non_text` (`rc=0`), while non-UTF-8/binary scripts and `text↔binary` transitions refuse (`rc=3`) with explicit omission reasons; evicts binary blobs from `blob_cache`, adds `.aws/credentials`/`.kube/config`/`.docker/config.json`/`.dockercfg` to `_denied_path`, and reserves `OPENSSL_`/`NODE_TLS_`/`SSLKEYLOG` env prefixes.
- **Parser-differential & worktree fail-closed fixes (`goodfence.{git_io,policy,ratchet,langs}`):** Rejects bare `\r` (`goodfence-bare-cr`) and catches Python `ast.parse`-valid / `tokenize`-failing files across both `--ci` and local checks, stops JS/TS/C# `//` comments at `U+2028`/`U+2029` (`U+0085` for C#), adds `@pytest.mark.xfail`/`@unittest.expectedFailure`, fails closed on `walk_repo_files` `EACCES`/budget overrun with before/after `fstat` torn-read retry, rejects world-writable non-sticky Git ancestors, and pins `entry_points.txt` + sdist `pyproject.toml` in `scripts/verify_export.py` (`<= 360` lines).

### Concurrency & Reliability
- **Bounded locks & `O(1)`-FD scratch cleanup (`goodfence.review.providers`, `goodfence.agent.{safeio,launch,hook}`):** Replaced blocking scratch-root `flock` with jittered `LOCK_NB` budgets (5s sweep, provider deadline alloc, 2s cleanup), replaced recursive scratch removal with an `O(1)`-FD `chmod`-before-`renameat` flattener (safe at `RLIMIT_NOFILE=32`), guarded `waitid(WEXITED|WNOHANG|WNOWAIT)` before `killpg` where supported, widened `_publish` / `safeio` cleanup to `BaseException` with inode-verified unlink rollback, guarded post-publish `BrokenPipeError`, drained child stderr past 64 KiB with truncation flag, fixed Stop-hook LRU session eviction & near-deadline lock attempts, reaped detached hook checkers on `SIGTERM`/`SIGHUP`, and surfaced `rc=1` non-JSON checker stderr details.

### Architecture & Polyglot Accuracy (`goodfence/1`)
- **Governance & TOML integrity (`goodfence.{config,baseline,policy,clones,cli,sarif}`):** Remaps untouched `baseline_families` and `variants` across `R100` `git mv`, validates `languages` & `cycles.gate` (expanding `mobile` → `swift` + `kotlin`) via one table in `config.py`, allows policy-only PRs to repair an invalid target tip with `[OWNER REVIEW REQUIRED]`, carries notices into SARIF and routes check `ValueError`s to `--format`, preserves `cyclic = []` and config limits in `migrate`, replaces `json.dumps` with surrogate-safe `\U` `toml_str` (including `config.py`), enforces subset containment on signed clone variants, checks pin-write failures, and verifies local pins against single-FD parsed bytes. **Upgrade notes:** repos with typos in `languages`/`cycles.gate` now fail `goodfence-baseline-invalid`; `[cycles] gate = ["mobile"]` now hard-fails Swift and Kotlin cycles; adding a 3rd copy to a signed 2-member variant now fails `goodfence-clone-new`.
- **Polyglot frontends & memory (`goodfence.{model,langs/*}`):** Strips Python UTF-8 BOM + emits `goodfence-parse-skipped` WARN, adds `# ruff: noqa`/`# flake8: noqa`, restricts `.goodfence/` exclusion to repo root, adds TS `.mts`/`.cts` & NodeNext `.js`→`.ts`/`.tsx` resolution, emits `goodfence-cycle-cross-shard` WARN, breaks C++ include suffix ties by longest common prefix, parses Cargo `[lib]`/`[[bin]] path` + raw `#[path=r"..."]` + Rust 1.81 `#[expect]`, names `100,000` in `_MAX_ENTRIES` errors, adds `slots=True` to `Tok`/`RustToken`, removes dead Python alpha-norm walk, and adds a 7-language golden digest test.

## [0.5.1] - 2026-12-10

### Fixed
- **Multithreaded review signal cancellation (`goodfence.review.runner._dispatch`):** Replaced unbounded main-thread `future.result()` blocking with a bounded `concurrent.futures.wait(..., timeout=0.05)` loop (plus `SIGINT`/interrupt latching on `BaseException`), closing a POSIX signal-delivery deadlock where `SIGTERM`/`SIGHUP` routed by the kernel to a worker thread left the main thread asleep until provider timeout instead of cancelling and reaping providers immediately.
- **Cross-platform CI test portability (`tests/`):** Added a `git mktree`/`commit-tree` fallback in `test_paths_and_limits` for filesystems rejecting raw non-UTF-8 filenames (macOS APFS `EILSEQ`), replaced desktop-calibrated ReDoS wall-clock cutoffs with CPU-independent O(N) scaling (`8 MiB` vs `2 MiB <= 6.5x`) plus a `5.0s` ceiling, and added deterministic worker-thread `pthread_kill` regression coverage in `test_signal_cleanup`.

## [0.5.0] - 2026-12-10

Enterprise AppSec hardening release (`secrets/3`, `goodfence-review-receipt/2`, admin egress policy, offline Git hardening) plus polyglot parser hardening across 7 languages validated against 8 public open-source codebases (1.66M LOC).

### Added
- **Admin-owned enterprise egress policy (`goodfence.review.egress_policy`):** Optional root-owned `/etc/goodfence/review-policy.toml` (`allowed_origins`, `allowed_kinds`, `allowed_clients`, `allow_http_loopback`, `allow_unsandboxed_cli`) enforced fail-closed before provider dispatch with its exact-byte SHA-256 recorded in `review_policy_sha256`.
- **Fail-closed CLI gateway routing & corporate TLS (`goodfence.review.{providers,http_child}`):** Per-provider `require_env` (separate from secret leak lists, validated as canonical ASCII URLs and checked against `allowed_origins`, recorded in `declared_origin` while `origin` stays strictly for socket-enforced `openai-compat`), `ca_file` trusted-symlink CA bundle passed via stdin `cadata` (no temp CA file), explicit `TLSv1_2+` floor, distinct `tls-error` status, pre-TLS `check_peer_ip`, and fixed inert `GOODFENCE_HTTP_API_KEY` child slot.
- **Secret scanner v3 (`goodfence.review.secrets`, `secrets/3`):** Expanded bounded, ReDoS-safe coverage (`Authorization: Bearer`/`Basic`, AWS secret/session keys, Azure `AccountKey`, GitLab `glpat-`, npm `npm_`/`_authToken`, HuggingFace `hf_`, OpenRouter `sk-or-v1-`, Slack `xoxe-`/`xapp-`/webhooks, PuTTY PPK, form-/`%20`-encoded & UTF-16LE PEM, Base64-wrapped GitHub tokens, high-entropy quoted credential assignments), full-span `rule:64hex` allowlist identity (closing PEM/JWT prefix reuse), per-run keyed HMAC-SHA256 stderr tags via `scan_run()`, and pre-dispatch screening of outgoing packs, prompts, and HTTP bodies against configured `api_key_env`/`env_pass` values (`>= 8` bytes; shorter configured values fail closed at preflight).
- **Opt-in context & outbound pack scope (`goodfence.review.pack`, `goodfence review --include-context`):** Unchanged symbol-context collection is now off by default (`--include-context` opts in using merge-base exclusions and language-family suffixes), `--dry-run` prints the full `pack_inventory()` entry list, changed credential/key/data files (`.env*` excl. examples/templates, `*.pem`, `*.key`, `*.tfstate*`, `*.tfvars*`, `.npmrc`, `.pypirc`, `.netrc`, `id_*`, `*secret*.{yaml,json,toml,...}`) refuse fail-closed (`PackScopeRefusal`, exit `3`), file/directory transitions skip optional patch generation, and final serialized byte/member limits are re-verified after manifest sealing.
- **C# expression-bodied member extraction (`goodfence.langs.{_cfamily,_cfamily_expr}`):** Extracts C# `=> <expr>;` methods and constructors with O(1) delimiter indexing, member-level initializer/property/accessor RHS skipping, and deferred overload IDs preserving pre-existing IDs.
- **Real-world benchmark suite summary in `README.md`:** End-to-end throughput, memory, EOF-canary, glob-parity, and 8 MiB `secrets/3` timing numbers across 8 public repositories (1.66M LOC, all 7 languages).

### Changed
- **Breaking (`goodfence-review-receipt/2` & `.report.txt`):** Receipt schema bumps to `goodfence-review-receipt/2` (removing free-text finding `title` from shareable receipts and adding `review_policy_sha256`, `declared_origin`, `os_sandbox`). Published reports are named `<provider>.report.txt`, and `contract.py` rejects all Unicode `Cc`/`Cf`/`Cs`/`Co`/`Cn`/`Zl`/`Zp` controls plus Variation Selectors (`U+FE00–FE0F`, `U+E0100–E01EF`), CGJ, and Hangul fillers.
- **Breaking (`secrets/3` allowlist):** `~/.config/goodfence/review-allowlist.txt` now requires `rule:64hex` full-span entries (bare 64-hex hashes fail closed with a migration message).
- **Breaking (extraction accuracy):** Correct TypeScript return-type boundaries (`function f(): { a: number } { ... }`), Kotlin declaration scopes (`@Inject constructor`) and multiline expressions, and Swift bodiless signatures. Refresh affected clone baselines.
- **Breaking (path globs)** — Each `*` matches within one path segment. Use `**/*.py` to match Python files recursively and `.github/**` to match nested paths under `.github`. This applies to `generated_globs`, `vendor_globs`, and API `deny_paths`.
- **Centralized offline Git & workstation hardening (`goodfence.git_io`, `goodfence.agent.*`, `goodfence.sarif`, `scripts/verify_export.py`, `.github/workflows/ci.yml`):** Single hardened Git launcher scrubbing `GIT_*`, disabling lazy fetch/replacements/fsmonitor/transports while preserving `safe.directory` and neutralizing `filter.*`/`merge.*` (keeping `git-lfs` repos working), resolving refs once with `--verify --end-of-options`, retaining directory FDs in `safeio.py` and external `review-scratch` with `SIGTERM`/`SIGHUP` reaping and receipt-last rollback, read-only local pin lookup, pinned non-ephemeral `pre-push` hook launcher, bounded Stop-hook stdin (`fstat`-aware for regular files & `/dev/null`), ANSI/bidi/surrogate-safe `safe_display_text`, wheel↔sdist release-pair verification in `verify_export.py` (`<= 350` lines), and commit-SHA-pinned GitHub Actions.

### Fixed
- **Polyglot lexer hardening (`goodfence.langs.{_cfamily_lex,_cfamily_literals,mobile}`):** Eliminated exponential/recursive TSX `<T>(...template...)` DoS (`RecursionError`) with iterative per-call fuel-budgeted probes, fixed native multiline JSX attribute string traps, Swift `\(...)` interpolation & `#/.../#` extended regexes, C# 11 raw (`"""`, `$$"""`) and interpolated strings, Kotlin multi-dollar `$$"..."`/`$$"""..."""`, C++ `"""x"` adjacent strings & `#define /*\n*/` comments, JS `#!` hashbangs, dialect-aware numeric/range scanning (`0..24`, `1...n`, `1e-3L`, `0x1.fp2`), and single-lex `mobile.py` package/import/`@Suppress` extraction.
- **Polyglot extractor, cycle, glob, rename-remapping, and local-hook fixes (folded from 0.4.1 RC):** `.tsx` generic function types, C++ brace-initializers/attributes/export macros/operators/`requires`/`-> struct`, iterative Tarjan SCC, C++ `GTEST_SKIP` `reproducer:` support, O(N·M) mid-path `/**/` glob matcher, Kotlin/Rust/C# rename remapping, local-hook target anchoring, and macOS symlinked temp/system paths.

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
- **7-language structural test-skip lexer & parser fixes:** Full head-blob structural skip lexing across Python (incl. 3.12+ f-string `reproducer:`, `self.skipTest`, `pytestmark`, `SkipTest`, imported `@skip`), Rust (`#[ignore]`, `#[cfg_attr(..., ignore)]`), JS/TS/JSX/TSX (single-line non-raw quotes, JSX text/tag awareness for apostrophes & self-closing `/>`, regex-literal state, chained `.skip`/`.skipIf`/`.todo`/`.only`, `.each`, `this.skip()`), C/C++ (raw-string prefixes, digit separators, `GTEST_SKIP()`, `DISABLED_*` in suite or case), C# (`[Ignore]`, `[Fact/Theory/InlineData(Skip=...)]`, `Assert.Ignore/Inconclusive`), Swift (`#+"..."#+` extended strings, `XCTSkip*`, `@Test(.disabled)`), and Kotlin (`@Ignore`/`@Disabled`); PascalCase test suffix fix in `_cfamily.py`; and token-based statement-aware static import extraction in `jsts.py` (excluding dynamic `import()` from static cycle edges).
- **Independent clean-room export verifier & hardened CI:** Stdlib-only `<= 250`-line `scripts/verify_export.py` (`python3 -I -S`) with default `export/INVENTORY.txt`, always-on built-in denylist (+ optional `--denylist`), single sdist root enforcement (`goodfence-<version>/`), strict ZIP/TAR regular-file modes, strict UTF-8/BOM decoding, RFC-822 `email.message_from_string` `Requires-Dist` header check, single 32 MiB streaming budget, `.github/CODEOWNERS`, and base-ref CI verification jobs (with bootstrap fallback for pre-v0.3.0 base refs [removed in 0.4.0 in favor of fail-closed base-ref checks], `--ci` push parity, and explicit timeouts).

### Planned (`0.4.0`)
- Deterministic blob-built cross-vendor `review` (Evidence Pack v2) with outgoing secret scanning and strict report contract checks.
- `--format sarif` output with stable rule-specific fingerprints.
- Detector `/2` parser refinements behind failing fixtures.
