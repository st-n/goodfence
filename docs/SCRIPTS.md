# Shell and PowerShell scripts

goodfence can check `.sh` and `.bash` scripts (`shell`) and `.ps1` and `.psm1` scripts (`powershell`, plus `.psd1` manifests for module edges only).

## Turn it on

`shell` and `powershell` are never included in `languages = "auto"` (though CI-gate analysis under `[ci]` is enabled by default under `languages = "auto"`; see [below](#ci-workflows-build-recipes-and-linter-config-slices-ci)). To enable standalone script checks, list every language ID you want in `.goodfence/config.toml` and add any script-specific settings:

```toml
languages = ["python", "rust", "shell", "powershell"]

[shell]
gate_commands = ["make check", "scripts/verify.sh"]
source_roots = ["scripts/lib"]

[powershell]
gate_commands = ["Invoke-MyChecks"]
function_warn_lines = 80
function_fail_lines = 160
```

Removing `shell` or `powershell` from `languages`, removing entries from `gate_commands`, adding entries to `allow_suppressions`, changing `source_roots`, or raising or removing function line limits counts as policy loosening (`goodfence-policy-loosened` in CI) and needs owner approval (`goodfence accept` or a CI approval comment).

## Rules

| Rule ID | Severity | Meaning |
|---|---|---|
| `goodfence-gate-bypass-added` | `HARD FAIL` | A branch newly hides the failure of a recognized test, lint, build or check command (including CI workflow `continue-on-error: true`, `if: false`, `jest --passWithNoTests`, or Makefile `-` prefixes on gate recipes) |
| `goodfence-ci-gate-removed` | `HARD FAIL` | A branch removes a gate step from `.github/workflows/*.{yml,yaml}`, removes or empties a gate script in `package.json`, or deletes a gate target from `Makefile`/`justfile` (owner may approve) |
| `goodfence-ci-required-missing` | `HARD FAIL` / `WARN` | An opt-in `required_commands` entry (under `[ci]` or `[ci.required]`, mutually exclusive; requires `workflows = true`) is not invoked by any active, non-bypassed workflow step (`WARN` if already missing on the target branch) |
| `goodfence-suppression-grown` | `HARD FAIL` | ShellCheck or PSScriptAnalyzer suppressions (including broad directives such as file-wide disables, ranges, `all`, or unanchored top-level `SuppressMessage` attributes) exceed the target branch |
| `goodfence-function-size-limit` | `HARD FAIL` | A script function exceeds `function_fail_lines` |
| `goodfence-layer-forbidden` | `HARD FAIL` | A `source`/`.`/`Import-Module`/`using module`/`#Requires` edge crosses a `[[layers.forbid]]` rule |
| `goodfence-parse-limit` | `HARD FAIL` | The script could not be scanned completely because of syntax errors, encoding issues or parser limits |
| `goodfence-gate-trap-warn` | `WARN` | A shell `ERR` trap is set to a no-op where error-exit handling may be affected |
| `goodfence-function-size-warn` | `WARN` | A script function exceeds `function_warn_lines` |

Clones and import cycles also apply to scripts; script cycles warn by default unless `shell` or `powershell` is added to `[cycles] gate`.

## Bypass kinds

goodfence recognizes built-in test, lint and check tools (such as `pytest`, `cargo test`, `go test`, `npm test`, `node --test`, `mvn package`, `xcodebuild test`, `ruff`, `eslint`, `Invoke-Pester`, `Invoke-ScriptAnalyzer`, and scripts whose names include stems such as `test`, `check`, `gate`, `verify`, `lint` or `ci`), plus any command listed under `gate_commands`. A script of your project counts if `test` or `tests` is a word of its name, such as `yarn test:unit`, `npm run test-ci` or `make race-test`. `mvnw` counts as `mvn`. `mvn package` and `mvn install` do not count with `-DskipTests` or `-Dmaven.test.skip`.

### Shell (`shell`)

| Kind | Pattern caught |
|---|---|
| `or-noop` | Masking a gate failure with `\|\| true`, `\|\| :`, `\|\| echo ...`, or a block ending in zero status |
| `or-unread` | Capturing a gate failure into a variable that is never checked, or overwriting that variable before reading it |
| `exit-0` | Returning zero exit status immediately after an unchecked gate command (such as `exit 0` or trailing `true`/`:`), or always before a gate, which then never runs |
| `fn-noop` | Calling a function of the script that has the name of a gate tool, does nothing and succeeds, such as `pytest() { :; }` |
| `set+e` | Disabling `errexit` (`set +e` / `set +o errexit`) before an unchecked gate |
| `set+pipefail` | Disabling `pipefail` (`set +o pipefail`) before a piped gate command |
| `trap` | Installing an `EXIT`/`ERR` trap that exits zero, or clearing an active `ERR` trap before a gate when `errexit` is off |

### PowerShell (`powershell`)

| Kind | Pattern caught |
|---|---|
| `ea-silent` | Passing `-ErrorAction SilentlyContinue` or `-ErrorAction Ignore` (or numeric equivalents `0`/`4`) to a gate cmdlet |
| `ea-dynamic` | Passing a dynamic or computed `-ErrorAction` expression to a gate cmdlet |
| `eap-silent` | Setting `$ErrorActionPreference` to `SilentlyContinue` or `Ignore` in scope of a gate call |
| `empty-catch` | Wrapping a throwing gate call in `try { ... } catch { ... }` whose `catch` body only performs no-op or logging statements |
| `finally-exit` | Masking a gate outcome with an `exit 0` inside a `finally` block |
| `trap` | Defining a `trap` block that masks a throwing gate failure instead of aborting |
| `or-noop` | Chaining a gate with `\|\|` to a no-op or status-resetting expression |
| `exit-0` | Following an unchecked native gate with `exit 0` |
| `status-reset` | Resetting `$LASTEXITCODE` to `0` after an unchecked native gate |

## Configuration

Both `[shell]` and `[powershell]` accept the same five optional keys:

| Key | Type | Default | Purpose |
|---|---|---|---|
| `gate_commands` | list of strings | `[]` | Extra commands or `tool subcommand` pairs treated as gate commands |
| `source_roots` | list of repo-relative paths | `[]` | Additional search roots for resolving `source`, `.`, or PowerShell module imports |
| `allow_suppressions` | list of strings | `[]` | Specific wide suppression lint codes allowed without failing `goodfence-suppression-grown` |
| `function_warn_lines` | positive integer | unset | Emit `goodfence-function-size-warn` above this line count |
| `function_fail_lines` | positive integer | unset | Emit `goodfence-function-size-limit` above this line count |

`function_warn_lines` and `function_fail_lines` are off by default and must be configured together with `function_warn_lines <= function_fail_lines`.

## Parse limits

Both lexers are iterative and stop instead of guessing when a script exceeds hard structural bounds:

- Maximum nesting depth: `64` (`63` nested in both). <!-- gf:limit -->
- Maximum nested expansion jobs (heredocs, backticks, static `sh -c`/`eval` bodies): `4,096` (`shell`). <!-- gf:limit -->
- Binary files (NUL bytes or unsupported UTF-16/UTF-32 encodings in shell) and unbalanced quotes or delimiters also emit `goodfence-parse-limit`.

Stopping with `goodfence-parse-limit` keeps a malformed or deeply nested script from silently hiding gate bypasses (an unreadable blob, or one whose bytes no longer match the digest recorded for it, during extra skip collection fails the check closed with exit `2`; it is never skipped). Fix the syntax error, flatten deeply nested constructs, or exclude generated scripts with owner approval.

## CI workflows, build recipes, and linter-config slices (`[ci]`)

By default (`[ci]` `workflows = true`, `scripts_json = true`, `makefiles = true`, `config_slices = true`), goodfence also analyzes:

- **GitHub Actions workflows (`.github/workflows/*.{yml,yaml}`):** parses with a strict fail-closed YAML subset parser (resolving block anchors `&` and aliases `*` up to 2 MiB copied and depth 64; rejecting merge keys `<<`, custom tags `!`, duplicate keys, tab indentation, and files `> 2 MiB`), resolves step/job/workflow default shells (`bash`/`sh`/`pwsh`, plus `msys2 {0}` as bash), fails closed on unknown custom shell templates or `${{ ... }}` in command-verb position (`goodfence-parse-limit`; warns while the workflow matches the target branch or if GitHub never loaded the old one) while allowing `${{ matrix.* }}`/`${{ github.* }}` as ordinary arguments, catches newly added `continue-on-error: true`, `if: false`/`if: ${{ false }}`, under `schema = 2` a change of `on:` after which no pull request, push or merge queue for the protected branch starts the gate, deleted gate steps (compared as a multiset across all workflows so harmless file splits pass), and inline shell/PowerShell bypasses with exact workflow line numbers.
- **`package.json` (`scripts` only):** feeds script commands into the shell bypass analyzer (including `jest`/`vitest` `--passWithNoTests`) and flags removed/emptied gate scripts (`test`, `tests`, `lint`, `typecheck`, `check`, `checks`, `ci`, `verify`) while ignoring `dependencies`/`devDependencies`/`version`.
- **`Makefile` and `justfile`:** joins `\` continuations, strips `@`/`-`/`+` prefixes (flagging newly added `-` on gate recipes as `goodfence-gate-bypass-added` while allowing non-gate cleanup like `-rm -f`), and catches deleted gate targets (`test`, `check`, `lint`, `verify`, `ci`).
- **Canonical linter-config slices:** hashes linter sections of `pyproject.toml` (`[tool.ruff|mypy|pyright|pytest|coverage]`), `Cargo.toml` (`[lints]`, `[workspace.lints]`), `tsconfig*.json` (`extends`, `files`, `include`, `exclude`, and `compilerOptions` excluding non-lint layout keys `paths`, `baseUrl`, `rootDir`, `rootDirs`, `outDir`, `outFile`, `declarationDir`, `tsBuildInfoFile`, `incremental`, `composite`, with JSONC comment stripping), `clippy.toml`/`.clippy.toml`, `deny.toml`, and `.eslintrc*`/`eslint.config.*` (empty `*.json` fails; others count if they can beat a target one). Dependency or version bumps produce identical slice hashes (`0` findings); any other change of a linter slice fails with `goodfence-policy-mixed`, alone or beside code, until an owner approves it. Note that `[shell]` and `[powershell]` `gate_commands` also feed `[ci]` workflow/`package.json`/`Makefile` gate matching.
- **Config takeovers:** a tool can read another file instead of the table above. goodfence reads the settings that count for the tool before and after the change, as data. If they are the same, the change passes, however the file was moved, split or formatted. If they differ, it counts like an edit of the table and fails with `goodfence-policy-mixed`, alone or with other files, until an owner approves it. This applies only if the target branch already has the table, so a first linter config passes. The order in each row is the order of the real tool (ruff 0.17.8, pytest 9.2.0, mypy 2.5.0, pyright 1.1.414, coverage 7.18.0, Cargo 1.99.1).

  | Table at the target | Files that can take over |
  |---|---|
  | `[tool.ruff]` | `.ruff.toml`, `ruff.toml`, and the files that `extend` names |
  | `[tool.pytest]` | `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`; only below: `[pytest]` in `tox.ini`, `[tool:pytest]` in `setup.cfg` |
  | `[tool.mypy]` | `mypy.ini`, `.mypy.ini`; only below: `[mypy]` in `setup.cfg` |
  | `[tool.pyright]` | `pyrightconfig.json`, also in a folder above, and the files that `extends` names |
  | `[tool.coverage]` | `.coveragerc`, `.coveragerc.toml`, `[coverage:...]` in `setup.cfg` or `tox.ini`; only in the same folder |
  | `[lints]`, `[workspace.lints]` | `.cargo/config`, `.cargo/config.toml` in any folder of the same workspace or above it, and the files that `include` names |

  A file counts in its folder and in every folder below it that the target branch has. For Cargo only a lower lint level counts: `-A`, `-W`, `--force-warn` or `--cap-lints` in `rustflags` or `rustdocflags`, a `-D`, `-F` or `build.warnings = "deny"` that goes away, `build.warnings = "allow"`, and a new or changed `rustc`, `rustc-wrapper`, `rustc-workspace-wrapper` or `@file`. A change to a stricter level passes.

  A folder that is deleted or renamed together with its own settings is no takeover. A renamed folder is recognised by the names of its files. If its settings changed too, that counts.

  Links are followed, also when no table is there: an edit of the file behind `ruff.toml` counts like an edit of `ruff.toml`. A link that is new or leads somewhere else always counts. goodfence cannot compare a file that is not valid, that lies outside of the repository, or that has a name it does not know, such as the target of a link or the base of a pyright config. There every edit counts, also a harmless one.

  Not covered:
  - a new folder with its own config. A renamed folder in which a file was also added, removed or renamed counts as a new one
  - once `[lints]` has left the `Cargo.toml`, later edits of a Cargo config; the `extends` of a `tsconfig.json` that names a file with another name
  - a move to another format, such as from `pyproject.toml` to `pytest.ini`: it counts as a change even if the settings are equal
  - links to a folder other than `.cargo`
  - in Cargo: `alias.clippy`, `exclude` and `package.workspace` in a manifest, the order of flags for a lint and for its group, and flags that replace each other between `[build]` and `[target]`
  - a config named on the command line or in an environment variable, `.gitignore`, and `conftest.py`
- **Opt-in `required_commands` (`[ci]` or `[ci.required]`):** configure `required_commands` either directly under `[ci]` or under `[ci.required]` (never both; invalid if `workflows = false`). Emits `goodfence-ci-required-missing` if no active, CI-triggered, non-`continue-on-error`, non-`if: false`, non-bypassed workflow step unconditionally invokes each configured command (rejecting dry-run/metadata flags like `--version`, `--help`, `--collect-only`, `--no-run`).

## What script checks miss

The analyzers read source text statically and do not execute scripts. Known misses include:

- **Unsupported files & boundaries:** Dockerfiles, standalone tool configs outside the canonical slice list (`rustfmt.toml`, `biome.json`), extensionless scripts outside `.sh`/`.bash`/`.ps1`/`.psm1`/`Makefile`/`justfile`/`package.json`/`.github/workflows/*.{yml,yaml}`, `Makefile` `SHELL := pwsh.exe` overrides (only `justfile` `set shell` and `#!` shebangs trigger PowerShell scanning), `env FOO=${{ ... }} cmd` prefixes (conservatively flagged as dynamic command verbs), and non-dynamic `uses:` reusable-workflow/action step removals or `continue-on-error`/`if: false` toggles on `uses:`-only steps.
- **Shell:** dynamic `eval "$cmd"` or commands assembled from variables at run time; running a file as a subprocess (`bash helper.sh`) rather than `source`/`.` (not tracked as a dependency edge); a script with a `#!/bin/bash` shebang invoked explicitly via `sh`; a gate run in the background (`cmd &`, `coproc`) whose exit status is never collected, including when followed by bare `wait`, `exit $?`, or end of file; wrapper chains nested deeper than the static wrapper-depth limit; and conservative function-summary propagation that can occasionally raise a false positive across wrapper helpers.
- **PowerShell:** dynamic parameter splatting (`Invoke-Pester @params`), dynamic evaluation (`Invoke-Expression` / `iex`), indirect command dispatch (`& (Get-Command ...)`), runtime `$PSDefaultParameterValues` overrides, parenthesized parameter-default expressions evaluated at call sites, standalone native exit-code resets such as plain `cmd /c exit 0`, and `catch` blocks that call a non-no-op error cmdlet (such as `Write-Error`) without rethrowing.
- **PowerShell version boundary:** combining `$PSNativeCommandUseErrorActionPreference = $true` with `$ErrorActionPreference = 'Stop'` is treated as terminating on native gate failure (PowerShell 7.3+ semantics); older runtimes do not enforce that variable. Windows PowerShell 5.1 is untested unless explicitly covered by a release run.

## Relation to ShellCheck and PSScriptAnalyzer

goodfence does not run [ShellCheck](https://github.com/koalaman/shellcheck) or [PSScriptAnalyzer](https://github.com/PowerShell/PSScriptAnalyzer) and does not replace their static checks. Keep running them in CI. goodfence watches for branches that add new suppressions of them (`# shellcheck disable=...` or `[SuppressMessage(...)]`) or widen existing ones, and catches branches that hide failing test or lint commands. Top-level `[SuppressMessage]` attributes in PowerShell count as narrow (`pssa`) only when `Scope = 'Function'` and `Target` is strictly anchored as `^name$`.
