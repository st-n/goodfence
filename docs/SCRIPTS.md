# Shell and PowerShell scripts

goodfence can check `.sh` and `.bash` scripts (`shell`) and `.ps1` and `.psm1` scripts (`powershell`, plus `.psd1` manifests for module edges only). Both analyzers run in both the Python CLI and `goodfence.exe`.

## Turn it on

`shell` and `powershell` are never included in `languages = "auto"`. To enable them, list every language ID you want in `.goodfence/config.toml` and add any script-specific settings:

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

Removing `shell` or `powershell` from `languages`, removing entries from `gate_commands`, adding entries to `allow_suppressions`, changing `source_roots`, or raising or removing function line limits counts as policy loosening and requires a separate policy-only pull request.

## Rules

| Rule ID | Severity | Meaning |
|---|---|---|
| `goodfence-gate-bypass-added` | `HARD FAIL` | A branch newly hides the failure of a recognized test, lint, build or check command |
| `goodfence-script-suppression-widened` | `HARD FAIL` | A branch adds a broad suppression directive (such as a file-wide ShellCheck disable, a range or `all` directive, or an unanchored top-level PowerShell `SuppressMessage` attribute) |
| `goodfence-suppression-grown` | `HARD FAIL` | Total ShellCheck or PSScriptAnalyzer suppressions exceed the recorded baseline |
| `goodfence-function-size-limit` | `HARD FAIL` | A script function exceeds `function_fail_lines` |
| `goodfence-layer-forbidden` | `HARD FAIL` | A `source`/`.`/`Import-Module`/`using module`/`#Requires` edge crosses a `[[layers.forbid]]` rule |
| `goodfence-parse-limit` | `HARD FAIL` | The script could not be scanned completely because of syntax errors, encoding issues or parser limits |
| `goodfence-gate-trap-warn` | `WARN` | A shell `ERR` trap is cleared or set to a no-op where error-exit handling may be affected |
| `goodfence-function-size-warn` | `WARN` | A script function exceeds `function_warn_lines` |

Clones and import cycles also apply to scripts; script cycles warn by default unless `shell` or `powershell` is added to `[cycles] gate`.

## Bypass kinds

goodfence recognizes built-in test, lint and check tools (such as `pytest`, `cargo test`, `go test`, `npm test`, `ruff`, `eslint`, `Invoke-Pester`, `Invoke-ScriptAnalyzer`, and scripts whose names include stems such as `test`, `check`, `gate`, `verify`, `lint` or `ci`), plus any command listed under `gate_commands`.

### Shell (`shell`)

| Kind | Pattern caught |
|---|---|
| `or-noop` | Masking a gate failure with `\|\| true`, `\|\| :`, `\|\| echo ...`, or a block ending in zero status |
| `or-unread` | Capturing a gate failure into a variable that is never checked, or overwriting that variable before reading it |
| `exit-0` | Returning zero exit status immediately after an unchecked gate command (such as `exit 0` or trailing `true`/`:`) |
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
| `allow_suppressions` | list of strings | `[]` | Specific wide suppression lint codes allowed without failing `goodfence-script-suppression-widened` |
| `function_warn_lines` | positive integer | unset | Emit `goodfence-function-size-warn` above this line count |
| `function_fail_lines` | positive integer | unset | Emit `goodfence-function-size-limit` above this line count |

`function_warn_lines` and `function_fail_lines` are off by default and must be configured together with `function_warn_lines <= function_fail_lines`.

## Parse limits

Both lexers are iterative and stop instead of guessing when a script exceeds hard structural bounds:

- Maximum nesting depth: `64` (`shell` and `powershell`). <!-- gf:limit -->
- Maximum nested expansion jobs (heredocs, backticks, static `sh -c`/`eval` bodies): `4,096` (`shell`). <!-- gf:limit -->
- Binary files (NUL bytes or unsupported UTF-16/UTF-32 encodings in shell) and unbalanced quotes or delimiters also emit `goodfence-parse-limit`.

Stopping with `goodfence-parse-limit` keeps a malformed or deeply nested script from silently hiding gate bypasses (an unreadable blob, or one whose bytes no longer match the digest recorded for it, during extra skip collection fails the check closed with exit `2`; it is never skipped). Fix the syntax error, flatten deeply nested constructs, or exclude generated scripts in a separate policy-only pull request.

## What script checks miss

The analyzers read source text statically and do not execute scripts. Known misses include:

- **Unsupported files:** inline `run:` blocks in YAML workflows, Dockerfiles, Makefiles, and extensionless scripts without `.sh`, `.bash`, `.ps1` or `.psm1`.
- **Shell:** dynamic `eval "$cmd"` or commands assembled from variables at run time; running a file as a subprocess (`bash helper.sh`) rather than `source`/`.` (not tracked as a dependency edge); a script with a `#!/bin/bash` shebang invoked explicitly via `sh`; a gate run in the background (`cmd &`, `coproc`) whose exit status is never collected, including when followed by bare `wait`, `exit $?`, or end of file; wrapper chains nested deeper than the static wrapper-depth limit; and conservative function-summary propagation that can occasionally raise a false positive across wrapper helpers.
- **PowerShell:** dynamic parameter splatting (`Invoke-Pester @params`), dynamic evaluation (`Invoke-Expression` / `iex`), indirect command dispatch (`& (Get-Command ...)`), runtime `$PSDefaultParameterValues` overrides, parenthesized parameter-default expressions evaluated at call sites, standalone native exit-code resets such as plain `cmd /c exit 0`, and `catch` blocks that call a non-no-op error cmdlet (such as `Write-Error`) without rethrowing.
- **PowerShell version boundary:** combining `$PSNativeCommandUseErrorActionPreference = $true` with `$ErrorActionPreference = 'Stop'` is treated as terminating on native gate failure (PowerShell 7.3+ semantics); older runtimes do not enforce that variable. Windows PowerShell 5.1 is untested unless explicitly covered by a release run.

## Relation to ShellCheck and PSScriptAnalyzer

goodfence does not run [ShellCheck](https://github.com/koalaman/shellcheck) or [PSScriptAnalyzer](https://github.com/PowerShell/PSScriptAnalyzer) and does not replace their static checks. Keep running them in CI. goodfence watches for branches that add new suppressions of them (`# shellcheck disable=...` or `[SuppressMessage(...)]`) or widen existing ones, and catches branches that hide failing test or lint commands. Top-level `[SuppressMessage]` attributes in PowerShell count as narrow (`pssa`) only when `Scope = 'Function'` and `Target` is strictly anchored as `^name$`.
