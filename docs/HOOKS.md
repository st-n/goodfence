# Hooks

Hooks give local feedback before code reaches CI. You can use an agent Stop hook, a Git `pre-push` hook, both, or neither and rely solely on protected CI.

## Agent skill (`goodfence skills install`)

The Python wheel bundles a versioned `SKILL.md`. Install the skill once per machine to teach agents how to run goodfence and preserve `.goodfence/` policy. Installing the wheel alone leaves agent settings unchanged.

Preview the skill links and routing hints across supported hosts: Claude Code (`~/.claude/skills/goodfence`), Codex (`~/.agents/skills/goodfence`, with legacy `~/.codex/skills/goodfence` detection), Antigravity (`~/.gemini/config/skills/goodfence` shared by CLI, App, and IDE, with legacy `~/.gemini/antigravity/skills/goodfence` detection), Gemini CLI (`~/.gemini/skills/goodfence`), and OpenCode (`~/.config/opencode/skills/goodfence` when `~/.config/opencode` exists). On POSIX, `skills install` creates versioned symlinks and updates managed routing snippets (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`). On Windows, native `goodfence.exe` copies `SKILL.md` only (with a version marker) and does not edit managed routing snippets.

```bash gf:run=trial
goodfence skills install --dry-run
```

Preview with `--dry-run`, then run `goodfence skills install` to apply. Existing unrelated skills are preserved.

## Guided setup (`goodfence setup`) and transport check (`goodfence hook test`)

**Added in `v0.17.0`.** `goodfence setup` previews and reversibly applies Goodfence's host integration using the declarative registry in `scripts/hosts.toml` (generated into both Python and native Rust). It defaults to a read-only plan showing detected hosts, enforcement classes, target paths, unified diffs, and a deterministic `plan-sha256`, creating zero files or state directories:

```bash gf:norun=needs-build-tools
# Read-only plan (default; add --json for structured output)
goodfence setup [--host <id>] [--scope user|project] [--shell <shell>]

# Mutating operations (mutually exclusive; add --plan to preview remove/rollback)
goodfence setup --apply    [--host <id>] [--scope user|project] [--accept-plan <sha256>]
goodfence setup --remove   [--host <id>] [--scope user|project] [--accept-plan <sha256>]
goodfence setup --rollback [--host <id>] [--scope user|project] [--accept-plan <sha256>]
```

- **Consent gate:** On an interactive TTY, mutating verbs prompt `[y/N]`. Non-TTY invocations refuse with exit `2` unless `--accept-plan <64-lowercase-hex>` matches the recomputed plan digest (there is no `--yes` flag). `--accept-plan` enforces plan consistency (compare-and-swap), not human identity.
- **Auto-write boundary:** User-scope JSON splicing runs only for verified Tier 1 hosts (`claude-code`, `codex`, `antigravity`). Tier 2 hook configurations remain print-only, and project-scope writes never embed machine-specific absolute interpreter paths (opt-in project rules files only).
- **Private backups and byte preservation:** Strict JSON span splicing preserves all non-Goodfence bytes verbatim and refuses malformed, commented, duplicate-key, oversized (`> 1 MiB`), deep (`> 64`), symlinked, multiply linked, or ambiguous configs. Pre-images and journals live privately under `<state_dir>/host-backups/` (`0600` / Windows `PRIVATE_FILE`), never beside host settings files. `--rollback` restores exact pre-image bytes (or unlinks when originally absent) only when the current file matches `post_sha256`.
- **Transport verification (`goodfence hook test`):** `goodfence hook test --host <id> [--preview] [--shell <shell>]` reads the literal serialized command from the host's config file (or generated preview with `--preview`), validates it against Goodfence's trusted grammar and verified executable identity, exercises clean → planted `pytest.skip` → host-native block (`goodfence-test-skip-added`) → fix → allow inside an isolated temporary Git repository, and prints `<id> transport-tested` (Python) or `goodfence hook test: transport-tested (<id>)` (native binary).

## Opt-in local impact tracking (`goodfence impact`)

`goodfence impact` summarizes policy tightenings from Git history and optional local blocked/fixed counters. Local counters are **off by default**, stay strictly on your machine, and **never upload anything anywhere**. Enabling them requires an interactive terminal so an agent cannot turn them on silently; during setup, agents should ask the user whether to enable them:

```bash gf:norun=maintainer-only
goodfence impact --enable-local
goodfence impact
```

Run `goodfence impact --disable-local` to stop counting while keeping existing totals, or `goodfence impact --reset-local` to clear counts.

## Agent Stop hook

The Stop hook runs `goodfence check` when a coding agent finishes a turn. If `HARD FAIL` findings remain, it asks the agent to fix them before stopping.

`goodfence hook stop-config --host <host>` prints the entry to add; it never edits your agent settings. The full 13-host registry (`scripts/hosts.toml`, `v0.17.0+`) classifies each host as `gate` (can block Stop), `nudge` (follow-up/continue prompt), `advisory` (rules/observer only), or `passthrough` (delegates to provider hooks):

| Tier | `--host` | Class | Wire protocol | Default `setup --apply` (user scope) | Config path (POSIX; Win `%USERPROFILE%`) | Timeout | Skill / rules roots |
|---:|---|---|---|---|---|---|---|
| 1 | `claude-code` | `gate` | `stop_exit2` | JSON splice + skill + snippet | `$CLAUDE_CONFIG_DIR/settings.json` (`~/.claude/settings.json`) | `30 s` | `~/.claude/skills/goodfence`, `~/.claude/CLAUDE.md` |
| 1 | `codex` | `gate` | `stop_exit2` | JSON splice (`commandWindows` on Win) + skill + snippet | `$CODEX_HOME/hooks.json` (`~/.codex/hooks.json`) | `30 s` | `~/.agents/skills/goodfence` (+ legacy `~/.codex/skills/goodfence`), `~/.codex/AGENTS.md` |
| 1 | `antigravity` | `nudge` | `agy_continue` | JSON splice + skill (shared CLI + IDE/App) | `~/.gemini/config/hooks.json` (`goodfence-stop.Stop[]`) | `30 s` | `~/.gemini/config/skills/goodfence` (+ legacy `~/.gemini/antigravity/skills/goodfence`) |
| 2 | `gemini-cli` | `gate` | `after_agent_deny` | User skill + snippet; hook print-only | `~/.gemini/settings.json` (`hooks.AfterAgent[].hooks[]`) | `30000 ms` | `~/.gemini/skills/goodfence`, `~/.gemini/GEMINI.md` |
| 2 | `cursor` | `nudge` | `cursor_followup` | Hook print-only (project rules opt-in) | `~/.cursor/hooks.json` (`version: 1`, `hooks.stop[]`) | `30 s` | `.cursor/rules/goodfence.mdc` (project) |
| 2 | `vscode-copilot` | `gate` | `agent_stop_block` | Hook print-only (project rules opt-in) | `~/.copilot/hooks/goodfence.json` (`version: 1`, `hooks.agentStop[]`) | `30 s` | `.github/copilot-instructions.md` (project) |
| 2 | `windsurf` | `advisory` | `cascade_post` | Hook print-only (project rules opt-in) | `~/.codeium/windsurf/hooks.json` (`post_cascade_response`) | `—` | `.windsurf/rules/goodfence.md` (project) |
| 2 | `t3code` | `passthrough` | `delegate` | Read-only detect (never mutated) | `$T3CODE_HOME` / `~/.t3/userdata/settings.json` | `—` | Inherits Claude Code / Codex |
| 2 | `cline` | `advisory` | `none` | Rules print/project opt-in + `pre-push` | — | `—` | `.clinerules/goodfence.md` (project) |
| 2 | `roo` | `advisory` | `none` | Rules print/project opt-in + `pre-push` | — | `—` | `.roo/rules/goodfence.md` (project) |
| 2 | `opencode` | `advisory` | `none` | User skill if `~/.config/opencode` exists; plugin print-only | `~/.config/opencode/opencode.json` | `—` | `~/.config/opencode/skills/goodfence` |
| 2 | `zed` | `advisory` | `none` | Rules print/project opt-in + `pre-push` | — | `—` | `.rules` (project) |
| 2 | `aider` | `advisory` | `none` | `lint-cmd` print-only + `pre-push` | — | `—` | `CONVENTIONS.md` (project) |

On Windows, native `goodfence.exe` emits `commandWindows` for `codex` and copies `SKILL.md` only (no managed routing snippets), whereas POSIX `setup` and `skills install` manage versioned symlinks and snippets. Run `goodfence doctor` with the Python CLI (or `goodfence doctor --install` on either engine for cwd-independent packaged-resource checks). The `stop-hooks:` row checks the user settings above. Trigger a real Stop event (or run `goodfence hook test --host <id>`) to confirm that the host runs the command.

| Result | What to do |
|---|---|
| `OK` | Every detected host has an enabled handler. Check the configured executable and test the hook. |
| `WARN` with a missing host | Generate that host’s entry below and merge it into the existing settings. |
| `WARN` for symlinked settings | Inspect the linked file yourself. Doctor skips symlinks. |

### Check that the hook really checks

`goodfence doctor` can say `OK   stop-hooks: configured` although nothing is checked. It only finds the entry. It does not see that Codex has not trusted the hook, that hooks are switched off in the agent settings, or that the hook cannot check your repository.

1. Run `goodfence hook test --host <id>`. It shows that the configured program can block, in a temporary repository of its own. With the native binary on macOS, put `TMPDIR="/private$TMPDIR"` in front, or it fails with `open_child_dir: symlink`.
2. Skip a test in your own repository and let the agent end its turn. The agent must be told about `goodfence-test-skip-added`. Then undo the skip.

**Codex runs a new hook only after you trust it.** Start `codex` in a terminal. It shows `Hooks need review`. Look at the hook and trust it. Until then `codex exec` skips the hook and does not say so, while step 1 still passes. Codex asks again when the entry changes.

### Entries and settings files

Doctor reads a bounded amount of each file. These warnings leave its exit code unchanged. A bare `~/.gemini` directory identifies Gemini CLI (`--host gemini-cli`, `AfterAgent`, `30000 ms` timeout, print-only during `setup`); Antigravity CLI, App, and IDE share `~/.gemini/config`.

A valid entry runs `goodfence`, `goodfence-native` or the Python module followed by `hook stop`. Every `--host` must match the settings file. Write `--host claude-code` for Claude Code. An entry with the older name `claude` still runs, but doctor and setup do not count it. Antigravity requires `--host antigravity` for its output format. Disabled entries and commands that only mention goodfence do not count.

Print the hook configuration for Claude Code. The command prints one line with the absolute path to your Python interpreter; below it is formatted for readability with `<python>` in place of that path:

```bash gf:run=trial
goodfence hook stop-config --host claude-code \
  | sed 's|"command": "[^ ]*|"command": "<python>|' \
  | python3 -m json.tool
```

```text gf:out
{
    "hooks": {
        "Stop": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": "<python> -I -m goodfence hook stop --host claude-code",
                        "timeout": 30
                    }
                ]
            }
        ]
    }
}
```

For Codex, pass `--host codex`:

```bash gf:run=trial
goodfence hook stop-config --host codex \
  | sed 's|"command": "[^ ]*|"command": "<python>|' \
  | python3 -m json.tool
```

```text gf:out
{
    "hooks": {
        "Stop": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": "<python> -I -m goodfence hook stop --host codex",
                        "timeout": 30
                    }
                ]
            }
        ]
    }
}
```

For Antigravity (App, IDE, CLI), pass `--host antigravity` and add the `goodfence-stop` entry to `~/.gemini/config/hooks.json`. On Windows, use App 2.33.0, CLI 1.5.8 or later: older versions skip our entry without a word. For the IDE we know no minimum version. We tested the hook with the CLI on Linux, not in the App or IDE, so [try it in your own repository](#check-that-the-hook-really-checks).

```bash gf:run=trial
goodfence hook stop-config --host antigravity \
  | sed 's|"command": "[^ ]*|"command": "<python>|' \
  | python3 -m json.tool
```

```text gf:out
{
    "goodfence-stop": {
        "Stop": [
            {
                "type": "command",
                "command": "<python> -I -m goodfence hook stop --host antigravity",
                "timeout": 30
            }
        ]
    }
}
```

The native binary prints the same entries with its own path in place of `<python> -I -m goodfence`.

The entry holds the full path of the program that printed it. After an [update with uv, pipx or Homebrew](../README.md#update), it starts the new version without a change. If you put the new version in another folder, such as a new `goodfence.exe` download, the entry still starts the old one. Print it again from the new program and replace the old entry. To see which version a hook runs, run the program from the entry with `--version` in place of `hook stop` and everything after it.

Native hooks check only team policy that is on the target branch. For a local trial, use the Python hook. Without a remote, use `main` as the target.

### Stop hook limits and behavior

- **Time budget:** `20 s` default wall-clock budget for discovery, stdin read, checker execution and state update (`timeout: 30` in host config reserves `10 s` for process-group cleanup and halt delivery). <!-- gf:limit -->
- **Loop caps and Termination Backstop `T2`:** blocks at most `3` times on the same findings digest and `6` times in total per turn before issuing a terminal halt requesting owner intervention. Across turns and sessions on the same repository, Termination Backstop `T2` caps fresh correction cycle re-arms at `R_MAX = 32` in sibling `<state_dir>/hook-rearms/<repo_sha256>.json` (closed schema `{"schema":1,"rearms":0..=33}\n`, failing closed on corrupt/exhausted state and resetting only on a validated attached-repo clean verdict). <!-- gf:limit -->
- **Payload and state caps:** `1 MiB` maximum stdin payload and `1 MiB` maximum session state file, stored outside the repository and Git administration directories. <!-- gf:limit -->
- **Claude Code and Codex transport (`--host claude-code`, `--host codex`, `stop_exit2` in the table above):** a correction block writes `{"decision":"block","reason":"<findings>"}` to stdout and exits `0`; a terminal halt writes `{"continue":false,"stopReason":"..."}` and exits `0`, so the host ends the turn and shows the reason. Each record is one line of at most `4096` bytes. <!-- gf:limit --> A block shows at most `17` findings, each of them whole, and as many as fit; a last line counts the others and names `goodfence check`. <!-- gf:limit --> A longer halt reason is cut at a character. The same findings follow on stderr for your own logs. A clean check writes nothing. If the record cannot be written, or on Linux and macOS stdout is the null device, the hook exits `2` with one fixed sentence on stderr, which both hosts take as a block. PowerShell (`--shell pwsh` or `powershell`) turns that `2` into `1`, which the host reports as a hook error. The name `stop_exit2` is older than this form. Up to `0.17.0` a block was exit `2` with the findings on stderr only. Claude Code [takes that for a missing script](https://code.claude.com/docs/en/hooks#exit-code-output) and lets the agent stop when the text contains `no such file` or `can't open`, so a test name or a path could release the agent. Updating Goodfence is enough: the hook entry stays the same.
- **stdout belongs to the hook alone:** a wrapper must not print a banner before the record or merge stderr into stdout (`2>&1`). The host can then no longer read the record and may let the agent stop.
- **Direct form (no `--host`):** `goodfence hook stop` exits `2` on denial or error, with a fixed line on stdout and the reason on stderr. The fixed line keeps Claude Code from taking the reason for a missing script.
- **A hook that does not run cannot refuse:** if the configured program is missing or is killed, the host sees another exit code, reports a hook error at most, and lets the agent stop. Goodfence cannot answer for a program that is not there. Run `goodfence hook test --host <id>` after moving or reinstalling it, and keep protected CI as the authority.
- **Antigravity transport (`--host antigravity`):** Antigravity reads strict JSON on stdout and treats a non-zero exit as "allow", so this transport always exits `0` with exactly one line of at most `4096` bytes. <!-- gf:limit --> A correction block writes `{"decision":"continue","reason":"<findings>"}`. **It fails open on any host-side refusal:** a clean check, an unattached repository, a malformed payload (not strict UTF-8 JSON, a lone surrogate, or a non-boolean `continuationActive`) and a terminal halt (loop cap, checker or authority error) write `{}` and let the agent stop; a refusal logs its cause to stderr, and a closed or broken stderr never costs the record. Zone B CI (`goodfence check --ci`) stays the authority. `continuationActive` is passed on as `stop_hook_active`: `false` on the same `conversationId` is a new turn and re-arms the loop caps, `true` continues the current cycle, and an absent field resets nothing. One deadline covers the stdin read (at most `2 s` of it), discovery, the checker and the state update, so `--timeout` (positive whole seconds; `--deadline-ms` is also accepted by the native binary) is the whole budget. Only a stop with `terminationReason` `NO_TOOL_CALL` (or none) is checked: `USER_CANCELED`, `ERROR` and `MAX_INVOCATIONS` are never blocked. Antigravity runs hooks from the directory of `hooks.json`, so the repository is `--repo` (`--root` is also accepted by the native binary) when given, otherwise the payload's `cwd`, then `workspacePaths[0]` (absolute paths only), then the current directory. `conversationId` keys the loop caps. If the record cannot be written, it exits `2`.
- **Team-mode authority check:** when the repository is attached in team mode, Stop verifies `.goodfence/` file presence, modes and bytes against `HEAD`, the Git index and the protected target before and after running the check.
- **Incompatibility with mandatory JUnit (`junit_enabled = true`):** Stop invokes `goodfence check` without `--junit`, and `pre-push` evaluates immutable Git objects without execution evidence (it intentionally skips JUnit checks). Repositories that enable `[tests.integrity] junit_enabled = true` will see Stop fail closed with `goodfence-test-unexecuted` unless JUnit enforcement is reserved for CI or run directly via `goodfence check --junit PATH`.

### Preserve team policy on checkout

With `core.autocrlf=true`, Git can check out LF policy files as CRLF and still report a clean working tree. Stop compares the actual bytes and can refuse the checkout with `team policy content changed`.

Ask the repository owner to add these lines to the root `.gitattributes` before staging team policy. Keep existing rules for other paths. Commit the attributes before or with the initial policy.

```gitattributes
/.goodfence/config.toml -text
/.goodfence/baseline.toml -text
/.goodfence/variants.toml -text
/.goodfence/waivers.toml -text
```

These rules preserve committed LF or CRLF bytes and leave `scoreboard.toml` alone. Check for conflicting rules later in the file, in `.goodfence/.gitattributes` or in `.git/info/attributes`.

For an existing team, review the attributes change on its own. Leave policy files and history intact. Pulling the rules may leave previously converted files in place. Save local work and verify a fresh clone after merge. From its root, check that `git status --porcelain` prints nothing and `goodfence hook stop` with `{}` on stdin exits `0`. For the native binary, this also needs the setting in the next section.

### Windows line ends and the native binary

The rules above protect only the policy files. In a clone with `core.autocrlf=true`, the native binary also takes the Windows line ends in your other files for changes, although `git status` is clean. `check` and the Stop hook then report old skipped tests as new, and protected or oracle files as changed. `check --ci` and `hook pre-push` read the commits and are not affected.

What works:

- **A new clone with `git clone -c core.autocrlf=input <url>`.** Changing the setting in an existing clone is not enough, because its files keep their line ends.
- **The Python program**, on Windows inside WSL. It accepts both line ends.

### When you delete tests on purpose

`.goodfence/baseline.toml` holds a floor for each test package: the smallest number of tests (`active_tests`) and assertions (`assert_calls`) that may remain. Below it, `goodfence-test-surface-dropped` stops you. This also happens with an honest change, for example if you delete a function with its test or merge several tests into one table.

- **Owner:** Open a pull request that changes only `.goodfence/`. Under `[tests."<package>"]`, lower each number that a finding names to its `actual` value. The text output of the native binary leaves this value out: use `check --format json`, or read it in the Stop message, where `>= 4 -> 3` means `3`. `check` passes and prints `[OWNER REVIEW REQUIRED]`. Merge it first, then merge the target into the branch that deletes the tests.
- **Agent:** Do not edit `.goodfence/`. Put the tests back, or show the owner the finding and what you want to delete, and leave the decision to them.

The floor does not rise with new tests. Until it does, goodfence does not report a deletion that stays at or above it. When the new tests are on the target branch, the owner runs `goodfence accept` in the Python CLI and merges the changed `baseline.toml` in a pull request of its own.

### When repository policy is out of sync

Policy can fall out of sync even on a turn with no edits. For Claude Code and Codex, the JSON `stopReason` on stdout starts with `Owner required: goodfence-policy-mixed:`. Every form also reports `goodfence stop hook: goodfence-policy-mixed:` on stderr. Direct Stop adds its fixed line on stdout, and Antigravity gets `{}`.

Stop names the repository and the commits whose `.goodfence/` files differ. Check the target before pulling or rebasing. If the message shows `origin/HEAD ->` an old branch, confirm the remote default branch with the owner. The owner can run `git remote set-head origin -a` to refresh the local pointer after fetching the new branch.

Python `goodfence doctor` warns when `origin/HEAD` points to a missing branch or resolves to a different commit from the configured target. It also warns when the target explicitly names a different `origin` branch, even if both currently point to the same commit. A different target may be intentional. Doctor leaves Git refs unchanged.

### Husky and other local `core.hooksPath` settings

Husky sets `core.hooksPath` in the Git settings of your clone. goodfence does not support such a local setting, in either program:

- `check`, `attach` and `hook pre-push` exit `2`. For `check`, Python says `unsupported local Git config core.hookspath`, the native binary `unsupported Git administration or configuration`. `hook pre-push` uses other words.
- The Stop hook stops the agent with `Owner required`. The hook entry belongs to your user account, so this also happens in repositories that do not use goodfence.

What works:

- **In CI**, run `goodfence check --ci` before the step that installs the packages, such as `npm install`. Husky changes the setting only then.
- **On your machine**, a second clone in which the packages are not installed.
- `core.hooksPath` in your **global** Git settings. `attach --pre-push` then leaves your hooks alone and installs nothing.

Keep the setting in your working clone, because the hooks of your project depend on it. If you work mostly in such clones, [remove the Stop hook](#remove-goodfence) and use the check in CI.

### Read the answer in your own script

Skip this if only your agent starts the hook. **Changed in `v0.18.0`:** with `--host claude-code` or `--host codex`, a block has exit code `0`. A script that looks only for exit code `2` lets every block through.

The agent may stop only if the exit code is `0` **and** standard output is empty. Treat everything else as a refusal. This rule also fits older versions. In this example, `payload.json` holds the input that the host sends to the hook:

```text
if answer="$(goodfence hook stop --host claude-code < payload.json)" && [ -z "$answer" ]; then
  echo "The agent may stop"
else
  echo "Refused: $answer"
fi
```

A repository without goodfence policy gives the same empty answer, because nothing is checked there.

## Git `pre-push` hook

Install the managed `pre-push` hook with:

```bash gf:run=trial
goodfence attach . --target origin/main --pre-push
```

This works in a clone without a policy and in a clone with a committed team policy. If the clone has only the local policy of an earlier trial, `attach` stops because the baseline already exists. Use a fresh clone then.

Unlike a working-tree check, `goodfence hook pre-push` reads Git's pre-push protocol on stdin and evaluates **the immutable commits being pushed**, not uncommitted files on disk. An uncommitted local edit cannot hide a violation already present in a pushed commit.

To test the current `HEAD` commit manually against the target branch without pushing:

```bash gf:run=trial
goodfence hook pre-push --head
```

### How `pre-push` handles push cases

| Case | Behavior |
|---|---|
| Unattached repository with no committed policy | Skipped (`exit 0`) |
| Ref deletion | Skipped (`exit 0`), except deleting the policy target branch on the target remote (`exit 2`) |
| `refs/notes/*` updates | Validated for syntax and skipped (`exit 0`) |
| Non-commit tag (tree or blob tag) | Skipped with a notice on stderr (`exit 0`) |
| Shallow clone | Refused (`exit 2`); fetch full history |
| Force-push to the target branch | Compares the new tip against the old remote commit (or local tracking ref) |
| First push of the target branch | Evaluates the pushed commit against a policy-only base (all code counts as new) |
| Orphan branch (no common ancestor with target) | Refused (`exit 2`) unless the exact ref is listed in `[hooks] allow_orphan_refs` |
| Conflicting topic branch | Evaluates unresolved paths under target-tip policy using the topic's changes; CI remains authoritative |
| Multiple refs pushed together | Exit `2` outranks `1`, and `1` outranks `0` |

### `pre-push` limits

- Wall-clock deadline: `120 s`. <!-- gf:limit -->
- Input size: `16 MiB` total stdin, `8,192` bytes per line, `65,536` pending refs. <!-- gf:limit -->

To allow a specific orphan ref (such as a documentation branch), declare it in a policy-only pull request:

```toml
[hooks]
allow_orphan_refs = ["refs/heads/gh-pages"]
```

## Python and `goodfence.exe` differences

| Behavior | Python CLI (`goodfence`) | Windows binary (`goodfence.exe`) |
|---|---|---|
| Available commands | All commands | `check`, `facts --jsonl`, `rekey --preview`, `lease-check`, `hook` (incl. `test`), `setup`, `doctor --install`, `upgrade`, local `impact` admin flags (`--enable-local`, `--disable-local`, `--reset-local`), and Windows `skills install` (`SKILL.md` only) |
| Both branches changed one file | Uses `git merge-tree` | Uses built-in Myers three-way merge; exits `2` on conflicting or complex merges it declines, and may occasionally accept a repetitive merge differently from Git (Python-engine CI is authoritative) |
| Invalid lease file | Exits `1` | Exits `2` |
| `[layers.cpp]`, `hlsl`, `gdshader`, `mode = "local"`, `--format sarif` | Supported | Exits `2` |
| Renaming or moving a file that is in the baseline | Passes | `check`, `check --ci`, Stop and `hook pre-push` fail with `goodfence-policy-mixed` (`policy-diff`). Do not change the policy for this. Run the Python check, for example in CI. If it passes, merge the rename; after that, the native binary passes too |
| The target has commits that your branch does not have | Checks | `check` exits `2` and Stop stops the agent: `target must be an ancestor of HEAD`. Rebase on the target or merge it into your branch. `check --ci` and `hook pre-push` work without that |
| Git LFS (`filter=lfs`), `ident` or `working-tree-encoding` in `.gitattributes`, for example for images | Works. If a filter or an encoding applies to source files, `check` and `hook pre-push` exit `2` and Stop stops the agent | `check` exits `2` and Stop stops the agent: `unsupported Git administration or configuration`. `check --ci` and `hook pre-push` work, but not if a filter or an encoding applies to source files. For other files, use the Python hook |
| JSON flag on `lease-check` | `--json` | `--format json` |
| Repository & timeout flags on `hook stop` | `--repo`, `--timeout` (seconds) | `--repo` or `--root`, `--timeout` (positive whole seconds) or `--deadline-ms` (ms) (`v0.16.0+`) |
| JUnit execution evidence on `check` | `--junit PATH` | `--junit PATH` (`v0.16.0+`) |
| Host setup, transport test & install check | `setup`, `hook test`, `doctor --install` | `setup`, `hook test`, `doctor --install` (`v0.17.0+`) |
| Manual pre-push check | `hook pre-push --head` | `hook pre-push --head` |

## Windows setup

Start with the [Windows download and verification steps](../README.md#windows). Create the team policy once with the Python CLI. Native `init` and `attach` are unavailable in this release. See the [comparison above](#python-and-goodfenceexe-differences) for the supported commands. Other commands print `goodfence-unsupported-native:` and exit `2`.

**Released v0.18.0.** Use a private local directory; safe Unicode paths are supported. With `--shell`, choose the shell the host uses to start the hook. For example, `goodfence.exe hook stop-config --host codex --shell pwsh` prints the PowerShell 7 configuration. If a path is rejected, move the verified files to a suitable directory, confirm the executable path, and regenerate the entry. Test a Stop event before relying on it.

| Host launcher | Value for `--shell` |
|---|---|
| PowerShell 7 | `pwsh` |
| Windows PowerShell | `powershell` |
| Git Bash | `git-bash` |
| `cmd /d /s /c "<cmd>"` | `cmd` (default) |

If the host uses `cmd /c` without `/s` and the installation path contains `&`, `(`, `)` or `@`, configure the host to use PowerShell 7 or Git Bash and generate the matching entry.

**Antigravity** always uses `cmd`. Run `goodfence.exe setup --apply --host antigravity` without `--shell`, then quit Antigravity and start it again. An entry for another shell lets the agent stop unchecked. Keep `goodfence.exe` in a permanent folder without `&` in its path. If goodfence cannot check, Antigravity may show nothing. An `OK` from `goodfence.exe check` does not prove that the hook checks: [try it in your own repository](#check-that-the-hook-really-checks).

## Remove goodfence

There is no single command for this. Do the parts that you need.

### Your agents

Run `goodfence setup --remove`. It asks `[y/N]`; without a terminal, pass `--accept-plan <sha256>` with the digest from `goodfence setup --remove --plan`. It removes the Stop hooks, the skill links and the goodfence text in `CLAUDE.md`, `AGENTS.md` and `GEMINI.md` for all your repositories. Your other settings stay. Use `--remove`, not `--rollback`: after an update, a rollback can leave the hook in place. If you added an entry by hand for another host, delete it from that host's settings file.

Left behind: an empty `Stop` list in the settings files, `~/.config/goodfence/` and the state folder (`~/.local/state/goodfence/` on Linux) with backups of your settings.

### A local trial

In the clone, delete the policy, the marker and, if you installed it, the `pre-push` hook. Look into the hook first: delete it only if it starts `goodfence`.

```text
rm -r .goodfence
rm .git/goodfence-attached.json
rm .git/hooks/pre-push
```

If you delete only `.goodfence/`, the Stop hook keeps stopping the agent. Left behind: `.git/goodfence-policy-pin.json` and the line `/.goodfence/` in `.git/info/exclude`. They have no effect on the hooks.

### A team

1. Take the goodfence step out of CI. The check fails on the change that deletes the policy, and on every change after it.
2. Delete `.git/hooks/pre-push` in the clone in which you prepare the change, if it starts `goodfence`. It refuses this push.
3. Delete `.goodfence/` in a pull request. The owner of the policy reviews and merges it.
4. In every clone that was attached, pull, then delete `.git/goodfence-attached.json` and the `pre-push` hook if it starts `goodfence`. Until then the Stop hook stops the agent there. With only the marker deleted, the `pre-push` hook refuses new branches.
5. Rebase older branches that still contain `.goodfence/`, or merge the target into them. Until then the Stop hook stops the agent on them.

A new clone needs none of this.

### One clone of a team

A single clone cannot leave while `.goodfence/` is in its branch. Without the marker, the Stop hook still checks. You can remove your own hooks: the Stop hook as above, for all repositories, and the `pre-push` hook of this clone. The check in CI stays.

### The program

Uninstall it last, for example with `uv tool uninstall goodfence`. If the hook entry is still there, the agent starts a program that is gone, and nothing is checked.

## Security limits

Local hooks run under your workstation user account. Anyone or any process with the same user privileges can bypass Git hooks (`git push --no-verify`), edit hook settings, or alter local state files. Hooks provide fast local guardrails; protected CI running `goodfence check --ci --target <ref>` on the hosting service is the enforcement boundary. See the [threat model](THREAT_MODEL.md#3-goodfence-hook-stop).
