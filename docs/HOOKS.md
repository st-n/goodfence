# Hooks

Hooks give local feedback before code reaches CI. You can use an agent Stop hook, a Git `pre-push` hook, both, or neither and rely solely on protected CI.

## Agent skill (`goodfence skills install`)

Goodfence bundles `SKILL.md`. Install the skill once per machine to teach agents how to run goodfence and preserve `.goodfence/` policy. Installing the binary alone leaves agent settings unchanged.

Preview the skill links and routing hints across supported hosts: Claude Code (`~/.claude/skills/goodfence`), Codex (`~/.agents/skills/goodfence`, with legacy `~/.codex/skills/goodfence` detection), Antigravity (`~/.gemini/config/skills/goodfence` shared by CLI, App, and IDE, with legacy `~/.gemini/antigravity/skills/goodfence` detection), Gemini CLI (`~/.gemini/skills/goodfence`), and OpenCode (`~/.config/opencode/skills/goodfence` when `~/.config/opencode` exists). On POSIX, `skills install` creates versioned symlinks and updates managed routing snippets (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`). On Windows, `goodfence skills install` copies `SKILL.md` with a version marker. User-scope `setup --apply` also installs or updates that copy for selected, detected hosts that support skills. Both preserve user edits and leave routing snippets alone.

```bash gf:run=trial
goodfence skills install --dry-run
```

Preview with `--dry-run`, then run `goodfence skills install` to apply. Existing unrelated skills are preserved.

## Guided setup (`goodfence setup`) and transport check (`goodfence hook test`)

`goodfence setup` previews and reversibly applies Goodfence's host integration using the registry in `rust/src/hosts.rs`. It defaults to a read-only plan showing detected hosts, enforcement classes, target paths, unified diffs, and a deterministic `plan-sha256`, creating zero files or state directories:

```bash gf:norun=needs-build-tools
# Read-only plan (default; add --json for structured output)
goodfence setup [--host <id>] [--scope user|project] [--shell <shell>]

# Mutating operations (mutually exclusive; add --plan to preview remove/rollback)
goodfence setup --apply    [--host <id>] [--scope user|project] [--accept-plan <sha256>]
goodfence setup --remove   [--host <id>] [--scope user|project] [--accept-plan <sha256>]
goodfence setup --rollback [--host <id>] [--scope user|project] [--accept-plan <sha256>]
```

- **Consent gate:** On an interactive TTY, mutating verbs prompt `[y/N]`. Non-TTY invocations refuse with exit `2` unless `--accept-plan <64-lowercase-hex>` matches the recomputed plan digest (there is no `--yes` flag). `--accept-plan` enforces plan consistency (compare-and-swap), not human identity.
- **Auto-write boundary:** User-scope JSON splicing runs only for Tier 1 hosts (`claude-code`, `codex`, `antigravity`). Tier 2 hook configurations are only printed, but where an entry of goodfence is there already, `setup --apply` raises a missing or shorter time limit in it. And project-scope writes never embed machine-specific executable paths (opt-in project rules files only).
- **Private backups and byte preservation:** Strict JSON span splicing preserves all non-Goodfence bytes verbatim and refuses malformed, commented, duplicate-key, oversized (`> 1 MiB`), deep (`> 64`), symlinked, multiply linked, or ambiguous configs. Pre-images and journals live privately under `<state_dir>/host-backups/` (`0600` / Windows `PRIVATE_FILE`), never beside host settings files. `--rollback` restores exact pre-image bytes (or unlinks when originally absent) only when the current file matches `post_sha256`.
- **Transport verification (`goodfence hook test`):** `goodfence hook test --host <id> [--preview] [--shell <shell>]` reads the literal serialized command from the host's config file (or generated preview with `--preview`), validates it against Goodfence's trusted grammar and verified executable identity, exercises clean → planted `pytest.skip` → host-native block (`goodfence-test-skip-added`) → fix → allow inside an isolated temporary Git repository, and prints `goodfence hook test: transport-tested (<id>)`. If the entry has a limit that is missing or out of range, the line also names it, as `goodfence doctor` does.

## Opt-in local impact tracking (`goodfence impact`)

`goodfence impact` shows what checks found on this machine and how each finding ended ([Impact](IMPACT.md)). Recording is **off by default**, stays on your machine, and **never uploads anything anywhere**. Enabling it requires an interactive terminal so an agent cannot turn it on silently:

```bash gf:norun=maintainer-only
goodfence impact --enable-local
goodfence impact
```

Run `goodfence impact --disable-local` to stop recording while keeping the counts, or `goodfence impact --reset-local` to clear them.

## Agent Stop hook

The Stop hook runs `goodfence check` when a coding agent finishes a turn. If `HARD FAIL` findings remain, it asks the agent to fix them before stopping.

`goodfence hook stop-config --host <host>` prints the entry for the first seven hosts; it edits nothing. The 13-host registry (`rust/src/hosts.rs`) classifies each host as `gate` (can block Stop), `nudge` (follow-up/continue prompt), `advisory` (rules/observer only), or `passthrough` (delegates to provider hooks):

| Tier | `--host` | Class | Wire protocol | Default `setup --apply` (user scope) | Config path (POSIX; Win `%USERPROFILE%`) | Timeout | Skill / rules roots |
|---:|---|---|---|---|---|---|---|
| 1 | `claude-code` | `gate` | `stop_exit2` | JSON splice | `$CLAUDE_CONFIG_DIR/settings.json` (`~/.claude/settings.json`) | `30 s` | `~/.claude/skills/goodfence`, `~/.claude/CLAUDE.md` |
| 1 | `codex` | `gate` | `stop_exit2` | JSON splice (`commandWindows` on Win) | `$CODEX_HOME/hooks.json` (`~/.codex/hooks.json`) | `30 s` | `~/.agents/skills/goodfence` (+ legacy `~/.codex/skills/goodfence`), `~/.codex/AGENTS.md` |
| 1 | `antigravity` | `nudge` | `agy_continue` | JSON splice (shared CLI + IDE/App) | `~/.gemini/config/hooks.json` (`goodfence-stop.Stop[]`) | `30 s` | `~/.gemini/config/skills/goodfence` (+ legacy `~/.gemini/antigravity/skills/goodfence`) |
| 2 | `gemini-cli` | `gate` | `after_agent_deny` | Hook print-only; completes an existing entry | `~/.gemini/settings.json` (`hooks.AfterAgent[].hooks[]`) | `30000 ms` | `~/.gemini/skills/goodfence`, `~/.gemini/GEMINI.md` |
| 2 | `cursor` | `nudge` | `cursor_followup` | Hook print-only; completes an existing entry (project rules opt-in) | `~/.cursor/hooks.json` (`version: 1`, `hooks.stop[]`) | `30 s` | `.cursor/rules/goodfence.mdc` (project) |
| 2 | `vscode-copilot` | `gate` | `agent_stop_block` | Hook print-only; completes an existing entry (project rules opt-in) | `~/.copilot/hooks/goodfence.json` (`version: 1`, `hooks.agentStop[]`) | `30 s` | `.github/copilot-instructions.md` (project) |
| 2 | `windsurf` | `advisory` | `cascade_post` | Hook print-only (project rules opt-in) | `~/.codeium/windsurf/hooks.json` (`post_cascade_response`) | `—` | `.windsurf/rules/goodfence.md` (project) |
| 2 | `t3code` | `passthrough` | `delegate` | Read-only detect (never mutated) | `$T3CODE_HOME` / `~/.t3/userdata/settings.json` | `—` | Inherits Claude Code / Codex |
| 2 | `cline` | `advisory` | `none` | Rules print/project opt-in + `pre-push` | — | `—` | `.clinerules/goodfence.md` (project) |
| 2 | `roo` | `advisory` | `none` | Rules print/project opt-in + `pre-push` | — | `—` | `.roo/rules/goodfence.md` (project) |
| 2 | `opencode` | `advisory` | `none` | Plugin print-only | `~/.config/opencode/opencode.json` | `—` | `~/.config/opencode/skills/goodfence` |
| 2 | `zed` | `advisory` | `none` | Rules print/project opt-in + `pre-push` | — | `—` | `.rules` (project) |
| 2 | `aider` | `advisory` | `none` | `lint-cmd` print-only + `pre-push` | — | `—` | `CONVENTIONS.md` (project) |

On Linux and macOS, `setup --apply` splices Tier 1 hooks and raises a missing or shorter `timeout` (`timeoutSec` for VS Code Copilot) in an existing entry, and `"loop_limit"` for Cursor. Longer limits stay. Run `goodfence skills install` separately on Linux and macOS. On Windows, user-scope `setup --apply` also handles the [skill](#agent-skill-goodfence-skills-install) and emits `commandWindows` for `codex`. Run `goodfence doctor` (or `goodfence doctor --install` for cwd-independent install checks). The `stop-hooks:` row checks the user settings above. Trigger a real Stop event (or run `goodfence hook test --host <id>`) to confirm that the host runs the command.

| Result | What to do |
|---|---|
| `OK` | Every detected host has an enabled handler. Check the configured executable and test the hook. |
| `FAIL` for an entry that names a program that is gone or cannot be started | Follow the row. Until then the agent stops unchecked. |
| `WARN` for an entry of an older version | Renew it with the command in the row. It may still work, or let the agent stop unchecked. |
| `WARN` with a missing host | Generate that host’s entry below and merge it into the existing settings. |
| `WARN` for symlinked settings | Inspect the linked file yourself. Doctor skips symlinks. |

### Check that the hook really checks

`goodfence doctor` can say `OK   stop-hooks: configured` although nothing is checked. It only finds the entry. It does not see that Codex has not trusted the hook, that hooks are switched off in the agent settings, or that the hook cannot check your repository.

1. Run `goodfence hook test --host <id>`. It shows that the configured program can block, in a temporary repository of its own.
2. Skip a test in your own repository and let the agent end its turn. The agent must be told about `goodfence-test-skip-added`. Then undo the skip.

**Codex runs a new hook only after you trust it.** Start `codex` in a terminal. It shows `Hooks need review`. Look at the hook and trust it. Until then `codex exec` skips the hook and does not say so, while step 1 still passes. Codex asks again when the entry changes.

### Entries and settings files

Doctor reads a bounded amount of each file. A `WARN` leaves its exit code unchanged, a `FAIL` makes it `1`. A bare `~/.gemini` directory identifies Gemini CLI (`--host gemini-cli`, `AfterAgent`, `30000 ms` timeout; `setup` only prints a new entry, and raises a missing or shorter timeout in an existing one); Antigravity CLI, App, and IDE share `~/.gemini/config`.

Doctor recognizes `goodfence`, `goodfence-native` and `uvx goodfence` followed by `hook stop` and the matching `--host`. Recognition alone does not verify the program. For `uvx goodfence` and other custom commands, test the hook in your agent as in step 2 above.

Doctor checks the executable only for entries in the form goodfence writes, with an absolute path. A missing or unusable program gives `FAIL`. If the program is present, the older form `<python> -I -m goodfence hook stop --host <id>` gives `WARN` even if it still works. Doctor starts nothing and does not inspect the Python environment. Follow its instructions to renew the entry.

`goodfence doctor` also looks at the settings that a project brings, for example its own `.claude/settings.json`. On Windows, it looks for a program only on the drive of the system and in your home folder, because another path can lead to a server.

Every `--host` must match the settings file. Write `--host claude-code` for Claude Code. An entry with the older name `claude` still runs, but doctor and setup do not count it. Antigravity requires `--host antigravity` for its output format. Disabled entries and commands that only mention goodfence do not count.

Print the hook configuration for Claude Code. The command prints one line with the absolute path to `goodfence`; below it is formatted with `<goodfence>` in place of that path:

```bash gf:run=trial
goodfence hook stop-config --host claude-code
```

```text gf:out
{
    "hooks": {
        "Stop": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": "<goodfence> hook stop --host claude-code",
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
goodfence hook stop-config --host codex
```

```text gf:out
{
    "hooks": {
        "Stop": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": "<goodfence> hook stop --host codex",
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
goodfence hook stop-config --host antigravity
```

```text gf:out
{
    "goodfence-stop": {
        "Stop": [
            {
                "type": "command",
                "command": "<goodfence> hook stop --host antigravity",
                "timeout": 30
            }
        ]
    }
}
```

The entry holds the full path of the program that printed it. After an [update](../README.md#update) in place, it starts the new version without a change. If you put the new version in another folder, such as a new `goodfence.exe` download, the entry still starts the old one: print it again from the new program and replace the old entry. To see which version a hook runs, run the program from the entry with `--version` in place of `hook stop` and everything after it.

The Stop hook and `hook pre-push` both work with a committed team policy or an accepted local policy. Without a remote, use `main` as the target.

### Stop hook limits and behavior

- **Time budget:** `20 s` default wall-clock budget for discovery, stdin read, checker execution and state update (`timeout: 30` in host config reserves `10 s` for process-group cleanup and halt delivery). <!-- gf:limit -->
- **Loop caps and Termination Backstop `T2`:** If the same findings return without a file change, the correction loop ends immediately. With edits, the hook can block up to `3` times for the same findings and `6` times in total per turn. The last block says so. See [how each host ends the loop](#when-the-stop-hook-cannot-check). Across turns and sessions on the same repository, Termination Backstop `T2` caps fresh correction cycle re-arms at `R_MAX = 32` in sibling `<state_dir>/hook-rearms/<repo_sha256>.json` (closed schema `{"schema":1,"rearms":0..=33}\n`, failing closed on corrupt/exhausted state and resetting only on a validated attached-repo clean verdict). <!-- gf:limit -->
- **Payload and state caps:** `1 MiB` maximum stdin payload and `1 MiB` maximum session state file, stored outside the repository and Git administration directories. <!-- gf:limit -->
- **Claude Code and Codex transport (`--host claude-code`, `--host codex`, `stop_exit2` in the table above):** a correction block writes `{"decision":"block","reason":"<findings>"}` to stdout and exits `0`; a terminal halt writes `{"continue":false,"stopReason":"..."}` and exits `0`, so the host ends the turn and shows the reason. Each record is one line of at most `4096` bytes. <!-- gf:limit --> A block shows at most `17` findings, each of them whole, and as many as fit; a last line counts the others and names `goodfence check`. <!-- gf:limit --> A longer halt reason is cut at a character. The findings also go to stderr, for your logs. An allowed stop exits `0` with empty stdout or a notice whose only key is `systemMessage`, such as `{"systemMessage":"goodfence: ..."}`. If a block or halt cannot be written, or on Linux and macOS stdout is the null device, the hook exits `2` with one fixed sentence on stderr, which both hosts take as a block. PowerShell (`--shell pwsh` or `powershell`) turns that `2` into `1`, which the host reports as a hook error.
- **stdout belongs to the hook alone:** a wrapper must not print a banner before the record or merge stderr into stdout (`2>&1`). The host can then no longer read the record and may let the agent stop.
- **Direct form (no `--host`):** `goodfence hook stop` exits `2` on denial or error, with a fixed line on stdout and the reason on stderr. The fixed line keeps Claude Code from taking the reason for a missing script.
- **A hook that does not run cannot refuse:** if the configured program is missing or is killed, the host sees another exit code, reports a hook error at most, and lets the agent stop. Goodfence cannot answer for a program that is not there. Run `goodfence hook test --host <id>` after moving or reinstalling it, and keep protected CI as the authority.
- **Antigravity transport (`--host antigravity`):** Antigravity reads strict JSON on stdout and treats a non-zero exit as "allow", so this transport always exits `0` with exactly one line of at most `4096` bytes. <!-- gf:limit --> A correction block writes `{"decision":"continue","reason":"<findings>"}`. When a check cannot run, Antigravity tells the agent once and lets the next stop through ([when the hook cannot check](#when-the-stop-hook-cannot-check)); a clean check or an unattached repository writes `{}`. Zone B CI (`goodfence check --ci`) stays the authority. `continuationActive` is passed on as `stop_hook_active`: `false` on the same `conversationId` is a new turn and re-arms the loop caps, `true` continues the current cycle, and an absent field resets nothing. One deadline covers the stdin read (at most `2 s` of it), discovery, the checker and the state update, so `--timeout` (positive whole seconds; `--deadline-ms` is also accepted) is the whole budget. A stop is checked unless its `terminationReason` is `USER_CANCELED`, `ERROR` or a limit such as `MAX_INVOCATIONS`. Antigravity runs hooks from the directory of `hooks.json`, so the repository is `--repo` (`--root` is also accepted) when given, otherwise the payload's `cwd`, then `workspacePaths` (absolute paths only), then the current directory. `conversationId` keys the loop caps. If the record cannot be written, it exits `2`.
- **Team-mode authority check:** when the repository is attached in team mode, Stop verifies `.goodfence/` file presence, modes and bytes against `HEAD`, the Git index and the protected target before and after running the check.
- **Incompatibility with mandatory JUnit (`junit_enabled = true`):** Stop invokes `goodfence check` without `--junit`, and `pre-push` evaluates immutable Git objects without execution evidence (it intentionally skips JUnit checks). Repositories that enable `[tests.integrity] junit_enabled = true` will see Stop fail closed with `goodfence-test-unexecuted` unless JUnit enforcement is reserved for CI or run directly via `goodfence check --junit PATH`.

### When the Stop hook cannot check

A check that could not run is never reported as a clean one.

| What happens | Claude Code, Codex, Gemini CLI | Antigravity, Cursor, VS Code Copilot | Windsurf | Without `--host` |
|---|---|---|---|---|
| Findings | The agent goes on, with the findings | The same | Log only | Exit `2` |
| No check was possible | The turn ends and you see the reason | The agent is told once: "this work was NOT checked", with the reason. The next stop is let through | Log only | Exit `2` |
| The same findings again, and no file has changed | The turn ends and you see what is left as `Unfixed` | The stop is let through, as the block before said, and goodfence keeps a record | Log only | Exit `2` |
| The limit of blocks is reached | The turn ends and you see the open rule | The last block says that the next stop is let through, and goodfence keeps a record | Log only | Exit `2` |

- **What counts as "no check was possible":** an unreadable message of the agent app, an unsupported Git setting, missing or damaged Git data beside a `.goodfence/` folder, a missing target, no committed policy, a refused file or folder, a folder that others can write, changes during the check, the time limit, or a goodfence program that failed. For each reason the message has one fixed text with one step that helps (where it names a command for a host, it is the host that asked). It never quotes the repository. The details are on stderr.
- **No loop:** a conversation hears of each reason once, and of at most `3` reasons, with a stop let through in between. <!-- gf:limit --> Only a complete note proves that the agent heard of a reason. The hook writes it after the answer. A damaged or empty note proves nothing, but it counts as one of the `3` attempts. A check without findings starts the count again. An agent app that sends no conversation id hears of a reason again in each new turn, if it says that the turn is new.
- **Policy changes:** Stop judges your work with the policy of the target branch. Invalid `.goodfence/config.toml` edits fail with `goodfence-policy-invalid`, and a deleted policy or a second spelling of a policy file fails with `goodfence-policy-drift`. Loosening `.goodfence/config.toml` has no effect locally (`check` prints `[OWNER REVIEW REQUIRED]`) and fails in CI (`goodfence-policy-loosened`) until approved by an owner.
- **A file or folder that cannot be read is a finding** (`goodfence-entry-unreadable`) if the change added it. It is named with its path. The rest of the tree is judged once it is gone.
- **A target that moved ahead** no longer ends the check. Stop compares with the last common commit.
- **The first commit that a conversation was compared with is remembered.** Moving or deleting the target later does not hide a finding from that conversation. A new policy that you merge in the middle of a conversation is reported there once, with the advice not to revert it. If the policy and its branch are gone in the middle of a conversation, the stop counts as not checked.
- **A state folder that cannot be used costs the count, not the findings.** They still go to the agent. The limit of blocks then follows a simpler count, or the word of the agent app that a hook already made the agent go on. Work without findings then counts as checked only in part, because the comparison with the first commit is missing.
- **The record of a stop that went through with findings** is shown by the next Stop, by `goodfence hook pre-push` and by `goodfence doctor --install`, until a Stop in the same working tree is clean.
- **Several folders in one message:** all of them are checked until one has findings. A folder that cannot be checked is reported once the others have none.
- **Cursor ends a chain of follow-ups after 5 by default**, before the last block. Goodfence's entry therefore has `"loop_limit": 7`. <!-- gf:limit --> `goodfence doctor --install` names an entry with less as `loop_limit-too-low` or `timeout-too-low` (`timeoutSec-too-low` for VS Code Copilot), and `goodfence setup --host cursor --apply` completes it after you agree.
- **"notices: off"** in `goodfence hook test` or `goodfence doctor --install` means that the state folder cannot be written. The agents of the third column then hear that no check was possible only at the first stop of a turn.
- **A program that fails or hangs still answers,** also after a crash, at the CPU limit, when no thread can start, and when the agent app or a terminal ends it with a signal such as `SIGTERM` or `SIGINT`. A signal that was ignored when the hook started stays ignored. The answer goes out before anything on stderr. If nobody can read stdout, the hook exits `2`. Nothing can answer for a program that was killed with `SIGKILL` or is missing. On Windows, there is no answer after an abort.

The notes and records lie in `hook-conversations/` and `hook-releases/` in the state folder. They hold no code and no paths of files, only the path of the working tree and names of rules. Every process of your user account can change or delete them, the agent too. They prevent mistakes and loops, not an attack. The check in CI decides.

### Preserve team policy on checkout

`goodfence init --apply` creates `.goodfence/config.toml` and `.goodfence/.gitattributes` containing `* -text`, and `check` and Stop handle `core.autocrlf=true` CRLF policy checkouts without drift. If you also declare policy attributes in the root `.gitattributes`, add (the last three apply only before migrating from version 1):

```gitattributes
/.goodfence/config.toml -text
/.goodfence/baseline.toml -text
/.goodfence/variants.toml -text
/.goodfence/waivers.toml -text
```

Check for conflicting rules later in the file, in `.goodfence/.gitattributes`, or in `.git/info/attributes`.

Other files may be converted on checkout: line ends, `ident`, `working-tree-encoding` and Git LFS. `check` and Stop judge what Git would store, so a checkout that Git calls clean stays clean. Settings in Git's file for the whole machine, such as `/etc/gitconfig`, are the exception, because goodfence has to guess where that file is. Its ignore file counts with the Git of a Linux system in `/usr/bin`; everywhere else it hides nothing, and a note says so. Its line ends and links count only on Windows. Nothing else in it counts. If you rely on it, name the file in `GIT_CONFIG_SYSTEM`, or put the setting into your own Git settings. goodfence runs no filter program. A `filter` or `working-tree-encoding` on source files, manifests, lock files or `.goodfence/` is refused with exit `2`, because it would hide their text. Neither may a change begin to give one to a workflow, a `Makefile`, `pyproject.toml` or another file with settings of the checks; one that the target has already stays.

### When you delete tests on purpose

Under `schema = 2`, `[tests] removed` in `.goodfence/config.toml` controls deleted tests:

- `removed = "notice"` (default): `check` warns with `WARN goodfence-test-removed` and exits `0`; the Stop hook blocks once and lets the next stop through.
- If the title of a changed test is a variable, the changed tests of its package count together. A test deleted beside them then fails with `HARD FAIL goodfence-test-weakened`.
- `removed = "block"`: deleting a test fails with `HARD FAIL goodfence-test-removed` and exits `1`.
- **Owner:** For an intentional deletion under `removed = "block"`, approve the finding in a pull request comment ([Approve a finding at GitHub](APPROVE.md)) or locally with `goodfence accept`.
- **Agent:** Do not edit `.goodfence/`. Put the tests back, or show the owner the finding and what you want to delete, and leave the decision to them.

### When repository policy is out of sync

Check the target before pulling or rebasing. If the target is the commit you are on (`HEAD`), `check` and Stop print `[NOT COMPARED] nothing was compared: the target is HEAD itself` on a clean tree, or `[NOT COMPARED] commits on this branch are not compared, only changes since the last commit: the target is HEAD itself` when uncommitted edits exist. If `origin/HEAD` points to an old default branch, confirm it with the owner and refresh the local pointer with `git remote set-head origin -a` after fetching.

If the policy is on another branch than the default one, for example on `develop` while `main` has none, goodfence compares with `main`, and old skipped tests count as new. Run `git remote set-head origin develop`. `check` says when it compares with another branch than the policy names. If a clone has several remotes and none is called `origin` or `upstream`, a `check` without `--target` exits with `2`: rename the one that you merge into.

### Husky and other hook managers

`check`, the Stop hook, `attach` and `hook pre-push` work beside Husky, simple-git-hooks and lefthook. goodfence ignores the setting `core.hooksPath` and never starts the hooks of your project.

These tools own the `pre-push` hook. `attach --pre-push` therefore installs nothing if there is a `pre-push` hook already, or if `core.hooksPath` points to another folder. Add goodfence to your own hook:

- **Husky**, in `.husky/pre-push`: `goodfence hook pre-push "$@"`
- **simple-git-hooks**, in `package.json`: `"pre-push": "goodfence hook pre-push \"$@\""`
- **lefthook**, in `lefthook.yml`:

```yaml
pre-push:
  jobs:
    - run: goodfence hook pre-push {1} {2}
      use_stdin: true
```

If you install Husky after `attach --pre-push`, Git no longer starts the hook of goodfence. `goodfence doctor` warns about this.

Local Git settings that can run programs or read other files, such as `diff.external` and custom merge drivers, make `goodfence check` exit `2` in an attached repository. For `core.fsmonitor`, a program path triggers this refusal. Boolean values such as `true` are allowed. `goodfence doctor` reports the refusal as `FAIL` and exits `1`. In a repository that does not use goodfence, the Stop hook says nothing, whatever its Git settings are.

### Which repositories the Stop hook checks

- **The repository you are in.** That is the next one at or above the working folder that uses goodfence. A linked worktree belongs to the attachment of its repository. A repository without goodfence on the way, also a damaged one, neither stops the work nor hides the one around it.
- **Others, if the conversation changed them.** These are the workspace folders that the agent app names, and all repositories below a folder that is in no goodfence repository. "Changed" means that a file, a commit or a Git setting is newer than the conversation. A change by somebody else in this time counts too. So does everything that goodfence may not read but needs to rule out a change. Only folders that you may not pass through and that are older than the conversation are left out, whoever owns them. goodfence judges "changed" by the times of the files and by Git's log of `HEAD`. So it can miss a few changes, such as a commit while reflogs are off, or one in a submodule whose path is ignored. The check sees them if the agent starts in the repository, or in the submodule for a commit there. If the app does not name a file of the conversation, a repository counts if it has work that its target does not have.

A link to a folder is the folder. The search goes to any depth. It passes over links, hidden folders, folders of other users, and the names that `exclude_dirs` has by default in version 1, such as `node_modules` and `build`.

**What the hook could not look at is an answer, too.** The search takes at most five seconds, and at most a third of the time that the hook has left, so that it can still check what it found. Several start folders share this time. The search also ends when 500,000 folders wait to be opened. The hook then says so. It also names the first folder of yours that it cannot look into, if this conversation may have worked there. You can work below a folder that you may pass through but not list without changing that folder, so the hook names such a folder whatever its age. Start the agent in the repository to avoid this, or name one with `--root`. The answer always names the repository.

Git leaves out the files of a repository inside your repository, so an agent could work there unseen. Both the Stop hook and `goodfence check` name such a folder as `goodfence-entry-unreadable`. The owner decides: move it, ignore it or make it a submodule. Folders without files, declared submodules, other worktrees of your repository, and whatever your policy, `.gitignore` or your own Git ignore file leaves out are fine.

### Read the answer in your own script

Skip this if only your agent starts the hook. With `--host claude-code` or `--host codex`, a block has exit code `0`. A script that looks only for exit code `2` lets every block through.

Allow a stop only on exit `0` with empty stdout or one JSON object whose only key is `systemMessage`. A notice may say that something was left unchecked. Show it to the user. This shell example uses `jq` and the host's input in `payload.json`.

```sh gf:norun=needs-build-tools
if answer="$(goodfence hook stop --host claude-code < payload.json)" &&
   { [ -z "$answer" ] || printf '%s\n' "$answer" |
     jq -es 'length == 1 and (.[0] | type == "object" and keys == ["systemMessage"])' >/dev/null; }; then
  if [ -n "$answer" ]; then
    printf '%s\n' "$answer" | jq -r '.systemMessage' >&2
  fi
  echo "The agent may stop"
else
  printf 'Refused: %s\n' "$answer" >&2
  exit 1
fi
```

A repository without goodfence policy gives the same empty answer, because nothing is checked there.

## Git `pre-push` hook

Install the managed `pre-push` hook with:

```bash gf:run=trial
goodfence attach . --target origin/main --pre-push
```

This works in a clone without a policy, in a clone with a committed team policy, or in a clone with a local `schema = 2` policy.

Unlike a working-tree check, `goodfence hook pre-push` reads Git's pre-push protocol on stdin and evaluates **the immutable commits being pushed**, not uncommitted files on disk. An uncommitted local edit cannot hide a violation already present in a pushed commit.

To test the current `HEAD` commit manually against the target branch without pushing (it needs that branch as fetched from a remote, and ends with `2` without it):

```bash gf:run=trial
goodfence hook pre-push --head
```

### How `pre-push` handles push cases

| Case | Behavior |
|---|---|
| Unattached repository with no committed policy | Skipped (`exit 0`); unsafe local Git settings still exit `2` |
| Ref deletion | Skipped (`exit 0`), except deleting the policy target branch on the target remote (`exit 2`) |
| `refs/notes/*` updates | Validated for syntax and skipped (`exit 0`) |
| Non-commit tag (tree or blob tag) | Skipped with a notice on stderr (`exit 0`) |
| Shallow clone | Checked if the common commit is present; otherwise refused (`exit 2`) with the missing commit |
| Force-push to the target branch | Compares the new tip against the old remote commit (or local tracking ref) |
| First push of the target branch | Only commits after the last commit without a policy count as new; what came with the first commit counts as old |
| Branch whose own policy names it as the target, such as `release` | Its own policy judges the new commits against the old remote commit, as for a merge |
| Orphan branch (no common ancestor with target) | Refused (`exit 2`) unless the exact ref is listed in `[hooks] allow_orphan_refs` |
| Push to another branch, `schema = 2`, and a workflow on the target branch runs `check --ci` for every change to it | Findings are told as `[CI DECIDES]` and the push passes; CI judges them |
| Conflicting topic branch | Evaluates unresolved paths under target-tip policy using the topic's changes; CI remains authoritative |
| Multiple refs pushed together | Exit `2` outranks `1`, and `1` outranks `0` |

### `pre-push` limits

- Wall-clock deadline: `120 s`. <!-- gf:limit -->
- Input size: `16 MiB` total stdin, `8,192` bytes per line, `65,536` pending refs. <!-- gf:limit -->

To allow a specific orphan ref (such as a documentation branch), declare it in `.goodfence/config.toml` on the target branch:

```toml
[hooks]
allow_orphan_refs = ["refs/heads/gh-pages"]
```

## A policy for one clone alone

You can use goodfence in a project whose other people do not. The policy then stays in your clone: Git leaves `.goodfence/` out, and nobody else gets it.

```sh gf:norun=maintainer-only
goodfence init --local --apply
goodfence accept
```

`goodfence attach` does the first step too (creating a local `schema = 2` policy without naming dirty files; `--mode team` runs `init --apply` and refuses uncommitted changes with exit `2`), and with `--pre-push` it installs the hook that checks each push.

`accept` shows the whole policy and asks you at a terminal. Until you say yes, every check exits `1`, the Stop hook blocks and a push is refused. What you accepted is copied out of the repository, into the folder `accepted` of the state folder (`GOODFENCE_STATE_DIR`, else `$XDG_STATE_HOME/goodfence`, `~/.local/state/goodfence` or `%LOCALAPPDATA%\goodfence`). All work trees of the clone go by this one copy.

| What is in `.goodfence/config.toml` | What happens |
|---|---|
| The accepted policy | It judges |
| A stricter one | Both judge at once |
| One that allows more | The accepted one still judges, and `check` says so. A push to the target branch exits `1` until you ran `goodfence accept`, which shows what the new one allows |
| Nothing, as in a new work tree | The accepted one judges, also at a push. You need not copy the file |
| Something that nobody can read | Nothing passes |

If the copy is missing, damaged or an older one, nothing passes until you ran `goodfence accept` again. The same happens after you moved or copied the clone, or if the state folder is another one now.

The first push of the target branch is judged from the commit that you were on at your first yes. `accept` names it and says how many old faults stay. A later yes does not move it. If your history no longer has this commit, all commits are judged, and the push says so.

To end such a policy, run `goodfence detach` at a terminal in the main work tree. In a linked one it only takes out the files there. Deleting `.goodfence/` ends nothing.

A version 1 policy moves to `schema = 2` with `goodfence migrate --write` (at a terminal for a local policy, where it shows what no longer blocks and asks before writing). Without a terminal a local policy is not written. Until then the old policy goes on judging. Merge the move of a shared policy without other changes: beside them it fails with `goodfence-policy-mixed`, in a push only if the old rules stop them too or the move loosens something.

If your home folder is itself a Git repository, `hook stop` and `doctor --install` refuse that state folder and print a `GOODFENCE_STATE_DIR` fix command. Set `GOODFENCE_STATE_DIR` to a folder of your own outside every repository for every program that runs goodfence, including the agent.

**What this cannot prevent.** An agent that runs as your user has your rights. `accept` refuses to run without a terminal, but an agent can make a false one. It can also delete or replace both the copy and the note `.git/goodfence-own-policy` together with the policy, work in a second clone, push with `--no-verify`, or commit to the target branch if that is a branch of your own clone. goodfence sees none of these. No server checks such a policy either. If you need that, make it a policy for everybody and let CI check it, or let the agent run as another user.

## Windows setup

[Install goodfence](../README.md#windows) first. `goodfence.exe --version` must print a version. If version 0.19.2 or older does not, Microsoft's Visual C++ runtime may be missing: [install it](../README.md#windows) first. Without it the hook cannot start, and the agent may go on unchecked. Create the team policy once with `goodfence.exe init`: it shows what it would do, `goodfence.exe init --apply` writes the files, and then it prints the next steps. Commit the files and merge them. Before that, the hook checks nothing and does not say so.

Use a private local directory; safe Unicode paths are supported. With `--shell`, choose the shell the host uses to start the hook. For example, `goodfence.exe hook stop-config --host codex --shell pwsh` prints the PowerShell 7 configuration. If a path is rejected, move the verified files to a suitable directory, confirm the executable path, and regenerate the entry. Test a Stop event before relying on it.

| Host launcher | Value for `--shell` |
|---|---|
| PowerShell 7 | `pwsh` |
| Windows PowerShell | `powershell` |
| Git Bash | `git-bash` |
| `cmd /d /s /c "<cmd>"` | `cmd` (default) |

If the host uses `cmd /c` without `/s` and the installation path contains `&`, `(`, `)` or `@`, configure the host to use PowerShell 7 or Git Bash and generate the matching entry.

**Antigravity** always uses `cmd`. Run `goodfence.exe setup --apply --host antigravity` without `--shell`, then quit Antigravity and start it again. An entry for another shell lets the agent stop unchecked. Keep `goodfence.exe` in a permanent folder without `&` in its path. If goodfence cannot check, Antigravity may show nothing. An `OK` from `goodfence.exe check` does not prove that the hook checks: [try it in your own repository](#check-that-the-hook-really-checks).

## Remove goodfence

`goodfence setup --remove` removes it from your agents, `goodfence detach` from one clone. Do the parts that you need.

### Your agents

Run `goodfence setup --remove`. It asks `[y/N]`; without a terminal, pass `--accept-plan <sha256>` with the digest from `goodfence setup --remove --plan`. It removes the Stop hooks, the skill links and the goodfence text in `CLAUDE.md`, `AGENTS.md` and `GEMINI.md` for all your repositories. Your other settings and texts stay, also a skill link to another place and a goodfence text that you edited. The plan names such a text; delete it by hand. If goodfence cannot read or change a file, it removes everything else, names that file in the last line and ends with exit code 1. `--rollback` undoes only the last setup, and `goodfence skills install` brings links and text back. It also removes the hook if that setup was an update. If you added an entry by hand for another host, delete it from that host's settings file.

Settings files are as they were before the setup. After an update of goodfence, or if you changed the file since, an empty `Stop` list can stay. goodfence does not write to a read-only file, neither to install nor to remove. Left behind: empty `skills` folders, `~/.config/goodfence/` and the state folder (`~/.local/state/goodfence/` on Linux) with backups of your settings.

### A local trial

Run `goodfence detach` in the clone, in a terminal. It lists the files, asks `[y/N]` and undoes `goodfence attach`: the policy in `.goodfence/`, the `.git/goodfence-own-policy` note, the accepted copy in the state folder, the line in `.git/info/exclude`, and the `pre-push` hook if goodfence installed it. It keeps a hook that you wrote or changed, and other files in `.goodfence/`.

If you delete only `.goodfence/`, the Stop hook keeps checking.

### A team

1. Remove the goodfence step from CI and merge that change first. Otherwise the check fails on the change that deletes the policy and on every change after it.
2. Run `goodfence detach` in the clone in which you prepare the change. It removes the `pre-push` hook and keeps the tracked policy. With the hook still installed, version 1 refuses the push that deletes the policy. So does version 2 if the same change also drops the CI step. With version 2 and step 1 already merged, pushing the policy deletion to a topic branch passes (exit `0`) with an `[OWNER REVIEW REQUIRED]` notice.
3. Delete `.goodfence/` in a pull request. The owner of the policy reviews and merges it.
4. In every clone that was attached, pull, then run `goodfence detach`. Until then the Stop hook keeps checking there.
5. Rebase older branches that still contain `.goodfence/`, or merge the target into them. Until then the Stop hook keeps checking those branches.

A new clone needs none of this.

### One clone of a team

A single clone cannot leave while `.goodfence/` is in its branch. `goodfence detach` removes the `pre-push` hook and the local attachment note of this clone and says that the Stop hook still checks. You can remove the Stop hook as above, for all repositories. The check in CI stays.

### The program

Uninstall the binary last from its installation path or package manager. If the hook entry is still there, the agent starts a program that is gone, and nothing is checked.

## Security limits

Local hooks run under your workstation user account. Anyone or any process with the same user privileges can bypass Git hooks (`git push --no-verify`), edit hook settings, or alter local state files. Hooks provide fast local guardrails; protected CI running `goodfence check --ci --target <ref>` on the hosting service is the enforcement boundary. See the [threat model](THREAT_MODEL.md#3-goodfence-hook-stop).
