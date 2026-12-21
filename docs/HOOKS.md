# Hooks

Hooks give local feedback before code reaches CI. You can use an agent Stop hook, a Git `pre-push` hook, both, or neither and rely solely on protected CI.

## Agent skill (`goodfence skills install`)

The Python wheel bundles a versioned `SKILL.md`. Install the skill once per machine to teach agents how to run goodfence and preserve `.goodfence/` policy. Installing the wheel alone leaves agent settings unchanged.

Preview the skill links and routing hints for Claude Code, Codex and Gemini or Antigravity CLI. Antigravity App and IDE use separate skill directories.

```bash gf:run=trial
goodfence skills install --dry-run
```

Preview with `--dry-run`, then run `goodfence skills install` to apply. Existing unrelated skills are preserved.

## Opt-in local impact tracking (`goodfence impact`)

`goodfence impact` summarizes policy tightenings from Git history and optional local blocked/fixed counters. Local counters are **off by default**, stay strictly on your machine, and **never upload anything anywhere**. Enabling them requires an interactive terminal so an agent cannot turn them on silently; during setup, agents should ask the user whether to enable them:

```bash gf:norun=maintainer-only
goodfence impact --enable-local
goodfence impact
```

Run `goodfence impact --disable-local` to stop counting while keeping existing totals, or `goodfence impact --reset-local` to clear counts.

## Agent Stop hook

The Stop hook runs `goodfence check` when a coding agent finishes a turn. If `HARD FAIL` findings remain, it asks the agent to fix them before stopping.

`goodfence hook stop-config --host <host>` prints the entry to add; it never edits your agent settings. Merge it into the host's settings file:

| `--host` | Agent | Settings file | Shape |
|---|---|---|---|
| `claude-code` | Claude Code | `~/.claude/settings.json` | `hooks.Stop[].hooks[]` |
| `codex` | Codex | `~/.codex/hooks.json` | `hooks.Stop[].hooks[]` |
| `antigravity` | Antigravity CLI | `~/.gemini/config/hooks.json` | a named hook (`goodfence-stop`) with a flat `Stop` list |

Run `goodfence doctor` with the Python CLI. The `stop-hooks:` row checks the user settings above. Trigger a real Stop event to confirm that the host runs the command.

| Result | What to do |
|---|---|
| `OK` | Every detected host has an enabled handler. Check the configured executable and test the hook. |
| `WARN` with a missing host | Generate that host’s entry below and merge it into the existing settings. |
| `WARN` for symlinked settings | Inspect the linked file yourself. Doctor skips symlinks. |

Doctor reads a bounded amount of each file. These warnings leave its exit code unchanged. A bare `~/.gemini` directory identifies Gemini CLI, which has no Stop hook here. Antigravity CLI uses `~/.gemini/config`.

A valid entry runs `goodfence`, `goodfence-native` or the Python module followed by `hook stop`. Every `--host` must match the settings file. Claude accepts `claude` or `claude-code`. Antigravity requires `--host antigravity` for its output format. Disabled entries and commands that only mention goodfence do not count.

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

For Antigravity CLI, pass `--host antigravity` and add the `goodfence-stop` entry to `~/.gemini/config/hooks.json`:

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

### Stop hook limits and behavior

- **Time budget:** `20 s` default wall-clock budget for discovery, stdin read, checker execution and state update (`timeout: 30` in host config reserves `10 s` for process-group cleanup and halt delivery). <!-- gf:limit -->
- **Loop caps:** blocks at most `3` times on the same findings digest and `6` times in total per turn before issuing a terminal halt requesting owner intervention. <!-- gf:limit -->
- **Payload and state caps:** `1 MiB` maximum stdin payload and `1 MiB` maximum session state file, stored outside the repository and Git administration directories. <!-- gf:limit -->
- **Host transport exit code:** direct `goodfence hook stop` exits `2` on denial or error. With `--host claude-code` or `--host codex`, a terminal halt writes `{"continue": false, "stopReason": "..."}` to stdout and exits `0` so the host stops the turn cleanly instead of treating the response as a hook crash.
- **Antigravity transport (`--host antigravity`):** Antigravity reads strict JSON on stdout and treats a non-zero exit as "allow", so this transport always exits `0` with exactly one line of at most `4096` bytes (a long reason is cut at a character). <!-- gf:limit --> A correction block writes `{"decision":"continue","reason":"<findings>"}`. **It fails open on any host-side refusal:** a clean check, an unattached repository, a malformed payload (not strict UTF-8 JSON, a lone surrogate, or a non-boolean `continuationActive`) and a terminal halt (loop cap, checker or authority error) write `{}` and let the agent stop; a refusal logs its cause to stderr, and a closed or broken stderr never costs the record. Zone B CI (`goodfence check --ci`) stays the authority. `continuationActive` is passed on as `stop_hook_active`: `false` on the same `conversationId` is a new turn and re-arms the loop caps, `true` continues the current cycle, and an absent field resets nothing. One deadline covers the stdin read (at most `2 s` of it), discovery, the checker and the state update, so `--timeout` (positive whole seconds; `--deadline-ms` is also accepted by the native binary) is the whole budget. Only a stop with `terminationReason` `NO_TOOL_CALL` (or none) is checked: `USER_CANCELED`, `ERROR` and `MAX_INVOCATIONS` are never blocked. Antigravity runs hooks from the directory of `hooks.json`, so the repository is `--repo` (`--root` is also accepted by the native binary) when given, otherwise the payload's `cwd`, then `workspacePaths[0]` (absolute paths only), then the current directory. `conversationId` keys the loop caps. If the record cannot be written, it exits `2`.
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

For an existing team, review the attributes change on its own. Leave policy files and history intact. Pulling the rules may leave previously converted files in place. Save local work and verify a fresh clone after merge. From its root, check that `git status --porcelain` prints nothing and `goodfence hook stop` with `{}` on stdin exits `0`.

### When repository policy is out of sync

Policy can fall out of sync even on a turn with no edits. For Claude Code and Codex, the JSON `stopReason` on stdout starts with `Owner required: goodfence-policy-mixed:`. Direct Stop and Antigravity report `goodfence stop hook: goodfence-policy-mixed:` on stderr.

Stop names the repository and the commits whose `.goodfence/` files differ. Check the target before pulling or rebasing. If the message shows `origin/HEAD ->` an old branch, confirm the remote default branch with the owner. The owner can run `git remote set-head origin -a` to refresh the local pointer after fetching the new branch.

Python `goodfence doctor` warns when `origin/HEAD` points to a missing branch or resolves to a different commit from the configured target. It also warns when the target explicitly names a different `origin` branch, even if both currently point to the same commit. A different target may be intentional. Doctor leaves Git refs unchanged.

## Git `pre-push` hook

Install the managed `pre-push` hook with:

```bash gf:run=trial
goodfence attach . --target origin/main --pre-push
```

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
| Available commands | All commands | `check`, `facts --jsonl`, `rekey --preview`, `lease-check`, `hook`, `upgrade`, local `impact` admin flags (`--enable-local`, `--disable-local`, `--reset-local`), and Windows `skills install` (`SKILL.md` only) |
| Both branches changed one file | Uses `git merge-tree` | Uses built-in Myers three-way merge; exits `2` on conflicting or complex merges it declines, and may occasionally accept a repetitive merge differently from Git (Python-engine CI is authoritative) |
| Invalid lease file | Exits `1` | Exits `2` |
| `[layers.cpp]`, `hlsl`, `gdshader`, `mode = "local"`, `--format sarif` | Supported | Exits `2` |
| JSON flag on `lease-check` | `--json` | `--format json` |
| Repository & timeout flags on `hook stop` | `--repo`, `--timeout` (seconds) | `--repo` or `--root`, `--timeout` (positive whole seconds) or `--deadline-ms` (ms) (`v0.16.0+`) |
| JUnit execution evidence on `check` | `--junit PATH` | `--junit PATH` (`v0.16.0+`) |
| Manual pre-push check | `hook pre-push --head` | `hook pre-push --head` |

## Windows setup

Start with the [Windows download and verification steps](../README.md#windows). Create the team policy once with the Python CLI. Native `init` and `attach` are unavailable in this release. See the [comparison above](#python-and-goodfenceexe-differences) for the supported commands. Other commands print `goodfence-unsupported-native:` and exit `2`.

**Released v0.16.0.** Use a private local directory; safe Unicode paths are supported. With `--shell`, choose the shell the host uses to start the hook. For example, `goodfence.exe hook stop-config --host codex --shell pwsh` prints the PowerShell 7 configuration. If a path is rejected, move the verified files to a suitable directory, confirm the executable path, and regenerate the entry. Test a Stop event before relying on it.

| Host launcher | Value for `--shell` |
|---|---|
| PowerShell 7 | `pwsh` |
| Windows PowerShell | `powershell` |
| Git Bash | `git-bash` |
| `cmd /d /s /c "<cmd>"` | `cmd` (default) |

If the host uses `cmd /c` without `/s` and the installation path contains `&`, `(`, `)` or `@`, configure the host to use PowerShell 7 or Git Bash and generate the matching entry.

## Removing a hook and security limits

- **Remove `pre-push`:** delete `.git/hooks/pre-push` (or remove the hook script from your configured `core.hooksPath`).
- **Remove Stop:** delete the `goodfence hook stop` entry from your Claude Code, Codex, or Antigravity (`~/.gemini/config/hooks.json`, `goodfence-stop`) hook settings.

Local hooks run under your workstation user account. Anyone or any process with the same user privileges can bypass Git hooks (`git push --no-verify`), edit hook settings, or alter local state files. Hooks provide fast local guardrails; protected CI running `goodfence check --ci --target <ref>` on the hosting service is the enforcement boundary. See the [threat model](THREAT_MODEL.md#3-goodfence-hook-stop).
