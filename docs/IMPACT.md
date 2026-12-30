# Impact

`goodfence impact` says what the checks found on this machine and what became of it. It is off until a person turns it on.

## What it counts

One finding is one **episode**, however many runs see it. It begins with the first run that blocks and has one end:

| End | When |
|---|---|
| Repaired | A complete check does not find it any more. The file is there, was edited, and is not the version of the target branch again. |
| Removed | It is gone with the file or with the whole change, it moved to another file, or it is gone without an edit because the policy or the target changed. |
| Approved | A person let it through with `goodfence accept`. |
| Expired | Nobody saw it for 14 days. |
| Evicted | The store was full. It holds 512 open episodes and 2,048 with an end, for at most 366 days. |
| Open | None of these. |

One run opens at most 64 new episodes, so that a single bad run does not push out the others. What is left out stays left out until nobody saw it for 28 days, so it never counts later with a wrong first day. The report says how many were left out.

Two findings are the same if the rule, the file, the symbol and the number among equal ones are the same. One that comes back within 14 days after its end opens its episode again. A clean check closes an episode only in the worktree and on the branch where it was seen last, or if the finding was committed and that commit is `HEAD` or among its 255 first parents.

```text
$ goodfence impact [--root DIR] [--all] [--json]
```

With no recorded findings it prints `No finding is recorded yet.` Otherwise the first line says how many findings were gone before they reached the main branch, followed by non-empty tables for what the Stop hook and push check saw and for what only `goodfence check` started by hand saw. `Rate` is Repaired of Repaired, Removed and Expired. `Runs` and `Time` are the medians until the repair. `--all` counts every repository of this machine.

**What it cannot see.** Repaired means: the file was edited and the finding is gone. Whether the edit was good, for example `assert True`, is not checked here. A finding that is repaired in another file than the one it names, such as a circle of imports or a copy, counts as Removed.

## Turning it on

A person does this in a terminal. Agents must not run it; they should ask.

```text
$ goodfence impact --enable-local
Local impact history is on: what the checks found and how it ended, stored only on this machine.
The files hold counts, times, rule names, and salted hashes of repository, worktree, branch, commit, file and symbol; no paths, commits or code in clear text.
Nothing is ever uploaded. Turn off anytime: goodfence impact --disable-local
The public CI Scoreboard is separate and stays off unless you set it up in a repository.
```

A consent from before version 0.19 allows only the monthly counts of that time. They go on until somebody runs `--enable-local` again. The report shows them below as "Before 0.19, not comparable", because they counted each failing run again.

- **Stays on the machine.** There is no network code path, now or later. A test scans the sources for network and process code and fails if any appears.
- **Where.** `$GOODFENCE_STATE_DIR/impact`, else `$XDG_STATE_HOME/goodfence/impact`, else `~/.local/state/goodfence/impact` (Windows: `%LOCALAPPDATA%\goodfence\impact`), mode `0700`, files `0600`. The hashes use a random salt that lies beside them. So they hide names from somebody who sees the file, not from somebody who has the salt too and guesses a name.
- **Vetoes.** Nothing is recorded when `CI` or `GOODFENCE_NO_LOCAL_METRICS` is set to a non-empty value, the repository carries a `.goodfence-no-local-metrics` marker in the worktree or in `HEAD`, or `HEAD` is unborn or unreadable. Enabling is refused under a veto.
- **Left out.** Tests of goodfence itself do not count: `PYTEST_CURRENT_TEST`, `GOODFENCE_HOOK_TEST=1`, and every repository below a temporary folder (unless the state folder itself is temporary) or below a folder with a `CACHEDIR.TAG`, such as Cargo's `target`.
- **Changes nothing.** Recording takes at most one second and never changes an answer, an exit code or an output.
- **Turning it off.** `--disable-local` removes the consent and keeps the numbers. `--reset-local` removes the numbers and the salt and keeps the consent. Neither needs a terminal, neither creates state.

## The CI Scoreboard is separate

The [CI Scoreboard](SCOREBOARD.md) needs its own committed `.goodfence/scoreboard.toml` **and** a manual workflow dispatch in a repository. Neither setting turns on the other, and local numbers, which anyone could edit, never feed the scoreboard.
