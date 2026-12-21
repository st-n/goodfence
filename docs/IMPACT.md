# Impact

`goodfence impact` reports what goodfence has measurably tightened, from two sources that never mix.

- **Git history.** Policy tightenings found in the first-parent history of the repository you point it at. This is read-only and needs no consent.
- **Local counts (opt-in, off by default).** How many times an agent's checks were blocked, and how many were later cleared, counted per rule and language across 18 tracked rules (including the six v0.16 test-integrity and CI-gate rules: `goodfence-test-gutted`, `goodfence-test-surface-dropped`, `goodfence-test-oracle-touched`, `goodfence-test-unexecuted`, `goodfence-ci-gate-removed`, and `goodfence-ci-required-missing`).

## Local counts

A person turns them on, in a terminal. Agents must not run this; they should ask.

```text
$ goodfence impact --enable-local
Local impact counts are on: agent blocks and paired clears, stored only on this machine.
These counts are never uploaded. Turn off anytime: goodfence impact --disable-local
The public CI Scoreboard is separate and stays off unless you set it up in a repository.
```

- **Stays on the machine.** `goodfence impact --enable-local` has no network code path, now or later. A test scans the Python and the Rust sources for network and process code and fails if any appears. The promise covers local counts only: other commands, such as `goodfence review`, make network calls when you ask for them.
- **Where.** `$GOODFENCE_STATE_DIR/impact`, else `$XDG_STATE_HOME/goodfence/impact`, else `~/.local/state/goodfence/impact`, mode `0700`, files `0600`, twelve months of monthly counts. The files hold counts and months, no paths, commits or code.
- **Vetoes.** Counting is off whatever the consent file says when `CI` or `GOODFENCE_NO_LOCAL_METRICS` is set, or the repository carries a `.goodfence-no-local-metrics` marker in the worktree or in `HEAD`. Enabling is refused under a veto.
- **Admin verbs.** `--disable-local` removes consent and keeps the counts; `--reset-local` removes the counts and keeps consent. Neither needs a TTY, neither creates state.
- **Reports.** `goodfence impact`, `--json`, `--git-only`, `--local-only`. `--export-anonymous` prints a card to standard output for you to share yourself; it uploads nothing.

## Local counts and the CI Scoreboard are separate

The [CI Scoreboard](SCOREBOARD.md) needs its own committed `.goodfence/scoreboard.toml` **and** a manual workflow dispatch in a repository. Neither setting turns on the other, local counts never feed the scoreboard, and enabling or disabling local counts never changes whether a repository is on the scoreboard. The scoreboard measures a CI run's debt counts, not these local counts, which anyone could edit.

Both engines (the Python package and the native binary) print the same three lines above, byte for byte, and keep one shared store, so counts from either add up.
