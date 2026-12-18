# Import C and C++ search paths

Run `goodfence cpp-import` from a trusted environment with a fresh compilation database. It prints a TOML proposal on stdout and an audit on stderr. Check the exit status before using the fragment.

> **Engine note:** C and C++ include rules (`[layers.cpp]`) and `cpp-import` require the Python CLI; the native binary (`goodfence.exe`) exits `2` on policies containing `[layers.cpp]`.

```sh gf:norun=needs-build-tools
goodfence cpp-import --db ../build/compile_commands.json
goodfence cpp-import --db ../debug.json --db ../release.json --map-prefix /builder/project=.
goodfence cpp-import --root ./project --colcon ../build --scope 'src/**'
```

* `--root` defaults to the current directory. Command-line paths are relative to the invocation directory. Each `--colcon DIR` adds only `DIR/*/compile_commands.json`. Supply multiple databases or package directories to capture variants.
* A row's relative `directory` starts at the database parent. Source and search paths start at that directory. Repeat `--map-prefix ABS=REL` to bind disjoint absolute build paths to canonical repository directories. The repository root already maps to `.`. Only snapshot files can prove that a directory exists. An ignored build tree alone cannot supply an include root.
* Path mapping is lexical by design and never follows host symlinks outside the repository, including an `-isystem` alias for a repository ancestor, so normalize external build paths or bind canonical prefixes with `--map-prefix`.
* Repeat `--scope` for the union of selected translation units. Scoping can help with a first review. It requires a database and is incompatible with `--verify` and `--unreal`. Mappings also require a database.
* Prefer expanded `arguments` for GCC or Clang. The importer accepts a restricted command grammar, including ordered `-iquote`, `-I` and `-isystem` roots. Attach absolute roots directly, as in `-I/builder/project/inc`. Wrappers, response files, shell expansion and unknown switches require review. Definitions are counted and discarded. External system roots and SDKs can be audited omissions. The importer never opens them.
* The combined limit is 256 databases, 32 MiB and 100,000 rows. Each row must have one source, a directory and exactly one of `arguments` or `command`. The importer rejects malformed inputs, aliases and unstable reads. <!-- gf:limit -->

## Review and install

A plain database proposal contains only `[[layers.cpp.search]]` tables. Start with a reviewed boundary in `.goodfence/config.toml`. For example, with `cpp` enabled and the paths below present, use the following.

```toml
[layers.cpp]
include_roots = []

[[layers.forbid]]
id = "ui-no-storage"
langs = ["cpp"]
from = ["src/ui/**"]
to = ["src/storage/**"]
reason = "UI uses the service interface."
```

Review the generated selectors and root order. Each matching search applies independently. Quotes try the importer directory first. The first hit in each chain wins, and reached headers inherit that context. A forbidden owner in any context counts. Unmatched translation units and otherwise unreachable headers fall back to flat roots. Generated-header suggestions require an observed literal miss and build or generated path evidence. Review exact names separately.

Only lowercase `.c` uses C lexical rules. `.C` and headers use C++ rules. A C file included from C++ still uses C rules, and a header included from C still uses C++ rules. This physical-file convention can miss dialect-specific constructs in mixed builds.

Append the reviewed fragment manually or run the same command with `--write` on an interactive terminal. The writer requires a valid existing config, rechecks the four policy files and inputs under lock, and only appends compatible missing tables to config. Repeating an identical import leaves the file intact. Resolve stale managed entries through owner review. In local mode inspect the diff and review the pin separately with `goodfence policy accept`. Import never updates pins, waivers or baseline debt.

## Verify the integrated tree

Reserve `db-` and `ue-` IDs for generated policy. Give manual rules other IDs and keep manual searches off managed seeds. Land ownership changes in a policy-only change. Regenerate databases in a separately trusted build job whenever settings change. A stale export can hide a build-only change.

```sh gf:norun=needs-build-tools
set -e
goodfence cpp-import --db ../build/compile_commands.json --verify
goodfence check --ci --target origin/main
```

Use the same complete set of databases and mappings each time. Verification reads the Git snapshot at HEAD, requires matching worktree policy bytes and checks canonical tables, coverage and ordered roots. It writes nothing. Normal checks use the reviewed policy and need no database.

For Unreal, use [the Unreal guide](UNREAL.md) and require `goodfence cpp-import --unreal --verify` before the CI check. Preserve the inventory comment exactly once. See [ROS 2](ROS2.md) for a colcon workflow.

| Exit | Meaning |
| --- | --- |
| 0 | Complete proposal, successful installation or verified equality |
| 1 | Drift, uncovered sources, manual review or a policy that cannot fit. Partial output starts with a comment. No installation. |
| 2 | Invalid usage, malformed or unsafe input, resource failure, invalid policy or refused write. No TOML output. |
