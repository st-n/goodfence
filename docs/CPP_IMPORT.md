# Import C and C++ search paths

Run `goodfence cpp-import` from a trusted environment with a fresh compilation database. It prints a TOML proposal on stdout and an audit on stderr. Check the exit status before using the fragment.

```sh gf:norun=needs-build-tools
goodfence cpp-import --db ../build/compile_commands.json
goodfence cpp-import --db ../debug.json --db ../release.json --map-prefix /builder/project=.
goodfence cpp-import --root ./project --colcon ../build --scope 'src/**'
```

* `--root` defaults to the current directory. In a repository, it must be its root. Command-line paths are relative to the invocation directory. Each `--colcon DIR` adds only `DIR/*/compile_commands.json`. Supply multiple databases or package directories to capture variants.
* A row's relative `directory` starts at the database parent. Source and search paths start at that directory. Repeat `--map-prefix ABS=REL` to bind disjoint absolute build paths to canonical repository directories. The repository root already maps to `.`. Only snapshot files can prove that a directory exists. An ignored build tree alone cannot supply an include root.
* Path mapping is lexical by design and never follows host symlinks outside the repository, including an `-isystem` alias for a repository ancestor, so normalize external build paths or bind canonical prefixes with `--map-prefix`.
* goodfence reads a database that was made on Windows, but only on Windows. Drives, both slashes and any case of the letters work, for `clang`, `cl` and `clang-cl`. On another system it counts such rows as `windows-path` and proposes nothing for them. The `manual` line names what it leaves to a person: `network-path` (`\\server\share`), `device-path` (`\\?\C:\...`), `short-name` (`PROGRA~1` for a system folder or the compiler), `response-file` (`@file`, never opened) and `mixed-external` (`/I` behind `/external:I`).
* Repeat `--scope` for the union of selected translation units. Scoping can help with a first review. It requires a database and is incompatible with `--verify` and `--unreal`. Mappings require `--db` or `--colcon`.
* Prefer expanded `arguments` for GCC or Clang. The importer accepts a restricted command grammar, including ordered `-iquote`, `-I` and `-isystem` roots. An absolute root may be attached, as in `-I/builder/project/inc`, or stand in the next word, as CMake writes `-isystem`. Wrappers, response files, shell expansion and unknown switches require review. Definitions are counted and discarded. External system roots and SDKs can be audited omissions. The importer never opens them.
* The combined limit is 256 databases, 32 MiB and 100,000 rows. Each row must have one source, a directory and exactly one of `arguments` or `command`. The importer rejects malformed inputs, aliases and unstable reads, and names the file and the cause. It never quotes a row. <!-- gf:limit -->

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

The import says `complete` only if it has read every source file that it is about and every header that these reach. This holds for `--db`, `--colcon` and `--unreal`. A file that cannot be read to its end, for example because a comment is never closed, is named as `unreadable PATH:LINE: cause`. What it includes is unknown, so the proposal is not complete and `--write` installs nothing. A source file that is a link or that nobody may open is named as `uncovered PATH: cause`.

A file that is not UTF-8 is read as a compiler reads it, and the policy can leave a file out. Neither stops the import. A fault in such a file is named as `harmless PATH: cause`.

Only lowercase `.c` uses C lexical rules. `.C` and headers use C++ rules. A C file included from C++ still uses C rules, and a header included from C still uses C++ rules. This physical-file convention can miss dialect-specific constructs in mixed builds.

A C++20 module has no path, so under a rule for C++ the import of a module by name is unresolved and a new one blocks. For the standard module, add `"std"` and, if you use it, `"std.compat"` to `external_headers`. Before you do, check that no macro and no module of the project has one of these names: the check does not look for them.

Append the reviewed fragment manually or run the same command with `--write` on an interactive terminal. The writer requires a valid existing config, rechecks `.goodfence/config.toml` and the inputs directly before it writes, and only appends compatible missing tables. Repeating an identical import leaves the file intact. Resolve stale managed entries through owner review. In local mode inspect the diff and accept the policy with `goodfence accept`. Import never approves policy.

## Verify the integrated tree

Reserve `db-` and `ue-` IDs for generated policy. Give manual rules other IDs and keep manual searches off managed seeds. Review and approve ownership changes with the owner. Regenerate databases in a separately trusted build job whenever settings change. A stale export can hide a build-only change.

```sh gf:norun=needs-build-tools
set -e
goodfence cpp-import --db ../build/compile_commands.json --verify
goodfence check --ci --target origin/main
```

Use the same complete set of databases and mappings each time. Verification reads the Git snapshot at HEAD, requires the same `.goodfence/config.toml` in the worktree and checks canonical tables, coverage and ordered roots. It writes nothing. Normal checks use the reviewed policy and need no database.

For Unreal, use [the Unreal guide](UNREAL.md) and require `goodfence cpp-import --unreal --verify` before the CI check. Preserve the inventory comment exactly once. See [ROS 2](ROS2.md) for a colcon workflow.

| Exit | Meaning |
| --- | --- |
| 0 | Complete proposal, successful installation or verified equality |
| 1 | Drift, uncovered sources, unreadable files, manual review or a policy that cannot fit. Partial output starts with a comment. No installation. |
| 2 | Invalid usage, malformed or unsafe input, resource failure, invalid policy or refused write. No TOML output. |
