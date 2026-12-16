# Unreal Engine module boundaries

Start at the Git root containing one `*.uproject`. Goodfence proposes ordinary C++ search tables and direct dependency rules. Review and commit them in `.goodfence/config.toml`. Checking uses the committed policy and source snapshot. Only the offline importer needs descriptors or an optional compilation database.

For `.ush` and `.usf` dependencies, configure [HLSL search profiles and virtual plugin mounts](SHADERS.md#hlsl-search-and-virtual-paths) separately. The Unreal importer does not generate shader mounts.

## First proposal

Run the standalone importer in a clean checkout that includes all project and plugin sources.

```sh
goodfence cpp-import --unreal
```

Read the diagnostics on stderr. Stdout is a TOML fragment starting with a `# goodfence-ue-inventory-sha256=` comment. Keep that line exactly once. It covers descriptors, module names, build markers and declared types. Class names do not enter the digest.

1. Check that every project and plugin module appears with its expected type. Inspect ambiguous public names, unresolved references, concrete cross-module includes, outgoing public-header counts, the 20 headers with the most distinct importers and shortest cycle witnesses for strongly connected components.
2. With C++ enabled in a valid config, review the complete fragment. For an initial installation with valid policy pins and no existing C++ section, run `goodfence cpp-import --unreal --write` interactively. Otherwise prepare a reviewed edit. The writer can append compatible missing tables and refuses conflicting replacements. Keep manual rule IDs outside `ue-` and `db-`. Manual searches must stay off managed sources.
3. Inspect `git diff -- .goodfence/config.toml`. Review local pins separately with `goodfence policy accept` when applicable. Run `goodfence report --json` and review `goodfence report --layer-baseline` before adopting existing debt. Commit approved rules and exact baseline entries in a policy-only change. Import never approves pins, initializes a baseline or calls `accept`.

Exit 0 means complete or equal. Exit 1 means drift, missing coverage or manual review. Exit 2 means invalid input, unsafe or unstable reads, resource failure or a refused write. Never install partial output.

## What discovery covers

The importer reads checked files, including excluded paths and visible untracked files in a worktree. Ignored build products cannot supply roots. A plugin lives at the directory of its `Plugins/**/Name.uplugin`. Categories are fine. Nested plugins, duplicate names, case or Unicode aliases and competing descriptors require review. Content-only descriptors count even with no rules.

Under each owner's `Source/`, match every descriptor module to exactly one `M/M.Build.cs` with identical spelling. Category directories may precede `M`. Keep every C++ source under a single module. An undeclared `Source/ThirdParty/Lib/Lib.Build.cs` is a support library with privacy and coverage checks. A declared library retains its type. Neither Build.cs nor Target.cs runs or supplies inferred dependencies. Check for missing markers, unknown types and hidden sources before writing.

Standalone mode leaves flat roots empty. Each source-bearing module searches its own existing directories in this order.

```text
Private → Internal → Public → Classes → module root
```

Quoted includes try the importer directory first. If several modules expose `Api.h`, their alphabetical order cannot decide ownership. A plausible local miss remains unresolved. Module and directory prefixes, root evidence and eligible header basenames keep even angle includes such as `<InternalApi.h>` visible. Exclusions may require exact internal names. Review external and exact generated additions individually. Resolve stale claims and avoid overlaps with local headers.

## Target-specific search with UBT

Export expanded compiler argv from a trusted build job. Request `-NoResponseFiles` where supported and inspect the result. Supply each relevant target variant, including editor and runtime. Example for a checkout built under `/builder/Game` follows.

```sh
goodfence cpp-import --unreal --db ../runtime.json --db ../editor.json \
  --map-prefix /builder/Game=.
```

Use the same arguments with `--write` for a compatible initial install. Preserve the actual order of quote, include and system roots. All accepted variants apply. A reached header inherits the search that found it. Only unreachable module headers get independent own-root searches. Every module translation unit and other eligible repository translation unit needs coverage. Omit `--scope`. Regenerate exports when build settings change. A stale export cannot expose a build-only change.

Any `@file.rsp` requires review. Goodfence never opens a response file. Only UE database mode can omit up to four **separated** `-include PATH` pairs per row. Each basename must match `Definitions.[A-Za-z0-9_.-]+.h` or `SharedPCH.[A-Za-z0-9_.-]+.h` with literal dots around the variable part. Each path must be absolute outside the mapped project or absent under an owner's `Intermediate/Build/`. Tracked basename collisions, blocked paths, traversal, tracked PCHs and `-include-pch` require review. Check the omitted count. Forced contents and their transitive dependencies are outside the proposal. Obtain expanded non-PCH inputs or use standalone mode. Default UBT exports may be incomplete.

## Boundary review

| Source role | Direct destinations forbidden in addition to privacy |
| --- | --- |
| Shared, including Runtime, RuntimeNoCommandlet and RuntimeAndProgram | Cooked, server, client, tools, program and editor SDK |
| CookedOnly | Server, client, tools, program and editor SDK |
| ServerOnly | Client, tools, program and editor SDK |
| ClientOnly and ClientOnlyNoCommandlet | Server, tools, program and editor SDK |
| Tools, including Editor, EditorNoCommandlet, EditorAndProgram, UncookedOnly, Developer and DeveloperTool | No additional role ban |
| Program and untyped ThirdParty | No additional role ban |

The editor SDK rule covers external `UnrealEd/**` and `KismetCompiler/**`. Every other module is barred from a module's `Private/**` and separately its `Internal/**`. Its own `Public/**`, `Classes/**` and direct-root headers must also avoid those trees. Large selector sets split at 256 entries. The whole policy must fit 256 rules across languages and 256 search tables.

A reusable plugin may need an extra project-dependency ban. Review the reported plugin-to-project edges and add a separately named manual rule from the reusable plugin's module directories to the project module directories. Only the owner can classify reusability.

### Grant a sibling access to Internal

Find the exact `ue-internal-…` table targeting the intended module and containing the sibling's entire selector in its positive `from` chunk. Add just that selector to the table, for example `except_from = ["Source/GameTests/**"]`. Get owner approval in a separate policy-only change. Review the derived protection for the exception paths and rerun verification. Dead, broader or unrelated selectors fail. The grant never transfers to Private or the public surface.

For a new region, generate against the intended integrated layout and review the inventory and policy diff with the owner. Land required policy changes separately before dependent application changes. Coordinate the inventory transition with the protected integration job so each verified snapshot has live selectors. Regenerate when roots, types or selectors change. Keep both CI gates enabled.

### Generated headers and editor conditionals

`uht_generated_headers = true` applies repository-wide. A literal `#include "Hero.generated.h"` in `Hero.h` can be external on a miss only with a matching canonical stem and no tracked suffix witness anywhere, including vendor and excluded files. A concrete hit wins. Angles, paths, imports, computed uses, wrong case and other file types cannot claim this convention. Inspect observed candidates, duplicates, non-final uses, mismatches and tracked takeovers. A filename alone adds no class-specific declaration.

All conditional arms remain visible, including `WITH_EDITOR` and `WITH_EDITORONLY_DATA`. This catches dependencies that a single build may hide and can flag intentional editor-only code. Prefer a separate editor adapter. An exact expiring waiver requires prior explicit waivability and normal policy review. Generated rules default to non-waivable. Goodfence does not evaluate macros, reproduce UBT targets, validate reflection or Blueprint semantics, infer C# dependencies or enforce include-what-you-use.

## Required CI order

Use the integrated Git tree with the reviewed policy at HEAD and matching worktree bytes. Require both steps to succeed. Standalone installations run the following.

```sh
set -e
goodfence cpp-import --unreal --verify
goodfence check --ci --target origin/main
```

For a database-managed installation use the trusted fresh exports and mappings instead.

```sh
set -e
goodfence cpp-import --unreal --db ../runtime.json --db ../editor.json \
  --map-prefix /builder/Game=. --verify
goodfence check --ci --target origin/main
```

Verification rebuilds the inventory and checks coverage, declarations, selectors, rule families and ordered search. The subsequent check applies protected policy. It cannot discover a new plugin by itself.

## Development sample

The pinned MIT GASShooter revision `26295c548a19f221917e4a7232c12e763db64cb1` was measured across the tracked project in standalone mode with only Git metadata excluded. The generated fragment verified with no edits. With an empty layer baseline, 90 C++ files yielded 44 UHT candidates and 332 unresolved findings across 332 keys and 208 distinct sites. Multiple rules can report the same site. There were zero concrete forbidden keys and zero active waivers. Leaving all debt in place without a baseline would require 332 exceptions, subject to the waivability restriction above. A separate nested directive walk found no lines inside either editor guard. Findings, keys, sites and would-be waivers for each guard and their intersection were all zero. The sample provides no evidence about guard-heavy projects.
