# Unreal Engine module boundaries

Start at the Git root containing one `*.uproject`. Goodfence proposes ordinary C++ search tables and direct dependency rules. Review and commit them in `.goodfence/config.toml`. Checking uses the committed policy and source snapshot. Only the offline importer needs descriptors or an optional compilation database.

For `.ush` and `.usf` dependencies, configure [HLSL search profiles and virtual plugin mounts](SHADERS.md#hlsl-search-and-virtual-paths) separately. The Unreal importer does not generate shader mounts.

## First proposal

Run the standalone importer in a clean checkout that includes all project and plugin sources.

```sh gf:norun=needs-engine-project
goodfence cpp-import --unreal
```

Read the diagnostics on stderr. Stdout is a TOML fragment starting with a `# goodfence-ue-inventory-sha256=` comment. Keep that line exactly once. It covers descriptors, module names, build markers and declared types. Class names do not enter the digest.

1. Check that every project and plugin module appears with its expected type. Inspect ambiguous public names, unresolved references, concrete cross-module includes, outgoing public-header counts, the 20 headers with the most distinct importers and shortest cycle witnesses for strongly connected components.
2. With C++ enabled in a valid config, review the complete fragment. For an initial installation with a valid config and no existing C++ section, run `goodfence cpp-import --unreal --write` interactively. Otherwise prepare a reviewed edit. The writer can append compatible missing tables and refuses conflicting replacements. Keep manual rule IDs outside `ue-` and `db-`. Manual searches must stay off managed sources.
3. Inspect `git diff -- .goodfence/config.toml`, run `goodfence report --json`, and commit the reviewed rules (accept a local policy with `goodfence accept`). Import never approves policy or calls `accept`. (Upgrade existing `schema = 1` policies with `goodfence migrate --write`.)

Exit 0 means complete or equal, and that every module source and every header that it reaches was read to its end. Exit 1 means drift, missing coverage or manual review. Exit 2 means invalid input, unsafe or unstable reads, resource failure or a refused write. Never install partial output.

## What discovery covers

The importer reads checked files, including excluded paths and visible untracked files in a worktree. Ignored build products cannot supply roots. A plugin lives at the directory of its `Plugins/**/Name.uplugin`. Categories are fine. Nested plugins, duplicate names, case or Unicode aliases and competing descriptors require review. Content-only descriptors count even with no rules.

Under each owner's `Source/`, match every descriptor module to exactly one `M/M.Build.cs` with identical spelling. Category directories may precede `M`. Keep every C++ source under a single module. An undeclared `Source/ThirdParty/Lib/Lib.Build.cs` is a support library with privacy and coverage checks. A declared library retains its type. Neither Build.cs nor Target.cs runs. Check for missing markers, unknown types and hidden sources before writing.

Standalone mode leaves flat roots empty. Each source-bearing module searches its own existing directories in this order.

```text
Private → Internal → Public → Classes → module root
```

### What a build file adds

The importer reads the text of each `M.Build.cs` and never runs it. It knows a few statements completely: `Add`, `AddUnique` and `AddRange` on a list, or `=`, with nothing but written-out names in `new string[] { … }`, `new List<string> { … }` or `[ … ]`, also behind an `if`. It takes the literal names in `PublicDependencyModuleNames`, `PrivateDependencyModuleNames` and the two `…IncludePathModuleNames` lists, and the folders in `PublicIncludePaths`, `PrivateIncludePaths`, `InternalIncludePaths` and `PublicSystemIncludePaths`, from texts, `ModuleDirectory`, `PluginDirectory`, `Path.Combine`, `Path.GetFullPath` and `+`. Modules from `AddEngineThirdPartyPrivateStaticDependencies(Target, "zlib")` count as private. Every branch of an `if` or `#if` counts.

* Behind its own directories a module searches the `Public`, `Classes`, `Internal` and root directories of the modules that it names, then of those that these name as public, and last the directory above each of them. The `Internal` directory is there so that a rule can judge it.
* A quoted header that no file here has is unknown, and an unknown header blocks. If the module names modules from outside of the repository, the header belongs to the engine, and the proposal lists it in `external_headers`: `GameFramework/**` for a directory name that the repository does not use, else the exact name. Review this list. A new engine header with a new name needs a new entry.
* A private dependency is never passed on. A module sees what its own build file names, and of each of those only what they name as public. This holds for search directories and for engine headers.
* An engine header that only modules outside of the shipped game include, such as `Editor.h`, also stands in `to_external` of the `ue-editor-sdk` rule. Code that moves from an editor module into the game is blocked. If a shipped module needs such a header of the runtime, import again. `--verify` says `editor-headers` for a policy that declares one of them without that entry.
* The list `external_headers` holds for the whole project. A module whose build file is read completely and gives it nothing of the engine stands in a `ue-engine` rule that forbids it all of these headers. `--verify` says `engine-headers` if such a module asks for one and the policy lets it. A module that names any engine module, such as `Core`, can use all of them, because the text does not say which engine module has which header.
* A shipped module that sees `UnrealEd` or `KismetCompiler` gets no entries for itself, because it can ask for an editor header by its short name. Add what you reviewed by hand.
* Anything else is named and never guessed: `unread-build` with the file, the line and the list, `class` for another base class or a part of a class, `this` for a module that is given to other code, `call` for a method whose text is in another file, or `name` for a name that is written with `@`, an escape or an invisible letter. This does not stop the import. Write the names out in the build file, or add the engine headers that you reviewed to `external_headers`. An unread line never proves that something is absent. The module then keeps the narrower search, and what it does not find stays unknown.

In a very large project the wider search can reach a limit of the check. Then every module keeps its own directories, and `search-too-large` names them.

`--verify` accepts tables from before build files were read and names them with `narrow-search`. They find less, so they block more.

Quoted includes try the importer directory first. If several modules expose `Api.h`, their alphabetical order cannot decide ownership. A plausible local miss remains unresolved. Module and directory prefixes, root evidence and eligible header basenames keep even angle includes such as `<InternalApi.h>` visible. Exclusions may require exact internal names. Review external and exact generated additions individually. Resolve stale claims and avoid overlaps with local headers.

## Target-specific search with UBT

Export expanded compiler argv from a trusted build job. Request `-NoResponseFiles` where supported and inspect the result. Supply each relevant target variant, including editor and runtime. Example for a checkout built under `/builder/Game` follows.

```sh gf:norun=needs-engine-project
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

Find the exact `ue-internal-…` table targeting the intended module and containing the sibling's entire selector in its positive `from` chunk. Add just that selector to the table, for example `except_from = ["Source/GameTests/**"]`. Get owner approval (`goodfence accept` or a CI approval comment). Review the derived protection for the exception paths and rerun verification. Dead, broader or unrelated selectors fail. The grant never transfers to Private or the public surface.

For a new region, generate against the intended integrated layout and review the inventory and policy diff with the owner. Coordinate the inventory transition with the protected integration job so each verified snapshot has live selectors. Regenerate when roots, types or selectors change. Keep both CI gates enabled.

### Generated headers and editor conditionals

`uht_generated_headers = true` applies repository-wide. A literal `#include "Hero.generated.h"` in `Hero.h` can be external on a miss only with a matching canonical stem and no tracked suffix witness anywhere, including vendor and excluded files. A concrete hit wins. Angles, paths, imports, computed uses, wrong case and other file types cannot claim this convention. Inspect observed candidates, duplicates, non-final uses, mismatches and tracked takeovers. A filename alone adds no class-specific declaration.

All conditional arms remain visible, including `WITH_EDITOR` and `WITH_EDITORONLY_DATA`. This catches dependencies that a single build may hide and can flag intentional editor-only code. Prefer a separate editor adapter. An owner can approve an intentional finding for one commit with `goodfence accept`. Goodfence does not evaluate macros, reproduce UBT targets, validate reflection or Blueprint semantics, run C# or enforce include-what-you-use.

## Required CI order

Use the integrated Git tree with the reviewed policy at HEAD and matching worktree bytes. Require both steps to succeed. Standalone installations run the following.

```sh gf:norun=needs-engine-project
set -e
goodfence cpp-import --unreal --verify
goodfence check --ci --target origin/main
```

For a database-managed installation use the trusted fresh exports and mappings instead.

```sh gf:norun=needs-engine-project
set -e
goodfence cpp-import --unreal --db ../runtime.json --db ../editor.json \
  --map-prefix /builder/Game=. --verify
goodfence check --ci --target origin/main
```

Verification rebuilds the inventory and checks coverage, declarations, selectors, rule families and ordered search. The subsequent check applies protected policy. It cannot discover a new plugin by itself.

## Development sample

Standalone mode was exercised against the pinned MIT GASShooter revision `26295c548a19f221917e4a7232c12e763db64cb1` with only Git metadata excluded. The generated fragment verified with no edits, surfacing UHT generated-header candidates and unresolved includes, while finding zero concrete forbidden keys and zero nested editor-guard directives. That single project does not provide evidence about guard-heavy Unreal codebases.
