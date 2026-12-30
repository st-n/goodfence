# Unity assembly boundaries

Use the repository root containing `Assets/` as the Unity project root. `--write` needs C# enabled in `.goodfence/config.toml`. The six-language `auto` selection includes C#. Review the proposed policy before installing it.

```sh gf:norun=needs-engine-project
goodfence unity-import --root ./Game
cd Game
goodfence unity-import --write
goodfence report --json
```

The offline proposal writes the TOML tables that the policy lacks to stdout and bounded inventory diagnostics to stderr. Interactive `--write` appends compatible missing tables, preserves existing settings and leaves an identical configuration untouched. Conflicts require manual review, and a run that is cut off leaves the old file. It never approves policy. Review and commit `.goodfence/config.toml` (or accept a local policy with `goodfence accept`).

Require **both** checks in CI with a trusted checker and a protected target ref.

```sh gf:norun=needs-engine-project
goodfence unity-import --verify
goodfence check --ci --target origin/main
```

Verification reconstructs ownership from pinned HEAD and checks the complete managed family, Unity activation and matching worktree policy bytes and modes. Exit 0 means success, 1 means drift, review or policy capacity issues, and 2 means invalid usage, invalid inputs, resource exhaustion or refused publication. The second command enforces dependencies and assembly role changes on the prospective merge tree. Missing assembly identities remain unresolved even when verification succeeds.

Diagnostics also name scripts whose role is not certain:

- An `.asmref` that joins an assembly from outside the repository, for example `UnityEditor`. Its scripts count as runtime code, so rules with `from_role = "editor"` skip them. Name an assembly of your own instead.
- Scripts that count as runtime **and** as editor code, for example in `Assets/Plugins/Editor` below an `.asmdef` in `Assets/Plugins`. Unity compiles them for the editor since 2022.2 and into the assembly before that. Rules for both roles apply. An `.asmdef` in the `Editor` folder itself decides it.

## What compiles as runtime

`[layers.csharp] unity = true` activates ownership discovery. The nearest ancestor `.asmdef` or `.asmref` owns a script. A reference extends another assembly by exact name or `GUID:` plus 32 hex digits. Nested markers override parents. Unowned scripts use `Assembly-CSharp` or, under `Editor/`, in any case, `Assembly-CSharp-Editor`.

All Unity scripts under `Assets/` and `Packages/` participate, including vendor and generated `.g.cs` files. Unity ignores components starting with a dot or ending in `~`. Local `file:` package paths resolve from `Packages/` inside the snapshot. No host package cache, project code or version expression is executed.

Runtime is the default source role. Only compilation evidence removes it.

| Evidence | Source role |
| --- | --- |
| Predefined editor assembly or any-case `includePlatforms=["Editor"]` | `editor` |
| A complete trimmed `UNITY_INCLUDE_TESTS` constraint or legacy `TestAssemblies` designation | `tests` |
| Both proofs | `editor` and `tests` |

Ungrouped scripts also have `default`. A `Tests` folder, a name such as `GameTests` or a TestRunner reference cannot exempt a runtime source. Destination sensitivity follows `Editor` (any case) and exact `Tests` directories, `Editor`/`Tests` assembly-name parts and names ending `Tests`. An explicit runtime assembly's `Editor/` child can be both a runtime source and a sensitive editor destination.

The four managed `unity-` rules prohibit runtime dependencies on editor code, test code, editor APIs and test APIs. They include descriptors, scripts and precompiled DLL references. No exceptions are generated. Keep the family intact. Manual rules can add restrictions, including for scripts outside the Unity roots. The C# namespace cycle graph remains separate.

## Guards and dependency evidence

The scanner recognizes `nunit.framework.dll` in `precompiledReferences` as a built-in external dependency. A runtime reference triggers `unity-runtime-no-test-sdk` without an `external_assemblies` entry.

```csharp
#if UNITY_EDITOR && FEATURE
using UnityEditor;
#endif
```

A proven guard changes the runtime source role to editor at that site only. Positive identifiers, parentheses and `&&` are supported. A sibling `#else` or `#elif` invalidates that group's proof. Negation, disjunction and comparisons provide no proof. A real `#define UNITY_EDITOR` or `#undef UNITY_EDITOR` anywhere in the file invalidates every such guard. All arms remain visible.

The scanner follows using directives, scoped aliases, qualified names, global usings within an assembly and partial declarations. Unknown directives, absolute names and missing GUIDs can leave imports unresolved. For a new `using` that no known namespace declaration or package explains, goodfence warns once per file and imported namespace (`goodfence-csharp-using-unexplained`). Configure `external_namespaces` and `external_assemblies` for known dependencies. Rules name them as `ns:`, `asm:` or `dll:`. A selector cannot classify an unknown owner. Reflection, overload binding, implicit generated usings, source generators, MSBuild and local DLL resolution are outside coverage.

## Reviewing ownership changes

When `[layers.csharp] unity = true` is active on the target branch, `goodfence check` checks three things on every change:

1. **Role loss from assembly edits:** A script may move into an `Editor` assembly as long as every rule for roles still covers it. If changing an `.asmdef`, `.asmref`, or `Packages/manifest.json` gives surviving scripts another role so a role-based `[[layers.forbid]]` rule (`from_role` or `to_role`) no longer covers them, `goodfence check` fails with `goodfence-layer-forbidden` (`files out of reach of <rule-id>`) naming the affected files. An owner reviews the change and approves it with `goodfence accept` (or a CI approval comment).
2. **Broken Unity metadata:** Invalid or unreadable `.asmdef`, `.asmref`, or `Packages/manifest.json` files fail `goodfence check` with `goodfence-layer-input-integrity`.
3. **Policy integrity:** Loosening `[layers.csharp]` or editing any `unity-*` rule fails (`goodfence-policy-loosened` or `goodfence-policy-invalid`), and `goodfence unity-import --verify` checks that Unity activation, all four managed rules, and the worktree policy match `HEAD`.

Configure mandatory code-owner approval on the repository host (and optionally add the descriptor globs to `protected_globs` in `.goodfence/config.toml`). Replace the example team with your actual maintainers.

```text
/.goodfence/config.toml @example/architecture
*.asmdef @example/architecture
*.asmref @example/architecture
*.asmdef.meta @example/architecture
/Packages/manifest.json @example/architecture
```

The checker flags role losses, metadata errors and policy loosening; the repository host authenticates approvers and enforces their review.
