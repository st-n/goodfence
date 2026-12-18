# Unity assembly boundaries

Use the repository root containing `Assets/` as the Unity project root. Start with C# enabled in an existing `.goodfence/config.toml`. The six-language `auto` selection includes C#. Review the proposed policy before installing it.

```sh gf:norun=needs-engine-project
goodfence unity-import --root ./Game
cd Game
goodfence unity-import --write
goodfence report --json
```

The offline proposal writes TOML to stdout and bounded inventory diagnostics to stderr. Interactive `--write` appends compatible missing tables, preserves existing settings and leaves an identical configuration untouched. Conflicts require manual review. It never updates pins, waivers, variants or baseline debt. Review and commit the configuration separately from source changes. Resolver activation requires policy-only review.

Require **both** checks in CI with a trusted checker and a protected target ref.

```sh gf:norun=needs-engine-project
goodfence unity-import --verify
goodfence check --ci --target origin/main
```

Verification reconstructs ownership from pinned HEAD and checks the complete managed family, Unity activation and matching worktree policy bytes and modes. Exit 0 means success, 1 means drift, review or policy capacity issues, and 2 means invalid usage, invalid inputs, resource exhaustion or refused publication. The second command enforces dependencies and ownership transitions on the prospective merge tree. Missing assembly identities remain debt even when verification succeeds.

## What compiles as runtime

`[layers.csharp] unity = true` activates ownership discovery. The nearest ancestor `.asmdef` or `.asmref` owns a script. A reference extends another assembly by exact name or `GUID:` plus 32 hex digits. Nested markers override parents. Unowned scripts use `Assembly-CSharp` or, under an exact `Editor` directory, `Assembly-CSharp-Editor`.

All Unity scripts under `Assets/` and `Packages/` participate, including vendor and generated `.g.cs` files. Unity ignores components starting with a dot or ending in `~`. Local `file:` package paths resolve from `Packages/` inside the snapshot. No host package cache, project code or version expression is executed.

Runtime is the default source role. Only compilation evidence removes it.

| Evidence | Source role |
| --- | --- |
| Predefined editor assembly or exactly `includePlatforms = ["Editor"]` | `editor` |
| A complete trimmed `UNITY_INCLUDE_TESTS` constraint or legacy `TestAssemblies` designation | `tests` |
| Both proofs | `editor` and `tests` |

Ungrouped scripts also have `default`. A `Tests` folder, a name such as `GameTests` or a TestRunner reference cannot exempt a runtime source. Destination sensitivity additionally follows exact `Editor` and `Tests` directory and assembly-name components, and assembly names ending in `Tests`. An explicit runtime assembly's `Editor/` child can be both a runtime source and a sensitive editor destination.

The four managed `unity-` rules prohibit runtime dependencies on editor code, test code, editor APIs and test APIs. They include descriptors, scripts and precompiled DLL references. No exceptions or waivers are generated. Keep the family intact. Manual rules can add restrictions, including for scripts outside the Unity roots. The legacy C# namespace cycle graph remains separate.

## Guards and dependency evidence

The scanner recognizes `nunit.framework.dll` in `precompiledReferences` as a built-in external dependency. A runtime reference triggers `unity-runtime-no-test-sdk` without an `external_assemblies` entry.

```csharp
#if UNITY_EDITOR && FEATURE
using UnityEditor;
#endif
```

A proven guard changes the runtime source role to editor at that site only. Positive identifiers, parentheses and `&&` are supported. A sibling `#else` or `#elif` invalidates that group's proof. Negation, disjunction and comparisons provide no proof. A real `#define UNITY_EDITOR` or `#undef UNITY_EDITOR` anywhere in the file invalidates every such guard. All arms remain visible.

The scanner follows using directives, scoped aliases, qualified names, global usings within an assembly and partial declarations. Unknown directives, absolute names and missing GUIDs can produce unresolved debt. Configure `external_namespaces` and `external_assemblies` for known dependencies. External keys use `ns:`, `asm:` and `dll:`. A selector cannot classify an unknown owner. Reflection, overload binding, implicit generated usings, source generators, MSBuild and local DLL resolution are outside coverage.

## Reviewing ownership changes

When the target activates Unity, the checker compares surviving scripts and markers using target settings on both trees. It protects runtime source membership, editor and test destinations and any extra roles used by target predicates. Ordinary additions, deletions and stable-role edits need no receipt.

1. Isolate role losses to project descriptor or metadata changes. A unique, byte-identical script move that causes a measured loss is the only script exception.
2. Run the protected-target check. Inspect the lost roles and paths. For an intentional change, copy the expected line to the very start of `.goodfence/config.toml`, replacing a previous first-line receipt. Preserve every remaining byte and change no other policy file.
3. Commit the isolated change and re-run both checks. A valid acknowledgment prints `[OWNER REVIEW REQUIRED]`. Ordinary prospective enforcement still applies.

The line is `# goodfence-unity-transition-sha256=<64 lowercase hex digits>`. Its digest covers UTF-8 compact ASCII JSON `["unity-transition/1",target_commit,rows]`. Each sorted row holds old path, new path, sorted lost source roles and sorted lost destination roles. A changed target can invalidate the receipt. Missing or stale receipts fail integrity. Unrelated edits fail policy isolation. Invalid target metadata requires separate reviewed repair.

Configure mandatory code-owner approval on the repository host. Replace the example team with your actual maintainers.

```text
/.goodfence/config.toml @example/architecture
*.asmdef @example/architecture
*.asmref @example/architecture
*.asmdef.meta @example/architecture
/Packages/manifest.json @example/architecture
```

The checker validates isolation and acknowledgment. The repository host authenticates approvers and enforces their review.
