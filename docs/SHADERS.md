# Shader boundaries

Select shader languages explicitly in `.goodfence/config.toml`. The default `auto` selects Rust, Python, C/C++, C#, JS/TS and mobile. Keep the IDs you need when adding shaders. Explicit `hlsl` and `gdshader` tables require at least one matching `[[layers.forbid]]` rule.

| ID | Physical files | Dependency syntax |
| --- | --- | --- |
| `wgsl` | `.wgsl`, `.wesl` | WESL imports and qualified uses, naga_oil directives |
| `hlsl` | `.hlsl`, `.hlsli`, `.ush`, `.usf`, `.fxh`, `.cginc`, `.compute` | `#include`, `#include_with_pragmas` |
| `gdshader` | `.gdshader`, `.gdshaderinc` | Quoted and `res://` includes |

Suffix matching ignores case. Rule selectors and graph nodes use the physical repository path. Run `goodfence report --json` to see file counts, workspace cycles, unresolved references and per-rule evidence. Checks require full rule coverage.

**Not read:** shader code inside other files, which is ShaderLab `.shader` for `hlsl` and Godot resources and scenes (`.tres`, `.tscn`) for `gdshader`. No rule and no limit sees it. Checks count such files in `[NOT JUDGED] goodfence cannot read: …`, whether or not a Godot file has a shader inside. Move the code into a file from the table to have it checked.

A broken line ends no file. The check reports the first fault and still follows every include behind it, because a compiler skips a broken line in a branch that it does not take.

## WGSL, WESL and naga_oil

For a voxel-engine tree with shaders under `crates/backend_wgpu/shaders`, a rule can keep shared traversal code independent of a rendering pass.

```toml
languages = ["rust", "python", "cpp", "csharp", "jsts", "mobile", "wgsl"]

[layers.wgsl]
package_root = "crates/backend_wgpu/shaders"

[[layers.forbid]]
id = "traversal-no-raymarch"
langs = ["wgsl"]
from = ["crates/backend_wgpu/shaders/common*.wgsl"]
to = ["crates/backend_wgpu/shaders/raymarch_64tree.wgsl"]
reason = "Shared traversal code must remain independent of the rendering pass."
```

Bare WGSL has no import syntax. Goodfence measures each file once. Rust `include_str!`, `concat!` and application-specific concatenation create no shader edges. Keep compiler validation for the assembled programs.

WESL 0.5 imports can use `package`, `self`, repeated `super`, grouped leaves, aliases and public bindings. The empty module maps to `package.wesl` then `package.wgsl`. Other modules also prefer `.wesl`. Excess ascent is unresolved. A terminal `*` is a Goodfence extension. If `package::math::x` names both a module and an item exported by `math`, both are owners. Re-exports point to the facade, whose own imports are checked separately.

Use `[[layers.wgsl.package]]` with `name` and `root` for a named local package. List reviewed package names in `external_packages` under `[layers.wgsl]`. No package manager runs. The scanner indexes `#define_import_path` before resolving naga_oil `#import` groups and inline qualified uses, including unimported paths. The longest whole-segment provider wins. Quoted imports are relative to the importer. Conflicting providers invalidate measurement.

## HLSL search and virtual paths

Use repository-relative roots that exist in the snapshot. An Unreal plugin can supply a virtual mount explicitly.

```toml
languages = ["cpp", "hlsl"]

[layers.hlsl]
include_roots = ["Shaders/Public"]
external_includes = ["UnityCG.cginc", "/Engine/Generated/**"]

[[layers.hlsl.search]]
id = "game"
from = ["Shaders/Game/**"]
quote_roots = ["Shaders/Private"]
include_roots = ["Shaders/Public", "Shared/Shaders"]

[[layers.hlsl.mount]]
prefix = "/Plugin/Water"
root = "Plugins/Water/Shaders"

[[layers.forbid]]
id = "water-private"
langs = ["hlsl"]
from = ["Shaders/Game/**"]
to = ["Plugins/Water/Shaders/Private/**"]
reason = "Game shaders may use only the public plugin interface."
```

Each eligible source starts under every matching profile, falling back to the flat roots. Reached headers inherit that profile, even for excluded, extensionless or `.inc` files. Angle includes search ordered include roots. A quoted include first tries the importer's own directory. On an exact miss, Goodfence retains all ancestor-directory hits **and** the first hit in ordered quote and include roots. One growing ancestor set per file and profile keeps search polynomial through diamonds and cycles. Case-fold alternatives on a miss remain candidates.

Virtual operands use whole-component mounts exclusively. `Assets` and `Packages/<pkg>` default to snapshot paths. Mounts cannot overlap. Missing headers stay unresolved unless an explicit external name or final `/**` prefix matches. Local owners take precedence. Macros remain unexpanded and all conditional arms count. In reports, ShaderLab `.shader` files selected by an HLSL rule appear in `uncovered_files` (`Uncovered file:` in text output) and in `[NOT JUDGED]` on stderr.

## Godot

```toml
languages = ["gdshader"]

[layers.gdshader]
project_root = "game"

[[layers.forbid]]
id = "common-no-effects"
langs = ["gdshader"]
from = ["game/common/**"]
to = ["game/effects/**"]
reason = "Shared functions must compile without effect-specific inputs."
```

`res://common/math.gdshaderinc` maps to `game/common/math.gdshaderinc`. Quoted relative paths can ascend within the project root. A `res://` path can do the same: `res://common/../shared/x` is `res://shared/x`. Every component is checked before collapsing `..`. Escapes, blocked paths, host paths and other URI schemes fail integrity. Missing or computed operands retain unresolved evidence. Editor caches are outside coverage.

## Reading measurements

Each selected ID produces a `<lang>:workspace` graph. Dependency-only bridges can close cycles but receive no structural credit. Tests still count for size and dependencies. Production clone seeds are isolated by shader language. Suppression counts include WGSL `diagnostic(off, …)` and HLSL warning-disable codes. Cycle gates stay advisory unless explicitly enabled.

Opt into [compression warnings](COMPRESSION.md) with `compression = "warn"` under `[size]`. Physical line limits (default `2,500` lines) still apply independently. <!-- gf:limit -->
