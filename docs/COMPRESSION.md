# Advisory line compression

Goodfence accepts `off` (the default), `warn`, or `fail` under `[size]`. It rejects `enforce`. With `fail`, both findings below block the check. To opt in, keep your existing physical limits and add the following setting.

```toml
[size]
compression = "warn"
```

Moving from `off` to `warn`, or from `warn` to `fail`, tightens policy. The other way loosens policy (`goodfence-policy-loosened` in CI). Physical size failures take priority. With `warn`, compression findings never fail a check; with `fail`, they block.

## Reading the finding

`goodfence check` compares changed, size-eligible production Python, Rust, JS/TS, C/C++ and shader files (tests are skipped under `schema = 2`) with target-tip blobs. Only proven unique same-language, same-dialect (and same lowercase shader suffix) renames at 90% similarity or higher carry history; uppercase `.C` is treated as C++. Additions, copies, newly eligible files and uncertain renames get absolute assessment. With compression off there are no extra blob reads or cache fields. <!-- gf:limit -->

* `goodfence-file-compression` identifies the path at line 1, the comparison that fired, old and new measurements, projected lines and up to three dense lines to inspect. Review statement joins, collapsed calls and whether an extraction would improve readability.
* `goodfence-compression-unavailable` reports lexical failure or advisory work limits (bytes, tokens, or bracket nesting). Inspect that change manually. Required policy and source integrity checks still apply.

The hard line limit is tested first. With `schema = 2` files above it are checked for packed lines too. A quiet comparison gets an early check at the warning limit only if both physical counts fit there. The same warnings appear in text, JSON and SARIF.

| Field | Meaning |
| --- | --- |
| L, T | Physical lines and significant lexical tokens |
| Q, E | Estimated line units from tokens, width and joined statements, and units above occupied lines |
| P, C | Selected same-line semicolon separators and comma-linked calls |
| L_hat | Projected line count at the old mean token density |

`abs` flags excessive token count. `q` flags excessive estimated units (for existing files, only on token growth near a limit). For existing files near a limit (80% of the ceiling), `proj` flags projected growth, `refill` flags extra units packed into available space, and `pack`, `semi`, `comma` flag increases of at least eight in E, P or C respectively. The metric is a review aid. It cannot establish intent.

## Per-change projection bound

For a limit F, projection requires either version to reach 80% of F and token growth of at least `max(24, ceil(T_old / 100))`. With positive old counts the projection is `ceil(L_old × T_new / T_old)`. It warns above `F + s`, where **s = max(4, ceil(F / 50))**. At F = 950 this allows 19 additional projected lines. When those conditions apply, a quiet projection implies `T_new ≤ floor((F + s) × T_old / L_old)`. <!-- gf:limit -->

This per-PR bound applies only to the projection signal. Small changes may stay below the growth threshold. Removing blanks in one PR can rebase the next comparison. There is no cross-PR ledger or cumulative hiding bound.

## Shader density

WGSL, HLSL and GDShader use a token divisor and absolute multiplier of `(48, 14)`. HLSL and GDShader macro replacements have separate token streams with physical splice positions. A suffix change resets history.

For `lc = max(1, Q − E)` occupied lines, `dense` requires at least 256 tokens and either of the following conditions.

- At least 32 joins, with `2P ≥ lc` or `L ≤ limit < L + P`.
- At least eight excess units, with `T > 64 × lc` or `P ≥ max(8, ceil(lc / 16))`. <!-- gf:limit -->

Each comparison uses the same effective limit for both versions. An addition or a transition into density warns. For example, a file with 164 occupied physical lines, 1,219 tokens, no excess and 40 joins triggers at a 200-line ceiling and clears at 204. Physical size still takes precedence. <!-- gf:limit -->
