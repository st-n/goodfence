"""Seeded source cases shared by extractor and native CLI parity tests."""

import random


def mutated_case(rng: random.Random, lang: str, idx: int) -> tuple[str, bytes]:
    """Seeded grammar generator + single-mutation fuzzer across all 8 C-family languages."""
    v1 = rng.choice(["alpha", "beta", "val_x", "caf\u00e9", "item_0"])
    v2 = rng.choice(["gamma", "delta", "count", "sum_v"])
    num = rng.choice(["0", "42", "0x1f", "3.14", "1e5"])
    ext_map = {
        "rust": ".rs",
        "wgsl": ".wgsl",
        "c": ".c",
        "cpp": ".cpp",
        "csharp": ".cs",
        "swift": ".swift",
        "kotlin": ".kt",
        "jsts": rng.choice([".js", ".jsx", ".ts", ".tsx"]),
    }
    ext = ext_map[lang]
    rel = f"gen/{lang}_{idx:03d}{ext}"

    if lang == "rust":
        parts = [
            "/* outer /* inner */ */\n",
            "#[allow(dead_code)]\n" if idx % 3 == 0 else "",
            f"pub fn f_{idx}({v1}: i32, {v2}: i32) -> i32 {{\n",
            f"    let r = r#\"raw {idx}\"#;\n",
            f"    let a = {v1}.wrapping_add({v2}) + {num};\n",
            f"    let b = a * 3 + r.len() as i32;\n",
            "    if b > 0 { return b + 1 + 2; }\n",
            "    a + b\n}\n",
        ]
    elif lang == "wgsl":
        parts = [
            "/* a /* b */ c */\n",
            "diagnostic(off, derivative_uniformity);\n" if idx % 4 == 0 else "",
            f"fn f_{idx}({v1}: f32, {v2}: f32) -> f32 {{\n",
            f"    let a = {v1} * .5 + {v2};\n",
            f"    let b = a * 2.0 + 1.0;\n",
            "    return a + b;\n}\n",
        ]
    elif lang in ("c", "cpp"):
        raw_s = f'    const char* s = R"d(hi)d";\n' if lang == "cpp" else '    const char* s = "hi";\n'
        parts = [
            '#include "dep.h"\n',
            "// NOLINT(misc-unused)\n" if idx % 3 == 0 else "",
            f"int f_{idx}(int {v1}, int {v2}) {{\n",
            raw_s,
            f"    int a = {v1} * 3 + {v2} + 1;\n",
            "    return a + (int)s[0];\n}\n",
        ]
    elif lang == "csharp":
        parts = [
            "using System;\n",
            "#pragma warning disable CS0168\n" if idx % 3 == 0 else "",
            f"namespace N{idx} {{\n  public class C{idx} {{\n",
            f"    public int M{idx}(int {v1}, int {v2}) {{\n",
            f'      var s = $@"v={{{v1} + {v2}}}";\n',
            f"      return {v1} * 3 + {v2} + s.Length;\n    }}\n",
            f"    public int E{idx}(int x) => x * 2 + 1 + 3;\n  }}\n}}\n",
        ]
    elif lang == "swift":
        parts = [
            "/* nest /* in */ out */\n",
            "// swiftlint:disable line_length\n" if idx % 3 == 0 else "",
            "import Core\n",
            f"public func f_{idx}(_ {v1}: Int, _ {v2}: Int) -> Int {{\n",
            f'    let s = #"x \\#({v1} + {v2})"#\n',
            f"    let a = {v1} + {v2} + s.count\n",
            "    return a * 2 + 1\n}\n",
        ]
    elif lang == "kotlin":
        parts = [
            "package demo.p\n",
            "/* nest /* in */ out */\n",
            '@Suppress("UNUSED")\n' if idx % 3 == 0 else "",
            f"fun f_{idx}({v1}: Int, {v2}: Int): Int {{\n",
            f'    val s = """v=${{{v1} + {v2}}}"""\n',
            f"    val a = {v1} * 3 + {v2} + s.length\n",
            "    return a + 1\n}\n",
        ]
    else:  # jsts
        jsx_expr = "<T>require('./d')</T>" if ext in (".jsx", ".tsx") else "1 + 2"
        ts_ret = ": number" if ext in (".ts", ".tsx") else ""
        parts = [
            "import { dep } from './dep';\n",
            "// eslint-disable-next-line no-console\n" if idx % 3 == 0 else "",
            f"export function f_{idx}({v1}{ts_ret}, {v2}{ts_ret}){ts_ret} {{\n",
            f"  const re = /ab+c/g;\n",
            f"  const t = `x=${{{v1} + {v2}}}`;\n",
            f"  const r = dep({v1}, {v2}) + t.length + (re.test('ab') ? 1 : 0);\n",
            f"  return r + ({jsx_expr});\n}}\n",
        ]

    text = "".join(parts)
    raw = text.encode("utf-8")

    # 50% valid by construction, 50% seeded single mutations (skipping WGSL unterminated comment fatal errors)
    if idx % 2 == 1:
        mut = rng.choice(["bare_cr", "crlf", "eof_trunc", "comment_inject", "brace_mut", "str_mut"])
        if mut == "bare_cr" and lang != "wgsl":
            raw = raw.replace(b"\n", b"\r", 1)
        elif mut == "crlf":
            raw = raw.replace(b"\n", b"\r\n")
        elif mut == "eof_trunc" and lang != "wgsl":
            cut = rng.randint(max(1, len(raw) // 2), len(raw))
            raw = raw[:cut]
        elif mut == "comment_inject":
            raw = b"// injected comment\n" + raw
        elif mut == "brace_mut" and lang != "wgsl":
            raw = raw + b"\n{\n"
        elif mut == "str_mut" and lang != "wgsl":
            raw = raw + b'\n"unclosed'
    return rel, raw


def make_rs(name: str, salt: int | None) -> str:
    extra = f"    let extra = items.tag_{salt}(a, b, c, d);\n" if salt is not None else ""
    return (
        f"pub fn {name}(a: i32, b: i32, c: i32, d: i32, items: &[i32]) -> i32 {{\n"
        "    let total = (a * 3 + b * 5 + c * 7 + d * 11) + items.len() as i32;\n"
        "    let scaled = (total * 2 + (a - b) * (c + d)) + (a * 13 - b * 17);\n"
        "    let folded = (scaled + total - a + b) + (c * 19 + d * 23);\n"
        "    let mixed = (folded * 29 + scaled * 31 + total * 37) % 9973;\n"
        "    let shifted = ((mixed << 1) ^ (folded >> 1)) + (a * 47 - b * 53);\n"
        "    let accum = (shifted + mixed + folded + scaled + total) ^ (a + b);\n"
        "    let guarded = (accum | 7) + (shifted & 255) + (c * 67 - d * 71);\n"
        "    let bounded = (guarded * 13 + total * 17 + a * 19 + b * 23) % 9973;\n"
        f"{extra}"
        "    bounded + guarded + accum + scaled + total + (a ^ b ^ c ^ d)\n}\n"
    )
