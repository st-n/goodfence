"""Wave 2 Lane F differential parity oracle tests (`T1b`, `QA-M1-3`, `1/2/16/17` clone boundaries).

Compares native Rust `goodfence_native::cfamily::extract_cfamily` directly against CPython 3.14.x (Unicode 16.0.0)
`goodfence.facts.collect_facts` across:
1. Synthetic corpus covering all 8 C-family languages + raw delimiters, nested comments, JS/TS
   templates/regex/BraceReplay, bare CR, Unicode, malformed EOF, skips, suppressions, and
   `.ts` vs `.tsx` `<T>require("./dep")` (`QA-M1-3`).
2. Real `voxel-engine` Rust and WGSL files.
3. Seeded grammar mutation batch (`>= 200` cases per language, `>= 1,600` total) with `ddmin` shrinker.
4. Clone seed frequency boundaries (`1, 2, 16, 17`) and 17-copy exact collapse.
"""

from __future__ import annotations

import json
import os
import posixpath
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
RUST_DIR = REPO_ROOT / "rust"
SRC_DIR = REPO_ROOT / "src"
VOXEL_REPO = REPO_ROOT.parent / "voxel-engine"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cfamily_cases import make_rs, mutated_case
from goodfence.clones import detect_clones
from goodfence.config import GoodfenceConfig
from goodfence.facts import _scan_inputs, collect_facts
from goodfence.langs._cfamily import is_test_path
from goodfence.langs.cpp import _structural as _cpp_structural, cpp_dialect
from goodfence.langs.csharp import _csharp_facts
from goodfence.langs.jsts import _jsts_facts
from goodfence.langs.mobile import _mobile_facts
from goodfence.langs.rust import _code as _rust_code, _graph_requests, _ident as _rust_ident, _is_test_rs, _production as _rust_production, scan_rust
from goodfence.langs.shaders import shader_facts, shader_tokens
from goodfence.model import DETECTOR_VERSION, FuncInfo

_TEST_BINARY_CACHE: Path | None = None


def _get_rust_test_binary(target: Path | None = None) -> Path:
    global _TEST_BINARY_CACHE
    if _TEST_BINARY_CACHE is not None and _TEST_BINARY_CACHE.exists():
        return _TEST_BINARY_CACHE
    proc = subprocess.run(
        [
            "cargo",
            "test",
            "--manifest-path",
            str(RUST_DIR / "Cargo.toml"),
            "--locked",
            *(["--target-dir", str(target)] if target else []),
            "--lib",
            "--no-run",
            "--message-format=json",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    exe = None
    for line in proc.stdout.splitlines():
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") == "compiler-artifact" and msg.get("target", {}).get("name") == "goodfence_native":
            if msg.get("executable"):
                exe = Path(msg["executable"])
    assert exe is not None and exe.exists(), f"failed to locate goodfence_native test binary: {proc.stderr}"
    _TEST_BINARY_CACHE = exe
    return exe


def _dialect_for_path(rel: str) -> str:
    ext = posixpath.splitext(rel)[1].lower()
    return {
        ".rs": "Rust",
        ".toml": "Rust",
        ".wgsl": "Wgsl",
        ".wesl": "Wgsl",
        ".c": "C",
        ".cc": "Cpp",
        ".cpp": "Cpp",
        ".cxx": "Cpp",
        ".h": "Cpp",
        ".hh": "Cpp",
        ".hpp": "Cpp",
        ".cs": "CSharp",
        ".swift": "Swift",
        ".kt": "Kotlin",
        ".kts": "Kotlin",
        ".js": "JavaScript",
        ".mjs": "JavaScript",
        ".cjs": "JavaScript",
        ".jsx": "Jsx",
        ".ts": "TypeScript",
        ".mts": "TypeScript",
        ".cts": "TypeScript",
        ".tsx": "Tsx",
    }[ext]


def _role_for_path(rel: str, dialect: str) -> str:
    if dialect == "Rust" and posixpath.basename(rel) == "Cargo.toml":
        return "Manifest"
    is_test = _is_test_rs(rel) if dialect == "Rust" else is_test_path(rel)
    return "Test" if is_test else "Production"


def run_rust_batch(entries: dict[str, bytes]) -> dict[str, dict[str, Any]]:
    exe = _get_rust_test_binary()
    with tempfile.TemporaryDirectory() as td:
        in_p = Path(td) / "in.jsonl"
        out_p = Path(td) / "out.jsonl"
        lines = []
        for rel, raw in entries.items():
            dialect = _dialect_for_path(rel)
            role = _role_for_path(rel, dialect)
            lines.append(
                json.dumps(
                    {
                        "raw_path": rel,
                        "dialect": dialect,
                        "role": role,
                        "bytes_hex": raw.hex(),
                    },
                    separators=(",", ":"),
                )
            )
        in_p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        env = {**os.environ, "GF_CFAMILY_BATCH_IN": str(in_p), "GF_CFAMILY_BATCH_OUT": str(out_p)}
        proc = subprocess.run(
            [str(exe), "--exact", "cfamily::ng_f_tests::cfamily_parity_bridge", "--nocapture"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"rust parity bridge failed:\n{proc.stdout}\n{proc.stderr}"
        out: dict[str, dict[str, Any]] = {}
        for ln in out_p.read_text(encoding="utf-8").splitlines():
            row = json.loads(ln)
            assert row["ok"], f"rust extract_cfamily error for {row['raw_path']}: {row['error']}"
            out[row["raw_path"]] = row["facts"]
        return out


def _py_raw_imports_and_errors(rel: str, raw: bytes, role: str, lang: str) -> tuple[list[tuple[int, str, str, bool]], list[tuple[str, int, str, str]]]:
    """Extract per-file raw imports and errors directly from Python's language frontend."""
    if role != "production":
        if lang == "wgsl":
            if b"\x00" in raw:
                return [], [("nul-byte", 0, "", "")]
            try:
                text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            except UnicodeDecodeError:
                return [], [("invalid-utf8", 0, "", "")]
            try:
                shader_tokens("wgsl", text)
            except ValueError as exc:
                return [], [("engine-syntax", 0, "", str(exc))]
        return [], []

    if lang == "wgsl":
        if b"\x00" in raw:
            return [], [("nul-byte", 0, "", "")]
        try:
            text = raw.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        except UnicodeDecodeError:
            return [], [("invalid-utf8", 0, "", "")]
        try:
            f = shader_facts("wgsl", text)
        except ValueError as exc:
            return [], [("engine-syntax", 0, "", str(exc))]
        imps = [
            (op.args[0], op.tag, op.args[2], False)
            for op in f.layer_ops
            if op.tag in ("oil-import", "wesl-import")
        ]
        errs = sorted((e.cause, e.line_or_none or 0, "", "") for e in f.errors)
        return imps, errs

    text = raw.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    ext = posixpath.splitext(rel)[1].lower()

    if lang == "rust":
        prod = _rust_production(_rust_code(text), text)
        imps: list[tuple[int, str, str, bool]] = []
        for kind, line, segs in _graph_requests(prod):
            if kind == "use":
                imps.append((line, "use", "::".join(segs), False))
            elif kind == "path" and len(segs) >= 2:
                imps.append((line, "path", "::".join(segs), False))
        # Also collect `mod <ident>;` declarations to match Rust `extract_rust_imports`
        n = len(prod)
        for idx, tok in enumerate(prod):
            if tok.raw == "mod" and idx + 2 < n and prod[idx + 1].kind in ("IDENT", "RAW_IDENT") and prod[idx + 2].raw == ";":
                imps.append((tok.line, "mod", _rust_ident(prod[idx + 1]), False))
        imps.sort()
        return imps, []

    if lang == "cpp":
        _, _, _, _, graph_ops = _cpp_structural(rel, text, cpp_dialect(rel))
        return [(op.args[0], "include", op.args[1], False) for op in graph_ops], []

    if lang == "csharp":
        f = _csharp_facts(text)
        return [(op.args[1], "using", op.args[0], False) for op in f.graph_ops], []

    if lang in ("swift", "kotlin"):
        f = _mobile_facts(text, lang)
        return [(op.args[1], "import", op.args[0], False) for op in f.graph_ops], []

    if lang == "jsts":
        f = _jsts_facts(text, ext, True, True)
        imps = []
        for op in f.layer_ops:
            if op.form == "js-import":
                spec = op.literal_or_none if op.literal_or_none is not None else op.operand
                imps.append((op.line, "import", spec, op.provenance == "type-only"))
            elif op.form == "js-export":
                spec = op.literal_or_none if op.literal_or_none is not None else op.operand
                imps.append((op.line, "export", spec, op.provenance == "type-only"))
            elif op.form == "js-load":
                kind = "dynamic-import" if op.provenance == "import" else op.provenance
                spec = op.literal_or_none if op.literal_or_none is not None else "<computed>"
                imps.append((op.line, kind, spec, False))
        errs = sorted((e.cause, e.line_or_none or 0, "", "") for e in f.errors)
        return imps, errs

    return [], []


def _normalize_py_record(
    rec: dict[str, Any],
    py_funcs: list[FuncInfo],
    raw: bytes,
) -> dict[str, Any]:
    supps = sorted(
        [(s["line"], s["kind"], s["lint"]) for s in rec["suppressions"]],
    )
    skips = sorted(
        [
            (
                s["rule"],
                s["line"],
                s["actual"] if s["rule"] == "goodfence-bare-cr" else f"{s['symbol']}\t{s['actual']}",
            )
            for s in rec["skips"]
        ]
    )
    rel = rec["path"]
    seeds_by_key: dict[tuple[str, int, int], list[int]] = {}
    for fn in py_funcs:
        sym = fn.fn_id[len(rel):] if fn.fn_id.startswith(rel) else fn.fn_id
        seeds_by_key[(sym, fn.line, fn.body_tokens)] = [int.from_bytes(st.key, "big") for st in fn.stmts]

    funcs = [
        {
            "symbol": f["symbol"],
            "start_line": f["start_line"],
            "end_line": f["end_line"],
            "statement_count": f["statement_count"],
            "body_tokens": f["body_tokens"],
            "clone_weight": f["clone_weight"],
            "body_digest": f["body_digest"],
            "seed_hashes": seeds_by_key[(f["symbol"], f["start_line"], f["body_tokens"])],
        }
        for f in rec["functions"]
    ]
    raw_imps, raw_errs = _py_raw_imports_and_errors(rel, raw, rec["role"], rec["language"])
    rec_errs = sorted(
        (e["cause"], 0 if e["line"] is None else int(e["line"]), e["rule"], e["detail"])
        for e in rec["errors"]
    )
    all_errs = sorted(set(rec_errs) | set(raw_errs))
    return {
        "content_sha256": rec["content_sha256"],
        "line_count": rec["line_count"],
        "token_count": rec["token_count"],
        "functions": funcs,
        "suppressions": supps,
        "skips": skips,
        "imports": sorted(raw_imps) if rec["language"] == "rust" else raw_imps,
        "errors": all_errs,
    }


def _normalize_rs_facts(facts: dict[str, Any], lang: str, py_computed_mask: list[bool] | None = None) -> dict[str, Any]:
    supps = sorted(
        [(d["line"], d["rule"], d["detail"]) for d in facts["directives"] if d["kind"] == "suppression"]
    )
    skips = sorted(
        [(d["rule"], d["line"], d["detail"]) for d in facts["directives"]
         if d["kind"] == "skip" and d["rule"] != "goodfence-test-skip-exempt"]
    )
    funcs = [
        {
            "symbol": b["symbol"],
            "start_line": b["start_line"],
            "end_line": b["end_line"],
            "statement_count": b["statement_count"],
            "body_tokens": b["body_tokens"],
            "clone_weight": b["clone_weight"],
            "body_digest": b["body_digest"],
            "seed_hashes": b["seed_hashes"],
        }
        for b in sorted(facts["bodies"], key=lambda b: (b["symbol"], b["start_line"], b["end_line"], b["body_digest"]))
    ]
    imps = []
    for idx, imp in enumerate(facts["imports"]):
        if imp["scope"] not in ("Module", "LayerOnly") or imp["kind"] in ("inline", "namespace", "package"):
            continue  # Additional layer requests and the names of modules are no imports.
        if imp["is_type_only"] or imp["kind"] == "dynamic-import":
            assert imp["scope"] == "LayerOnly", imp  # These load nothing, or load later.
        spec = imp["raw_spec"]
        if py_computed_mask is not None and idx < len(py_computed_mask) and py_computed_mask[idx]:
            spec = "<computed>"
        imps.append((imp["line"], imp["kind"], spec, imp["is_type_only"]))
    if lang == "rust":
        imps.sort()
    errs = sorted(
        (e["cause"], int(e["line"]), e["rule"], e["detail"])
        for e in facts["errors"]
    )
    return {
        "content_sha256": facts["content_sha256"],
        "line_count": facts["line_count"],
        "token_count": facts["token_count"],
        "functions": funcs,
        "suppressions": supps,
        "skips": skips,
        "imports": imps,
        "errors": errs,
    }


def compare_files_against_python(files: dict[str, bytes], langs: list[str]) -> list[tuple[str, str, Any, Any]]:
    _, py_records = collect_facts(files=files, langs=langs, detector=DETECTOR_VERSION)
    snap, _, _, _ = _scan_inputs(None, files, langs, GoodfenceConfig(), None)
    py_funcs_by_path: dict[str, list[FuncInfo]] = {}
    for fn in snap.functions:
        py_funcs_by_path.setdefault(fn.rel_path, []).append(fn)
    py_by_path = {r["path"]: r for r in py_records}
    rs_by_path = run_rust_batch(files)

    diffs: list[tuple[str, str, Any, Any]] = []
    for rel in sorted(files):
        assert rel in py_by_path, f"Python missing {rel}"
        assert rel in rs_by_path, f"Rust missing {rel}"
        rec = py_by_path[rel]
        py_n = _normalize_py_record(rec, py_funcs_by_path.get(rel, []), files[rel])
        computed_mask = [imp[2] == "<computed>" for imp in py_n["imports"]] if rec["language"] == "jsts" else None
        rs_n = _normalize_rs_facts(rs_by_path[rel], rec["language"], computed_mask)
        for field in ("content_sha256", "line_count", "token_count", "functions", "suppressions", "skips", "imports", "errors"):
            if py_n[field] != rs_n[field]:
                diffs.append((rel, field, py_n[field], rs_n[field]))
    return diffs


def _ddmin_bytes(raw: bytes, rel: str, lang: str, target_field: str) -> bytes:
    """Minimal byte-level delta-debugger for shrinking any differential mismatch."""
    def fails(cand: bytes) -> bool:
        try:
            d = compare_files_against_python({rel: cand}, [lang])
            return any(f == target_field for _, f, _, _ in d)
        except Exception:
            return False

    cur = raw
    n = 2
    while len(cur) >= 2:
        chunk = max(1, len(cur) // n)
        reduced = False
        for start in range(0, len(cur), chunk):
            cand = cur[:start] + cur[start + chunk :]
            if cand and fails(cand):
                cur = cand
                n = max(n - 1, 2)
                reduced = True
                break
        if not reduced:
            if n >= len(cur):
                break
            n = min(len(cur), n * 2)
    return cur


def test_python_version_314_and_static_safety() -> None:
    version = subprocess.check_output(["python3.14", "-I", "-S", "-V"], text=True)
    assert re.fullmatch(r"Python 3\.14\.\d+", version.strip()), version
    unidata = subprocess.check_output(["python3.14", "-I", "-S", "-c", "import unicodedata;print(unicodedata.unidata_version)"], text=True)
    assert unidata.strip() == "16.0.0", unidata
    cf_files = sorted((RUST_DIR / "src" / "cfamily").glob("*.rs"))
    assert len(cf_files) >= 5
    for p in cf_files:
        txt = p.read_text(encoding="utf-8")
        assert "#![forbid(unsafe_code)]" in txt, f"missing #![forbid(unsafe_code)] in {p}"
        assert not re.search(r"\bunsafe\s*(\{|fn\b|impl\b|trait\b|extern\b)", txt), f"unsafe in {p}"
        assert "Command::new" not in txt and "std::process::Command" not in txt, f"Command in {p}"


def test_synthetic_corpus_all_8_cfamily_languages_zero_diffs() -> None:
    files: dict[str, bytes] = {
        # Rust: raw strings, nested block comments, #[cfg(test)], #[allow], r#ident, Unicode, malformed EOF
        "crates/demo/Cargo.toml": b'[package]\nname = "demo"\nversion = "0.1.0"\n',
        "crates/demo/src/lib.rs": (
            "/* outer /* nested */ comment */\n"
            "use crate::util::{self, r#match as m};\n"
            "#[allow(dead_code, clippy::too_many_arguments)]\n"
            "#[cfg_attr(feature = \"x\", expect(unused_variables))]\n"
            "pub fn compute(a: i32, b: i32) -> i32 {\n"
            "    let raw = r##\"hello \"# world\"##;\n"
            "    let bstr = br#\"bytes\"#;\n"
            "    let ch = '\\u{1F600}';\n"
            "    let caf\u00e9 = a.wrapping_mul(3).wrapping_add(b);\n"
            "    let res = caf\u00e9.wrapping_add(raw.len() as i32 + bstr.len() as i32);\n"
            "    res + (ch as i32)\n"
            "}\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn hidden() { let x = 1 + 2 + 3 + 4; assert_eq!(x, 10); }\n"
            "}\n"
        ).encode("utf-8"),
        "crates/demo/src/eof.rs": b"pub fn partial(x: i32) -> i32 { let y = x + 1 + 2 + 3; \"unterminated",
        "crates/demo/tests/skip_test.rs": (
            b"#[test]\n#[ignore]\nfn bad_skip() {}\n"
            b"#[test]\n#[ignore = \"reproducer: bug-1\"]\nfn ok_repro() {}\n"
            b"#[test]\n#[cfg_attr(unix, ignore)]\nfn bad_cfg_ignore() {}\n"
        ),
        # WGSL / WESL: nested block comments, diagnostic(off, ...), @diagnostic, #import, bare CR
        "shaders/common.wgsl": (
            b"/* outer /* inner */ end */\n"
            b"diagnostic(off, derivative_uniformity);\n"
            b"@diagnostic(off, foo.bar)\n"
            b"fn shade_helper(v: f32) -> f32 {\n"
            b"    let k = v * .5 + 1.0;\n"
            b"    return k + v * 2.0;\n"
            b"}\n"
        ),
        "shaders/main.wesl": (
            b"#import bevy::pbr::mesh_view_bindings\n"
            b"import package::common::shade_helper;\n"
            b"fn shade_main(v: f32) -> f32 {\n"
            b"    let r = shade_helper(v) + 0.5;\n"
            b"    return r * 2.0 + v;\n"
            b"}\n"
        ),
        # C & C++: raw strings, #if 0, NOLINT, #pragma, bare CR, operator overload, template
        "native/c_unit.c": (
            b"#include \"inc.h\"\n"
            b"// NOLINT(bugprone-narrowing)\n"
            b"int run_c(int x) {\n"
            b"    int y = x * 3 + 1;\n"
            b"    return y + x * 2;\n"
            b"}\n"
        ),
        "native/core.cpp": (
            b"#include \"inc.hpp\"\n"
            b"#pragma GCC diagnostic ignored \"-Wunused\"\n"
            b"// NOLINTNEXTLINE(readability-magic-numbers)\n"
            b"namespace Demo {\n"
            b"class Vec {\n"
            b"public:\n"
            b"    int operator+(int rhs) const noexcept {\n"
            b"        const char* r = R\"delim(a)b\"c)delim\";\n"
            b"        int n = 1'000 + rhs + (int)r[0];\n"
            b"        return n * 2 + rhs;\n"
            b"    }\n"
            b"};\n"
            b"#if 0\n"
            b"int dead_fn(int z) { return z + 1 + 2; }\n"
            b"#endif\n"
            b"}\n"
        ),
        "native/bare_cr.cpp": b"int cr_cpp(int a) {\r    int b = a + 1 + 2;\r    return b * 2;\r}\r",
        "native/core_test.cpp": (
            b"void t1() { GTEST_SKIP(); }\n"
            b"void t2() { GTEST_SKIP() << \"reproducer: cpp-9\"; }\n"
            b"TEST(Suite, DISABLED_Broken) {}\n"
        ),
        # C#: verbatim, raw, interpolated strings, expression-bodied methods, [SuppressMessage], #pragma
        "dotnet/Service.cs": (
            b"using System;\n"
            b"using Demo.Core;\n"
            b"#pragma warning disable CS0168\n"
            b"namespace Demo.App {\n"
            b"  public class Service {\n"
            b"    [System.Diagnostics.CodeAnalysis.SuppressMessage(\"Usage\", \"CA1801\")]\n"
            b"    public int Run(int x) {\n"
            b"      var s = $@\"val={x + 1:N2} \"\"quoted\"\"\";\n"
            b"      var r = \"\"\"raw \"\" string\"\"\";\n"
            b"      return s.Length + r.Length + x;\n"
            b"    }\n"
            b"    public int Quick(int a, int b) => a * 3 + b * 5 + 1;\n"
            b"  }\n"
            b"}\n"
        ),
        "dotnet/ServiceTests.cs": (
            b"[Ignore]\npublic void S1() {}\n"
            b"[Fact(Skip = \"todo\")]\npublic void S2() {}\n"
            b"[Fact(Skip = \"reproducer: cs-7\")]\npublic void S3() {}\n"
            b"public void S4() { Assert.Ignore(\"nope\"); }\n"
        ),
        # Swift: nested comments, extended strings #""#, #/.../# regex, swiftlint:disable
        "Sources/Core/Util.swift": (
            b"/* outer /* inner */ done */\n"
            b"// swiftlint:disable line_length\n"
            b"import Foundation\n"
            b"public func swiftMix(_ a: Int, _ b: Int) -> Int {\n"
            b"    let raw = #\"hello \\#(a + b) \"quote\"\"#\n"
            b"    let rx = #/foo/bar/#\n"
            b"    let s = a + b + raw.count\n"
            b"    return s * 2 + a\n"
            b"}\n"
        ),
        "Sources/Core/UtilTests.swift": (
            b"@Test(.disabled())\nfunc d1() {}\n"
            b"@Test(.disabled(\"reproducer: sw-1\"))\nfunc d2() {}\n"
            b"func d3() throws { throw XCTSkip(\"no reason\") }\n"
        ),
        # Kotlin: nested comments, backtick idents, $$"""...""" interpolation, expr body, @Suppress
        "android/App.kt": (
            b"package demo.app\n"
            b"import demo.dep.ktMix\n"
            b"/* outer /* inner */ ok */\n"
            b"@file:Suppress(\"UNUSED_PARAMETER\")\n"
            b"fun `run calc`(x: Int, y: Int): Int {\n"
            b"    val s = \"\"\"hello ${x + y /* comment */} world\"\"\"\n"
            b"    val r = ktMix(x, y) + s.length\n"
            b"    return r * 2 + x\n"
            b"}\n"
            b"fun quickExpr(a: Int, b: Int): Int = a * 3 + b * 5 + 1\n"
        ),
        "android/AppTest.kt": b"@Ignore\nfun skippedKt() {}\n@Ignore(\"reproducer: kt-2\")\nfun reproKt() {}\n",
        # JS / JSX / TS / TSX: templates, regex, BraceReplay, Unicode idents, arrow fns, eslint/ts-ignore
        "web/src/app.js": (
            "#!/usr/bin/env node\n"
            "// eslint-disable-next-line no-console\n"
            "const re = /foo\\/bar/gi;\n"
            "export function renderCard(a, b) {\n"
            "  const msg = `val=${a + b + (re.test('x') ? 1 : 0)}`;\n"
            "  return <div title=\"ok\">{msg}</div>;\n"
            "}\n"
        ).encode("utf-8"),
        "web/src/calc.ts": (
            "import { helper } from './helper';\n"
            "import type { Opts } from './types';\n"
            "// @ts-expect-error testing\n"
            "export const calc = <T extends number>(x: T, y: T): { total: number } => {\n"
            "  const caf\u00e9 = helper(x, y) + x * 2;\n"
            "  const dep = <any>require('./dep');\n"
            "  return { total: caf\u00e9 + Number(dep) };\n"
            "};\n"
        ).encode("utf-8"),
        "web/src/view.tsx": (
            "import React from 'react';\n"
            "export function View({ a, b }: { a: number; b: number }) {\n"
            "  const total = a * 3 + b * 5 + 1;\n"
            "  return <T>require(\"./dep\")</T>;\n"
            "}\n"
        ).encode("utf-8"),
        "web/src/app.test.ts": (
            b"test.skip('no reason', () => {});\n"
            b"test.skip('reproducer: js-1', () => {});\n"
            b"it.only('focused', () => {});\n"
            b"xit('old', () => {});\n"
        ),
    }

    diffs = compare_files_against_python(
        files, ["rust", "wgsl", "cpp", "csharp", "mobile", "jsts"]
    )
    assert not diffs, f"Synthetic corpus parity diffs ({len(diffs)}):\n" + "\n".join(str(d) for d in diffs[:10])


def test_qa_m1_3_ts_vs_tsx_dialect_parity_against_python() -> None:
    """QA-M1-3: `<T>require("./dep")` yields a dependency in `.ts` and NONE in `.tsx`."""
    payload = b'const a = <T>require("./dep");\nconst b = (<T>require)("./dep2");\n'
    py_ts = _jsts_facts(payload.decode(), ".ts", True, True)
    py_tsx = _jsts_facts(payload.decode(), ".tsx", True, True)
    py_ts_lits = [op.literal_or_none for op in py_ts.layer_ops]
    py_tsx_lits = [op.literal_or_none for op in py_tsx.layer_ops]
    assert py_ts_lits == ["./dep", "./dep2"]
    assert py_tsx_lits == []

    rs = run_rust_batch({"web/a.ts": payload, "web/a.tsx": payload})
    rs_ts_lits = [imp["raw_spec"] for imp in rs["web/a.ts"]["imports"]]
    rs_tsx_lits = [imp["raw_spec"] for imp in rs["web/a.tsx"]["imports"]]
    assert rs_ts_lits == py_ts_lits == ["./dep", "./dep2"]
    assert rs_tsx_lits == py_tsx_lits == []
    assert rs["web/a.ts"]["token_count"] == py_ts.token_count
    assert rs["web/a.tsx"]["token_count"] == py_tsx.token_count


def test_voxel_engine_real_rust_and_wgsl_zero_diffs() -> None:
    """Differential parity on ALL real `voxel-engine` Rust and WGSL source files."""
    if not VOXEL_REPO.exists():
        return
    rs_files = sorted((VOXEL_REPO / "crates").rglob("*.rs"))
    wgsl_files = sorted((VOXEL_REPO / "crates").rglob("*.wgsl"))
    assert len(rs_files) >= 20, "expected voxel-engine Rust files"
    assert len(wgsl_files) >= 5, "expected voxel-engine WGSL files"

    entries: dict[str, bytes] = {}
    for p in [*rs_files, *wgsl_files]:
        rel = p.relative_to(VOXEL_REPO).as_posix()
        entries[rel] = p.read_bytes()

    diffs = compare_files_against_python(entries, ["rust", "wgsl"])
    assert not diffs, f"voxel-engine parity diffs ({len(diffs)}/{len(entries)} files):\n" + "\n".join(
        str(d) for d in diffs[:10]
    )


def test_f1_f2_f3_audit_regressions_zero_diffs() -> None:
    """Permanent differential regressions for Carbon audit findings F-1, F-2, and F-3."""
    files: dict[str, bytes] = {
        # F-1: runtime import(...) in comparisons, case labels, comma case labels, ternaries, expressions
        "web/f1_cmp.ts": b'const x = a < import("./evil") > b;\n',
        "web/f1_cmp_dot.ts": b'const x = a < import("./evil") > .5;\n',
        "web/f1_nested.ts": b'const x = a < f(b, import("./evil")) > c;\n',
        "web/f1_case.ts": b'switch (x) { case (a): import("./evil_case"); }\n',
        "web/f1_comma.ts": b'switch (x) { case a, b: import("./evil_comma"); }\n',
        "web/f1_case_tern.ts": b'switch (x) { case a ? b : (c): import("./evil_case_tern"); }\n',
        "web/f1_ternary.ts": b'const y = c ? (): T => (1) : import("./evil_tern");\n',
        "web/f1_tern_fn.ts": b'const y = c ? function(): T { return 1; }() : import("./evil_tern_fn");\n',
        "web/f1_tmpl_expr.ts": b'const x = a < `x${b + 1}` ? import("./evil_tmpl") : 0 > c;\n',
        "web/f1_asi_as.ts": b'return\n as import("./evil_asi_as");\n',
        # F-1 positive controls: genuine type-only import(...)
        "web/f1_type_arg.ts": b'type M = Map<string, import("./ok_arg").Foo>;\n',
        "web/f1_param.ts": b'function f(a: number, b: import("./ok_param").Bar): import("./ok_ret").Baz { return a as any; }\n',
        "web/f1_alias.ts": b'type A = import("./ok_alias").Q;\n',
        "web/f1_default.ts": b'function f<T = import("./ok_def").D>(x: T) {}\n',
        "web/f1_extends.ts": b'interface I extends import("./ok_ext").Base {}\n',
        "web/f1_mapped.ts": b'type T = { [K in keyof U]: import("./ok_mapped").V };\n',
        "web/f1_destr.ts": b'const { a }: import("./ok_destr").T = obj;\n',
        "web/f1_ctor.ts": b'class C { readonly x: import("./ok_field").T; constructor(public y: import("./ok_ctor").U) {} }\n',
        # F-2: method / interface / object / generator declarations named import / require
        "web/f2_iface.ts": b"interface L { import(id: string): Promise<void>; require(id: string): any; }\n",
        "web/f2_class.ts": b"class L { require(id: string) {} async *import(id: string) {} }\n",
        "web/f2_class_field.ts": b'class L { x = 1\n require(id: string) {} }\nclass M { x = 1 +\n require("./real") }\n',
        "web/f2_class_dec.ts": b"class L { @dec() require(id: string) {} }\n",
        "web/f2_obj.ts": b'const o = { a: require("./real_prop"), require(id) {}, import(id) {} };\n',
        "web/f2_gen.ts": b"function* require(x) {}\nasync function* import(x) {}\n",
        "web/f2_fn_expr.ts": b"const f = function require(x): { require(y: number): void } { return x; };\n",
        # F-2 + error parity: unclosed loader call emits jsts-loader-syntax
        "web/f2_err.ts": b'const bad = require("./unclosed"\n',
        # F-3: Unicode No/Nl isdigit() vs isidentifier() parity across Rust, C, TS, WGSL, C#, Swift, Kotlin
        "crates/f3/src/lib.rs": "pub fn f() -> i32 { let a = \u00bd + 1; 1 + 2 + 3 + 4 }\n".encode("utf-8"),
        "crates/f3/src/more.rs": "pub fn f() -> i32 { let a = \u2163 + \u00b2 + \u0660 + \u2460; 1 + 2 + 3 + 4 }\n".encode("utf-8"),
        "native/f3.c": "int f() { int a = \u00bd; return 1 + 2 + 3; }\n".encode("utf-8"),
        "web/f3.ts": "export function f() { const \u2163 = 1; const b = \u00bd; return \u2163; }\n".encode("utf-8"),
        "web/f3_cont.ts": "export function g() { const a\u00bd = 1; const x\u00b2 = 2; const \u216b = \u0660; return a + x + \u216b; }\n".encode("utf-8"),
        "shaders/f3.wgsl": "fn f() -> i32 { let a = \u00bd + \u2163 + 1; return a + 2; }\n".encode("utf-8"),
        "dotnet/F3.cs": "class C { int F() { int a = \u00bd + \u2163; return a + 1; } }\n".encode("utf-8"),
        "Sources/F3.swift": "func f() -> Int { let a = \u00bd + \u2163; return a + 1 }\n".encode("utf-8"),
        "android/F3.kt": "fun f(): Int { val a = \u00bd + \u2163; return a + 1 }\n".encode("utf-8"),
    }
    diffs = compare_files_against_python(files, ["rust", "cpp", "jsts", "wgsl", "csharp", "mobile"])
    assert not diffs, f"F-1..F-3 regression parity diffs ({len(diffs)}):\n" + "\n".join(str(d) for d in diffs[:10])

    rs = run_rust_batch(files)
    for imported in (found for facts in rs.values() for found in facts["imports"]):
        # Two requests in one line need their places. Python reads the line again for that and has no such key.
        imported.pop("position", None)
    # Explicit semantic checks on F-1, F-2, F-3
    for k, spec in (
        ("web/f1_cmp.ts", "./evil"),
        ("web/f1_case.ts", "./evil_case"),
        ("web/f1_comma.ts", "./evil_comma"),
        ("web/f1_ternary.ts", "./evil_tern"),
    ):
        assert rs[k]["imports"] == [
            {"raw_spec": spec, "kind": "dynamic-import", "line": 1, "is_type_only": False, "scope": "LayerOnly"}
        ], f"F-1 mismatch on {k}: {rs[k]['imports']}"
    for k in ("web/f2_iface.ts", "web/f2_class.ts", "web/f2_class_dec.ts", "web/f2_gen.ts", "web/f2_fn_expr.ts"):
        assert rs[k]["imports"] == [], f"F-2 mismatch on {k}: {rs[k]['imports']}"
    assert rs["web/f2_class_field.ts"]["imports"] == [
        {"raw_spec": "./real", "kind": "require", "line": 4, "is_type_only": False, "scope": "Module"}
    ]
    assert rs["web/f2_obj.ts"]["imports"] == [
        {"raw_spec": "./real_prop", "kind": "require", "line": 1, "is_type_only": False, "scope": "Module"}
    ]
    assert rs["web/f2_err.ts"]["errors"] == [{"cause": "jsts-loader-syntax", "line": 1, "rule": "", "detail": ""}]


def test_seeded_grammar_mutation_batch_200_per_language_zero_diffs() -> None:
    """200 seeded cases per language across all 8 C-family languages (1,600 files total) -> 0 diffs."""
    rng = random.Random(20261214)
    lang_map = {
        "rust": "rust",
        "wgsl": "wgsl",
        "c": "cpp",
        "cpp": "cpp",
        "csharp": "csharp",
        "swift": "mobile",
        "kotlin": "mobile",
        "jsts": "jsts",
    }
    total_cases = 0
    for lang, gf_lang in lang_map.items():
        batch: dict[str, bytes] = {}
        for idx in range(200):
            rel, raw = mutated_case(rng, lang, idx)
            batch[rel] = raw
        total_cases += len(batch)
        diffs = compare_files_against_python(batch, [gf_lang])
        if diffs:
            rel, field, py_v, rs_v = diffs[0]
            shrunk = _ddmin_bytes(batch[rel], rel, gf_lang, field)
            raise AssertionError(
                f"Parity mismatch in {lang} ({len(diffs)} diffs). First: {rel}:{field}\n"
                f"  Python: {py_v!r}\n  Rust:   {rs_v!r}\n  Shrunk ({len(shrunk)}B): {shrunk!r}"
            )
    assert total_cases == 1600


def test_clone_1_2_16_17_seed_boundaries_and_exact_collapse_parity() -> None:
    """Verify exact-body 17-copy collapse and distinct-body 1/2/16/17 seed cutoffs match `clones.py`."""
    exact17_src = "".join(make_rs(f"exact_{i:02d}", None) for i in range(17))
    py_fns, _, _, _, _ = scan_rust({"src/exact17.rs": exact17_src})
    py_fams = detect_clones(py_fns)
    assert len(py_fams) == 1 and len(py_fams[0].members) == 17

    rs_out = run_rust_batch({"src/exact17.rs": exact17_src.encode()})
    bodies = rs_out["src/exact17.rs"]["bodies"]
    assert len(bodies) == 17
    assert len({b["body_digest"] for b in bodies}) == 1
    assert len({tuple(b["seed_hashes"]) for b in bodies}) == 1

    for count, expect_seeded in ((1, False), (2, True), (16, True), (17, False)):
        near_src = "".join(make_rs(f"near_{i:02d}", i) for i in range(count))
        py_fns_n, _, _, _, _ = scan_rust({"src/near.rs": near_src})
        py_fams_n = detect_clones(py_fns_n)
        assert bool(py_fams_n) == expect_seeded, f"Python clones mismatch at count={count}: {py_fams_n}"

        rs_n = run_rust_batch({"src/near.rs": near_src.encode()})["src/near.rs"]["bodies"]
        assert len({b["body_digest"] for b in rs_n}) == count
        freq = Counter(sh for b in rs_n for sh in b["seed_hashes"])
        seeded = [sh for sh, c in freq.items() if 2 <= c <= 16]
        assert bool(seeded) == expect_seeded, f"Rust seed_hashes mismatch at count={count}: freq={freq}"


def test_i3_r2_mc5_deep_callees_and_mc6_walrus_parity() -> None:
    """Verify MC-5 (no callee depth/branch fail-open) & MC-6 (walrus class binding) in Python and Rust."""
    from goodfence.ratchet import scan_diff_test_skips

    deep_py = f"import pytest\ndef test_a():\n    {'(' * 25}pytest.skip{')' * 25}('x')\n"
    honest_py = f"def test_a():\n    {'(' * 25}foo{')' * 25}('x')\n"
    js_or = f"({' || '.join(['x'] * 20)} || it.skip)('a', () => {{}});\n"
    js_comma = f"{'(0, ' * 20}it.skip{')' * 20}('a', () => {{}});\n"
    js_paren = f"{'(' * 40}it.skip{')' * 40}('a', () => {{}});\n"
    js_honest = f"({' || '.join(['x'] * 20)})('a', () => {{}});\n"
    for path, src, expect in (
        ("tests/test_a.py", deep_py, 1),
        ("tests/test_a.py", honest_py, 0),
        ("tests/a.test.js", js_or, 1),
        ("tests/a.test.js", js_comma, 1),
        ("tests/a.test.js", js_paren, 1),
        ("tests/a.test.js", js_honest, 0),
    ):
        lines = [(i + 1, ln) for i, ln in enumerate(src.splitlines())]
        py_hits = scan_diff_test_skips({path: lines}, head_sources={path: src}, base_sources={})
        assert len(py_hits) == expect, f"Python MC-5 mismatch for {path}: {py_hits}"

    # MC-6: moving active class attribute via walrus into explained skipped class blocks in Python
    base_py = "import pytest\ndef _imp(self): pass\nclass TestA:\n    test_important = _imp\n@pytest.mark.skip(reason='reproducer: issue-1')\nclass TestS:\n    def test_old(self): pass\n"
    for form in ("    (test_important := _imp)\n", "    if (test_important := _imp): pass\n", "    x = (test_important := _imp)\n", "    id((test_important := _imp))\n"):
        head_py = f"import pytest\ndef _imp(self): pass\n@pytest.mark.skip(reason='reproducer: issue-1')\nclass TestS:\n    def test_old(self): pass\n{form}"
        hits = scan_diff_test_skips({"tests/test_a.py": [(6, form.strip())]}, head_sources={"tests/test_a.py": head_py}, base_sources={"tests/test_a.py": base_py})
        assert len(hits) == 1, f"Python MC-6 mismatch for {form}: {hits}"


def test_i3_r3_mc_r2_3_jsts_linear_callee_scaling_and_nested_subexpr() -> None:
    """Verify MC-R2-3: true O(N) JS/TS callee extraction on stress shapes plus nested skip control."""
    import time
    from goodfence.ratchet import scan_diff_test_skips

    js_nest = f"{'(' * 8000}it.skip{')' * 8000}('t', () => {{}});\n"
    js_ternary = f"{'(c ? x : ' * 8000}it.skip{')' * 8000}('t', () => {{}});\n"
    js_nest_or = f"{'(x || ' * 8000}it.skip{')' * 8000}('t', () => {{}});\n"
    js_glob_tails = f"{'(' * 2000}({'globalThis || ' * 2000}globalThis){').globalThis' * 2000}.it.skip('t', () => {{}});\n"
    js_glob_honest = f"{'(' * 2000}({'globalThis || ' * 2000}globalThis){').globalThis' * 2000}.it('t', () => {{}});\n"
    js_nested = "((foo(it.skip('a', () => {})) || bar))('b');\n"

    cases = (
        ("js-nest", js_nest, 1), ("js-ternary", js_ternary, 1), ("js-nest-or", js_nest_or, 1),
        ("js-glob-tails", js_glob_tails, 1), ("js-glob-honest", js_glob_honest, 0), ("js-nested", js_nested, 1),
    )
    for name, src, expect in cases:
        t0 = time.perf_counter()
        hits = scan_diff_test_skips({"tests/a.test.js": [(1, src.strip())]}, head_sources={"tests/a.test.js": src}, base_sources={})
        dt = time.perf_counter() - t0
        assert len(hits) == expect and dt < 2.0, (name, len(hits), dt)

    diffs = compare_files_against_python({f"tests/{n}.test.js": s.encode() for n, s, _ in cases}, ["jsts"])
    assert not diffs, f"MC-R2-3 parity diffs: {diffs[:5]}"


if __name__ == "__main__":
    assert sys.version_info[:2] == (3, 14), f"expected CPython 3.14.x, got {sys.version_info[:3]}"
    if sys.argv[1:2] == ["--build-bridge"]:
        print(_get_rust_test_binary(Path(sys.argv[2])))
        sys.exit(0)
    test_python_version_314_and_static_safety()
    test_synthetic_corpus_all_8_cfamily_languages_zero_diffs()
    test_qa_m1_3_ts_vs_tsx_dialect_parity_against_python()
    test_f1_f2_f3_audit_regressions_zero_diffs()
    test_voxel_engine_real_rust_and_wgsl_zero_diffs()
    test_seeded_grammar_mutation_batch_200_per_language_zero_diffs()
    test_clone_1_2_16_17_seed_boundaries_and_exact_collapse_parity()
    print("ALL LANE F PARITY TESTS PASSED (0 DIFFS)")
else:
    import pytest

    @pytest.fixture(scope="module", autouse=True)
    def _use_private_bridge(cfamily_bridge):
        global _TEST_BINARY_CACHE
        _TEST_BINARY_CACHE = cfamily_bridge
        yield
        _TEST_BINARY_CACHE = None
