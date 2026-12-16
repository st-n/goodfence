"""Structural shader extraction, portable replay and clone seed isolation."""

from dataclasses import replace
from hashlib import sha256

import pytest

from goodfence.blob_facts import blob_cache_scope
from goodfence.cache_fields import validate_fields
from goodfence.cache_ir import decode_record, encode_record
from goodfence.clones import detect_clones
from goodfence.langs._cfamily import BraceReplay, get_brace_blob
from goodfence.langs._include_layers import include_ops
from goodfence.langs._wgsl_ops import wgsl_ops
from goodfence.langs.shaders import shader_facts, shader_tokens
from goodfence.model import BlobFacts, FuncInfo, NormStmt


def test_wgsl_structure():
    src = """/* fn hidden() {} /* nested */ fn still_hidden() {} */
struct Grid { cells: array<vec4<u32>>, }
alias Value = vec4<u32>;
override width: u32 = 8u;
@group(0) @binding(1) var<storage, read> grid: Grid;
@compute @workgroup_size(width)
fn run(@builtin(global_invocation_id) id: vec3<u32>) {
    let v = grid.cells[id.x] >> 2u;
    if v.x > 0u { var yes = true; }
}
fn shade() ->
    @location(0) Value { return grid.cells[0]; }
fn shade(x: Value) -> Value { return x; }
"""
    facts = shader_facts("wgsl", src)
    assert not facts.errors and not facts.layer_ops and not facts.suppressions
    assert [op.args[2] for op in facts.declarations] == ["Grid", "Value", "width", "grid", "run", "shade", "shade"]
    assert [(fn.id_suffix, fn.line, fn.body_tokens) for fn in facts.functions] == [
        ("::run", 7, 27), ("::shade", 11, 8), ("::shade#2", 13, 3),
    ]
    assert [s.norm_tokens for s in facts.functions[0].statements] == [
        ("let", "I", "=", "I", ".", ".cells", "[", "I", ".", ".x", "]", ">>", "0", ";"),
        ("if", "I", ".", ".x", ">", "0", "{"),
        ("var", "I", "=", "true", ";"),
    ]


def test_wgsl_diagnostics():
    src = """diagnostic /* outer /* inner */ */ (off, derivative_uniformity,);
diagnostic(off, vendor /* gap */ . rule);
diagnostic(warning, ignore);
diagnostic(info, ignore);
diagnostic(error, ignore);
// diagnostic(off, commented);
const s = "@diagnostic(off, quoted)";
@diagnostic(
    off, vendor.rule,
) @compute @workgroup_size(1)
fn main() {
    @diagnostic(off, vendor.rule) if true {}
    obj.diagnostic(off, member);
    pkg::diagnostic(off, qualified);
}
"""
    facts = shader_facts("wgsl", src)
    assert not facts.errors
    assert [(s.line, s.lint) for s in facts.suppressions] == [
        (1, "derivative_uniformity"), (2, "vendor.rule"), (8, "vendor.rule"), (12, "vendor.rule"),
    ]


def test_hlsl_structure():
    src = """cbuffer Params : register(b0, space1) { float4 tint : packoffset(c0); };
Texture2D<float4> tex : register(t0);
SamplerState samp : register(s0) { Filter = LINEAR; };
float4 proto(float2 uv : TEXCOORD) : SV_Target0;
static float4 color = make(0);
static float4 lut[2] = { float4(0,0,0,1), float4(1,1,1,1) };
[numthreads(8, 8, 1)]
void main(uint3 id : SV_DispatchThreadID) { if (id.x > 1) { return; } }
[shader("pixel")]
static inline precise float4
shade(float2 uv : TEXCOORD0) : SV_Target0 { return tex.Sample(samp, uv); }
float4 shade() : SV_Target1 { return tint; }
namespace Post {
    struct Data { float value; float read() { return value; } };
    class Pass { float read() const { return 1; } };
    struct Data make() { return (Data)0; }
}
"""
    facts = shader_facts("hlsl", src)
    assert not facts.errors
    assert [(fn.id_suffix, fn.line) for fn in facts.functions] == [
        ("::main", 8), ("::shade", 11), ("::shade#2", 12),
        ("::Post::Data::read", 14), ("::Post::Pass::read", 15), ("::Post::make", 16),
    ]
    assert facts.functions[1].statements[0].norm_tokens == (
        "return", "I", ".", ".Sample", "(", "I", ",", "I", ")", ";",
    )


@pytest.mark.parametrize("lang", ["gdshader", "hlsl"])
def test_no_call_or_block_decoys(lang):
    src = """if (enabled) { fake(); }
for (;;) { } while (enabled) {}
[numthreads(1, 1, 1)] { }
loose_call(foo) { }
Thing t = factory(1) { float fake() {} };
float prototype();
void real() { for (;;) { break; } }
"""
    assert [fn.id_suffix for fn in shader_facts(lang, src).functions] == ["::real"]


def test_gdshader_entry_points():
    src = """shader_type spatial;
uniform sampler2D albedo : source_color;
struct Item { float value; };
float helper(float x);
void vertex() { VERTEX.x += TIME; }
void fragment() { ALBEDO = texture(albedo, UV).rgb; }
void light() { DIFFUSE_LIGHT += ALBEDO; }
void start() { ACTIVE = true; }
void process() { if (!ACTIVE) { return; } }
float helper(float x) { return x; }
"""
    facts = shader_facts("gdshader", src)
    assert not facts.errors
    names = ["vertex", "fragment", "light", "start", "process", "helper"]
    assert [(fn.id_suffix, fn.line) for fn in facts.functions] == [
        ("::" + name, line) for line, name in enumerate(names, 5)
    ]


def test_hlsl_logical_pragmas():
    src = (
        '#pragma warning(disable: 3206 3557 3206)\n'
        '#if 0\n'
        '#pragma warning(push; disable: 3557; error: 123; disable: 3557 456)\n'
        '#endif\n'
        '#/*p*/prag\\\nma warning( /* comment */ dis\\\nable: 32\\\n06 /* 99 */ 42)\n'
        '#pragma warning(/* block\n*/disable: 101)\n'
        '#pragma warning(push; default: 1; once: 2; error: 3; pop)\n'
        '#pragma message("warning(disable: 4)")\n'
        '#pragma warning(push /* ;disable: 5 */) // disable: 6\n'
        '#define HIDDEN \\\n#pragma warning(disable: 7)\n'
        '// continued \\\n#pragma warning(disable: 8)\n'
        '/*\n#pragma warning(disable: 9)\n*/\n'
        'string s = "#pragma warning(disable: 10)";\n'
        'void real() {}\n'
    )
    facts = shader_facts("hlsl", src)
    assert not facts.errors
    assert [(s.line, s.lint) for s in facts.suppressions] == [
        (1, "3206"), (1, "3557"), (3, "3557"), (3, "456"), (5, "3206"), (5, "42"), (9, "101"),
    ]
    assert facts.functions[0].line == src.count("\n")
    assert facts.macro_count == 1
    assert not shader_facts("gdshader", src).suppressions


def _roundtrip(src, facts):
    for section, stream in (("decl", facts.declarations), ("layer", facts.layer_ops)):
        for op in stream:
            validate_fields(op.tag, op.args, 1 + src.count("\n"), len(src), section)
    key = sha256(src.encode()).digest()
    data = encode_record(key, facts, expected_text=src)
    restored = decode_record(data, key, expected_text=src)
    assert restored == facts
    return restored


@pytest.mark.parametrize("lang,directives,body,disabled", [
    ("wgsl", '#import oil::{\n  a, b\n}\nimport package::math::x;\ndiagnostic(off, derivative_uniformity);',
     "fn run() { let x = oil::a(); }", "fn removed() {}"),
    ("hlsl", '#include_with_pragmas <x.h>\n#pragma warning(push; disable: 3206)',
     "void run() { int x = 1; }", "void removed() {}"),
    ("gdshader", '#include "res://lib.gdshaderinc"',
     "void run() { int x = 1; }", "void removed() {}"),
])
def test_shader_replay(lang, directives, body, disabled):
    src = f"/* λ */\n#/**/if 0\n{directives}\n{disabled}\n#endif\n{body}"
    ops = wgsl_ops(src, shader_tokens(lang, src)) if lang == "wgsl" else include_ops(lang, src)
    decl, layer, errors = ops
    assert not errors
    assert [op.args[-1] & 1 for op in layer] == ([1, 1, 1, 0] if lang == "wgsl" else [1])
    full = shader_facts(lang, src)
    deps = shader_facts(lang, src, dependencies_only=True)
    assert (full.declarations, full.layer_ops, full.errors) == ops
    assert _roundtrip(src, deps) == BlobFacts(0, 0, False, (), (), decl, (), layer, errors)
    assert len(full.suppressions) == int(lang != "gdshader")
    assert len(full.functions) == 1 and full.functions[0].statements
    assert full.token_count == len(shader_tokens(lang, body))

    cold, warm = BraceReplay(), BraceReplay()
    for replay, facts in ((cold, full), (warm, _roundtrip(src, full))):
        for path in ("src/a", "src/b"):
            replay.add(path, lang, lang + ":workspace", facts)
    assert cold.result({}) == warm.result({})
    assert [fn.fn_id for fn in warm.functions] == ["src/a::run", "src/b::run"]
    assert [hit.rel_path for hit in warm.hits] == (["src/a", "src/b"] if full.suppressions else [])


@pytest.mark.parametrize("lang,src", [
    ("wgsl", "import package::ok;\n#ifdef A"),
    ("hlsl", '#include "ok"\n#if A'),
    ("gdshader", '#include "ok"\n#if A'),
])
def test_error_replay(lang, src):
    full = _roundtrip(src, shader_facts(lang, src))
    deps = _roundtrip(src, shader_facts(lang, src, dependencies_only=True))
    assert full.layer_ops == deps.layer_ops and full.layer_ops
    assert full.errors == deps.errors and full.errors


def test_shader_cache_profiles_across_paths():
    src = "diagnostic(off, x);\nfn f() { let v = lib::value(); }"
    records = {}

    class Cache:
        def get(self, key, *, expected_text):
            assert expected_text == src
            if key in records:
                return decode_record(records[key], key, expected_text=expected_text)

        def put(self, key, facts):
            records[key] = encode_record(key, facts, expected_text=src)

    with blob_cache_scope(Cache()):
        for deps, profile in ((True, "shader-layer-v1"), (False, "shader-v1")):
            facts = shader_facts("wgsl", src, dependencies_only=deps)
            for path, extract in (("a.wesl", lambda: facts), ("other/b.WESL", pytest.fail)):
                raw = {path: (src.encode(), "utf8-lf")}
                assert get_brace_blob(path, src, raw, "wgsl", ".wesl", extract, profile=profile) == facts
    assert len(records) == 2


_LEGACY = {"rust": "cf-f509442a", "python": "cf-e999b308", "jsts": "cf-21d3047f", "cpp": "cf-897306f7"}
_SHADERS = {"wgsl": "cf-6f9f6252", "hlsl": "cf-7eb9f9df", "gdshader": "cf-b45219bd"}


def _pair(lang, common):
    # Distinct final statements force near-clone seeding instead of exact bucketing.
    for name in ("left", "right"):
        tail = NormStmt(name.encode().ljust(8), 5, ("I", "=", name, "0", ";"))
        yield FuncInfo(f"{lang}::{name}", lang, lang, 205, (*common, tail))


def test_shared_legacy_frequency_cutoff_and_isolated_shaders():
    common = tuple(NormStmt(bytes([i]) * 8, 50, ("I",) * 50) for i in range(4))
    pairs = [fn for lang in (*_LEGACY, *_SHADERS) for fn in _pair(lang, common)]
    expected = {**_LEGACY, **_SHADERS}
    assert {f.id: f.tokens for f in detect_clones(pairs)} == dict.fromkeys(expected.values(), 200)
    # Eight legacy representatives plus eight short functions reach exactly 16 occurrences.
    extra = [FuncInfo(f"swift::{i}.{j}", "swift", "swift", 50, (s,)) for i in range(9) for j, s in enumerate(common)]
    assert detect_clones(pairs + extra[:-4]) == detect_clones(pairs)
    assert {f.id for f in detect_clones(pairs + extra)} == set(_SHADERS.values())


@pytest.mark.parametrize("lang", _SHADERS)
def test_shader_flood_does_not_change_other_domains(lang):
    body = "".join(f"x = data.m{i}" + " + x" * 22 + ";" for i in range(4))
    head = "fn" if lang == "wgsl" else "void"
    src = f"{head} heavy() {{ {body * 1024} }}"
    replay = BraceReplay()
    replay.add("large", lang, None, shader_facts(lang, src))
    heavy, = replay.functions
    assert len(heavy.stmts) == 4096
    pairs = [fn for key in (*_LEGACY, *_SHADERS) for fn in _pair(key, heavy.stmts[:4])]
    before = detect_clones(pairs)
    assert len(before) == 7
    assert detect_clones([heavy, *pairs]) == [f for f in before if f.id != _SHADERS[lang]]


def test_exact_shader_buckets_survive_high_frequency():
    stmt = NormStmt(b"seedseed", 20, ("I",) * 20)
    first = FuncInfo("f::0", "f", "wgsl", 80, (stmt,) * 4)
    functions = [replace(first, fn_id=f"f::{i}") for i in range(32)]
    family, = detect_clones(functions)
    assert family.tokens == 31 * 80
    assert family.members == tuple(sorted(fn.fn_id for fn in functions))
    assert not detect_clones(functions[:3])
    short = (stmt,) * 3 + (replace(stmt, token_count=19),)
    assert not detect_clones([replace(f, stmts=short) for f in functions])
    three = (replace(stmt, token_count=30),) * 3
    assert not detect_clones([replace(f, stmts=three) for f in functions])


def test_shader_run_density_boundary():
    common = tuple(NormStmt(bytes([i]) * 8, 50, ("I",) * 50) for i in range(4))

    def pair(gap):
        for fn in _pair("wgsl", common):
            unique = replace(fn.stmts[-1], token_count=gap)
            yield replace(fn, body_tokens=200 + gap, stmts=(*common[:2], unique, *common[2:]))

    # Four matches spanning 500 tokens meet both the 40% density and 200-token family floors.
    family, = detect_clones(list(pair(300)))
    assert family.tokens == 200
    assert not detect_clones(list(pair(301)))
