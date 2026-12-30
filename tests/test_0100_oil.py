"""naga_oil directives and mixed oil/WESL ownership."""

import pytest

from goodfence.blob_facts import blob_cache_scope
from goodfence.cache_ir import decode_record, encode_record
from goodfence.engine_config import Package, Wgsl
from goodfence.langs._cfamily import get_brace_blob
from goodfence.langs.shaders import shader_tokens
from goodfence.source_io import LayerInputReadError
from tests.test_0100_wesl import UNKNOWN, extract, resolve, targets


def test_multiline_groups_with_aliases_and_optional_semicolons():
    src = """/* é */ #define_import_path mine::shaders
#import bevy_pbr::{
    lights::{point, /* } /* other::fake */ */ sun as solar},
    // }
    mesh::vertex,
};
#import bevy_pbr::tools as t
#import module
#import {a::b, other::{c, d},}
#import "rel/path.wgsl" as local;
#import base::*
fn f() { t::call(); local::item(); }
"""
    facts = extract(src)
    provider, func = facts.declarations
    assert func.args[2:] == ("f", 0)
    assert (provider.tag, provider.args) == ("wg-provider", (1, src.index("mine"), "mine::shaders", 0))
    assert [(op.tag, *op.args[2:]) for op in facts.layer_ops] == [
        ("oil-import", "bevy_pbr::lights::point", "bevy_pbr::lights::point", None, 0),
        ("oil-import", "bevy_pbr::lights::sun as solar", "bevy_pbr::lights::sun", "solar", 0),
        ("oil-import", "bevy_pbr::mesh::vertex", "bevy_pbr::mesh::vertex", None, 0),
        ("oil-import", "bevy_pbr::tools as t", "bevy_pbr::tools", "t", 0),
        ("oil-import", "module", "module", None, 0),
        ("oil-import", "a::b", "a::b", None, 0),
        ("oil-import", "other::c", "other::c", None, 0),
        ("oil-import", "other::d", "other::d", None, 0),
        ("oil-import", '"rel/path.wgsl" as local', '"rel/path.wgsl"', "local", 0),
        ("oil-import", "base::*", "base::*", None, 32),
        ("wesl-use", "t::call", "t::call", None, 0),
        ("wesl-use", "local::item", "local::item", None, 0),
    ]
    for op in facts.layer_ops[:-2]:
        assert src.startswith(op.args[3].split("::")[-1], op.args[1])


def test_conditional_arms_and_lexical_decoys():
    src = """#if 0
#define_import_path pkg::first
#import a::b
#ifdef X
#import a::c
#else
#import a::d
#endif
#elif OTHER
fn f() { pkg::x(); }
#else
#ifndef Y
#import a::e
#endif
#endif
/* #define_import_path nope
 /* #import decoy::fake */
 #import other::fake */
#import a::f // #else
fn g() { let s = "#import bogus::a"; }
"""
    facts = extract(src)
    assert [(op.tag, op.args[2:]) for op in facts.declarations] == [
        ("wg-provider", ("pkg::first", 1)), ("wg-item", ("f", 1)), ("wg-item", ("g", 0)),
    ]
    assert [(op.args[3], op.args[-1]) for op in facts.layer_ops] == [
        ("a::b", 1), ("a::c", 1), ("a::d", 1), ("pkg::x", 1), ("a::e", 1), ("a::f", 0),
    ]


@pytest.mark.parametrize("directive", ["ifdef", "ifndef"])
def test_numeric_shader_def_preserves_both_arms(directive):
    src = f"#{directive} 0\n#import a::one\n#else\n#import b::two\n#endif"
    assert [(op.tag, op.args[3], op.args[-1]) for op in extract(src).layer_ops] == [
        ("oil-import", "a::one", 1), ("oil-import", "b::two", 1),
    ]


@pytest.mark.parametrize("src", [
    "#if\n#endif", "#ifdef\n#endif", "#ifdef A B\n#endif", "#ifdef (A)\n#endif",
    "#ifndef A B\n#endif", "#ifndef 0 1\n#endif", "#else", "#endif",
    "#if A\n#import a", "#if A\n#else\n#else\n#endif", "#if A\n#else\n#elif B\n#endif",
    "#if A\n#endif x", "#if A\n#else BAD\n#endif", "#elif B", "#if (X\n#endif",
    "#define_import_path", "#define_import_path a::", "#define_import_path a b",
    "#import", "#import a::", "#import a as", "#import a::{}", "#import a::{b,,c}",
    '#import ""', '#import "bad', '#import "path" trailing', "#import a::* as b",
])
def test_malformed_directive(src):
    error, = extract(src, invalid=True).errors
    assert 1 <= error.line_or_none <= src.count("\n") + 1


def test_oil_limits():
    def condition(n):
        return "#if X\n" * n + "#import a::b\n" + "#endif\n" * n

    def collection(n):
        return "#import " + "a::{" * n + "b" + "}" * n

    assert extract(condition(512)).layer_ops[0].args[-1] == 1
    assert extract(condition(513), invalid=True).errors
    assert extract(collection(64)).layer_ops[0].args[3] == "a::" * 64 + "b"
    with pytest.raises(ValueError, match="depth"):
        shader_tokens("wgsl", collection(65))
    for form in ("#define_import_path ", "#import "):
        assert not extract(form + "x" * 8192).errors
        assert extract(form + "x" * 8193, invalid=True).errors[0].cause == "layer-operand-cap"


def test_longest_whole_provider_and_aliases():
    files = {
        "main.wgsl": """#import my_package::third_module::item
#import my_package::third_module as tm;
#import my_package::third
fn f() {
    my_package::third_module::item();
    my_package::third_module_ex::other();
    tm::x();
    my_package_extra::value();
}
""",
        "a.wgsl": "#define_import_path my_package",
        "b.wgsl": "#define_import_path my_package::third",
        "c.wgsl": "#define_import_path my_package::third_module",
    }
    assert [targets(ref) for ref in resolve(files, "main.wgsl")] == [
        {"c.wgsl"}, {"c.wgsl"}, {"b.wgsl"}, {"c.wgsl"}, {"a.wgsl"}, {"c.wgsl"},
        {UNKNOWN, ("external", "my_package_extra")},
    ]


def test_conditional_provider_and_conditional_alias():
    files = {
        "main.wesl": "#ifdef A\n#import pkg as m\n#endif\nfn f(){ m::item(); pkg::item(); }",
        "provider.wgsl": "#ifdef A\n#define_import_path pkg\n#endif",
    }
    assert [targets(ref) for ref in resolve(files, options=Wgsl(external_packages=("m",)))] == [
        {"provider.wgsl", UNKNOWN}, {"provider.wgsl", UNKNOWN, ("external", "m")}, {"provider.wgsl", UNKNOWN},
    ]


def test_named_competition_and_external_fallback():
    files = {
        "main.wesl": "#import p::x\n#import ext::a\n#import other\nfn f(){ p::x(); ext::call(); }",
        "lib/x.wesl": "", "p.wgsl": "#define_import_path p", "external.wgsl": "#define_import_path ext",
    }
    opts = Wgsl(".", ("ext",), (Package("p", "lib"),))
    assert [targets(r) for r in resolve(files, options=opts)] == [
        {"p.wgsl", "lib/x.wesl"}, {"external.wgsl"}, {UNKNOWN, ("external", "other")},
        {"p.wgsl", "lib/x.wesl"}, {"external.wgsl"},
    ]


def test_conflicting_excluded_providers_rejected_before_first_site():
    files = {
        "main.wesl": "fn f() { other::thing(); }", "hidden.wgsl": "#define_import_path pkg::mod",
        "another.wesl": "#ifdef X\n#define_import_path pkg::mod\n#endif",
    }
    with pytest.raises(LayerInputReadError, match="provider"):
        resolve(files)


def test_same_blob_new_provider():
    records = {}

    class Backend:
        def get(self, key, *, expected_text=None):
            if key in records:
                return decode_record(records[key], key, expected_text=expected_text)

        def put(self, key, facts):
            records[key] = encode_record(key, facts)

    src = "#import p::x\nfn f(){ p::y(); }"

    def cached(extractor):
        raw = {"main.wgsl": (src.encode(), "utf8-lf")}
        return get_brace_blob("main.wgsl", src, raw, "wgsl", ".wgsl", extractor, profile="shader-layer-v1")

    with blob_cache_scope(Backend()):
        cold = cached(lambda: extract(src))
        for name in ("old.wgsl", "new.wgsl"):
            warm = cached(pytest.fail)
            assert cold == warm
            refs = resolve({"main.wgsl": warm, name: "#define_import_path p"}, "main.wgsl")
            assert [targets(ref) for ref in refs] == [{name}, {name}]
        refs = resolve({"main.wgsl": cached(pytest.fail)}, "main.wgsl")
        assert [targets(ref) for ref in refs] == [{UNKNOWN, ("external", "p")}] * 2
        assert len(records) == 1


def test_quoted_relative_path_and_imported_members():
    files = {
        "src/effect/main.wgsl": """#import "../lib.wgsl" as L
#import "./noise.wgsl"::{x, y as z};
#import "missing.wgsl"
fn f() { L::call(); }
""",
        "src/lib.wgsl": "", "src/effect/noise.wgsl": "", "lib.wgsl": "",
    }
    assert [targets(ref) for ref in resolve(files, "src/effect/main.wgsl")] == [
        {"src/lib.wgsl"}, {"src/effect/noise.wgsl"}, {"src/effect/noise.wgsl"}, {UNKNOWN}, {"src/lib.wgsl"},
    ]


@pytest.mark.parametrize("operand", ["../outside.wgsl", "/tmp/a", "C:/x", "a\\b", "link/../a.wgsl", ".git/x"])
def test_unsafe_quoted_import(operand):
    with pytest.raises(LayerInputReadError):
        resolve({"main.wesl": f'#import "{operand}"', "a.wgsl": ""}, blocked={"link": "symlink"})


def test_preprocessor_arms_are_sibling_scopes():
    src = """
#ifdef A
fn a() {
#else ifdef B
fn b() {
#else
fn c() {
#endif
    pkg::shared();
}
fn after() {}
"""
    facts = extract(src)
    assert [op.args[2:] for op in facts.declarations] == [("a", 1), ("b", 1), ("c", 1), ("after", 0)]
    assert facts.layer_ops[0].args[2:] == ("pkg::shared", "pkg::shared", None, 0)
    for bad in ("#if X\nfn a(){\n#else\n}\n#endif", "#if X\n{\n#endif\n}", "#if X\n{\n#else\n#endif\n}"):
        assert extract(bad, invalid=True).errors


def test_paths_in_macro_bodies_are_lexical_and_never_expanded():
    src = """#define M vendor::path
#if FEATURE == 1
#import M
#else ifndef OTHER
#import vendor::path::item
#else
#import other::path;
#endif
fn f() { M::call(); }
"""
    facts = extract(src)
    assert [(op.tag, op.args[3], op.args[-1]) for op in facts.layer_ops] == [
        ("wesl-use", "vendor::path", 0), ("oil-import", "M", 1),
        ("oil-import", "vendor::path::item", 1), ("oil-import", "other::path", 1), ("wesl-use", "M::call", 0),
    ]
    refs = resolve({"main.wesl": facts, "provider.wgsl": "#define_import_path vendor::path"})
    assert [targets(r) for r in refs] == [
        {"provider.wgsl"}, {UNKNOWN, ("external", "M")}, {"provider.wgsl"},
        {UNKNOWN, ("external", "other")}, {UNKNOWN, ("external", "M")},
    ]


@pytest.mark.parametrize("expr", ["!", "X ==", "X &&", "()"])
def test_incomplete_condition(expr):
    assert extract(f"#if {expr}\n#endif", invalid=True).errors
