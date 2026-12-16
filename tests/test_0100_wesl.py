"""Portable WESL operations and their snapshot-dependent owners."""

from hashlib import sha256

import pytest

from goodfence.cache_fields import validate_fields
from goodfence.cache_ir import decode_record, encode_record
from goodfence.engine_config import EngineOptions, Package, Wgsl
from goodfence.langs._wgsl_layers import resolve_wgsl
from goodfence.langs._wgsl_ops import wgsl_ops
from goodfence.langs.shaders import shader_tokens
from goodfence.layer_match import EngineContext
from goodfence.layers import LayerCollector
from goodfence.model import BlobFacts, ErrorFact, LayerRule
from goodfence.source_io import LayerInputReadError, snapshot_dirs


def extract(src, *, invalid=False):
    declarations, ops, errors = wgsl_ops(src, shader_tokens("wgsl", src))
    assert bool(errors) == invalid, errors
    for section, stream in (("decl", declarations), ("layer", ops)):
        for op in stream:
            validate_fields(op.tag, op.args, src.count("\n") + 1, len(src), section)
            line, offset = op.args[:2]
            assert line == 1 + src.count("\n", 0, offset)
    facts = BlobFacts(0, 0, False, (), (), declarations, (), ops, errors)
    key = sha256(src.encode()).digest()
    stored = encode_record(key, facts, expected_text=src)
    restored = decode_record(stored, key, expected_text=src)
    assert restored == facts
    return restored


def snapshot(files, seeds, options=Wgsl(), blocked=None):
    paths = frozenset(files)
    return EngineContext(paths, seeds, snapshot_dirs(paths), blocked or {}, (), EngineOptions(wgsl=options),
                         pytest.fail, pytest.fail)


def resolve(files, source="main.wesl", options=Wgsl(), blocked=None):
    seeds = frozenset({source})
    ctx = snapshot(files, seeds, options, blocked)
    facts = {path: extract(src) if isinstance(src, str) else src for path, src in files.items()}
    return list(resolve_wgsl(ctx, facts, seeds))


def targets(ref):
    return {c.target if c.kind == "path" else (c.kind, c.target) for c in ref.candidates}


UNKNOWN = ("unresolved", "")


def test_import_grammar_and_physical_leaves():
    src = """/* λ */ private import package::lighting;
@if(feature) public import package::util::sample as evaluate;
import { noise::a, noise::b, };
import super::super::util::{first, second as c};
import package::math::{scalar, vector::{dot, cross}};
import package::shared::*;
import self::struct::fn::class as override;
import { a, b };
import single;
"""
    facts = extract(src)
    assert not facts.declarations
    expected = [
        ("package::lighting", None, 0), ("package::util::sample", "evaluate", 0x51),
        ("noise::a", None, 0), ("noise::b", None, 0), ("super::super::util::first", None, 0),
        ("super::super::util::second", "c", 0), ("package::math::scalar", None, 0),
        ("package::math::vector::dot", None, 0), ("package::math::vector::cross", None, 0),
        ("package::shared::*", None, 0x20), ("self::struct::fn::class", "override", 0),
        ("a", None, 0), ("b", None, 0), ("single", None, 0),
    ]
    assert len(facts.layer_ops) == len(expected)
    for op, (path, alias, flags) in zip(facts.layer_ops, expected, strict=True):
        assert op.tag == "wesl-import"
        assert op.args[2:] == (path + (" as " + alias if alias else ""), path, alias, flags)
        assert src.startswith(path.split("::")[-1], op.args[1])
    assert resolve({"main.wesl": "import { a, b }; import single;", "a.wesl": ""}) == []


def test_global_scopes_and_every_maximal_path():
    src = """
/* import fake::a; /* import fake::b; */ import fake::c; */
@group(0) @binding(1) var<storage, read_write> buffer: types::Buffer;
struct Vertex { x: types::Vertex, }
alias T = types::T;
const C = math::pi;
override N: u32;
@if(cfg::flag) {
    @compute @workgroup_size(cfg::size) fn run() {
        var local: lib::sub::T;
        let text = "hidden::noise";
        foo /*ok*/ :: fn :: bar(foo::fn::bar());
    }
    @if(more) { const D = cfg::value; }
} @elif(other) { public fn alt() {} }
@else { private fn fallback() {} }
fn tail() { if (true) { let x = a::b::c; } }
"""
    facts = extract(src)
    assert [(op.tag, *op.args[2:]) for op in facts.declarations] == [
        ("wg-item", "buffer", 64), ("wg-item", "Vertex", 0), ("wg-item", "T", 0),
        ("wg-item", "C", 0), ("wg-item", "N", 0), ("wg-item", "run", 65),
        ("wg-item", "D", 65), ("wg-item", "alt", 65), ("wg-item", "fallback", 65),
        ("wg-item", "tail", 0),
    ]
    paths = ["types::Buffer", "types::Vertex", "types::T", "math::pi", "cfg::flag", "cfg::size",
             "lib::sub::T", "foo::fn::bar", "foo::fn::bar", "cfg::value", "a::b::c"]
    assert [(op.tag, *op.args[2:5]) for op in facts.layer_ops] == [("wesl-use", p, p, None) for p in paths]
    assert all(op.args[-1] == 1 for op in facts.layer_ops[5:-1])
    assert facts.layer_ops[-1].args[-1] == 0


@pytest.mark.parametrize("suffix", ["wgsl", "wesl"])
def test_seven_breaks_nested_eof(suffix):
    source = "root." + suffix
    for sep in "\n\r\v\f\x85\u2028\u2029":
        src = '/* /* */ hidden::value */ // a::b' + sep + 'fn f(){ mod::x(); }'
        ref, = resolve({source: src}, source)
        assert (ref.site.line, ref.site.offset) == (1 + (sep == "\n"), src.index("mod"))
        assert targets(ref) == {UNKNOWN, ("external", "mod")}
    with pytest.raises(ValueError):
        shader_tokens("wgsl", "/* outer /* inner */")


@pytest.mark.parametrize("src", [
    "import x::;", "import a::b", "public import ;", "import x::{a,,b};",
    "import x::{};", "import x::{a,b;", "import x::* as y;", "import x::*::y;",
    "import x::as;", "import x::else;", "import x::a as super;", "import package;",
    "import x::{a} as y;", "import x::a, y::b;", "import x::b as ;",
    "@if(flag) { fn f() {}", "@if() fn f() {}", "@if(flag { fn f() {}",
    "@else { fn f() {} }", "@if(flag) {} @else {} @else {}", "}",
])
def test_malformed_wesl(src):
    error, = extract(src, invalid=True).errors
    assert isinstance(error, ErrorFact) and error.line_or_none == 1


def test_depth_and_operand_bounds():
    def groups(n):
        return "import package::" + "x::{" * n + "leaf" + "}" * n + ";"

    def compound(n):
        return "@if(a) {" * n + "fn f() {}" + "}" * n

    assert extract(groups(64)).layer_ops[0].args[3] == "package::" + "x::" * 64 + "leaf"
    assert extract(groups(65), invalid=True).errors
    assert extract(compound(512)).declarations[0].args[-1] == 0x41
    assert extract(compound(513), invalid=True).errors
    path = "x::a" + "é" * 4094
    assert len(path.encode()) == 8192
    for fmt in ("import {};", "fn f() {{ {}(); }}"):
        assert extract(fmt.format(path)).layer_ops[0].args[3] == path
        error, = extract(fmt.format(path + "b"), invalid=True).errors
        assert error.cause == "layer-operand-cap"
    assert extract("import " + path + " as x;", invalid=True).errors


def test_dual_owner_and_inline_oil():
    files = {
        "main.wesl": "import package::math::x;\nfn f() { oil::pkg::x(); }",
        "math.wesl": "fn x() {}", "math/x.wgsl": "", "math/x.wesl": "",
        "excluded.wgsl": "#define_import_path oil::pkg",
    }
    first, second = resolve(files)
    assert targets(first) == {"math.wesl", "math/x.wesl"}
    assert targets(second) == {"excluded.wgsl"}
    assert [r.site.form for r in (first, second)] == ["wesl-import", "wesl-use"]
    rule = LayerRule("core", ("wgsl",), ("main.wesl",), ("**",), (), (), True, "Isolation.")
    collector = LayerCollector((rule,), excluded_paths=("excluded.wgsl",))
    collector.record(first)
    collector.record(second)
    report, = collector.finish().rule_reports
    assert (report.reference_count, report.unresolved_reference_count) == (2, 0)
    assert {edge.key.target for edge in report.edges} == {"math.wesl", "math/x.wesl", "excluded.wgsl"}
    assert ("excluded_path", "excluded.wgsl") in report.owners_seen


def test_owning_module_and_named_package_precedence():
    source = "src/sub/lib/a.WESL"
    files = {
        source: """import package::root;
import self::child;
import super::b;
import super::super::root;
import super::super::super::root;
import engine::entry;
import utils::tools::*;
import package::mixed;
""",
        "src/sub/package.wesl": "fn root() {}", "src/sub/package.wgsl": "fn root() {}",
        "src/package.wesl": "fn root() {}", "src/sub/lib/a/child.wesl": "", "src/sub/lib/b.wgsl": "",
        "src/sub/mixed.WGSL": "", "engine/package.wgsl": "const entry = 1;", "src/sub/tools.wesl": "",
    }
    opts = Wgsl("src", (), (Package("utils", "src/sub"), Package("engine", "engine")))
    assert [targets(ref) for ref in resolve(files, source, opts)] == [
        {"src/sub/package.wesl"}, {"src/sub/lib/a/child.wesl"}, {"src/sub/lib/b.wgsl"},
        {"src/sub/package.wesl"}, {UNKNOWN}, {"engine/package.wgsl"}, {"src/sub/tools.wesl"},
        {"src/sub/mixed.WGSL"},
    ]


def test_root_module_wildcards_and_missing_owners():
    files = {
        "package.wgsl": """import self::x;
import super::x;
import package::x::*;
import package::*;
import self::missing;
import package::facade::hidden;
""",
        "x.wesl": "", "facade.wgsl": "fn visible() {}",
    }
    assert [targets(ref) for ref in resolve(files, "package.wgsl")] == [
        {"x.wesl"}, {UNKNOWN}, {"x.wesl"}, {"package.wgsl"}, {UNKNOWN}, {UNKNOWN},
    ]


def test_public_bindings_target_facade_and_follow_excluded_cycle_once():
    files = {
        "main.wesl": "import package::api::{shown, original, hidden, direct};",
        "api.wesl": """public import package::impl::{original as shown, direct};
private import package::impl::hidden;""",
        "impl.wesl": "import package::api; fn original() {} fn hidden() {} fn direct() {}",
        "unused.wgsl": "import absent::thing;",
    }
    refs = resolve(files)
    assert [targets(r) for r in refs[:4]] == [{"api.wesl"}, {UNKNOWN}, {UNKNOWN}, {"api.wesl"}]
    assert [r.source for r in refs[4:]] == ["api.wesl"] * 3 + ["impl.wesl"]
    assert [targets(r) for r in refs[4:]] == [{"impl.wesl"}] * 3 + [{"api.wesl"}]


def test_aliases_shadow_and_conditional_aliases_retain_original():
    src = """import package::first as x;
@if(a) import package::second as y;
@if(b) import package::third as y;
import package::fourth;
fn f() { x::v(); y::v(); fourth::v(); ext::v(); missing::v(); }
"""
    files = {"main.wesl": src, **{name + ".wesl": "fn v() {}" for name in ("first", "second", "third", "fourth")}}
    refs = resolve(files, options=Wgsl(external_packages=("x", "y", "ext")))
    assert [targets(ref) for ref in refs[4:]] == [
        {"first.wesl"}, {"second.wesl", "third.wesl", ("external", "y")}, {"fourth.wesl"},
        {("external", "ext")}, {UNKNOWN, ("external", "missing")},
    ]


def test_conditional_and_unbounded_exports_are_uncertain():
    files = {
        "main.wesl": "import package::{a::x, b::x, c::x};",
        "a.wesl": "@if(flag) fn x() {}", "a/x.wgsl": "",
        "b.wesl": "@if(flag) public import package::a::x;",
        "c.wesl": "public import package::a::*;",
    }
    refs = resolve(files)
    assert [targets(r) for r in refs[:3]] == [
        {"a.wesl", "a/x.wgsl", UNKNOWN}, {"b.wesl", UNKNOWN}, {"c.wesl", UNKNOWN},
    ]
    assert targets(next(r for r in refs if r.source == "c.wesl")) == {"a.wesl"}


def test_candidate_cap_before_fanout():
    def many(n):
        files = {f"m{i}.wesl": "fn f() {}" for i in range(n)}
        files["main.wesl"] = "".join(f"import package::m{i} as M;\n" for i in range(n)) + "fn f(){ M::f(); }"
        return resolve(files)

    assert len(many(256)[-1].candidates) == 256
    with pytest.raises(LayerInputReadError, match="candidate") as exc:
        many(257)
    assert exc.value.fatal


@pytest.mark.parametrize("kind,limit", [("probe", 20_000_000), ("state", 250_000), ("contribution", 1_000_000)])
def test_resolver_charges_before_expansion(kind, limit):
    files = {"main.wesl": extract("import package::{a, b};")}
    seeds = frozenset(files)
    ctx = snapshot(files, seeds)
    ctx.charge(kind, limit)
    with pytest.raises(LayerInputReadError, match=kind + "-cap") as exc:
        list(resolve_wgsl(ctx, files, seeds))
    assert exc.value.fatal


def test_single_character_named_root_beats_repository():
    files = {
        "p/main.wesl": "import package::x; import super::x;",
        "x.wesl": "", "p/x.wesl": "",
    }
    opts = Wgsl(package=(Package("pkg", "p"),))
    assert [targets(r) for r in resolve(files, "p/main.wesl", opts)] == [{"p/x.wesl"}] * 2


def test_member_and_parameter_attributes_do_not_leak():
    src = """
struct S { @if(a) x: a::X, @if(b) y: b::Y, z: c::Z }
fn f(@if(x) a: p::Q, @if(y) b: p::Y) { some::f(); }
@if(enabled) fn g(@if(x) a: p::Q) { other::g(); }
"""
    facts = extract(src)
    assert [op.args[2:] for op in facts.declarations] == [("S", 0), ("f", 0), ("g", 65)]
    assert [(op.args[3], op.args[-1]) for op in facts.layer_ops] == [
        ("a::X", 1), ("b::Y", 1), ("c::Z", 0), ("p::Q", 1), ("p::Y", 1), ("some::f", 0),
        ("p::Q", 1), ("other::g", 1),
    ]


def test_incomplete_index_fails_before_resolution():
    bad = extract("import broken::;", invalid=True)
    with pytest.raises(LayerInputReadError) as failure:
        resolve({"main.wesl": "import package::x;", "excluded.wgsl": bad})
    assert failure.value.path == "excluded.wgsl" and not failure.value.fatal
    big = extract("import x::" + "a" * 8192 + ";", invalid=True)
    with pytest.raises(LayerInputReadError) as failure:
        resolve({"main.wesl": big})
    assert failure.value.fatal


def test_blocked_module_probe_and_missing_seed():
    with pytest.raises(LayerInputReadError, match="symlink"):
        resolve({"main.wesl": "import package::x;", "x.wgsl": ""}, blocked={"x.wesl": "symlink"})
    with pytest.raises(LayerInputReadError, match="missing-wgsl-facts"):
        resolve({})


def test_public_module_alias_inlines_and_cyclic_reexports():
    files = {
        "main.wesl": """public import package::api as lib;
fn f() { lib::ok(); lib::looped(); }
""",
        "api.wesl": """public import package::middle::{original as ok, circular as looped};""",
        "middle.wesl": """public import package::impl::f as original;
public import package::api::looped as circular;""",
        "impl.wesl": "fn f() {}",
    }
    refs = resolve(files)
    assert [r.source for r in refs] == ["main.wesl"] * 3 + ["api.wesl"] * 2 + ["middle.wesl"] * 2
    assert [targets(r) for r in refs] == [
        {"api.wesl"}, {"api.wesl"}, {"api.wesl", UNKNOWN}, {"middle.wesl"}, {"middle.wesl", UNKNOWN},
        {"impl.wesl"}, {"api.wesl", UNKNOWN},
    ]


def test_deep_reexport_chain_is_iterative_and_each_edge_stays_direct():
    files = {"main.wesl": "import package::m0::x;", "m1024.wesl": "fn x() {}"}
    files.update({f"m{i}.wesl": f"public import package::m{i+1}::x;" for i in range(1024)})
    refs = resolve(files)
    assert [targets(r) for r in refs] == [{f"m{i}.wesl"} for i in range(1025)]


def test_cached_consumer_follows_physical_root_and_rechecks_suffixes():
    blob = extract("import package::m;")
    files = {"main.wesl": blob, "p/same.wesl": blob, "m.wgsl": "", "p/m.wgsl": "", "p/m.WesL": ""}
    opts = Wgsl(package=(Package("pkg", "p"),))
    assert targets(resolve(files, options=opts)[0]) == {"m.wgsl"}
    assert targets(resolve(files, "p/same.wesl", opts)[0]) == {"p/m.WesL"}
    with pytest.raises(LayerInputReadError, match="symlink"):
        resolve(files, options=opts, blocked={"m.WESL": "symlink"})


def test_repeated_aliases_keep_distinct_physical_import_sites():
    files = {
        "main.wesl": "import package::{x as m, x as m}; fn f() { m::item(); }",
        "x.wesl": "fn item() {}",
    }
    refs = resolve(files)
    assert [targets(ref) for ref in refs] == [{"x.wesl"}] * 3
    assert len({r.site.site_key for r in refs}) == 3
