"""Shared interfaces for engine configuration, snapshots and collection."""

from dataclasses import dataclass, field, FrozenInstanceError, replace
from inspect import Parameter, signature
import tomllib

import pytest

from goodfence import config_values, layer_config
from goodfence.config import GoodfenceConfig, format_config, parse_config
from goodfence.engine_config import Assembly, EngineOptions, Wgsl, format_engine, parse_engine
from goodfence.langs.registry import LANG_REGISTRY, resolve_langs, scan_files
from goodfence.layer_match import EngineContext
from goodfence.layers import LayerCollector, LayerSnapshot, engine_context
from goodfence.model import LayerCandidate, LayerKey, LayerRef, LayerRule, LayerSite, Roles, UnityIndex
from goodfence.policy_diff import (
    _build_policy_bundle, _diff_layer_rules, diff_policies, layer_rules_equivalent,
    policy_scan_matches, resolve_policy_langs, resolver_equal,
)
from goodfence.source_io import LayerInputReadError, snapshot_dirs

RULE = LayerRule("core", ("csharp",), ("Assets/**",), ("Lib/**",), (), (), True, "Isolation.")


def test_registry():
    legacy = ["rust", "python", "cpp", "csharp", "jsts", "mobile"]
    for spec in (None, "auto", ["auto"], [], ""):
        assert resolve_langs(spec) == legacy
    assert resolve_langs("wgsl,hlsl,gdshader,cs") == ["wgsl", "hlsl", "gdshader", "csharp"]
    assert tuple(LANG_REGISTRY) == config_values.LANG_KEYS
    assert parse_config('[cycles]\ngate="all"')[0].cycles_gate == config_values.GATE_KEYS
    explicit = GoodfenceConfig(languages="wgsl,cs", layer_rules=(replace(RULE, langs=("wgsl",)),))
    assert resolve_policy_langs(explicit, "auto") == ["wgsl", "csharp"]
    with pytest.raises(ValueError, match="omits"):
        resolve_policy_langs(replace(explicit, languages="auto"), None)
    for lang in config_values.SHADER_LANGS:
        assert scan_files({}, [lang]).graphs[f"{lang}:workspace"].nodes == ()
    snap = scan_files({}, ["csharp"], config=GoodfenceConfig(layer_rules=(RULE,)))
    assert snap.layers.status == "complete" and snap.layers.rule_reports[0].source_count == 0


def test_shared_contracts():
    for name in ("_array", "_strings", "_selectors", "_roots", "_is_selector", "_valid_literal", "is_layer_path"):
        assert getattr(config_values, name) is getattr(layer_config, name)
    for obj, names in ((LayerRef, ("cpp_context", "editor_guard")), (LayerRule, ("from_role", "to_role")),
                       (GoodfenceConfig, ("engine",)), (format_config, ("engine",))):
        for name in names:
            assert signature(obj).parameters[name].kind is Parameter.KEYWORD_ONLY
    mapping = {"a": "owner"}
    index = UnityIndex(mapping, {}, {}, {}, (), ())
    mapping.clear()
    assert index.owners == {"a": "owner"}
    with pytest.raises(TypeError):
        index.names["name"] = "a"
    for obj in (index, Roles(frozenset(), frozenset()), EngineOptions()):
        assert not hasattr(obj, "__dict__")
        with pytest.raises(FrozenInstanceError):
            setattr(obj, next(iter(obj.__dataclass_fields__)), None)


def test_canonical_options():
    table = tomllib.loads("""
[layers.wgsl]
package_root = "Sources"
external_packages = ["x", "a"]
[[layers.wgsl.package]]
name = "z"
root = "Sources/Sub"
[[layers.wgsl.package]]
name = "b"
root = "Other"
[layers.hlsl]
include_roots = ["z", "a"]
external_includes = ["/Engine/Generated/**", "Packages/foo/**", "UnityCG.cginc"]
[[layers.hlsl.search]]
id = "x"
from = ["z/**", "a/**"]
include_roots = []
quote_roots = ["d", "."]
[[layers.hlsl.mount]]
prefix = "Packages/foo"
root = "Packages/foo"
[[layers.hlsl.mount]]
prefix = "/Plugin/Water"
root = "z"
[layers.gdshader]
project_root = "game"
[layers.csharp]
unity = true
external_namespaces = ["N.Game", "A"]
external_assemblies = ["Foo", "dll:lib.dll", { name="A", guid="ABCDEF0123456789ABCDEF0123456789" }]
[[layers.forbid]]
id = "keep"
""")["layers"]
    options, rest = parse_engine(table)
    assert rest == {"forbid": [{"id": "keep"}]} and "wgsl" in table
    assert options.wgsl.package[0].name == "b"
    assert options.hlsl.include_roots == ("z", "a")
    assert options.hlsl.mount[0].prefix == "/Plugin/Water"
    assert options.hlsl.search[0].from_globs == ("a/**", "z/**")
    assert options.hlsl.search[0].quote_roots == ("d", ".")
    assert options.csharp.external_assemblies[0] == Assembly("A", "abcdef0123456789" * 2)
    section = format_engine(options)
    assert parse_engine(tomllib.loads(section)["layers"]) == (options, {})
    assert format_engine(EngineOptions()) == ""


@pytest.mark.parametrize("lang", ["wgsl", "gdshader", "hlsl", "csharp"])
def test_engine_table_requires_rule(lang):
    assert parse_config(f'languages=["{lang}"]\n[layers.{lang}]')[1]
    text = format_config(languages=(lang,), layer_rules=(replace(RULE, langs=(lang,)),))
    assert parse_config(text + f"\n[layers.{lang}]\n")[1] is None


@pytest.mark.parametrize("root", ["", "x/", "/a", "a//b", "./a", "x/..", ".git", "a/.goodfence",
                                  "A:\\path", "C:x", "a/*", "a?", "a[b]", "\0", "\ud800", "é" * 513, True])
def test_bad_roots(root):
    for table in ({"wgsl": {"package_root": root}}, {"hlsl": {"include_roots": [root]}},
                  {"gdshader": {"project_root": root}}):
        with pytest.raises(ValueError):
            parse_engine(table)


@pytest.mark.parametrize("lang,row", [
    ("hlsl", {"foo": []}), ("wgsl", True), ("gdshader", {"project_root": []}),
    ("wgsl", {"external_packages": ["super"]}), ("wgsl", {"external_packages": ["a", "a"]}),
    ("wgsl", {"package": [{"name": "package", "root": "a"}]}),
    ("wgsl", {"package": [{"name": "a", "root": "."}]}),
    ("wgsl", {"package": [{"name": "x", "root": "a"}], "external_packages": ["x"]}),
    ("wgsl", {"package": [{"name": "x", "root": "a"}, {"name": "y", "root": "a/b"}]}),
    ("hlsl", {"search": [{"id": "a", "from": ["**"]}]}),
    ("hlsl", {"search": [{"id": "a", "from": [], "include_roots": []}]}),
    ("hlsl", {"search": [{"id": "A", "from": ["**"], "include_roots": []}]}),
    ("hlsl", {"search": [{"id": "a", "from": ["**"], "include_roots": ["a"], "quote_roots": ["a"]}]}),
    ("hlsl", {"external_includes": ["a/*"]}), ("hlsl", {"external_includes": ["a/**/b"]}),
    ("hlsl", {"mount": [{"prefix": "/A", "root": "."}, {"prefix": "/A/B", "root": "."}]}),
    ("csharp", {"unity": 1}), ("csharp", {"external_namespaces": ["Foo..Game"]}),
    ("csharp", {"external_assemblies": ["dll:foo/a.dll"]}), ("csharp", {"external_assemblies": ["dll:a"]}),
    ("csharp", {"external_assemblies": ["A", {"name": "A", "guid": "a" * 32}]}),
    ("csharp", {"external_assemblies": [{"name": "A", "guid": "a" * 31}]}),
    ("csharp", {"external_assemblies": [{"name": "A", "guid": "a" * 32}, {"name": "B", "guid": "A" * 32}]}),
])
def test_invalid_options(lang, row):
    with pytest.raises(ValueError):
        parse_engine({lang: row})


def test_limits_and_virtual_names():
    packages = [f"p{i}" for i in range(256)]
    parse_engine({"wgsl": {"external_packages": packages, "package_root": "é" * 512}})
    with pytest.raises(ValueError):
        parse_engine({"wgsl": {"external_packages": packages + ["extra"]}})
    for prefix in ("Assets/foo", "Packages", "Packages/p/sub", "/.", "//X", "/X/../Y", "rel", "/X/"):
        with pytest.raises(ValueError):
            parse_engine({"hlsl": {"mount": [{"prefix": prefix, "root": "."}]}})


@pytest.mark.parametrize("change,unity", [
    ({"from_role": "runtime"}, False), ({"to_role": "editor", "langs": ("csharp", "python")}, True),
    ({"from_role": "invalid"}, True), ({"to_role": "editor", "to_globs": (), "to_external": ("ns:Foo",)}, True),
])
def test_role_constraints(change, unity):
    cfg = format_config(layer_rules=(replace(RULE, **change),))
    if unity:
        cfg += "\n[layers.csharp]\nunity=true"
    assert parse_config(cfg)[1]


@pytest.mark.parametrize("lang,target", [
    ("csharp", "asm:UnityEditor"), ("csharp", "dll:nunit.framework.dll"),
    ("csharp", "ns:UnityEditor"), ("wgsl", "bevy_pbr"), ("hlsl", "/Engine/Generated/test.ush"),
])
def test_external_debt(lang, target):
    key = LayerKey("core", lang, "x", "external", target)
    rule = replace(RULE, langs=(lang,), to_globs=(), to_external=(target,), waivable=True)
    rows = tomllib.loads(layer_config.format_layer_edges([key]))["layer_edge"]
    assert layer_config.parse_layer_edges(rows) == {key}
    waiver = dict(id="one", symbol=key.canonical_json(), reason="test", expires="2030-01-01",
                  rule=layer_config.LAYER_RULE_FORBIDDEN)
    covered, errors = layer_config.parse_layer_waivers((rule,), frozenset(), (waiver,))
    assert not errors and key in covered


def context():
    paths = frozenset({"game/Foo", "game/FOO", "game/café", "game/sub/a", "other/b"})
    return EngineContext(paths, paths, snapshot_dirs(paths), {"game/link": "symlink"}, (),
                         EngineOptions(), lambda _: b"", lambda _: iter(()))


def test_lookup_checks_canceled_segments_and_floor():
    ctx = context()
    assert ctx.lookup("game", "Foo", fold=True) == ("game/Foo",)
    assert ctx.lookup("game", "foo", fold=True) == ("game/FOO", "game/Foo")
    assert ctx.lookup("game", "foo") == ()
    assert ctx.lookup("game", "cafe\u0301", fold=True) == ("game/café",)
    assert ctx.lookup("game/sub", "../Foo", floor="game", parents=True) == ("game/Foo",)
    for operand in ("../other/b", "../game/Foo", "/Foo", "C:/Foo", "link/../Foo", ".git/../Foo",
                    "link/a", "..", "a\\b", "a//b", "a\0"):
        with pytest.raises(LayerInputReadError):
            ctx.lookup("game", operand, parents=True, floor="game")
    with pytest.raises(LayerInputReadError, match="symlink"):
        ctx.lookup("game/link/a", "../../Foo", parents=True)


@pytest.mark.parametrize("kind,limit", [("probe", 20_000_000), ("state", 250_000), ("contribution", 1_000_000)])
def test_invocation_limits(kind, limit):
    ctx = context()
    ctx.charge(kind, limit)
    with pytest.raises(LayerInputReadError) as failure:
        ctx.charge(kind)
    assert failure.value.fatal
    context().charge(kind, limit)


def test_context_uses_snapshot_and_checks_roots(tmp_path):
    (tmp_path / "a.wgsl").write_bytes(b"abc")
    rules = (replace(RULE, langs=("wgsl",)),)
    cfg = GoodfenceConfig(languages="wgsl", layer_rules=rules)
    snapshot = LayerSnapshot(tmp_path, cfg)
    ctx = engine_context(snapshot, cfg, rules)
    raw = ctx.read_bytes("a.wgsl")
    assert dict(ctx.read_sources(["a.wgsl"]))["a.wgsl"] is raw
    with pytest.raises(LayerInputReadError):
        engine_context(snapshot, replace(cfg, engine=EngineOptions(wgsl=Wgsl("missing"))), rules)
    snapshot.verify()


def test_collector_keeps_each_concrete_owner_and_profile_unknown():
    source = "Assets/gen.g.cs"
    rules = (replace(RULE, from_role="runtime", to_role="tests"),
             replace(RULE, id="editor", from_role="editor", to_role="tests"))
    collector = LayerCollector(rules, excluded_paths=(source, "Lib/A.cs"))
    collector.bind_roles({
        source: Roles(frozenset({"runtime", "default"}), frozenset({"runtime"})),
        **{f"Lib/{name}.cs": Roles(frozenset(), frozenset({"tests"})) for name in "AB"},
    })
    site = LayerSite(source, 1, 0, "cs-import", "first")
    paths = tuple(LayerCandidate("path", f"Lib/{n}.cs", "path", f"Lib/{n}.cs") for n in "ABC")
    ref = LayerRef("csharp", source, site, "Foo", paths)
    collector.record(ref)
    collector.record(replace(ref, site=replace(site, provenance="second"), candidates=()))
    collector.record(replace(ref, site=replace(site, offset=7), editor_guard=True))
    result = collector.finish()
    assert result.status == "complete"
    core, editor = result.rule_reports
    assert (core.source_count, core.reference_count, core.unresolved_reference_count) == (1, 1, 1)
    assert ("excluded_path", "Lib/A.cs") in core.owners_seen
    assert {e.key.target for e in core.edges} == {"Lib/A.cs", "Lib/B.cs", '["cs-import","Foo"]'}
    assert (editor.reference_count, editor.unresolved_reference_count) == (1, 0)
    assert {e.key.target for e in editor.edges} == {"Lib/A.cs", "Lib/B.cs"}
    assert all(e.sites[0].offset == 7 for e in editor.edges)


def test_config_comparison_and_roles_in_both_directions():
    @dataclass(frozen=True)
    class Future(GoodfenceConfig):
        future: int = field(default=1, compare=False)

    original = _build_policy_bundle({})
    for a, b in ((GoodfenceConfig(), Future()), (Future(), Future(future=2))):
        assert not policy_scan_matches(a, b, None)
        for old, new in ((a, b), (b, a)):
            diff = diff_policies(replace(original, config=old), replace(original, config=new))
            assert any("future" in message for message in diff.loosened)
    before = GoodfenceConfig(layer_rules=(replace(RULE, from_role="runtime"),))
    after = replace(before, layer_rules=(RULE,))
    loose, tight = [], []
    _diff_layer_rules(before, after, loose, tight)
    assert not loose and len(tight) == 1
    changed = replace(after, engine=EngineOptions(wgsl=Wgsl("dir")))
    assert not resolver_equal(after, changed, "wgsl") and resolver_equal(after, changed, "hlsl")
    assert not policy_scan_matches(after, changed, None)
    assert layer_rules_equivalent(RULE, replace(RULE, reason="Another reason", waivable=True))


def test_shaderlab_uncovered_and_shared_matching_budget():
    rule = replace(RULE, langs=("hlsl",))
    files = {"Assets/Foo.shader", "Assets/Bar.SHADER", "Assets/X.hlsl"}
    collector = LayerCollector((rule,), all_repo_paths=files, excluded_paths=("Assets/Foo.shader",))
    collector.note_source("hlsl", "Assets/X.hlsl")
    report, = collector.finish().rule_reports
    assert report.uncovered_files == ("Assets/Bar.SHADER",)
    ctx = context()
    collector = LayerCollector((rule,))
    collector.bind_engine(ctx)
    ctx.charge("probe", 20_000_000)
    with pytest.raises(LayerInputReadError, match="probe-cap"):
        collector.note_source("hlsl", "Assets/X.hlsl")


def test_hlsl_external_prefix_and_grouped_leaves():
    rule = replace(RULE, langs=("hlsl",), to_globs=(), to_external=("/Engine/Generated/**",))
    collector = LayerCollector((rule,))
    site = LayerSite("Assets/Game.hlsl", 1, 0, "hlsl-include", "profile")
    target = "/Engine/Generated/a.h"
    hit = LayerCandidate("external", target, "external", target)
    other = replace(hit, target="/Engine/GeneratedExtra/a.h")
    ref = LayerRef("hlsl", site.file, site, target, (hit, other))
    collector.record(ref)
    collector.record(replace(ref, site=replace(site, offset=5)))
    report, = collector.finish().rule_reports
    assert (report.reference_count, report.unresolved_reference_count) == (2, 0)
    edge, = report.edges
    assert edge.key.target == target
    assert [s.offset for s in edge.sites] == [0, 5]
