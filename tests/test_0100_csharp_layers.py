"""C# ownership from portable operations, including the Wave 2B integration witness."""

from dataclasses import replace

import pytest

from goodfence.engine_config import Csharp, EngineOptions
from goodfence.langs._csharp_layers import resolve_csharp
from goodfence.langs._csharp_ops import csharp_facts
from goodfence.layer_match import EngineContext
from goodfence.layers import LayerCollector
from goodfence.model import LayerRule
from goodfence.policy_layers import UNITY_RULES
from goodfence.source_io import LayerInputReadError, snapshot_dirs
from tests.test_0100_csharp_ops import BINDINGS, TYPE_MEMBERS, VALUE_CASES, bound_source, rows as fact_rows
from tests.test_0100_unity_json import index as unity_inventory


def context(files, *, excluded=(), external=(), unity=False):
    paths = frozenset(files)
    options = EngineOptions(csharp=Csharp(unity, tuple(external)))
    return EngineContext(paths, paths.difference(excluded), snapshot_dirs(paths), {}, (), options,
                         pytest.fail, pytest.fail)


def resolve(files, *, seeds=None, index=None, **kwargs):
    facts = {path: csharp_facts(text) for path, text in files.items()}
    assert not any(f.errors for f in facts.values())
    ctx = context(files, unity=index is not None, **kwargs)
    return list(resolve_csharp(ctx, facts, frozenset(files if seeds is None else seeds), index))


def targets(ref):
    return tuple(c.target for c in ref.candidates)


def rows(refs):
    return [(ref.raw_operand, targets(ref)) for ref in refs]


def test_global_conditional_partial():
    globals_path = "Assets/Game/Usings.g.cs"
    remote = "Assets/App/Linked/Run.cs"
    other = "Assets/App/Linked/Other/Run.cs"
    left = "Assets/Api/One.cs"
    right = "Assets/Api/Two.g.cs"
    src = """#if UNITY_EDITOR
Tool.Open();
#else
Tool.Close();
#endif
"""
    files = {
        remote: src, other: src,
        globals_path: "global using Tools;",
        left: "namespace Tools; partial class Tool {}",
        right: "namespace Tools { partial class Tool {} }",
    }
    inventory = unity_inventory({
        **dict.fromkeys(files),
        "Assets/Game/Game.asmdef": {"name": "Game"},
        "Assets/App/Linked/Link.asmref": {"reference": "Game"},
        "Assets/App/Linked/Other/Other.asmdef": {"name": "Other"},
    })
    refs = resolve(files, index=inventory, excluded=(right, globals_path))
    assert [(r.source, r.site.line, r.site.form, r.raw_operand) for r in refs] == [
        (remote, 2, "cs-qualified", "Tool.Open"),
        (remote, 4, "cs-qualified", "Tool.Close"),
        (globals_path, 1, "cs-import", "Tools"),
    ]
    for ref in refs:
        assert ref.lang == "csharp" and ref.site.file == ref.source
        assert ref.site.provenance == "Game"
        assert not ref.editor_guard
        assert targets(ref) == (left, right)
        assert [c.owner_kind for c in ref.candidates] == ["path", "excluded_path"]


def test_workspace_global_alias_and_import_from_nonseed():
    files = {
        "A.cs": "Api.Call(); Short.Run(); global::Short.Run();",
        "Lib.cs": "namespace Lib; class Api {}",
        "Usings.cs": r"global using Lib; global using @Sh\u006Frt /* = */ = global::Lib.Api;",
    }
    assert rows(resolve(files, seeds=["A.cs"])) == [
        ("Api.Call", ("Lib.cs",)), ("Short.Run", ("Lib.cs",)), ("global::Short.Run", ("",)),
    ]
    refs = resolve(files)
    assert [r.source for r in refs] == ["A.cs"] * 3 + ["Usings.cs"] * 2
    assert refs[-1].raw_operand == r"@Sh\u006Frt /* = */ = global::Lib.Api"


def test_parent_search_and_absolute_root_by_form():
    files = {
        "use.cs": """namespace Game.Feature {
    namespace Inner {
        using Lib;
        using static Lib.Api;
        using X = Lib;
        using Y = Lib.Api;
        using static global::Lib.Api;
        class C { void F() { Lib.Api.Run(); global::Lib.Api.Run(); X.Api.Run(); Y.Run(); } }
    }
}""",
        "root.cs": "namespace Lib { class Api {} }",
        "parent.cs": "namespace Game.Lib; class Api {}",
        "other.cs": "namespace Game.Lib; class Other {}",
    }
    api = ("parent.cs",)
    ns = ("other.cs", "parent.cs")
    root = ("root.cs",)
    assert rows(resolve(files)) == [
        ("Lib", ns), ("Lib.Api", api), ("X = Lib", ns), ("Y = Lib.Api", api),
        ("global::Lib.Api", root), ("Lib.Api.Run", api), ("global::Lib.Api.Run", root),
        ("X.Api.Run", api), ("Y.Run", api),
    ]


def test_imports_are_lexical_and_resolve_at_declaration():
    files = {
        "use.cs": """namespace Game {
    using Sub;
    using A = Sub;
    namespace N {
        using static A.Api;
        using B = Api;
        class C { void F() { Api.Run(); A.Api.Run(); B.Run(); } }
    }
    namespace N { class D { void F() { B.Run(); A.Api.Run(); } } }
}
namespace Game { class E { void F() { A.Api.Run(); Api.Run(); } } }
""",
        "lib.cs": "namespace Game.Sub; class Api {}",
        "decoy.cs": "namespace Game.N.Sub; class Api {}",
        "other.cs": "namespace Game; class F { void F1() { Api.Run(); A.Api.Run(); } }",
    }
    refs = resolve(files)
    assert [r.raw_operand for r in refs] == [
        "Sub", "A = Sub", "A.Api", "B = Api", "Api.Run", "A.Api.Run", "B.Run", "A.Api.Run",
    ]
    assert all(r.source == "use.cs" and targets(r) == ("lib.cs",) for r in refs)


def test_conditional_aliases_and_overlapping_imports():
    files = {
        "use.cs": """using One;
using Two;
#if FIRST
using X = One;
#else
using X = Two;
#endif
X.Api.Run(); Api.Run();
""",
        "1.cs": "namespace One; class Api {}",
        "2.cs": "namespace Two; class Api {}",
    }
    assert rows(resolve(files))[-2:] == [
        ("X.Api.Run", ("1.cs", "2.cs")), ("Api.Run", ("1.cs", "2.cs")),
    ]


def test_longest_prefix_nested_generics_and_distinct_sites():
    files = {
        "use.cs": """using static Lib.Outer<int>.Inner;
using T = Lib.Outer<int>;
T.Inner.Call();
Lib.Outer<string>.Run();
global::Lib.Outer<int>.Inner.Run(); global::Lib.Outer<int>.Inner.Run();
""",
        "outer.cs": "namespace Lib; partial class Outer<T> {}",
        "inner.cs": "namespace Lib; partial class Outer<T> { class Inner {} }",
        "unrelated.cs": "namespace Lib; class Something {}",
    }
    refs = resolve(files)
    inner = ("inner.cs",)
    outer = ("inner.cs", "outer.cs")
    assert [targets(r) for r in refs] == [inner, outer, inner, outer, inner, inner]
    assert refs[-2].site.offset == files["use.cs"].index("global::")
    assert refs[-1].site.offset == files["use.cs"].rindex("global::")


def test_wrong_kind_and_unknown_directives_absolute_and_unsupported():
    files = {
        "use.cs": """namespace Game;
using Lib.T;
using static Lib;
using Unknown;
using static Missing.T;
using Z = Nowhere;
using Pair = (int X, int Y);
global::Missing.Api.Call();
obj.Member(); Other.Foo();
""",
        "lib.cs": "namespace Lib; class T {}",
    }
    refs = resolve(files)
    assert [r.raw_operand for r in refs] == [
        "Lib.T", "Lib", "Unknown", "Missing.T", "Z = Nowhere", "Pair = (int X, int Y)", "global::Missing.Api.Call",
    ]
    assert all([c.kind for c in r.candidates] == ["unresolved"] for r in refs)


def test_import_does_not_own_an_arbitrary_receiver():
    files = {
        "use.cs": "using System; using Lib; namespace Game; obj.Method(); result.Value.ToString();",
        "lib.cs": "namespace Lib; class Api {}",
    }
    assert rows(resolve(files)) == [("System", ("ns:System",)), ("Lib", ("lib.cs",))]


def test_guard_spoof_and_shadow():
    src = """using UnityEditor;
class C {
    void M(object UnityEditor) {
        UnityEditor.Run();
        var Local = Get(); Local.Run();
        Field.Run(); global::Field.Run();
    }
    object Field;
#if UNITY_EDITOR
    void F() { UnityEditor.Call(); }
#endif
}
"""
    files = {"use.cs": src, "owners.cs": "class Field {} class Local {}"}
    refs = resolve(files)
    assert rows(refs) == [
        ("UnityEditor", ("ns:UnityEditor",)), ("global::Field.Run", ("owners.cs",)),
        ("UnityEditor.Call", ("ns:UnityEditor",)),
    ]
    assert [r.editor_guard for r in refs] == [False, False, True]
    spoof = resolve({**files, "use.cs": "#define UNITY_EDITOR\n" + src})
    assert rows(spoof) == rows(refs)
    assert not any(r.editor_guard for r in spoof)


def test_guard_only_changes_site_source_role():
    path = "Assets/Game.cs"
    files = {path: "#if UNITY_EDITOR\nusing UnityEditor;\n#endif\nUnityEditor.Open();"}
    index = unity_inventory({path: None})
    rule = LayerRule("runtime", ("csharp",), ("Assets/**",), (), ("ns:UnityEditor",), (), False,
                     "No editor APIs.", from_role="runtime")
    collector = LayerCollector((rule, replace(rule, id="editor", from_role="editor"),
                                replace(rule, id="default", from_role="default")))
    collector.bind_roles(index.roles)
    for ref in resolve(files, index=index):
        collector.record(ref)
    reports = collector.finish().rule_reports
    assert {r.id: [site.line for site in r.edges[0].sites] for r in reports} == {
        "runtime": [4], "editor": [2], "default": [2, 4],
    }
    assert all("Assembly-CSharp" in r.edges[0].evidence for r in reports)


@pytest.mark.parametrize("root", ["System", "Microsoft", "UnityEngine", "UnityEditor", "NUnit"])
def test_builtins(root):
    refs = resolve({"use.cs": f"using {root}.Api; global::{root}.Api.Call(); {root}Suffix.Member();"})
    assert len(refs) == 2
    assert all([(c.kind, c.target) for c in r.candidates] == [("external", "ns:" + root)] for r in refs)


def test_external_longest_dotted_prefix_and_alias():
    refs = resolve({
        "use.cs": """using A = Vendor.Lib.Tools;
using Vendor.Library;
using Vendor.Lib.Tools.Experimental;
A.Api.Call(); Vendor.LibTools.Run(); vendor.Lib.Tools.Run(); Vendor.Lib.Feature.Run();
""",
    }, external=("Vendor.Lib", "Vendor.Lib.Tools"))
    assert rows(refs) == [
        ("A = Vendor.Lib.Tools", ("ns:Vendor.Lib.Tools",)), ("Vendor.Library", ("",)),
        ("Vendor.Lib.Tools.Experimental", ("ns:Vendor.Lib.Tools",)),
        ("A.Api.Call", ("ns:Vendor.Lib.Tools",)), ("Vendor.Lib.Feature.Run", ("ns:Vendor.Lib",)),
    ]


@pytest.mark.parametrize("root", ["System", "Vendor.Lib", "UnityEditor", "NUnit"])
def test_local_owners_survive_external_classification(root):
    files = {
        "lib.cs": f"namespace {root}; class Local {{}}",
        "use.cs": f"using {root}; using static {root}.Local; {root}.Local.Run();",
    }
    refs = resolve(files, external=("Vendor.Lib",))
    assert len(refs) == 3
    for ref in refs:
        assert "lib.cs" in targets(ref)
        if root in ("UnityEditor", "NUnit"):
            assert "ns:" + root in targets(ref)


def test_index_errors_and_missing_seeds_fail_closed():
    with pytest.raises(LayerInputReadError, match="cs-incomplete-using"):
        list(resolve_csharp(context({}), {"bad.cs": csharp_facts("using Broken")}, frozenset(), None))
    with pytest.raises(LayerInputReadError, match="missing-csharp-facts"):
        list(resolve_csharp(context({}), {}, frozenset({"missing.cs"}), None))


@pytest.mark.parametrize("kind,limit", [("state", 250_000), ("probe", 20_000_000), ("contribution", 1_000_000)])
def test_budget_charged_before_yield(kind, limit):
    facts = {"use.cs": csharp_facts("using Lib; Api.Call();"), "lib.cs": csharp_facts("namespace Lib; class Api {}")}
    ctx = context(facts)
    ctx.charge(kind, limit)
    with pytest.raises(LayerInputReadError, match=f"engine-{kind}-cap") as error:
        next(resolve_csharp(ctx, facts, frozenset(facts), None))
    assert error.value.fatal


def test_distinct_candidate_limit():
    owners = {f"{i}.cs": "namespace N; partial class T {} partial class T {}" for i in range(256)}
    use = {"use.cs": "N.T.Run();"}
    ref, = resolve({**owners, **use}, seeds=use)
    assert targets(ref) == tuple(sorted(owners))
    with pytest.raises(LayerInputReadError, match="candidate-cap") as error:
        resolve({**owners, **use, "extra.cs": "namespace N; partial class T {}"}, seeds=use)
    assert error.value.fatal


def test_dotted_namespace_contributes_to_parent_alias():
    files = {
        "alias.cs": "using T = Tools; T.Math.Api.Run();",
        "api.cs": "namespace Tools.Math; class Api {}",
        "decoy.cs": "namespace ToolsExtra.Math; class Api {}",
    }
    assert rows(resolve(files)) == [("T = Tools", ("api.cs",)), ("T.Math.Api.Run", ("api.cs",))]


def test_conditional_declaration_allows_outer_owner():
    files = {
        "use.cs": "namespace Game; Lib.Api.Run();",
        "local.cs": "#if FEATURE\nnamespace Game.Lib; class Api {}\n#endif",
        "root.cs": "namespace Lib; class Api {}",
    }
    ref, = resolve(files)
    assert targets(ref) == ("local.cs", "root.cs")


def test_relative_external_cannot_mask_concrete_root_owner():
    files = {
        "use.cs": "namespace Game; Lib.Api.Run();",
        "root.cs": "namespace Lib; class Api {}",
    }
    ref, = resolve(files, external=("Game.Lib",))
    assert "root.cs" in targets(ref)


def test_deeper_external_does_not_bypass_managed_rule():
    refs = resolve({"use.cs": "using UnityEditor.SceneManagement;"}, external=("UnityEditor.SceneManagement",))
    assert rows(refs) == [("UnityEditor.SceneManagement", ("ns:UnityEditor", "ns:UnityEditor.SceneManagement"))]


def test_primary_and_ordinary_constructor_parameters():
    src = """
class Primary(object P) { void Run() { P.Run(); } }
class C {
    C(object Param) : base(Param.Name) { Param.Call(); }
    void Other() { Param.Call(); }
}
"""
    assert [row[-2] for row in fact_rows(src)] == [
        f"#0#{src.index('P)') + 1}", f"#0#{src.index('Param)') + 1}", f"#0#{src.index('Param)') + 1}", "#0#0"
    ]
    files = {"use.cs": src, "lib.cs": "namespace P { class Run {} } namespace Param { class Call {} }"}
    assert rows(resolve(files)) == [("Param.Call", ("lib.cs",))]


@pytest.mark.parametrize("member", [
    "object Run(object value) => (EditorApi.Tool)value;",
    "object Run(object value) => (EditorApi.Tool[])(value);",
    "EditorApi.Tool field;", "EditorApi.Tool? Property { get; set; }",
    "EditorApi.Tool[] Run() => null;", "void Run(EditorApi.Tool arg) {}",
    "class Child : EditorApi.Tool {}", "record Child<T>(T arg) : Base(arg), EditorApi.Tool;",
    "void Run<T>() where T : class, EditorApi.Tool {}",
    "[EditorApi.Tool] void Run() {}", "[Other, EditorApi.Tool()] void Run() {}",
    "[return: EditorApi.Tool] object Run() => null;",
])
def test_type_head_ignores_field_shadow(member):
    src = f"class C {{ object EditorApi; {member} }}"
    assert shadow_edges(src)
    assert fact_rows(src) == [("cs-qualified", "EditorApi.Tool", None, "#0#0", 0)]


@pytest.mark.parametrize("expression", [
    "EditorApi.Value ? Get() : null", "(EditorApi.Value)!", "items[EditorApi.Value]",
    "Use(EditorApi.Value)", "(EditorApi.Value) is string", "EditorApi.Value[0]",
])
def test_grouped_and_indexed_values_keep_field_shadow(expression):
    src = f"class C {{ object EditorApi; object Run() => {expression}; }}"
    assert not shadow_edges(src)
    assert fact_rows(src) == [("cs-qualified", "EditorApi.Value", None, f"#0#{src.index('EditorApi') + 1}", 0)]


@pytest.mark.parametrize("binding", BINDINGS)
@pytest.mark.parametrize("member", TYPE_MEMBERS)
def test_type_dependency_survives_value_shadow(binding, member):
    edge, = shadow_edges(bound_source(binding, member, member=True))
    assert edge.as_tuple() == ("unity-runtime-no-editor", "csharp", "Assets/Run.cs", "path", "Assets/Editor/Tool.cs")


@pytest.mark.parametrize("binding", BINDINGS)
@pytest.mark.parametrize("code", VALUE_CASES)
def test_value_expression_avoids_editor_dependency(binding, code):
    assert not shadow_edges(bound_source(binding, code))


def shadow_edges(source):
    files = {
        "Assets/Run.cs": source,
        "Assets/Editor/Tool.cs": "namespace EditorApi; class Tool {} class ToolException {} struct S {} "
                                 "class Value {} class Val {} class Level {} class Attr {} class Run {} "
                                 "class Arr {} class Flag {} class Bits {} class Items {} class Key {} "
                                 "class Idx {} class A {} class B {} class Error {} class Task {} "
                                 "class Group {} interface ITool {} class Count {} class Max {} "
                                 "class Open {} class Get {} class Name {}",
    }
    index = unity_inventory(dict.fromkeys(files), rules=UNITY_RULES)
    collector = LayerCollector(UNITY_RULES)
    collector.bind_roles(index.roles)
    for ref in resolve(files, index=index):
        collector.record(ref)
    return collector.finish().edges


@pytest.mark.parametrize("member", [
    "object EditorApi; void F() { var x = EditorApi.Value; EditorApi.Run(); }",
    "void F() { object EditorApi; var x = EditorApi.Value; EditorApi.Run(); }",
    "void F(object EditorApi) { var x = EditorApi.Value; EditorApi.Run(); }",
])
def test_value_shadow_keeps_only_absolute_reference(member):
    target = "Assets/Editor/Tool.cs"
    files = {
        "Assets/Run.cs": f"class C {{ {member} object EditorApiValue => global::EditorApi.Value; }}",
        target: "namespace EditorApi; class Value {} class Run {}",
    }
    assert rows(resolve(files, index=unity_inventory(dict.fromkeys(files)))) == [
        ("global::EditorApi.Value", (target,)),
    ]


def test_shadow_field_only_applies_to_relative_chains():
    path = "use.cs"
    fact = csharp_facts("using System; System.Console.Write(); global::System.Console.Write();")
    ops = tuple(replace(op, args=(*op.args[:4], "#0#7", op.args[-1])) for op in fact.layer_ops)
    facts = {path: replace(fact, layer_ops=ops)}
    refs = resolve_csharp(context(facts), facts, frozenset(facts), None)
    assert rows(refs) == [("System", ("ns:System",)), ("global::System.Console.Write", ("ns:System",))]


def test_distinct_unknown_asmrefs_do_not_share_global_aliases():
    a, b = "Assets/A/A.cs", "Assets/B/B.cs"
    link = {"reference": "GUID:" + "1" * 32}
    files = {a: "global using A = UnityEditor;", b: "A.Api.Run();"}
    index = unity_inventory({**dict.fromkeys(files), "Assets/A/A.asmref": link, "Assets/B/B.asmref": link})
    assert index.owners[a] != index.owners[b]
    ref, = resolve(files, index=index)
    assert ref.source == a and ref.site.provenance == index.owners[a]
    assert targets(ref) == ("ns:UnityEditor",)


def test_replay_same_blob_against_changed_ownership():
    from goodfence.cache_ir import decode_record, encode_record

    source, globals_path = "Assets/Consumer.cs", "Assets/Imports.cs"
    text = "Tool.Show();"
    key = b"c" * 32
    blob = encode_record(key, csharp_facts(text), expected_text=text)
    facts = {source: decode_record(blob, key, expected_text=text),
             globals_path: csharp_facts("global using Tool = UnityEditor.EditorWindow;")}
    inventory = unity_inventory(dict.fromkeys(facts))
    separate = replace(inventory, owners={**inventory.owners, source: "Separate"})
    sdk = [("Tool.Show", ("ns:UnityEditor",))]
    for index, expected in [(inventory, sdk), (separate, []), (None, sdk)]:
        refs = resolve_csharp(context(facts, unity=index is not None), facts, frozenset({source}), index)
        assert rows(refs) == expected


def test_conditional_import_does_not_hide_outer_type():
    files = {
        "use.cs": "namespace Game;\n#if FEATURE\nusing Lib;\n#endif\nApi.Run();",
        "local.cs": "namespace Lib; class Api {}",
        "root.cs": "class Api {}",
    }
    assert rows(resolve(files)) == [("Lib", ("local.cs",)), ("Api.Run", ("local.cs", "root.cs"))]


def test_partial_owners_and_unknown_debt_in_collector():
    files = {
        "use.cs": "using Missing; global::Lib.Api.Call(); global::Lib.Api.Call();",
        "first.cs": "namespace Lib; partial class Api {}",
        "second.g.cs": "namespace Lib; partial class Api {}",
    }
    excluded = ("second.g.cs",)
    rule = LayerRule("api", ("csharp",), ("use.cs",), ("**",), (), (), False, "Boundary.")
    narrow = replace(rule, id="first", to_globs=("first.cs",))
    collector = LayerCollector((rule, narrow), excluded_paths=excluded, all_repo_paths=files)
    for ref in resolve(files, seeds=["use.cs"], excluded=excluded):
        collector.record(ref)
    report, first = collector.finish().rule_reports
    assert report.reference_count == 3 and report.unresolved_reference_count == 1
    assert first.excluded_owners == excluded
    assert ("excluded_path", "second.g.cs") in report.owners_seen
    assert {(e.key.kind, e.key.target): len(e.sites) for e in report.edges} == {
        ("path", "first.cs"): 2, ("path", "second.g.cs"): 2, ("unresolved", '["cs-import","Missing"]'): 1,
    }


def test_more_specific_external_preserves_local_prefix():
    files = {"lib.cs": "namespace Vendor.Local; class Thing {}", "use.cs": "Vendor.SDK.Run();"}
    ref, = resolve(files, external=["Vendor.SDK"])
    assert targets(ref) == ("ns:Vendor.SDK", "lib.cs")


def test_global_static_nested_type_and_guard_are_site_specific():
    files = {
        "api.cs": "class Outer { public class Nested {} }",
        "globals.cs": "#if UNITY_EDITOR\nglobal using static global::Outer;\n#endif",
        "use.cs": "Nested.Run(); global::Nested.Run();",
    }
    refs = resolve(files)
    assert rows(refs) == [
        ("global::Outer", ("api.cs",)), ("Nested.Run", ("api.cs",)), ("global::Nested.Run", ("",)),
    ]
    assert [r.editor_guard for r in refs] == [True, False, False]
