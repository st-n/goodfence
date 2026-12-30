"""Assembly graph, provenance and snapshot-only membership witnesses."""

import pytest

from goodfence.engine_config import Assembly
from goodfence.layers import LayerCollector
from goodfence.model import LayerRule
from goodfence.policy_layers import UNITY_RULES
from tests.test_0100_unity_json import DEF, GAME, GUID, REF, index, rejected

# Reduced from Unity-Technologies/Graphics at 8cdc2f0dd908cb746167170e044818eb459f2251,
# Packages/com.unity.render-pipelines.core/Runtime/Unity.RenderPipelines.Core.Runtime.asmdef.
CORE = "Unity.RenderPipelines.Core.Runtime"
CORE_PATH = f"Packages/com.unity.render-pipelines.core/Runtime/{CORE}.asmdef"
IDS = (
    "75469ad4d38634e559750d17036d5f7c",
    "d8b63aba1907145bea998dd612889d6b",
    "e0cd26848372d4e5c891c569017e11f1",
    "2665a8d13d1b3f18800f46e256720795",
)


def endpoint(ref):
    candidate, = ref.candidates
    return candidate.kind, candidate.target


def test_graphics_partial_external_identity_and_local_precedence():
    graphics = {
        "name": CORE, "rootNamespace": "", "references": ["GUID:" + guid for guid in IDS],
        "includePlatforms": [], "excludePlatforms": [], "allowUnsafeCode": True, "overrideReferences": False,
        "precompiledReferences": [], "autoReferenced": True, "defineConstraints": [],
        "versionDefines": [
            {"name": "com.unity.modules.xr", "expression": "1.0.0", "define": "ENABLE_XR_MODULE"},
            {"name": "com.unity.inputsystem", "expression": "0.0.0", "define": "ENABLE_INPUT_SYSTEM_PACKAGE"},
        ],
        "noEngineReferences": False,
    }
    files = {"Assets/X.cs": None, CORE_PATH: graphics}
    assert [endpoint(ref) for ref in index(files).refs] == [("unresolved", "")] * 4
    external = (Assembly("Unity.InputSystem", IDS[0]), Assembly("Unity.Mathematics", IDS[1]))
    files.update({DEF: GAME, DEF + ".meta": ("guid: " + IDS[1]).encode()})
    result = index(files, external=external, excluded=(DEF,))
    assert [endpoint(ref) for ref in result.refs] == [
        ("external", "asm:Unity.InputSystem"), ("path", DEF), ("unresolved", ""), ("unresolved", ""),
    ]
    assert result.refs[1].candidates[0].owner_kind == "excluded_path"
    assert all(ref.source == CORE_PATH and CORE in ref.site.provenance for ref in result.refs)


def test_nested_asmref_and_missing_guid():
    nested = "Assets/Game/Child/Child.asmdef"
    local = "Assets/Game/Child/A.cs"
    remote = "Assets/Remote/Deep/B.cs"
    override = "Assets/Remote/Deep/Sub/Ref.asmref"
    unknown = "Assets/Remote/Deep/Sub/Unknown.cs"
    missing = "GUID:" + "0" * 32
    other = "Packages/P/R.asmref"
    files = {
        DEF: GAME, "Assets/Game/A.cs": None, nested: {"name": "Child", "references": ["Game"]},
        nested + ".meta": ("guid: " + GUID).encode(), local: None, remote: None,
        REF: {"reference": "GUID:" + GUID.upper()}, override: {"reference": missing}, unknown: None,
        other: {"reference": missing},
    }
    result = index(files)
    assert result.owners[local] == result.owners[remote] == result.owners[REF] == "Child"
    assert result.owners[override] == result.owners[unknown] != result.owners[other]
    assert result.owners[unknown] not in result.names
    assert result.roles[unknown].source == {"runtime"}
    assert result.roles[unknown].destination == {"runtime", "editor", "tests"}
    assert result.roles[override] == result.roles[unknown]
    refs = {ref.source: ref for ref in result.refs}
    assert endpoint(refs[REF]) == ("path", nested)
    assert endpoint(refs[nested]) == ("path", DEF)
    assert endpoint(refs[override]) == ("unresolved", "")
    assert refs[override].raw_operand == missing
    assert refs[override].site.form == "cs-asmref"
    assert result == index(dict(reversed(list(files.items()))))


def test_physical_tokens_escaped_keys_decoys_unicode_and_newlines():
    text = (
        '{\n "name":"É", "rootNamespace":"X",\n'
        ' "versionDefines":[{"name":"X","expression":"references","define":"X"}],\n'
        ' "overrideReferences":true,\n "precompiledReferences":[\n "F.dll"],\n'
        ' "refer\\u0065nces": [\n "\\u0058", "UnityEditor",\n "Y"]}'
    )
    link = '{\r"reference":\r\n"\\u00c9"}'
    files = {DEF: ("\ufeff" + text.replace("\n", "\r\n")).encode(), REF: link.encode()}
    result = index(files, external=(Assembly("dll:F.dll"),))
    expected = [
        ("cs-dll", 6, text.index('"F.dll"'), "F.dll"),
        ("cs-assembly", 8, text.index('"\\u0058"'), "X"),
        ("cs-assembly", 8, text.index('"UnityEditor"'), "UnityEditor"),
        ("cs-assembly", 9, text.index('"Y"'), "Y"),
        ("cs-asmref", 3, len('{\n"reference":\n'), "É"),
    ]
    assert [(r.site.form, r.site.line, r.site.offset, r.raw_operand) for r in result.refs] == expected
    assert all(r.lang == "csharp" and r.site.file == r.source and not r.editor_guard for r in result.refs)
    assert [endpoint(r) for r in result.refs] == [
        ("external", "dll:F.dll"), ("unresolved", ""), ("external", "asm:UnityEditor"),
        ("unresolved", ""), ("path", DEF),
    ]


def test_builtins_and_explicit_externals_preserve_exact_names():
    names = ["UnityEditor", "UnityEditor.TestRunner", "UnityEngine.TestRunner", "Plugin", "plugin"]
    files = {DEF: {**GAME, "references": names}, REF: {"reference": "GUID:" + GUID}, "Assets/Remote/Test.cs": None}
    result = index(files, external=(Assembly("Plugin", GUID.lower()),))
    assert [endpoint(r) for r in result.refs] == [
        *(("external", "asm:" + name) for name in names[:-1]), ("unresolved", ""), ("external", "asm:Plugin"),
    ]
    assert result.owners[REF] == result.owners["Assets/Remote/Test.cs"] == "Plugin"
    assert result.roles[REF].source == {"runtime"}
    local = "Assets/SDK/S.asmdef"
    files[local] = {"name": "UnityEditor"}
    assert endpoint(index(files).refs[0]) == ("path", local)


def test_builtin_nunit_dll_triggers_only_test_sdk_rule():
    files = {DEF: {**GAME, "overrideReferences": True, "precompiledReferences": ["nunit.framework.dll"]}}
    result = index(files, rules=UNITY_RULES)
    ref, = result.refs
    assert endpoint(ref) == ("external", "dll:nunit.framework.dll")
    collector = LayerCollector(UNITY_RULES)
    collector.bind_roles(result.roles)
    collector.record(ref)
    edge, = collector.finish().edges
    assert edge.as_tuple() == ("unity-runtime-no-test-sdk", "csharp", DEF, "external", "dll:nunit.framework.dll")


def test_selector_and_local_dll_do_not_supply_external_configuration():
    rule = LayerRule("runtime", ("csharp",), ("Assets/**",), (), ("asm:Foo", "dll:Foo.dll"), (), False, "Edge.")
    files = {DEF: {**GAME, "references": ["Foo"], "overrideReferences": True,
                   "precompiledReferences": ["Foo.dll"]}, "Assets/Plugins/Foo.dll": None}
    result = index(files, rules=(rule,))
    assert [endpoint(r) for r in result.refs] == [("unresolved", ""), ("unresolved", "")]
    collector = LayerCollector((rule,))
    collector.bind_roles(result.roles)
    for ref in result.refs:
        collector.record(ref)
    report, = collector.finish().rule_reports
    assert report.unresolved_reference_count == 2
    assert {e.key.target for e in report.edges} == {'["cs-assembly","Foo"]', '["cs-dll","Foo.dll"]'}
    assert all("Game" in e.evidence for e in report.edges)


@pytest.mark.parametrize("target", ["Game", "GUID:" + GUID])
def test_self_reference(target):
    error = rejected({DEF: {**GAME, "references": [target]}, DEF + ".meta": ("guid: " + GUID).encode()})
    assert error.path == DEF and "Game" in error.detail


def test_cycle_witness_is_deterministic_scc_and_excludes_acyclic_vertices():
    files = {
        DEF: {"name": "Alpha", "references": ["Gamma", "Leaf"]},
        DEF + ".meta": ("guid: " + GUID).encode(),
        "Assets/B/B.asmdef": {"name": "Beta", "references": ["GUID:" + GUID]},
        "Assets/C/C.asmdef": {"name": "Gamma", "references": ["Beta"]},
        "Assets/D/D.asmdef": {"name": "Leaf"},
    }
    first = rejected(files)
    assert first.path == DEF and "cycle" in first.cause
    assert all(name in first.detail for name in ("Alpha", "Beta", "Gamma"))
    assert "Leaf" not in first.detail
    assert str(first) == str(rejected(dict(reversed(list(files.items())))))


def test_no_availability_explosion():
    files = {f"Assets/Scripts/X{i}.cs": None for i in range(5000)}
    files.update({f"Packages/p{i}/A.asmdef": {"name": f"A{i}", "autoReferenced": True} for i in range(201)})
    result = index(files)
    assert len(result.owners) == 5201
    assert len(result.names) == 201
    assert result.refs == ()


@pytest.mark.parametrize("kind,used", [("state", 250_000), ("probe", 20_000_000), ("contribution", 999_999)])
def test_unity_expansion_shares_engine_budgets(kind, used):
    from goodfence.langs._unity_index import unity_index
    from goodfence.source_io import LayerInputReadError
    from tests.test_0100_unity_json import context

    ctx = context({DEF: {**GAME, "references": ["One", "Two"]}})
    ctx.charge(kind, used)
    with pytest.raises(LayerInputReadError, match=f"engine-{kind}-cap") as error:
        unity_index(ctx)
    assert error.value.fatal
