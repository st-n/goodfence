"""Directional Unity role proofs and target-to-prospective transitions."""

import pytest

from goodfence.langs._unity_index import role_losses
from goodfence.layers import LayerCollector
from goodfence.model import LayerRule, Roles
from tests.test_0100_unity_json import DEF, GAME, REF, index

MEMBER = "Assets/Game/Code.cs"
REMOTE = "Assets/Remote/Code.cs"
EDITOR = {"includePlatforms": ["Editor"]}
TESTS = {"defineConstraints": ["UNITY_INCLUDE_TESTS"]}


def group(**fields):
    doc = {**GAME, **fields}
    return index({DEF: doc, MEMBER: None, REF: {"reference": doc["name"]}, REMOTE: None})


def test_tests_still_runtime():
    script = "Assets/G/Runtime/Tests/Foo.cs"
    marker = "Assets/G/Game.asmdef"
    target = "Assets/Editor/Tool.asmdef"
    files = {script: None, marker: {"name": "Game.Tests", "references": ["Tool"]}, target: {"name": "Tool"}}
    result = index(files, excluded=files)
    assert result.roles[script] == Roles(frozenset({"runtime"}), frozenset({"runtime", "tests"}))
    rule = LayerRule("boundary", ("csharp",), ("Assets/**",), ("Assets/**",), (), (), False, "Boundary.",
                     from_role="runtime", to_role="editor")
    collector = LayerCollector((rule,), excluded_paths=files)
    collector.bind_roles(result.roles)
    for path in result.roles:
        collector.note_source("csharp", path)
    for ref in result.refs:
        collector.record(ref)
    report, = collector.finish().rule_reports
    assert report.source_count == 3
    edge, = report.edges
    assert (edge.key.source, edge.key.target) == (marker, target)


@pytest.mark.parametrize("fields", [
    {"defineConstraints": ["!UNITY_INCLUDE_TESTS"]},
    {"defineConstraints": ["UNITY_INCLUDE_TESTS || FOO"]},
    {"defineConstraints": ["(UNITY_INCLUDE_TESTS)"]},
    {"defineConstraints": ["UNITY_EDITOR"]},
    {"includePlatforms": ["Editor", "Android"]},
    {"includePlatforms": ["editor"]},
    {"excludePlatforms": ["Editor"]},
    {"references": ["UnityEngine.TestRunner", "UnityEditor.TestRunner"]},
    {"noEngineReferences": True, "autoReferenced": False},
    {"versionDefines": [{"name": "Foo", "expression": "1", "define": "UNITY_INCLUDE_TESTS"}]},
    {"name": "Assembly-CSharp-Editor"},
])
def test_runtime_is_retained_without_compile_proof(fields):
    result = group(**fields)
    assert all(role.source == {"runtime"} for role in result.roles.values())


@pytest.mark.parametrize("fields,expected", [
    (EDITOR, {"editor"}), (TESTS, {"tests"}),
    ({"defineConstraints": ["OTHER", "  UNITY_INCLUDE_TESTS\t"]}, {"tests"}),
    ({"optionalUnityReferences": ["TestAssemblies"]}, {"tests"}),
    ({**EDITOR, **TESTS}, {"editor", "tests"}),
    ({**EDITOR, "optionalUnityReferences": ["TestAssemblies"]}, {"editor", "tests"}),
])
def test_compile_proofs_apply_to_local_remote_and_markers(fields, expected):
    result = group(**fields)
    assert set(result.roles) == {DEF, REF, MEMBER, REMOTE}
    for role in result.roles.values():
        assert role.source == role.destination == expected


@pytest.mark.parametrize("name,extra", [
    ("Game.Editor", {"editor"}), ("Editor.Tool.Tests.Data", {"editor", "tests"}),
    ("GameTests", {"tests"}), ("Tests", {"tests"}), ("Game.EditorTests", {"tests"}),
    ("Game.MyEditor", set()), ("game.editor.tests", set()), ("GameTests.Data", set()),
])
def test_assembly_name_sensitivity_propagates_to_members(name, extra):
    result = group(name=name)
    for role in result.roles.values():
        assert role.source == {"runtime"}
        assert role.destination == {"runtime"} | extra


def test_folder_sensitivity_and_nested_overrides():
    definition = "Packages/Game/Tests/X.asmdef"
    nested = "Assets/Remote/Sub/Nested.asmdef"
    editor = "Assets/Remote/Editor/Y.cs"
    files = {
        definition: GAME, REF: {"reference": "Game"}, REMOTE: None, editor: None,
        nested: {"name": "Nested"}, "Assets/Remote/Sub/X.cs": None,
    }
    result = index(files)
    assert result.roles[editor].source == {"runtime"}
    assert result.roles[editor].destination == {"runtime", "editor", "tests"}
    assert result.roles[REMOTE].destination == result.roles[REF].destination == {"runtime", "tests"}
    assert result.roles[nested].destination == {"runtime"}
    assert result.owners["Assets/Remote/Sub/X.cs"] == "Nested"
    assert any(editor in notice and "Game" in notice for notice in result.notices)


def test_predefined_editor_default_and_legacy_first_pass():
    script = "Assets/Plugins/Tests/X.cs"
    editor = "Assets/Editor/Tests/Y.cs"
    ordinary = "Assets/Editors/editor/MyTests/Z.cs"
    result = index({script: None, editor: None, ordinary: None})
    assert result.owners[editor] == "Assembly-CSharp-Editor"
    assert result.owners[script] == result.owners[ordinary] == "Assembly-CSharp"
    assert result.roles[script].source == {"runtime", "default"}
    assert result.roles[script].destination == {"runtime", "default", "tests"}
    assert result.roles[editor].source == {"editor", "default"}
    assert result.roles[editor].destination == {"editor", "default", "tests"}
    assert result.roles[ordinary].destination == {"runtime", "default"}
    assert any("first-pass" in notice and script in notice for notice in result.notices)
    assert any("default" in notice and editor in notice for notice in result.notices)


def test_losses_on_edit_affect_both_markers_and_scripts():
    before = group(name="Game.Tests")
    after = group(**EDITOR)
    paths = sorted([DEF, REF, MEMBER, REMOTE])
    assert role_losses(before, after, {}) == tuple((p, p, ("runtime",), ("tests",)) for p in paths)
    assert role_losses(after, before, {}) == tuple((p, p, (), ("editor",)) for p in paths)
    assert role_losses(before, group(name="Game.Tests", references=["New"]), {}) == ()


def test_losses_on_rename_no_rows_for_new_deleted_or_ambiguous_pairs():
    script = "Assets/Editor/Tests/Foo.cs"
    marker = "Assets/Editor/Tests/A.asmdef"
    deleted = "Assets/Deleted/Tests/Gone.cs"
    before = index({script: None, marker: GAME, deleted: None})
    after = index({DEF: GAME, MEMBER: None, "Assets/New.cs": None})
    assert role_losses(before, after, {}) == ()
    assert role_losses(before, after, {script: MEMBER, marker: DEF}) == (
        (marker, DEF, (), ("editor", "tests")), (script, MEMBER, (), ("editor", "tests")),
    )
    assert role_losses(before, after, {script: MEMBER, deleted: MEMBER}) == ()


def test_extra_target_predicates_are_directional_and_additive():
    before = index({MEMBER: None})
    after = index({DEF: {**GAME, **EDITOR}, MEMBER: None})
    assert role_losses(before, after, {}) == ((MEMBER, MEMBER, ("runtime",), ()),)
    assert role_losses(before, after, {}, extra_source=frozenset({"default"}),
                       extra_dest=frozenset({"runtime", "default"})) == (
        (MEMBER, MEMBER, ("default", "runtime"), ("default", "runtime")),
    )
    assert role_losses(after, before, {}, extra_source=frozenset({"editor"})) == (
        (MEMBER, MEMBER, ("editor",), ("editor",)),
    )


def test_asmref_change_protects_sensitive_destinations():
    before = index({DEF: GAME, REF: {"reference": "Missing"}, REMOTE: None})
    after = index({DEF: GAME, REF: {"reference": "Game"}, REMOTE: None})
    assert role_losses(before, after, {}) == (
        (REMOTE, REMOTE, (), ("editor", "tests")), (REF, REF, (), ("editor", "tests")),
    )
    assert role_losses(after, before, {}) == ()
