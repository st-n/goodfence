"""Strict Unity inventory and descriptor contracts, including inclusive limits."""

import json
from dataclasses import replace

import pytest

from goodfence.engine_config import Csharp, EngineOptions
from goodfence.langs._unity_index import unity_index
from goodfence.layer_match import EngineContext
from goodfence.source_io import LayerInputReadError, snapshot_dirs

DEF = "Assets/Game/Game.asmdef"
REF = "Assets/Remote/Link.asmref"
MANIFEST = "Packages/manifest.json"
GUID = "aB01" * 8
GAME = {"name": "Game"}


def context(files, *, blocked=None, external=(), excluded=(), rules=()):
    paths = frozenset(files)

    def read(path):
        value = files[path]
        assert value is not None, f"unexpected read of {path}"
        return value if isinstance(value, bytes) else json.dumps(value).encode()

    options = EngineOptions(csharp=Csharp(True, external_assemblies=tuple(external)))
    return EngineContext(paths, paths.difference(excluded), snapshot_dirs(paths), blocked or {}, rules,
                         options, read, lambda _: pytest.fail("index must never load scripts"))


def index(files, **kwargs):
    return unity_index(context(files, **kwargs))


def rejected(files, *, fatal=False, **kwargs):
    with pytest.raises(LayerInputReadError) as error:
        index(files, **kwargs)
    assert error.value.fatal is fatal
    return error.value


def test_scope_and_ignores_precede_validation():
    script = "Assets/G/external/X.g.cs"
    package = "Packages/com.g/build/Test.CS"
    files = {
        DEF: GAME, script: None, package: None, "Assets/G/Widget.cs.meta": None, "Assets/Doc.meta": None,
        "Library/PackageCache/Bad.asmdef": None, "Src/X.cs": None, "Src/Game.ASMDEF": None,
        "Packages/com.g/Samples~/Game.asmdef": GAME, "Packages/com.g/Samples~/Game.cs": None,
        "Assets/.hidden/Thing.ASMREF": None, "Assets/.hidden.cs": None, "Assets/foo~/Other/Bad.asmref": None,
        "Packages/com.g/Test.asmref.meta": None,
    }
    result = index(files, excluded=files, blocked={"Assets/.tmp": "symlink", "Assets/temp~": "symlink"})
    assert result.owners == {DEF: "Game", script: "Assembly-CSharp", package: "Assembly-CSharp"}
    assert result.roles.keys() == result.owners.keys()


def test_project_needs_assets():
    rejected({"Packages/Foo.asmdef": GAME, "Assets": None, "Other/Assets/Bad.cs": None})


@pytest.mark.parametrize("name", ["Game.ASMDEF", "Link.Asmref", "Game.asmDef.meta", "Game.asmdef.META"])
def test_descriptor_spelling(name):
    path = "Assets/" + name
    assert rejected({path: GAME}).path == path


@pytest.mark.parametrize("path,issue", [
    ("Assets", "symlink"), ("Packages", "symlink"), ("Packages/com.x", "symlink"),
    (DEF, "gitlink"), (REF, "unsafe-path"), (DEF + ".meta", "unsafe-path"),
    (MANIFEST, "symlink"), ("Assets/G/X.cs", "unsafe-path"), ("Assets/Unselected", "symlink"),
])
def test_blocked_inputs_even_without_selectors(path, issue):
    error = rejected({"Assets/Good.cs": None}, blocked={path: issue})
    assert (error.path, error.cause) == (path, issue)


@pytest.mark.parametrize("files", [
    {"Assets/É.cs": None, "Assets/e\u0301.cs": None},
    {"Assets/One/X.cs": None, "Assets/one/Sub/Def.asmdef": GAME},
    {DEF: GAME, "Assets/Game/game.asmdef.meta": ("guid: " + GUID).encode()},
    {DEF: GAME, "Assets/Other/X.asmdef": GAME},
    {DEF: {"name": "STRASSE"}, "Assets/Other/X.asmdef": {"name": "Straße"}},
    {DEF: {"name": "É"}, "Assets/Other/X.asmdef": {"name": "E\u0301"}},
    {DEF: GAME, "Assets/Game/More.asmdef": {"name": "More"}},
    {DEF: GAME, "Assets/Game/Ref.asmref": {"reference": "Else"}},
    {REF: {"reference": "Else"}, "Assets/Remote/R.asmref": {"reference": "Q"}},
])
def test_collisions(files):
    rejected(files)


@pytest.mark.parametrize("raw", [
    b"", b"[]", b"null", b"{}", b'{"name":"a",}', b'{"name":"a"}[]', b'{"name":"a"/* comment */}',
    b'{"name":"a","n\\u0061me":"b"}', b'{"name":"a","rootNamespace":"\\ud800"}',
    b'{"name":"a","rootNamespace":"\\u0000"}', b'{"name":"a"}\0', b'{"name":"\xff"}',
    b'\xef\xbb\xbf\xef\xbb\xbf{"name":"x"}', '{"name":"x"}'.encode("utf-16"),
])
def test_strict_json(raw):
    assert rejected({DEF: raw}).path == DEF


@pytest.mark.parametrize("raw", [
    b'{"a":{"x":1,"x":2}}', b'{"a":[NaN]}', b'{"a":Infinity}', b'{"a":-Infinity}', b'{"a":[1e999]}',
    b'{"a":[{"\\udc00":0}]}', b'{"\\u0000":true}', b'{"nested":{"key":"\\udfff"}}',
])
def test_manifest_also_checks_every_key_and_scalar(raw):
    assert rejected({DEF: GAME, MANIFEST: raw}).path == MANIFEST


def test_preflight_includes_root_and_ignores_string_delimiters(monkeypatch):
    def nested(n):
        return b'{"x":' + b"[" * (n - 1) + json.dumps('}"\\[{' * 100).encode() + b"]" * (n - 1) + b"}"

    assert index({DEF: GAME, MANIFEST: nested(32)}).names == {"Game": DEF}
    monkeypatch.setattr(json, "loads", lambda *_a, **_kw: pytest.fail("too deep before decoding"))
    for n in (33, 10_000):
        rejected({"Assets/File.cs": None, MANIFEST: nested(n)}, fatal=True)


@pytest.mark.parametrize("change", [
    {"name": " "}, {"name": None}, {"name": "../A"}, {"name": "A\\B"}, {"name": "GUID:bad"},
    {"bogus": False}, {"rootNamespace": 42}, {"allowUnsafeCode": 0}, {"noEngineReferences": None},
    {"autoReferenced": 1}, {"overrideReferences": "true"}, {"references": {}}, {"references": [""]},
    {"references": ["A", "A"]}, {"references": ["GUID:" + GUID, "GUID:" + GUID.lower()]},
    {"references": ["GUID:bad"]}, {"references": ["guid:" + GUID]}, {"references": [False]},
    {"includePlatforms": ["  "]}, {"includePlatforms": ["A", "A"]}, {"excludePlatforms": [True]},
    {"includePlatforms": ["Editor"], "excludePlatforms": ["Linux"]}, {"defineConstraints": "FOO"},
    {"defineConstraints": ["FOO", "FOO"]}, {"defineConstraints": [{}]},
    {"optionalUnityReferences": ["Other"]}, {"optionalUnityReferences": ["TestAssemblies"] * 2},
    {"precompiledReferences": ["foo.dll"]}, {"overrideReferences": True, "precompiledReferences": ["../f.dll"]},
    {"overrideReferences": True, "precompiledReferences": ["a.dll", "a.dll"]},
    {"overrideReferences": True, "precompiledReferences": ["foo.exe"]}, {"versionDefines": {}},
    {"versionDefines": [None]}, {"versionDefines": [{"name": "X", "define": "Z"}]},
    {"versionDefines": [{"name": "X", "expression": 1, "define": "Z"}]},
    {"versionDefines": [{"name": "X", "expression": "", "define": "Z", "other": ""}]},
])
def test_closed_assembly_schema(change):
    assert rejected({DEF: {**GAME, **change}}).path == DEF


@pytest.mark.parametrize("value", [
    {}, {"reference": ""}, {"reference": ["Game"]}, {"reference": "../X"}, {"reference": "GUID:" + "a" * 31},
    {"reference": "GUID:" + "x" * 32}, {"reference": "A", "name": "x"},
])
def test_closed_reference_schema(value):
    assert rejected({REF: value}).path == REF


def test_manifest_local_packages_and_registry_versions():
    deps = {"x": "file:./com.local", "y": "1.2.3", "z": "https://example.invalid/foo.git"}
    files = {DEF: GAME, MANIFEST: {"dependencies": deps}, "Packages/com.local/package.json": None}
    assert index(files).names == {"Game": DEF}


@pytest.mark.parametrize("deps", [
    [], None, {"a": 1}, {"a": {}}, {"a": "file:"}, {"a": "file:/com.local"}, {"a": "file:C:/tmp"},
    {"a": "file://server/share"}, {"a": "file:com%2elocal"}, {"a": "file:..\\Assets"},
    {"a": "file:../Assets/Game"}, {"a": "file:other/../../Packages/com.local"},
    {"a": "file:missing"}, {"a": "file:com.local/package.json"}, {"a": "file:Samples~"},
])
def test_invalid_packages(deps):
    files = {DEF: GAME, MANIFEST: {"dependencies": deps}, "Packages/com.local/package.json": None,
             "Packages/Samples~/README": None}
    rejected(files)


def test_package_checks_even_canceled_components():
    files = {DEF: GAME, MANIFEST: {"dependencies": {"x": "file:bad/../ok"}}, "Packages/ok/X.cs": None}
    assert rejected(files, blocked={"Packages/bad": "unsafe-path"}).path == "Packages/bad"


@pytest.mark.parametrize("separator", [" : ", "\t:\t"])
def test_sidecar_allows_whitespace_around_guid_colon(separator):
    meta = f"guid{separator}{GUID}\n".encode()
    assert index({DEF: GAME, DEF + ".meta": meta}).guids == {GUID.lower(): DEF}


def test_optional_sidecar_normalizes_only_top_level_guid():
    assert not index({DEF: GAME}).guids
    meta = f"\ufefffileFormatVersion: 2\rguid: {GUID}\r\nImporter:\n  guid: ignored".encode()
    assert index({DEF: GAME, DEF + ".meta": meta}).guids == {GUID.lower(): DEF}
    other = "Assets/Other/Q.asmdef"
    rejected({DEF: GAME, DEF + ".meta": meta, other: {"name": "Q"}, other + ".meta": meta.lower()})


@pytest.mark.parametrize("raw", [
    b"", b"guid: xyz", b"guid: " + b"g" * 32, b"guid: " + b"1" * 33, b"guid: " + b"1" * 31,
    b"  guid: " + b"a" * 32, b"guid: " + b"a" * 32 + b" extra", b"guid: " + b"a" * 32 + b"\nguid: bad",
    (b"guid: " + b"a" * 32 + b"\n") * 2, b"guid: " + b"a" * 32 + b"\n\0", b"\xff",
])
def test_invalid_sidecars(raw):
    assert rejected({DEF: GAME, DEF + ".meta": raw}).path == DEF + ".meta"


def test_snapshot_read_error_survives():
    def changed(path):
        raise LayerInputReadError(path, "changed-during-read", fatal=True)

    with pytest.raises(LayerInputReadError, match="changed-during-read") as error:
        unity_index(replace(context({DEF: GAME}), read_bytes=changed))
    assert error.value.fatal


def test_per_file_and_aggregate_raw_bytes():
    limit = 1 << 20
    files = {}
    for i in range(16):
        raw = b"\xef\xbb\xbf" + json.dumps({"name": f"X{i}"}).encode()
        files[f"Assets/{i}/X.asmdef"] = raw.ljust(limit)
    assert len(index(files).names) == 16
    rejected({**files, MANIFEST: b"{}"}, fatal=True)
    rejected({DEF: files["Assets/0/X.asmdef"] + b" "}, fatal=True)
    files["Assets/0/X.asmdef"] = files["Assets/0/X.asmdef"][:-1]
    rejected({**files, MANIFEST: b"{}"}, fatal=True)


def test_metadata_count_includes_sidecars_and_manifest():
    files = {DEF: GAME, DEF + ".meta": ("guid: " + GUID).encode(), MANIFEST: {}}
    files.update({f"Assets/{i}/R.asmref": {"reference": "Game"} for i in range(4093)})
    assert len(index(files).refs) == 4093
    rejected({**files, REF: {"reference": "Game"}}, fatal=True)


def test_definition_cap_and_iterative_long_chain():
    files = {f"Assets/{i}/X.asmdef": {"name": str(i), "references": [str(i + 1)]} for i in range(1024)}
    assert len(index(files).names) == 1024
    rejected({**files, DEF: GAME}, fatal=True)


def test_entries_per_descriptor_and_operand_bytes():
    doc = {**GAME, "overrideReferences": True, "references": [f"R{i}" for i in range(4095)],
           "precompiledReferences": ["File.dll"]}
    assert len(index({DEF: doc}).refs) == 4096
    rejected({DEF: {**doc, "precompiledReferences": ["File.dll", "Other.dll"]}}, fatal=True)
    value = "é" * 4096
    assert index({REF: {"reference": value}}).refs[0].raw_operand == value
    rejected({REF: {"reference": value + "x"}}, fatal=True)


def test_git_and_worktree_read_only_descriptors_and_verify_changes(tmp_path):
    from goodfence.config import GoodfenceConfig
    from goodfence.layers import LayerSnapshot, engine_context
    from tests._kit import git_init_and_commit

    script = "Assets/Game/external/Widget.g.cs"
    blob = '\ufeff{\r\n"name": "É",\r\n"references": ["Missing"]}'
    commit = git_init_and_commit(tmp_path, {DEF: blob, script: "class Widget {}", "Assets/.hidden.cs": ""})
    options = EngineOptions(csharp=Csharp(True))
    cfg = GoodfenceConfig(engine=options, exclude_dirs=("external",))
    tree = LayerSnapshot(tmp_path, cfg, tree_oid=commit)
    worktree = LayerSnapshot(tmp_path, cfg)
    indexes = []
    for snapshot in (tree, worktree):
        ctx = engine_context(snapshot, cfg, ())
        indexes.append(unity_index(ctx))
        assert script not in ctx.eligible
        assert snapshot.file_reads == {DEF: len(blob.encode())}
        snapshot.verify()
    assert indexes[0] == indexes[1]
    assert indexes[0].owners == {DEF: "É", script: "É"}
    assert indexes[0].refs[0].site.line == 3
    (tmp_path / DEF).write_text('{"name":"Different"}', encoding="utf-8")
    with pytest.raises(ValueError):
        worktree.verify()
    tree.verify()


def test_orphan_and_unrelated_sidecars_do_not_create_providers():
    files = {DEF: GAME, "Assets/Unrelated.cs.meta": None, "Assets/Old.asmdef.meta": ("guid: " + GUID).encode()}
    assert not index(files).guids


def test_packages_count_as_descriptor_entries():
    deps = {f"pkg{i}": "1.0.0" for i in range(4096)}
    files = {DEF: GAME, MANIFEST: {"dependencies": deps}}
    assert index(files).names == {"Game": DEF}
    deps["more"] = "1.0.0"
    rejected(files, fatal=True)


def test_reference_budget_includes_nested_configuration_entries():
    row = {"name": "Package", "expression": "", "define": "SUPPORT"}
    doc = {**GAME, "versionDefines": [row] * 4095, "optionalUnityReferences": ["TestAssemblies"]}
    assert index({DEF: doc}).roles[DEF].source == {"tests"}
    rejected({DEF: {**doc, "references": ["Also"]}}, fatal=True)
