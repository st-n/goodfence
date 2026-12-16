"""Shared S0 witnesses at the producer boundaries in the locked specification."""

from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from goodfence.blob_facts import blob_cache_scope
from goodfence.engine_config import EngineOptions, Hlsl
from goodfence.langs.registry import scan_files, scan_repository
from goodfence.policy_layers import UNITY_RULES
from tests import test_0100_integration as integration
from goodfence.config import GoodfenceConfig, format_config, parse_config
from goodfence.langs._cpp_scan import scan_cpp_ops
from goodfence.model import ErrorFact, LayerRule

ROOT = Path(__file__).resolve().parents[1]
RULE = LayerRule("core", ("csharp",), ("Assets/**",), ("Editor/**",), (), (), True, "Isolation.")


def test_legacy_and_engine_roundtrip():
    from goodfence.engine_config import EngineOptions, Csharp, Hlsl, Mount, Search

    assert RULE.from_role is RULE.to_role is None
    engine = EngineOptions(
        csharp=Csharp(True), hlsl=Hlsl(("z", "a"), (), (Search("p", ("**",), (".",)),), (Mount("/P", "a"),)),
    )
    rules = (replace(RULE, from_role="runtime", to_role="editor"), replace(RULE, id="gpu", langs=("hlsl",)))
    text = format_config(languages="cs,hlsl", engine=engine, layer_rules=rules)
    cfg, error = parse_config(text)
    assert not error and cfg.engine == engine and cfg.layer_rules == rules
    assert format_config(languages=cfg.languages, engine=cfg.engine, layer_rules=cfg.layer_rules) == text


@pytest.mark.parametrize("selection", ['"auto"', '""', "[]"])
def test_auto_rejected(selection):
    cfg, error = parse_config(f'languages = {selection}\n[[layers.forbid]]\nid="a"\nlangs=["wgsl"]\n'
                              'from=["**"]\nto=["b"]\nreason="boundary"')
    assert not cfg and "unsupported or disabled" in error


def test_typed_operation_matrix():
    from tests.test_0100_cache import matrix
    from goodfence.cache_ir import encode_record, decode_record

    facts = matrix()
    key = b"m" * 32
    assert decode_record(encode_record(key, facts), key, expected_text="a\nb") == facts


def test_seven_breaks_nested_eof():
    from goodfence.langs.shaders import shader_tokens
    from goodfence.langs._cfamily_literals import block_comment_span

    for sep in "\n\r\v\f\x85\u2028\u2029":
        src = "// hidden" + sep + "#import p::x"
        token = shader_tokens("wgsl", src)[-1]
        assert (token.kind, token.line, token.start) == ("PREPROC", 1 + (sep == "\n"), src.index("#"))
    src = "/* outer /* inner */"
    assert block_comment_span(src, 0, nested=True) == (len(src), False)


@pytest.mark.parametrize("head,tail", [("import M", ".sub"), ("export module M", ":p;")])
def test_splice_and_optional_head(head, tail):
    assert scan_cpp_ops(f"{head}\n#if X\n{tail}\n#endif\n;") == (
        (), (ErrorFact("cpp-incomplete-declaration", 1),),
    )
    src = 'import M;\n#inc\\\nlude_with_pragmas "a"\n'
    ops, errors = scan_cpp_ops(src, dialect="hlsl")
    assert not errors and len(ops) == 1
    assert (ops[0].line, ops[0].offset, ops[0].literal_or_none) == (2, src.index("#"), "a")


def test_role_only_and_unknown_field():
    from goodfence.policy_diff import _diff_layer_rules, layer_rules_equivalent, policy_scan_matches

    @dataclass(frozen=True)
    class FutureRule(LayerRule):
        future: bool = False

    cfg = GoodfenceConfig(layer_rules=(RULE,))
    for rule in (replace(RULE, from_role="runtime"), replace(RULE, to_role="editor"),
                 FutureRule("core", ("csharp",), ("Assets/**",), ("Editor/**",), (), (), True, "Isolation.")):
        new = replace(cfg, layer_rules=(rule,))
        changes = []
        _diff_layer_rules(cfg, new, changes, [])
        assert changes and not layer_rules_equivalent(RULE, rule)
        assert not policy_scan_matches(cfg, new, None)


def test_head_drift_and_publication_race(tmp_path):
    from types import SimpleNamespace
    from goodfence.config import CONFIG_REL
    from goodfence.import_session import open_session
    from tests._kit import git_init_and_commit, git_commit_all

    repo = tmp_path / "repo"
    raw = b'languages = ["csharp"]\n'
    git_init_and_commit(repo, {CONFIG_REL: raw.decode(), "Assets/X.cs": ""})
    args = SimpleNamespace(root=repo, verify=True, write=False)
    session = open_session(args, language="csharp")
    assert session.head and not session.drift
    (repo / "Assets/X.cs").write_text("class X {}")
    git_commit_all(repo, "advance HEAD")
    with pytest.raises(ValueError, match="HEAD changed"):
        session.revalidate(lambda: None)
    args.verify, args.write = False, True
    session = open_session(args, language="csharp")

    def race():
        raise ValueError("descriptor changed")

    with pytest.raises(ValueError, match="descriptor changed"):
        session.publish(raw.decode() + "# proposed\n", race)
    assert (repo / CONFIG_REL).read_bytes() == raw


def shader(lang, files, options=EngineOptions()):
    rule = replace(RULE, langs=(lang,), from_globs=("**",), to_globs=("**",))
    cfg = GoodfenceConfig(languages=lang, engine=options, layer_rules=(rule,))
    snap = scan_files(files, config=cfg)
    assert snap.layers.status == "complete", snap.layers.input_errors
    return snap


def unity(files, rules=UNITY_RULES):
    cfg = GoodfenceConfig(languages="csharp", engine=integration.UNITY, layer_rules=rules)
    snap = scan_files(files, config=cfg)
    assert snap.layers.status == "complete", snap.layers.input_errors
    return snap


def test_dual_owner_and_inline_oil():
    files = {
        "a.wesl": "import package::math::x;\nfn f() { oil::pkg::x(); }",
        "math.wesl": "fn x() {}", "math/x.wesl": "",
        "vendor/Lib.WGSL": "#define_import_path oil::pkg\nfn x() {}",
    }
    snap = shader("wgsl", files)
    graph = snap.graphs["wgsl:workspace"]
    assert graph.edges["a.wesl"] == ("math.wesl", "math/x.wesl", "vendor/Lib.WGSL")
    assert not graph.unresolved_edges and len(snap.layers.edges) == 3
    assert "vendor/Lib.WGSL" not in snap.file_line_counts


def test_same_blob_new_provider():
    consumer = "fn f() { lib::run(); }"
    with blob_cache_scope(integration.Cache()) as cache:
        for owner in ("a.wgsl", "b.wgsl"):
            snap = shader("wgsl", {"main.wgsl": consumer, owner: "#define_import_path lib"})
            assert snap.graphs["wgsl:workspace"].edges["main.wgsl"] == (owner,)
        assert consumer in cache.hits


@pytest.mark.parametrize("depth,width,states,edges", [(6, 8, 49, 328), (8, 5, 41, 180)])
def test_ancestor_union(depth, width, states, edges):
    from tests.test_0100_shader_includes import includes

    files, children = {}, []
    for level in reversed(range(depth + 1)):
        paths = [f"d{level}_{i}/f.h" for i in range(width)] if level else ["entry.hlsl"]
        files.update(dict.fromkeys(paths, includes(*children)))
        children = paths
    snap = shader("hlsl", files, EngineOptions(hlsl=Hlsl((".",))))
    graph = snap.graphs["hlsl:workspace"]
    assert len(graph.nodes) == states and sum(map(len, graph.edges.values())) == edges
    assert len(snap.layers.edges) == edges and set(snap.file_line_counts) == {"entry.hlsl"}
    snap = shader("hlsl", {
        "app/main.usf": includes("m.inc"), "mid/m.inc": includes("x.h"), "app/x.h": "", "secret/x.h": "",
    }, EngineOptions(hlsl=Hlsl(("mid", "secret"))))
    assert snap.graphs["hlsl:workspace"].edges["mid/m.inc"] == ("app/x.h", "secret/x.h")


def test_gd_parent_and_blocked_path(tmp_path):
    from tests._kit import git_init_and_commit

    path = "game/sub/main.gdshader"
    cfg = GoodfenceConfig(languages="gdshader", layer_rules=(replace(RULE, langs=("gdshader",)),))
    git_init_and_commit(tmp_path, {path: '#include "../Foo"', "game/Foo": ""})
    graph = scan_repository(tmp_path, config=cfg).graphs["gdshader:workspace"]
    assert graph.edges[path] == ("game/Foo",)
    (tmp_path / "game/link").symlink_to("sub")
    (tmp_path / path).write_text('#include "../link/../Foo"')
    snap = scan_repository(tmp_path, config=cfg)
    assert snap.layers.status == "invalid" and any(e.cause == "symlink" for e in snap.layers.input_errors)


def test_nested_asmref_and_missing_guid():
    files = {
        "Assets/Game.asmdef": '{"name":"Game"}',
        "Assets/Tools/Tools.asmdef": '{"name":"Tools","includePlatforms":["Editor"]}',
        "Assets/Linked/Link.asmref": '{"reference":"Tools"}',
        "Assets/Linked/Use.cs": "using UnityEditor;",
        "Assets/Linked/Inner/Inner.asmref": '{"reference":"GUID:' + "1" * 32 + '"}',
        "Assets/Linked/Inner/Use.cs": "using UnityEditor;",
    }
    edges = unity(files).layers.edges
    assert any(k.kind == "unresolved" and "cs-asmref" in k.target for k in edges)
    assert {k.source for k in edges if k.target == "ns:UnityEditor"} == {"Assets/Linked/Inner/Use.cs"}


def test_tests_still_runtime():
    files = {
        "Assets/Tests/T.asmdef": '{"name":"GameTests","references":["UnityEditor"]}',
        "Assets/Tests/X.cs": "using UnityEditor;",
    }
    snap = unity(files)
    assert {key.source for key in snap.layers.edges} == files.keys()
    assert snap.layers.notices


def test_guard_spoof_and_shadow():
    path = "Assets/X.cs"
    src = """class X {
    void F(object UnityEditor) { UnityEditor.Call(); }
#if UNITY_EDITOR
    void G() { UnityEditor.Call(); UnityEditor.Call(); }
#endif
}
"""
    assert not unity({path: src}).layers.edges
    record, = unity({path: src + "#undef UNITY_EDITOR"}).layers.edge_records.values()
    assert record.key.target == "ns:UnityEditor" and [s.line for s in record.sites] == [4]


def test_dense_matrix():
    from goodfence.compression import compare, measure
    from tests.test_0100_shader_compression import _assignments, _check_corpus, _corpus

    _check_corpus(list(_corpus()))
    text = _assignments(120, 2, 40)
    view = scan_files({"a.wgsl": text}, ["wgsl"]).files_by_lang["wgsl"]["a.wgsl"]
    m = measure("wgsl", "a.wgsl", view)
    assert (m.L, m.T, m.E, m.P) == (164, 1219, 0, 40)
    assert compare(None, m, lang="wgsl", limit=200) == ("dense",)
    assert not compare(None, m, lang="wgsl", limit=204)


def test_oracle_schema():
    from hashlib import sha256

    if not (ROOT / "tools" / "goodfence_oracle").is_dir():
        pytest.skip("development oracle tools are excluded from sdist (reproducer: OPUS-SC-1)")
    from tools.goodfence_oracle import engine, engine_trace

    manifest = engine.load_manifest()
    rows = engine.observations(manifest)
    assert rows == engine_trace.canonical(reversed(rows))
    assert sha256(engine_trace.compact(rows).encode()).hexdigest() == manifest["observations_sha256"]


def test_shader_replay():
    from goodfence.clones import detect_clones
    from tests.test_0100_shader_clones import _pair

    body = "".join(f"x = data.m{i}" + " + x" * 22 + ";" for i in range(4))
    src = "diagnostic(off, x);\nimport package::lib;\nfn heavy() {" + body * 20 + "}"
    files = {"a.wgsl": src, "lib.wgsl": "", "tests/a.wgsl": src}
    with blob_cache_scope(integration.Cache()) as cache:
        snap = shader("wgsl", files)
        assert snap == shader("wgsl", files) and src in cache.hits
    assert snap.suppression_counts == {"wgsl:workspace": 1}
    assert snap.graphs["wgsl:workspace"].edges["tests/a.wgsl"] == ("lib.wgsl",)
    assert snap.file_token_counts["tests/a.wgsl"] == snap.file_token_counts["a.wgsl"]
    heavy, = snap.functions
    pairs = [f for lang in ("wgsl", "hlsl", "cpp") for f in _pair(lang, heavy.stmts[:4])]
    assert len(detect_clones(pairs)) == 3
    assert len(detect_clones([*pairs, heavy])) == 2


def test_global_conditional_partial():
    path = "Assets/Use.cs"
    owners = ("Assets/Api/A.cs", "Assets/Api/B.g.cs")
    files = {
        path: "#if UNITY_EDITOR\nTool.Open();\n#else\nTool.Close();\n#endif",
        "Assets/Usings.g.cs": "global using Tools;",
        **dict.fromkeys(owners, "namespace Tools; partial class Tool {}"),
    }
    snap = unity(files, (replace(RULE, from_globs=(path,), to_globs=("Assets/Api/**",)),))
    assert {k.target for k in snap.layers.edges} == set(owners)
    for record in snap.layers.edge_records.values():
        assert [s.line for s in record.sites] == [2, 4]


@pytest.mark.parametrize("variant", ["stale", "missing", "mixed", "valid"])
def test_transition_receipt(tmp_path, capsys, variant):
    integration.transition(tmp_path / "game", variant, capsys)


def test_excluded_g_cs():
    files = dict.fromkeys((integration.GENERATED, "Packages/Samples~/X.cs", "Assets/.hidden/X.cs"),
                          "using UnityEditor;")
    snap = unity(files)
    assert {k.source for k in snap.layers.edges} == {integration.GENERATED}
    assert integration.GENERATED not in snap.file_line_counts


def test_two_policies_one_tree(tmp_path, capsys, monkeypatch):
    integration.prospective(tmp_path / "repo", capsys, monkeypatch)


def test_cold_warm_disabled():
    files = {"main.hlsl": '#include "vendor/common"', "vendor/common": "#include MACRO"}
    with blob_cache_scope(integration.Cache()) as cache:
        cold = shader("hlsl", files)
        assert cold == shader("hlsl", files) and len(cache.hits) == 2
    assert cold == shader("hlsl", files)
    assert cold.graphs["hlsl:workspace"].unresolved_edges == 1


def test_activation_bytes():
    from tests.test_0100_release import verify_activation

    verify_activation()
