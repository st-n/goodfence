"""C++ lookup, physical ownership, coverage, resource and replay witnesses."""
from collections import Counter
from dataclasses import replace
from hashlib import sha256

import pytest

from goodfence import git_io
from goodfence.blob_facts import blob_cache_scope
from goodfence.config import CPP_LAYER_ONLY, CppLayerConfig, GoodfenceConfig
from goodfence.langs.registry import scan_files, scan_repository
from goodfence.langs import _cpp_resolve as resolver, cpp
from goodfence.layer_config import compact_json, format_layer_edges
from goodfence.layers import LayerCollector, LayerInputReadError, LayerSnapshot, evaluate_layers
from goodfence.model import LayerKey, LayerRule
from goodfence.sarif import _layer_report, build_sarif_log
from tests._kit import git_init_and_commit

SRC = "app/view.cpp"
RULE = LayerRule("ui", ("cpp",), ("app/**",), ("**",), (), (), True, "Keep UI separate.")
EXT = replace(RULE, to_globs=(), to_external=("sdk/**", "vector", "sys/types.h", "x.h"))


def cfg(roots=(), rule=RULE, inside=(), outside=()):
    return GoodfenceConfig(languages=("cpp",), layer_rules=(rule,), cpp=CppLayerConfig(roots, inside, outside))


def key(kind, target, source=SRC):
    return LayerKey("ui", "cpp", source, kind, target)


def unknown(operand, form="include", source=SRC):
    return key("unresolved", compact_json(["cpp-" + form, operand]), source)


def expect(measure, *keys):
    assert measure.status == "complete", measure.input_errors
    assert measure.edges == frozenset(keys)
    for edge in keys:
        assert [(s.file, s.line, s.offset) for s in measure.edge_records[edge].sites] == [(edge.source, 1, 0)]


@pytest.mark.parametrize("operand,paths,roots,rule,expected", [
    ('"x.h"', ["app/x.h"], (), RULE, key("path", "app/x.h")),
    ('"x.h"', ["x.h"], (), RULE, unknown('"x.h"')),
    ('"x.h"', ["x.h"], (".",), RULE, key("path", "x.h")),
    ("<x.h>", ["app/x.h"], (), EXT, key("external", "x.h")),
    ("<x.h>", ["app/x.h"], ("app",), RULE, key("path", "app/x.h")),
    ("<x.h>", ["inc/x.h"], ("inc",), EXT, None),
    ("<x.h>", ["inc/X.h"], ("inc",), EXT, key("external", "x.h")),
    ('"sdk/a.h"', [], (), EXT, unknown('"sdk/a.h"')),
    ("<sdk/a.h>", [], (), EXT, key("external", "sdk/a.h")),
    ("<sdk>", [], (), EXT, None), ("<othersdk/a.h>", [], (), EXT, None),
    ("<sdk/a/b.h>", [], (), EXT, key("external", "sdk/a/b.h")),
    ("<a/b.h>", ["dir/ba/b.h"], (), RULE, None),
    ("<a/b.h>", ["dir/a/b.h"], (), RULE, unknown("<a/b.h>")),
    ("<a/b.h>", ["vendor/a/b.h"], (), RULE, None),
    ('"odd name.h"', ["app/odd name.h"], (), RULE, key("path", "app/odd name.h")),
    ("<odd name.h>", [], (), RULE, unknown("<odd name.h>")),
    ("<a+b.h>", ["dir/a+b.h"], (), RULE, None),
])
def test_lookup(operand, paths, roots, rule, expected):
    files = dict.fromkeys(paths, "") | {SRC: "#include " + operand}
    layers = scan_files(files, config=cfg(roots, rule)).layers
    expect(layers, *([expected] if expected else []))


@pytest.mark.parametrize("operand,target", [
    ('"./x.h"', "app/x.h"), ('"../x.h"', "x.h"), ('".././app/x.h"', "app/x.h"),
    ('"sub/../x.h"', "app/x.h"), ('"missing/../x.h"', None),
    ('"x.h/../x.h"', None), ('"../../x.h"', None), ('"/x.h"', None),
    ('"C:/x.h"', None), (r'"sub\x.h"', None), ('"sub//y"', "app/sub/y"),
    ('"x.h/"', None), ("<../missing>", None), ("<./missing>", None),
])
def test_containment(operand, target):
    files = {SRC: "#include " + operand, "app/x.h": "", "app/sub/y": "", "x.h": ""}
    expect(scan_files(files, config=cfg()).layers, key("path", target) if target else unknown(operand))


@pytest.mark.parametrize("op,form", [
    ('#include_next "x.h"', "include-next"), ('#embed "x.h"', "embed"),
    ("import name;", "module-import"), ("module name;", "module-impl"), ("#include HDR", "include"),
])
def test_unrestricted(op, form):
    operand = op.partition(" ")[2].rstrip(";")
    for rule in (RULE, EXT):
        expect(scan_files({SRC: op, "app/x.h": ""}, config=cfg(rule=rule)).layers, unknown(operand, form))


@pytest.mark.parametrize("text", ['#import "x.h"', 'import "x.h";', "#import <x.h>", "import <x.h>;"])
def test_import_and_header_units(text):
    expect(scan_files({SRC: text, "inc/x.h": ""}, config=cfg(("inc",))).layers, key("path", "inc/x.h"))


@pytest.mark.parametrize("roots,operand,forbid,targets,primary", [
    (("a", "b"), "<x.h>", ("**",), ("a/x.h", "b/x.h"), "a/x.h"),
    (("b", "a"), "<x.h>", ("**",), ("a/x.h", "b/x.h"), "b/x.h"),
    (("b", "a"), '"x.h"', ("**",), ("app/x.h", "a/x.h", "b/x.h"), "app/x.h"),
    (("app",), '"x.h"', ("**",), ("app/x.h",), "app/x.h"),
    (("a", "b"), "<x.h>", ("a/**",), None, "a/x.h"),
    (("a", "b"), "<x.h>", ("b/**",), None, "a/x.h"),
    (("b",), '"x.h"', ("app/**",), None, "app/x.h"),
    (("b",), "<x.h>", ("app/**",), (), None),
])
def test_search_order_and_candidate_union(roots, operand, forbid, targets, primary):
    files = {SRC: "#include " + operand, "app/x.h": "", "a/x.h": "", "b/x.h": ""}
    layers = scan_files(files, config=cfg(roots, replace(RULE, to_globs=forbid))).layers
    expected = [unknown(operand)] if targets is None else [key("path", p) for p in targets]
    expect(layers, *expected)
    for record in layers.edge_records.values():
        assert f"primary owner {primary!r}" in record.evidence


@pytest.mark.parametrize("operand,inside,outside,expected", [
    ("<vector>", (), (), key("external", "vector")),
    ('"sys/types.h"', (), (), key("external", "sys/types.h")),
    ("<vector>", ("vector",), (), unknown("<vector>")),
    ("<sys/types.h>", ("sys/**",), (), unknown("<sys/types.h>")),
    ('"sdk/a"', (), ("sdk/**",), key("external", "sdk/a")),
    ("<sdk/a>", (), ("sdk/a",), key("external", "sdk/a")),
    ("<sdk/a>", (), (), unknown("<sdk/a>")),
    ("<vector>", (), ("vector",), key("external", "vector")),
])
def test_ownership_priority(operand, inside, outside, expected):
    files = {SRC: "#include " + operand, "lib/vector": "", "lib/sys/types.h": "", "lib/sdk/a": ""}
    layers = scan_files(files, config=cfg((), EXT, inside, outside)).layers
    expect(layers, expected)
    assert bool(layers.notices) == (not inside and not outside and expected.kind == "external")
    if operand == "<sdk/a>" and not outside:
        evidence = layers.edge_records[expected].evidence
        assert all(s in evidence for s in ("lib/sdk/a", "include_roots", "external_headers"))


def test_standard_inventory_and_notices():
    names = resolver.STANDARD_HEADERS
    assert len(names) == 195
    assert sha256("".join(f"{n}\n" for n in sorted(names)).encode()).hexdigest() == (
        "0661ba7253aa46306cc9f189b72de36d08a1a8b8d3916a16b8c417eca5a07541")
    files = {SRC: '#include <vector>\n#include "vector"', "z/vector": "", "a/vector": "", "vendor/vector": ""}
    layers = scan_files(files, config=cfg()).layers
    expect(layers)
    note, = layers.notices
    assert "cpp-std-shadow" in note and note.index("a/vector") < note.index("z/vector")
    assert "include_roots" in note and "vendor" not in note
    assert _layer_report(layers, frozenset(), set())["notices"] == [note]
    invocation, = build_sarif_log([], notices=layers.notices)["runs"][0]["invocations"]
    assert invocation["toolExecutionNotifications"] == [{"level": "note", "message": {"text": note}}]
    assert format_layer_edges(layers.edges) == ""


def test_exact_local_beats_external_and_standard():
    files = {SRC: "#include <vector>", "inc/vector": ""}
    layers = scan_files(files, config=cfg(("inc",), outside=("vector",))).layers
    expect(layers, key("path", "inc/vector"))
    assert not layers.notices


@pytest.mark.parametrize("suffix", [
    ".INC", ".inl", ".ipp", ".tpp", ".txx", ".tcc", ".hxx", ".h++",
    ".c++", ".cppm", ".ixx", ".ccm", ".cxxm", ".mpp", ".mxx", ".def",
])
def test_additional_seeds_only(suffix):
    assert suffix.lower() in CPP_LAYER_ONLY - cpp.CPP_EXTS
    path = "app/tests/probe" + suffix
    scan = scan_files({path: '#include "blocked"', "app/tests/blocked": ""}, config=cfg())
    expect(scan.layers, key("path", "app/tests/blocked", path))
    assert not (scan.graphs or scan.functions or scan.file_line_counts or scan.files_by_lang)


@pytest.mark.parametrize("path", ["app/shim.pb.h", "app/generated.def", "app/tests/test.cpp", "app/vendor/x.h"])
def test_selected_excluded_seeds(path):
    options = replace(cfg(), vendor_globs=("app/generated.def",))
    scan = scan_files({path: "#include HEADER"}, config=options)
    expect(scan.layers, unknown("HEADER", source=path))
    assert not scan.graphs


@pytest.mark.parametrize("committed", [False, True])
def test_recursive_closure_and_incoming_sites(tmp_path, monkeypatch, committed):
    files = {SRC: '#include "shim.pb.h"\n#include "shim.pb.h"\n',
             "app/shim.pb.h": '#include "nested.pb.h"', "app/nested.pb.h": '#include "glue"',
             "app/glue": '#include "other.weird"', "app/other.weird": '#include "../storage/secret.h"',
             "storage/secret.h": '#include "../app/glue"'}
    rev = git_init_and_commit(tmp_path, files)
    reads = Counter()
    original = LayerSnapshot.source_bytes

    def tracked(self, paths):
        for path, data in original(self, paths):
            reads[path] += 1
            yield path, data

    monkeypatch.setattr(LayerSnapshot, "source_bytes", tracked)
    rule = replace(RULE, to_globs=("storage/**", "app/shim.pb.h"))
    scan = scan_repository(tmp_path, config=cfg(rule=rule), tree_oid=rev if committed else None)
    assert reads == Counter(files.keys())
    incoming = key("path", "app/shim.pb.h")
    assert scan.layers.edges == {incoming, key("path", "storage/secret.h", "app/other.weird")}
    assert [(s.line, s.offset) for s in scan.layers.edge_records[incoming].sites] == [(1, 0), (2, 21)]
    assert set(scan.file_line_counts) == {SRC, "storage/secret.h"}


def test_unselected_bridges_and_alternative_paths():
    files = {"entry.c": "#include <shim>", "first/shim": "", "app/shim": '#include "secret"', "app/secret": ""}
    layers = scan_files(files, config=cfg(("first", "app"))).layers
    expect(layers, key("path", "app/secret", "app/shim"))


@pytest.mark.parametrize("missing", ["missing", "app/view.cpp", "App", "empty"])
def test_invalid_roots(tmp_path, missing):
    (tmp_path / "empty").mkdir()
    git_init_and_commit(tmp_path, {SRC: ""})
    layers = scan_repository(tmp_path, config=cfg((missing,))).layers
    assert layers.status == "invalid"
    assert [(e.input_path, e.cause) for e in layers.input_errors] == [(missing, "cpp-missing-root")]


@pytest.mark.parametrize("operand", ['"blocked/../ok"', '"blocked/x"', '"blocked"', '"../.goodfence/config.toml"', '"../.git/x"'])
def test_unsafe_ancestor_before_normalization(tmp_path, operand):
    git_init_and_commit(tmp_path, {SRC: "#include " + operand, "app/ok": ""})
    (tmp_path / "app/blocked").symlink_to("ok")
    layers = scan_repository(tmp_path, config=cfg(rule=replace(RULE, from_globs=(SRC,), to_globs=("app/ok",)))).layers
    assert layers.status == "invalid"
    assert {e.cause for e in layers.input_errors} & {"symlink", "unsafe-path"}


@pytest.mark.parametrize("data,cause", [(b"\xff", "invalid-utf8"), (b"\0", "nul-byte"), (b"/*", "cpp-unterminated-comment")])
def test_invalid_required_bridge(tmp_path, data, cause):
    git_init_and_commit(tmp_path, {SRC: '#include "../vendor/glue"'})
    bridge = tmp_path / "vendor/glue"
    bridge.parent.mkdir()
    bridge.write_bytes(data)
    layers = scan_repository(tmp_path, config=cfg()).layers
    assert layers.status == "invalid"
    assert [(f.file, f.actual) for f in evaluate_layers(layers, frozenset())] == [("vendor/glue", cause)]


@pytest.mark.parametrize("source,cause", [
    ("#include " + "x" * 8193, "layer-operand-cap"),
    ("#include " + "π" * 4097, "layer-operand-cap"),
    ("#if X\n" * 513, "cpp-conditional-cap"),
])
def test_sticky_scanner_caps(source, cause):
    collector = LayerCollector([RULE])
    with pytest.raises(LayerInputReadError, match=cause):
        scan_files({SRC: source}, config=cfg(), layer_sink=collector)
    with pytest.raises(LayerInputReadError, match=cause):
        collector.finish()


def test_inclusive_operand_and_conditional_limits():
    name = "π" * 4096
    layers = scan_files({SRC: "#if X\n" * 512 + "#include " + name}, config=cfg()).layers
    assert layers.edges == {unknown(name)}
    assert layers.edge_records[unknown(name)].sites[0].line == 513


@pytest.mark.parametrize("limit,cap", [("_MAX_PROBES", "cpp-probe-cap"), ("_MAX_CANDIDATES", "layer-candidate-cap")])
def test_resolution_limits(monkeypatch, limit, cap):
    monkeypatch.setattr(resolver, limit, 1)
    files = {SRC: "#include <x>", "a/x": "", "b/x": ""}
    collector = LayerCollector([RULE])
    with pytest.raises(LayerInputReadError, match=cap):
        scan_files(files, config=cfg(("a", "b")), layer_sink=collector)
    with pytest.raises(LayerInputReadError, match=cap):
        collector.finish()


def test_bridge_consumes_snapshot_budget(tmp_path, monkeypatch):
    git_init_and_commit(tmp_path, {SRC: '#include "extra"', "app/extra": "two"})
    monkeypatch.setattr(git_io, "_MAX_SOURCE", 18)
    with pytest.raises(ValueError, match="source-byte-limit"):
        scan_repository(tmp_path, config=cfg())


class Memory:
    def __init__(self):
        self.rows = {}

    def get(self, key, **kwargs):
        return self.rows.get(key)

    def put(self, key, facts):
        self.rows[key] = facts


def test_cache_inactive_then_rebind(tmp_path, monkeypatch):
    git_init_and_commit(tmp_path, {SRC: '#include "x.h"\n#define M 1\nint f(){return 2;} // NOLINT(lint)\n'})
    cold = scan_repository(tmp_path)
    cache = Memory()
    with blob_cache_scope(cache):
        assert scan_repository(tmp_path) == cold
        row, = cache.rows.values()
        assert row.layer_ops[0].operand == '"x.h"' and row.graph_ops and row.functions and row.suppressions
        original = cpp.scan_cpp_ops

        def no_reextract(source, *, dialect):
            assert not source.startswith(b"#include")
            return original(source, dialect=dialect)

        monkeypatch.setattr(cpp, "scan_cpp_ops", no_reextract)
        expect(scan_repository(tmp_path, config=cfg()).layers, unknown('"x.h"'))
        (tmp_path / "app/x.h").write_text("")
        warm = scan_repository(tmp_path, config=cfg())
        expect(warm.layers, key("path", "app/x.h"))
    monkeypatch.setattr(cpp, "scan_cpp_ops", original)
    assert scan_repository(tmp_path, config=cfg()) == warm


def test_text_only_sources_never_supply_cache_keys():
    cache = Memory()
    with blob_cache_scope(cache):
        expect(scan_files({SRC: "#include H"}, config=cfg()).layers, unknown("H"))
    assert not cache.rows


def test_bad_operand_in_required_unselected_bridge():
    layers = scan_files({SRC: '#include "../vendor/bridge"', "vendor/bridge": "#include "}, config=cfg()).layers
    assert layers.status == "invalid"
    assert layers.input_errors[0].input_path == "vendor/bridge"


def test_errors_scoped_after_closure_even_when_broken_seed_was_visited_first():
    options = cfg(rule=replace(RULE, to_globs=("store/**",)))
    files = {"a/bad.h": "/*", SRC: ""}
    expect(scan_files(files, config=options).layers)
    files[SRC] = '#include "indirect"'
    files["app/indirect"] = '#include "../a/bad.h"'
    layers = scan_files(files, config=options).layers
    assert [(e.input_path, e.cause) for e in layers.input_errors] == [("a/bad.h", "cpp-unterminated-comment")]


@pytest.mark.parametrize("space", "\u0085\u00a0\u1680\u2003\u2028\u202f\u205f\u3000")
def test_r2_unicode_ci(tmp_path, space, capsys):
    from goodfence import cli
    from goodfence.config import CONFIG_REL, format_config
    from tests._kit import git_commit_all

    config = format_config(target="main", mode="team", cpp=CppLayerConfig((".",)), layer_rules=(RULE,))
    tmp_path = tmp_path / "repo"
    git_init_and_commit(tmp_path, {CONFIG_REL: config, SRC: "", "storage/secret.h": ""})
    assert cli.cmd_init(tmp_path, None) == 0
    base = git_commit_all(tmp_path, "baseline")
    (tmp_path / SRC).write_text(space + '#include "storage/secret.h"\n')
    git_commit_all(tmp_path, "dependency")
    capsys.readouterr()
    assert cli.main(["check", "--root", str(tmp_path), "--ci", "--target", base]) == 1
    assert "storage/secret.h" in capsys.readouterr().out
