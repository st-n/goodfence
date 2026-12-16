"""Differential replay of path-independent brace facts across changing snapshots."""

from dataclasses import replace
from random import Random

import pytest

from goodfence.blob_facts import (
    BlobCacheBackend, BlobKeyContext, blob_cache_scope, classify_decode_profile, compute_blob_cache_key,
    decode_legacy_source,
)
from goodfence.clones import detect_clones
from goodfence.config import GoodfenceConfig
from goodfence.cycles import compute_sccs
from goodfence.langs import csharp, jsts, mobile
from goodfence.langs.registry import scan_files
from goodfence.langs._cfamily import BraceReplay
from goodfence.layers import LayerCollector
from goodfence.model import (
    BlobFacts, DETECTOR_VERSION, FunctionFact, JsSiteFact, LEGACY_DETECTOR, LayerRule, NormStmt,
    StatementFact,
)


class MemoryCache(BlobCacheBackend):
    def __init__(self):
        self.records = {}
        self.reads = []
        self.hits = []

    def get(self, key: bytes, *, expected_text: str | None = None) -> BlobFacts | None:
        self.reads.append((key, expected_text))
        if key in self.records:
            self.hits.append((key, expected_text))
            return self.records[key]
        return None

    def put(self, key: bytes, facts: BlobFacts) -> None:
        assert type(key) is bytes and len(key) == 32
        assert isinstance(facts, BlobFacts)
        self.records[key] = facts


_LANGS = ["jsts", "csharp", "mobile"]
_LOCAL = LayerRule("local", ("jsts",), ("**",), ("**",), (), (), False, "Track local dependencies.")
_EXTERNAL = replace(_LOCAL, id="external", to_globs=(), to_external=("events", "fs", "widget"))
_RULES = (_LOCAL, _EXTERNAL)


class Collector(LayerCollector):
    """Keep candidates and occurrence order as well as the final rule measurement."""

    def __init__(self, rules, files):
        super().__init__(rules, active_langs=_LANGS, all_repo_paths=files)
        self.refs = []

    def record(self, ref):
        self.refs.append(ref)
        super().record(ref)


def _raw(files):
    return {path: (src.encode(), classify_decode_profile(src.encode(), src, mode="tree-replace"))
            for path, src in files.items()}


def _run(files, backend, rules=_RULES):
    if backend is not None:
        backend.reads.clear()
        backend.hits.clear()
    collector = Collector(rules, files) if rules else None
    with blob_cache_scope(backend):
        snap = scan_files(files, _LANGS, config=GoodfenceConfig(layer_rules=rules),
                          layer_sink=collector, raw_blobs=_raw(files))
    return snap, collector.refs if collector else []


def _same(expected, actual):
    # ScanSnapshot equality includes all statement, graph, suppression and layer measurement fields.
    assert actual == expected
    assert repr(actual).encode() == repr(expected).encode()
    cold, warm = expected[0], actual[0]
    assert [compute_sccs(g) for g in warm.graphs.values()] == [compute_sccs(g) for g in cold.graphs.values()]
    for detector in (LEGACY_DETECTOR, DETECTOR_VERSION):
        left = detect_clones(cold.functions, detector=detector)
        right = detect_clones(warm.functions, detector=detector)
        assert left == right
        assert [family.site for family in left] == [family.site for family in right]


def _warm(files, cache, rules=_RULES):
    expected = _run(files, None, rules)
    _same(expected, _run(files, cache, rules))
    assert cache.reads and cache.reads == cache.hits
    return expected


_BODY = "{\n" + "    target.write(value + delta * 17, source.read(key));\n" * 16 + "}\n"


def _copies(header):
    return (header + " " + _BODY) * 2


def _corpus():
    return {
        "app/main.ts": (
            '// @ts-expect-error detail\nimport "./dep.js"; import "../lib/widget"; import "./missing";\n'
            'import type { X } from "./types.js"; export * from "./view";\n'
            'const a = `a${require("events")}`; module.require("node:fs");\n'
            'function scoped(require) { return `a${require("./dep.js")}`; }\n'
            'const load = (): (void) => { const Y = "events"; require(Y); }\n[f()];\n'
            + _copies("function emit()")
        ),
        "app/dep.ts": 'import "./main";',
        "app/types.d.ts": "export interface X { require(y): void }",
        "app/view.tsx": 'const view = <p>require("no") {require("events")}</p>;\n' + _copies("function view()"),
        "app/link.jsx": 'export const link = <a>{import("./dep")}</a>;\n' + _copies("function link()"),
        "lib/widget.js": '/* eslint-disable no-console */\nrequire("node:fs");\n' + _copies("function widget()"),
        "app/main.test.ts": '// @ts-ignore\nimport "./main"; function ignored() {}',
        "core/Api.cs": (
            '#pragma warning disable CS123\nusing Alias = global::Core.Storage.Driver;\n'
            '[SuppressMessage("category", "rule")]\nnamespace Core.Api; class Api {\n'
            + _copies("public void Send()") + "}\n"
        ),
        "core/Db.cs": "namespace Core.Storage; using Core.Api;",
        "Sources/App/View.swift": "// swiftlint:disable line_length\nimport Data\n" + _copies("func draw()"),
        "Sources/Data/Item.swift": "import App",
        "ui/App.kt": 'package ui\nimport store.db.Model as M\n@Suppress("unused")\n' + _copies("fun render()"),
        "store/Model.kts": "package store.db\nimport ui.*",
    }


@pytest.mark.parametrize("rules", [(), _RULES, (_LOCAL, replace(_EXTERNAL, langs=("jsts", "rust")))],
                         ids=["disabled", "enabled", "partial"])
def test_replay_all_frontends(monkeypatch, rules):
    files = _corpus()
    cold = _run(files, None, rules)
    cache = MemoryCache()
    _same(cold, _run(dict(reversed(files.items())), cache, rules))
    assert not cache.hits
    assert len(cache.reads) == len(files) - int(not rules)
    for module, name in ((csharp, "_csharp_facts"), (mobile, "_mobile_facts"), (jsts, "_jsts_facts")):
        monkeypatch.setattr(module, name, lambda *args: pytest.fail("extracted on a hit"))
    shuffled = list(files.items())
    Random(237).shuffle(shuffled)
    _same(cold, _run(dict(shuffled), cache, rules))
    assert cache.reads == cache.hits

    snap, refs = cold
    assert {hit.lang for hit in snap.suppressions} == {"jsts", "csharp", "swift", "kotlin"}
    assert "app/main.test.ts" not in snap.file_token_counts
    assert all(len(stmt.key) == 8 and stmt.token_count and stmt.norm_tokens
               for fn in snap.functions for stmt in fn.stmts)
    assert {"core/Api.cs::Api::Send#2", "app/main.ts::emit#2"} <= {fn.fn_id for fn in snap.functions}
    families = detect_clones(snap.functions)
    assert families and all(family.site for family in families)
    assert {fn.lang for fn in snap.functions if any(fn.fn_id in f.members for f in families)} == {
        "jsts", "csharp", "swift", "kotlin",
    }
    graph = snap.graphs["jsts:app"]
    assert graph.unresolved_edges == 1
    assert graph.cross_shard_edges == (("jsts:app", "jsts:lib"),)
    assert graph.cross_shard_sites["jsts:app", "jsts:lib"] == ("app/main.ts", 2)
    assert all(snap.graphs[name].edge_sites for name in (
        "jsts:app", "csharp:core", "swift:workspace", "kotlin:workspace",
    ))
    if not rules:
        assert snap.layers is None
        return
    assert snap.layers.status == ("partial" if "rust" in rules[-1].langs else "complete")
    assert snap.layers.rule_reports and snap.layers.edges and not snap.layers.input_errors
    assert all(r.sites and r.evidence for r in snap.layers.edge_records.values())
    assert any(ref.source == "app/main.test.ts" for ref in refs)
    assert any(ref.site.provenance == "node-builtin" for ref in refs)
    assert any(c.target == "app/types.d.ts" for ref in refs for c in ref.candidates)
    main = next(cache.records[key] for key, text in cache.reads if text == files["app/main.ts"])
    assert all(isinstance(site, JsSiteFact) for site in main.layer_ops)
    assert [site.uncertain for site in main.layer_ops if site.literal_or_none == "./dep.js"] == [False, True]
    assert any(site.literal_or_none == "node:fs" and site.provenance == "module.require" for site in main.layer_ops)
    assert "app/main.ts" not in repr(main)


def _mutate(before, after, source):
    cache = MemoryCache()
    original = _run(before, cache)
    fresh = _run(after, None)
    assert original != fresh
    _same(fresh, _run(after, cache))
    assert any(text == source for _, text in cache.hits)
    return _warm(after, cache)


@pytest.mark.parametrize("change", ["sibling", "exports", "workspace", "tsconfig", "redirect", "move"])
def test_js_rebinds_same_sites(change):
    source = ('import "./dep.js"; import "widget"; import "alias"; import "#tool";\n'
              '// @ts-ignore\n' + _copies("function entry()"))
    before = {
        "app/main.ts": source,
        "app/dep.ts": "export const old = 1;",
        "other/dep.ts": "export const other = 1;",
        "package.json": '{"workspaces":["packages/*"],"imports":{"#tool":"./one.ts"}}',
        "packages/widget/package.json": '{"name":"widget","exports":"./a.js"}',
        "packages/widget/a.js": "export const a = 1;",
        "packages/widget/b.js": "export const b = 2;",
        "tsconfig.json": '{"compilerOptions":{"paths":{"alias":["./one"]}}}',
        "one.ts": "export const one = 1;",
        "two.ts": "export const two = 2;",
    }
    after = dict(before)
    if change == "sibling":
        after["app/dep.js"] = "export const sibling = 1;"
        target = "app/dep.js"
    elif change == "exports":
        key = "packages/widget/package.json"
        after[key] = before[key].replace("a.js", "b.js")
        target = "packages/widget/b.js"
    elif change == "workspace":
        after["package.json"] = before["package.json"].replace("packages/*", "elsewhere/*")
        target = "widget"
    elif change in ("tsconfig", "redirect"):
        key = "tsconfig.json" if change == "tsconfig" else "package.json"
        after[key] = before[key].replace("one", "two")
        target = "two.ts"
    else:
        after["other/main.ts"] = after.pop("app/main.ts")
        target = "other/dep.ts"
    snap, refs = _mutate(before, after, source)
    assert not snap.layers.input_errors
    assert target in {candidate.target for ref in refs for candidate in ref.candidates}
    assert target in {edge.target for edge in snap.layers.edges}
    if change == "move":
        assert snap.suppressions[0].package == "jsts:other"
        assert detect_clones(snap.functions)[0].site == ("other/main.ts", 3)


@pytest.mark.parametrize(("path", "source", "sibling", "addition", "workspace", "edge"), [
    ("src/A.cs", "using Data.Deep.Model; namespace Ui;", "src/B.cs", "namespace Data.Deep;",
     "csharp:src", ("Ui", "Data.Deep")),
    ("Sources/App/A.swift", "import Data", "Sources/Data/B.swift", "struct Model {}",
     "swift:workspace", ("App", "Data")),
    ("app/A.kt", "package ui\nimport data.deep.Model", "data/B.kt", "package data.deep",
     "kotlin:workspace", ("ui", "data.deep")),
])
def test_sibling_addition_binds_a_previously_absent_module(path, source, sibling, addition, workspace, edge):
    before = {path: source}
    snap, _ = _mutate(before, {**before, sibling: addition}, source)
    assert snap.graphs[workspace].edge_sites[edge] == (path, source.count("\n") + 1)


@pytest.mark.parametrize(("old", "new", "source", "workspace", "node", "package"), [
    ("src/A.cs", "lib/B.cs", "#pragma warning disable CS42\nclass A { void M() {} }", "csharp:lib", "lib.B", "csharp:lib"),
    ("Sources/A/A.swift", "Sources/B/A.swift", "// swiftlint:disable all\nfunc m() {}", "swift:workspace", "B", "swift:B"),
    ("src/A.kt", "lib/B.kt", '@Suppress("X")\nfun m() {}', "kotlin:workspace", "lib.B", "kotlin:lib"),
])
def test_move_rebuilds_fallback_and_suppression_owner(old, new, source, workspace, node, package):
    snap, _ = _mutate({old: source}, {new: source}, source)
    assert snap.graphs[workspace].nodes == (node,)
    assert snap.suppressions[0].package == package
    assert snap.functions[0].fn_id.startswith(new + "::")


def test_csharp_namespace_sees_unfiltered_tokens_and_structural_code_does_not():
    files = {"src/A.cs": "#if 0\nnamespace First; class Skip { int F() => 1; }\n#endif\n"
                         "namespace Second; class Keep { int F() => 2; }"}
    cache = MemoryCache()
    _run(files, cache)
    snap, _ = _warm(files, cache)
    assert snap.graphs["csharp:src"].nodes == ("First",)
    assert [fn.fn_id for fn in snap.functions] == ["src/A.cs::Keep::F"]


def test_js_structural_and_normalized_layer_views_and_errors():
    source = '\ufeff// @ts-ignore\r\nfunction f() { require("events"); }\rrequire('
    files = {"src/broken.ts": source}
    cache = MemoryCache()
    _run(files, cache)
    snap, refs = _warm(files, cache)
    assert snap.layers.status == "invalid"
    assert [(e.input_path, e.line, e.cause) for e in snap.layers.input_errors] == [
        ("src/broken.ts", 3, "jsts-loader-syntax"),
    ] * 2
    assert refs[0].site.offset == source.index("require") - 2
    assert snap.functions == jsts.scan_jsts(files)[0]
    assert snap.file_token_counts == jsts.scan_jsts(files)[1]
    assert snap.suppressions == jsts.scan_jsts(files)[4]


def test_text_only_and_missing_raw_entries_never_reach_backend():
    files = _corpus()
    cache = MemoryCache()
    with blob_cache_scope(cache):
        for scanner, path in ((jsts.scan_jsts, "app/main.ts"), (csharp.scan_csharp, "core/Api.cs"),
                              (mobile.scan_mobile, "Sources/App/View.swift"), (mobile.scan_mobile, "ui/App.kt")):
            text = {path: files[path]}
            assert scanner(text, raw_blobs=None) == scanner(text, raw_blobs={"unrelated": (b"", "utf8-lf")})
    assert not cache.reads and not cache.hits and not cache.records


def test_same_bytes_have_distinct_extension_dialect_and_view_keys():
    cache = MemoryCache()
    src = "import A"
    files = {"a." + ext: src for ext in ("js", "ts", "jsx", "tsx", "swift", "kt", "kts", "cs")}
    _run(files, cache, ())
    assert len(cache.records) == len(files) and not cache.hits
    _warm(files, cache, ())
    context = BlobKeyContext("mobile", ".kt", "kotlin", "production", "utf8-lf")
    key = compute_blob_cache_key(context, src.encode())
    assert key in cache.records
    assert key != compute_blob_cache_key(replace(context, dialect="swift"), src.encode())
    assert key == compute_blob_cache_key(replace(context, extension=".KT"), src.encode())

    raw = b"require('events')\r\n"
    with blob_cache_scope(cache):
        for tree in (True, False):
            blobs = {}
            text = decode_legacy_source(raw, "app.js", tree=tree, raw_blobs=blobs)
            jsts.scan_jsts({"app.js": text}, raw_blobs=blobs)
    assert cache.reads[-1][0] != cache.reads[-2][0]


def test_layer_profile_and_test_role_cannot_replay_incomplete_facts():
    cache = MemoryCache()
    src = 'require("events"); function f() {}'
    files = {"main.ts": src}
    _run(files, cache, ())
    for path in ("main.ts", "main.test.ts"):
        current = {path: src}
        snap, refs = _run(current, cache)
        assert not cache.hits and len(refs) == 1
        assert bool(snap.functions) == (path == "main.ts")
        _warm(current, cache)
    assert len(cache.records) == 3


def test_replay_preserves_statement_weight_independent_of_normalized_length():
    statement = StatementFact(b"12345678", 17, ("I", "(", ")"))
    function = FunctionFact("::Outer::run#2", 5, 20, (statement,))
    facts = BlobFacts(42, 3, False, (function,), (), (), (), (), ())
    replay = BraceReplay()
    replay.add("app.ts", "jsts", "jsts:root", facts)
    assert replay.functions[0].stmts == (NormStmt(statement.key8, 17, statement.norm_tokens),)
    assert replay.macros == {"app.ts": 3}
