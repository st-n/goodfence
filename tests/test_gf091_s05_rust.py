"""Rust graph and guarded layer witnesses against cf2f80c (RC5)."""

from dataclasses import replace
import gc
import pickle
import weakref

import pytest

from goodfence.blob_facts import blob_cache_scope
from goodfence.cache_store import BlobCacheStore
from goodfence.langs import _rust_layers as layers, rust
from tests.test_layers_manifests import Sink, index_for, rule


def cargo_files():
    return {
        "p/Cargo.toml": '[package]\nname="demo"\n[lib]\npath="src/lib.rs"\n'
                        '[[bin]]\nname="tool"\npath="src/entry.rs"\n[dependencies]\nserde="1"\n',
        "p/src/lib.rs": "mod left; mod right; mod sink; mod inline { use super::left; }",
        "p/src/entry.rs": '#[path="right.rs"] mod alt; #[path="other.rs"] mod sink;',
        "p/src/left.rs": '#[path="shared.rs"] mod leaf; #[path="one.rs"] mod peer;',
        "p/src/right.rs": '#[path="shared.rs"] mod leaf; #[path="two.rs"] mod peer;',
        "p/src/shared.rs": (
            "\ufeff// shared\r\nuse super::peer::{self, Item as I, Item};\r\n"
            "use super::super::sink;\r\nuse self::Local;\r\n"
            "#[cfg(test)] mod tests { use crate::sink as std; fn run() { std::go(); } }\r\n"
            "#[allow(unused)] fn f() { crate::sink::go(); super::peer::go(); }\r\n"
        ),
        "p/src/one.rs": "pub struct Item;",
        "p/src/two.rs": "",
        "p/src/sink.rs": "pub fn go() {}",
        "p/src/other.rs": "pub fn go() { include!(\"x\"); }",
        "p/src/orphan.rs": "use crate::sink;",
        "p/tests/run.rs": (
            "\ufeffuse demo::sink as core;\r\nfn test() { core::go();\r"
            "{ #[cfg_attr(x, cfg(y))] use demo::left as core; core::go(); } }\r\n"
            "use broken::{A, B; } fn bad( { demo::sink::go();"
        ),
    }


def boundary():
    return replace(rule("rust", ("p/src/shared.rs", "p/src/right.rs", "p/tests/**", "p/src/left.rs")),
                   except_from=("p/src/left.rs",))


def scan(files, guard, raw=None):
    sink = Sink()
    index = index_for(files, guard)
    assert not index.input_errors
    result = rust.scan_rust(files, layer_sink=sink, manifest_index=index, raw_blobs=raw)
    assert not sink.errors
    return result, vars(sink)


def test_multitarget_multimount_guarded_parity(tmp_path, monkeypatch):
    files = cargo_files()
    guard = boundary()
    result, sink = scan(files, guard)
    funcs, counts, macros, graphs, hits = result
    shared, right, test = "p/src/shared.rs", "p/src/right.rs", "p/tests/run.rs"
    assert [f.fn_id for f in funcs] == ["p/src/other.rs::go", shared + "::f", "p/src/sink.rs::go"]
    assert counts[shared] == 57 and test not in counts
    assert macros["p/src/other.rs"] == 1
    assert [(h.rel_path, h.line, h.lint) for h in hits] == [(shared, 6, "unused")]
    lib, tool = graphs["rust:p"], graphs["rust:p::bin/tool"]
    assert lib.unresolved_edges == tool.unresolved_edges == 0
    assert lib.edge_sites == {
        ("left::leaf", "left::peer"): (shared, 2), ("left::leaf", "sink"): (shared, 3),
        ("right::leaf", "right::peer"): (shared, 2), ("right::leaf", "sink"): (shared, 3),
        ("inline", "left"): ("p/src/lib.rs", 1),
    }
    assert tool.edge_sites == {("alt::leaf", "alt::peer"): (shared, 2), ("alt::leaf", "sink"): (shared, 3)}
    assert sink["sources"] == {("rust", path) for path in (right, shared, test)}
    peers = ("p/src/one.rs", "p/src/two.rs")
    targets = ("p/src/other.rs", "p/src/sink.rs")
    assert [(r.source, r.site.line, r.site.offset, r.raw_operand, tuple(c.target for c in r.candidates))
            for r in sink["refs"]] == [
        (right, 1, 20, "shared.rs", (shared,)),
        (right, 1, 47, "two.rs", ("p/src/two.rs",)),
        (shared, 2, 10, "super::peer", peers),
        (shared, 2, 10, "super::peer::Item", peers),
        (shared, 2, 10, "super::peer::Item", peers),
        (shared, 3, 52, "super::super::sink", targets),
        (shared, 5, 118, "crate::sink", targets),
        (shared, 5, 153, "std::go", targets),
        (shared, 6, 194, "crate::sink::go", targets),
        (shared, 6, 213, "super::peer::go", peers),
        (test, 1, 0, "demo::sink", ("p/src/sink.rs",)),
        (test, 2, 36, "core::go", ("p/src/sink.rs",)),
        (test, 3, 73, "demo::left", ("p/src/left.rs",)),
        (test, 3, 97, "core::go", ("core", "p/src/left.rs")),
        (test, 4, 113, "broken::A", ("",)),
        (test, 4, 113, "broken::B", ("",)),
        (test, 4, 113, "fn::bad::demo::sink::go", ("",)),
    ]

    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    repo = tmp_path / "repo"
    repo.mkdir()
    raw = {p: (s.encode(), "tree") for p, s in files.items()}
    with BlobCacheStore(repo) as store, blob_cache_scope(store):
        assert scan(files, guard, raw) == (result, sink)
        records = list(store.directory.glob("*/*"))
        assert len(records) == 11
        get, code = store.get, rust._code
        hits, lexed = [], []

        def observe(key, *, expected_text):
            value = get(key, expected_text=expected_text)
            hits.append(value is not None)
            return value

        def lex(src):
            lexed.append(src)
            return code(src)

        monkeypatch.setattr(store, "get", observe)
        monkeypatch.setattr(rust, "_code", lex)
        assert scan(dict(reversed(files.items())), guard, raw) == (result, sink)
        assert hits == [True] * 11
        assert lexed == [files[p].removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
                         for p in (right, shared, test)]
        for record in records:
            record.write_bytes(b"damaged")
        hits.clear()
        assert scan(files, guard, raw) == (result, sink)
        assert hits == [False] * 11


def test_module_info_order_and_compact_discovery(monkeypatch):
    files = cargo_files()
    lib, tool = "rust:p", "rust:p::bin/tool"
    expected = [
        ("p/src/entry.rs", [(tool, "crate")]),
        ("p/src/left.rs", [(lib, "left")]),
        ("p/src/lib.rs", [(lib, "crate"), (lib, "inline")]),
        ("p/src/one.rs", [(lib, "left::peer")]),
        ("p/src/orphan.rs", []),
        ("p/src/other.rs", [(tool, "sink")]),
        ("p/src/right.rs", [(lib, "right"), (tool, "alt")]),
        ("p/src/shared.rs", [(lib, "left::leaf"), (lib, "right::leaf"), (tool, "alt::leaf")]),
        ("p/src/sink.rs", [(lib, "sink")]),
        ("p/src/two.rs", [(lib, "right::peer"), (tool, "alt::peer")]),
    ]
    walk = rust._walk_root_modules
    visited = []

    def inspect(root, production):
        visited.append(root)
        assert {name for name, tokens in production.items() if tokens != ()} == {
            "src/entry.rs", "src/left.rs", "src/lib.rs", "src/right.rs",
        }
        return walk(root, production)

    monkeypatch.setattr(rust, "_walk_root_modules", inspect)
    assert list(rust._rust_module_info(dict(reversed(files.items()))).items()) == expected
    rust.scan_rust(files)
    assert visited == ["src/lib.rs", "src/entry.rs"] * 2


def test_request_cursor_duplicate_raw_identifiers_and_unclosed_group():
    src = """use
 r#mod::{self, r#fn as a, r#fn, nested::{B,C}};
r#type
::r#impl::run(); item::<T>(); use a::b};
use crate::{bad; inner::path, again"""
    assert tuple(rust._graph_requests(rust._code(src))) == (
        ("use", 1, ("mod",)), ("use", 1, ("mod", "fn")), ("use", 1, ("mod", "fn")),
        ("use", 1, ("mod", "nested", "B")), ("use", 1, ("mod", "nested", "C")),
        ("path", 3, ("type", "impl", "run")), ("path", 4, ("item",)), ("use", 4, ("a", "b")),
        ("use", 5, ("crate", "bad", "inner", "path")), ("use", 5, ("crate", "again")),
    )


def test_shared_iterator_leaf_once_and_each_nonleaf_slice(monkeypatch):
    files = {
        "src/lib.rs": 'mod inline { use crate::missing; } #[path="a.rs"] mod x; #[path="a.rs"] mod y;',
        "src/a.rs": "#[cfg(test)] mod hidden; use r#mod::f; use crate::missing; crate::other();",
        "src/main.rs": "use crate::{missing,missing}; crate::other();",
        "src/ambiguous.rs": "tokens!(mod);",
    }
    calls = []
    original = rust._graph_requests

    def inspect(tokens):
        calls.append(" ".join(t.raw for t in tokens))
        yield from original(tokens)

    monkeypatch.setattr(rust, "_graph_requests", inspect)
    graphs = rust.scan_rust(files)[3]
    assert len(calls) == 4  # a.rs and main.rs leaves, lib.rs and its inline module
    assert sum("r#mod" in call for call in calls) == 1
    assert "use crate :: missing ;" in calls
    assert all("hidden" not in call and "tokens" not in call for call in calls)
    assert graphs["rust:root::main"].unresolved_edges == 2
    assert graphs["rust:root"].unresolved_edges == 0
    assert graphs["rust:root"].edge_sites == {
        ("inline", "crate"): ("src/lib.rs", 1), ("x", "crate"): ("src/a.rs", 1), ("y", "crate"): ("src/a.rs", 1),
    }


def test_serialized_layers_and_single_live_replay(monkeypatch):
    files = cargo_files()
    original = layers._scan_rust_layers
    seen = []

    class Array(list):
        pass

    def inspect(files, sink, index, raw_tokens, *, replay):
        wire = pickle.dumps(raw_tokens)
        assert b"RustTokenFact" not in wire
        records = pickle.loads(wire)
        assert set(records) == {"p/src/" + name + ".rs" for name in ("entry", "left", "lib", "right", "shared")} | {
            "p/tests/run.rs",
        }
        assert records["p/src/left.rs"][0] == 0
        count, scopes = records["p/src/shared.rs"]
        assert count > 0 and len(scopes) == 2
        live = []

        def tracked(path):
            assert not any(ref() is not None for ref in live)
            seen.append(path)
            tokens, ends = map(Array, replay(path))
            live[:] = [weakref.ref(tokens), weakref.ref(ends)]
            return tokens, ends

        original(files, sink, index, records, replay=tracked)
        assert not any(ref() is not None for ref in live)

    monkeypatch.setattr(layers, "_scan_rust_layers", inspect)
    enabled = gc.isenabled()
    try:
        gc.disable()
        scan(files, boundary())
    finally:
        if enabled:
            gc.enable()
    assert seen == ["p/src/right.rs", "p/src/shared.rs", "p/tests/run.rs"]


@pytest.mark.parametrize("corruption", ["count", "ends", "negative", "inverted", "overflow"])
def test_bad_replay_rejected_before_emission(corruption):
    files = {"src/lib.rs": "use std::io;"}
    tokens = rust._code(files["src/lib.rs"])
    ends = rust.delim_ends(tokens)
    count, scopes = layers.layer_code(tokens, True)
    if corruption == "count":
        count += 1
    elif corruption == "ends":
        ends.pop()
    else:
        region = {"negative": (-1, 1), "inverted": (2, 1), "overflow": (0, count + 1)}[corruption]
        scopes[region] = set(), []
    sink = Sink()
    with pytest.raises(ValueError, match="src/lib.rs"):
        layers._scan_rust_layers(files, sink, None, {"src/lib.rs": (count, scopes)}, replay=lambda p: (tokens, ends))
    assert not sink.refs


def test_leaf_tokens_and_full_facts_released_before_next_file(monkeypatch):
    class Tokens(list):
        pass

    class Facts:
        def __init__(self, facts):
            self.facts = facts

        def __getattr__(self, attr):
            return getattr(self.facts, attr)

    files = {
        "src/a.rs": "use crate::b; fn f() {}",
        "src/b.rs": "#[cfg(test)] mod inner { use crate::a; }",
        "src/lib.rs": "mod a; mod b;",
        "tests/test.rs": "use std::io;",
    }
    live = []
    original = rust._rust_blob

    def watch(rel, *args):
        assert all(ref() is None for ref in live)
        facts, prod = original(rel, *args)
        full = Tokens(facts.rust_tokens)
        wrapped = Facts(replace(facts, rust_tokens=full))
        live[:] = [weakref.ref(wrapped)]
        if rel != "src/lib.rs":
            live.append(weakref.ref(full))
            if prod is not None:
                prod = Tokens(prod)
                live.append(weakref.ref(prod))
        return wrapped, prod

    monkeypatch.setattr(rust, "_rust_blob", watch)
    rust.scan_rust(files, layer_sink=Sink())
    assert all(ref() is None for ref in live)
