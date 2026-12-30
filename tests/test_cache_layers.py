"""Replay must resolve the current snapshot, even on a full hit."""

from dataclasses import asdict
import sys

import pytest

from goodfence.blob_facts import blob_cache_scope, decode_legacy_source
from goodfence.cache_store import BlobCacheStore
from goodfence.clones import detect_clones
from goodfence.langs.registry import scan_files, scan_language, scan_repository
from goodfence.model import PY_INIT_UNKNOWN
from tests._kit import git_init_and_commit
from tests.test_layers_manifests import Sink, index_for, rule


class RecordingStore(BlobCacheStore):
    def __init__(self, repo):
        super().__init__(repo)
        self.misses = []
        self.hits = []

    def get(self, key, *, expected_text=None):
        result = super().get(key, expected_text=expected_text)
        if result is None:
            self.misses.append(expected_text)
        else:
            self.hits.append((expected_text, result))
        return result


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    root = tmp_path / "repo"
    root.mkdir()
    with RecordingStore(root) as backend, blob_cache_scope(backend):
        assert backend.directory
        yield backend


def views(files):
    return {path: (text if isinstance(text, bytes) else text.encode(), "utf8-lf") for path, text in files.items()}


def measure(lang, files, sources=("**",), raw=True):
    sink = Sink()
    idx = index_for(files, rule(lang, sources))
    data = scan_language(lang, files, layer_sink=sink, manifest_index=idx, raw_blobs=views(files) if raw else None)
    return data, vars(sink)


def differential(store, lang, files, sources=("**",)):
    with blob_cache_scope(None):
        cold = measure(lang, files, sources)
    assert measure(lang, files, sources) == cold
    before = len(store.misses)
    assert measure(lang, dict(reversed(list(files.items()))), sources) == cold
    assert len(store.misses) == before
    return cold


@pytest.mark.parametrize("detector", ["goodfence/1", "goodfence/2"])
def test_both_detectors_same_fingerprints_and_declaration_sites(store, detector):
    py = "def f(x):\n" + "    x = (x.convert(1, 2) + x) # noqa: F401\n" * 24
    rs = "#[allow(unused)] fn f() {\n" + "let x = x.convert(1, 2) + x;\n" * 24 + "}\n"
    files = {"a.py": py, "b.py": py, "src/lib.rs": rs, "src/other.rs": rs}
    cold = scan_files(files)
    assert not store.hits and not store.misses
    populated = scan_files(files, raw_blobs=views(files))
    warm = scan_files(files, raw_blobs=views(files))
    assert warm == populated == cold
    assert len(store.misses) == 2 and len(store.hits) == 6
    assert any(s.token_count != len(s.norm_tokens) for f in warm.functions if f.lang == "python" for s in f.stmts)

    def families(scan):
        return [asdict(family) for family in detect_clones(scan.functions, detector=detector)]
    assert families(cold) == families(warm)
    assert len(families(warm)) == 2 and all(family["site"] for family in families(warm))
    renamed = {"new/f.py": py, "new/src/lib.rs": rs}
    assert scan_files(renamed, raw_blobs=views(renamed)) == scan_files(renamed)
    assert len(store.misses) == 2


def test_relative_imports_loader_requests_and_lazy_initializer_mutations(store):
    source = """import importlib as il
from pkg import child as alias, other
il.import_module(".child", "pkg")
__import__("pkg", fromlist=["child", "missing"])
__import__("pkg", fromlist=dynamic)
if condition: il = shadow
il.import_module("uncertain")
"""
    files = {"entry.py": source, "pkg/__init__.py": "other = 9", "pkg/api.py": "from . import child\n"}
    sources = ("entry.py", "pkg/api.py")
    _, absent = differential(store, "python", files, sources)
    files["pkg/child.py"] = "from .api import Thing"
    result, found = differential(store, "python", files, sources)
    assert absent["refs"] != found["refs"]
    assert any(ref.site.form == "py-load" and any(c.target == "pkg/child.py" for c in ref.candidates)
               for ref in found["refs"])
    assert "pkg.child" in result[3]["python:pkg"].edges["pkg.api"]
    files["pkg/__init__.py"] = "child = 10"
    _, mixed = differential(store, "python", files, sources)
    assert mixed["refs"] != found["refs"]
    assert any({c.target for c in ref.candidates} == {"pkg/child.py", "pkg/__init__.py"} for ref in mixed["refs"])
    assert store.misses.count(source) == 1


def test_portable_unknown_independent_of_native_success_and_scope(store):
    source = "type X = int\n"
    files = {"a.py": "from zz import child", "zz/__init__.py": source, "zz/child.py": "pass"}
    result, sink = differential(store, "python", files, ("a.py",))
    assert not sink["errors"]
    facts = next(f for text, f in store.hits if text == source)
    assert facts.py_init_state == PY_INIT_UNKNOWN
    assert facts.parse_skipped == (sys.version_info < (3, 12))
    assert bool(result[3]["python:zz"].parse_skipped) == facts.parse_skipped
    assert any(len(ref.candidates) == 2 for ref in sink["refs"])
    _, guarded = differential(store, "python", files)
    assert [e.cause for e in guarded["errors"]] == ["python-syntax"]


def test_byte_cookie_and_test_only_lazy_owner(store):
    files = {"a.py": b"# coding: latin-1\nx='\xe9'\nfrom tests.pkg import item",
             "tests/pkg/__init__.py": "item = 1", "tests/pkg/item.py": "pass"}
    _, sink = differential(store, "python", files, ("a.py",))
    assert any(len(ref.candidates) == 2 for ref in sink["refs"])
    assert any("é" in text for text, _ in store.hits)
    assert not sink["errors"]


def test_rust_views_cfg_path_and_cargo_rebinding(store):
    src = ('\ufeff// original\r\n#[path="dir\\x2fright.rs"] mod inner;\r\n'
           'mod peer;\r\n#[cfg(test)] mod tests { use crate::peer; fn hidden() {} }\r\n'
           '#[allow(unused)] fn visible() { include!("data"); }\r\n')
    files = {"Cargo.toml": '[package]\nname="demo"', "src/lib.rs": src, "src/dir/right.rs": "use crate::peer;",
             "src/main.rs": "mod peer;", "tests/case.rs": "use std::io;"}
    result, sink = differential(store, "rust", files)
    facts = next(f for text, f in store.hits if text == src)
    for stream in (facts.rust_tokens, facts.rust_layer_tokens):
        assert stream and all(t.kind != "COMMENT" for t in stream)
        assert any(t.raw == "hidden" for t in stream)
    assert facts.rust_tokens[0].raw == "\ufeff"
    assert facts.rust_layer_tokens[0].raw == "#"
    assert [fn.fn_id for fn in result[0]] == ["src/lib.rs::visible"]
    assert result[2]["src/lib.rs"] == 1
    assert any(ref.site.form == "rust-path" and ref.candidates[0].target == "src/dir/right.rs"
               for ref in sink["refs"])
    assert result[3]["rust:root"].edge_sites == {("inner", "crate"): ("src/dir/right.rs", 1)}
    files["src/peer.rs"] = "use crate::inner;"
    updated, now = differential(store, "rust", files)
    assert updated[3]["rust:root"].edge_sites["inner", "peer"] == ("src/dir/right.rs", 1)
    assert now["refs"] != sink["refs"]
    files["Cargo.toml"] += '\n[lib]\npath="src/peer.rs"\n[dependencies]\nserde="1"'
    rebound, changed = differential(store, "rust", files)
    assert rebound[3] != updated[3] and changed["refs"] != now["refs"]
    assert store.misses.count(src) == 1
    assert any(f.rust_layer_tokens is None for _, f in store.hits)


def test_tree_and_worktree_and_partial_missing_bytes(store, tmp_path):
    root = tmp_path / "worktree"
    files = {"src/lib.rs": "mod child;", "example.py": "import os\n"}
    head = git_init_and_commit(root, files)
    assert scan_repository(root, tree_oid=head) == scan_repository(root)
    assert len(store.hits) == len(store.misses) == 2
    partial = {}
    decode_legacy_source(b"mod child;", "src/lib.rs", tree=False, raw_blobs=partial)
    assert scan_files(files, raw_blobs=partial) == scan_files(files)
    assert len(store.hits) == 3 and len(store.misses) == 2


def test_invalid_source_and_damaged_cache_recover(store):
    files = {"entry.py": "if::", "src/lib.rs": "fn f() {}"}
    result = scan_files(files, raw_blobs=views(files))
    assert result.parse_skipped
    for path in store.directory.glob("*/*"):
        path.write_bytes(b"bad")
    assert scan_files(files, raw_blobs=views(files)) == result
    assert len(store.misses) == 4
    assert scan_files(files, raw_blobs=views(files)) == result
    assert len(store.hits) == 2


def test_rust_scan_restores_gc_after_failure(monkeypatch):
    import gc
    from goodfence.langs import rust

    def fail(*args):
        raise RuntimeError("failed to extract")

    enabled = gc.isenabled()
    monkeypatch.setattr(rust, "_code", fail)
    with pytest.raises(RuntimeError, match="failed to extract"):
        rust.scan_rust({"src/lib.rs": "mod x;"})
    assert gc.isenabled() == enabled


def test_unguarded_leaf_retains_module_ownership(store):
    files = {"Cargo.toml": '[package]\nname="demo"', "src/lib.rs": "mod a; mod b;",
             "src/a.rs": "use crate::b;", "src/b.rs": "pub const N: u8 = 0;"}
    _, sink = differential(store, "rust", files, ("src/a.rs",))
    assert any(c.target == "src/b.rs" for ref in sink["refs"] for c in ref.candidates)


@pytest.mark.parametrize("stage", ["create", "submit", "result"])
def test_r2_pool_failure_falls_back_to_serial(store, monkeypatch, stage):
    import concurrent.futures
    import os
    from unittest.mock import MagicMock
    from goodfence import cache_store

    files = {f"{crate}/src/lib.rs": "fn f() {}\n//" + " " * (4 << 20) for crate in ("a", "b")}
    with blob_cache_scope(None):
        expected = scan_language("rust", files)
    executor = MagicMock()
    pool = executor.return_value.__enter__.return_value
    failing = {"create": executor, "submit": pool.submit, "result": pool.submit.return_value.result}[stage]
    failing.side_effect = concurrent.futures.BrokenExecutor() if stage == "result" else ValueError(stage)
    monkeypatch.setattr(cache_store, "sys", MagicMock(version_info=(3, 14)))
    monkeypatch.setattr(os, "process_cpu_count", lambda: 4, raising=False)
    monkeypatch.setattr(concurrent.futures, "InterpreterPoolExecutor", executor, raising=False)
    assert scan_language("rust", files, raw_blobs=views(files)) == expected
    failing.assert_called_once()
