"""C/C++ streaming, cache publication and physical dialect contracts."""

from dataclasses import replace
import gc
import io
import tracemalloc
import weakref

import pytest

from goodfence import cache_ir
from goodfence.blob_facts import (
    BlobKeyContext, active_blob_cache, blob_cache_scope, compute_blob_cache_key, decode_legacy_source,
)
from goodfence.clones import detect_clones
from goodfence.config import CppLayerConfig, GoodfenceConfig
from goodfence.langs import _cpp_scan, cpp
from goodfence.langs.registry import scan_files
from goodfence.model import BlobFacts, ErrorFact, LayerRule
from goodfence.ratchet import scan_diff_test_skips


EMPTY = BlobFacts(0, 0, False, (), (), (), (), (), ())
RULE = LayerRule("local", ("cpp",), ("**",), ("**",), (), (), True, "Track local includes.")
CONFIG = GoodfenceConfig(languages=("cpp",), layer_rules=(RULE,), cpp=CppLayerConfig((".",)))


class Cache:
    def __init__(self):
        self.records = {}
        self.reads = []
        self.hits = []
        self.writes = []

    def get(self, key, *, expected_text=None):
        self.reads.append(key)
        if key in self.records:
            self.hits.append(key)
            return cache_ir.decode_record(self.records[key], key, expected_text=expected_text)
        return None

    def put(self, key, facts):
        self.writes.append(key)
        self.records[key] = cache_ir.encode_record(key, facts)


def inputs(sources):
    blobs = {}
    files = {
        path: decode_legacy_source(raw if isinstance(raw, bytes) else raw.encode(), path,
                                   tree=False, raw_blobs=blobs)
        for path, raw in sources.items()
    }
    return files, blobs


def key(path, blob, profile="production"):
    ext = "." + path.rsplit(".", 1)[1]
    ctx = BlobKeyContext("cpp", ext, "c" if ext == ".c" else "cpp", profile, blob[1])
    return compute_blob_cache_key(ctx, blob[0])


def track_spools(monkeypatch):
    spools = []
    original = cpp._Spool

    def open_spool(backend):
        spools.append(original(backend))
        return spools[-1]

    monkeypatch.setattr(cpp, "_Spool", open_spool)
    return spools


@pytest.mark.parametrize("cached", [False, True])
def test_slim_every_path_once_and_failure_atomic(monkeypatch, cached):
    files, blobs = inputs({
        "app/z.h": "",
        "app/tests/unit.cpp": '#include "../z.h"\n#define T 1\nvoid ignored() {} // NOLINT\n',
        "app/b.cc": b'// \xff\r\nint b(){ return 1; }\r\n',
        "app/a.c": '#include "z.h"\r\n#define FLAG 1\nint a(){return FLAG;} // NOLINT\n',
        "app/test_bad.c": b'\xff',
        "app/q.cpp": '#if DEBUG\n#include "z.h"\n#endif\n',
    })
    order = sorted(files)
    production = ["app/a.c", "app/b.cc", "app/q.cpp", "app/z.h"]
    keys = [key(p, blobs[p], "production" if p in production else "layers") for p in order]
    baseline = cpp.scan_cpp(files)
    cache = Cache() if cached else None
    spools = track_spools(monkeypatch)
    extracted, structural = [], []
    original_facts = cpp.cpp_facts
    original_scan = cpp.scan_brace_corpus
    failure = "app/q.cpp"

    def extract(path, text, blob, **kwargs):
        assert blob is blobs[path] and kwargs["production"] == (path in production)
        extracted.append(path)
        if path == failure:
            raise RuntimeError("file k")
        return original_facts(path, text, blob, **kwargs)

    def singleton(one, **kwargs):
        path, = one
        structural.append(path)
        assert kwargs["lex_kwargs"]["cpp_raw_strings"] == (not path.endswith(".c"))
        return original_scan(one, **kwargs)

    monkeypatch.setattr(cpp, "cpp_facts", extract)
    monkeypatch.setattr(cpp, "scan_brace_corpus", singleton)
    layers = {"unrelated": EMPTY, "app/a.c": EMPTY}
    before = layers.copy()
    with blob_cache_scope(cache):
        with pytest.raises(RuntimeError, match="file k"):
            cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers)
        assert active_blob_cache() is cache
        assert extracted == order[:3] and structural == production[:2]
        assert layers == before
        if cached:
            assert not cache.records and not cache.writes and cache.reads == keys[:2]
            assert spools[-1].file.closed
            cache.reads.clear()

        failure = None
        extracted.clear()
        structural.clear()
        actual = cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers)
        assert extracted == order and structural == production
        assert actual == baseline
        funcs, counts, macros, graphs, hits = actual
        assert list(counts) == list(macros) == production
        assert [f.fn_id for f in funcs] == ["app/a.c::a", "app/b.cc::b"]
        assert [(h.rel_path, h.line) for h in hits] == [("app/a.c", 3)]
        assert graphs["cpp:app"].edge_sites["app/a.c", "app/z.h"] == ("app/a.c", 1)
        assert set(layers) == {"unrelated", *files}
        for p in order:
            ops, errors = _cpp_scan.scan_cpp_ops(blobs[p][0], dialect=cpp.cpp_dialect(p))
            assert layers[p] == replace(EMPTY, layer_ops=ops, errors=errors)
        assert layers["app/z.h"] == EMPTY
        assert layers["app/q.cpp"].layer_ops[0].flags
        assert layers["app/tests/unit.cpp"].layer_ops[0].literal_or_none == "../z.h"
        assert layers["app/test_bad.c"].errors == layers["app/b.cc"].errors == (ErrorFact("invalid-utf8", None),)
        if cached:
            assert cache.reads == cache.writes == keys
            assert spools[-1].file.closed
            full = cache.get(keys[0])
            assert full.functions and full.graph_ops and full.suppressions and full.macro_count
            assert cache.get(keys[-2]) == layers[order[-2]]
            cache.reads.clear()
            cache.hits.clear()
        else:
            assert not spools

        # Exercise the real consumer, including the empty and erroneous entries.
        extracted.clear()
        structural.clear()
        snapshot = scan_files(files, config=CONFIG, raw_blobs=blobs)
        assert extracted == order
        assert structural == ([] if cached else production)
        assert snapshot.graphs == graphs
        assert {e.input_path for e in snapshot.layers.input_errors} == {"app/b.cc", "app/test_bad.c"}
        assert any(e.source == "app/tests/unit.cpp" for e in snapshot.layers.edges)
        if cached:
            assert cache.reads == cache.hits == cache.writes == keys


def parity_fixture():
    body = "int run(int n) {\n" + "    output.write(n + 17, input.read(n));\n" * 20 + "}\n"
    src = ('#include "z.h"\n#include "z.h"\n#include "lib/other.h"\n#include "tie.h"\n'
           '#include "tests/only.h"\n#define X 1 // NOLINT(rule)\n#pragma warning(disable: 42)\n'
           + body + body)
    return inputs({
        "app/z.h": '#include "main.cpp"\n', "lib/other.h": "// ok\n",
        "app/left/tie.h": "// left\n", "app/right/tie.h": "// right\n",
        "app/main.cpp": src, "app/tests/only.h": src, "app/tests/main.cpp": src,
        "app/b.cpp": src, "app/sub/z.h": "", "app/sub/sub.cpp": '#include "z.h"\n',
    })


def test_cold_warm_rc5_counts_order_and_sites(monkeypatch):
    files, blobs = parity_fixture()
    fast = cpp.scan_cpp(files)
    cache = Cache()
    spools = track_spools(monkeypatch)
    keys = [key(p, blobs[p], "layers" if "/tests/" in p else "production") for p in sorted(files)]
    unique = list(dict.fromkeys(keys))
    assert len(keys) == 10 and len(unique) == 9
    expected = {}
    assert cpp.scan_cpp(files, layer_facts=expected, raw_blobs=blobs) == fast
    with blob_cache_scope(cache):
        cold = cpp.scan_cpp(dict(reversed(files.items())), raw_blobs=blobs)
        assert cache.reads == cache.writes == unique
        assert not cache.hits and spools[0].overlay_hits == 1
        assert not spools[0].degraded and spools[0].file.closed
        cache.reads.clear()
        monkeypatch.setattr(cpp, "_structural", lambda *a: pytest.fail("warm structural scan"))
        monkeypatch.setattr(_cpp_scan, "scan_cpp_ops", lambda *a, **k: pytest.fail("warm layer scan"))
        layers = {}
        warm = cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers)
        assert layers == expected
        assert cache.reads == cache.hits == keys and cache.writes == unique
        assert spools[1].file is None
    assert fast == cold == warm
    assert repr(fast) == repr(cold) == repr(warm)
    clones = detect_clones(fast[0])
    assert clones and [c.site for c in clones] == [c.site for c in detect_clones(warm[0])]
    assert [f.fn_id for f in warm[0]] == [
        "app/b.cpp::run", "app/b.cpp::run#2", "app/main.cpp::run", "app/main.cpp::run#2",
    ]
    graph = warm[3]["cpp:app"]
    assert graph.edge_sites["app/b.cpp", "app/z.h"] == ("app/b.cpp", 1)
    assert graph.edge_sites["app/sub/sub.cpp", "app/sub/z.h"] == ("app/sub/sub.cpp", 1)
    assert graph.cross_shard_sites == {("cpp:app", "cpp:lib"): ("app/b.cpp", 3)}
    assert graph.unresolved_edges == 4
    assert [h.kind for h in warm[4]] == ["NOLINT", "#pragma"] * 2


@pytest.mark.parametrize("prefix", ["R", "u8R", "uR", "UR", "LR"])
def test_c_and_uppercase_C_distinct(prefix, monkeypatch):
    source = (f'#define {prefix} ""\n{prefix}"(x";\n#include "secret.h"\nGTEST_SKIP();\n'
              '#pragma warning(disable: 42)\n// NOLINT(visible)\n// )"\n'
              f'#define TEXT {prefix}"(y" // NOLINT(in_macro)\n// )"\n')
    files, blobs = inputs({"x.C": source, "x.c": source, "secret.h": ""})
    assert cpp.cpp_dialect("x.c") == "c"
    assert all(cpp.cpp_dialect(p) == "cpp" for p in ("x.C", "x.c.h", "x.H", ".c", "x.cpp", "x.cc", "x"))
    original = _cpp_scan.scan_cpp_ops
    seen = []

    def observe(raw, *, dialect):
        seen.append((raw, dialect))
        return original(raw, dialect=dialect)

    monkeypatch.setattr(_cpp_scan, "scan_cpp_ops", observe)
    c = cpp.cpp_facts("x.c", source, None, production=True)
    upper = cpp.cpp_facts("x.C", source, None, production=True)
    assert seen == [(source, "c"), (source, "cpp")]
    assert (c.layer_ops, c.errors) == original(source, dialect="c")
    assert (upper.layer_ops, upper.errors) == original(source, dialect="cpp")
    assert not upper.graph_ops and not upper.suppressions and not upper.layer_ops
    assert [op.args for op in c.graph_ops] == [(3, "secret.h")]
    assert [(h.line, h.kind) for h in c.suppressions] == [(5, "#pragma"), (6, "NOLINT"), (8, "NOLINT")]
    assert cpp.cpp_facts("x.C", source.encode(), None, production=True, dialect="c") == c
    assert cpp.cpp_facts("x.c", source, None, production=True, dialect="cpp") == upper
    added = {p: [(4, "GTEST_SKIP();")] for p in ("x.c", "x.C", "x.h")}
    hits = scan_diff_test_skips(added, head_sources=dict.fromkeys(added, source.encode()))
    assert [(h.file, h.line, h.rule) for h in hits] == [("x.c", 4, "goodfence-test-skip-added")]
    direct = cpp.scan_cpp(files)
    assert direct[3]["cpp:root"].edge_sites == {("x.c", "secret.h"): ("x.c", 3)}
    seen.clear()
    cache = Cache()
    with blob_cache_scope(cache):
        for _ in range(2):
            layers = {}
            assert cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers) == direct
            assert layers["x.c"].layer_ops == c.layer_ops and layers["x.C"].layer_ops == ()
    assert seen == [(b"", "cpp"), (source.encode(), "cpp"), (source.encode(), "c")]
    assert cache.writes == cache.hits == [key(p, blobs[p]) for p in sorted(files)]
    assert len(cache.records) == 3
    assert cache.get(key("x.c", blobs["x.c"])) == c
    assert cache.get(key("x.C", blobs["x.C"])) == upper


def test_cross_dialect_bridges_follow_physical_extension():
    raw = '#define R ""\nR"(x";\n#include "secret.h"\n// )"\n'
    files = {"from.cpp": '#include "bridge.c"', "from.c": '#include "bridge.h"',
             "bridge.c": raw, "bridge.h": raw, "secret.h": ""}
    graph = cpp.scan_cpp(files)[3]["cpp:root"]
    assert graph.edges["from.cpp"] == ("bridge.c",)
    assert graph.edges["from.c"] == ("bridge.h",)
    assert graph.edges["bridge.c"] == ("secret.h",)
    assert graph.edges["bridge.h"] == ()


def test_layer_keys_respect_dialect_overrides_and_production_role():
    source = '#include "x.h"\nint f(){return 42;}\n'
    blob = source.encode(), "utf8-lf"
    cache = Cache()
    with blob_cache_scope(cache):
        for production in (False, True):
            c = cpp.cpp_facts("a.c", source, blob, production=production)
            upper = cpp.cpp_facts("a.C", source, blob, production=production)
            assert bool(c.functions) == bool(upper.functions) == production
            assert cpp.cpp_facts("a.C", source, blob, production=production, dialect="c") == c
            assert cpp.cpp_facts("a.c", source, blob, production=production, dialect="cpp") == upper
    expected = [key(p, blob, profile) for profile in ("layers", "production") for p in ("a.c", "a.C")]
    assert len(cache.records) == 4
    assert cache.writes == cache.hits == expected


@pytest.mark.parametrize("fault", ["open", "bytes", "keys", "write", "short", "overlay", "flush"])
def test_spool_faults_discard_pending_and_preserve_results(monkeypatch, fault):
    assert cpp._SPOOL_BYTES == 256 << 20 and cpp._SPOOL_KEYS == 100_000
    source = '#include "z.h"\nint f(){return 42;}\n'
    files, blobs = inputs({"a.cc": source, "b.cc": "// B", "c.cc": source, "z.h": ""})
    expected = {}
    direct = cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=expected)
    cache = Cache()
    warm_key = key("z.h", blobs["z.h"])
    cache.records[warm_key] = cache_ir.encode_record(warm_key, EMPTY)
    spools = track_spools(monkeypatch)

    class BrokenStorage(io.BytesIO):
        def write(self, frame):
            if self.tell():
                if fault == "write":
                    raise OSError("full")
                if fault == "short":
                    return super().write(frame[:-1])
            return super().write(frame)

        def read(self, length):
            frame = super().read(length)
            if fault == "overlay" or (fault == "flush" and spools[-1].overlay_hits):
                return frame[:-1] + bytes([frame[-1] ^ 1])
            return frame

    def temporary():
        if fault == "open":
            raise OSError("no temporary storage")
        return BrokenStorage()

    monkeypatch.setattr(cpp.tempfile, "TemporaryFile", temporary)
    if fault == "bytes":
        facts = cpp.cpp_facts("a.cc", source, None, production=True)
        length = len(cache_ir.encode_record(key("a.cc", blobs["a.cc"]), facts))
        monkeypatch.setattr(cpp, "_SPOOL_BYTES", length)
    if fault == "keys":
        monkeypatch.setattr(cpp, "_SPOOL_KEYS", 1)

    layers = {}
    with blob_cache_scope(cache):
        assert cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers) == direct
    assert layers == expected and cache.hits == [warm_key]
    assert list(cache.records) == [warm_key] and not cache.writes
    spool, = spools
    assert spool.degraded and not spool.index
    assert spool.file is None if fault == "open" else spool.file.closed
    assert spool.overlay_hits == int(fault == "flush")


def test_graph_build_failure_does_not_publish(monkeypatch):
    files, blobs = parity_fixture()
    cache = Cache()
    spools = track_spools(monkeypatch)
    layers = {}

    def fail(builder):
        assert spools[0].index and not layers and not cache.writes
        raise ValueError("graph failure")

    monkeypatch.setattr(cpp.GraphBuilder, "build", fail)
    with blob_cache_scope(cache), pytest.raises(ValueError, match="graph failure"):
        cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers)
    assert not layers and not cache.writes and spools[0].file.closed


def test_caps_and_inadmissible_records_do_not_discard_siblings(monkeypatch):
    monkeypatch.setattr(_cpp_scan, "_MAX_OPS", 1)
    files, blobs = inputs({
        "a.cpp": '#include "z.h"\n',
        "b.cpp": '#include "z.h"\n#include "a.cpp"\n',
        "c.cpp": "// NOLINT(" + "x" * (cache_ir.MAX_STRING + 1) + ")",
        "z.h": "",
    })
    cache = Cache()
    layers = {}
    with blob_cache_scope(cache):
        for _ in range(2):
            assert cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers) == cpp.scan_cpp(files)
    assert layers["b.cpp"].errors == (ErrorFact("cpp-site-cap", 2),)
    assert cache.writes == cache.hits == [key(p, blobs[p]) for p in ("a.cpp", "z.h")]


def test_best_effort_backend_writes_and_one_live_frame(monkeypatch):
    files, blobs = parity_fixture()
    expected = cpp.scan_cpp(files)
    cache = Cache()
    original = cache_ir.decode_record
    previous = None

    class TrackedFacts(BlobFacts):
        pass

    def decode(*args, **kwargs):
        nonlocal previous
        assert previous is None or previous() is None
        facts = original(*args, **kwargs)
        tracked = TrackedFacts(**{field: getattr(facts, field) for field in BlobFacts.__slots__})
        previous = weakref.ref(tracked)
        return tracked

    def put(key, facts):
        assert len(cache.reads) == 9 and previous() is facts
        cache.writes.append(key)
        if len(cache.writes) == 1:
            raise OSError("backend unavailable")

    monkeypatch.setattr(cache_ir, "decode_record", decode)
    monkeypatch.setattr(cache, "put", put)
    layers = {}
    with blob_cache_scope(cache):
        assert cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers) == expected
    assert cache.writes == cache.reads and len(layers) == len(files)
    assert previous() is None


def test_disabled_cache_and_text_only_open_no_spool(monkeypatch):
    files, blobs = parity_fixture()
    cache = Cache()
    spools = track_spools(monkeypatch)
    monkeypatch.setattr(cpp.tempfile, "TemporaryFile", lambda: pytest.fail("unexpected temporary file"))
    with blob_cache_scope(None):
        layers = {}
        expected = cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers)
        with monkeypatch.context() as fast:
            fast.setattr(cpp, "cpp_facts", lambda *a, **k: pytest.fail("unexpected strict extraction"))
            assert cpp.scan_cpp(files, raw_blobs=blobs) == expected
    with blob_cache_scope(cache):
        text_only = {}
        assert cpp.scan_cpp(files, layer_facts=text_only) == expected
        assert text_only == layers
    assert not spools and not cache.reads


@pytest.mark.parametrize("mode", ["fast", "layers", "cache"])
def test_tokens_and_full_facts_released_before_next_file(monkeypatch, mode):
    files, blobs = parity_fixture()
    scan, extract = cpp.scan_brace_corpus, cpp.cpp_facts
    tokens = facts = None
    visits = []

    class TokenList(list):
        pass

    class FullFacts(BlobFacts):
        pass

    def structural(one, **kwargs):
        nonlocal tokens
        assert tokens is None or tokens() is None
        path, = one
        visits.append(path)
        result = scan(one, **kwargs)
        result[1][path] = TokenList(result[1][path])
        tokens = weakref.ref(result[1][path])
        return result

    def strict(*args, **kwargs):
        nonlocal facts
        assert facts is None or facts() is None
        assert tokens is None or tokens() is None
        record = extract(*args, **kwargs)
        assert tokens is None or tokens() is None
        full = FullFacts(**{field: getattr(record, field) for field in BlobFacts.__slots__})
        facts = weakref.ref(full)
        return full

    monkeypatch.setattr(cpp, "scan_brace_corpus", structural)
    monkeypatch.setattr(cpp, "cpp_facts", strict)
    layers = None if mode == "fast" else {}
    with blob_cache_scope(Cache() if mode == "cache" else None):
        cpp.scan_cpp(files, raw_blobs=blobs, layer_facts=layers)
    expected = [p for p in sorted(files) if "/tests/" not in p]
    if mode == "cache":
        expected.remove("app/main.cpp")  # Same-scan hit for app/b.cpp.
    assert visits == expected and tokens() is None
    assert facts is None if mode == "fast" else facts() is None


def test_peak_memory_scales_with_one_files_tokens():
    # No functions, so the required output grows only by one graph node and counts per path.
    source = "int n = 1;\n" * 600

    def peak(n):
        files = dict.fromkeys((f"src/{i}.cc" for i in range(n)), source)
        gc.collect()
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            before = tracemalloc.get_traced_memory()[0]
            result = cpp.scan_cpp(files)
            assert sum(result[1].values()) == n * 600 * 5
            return tracemalloc.get_traced_memory()[1] - before
        finally:
            if not tracing:
                tracemalloc.stop()

    small = peak(2)
    large = peak(16)
    assert large < 2 * small, (small, large)
