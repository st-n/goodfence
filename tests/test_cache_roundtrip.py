"""GFB1 admission, binary framing, sharing and acquisition checks."""

from dataclasses import replace
from hashlib import sha256
from time import perf_counter

import pytest

from goodfence import cache_ir as ir
from goodfence.cache_store import BlobCacheStore
from goodfence.model import (
    BlobFacts, BlobOpFact, CppLayerOp, ErrorFact, FunctionFact, JsSiteFact, PY_INIT_NA, PY_INIT_UNKNOWN,
    RustTokenFact, StatementFact, SuppressionFact, py_init_known,
)

KEY = sha256(b"record").digest()
STMT = StatementFact(b"abcdefgh", 7, ("I", ".", ".foo", "I"))
FN = FunctionFact("::scope::f#2", 1, 14, (STMT, STMT))
EMPTY = BlobFacts(0, 0, False, (), (), (), (), (), ())
SAMPLE = BlobFacts(
    25, 1, False, (FN,), (SuppressionFact(1, "allow", "unused"),),
    (BlobOpFact("cs-namespace", ("A",)),),
    (BlobOpFact("cs-using", ("B", 2)),),
    (CppLayerOp("cpp-include", 1, 0, "quote", '"h"', "h", 4),
     JsSiteFact(1, 0, "js-load", None, "operand", "require", True),
     BlobOpFact("py-from", (1, 0, "pkg", 1, ("child",), (None,)))),
    (ErrorFact("syntax", 1), ErrorFact("limit", None)), py_init_known(["z", "a", "z"]),
    (RustTokenFact("IDENT", "é", 1, 1), RustTokenFact("OP", ";", 2, 4)),
    (RustTokenFact("IDENT", "é", 1, 0), RustTokenFact("OP", ";", 2, 2)),
)


def roundtrip(facts, text=None, pool=None):
    record = ir.encode_record(KEY, facts)
    header = ir.HEADER.unpack_from(record)
    assert header[:4] == (b"GFB1", 1, 0, KEY)
    assert 0 < header[4] <= header[5] == len(record) - 32 - ir.HEADER.size
    assert record[-32:] == sha256(record[:-32]).digest()
    decoded = ir.decode_record(record, KEY, expected_text=text, pool=pool)
    assert decoded == facts
    assert ir.encode_record(KEY, decoded) == record
    return decoded


@pytest.mark.parametrize("state", [PY_INIT_NA, PY_INIT_UNKNOWN, py_init_known(()), SAMPLE.py_init_state])
def test_all_shapes_and_views(state):
    roundtrip(EMPTY)
    facts = replace(SAMPLE, py_init_state=state)
    roundtrip(facts, "\ufeffé\r\n;")
    roundtrip(replace(facts, rust_layer_tokens=None), "\ufeffé\r\n;")
    roundtrip(replace(facts, rust_layer_tokens=()))


def test_statement_pool_charges_and_limits():
    pool = ir.StatementPool()
    a, b = roundtrip(SAMPLE, pool=pool).functions[0].statements
    assert a is b is roundtrip(SAMPLE, pool=pool).functions[0].statements[0]
    assert pool.intern(a.key8, 8, a.norm_tokens) is not a
    assert pool.intern(a.key8, 7, ("other",)) is not a
    for n in range(17000):
        pool.intern(n.to_bytes(8, "big"), 1, ("I",))
    assert len(pool.entries) == 16384
    other = ir.StatementPool()
    for n in range(3000):
        other.intern(a.key8, n, ("x" * 8192,))
    assert 0 < len(other.entries) < 3000
    assert 15 << 20 < other.retained <= 16 << 20


@pytest.mark.parametrize("field,element,limit", [
    ("functions", FunctionFact("::f", 1, 0, ()), 4096),
    ("suppressions", SuppressionFact(1, "x", "y"), 4096),
    ("graph_ops", BlobOpFact("js-import", ("x", 1)), 16384),
])
def test_at_and_past_count_bounds(field, element, limit, monkeypatch):
    if field == "graph_ops":
        # Every real graph operation reaches the metadata cap before the count cap.
        monkeypatch.setattr(ir, "MAX_METADATA", ir.MAX_PAYLOAD)
    roundtrip(replace(EMPTY, **{field: (element,) * limit}))
    with pytest.raises(ValueError):
        ir.encode_record(KEY, replace(EMPTY, **{field: (element,) * (limit + 1)}))


def test_combined_operation_budget():
    op = BlobOpFact("js-import", ("x", 1))
    with pytest.raises(ValueError):
        ir.encode_record(KEY, replace(EMPTY, graph_ops=(op,) * 8192, declarations=(op,) * 8192, layer_ops=(op,)))


def statements(*rows):
    return replace(EMPTY, functions=(replace(FN, statements=rows),))


def test_packed_caps():
    roundtrip(statements(*((STMT,) * 16384)))
    roundtrip(statements(replace(STMT, norm_tokens=("I",) * 131072)))
    for facts in (
        statements(*((STMT,) * 16385)), statements(replace(STMT, norm_tokens=("I",) * 131073)),
        replace(EMPTY, rust_tokens=(RustTokenFact("OP", ";", 1, 0),) * 131073),
        replace(EMPTY, rust_tokens=tuple(RustTokenFact("OP", ";", 1, i) for i in range(75000))),
    ):
        with pytest.raises(ValueError):
            ir.encode_record(KEY, facts)


def test_exact_payload_limit():
    def sized(n):
        return replace(EMPTY, rust_tokens=(RustTokenFact("STR", "x" * n, 1, 0),))

    overhead = len(ir.encode_record(KEY, sized(1))) - 1
    limit = (1 << 20) + ir.HEADER.size + 32 - overhead
    roundtrip(sized(limit))
    with pytest.raises(ValueError):
        ir.encode_record(KEY, sized(limit + 1))


def test_utf8_and_metadata_limits():
    roundtrip(replace(EMPTY, errors=(ErrorFact("é" * 4096, None),)))
    with pytest.raises(ValueError):
        ir.encode_record(KEY, replace(EMPTY, errors=(ErrorFact("é" * 4097, None),)))
    base = (ErrorFact("x" * 8192, None),) * 31
    def sized(n):
        return replace(EMPTY, errors=base + (ErrorFact("x" * n, None),))
    slack = (1 << 18) - ir.HEADER.unpack_from(ir.encode_record(KEY, sized(0)))[4]
    roundtrip(sized(slack))
    with pytest.raises(ValueError):
        ir.encode_record(KEY, sized(slack + 1))


def acquisition_ms(store, keys):
    start = perf_counter()
    for key in keys:
        ir.verify_record(store.read_record(key), key)
    return 1000 * (perf_counter() - start)


def test_resident_acquisition(tmp_path, monkeypatch, record_property):
    monkeypatch.delenv("GOODFENCE_NO_CACHE")
    repo = tmp_path / "repo"
    repo.mkdir()
    keys = [sha256(str(i).encode()).digest() for i in range(2000)]
    with BlobCacheStore(repo) as store:
        for key in keys:
            store.put(key, SAMPLE)
        # Collect latency for the release benchmark without a flaky wall-clock
        # assertion on shared CI workers running the hermetic audit hook.
        elapsed = acquisition_ms(store, keys)
        record_property("acquisition_checksum_ms", elapsed)
        assert elapsed > 0


def test_index_mapping_preserves_tuple_shape_and_dictionary_order():
    rows = tuple(replace(STMT, norm_tokens=("a",) * n) for n in (0, 1, 2, 127, 128))
    roundtrip(statements(*rows), pool=ir.StatementPool())
    pair = replace(STMT, norm_tokens=("a", "b"))
    for index, bad in ((0, 1), (1, 2), (2, 2)):
        record = bytearray(ir.encode_record(KEY, statements(pair, pair)))
        # Two 24-byte rows. The last case is after both entries were used.
        offset = ir.HEADER.size + ir.HEADER.unpack_from(record)[4] + (16, 20, 40)[index]
        record[offset:offset + 4] = bad.to_bytes(4, "big")
        record[-32:] = sha256(record[:-32]).digest()
        with pytest.raises(ValueError):
            ir.decode_record(bytes(record), KEY)
