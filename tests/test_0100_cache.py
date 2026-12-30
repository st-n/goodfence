"""The engine operation table is closed in both directions."""

from dataclasses import replace
from hashlib import sha256
import json

import pytest

from goodfence.blob_facts import blob_cache_scope
from goodfence.cache_fields import validate_fields
from goodfence.cache_ir import HEADER, decode_record, encode_record
from goodfence.langs._cfamily import get_brace_blob
from goodfence.model import BlobFacts, BlobOpFact

KEY = b"k" * 32
FIELDS = {
    "wg-provider": ("decl", ("p",), 0x01),
    "wg-item": ("decl", ("x",), 0x41),
    "cs-ns": ("decl", ("A",), 0x81),
    "cs-type": ("decl", ("A.B",), 0x81),
    "wesl-import": ("layer", ("a::*", "a::*", None), 0x73),
    "wesl-use": ("layer", ("a::b", "a::b", None), 0x03),
    "oil-import": ("layer", ("p::*", "p::*", None), 0x23),
    "hlsl-include": ("layer", ("HEADER", None, "none"), 0x03),
    "gd-include": ("layer", ("HEADER", None, "none"), 0x03),
    "cs-import": ("layer", ("A", None, "#1#0"), 0x8F),
    "cs-static": ("layer", ("A.B", None, "#1#0"), 0x8F),
    "cs-alias": ("layer", ("X=A", "A", "#1#0"), 0x8F),
    "cs-qualified": ("layer", ("global::A", "A", "#1#0"), 0x8B),
}


def matrix():
    rows = {"decl": [], "layer": []}
    for tag, (section, fields, mask) in FIELDS.items():
        rows[section].append(BlobOpFact(tag, (2, 2, *fields, mask)))
    return BlobFacts(0, 0, False, (), (), tuple(rows["decl"]), (), tuple(rows["layer"]), ())


@pytest.mark.parametrize("tag", FIELDS)
def test_schema_is_closed(tag):
    section, fields, mask = FIELDS[tag]
    args = (2, 2, *fields, mask)
    validate_fields(tag, args, 2, 3, section)
    for wrong in ("graph", "decl" if section == "layer" else "layer", "init"):
        with pytest.raises(ValueError):
            validate_fields(tag, args, 2, 3, wrong)
    for bad in (args[:-1], args + (0,), (3, *args[1:]), (0, *args[1:]), (2, 0, *args[2:]),
                (2, 3, *args[2:]), (*args[:-1], -1), (*args[:-1], mask | 0x100)):
        with pytest.raises(ValueError):
            validate_fields(tag, bad, 2, 3, section)
    for index in range(len(args)):
        for invalid in (True, False, "", (), "\ud800", "é" * 4097):
            with pytest.raises(ValueError):
                validate_fields(tag, (*args[:index], invalid, *args[index+1:]), 2, 3, section)
    for bit in range(8):
        if not mask & (1 << bit):
            with pytest.raises(ValueError):
                validate_fields(tag, (*args[:-1], mask | (1 << bit)), 2, 3, section)


@pytest.mark.parametrize("tag,row", [
    ("cs-ns", ("A", 0x80)),
    ("cs-import", ("X", None, "#1#0", 0x88)),
    ("cs-qualified", ("X", None, "#1#0", 4)),
    ("wesl-import", ("p::*", "p::*", "x", 0x20)),
    ("wesl-use", ("a::b", "a::b", "b", 0)),
    ("oil-import", ("p::*", "p::*", "p", 0x20)),
    ("hlsl-include", ("x", None, "none", 0)),
    ("hlsl-include", ("x", "x", "none", 2)),
    ("hlsl-include", ("x", None, "angle", 2)),
    ("gd-include", ("x", "x", "bad", 0)),
    ("gd-include", ("x", None, "quote", 0)),
    ("bad", ("x", 1)),
])
def test_bad_encode_and_resigned_tamper(tag, row):
    section = FIELDS.get(tag, ("layer",))[0]
    op = BlobOpFact(tag, (2, 2, *row))
    bad = replace(matrix(), **{"declarations" if section == "decl" else "layer_ops": (op,)})
    with pytest.raises(ValueError):
        encode_record(KEY, bad)
    with pytest.raises(ValueError):
        decode_record(tamper(tag, op.args, section), KEY, expected_text="a\nb")


def tamper(tag, args, section):
    record = encode_record(KEY, matrix())
    meta = json.loads(record[HEADER.size:-32])
    meta[5 if section == "decl" else 7] = [[0, tag, args]]
    data = json.dumps(meta, separators=(",", ":")).encode()
    body = HEADER.pack(b"GFB1", 1, 0, KEY, len(data), len(data)) + data
    return body + sha256(body).digest()


def test_monotone_unicode_positions_and_optional_fields():
    ops = (
        BlobOpFact("wesl-import", (1, 0, "a as b", "a", "b", 0)),
        BlobOpFact("oil-import", (1, 1, "a as b", "a", "b", 0)),
        BlobOpFact("gd-include", (2, 3, '"x"', "x", "quote", 1)),
        BlobOpFact("hlsl-include", (2, 4, "<x>", "x", "angle", 0)),
    )
    text = "éx\nab"
    facts = replace(matrix(), layer_ops=ops, declarations=())
    record = encode_record(KEY, facts, expected_text=text)
    assert decode_record(record, KEY, expected_text=text) == facts
    with pytest.raises(ValueError):
        encode_record(KEY, replace(facts, layer_ops=ops[::-1]))
    wrong = "éxab\n"
    with pytest.raises(ValueError):
        encode_record(KEY, facts, expected_text=wrong)
    with pytest.raises(ValueError):
        decode_record(record, KEY, expected_text=wrong)
    with pytest.raises(ValueError):
        decode_record(tamper("wg-provider", (1, 3, "a", 0), "decl"), KEY, expected_text=text)
    validate_fields("cs-type", (1, 0, "é" * 4096, 0), 1, 1, "decl")


def test_engine_profiles_and_prepublication_validation():
    cache = {}

    class Backend:
        def get(self, key, *, expected_text=None):
            if key in cache:
                return decode_record(cache[key], key, expected_text=expected_text)

        def put(self, key, facts):
            cache[key] = encode_record(key, facts)

    def get(path, text, profile, extractor):
        raw = {path: (text.encode(), "utf8-lf")}
        return get_brace_blob(path, text, raw, "wgsl", path[-5:], extractor, profile=profile)

    with blob_cache_scope(Backend()):
        assert get("a.WGSL", "aa\n", "shader-v1", matrix) == matrix()
        assert not cache
        assert get("a.WGSL", "a\nb", "shader-v1", matrix) == matrix()
        assert get("b.wgsl", "a\nb", "shader-v1", pytest.fail) == matrix()
        assert get("b.wgsl", "a\nb", "shader-layer-v1", matrix) == matrix()
        assert len(cache) == 2
        for profile in ("production", "csharp-layer-v1"):
            get_brace_blob("c.cs", "a\nb", {"c.cs": (b"a\nb", "utf8-lf")}, "csharp", "csharp",
                           matrix, profile=profile)
        assert len(cache) == 4
