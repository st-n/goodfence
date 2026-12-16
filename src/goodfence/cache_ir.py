"""GFB1 positional metadata and packed, uncompressed frontend facts.

Payload length includes metadata. The total size is HEADER.size + payload length
+ 32. All offsets are Unicode code points, all lengths on disk are bytes.
"""

from __future__ import annotations

from hashlib import sha256
import json
from operator import itemgetter
import re
import struct
import sys

from goodfence.cache_fields import validate_fields
from goodfence.model import (
    BlobFacts, BlobOpFact, CppLayerOp, ErrorFact, FunctionFact, JsSiteFact,
    PyInitState, RustTokenFact, StatementFact, SuppressionFact,
)

HEADER = struct.Struct(">4sBB32sII")
_STMT = struct.Struct(">8sII")
_INDICES = tuple(struct.Struct(f">{n}I").unpack_from for n in range(128))
_RUST = struct.Struct(">BIII")
MAX_PAYLOAD = 1 << 20
MAX_METADATA = 1 << 18
MAX_RECORD_BYTES = HEADER.size + MAX_PAYLOAD + 32
MAX_FUNCTIONS = MAX_SUPPRESSIONS = 4096
MAX_STATEMENTS = MAX_OPS = 16384
MAX_TOKENS = 131072
MAX_STRING = 8192
_UINT = (1 << 32) - 1
_KINDS = ("IDENT", "RAW_IDENT", "NUM", "STR", "CHAR", "OP")
_KIND_ID = {kind: i for i, kind in enumerate(_KINDS)}
# Wire classes and frontend operations have separate closed namespaces.
_LAYOUT = (
    (BlobOpFact, ("tag", "args")),
    (CppLayerOp, ("form", "line", "offset", "delimiter", "operand", "literal_or_none", "flags")),
    (JsSiteFact, ("line", "offset", "form", "literal_or_none", "operand", "provenance", "uncertain")),
    (PyInitState, ("kind", "names")),
)
_TAGS = {cls: i for i, (cls, _) in enumerate(_LAYOUT)}
_SCHEMAS = {
    "decl": {"cs-namespace": (str,), "kotlin-package": (str,)},
    "graph": {
        "cpp-include": (int, str), "js-import": (str, int), "cs-using": (str, int),
        "swift-import": (str, int), "kotlin-import": (str, int),
    },
}
_PYTHON = {"py-import": 4, "py-from": 6, "py-load": 8}
_CPP = ("cpp-include", "cpp-include-next", "cpp-import", "cpp-embed",
        "cpp-header-unit", "cpp-module-import", "cpp-module-impl")
_JS = ("js-import", "js-load", "js-export")
_PROVENANCE = ("type-only", "value", "import", "require", "module.require", "node-builtin")


def _check(ok):
    if not ok:
        raise ValueError("invalid or inadmissible GFB1 record")


def _uint(value, limit=_UINT, lo=0):
    _check(type(value) is int and lo <= value <= limit)
    return value


def _string(value):
    _check(type(value) is str and len(value) <= MAX_STRING and (value.isascii() or len(value.encode()) <= MAX_STRING))
    return value


def _array(row, size=None):
    _check(type(row) in (list, tuple) and (size is None or len(row) == size))
    return row


class StatementPool:
    """Invocation-local. Charge the full retained size even for shared strings."""

    def __init__(self):
        self.entries = {}
        self.retained = 0

    def intern(self, key, weight, tokens):
        identity = key, weight, tokens
        if (item := self.entries.get(identity)) is not None:
            return item
        item = StatementFact(*identity)
        if len(self.entries) < MAX_STATEMENTS and self.retained < 16 << 20:
            cost = 384 + sys.getsizeof(tokens) + sum(map(sys.getsizeof, tokens))
            if self.retained + cost <= 16 << 20:
                self.entries[identity] = item
                self.retained += cost
        return item


def _python(op, lines, size, layer):
    args = _array(op.args, _PYTHON[op.tag])
    for arg in args:
        for value in arg if type(arg) is tuple else (arg,):
            if type(value) is str:
                _string(value)
    _uint(args[0], lines, 1)
    if layer:
        _uint(args[1], size - 1, args[0] - 1)
    else:
        _check(args[1] is None and op.tag != "py-load")
    if op.tag == "py-load":
        _, _, loader, certain, literal, package, argument, children = args
        _check(loader in ("__import__", "importlib.import_module") and type(certain) is bool)
        _check(all(t is None or type(t) is str for t in (literal, package)) and type(argument) is str)
        _check(children is None or all(type(c) is str for c in _array(children)))
    else:
        if op.tag == "py-from":
            _string(args[2])
            _uint(args[3], size)
        names, aliases = args[-2:]
        _check(names and all(type(n) is str for n in _array(names)))
        _check(all(a is None or type(a) is str for a in _array(aliases, len(names))))


def _validate(op, lines, size, section):
    if section == "init":
        _check(type(op) is PyInitState and op.kind in ("na", "unknown", "known"))
        _check(not op.names or op.kind == "known")
        previous = None
        for name in _array(op.names):
            _check(previous is None or previous < name)
            previous = _string(name)
    elif type(op) is BlobOpFact:
        if op.tag in _PYTHON:
            _check(section in ("graph", "layer"))
            _python(op, lines, size, section == "layer")
        else:
            schema = _SCHEMAS.get(section, {}).get(op.tag)
            if schema is None:
                validate_fields(op.tag, op.args, lines, size, section)
                return op
            _check(len(op.args) == len(schema))
            for value, kind in zip(op.args, schema):
                if kind is str:
                    _string(value)
                else:
                    _uint(value, lines, 1)
    else:
        _check(section == "layer" and type(op) in (CppLayerOp, JsSiteFact))
        _uint(op.line, lines, 1)
        _uint(op.offset, size - 1, op.line - 1)
        _string(op.operand)
        if op.literal_or_none is not None:
            _string(op.literal_or_none)
        if type(op) is CppLayerOp:
            _check(op.form in _CPP and op.delimiter in ("quote", "angle", "none"))
            _uint(op.flags, 15)
        else:
            _check(op.form in _JS and op.provenance in _PROVENANCE and type(op.uncertain) is bool)
    return op


def _pack_op(op, section):
    _validate(op, _UINT, _UINT, section)
    tag = _TAGS[type(op)]
    return [tag, *(getattr(op, field) for field in _LAYOUT[tag][1])]


def _unpack_op(row, lines, size, section):
    _check(_array(row))
    cls, fields = _LAYOUT[_uint(row[0], len(_LAYOUT) - 1)]
    _array(row, len(fields) + 1)
    if cls is BlobOpFact:
        args = tuple(tuple(a) if type(a) is list else a for a in _array(row[2]))
        op = cls(row[1], args)
    elif cls is PyInitState:
        op = cls(row[1], tuple(_array(row[2])))
    else:
        op = cls(*row[1:])
    return _validate(op, lines, size, section)


def _counts(functions, hits, decl, graph, layer, errors):
    _check(len(_array(functions)) <= MAX_FUNCTIONS and len(_array(hits)) <= MAX_SUPPRESSIONS)
    _check(sum(len(_array(seq)) for seq in (decl, graph, layer)) <= MAX_OPS)
    _check(len(_array(errors)) <= MAX_OPS)


def _function(suffix, line, body, count, previous=1, lines=_UINT):
    _check(_string(suffix).startswith("::"))
    return suffix, _uint(line, lines, previous), _uint(body), _uint(count, MAX_STATEMENTS)


def _hit(line, kind, lint, lines=_UINT):
    return _uint(line, lines, 1), _string(kind), _string(lint)


def _error(cause, line, lines=_UINT):
    return _string(cause), None if line is None else _uint(line, lines, 1)


def _pack_statements(functions, packed):
    rows, dictionary = [], {}
    count = total = string_bytes = 0
    previous = 1
    for fn in functions:
        row = _function(fn.id_suffix, fn.line, fn.body_tokens, len(fn.statements), previous)
        rows.append(row)
        previous = fn.line
        count += len(fn.statements)
        _check(count <= MAX_STATEMENTS)
        for st in fn.statements:
            _check(type(st.key8) is bytes and len(st.key8) == 8)
            n = len(st.norm_tokens)
            total += n
            _check(total <= MAX_TOKENS and len(packed) + 16 + 4 * n <= MAX_PAYLOAD)
            packed.extend(_STMT.pack(st.key8, _uint(st.token_count), n))
            indices = []
            for token in st.norm_tokens:
                if token not in dictionary:
                    string_bytes += len(_string(token).encode()) + 3
                    _check(string_bytes <= MAX_METADATA)
                    dictionary[token] = len(dictionary)
                indices.append(dictionary[token])
            packed.extend(struct.pack(f">{n}I", *indices))
    return rows, list(dictionary), count, total


def _pack_rust(tokens, packed, limit):
    previous, end = 1, 0
    for t in tokens:
        previous = _uint(t.line, min(_UINT, t.start + 1), previous)
        end = _uint(t.start, _UINT, end) + len(t.raw)
        _check(end <= _UINT and t.raw and t.kind in _KIND_ID and len(t.raw) <= limit - len(packed))
        raw = t.raw.encode()
        _check(len(packed) + _RUST.size + len(raw) <= limit)
        packed.extend(_RUST.pack(_KIND_ID[t.kind], t.line, t.start, len(raw)))
        packed.extend(raw)


def encode_record(key: bytes, facts: BlobFacts, *, expected_text: str | None = None) -> bytes:
    _check(type(key) is bytes and len(key) == 32 and type(facts.parse_skipped) is bool)
    _counts(facts.functions, facts.suppressions, facts.declarations, facts.graph_ops, facts.layer_ops, facts.errors)
    facts.validate_engine_positions(expected_text)
    second = facts.rust_layer_tokens
    nrust = len(facts.rust_tokens) + len(second or ())
    _check(nrust <= MAX_TOKENS and nrust * 14 <= MAX_PAYLOAD)
    # A code point occupies at least one byte. Reject large Rust records
    # before packing their statements or allocating the token section.
    if nrust > MAX_PAYLOAD // 20:
        raw_size = sum(len(t.raw) for stream in (facts.rust_tokens, second or ()) for t in stream)
        _check(nrust * _RUST.size + raw_size <= MAX_PAYLOAD)
    packed = bytearray()
    functions, dictionary, count, total = _pack_statements(facts.functions, packed)
    meta = [
        _uint(facts.token_count), _uint(facts.macro_count), facts.parse_skipped, functions,
        [_hit(h.line, h.kind, h.lint) for h in facts.suppressions],
        [_pack_op(op, "decl") for op in facts.declarations],
        [_pack_op(op, "graph") for op in facts.graph_ops],
        [_pack_op(op, "layer") for op in facts.layer_ops],
        [_error(e.cause, e.line_or_none) for e in facts.errors],
        _pack_op(facts.py_init_state, "init"), dictionary, count, total,
        len(facts.rust_tokens), None if second is None else len(second),
    ]
    data = bytearray()
    for chunk in json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).iterencode(meta):
        encoded = chunk.encode()
        _check(len(data) + len(encoded) <= MAX_METADATA)
        data.extend(encoded)
    limit = MAX_PAYLOAD - len(data)
    _check(len(packed) <= limit)
    _pack_rust(facts.rust_tokens, packed, limit)
    _pack_rust(second or (), packed, limit)
    header = HEADER.pack(b"GFB1", 1, 0, key, len(data), len(data) + len(packed))
    record = header + data + packed
    return record + sha256(record).digest()


def verify_record(record: bytes, key: bytes) -> int:
    """Validate framing and checksum without allocating a copy of the payload."""
    _check(type(key) is bytes and len(key) == 32 and type(record) in (bytes, bytearray))
    _check(HEADER.size + 32 <= len(record) <= MAX_RECORD_BYTES)
    magic, schema, codec, stored, meta, size = HEADER.unpack_from(record)
    _check((magic, schema, codec, stored) == (b"GFB1", 1, 0, key))
    _check(0 < meta <= min(size, MAX_METADATA) and HEADER.size + size + 32 == len(record))
    _check(sha256(memoryview(record)[:-32]).digest() == record[-32:])
    return HEADER.size + meta


def _invalid(*args):
    raise ValueError("invalid GFB1 field")


_NON_BRACKETS = bytes(i for i in range(256) if i not in b"[]{}")


def _check_depth(data):
    # Positional arrays only. Ignore brackets inside strings and escaped quotes.
    if b"\\" not in data:
        # Without escapes, odd-numbered spans are literal contents. Erase
        # complete pairs from the inside out, one nesting level at a time.
        outside = b"".join(data.split(b'"')[::2])
        brackets = outside.translate(None, _NON_BRACKETS)
        for _ in range(12):
            if not brackets:
                break
            brackets = brackets.replace(b"[]", b"")
        _check(not brackets)
        return
    depth = 0
    for match in re.finditer(rb'"(?:[^"\\]++|\\.)*+"|[][{}"]', data):
        token = match[0]
        if token == b"[":
            depth += 1
            _check(depth <= 12)
        elif token == b"]":
            depth -= 1
            _check(depth >= 0)
        else:
            _check(len(token) > 1)
    _check(depth == 0)


def _metadata(data):
    _check_depth(data)
    rows = json.loads(data.decode(), parse_float=_invalid, parse_constant=_invalid, object_pairs_hook=_invalid)
    return _array(rows, 15)


def _functions(record, pos, end, rows, lines, dictionary, count, total, pool):
    _uint(count, MAX_STATEMENTS)
    _uint(total, MAX_TOKENS)
    _check(len(_array(dictionary)) <= total and pos + 16 * count + 4 * total <= end)
    _check(len(set(map(_string, dictionary))) == len(dictionary))
    previous, used, result = 1, 0, []
    unpack = _STMT.unpack_from
    size = len(dictionary)
    make = pool.intern if pool is not None else StatementFact
    for row in rows:
        suffix, line, body, number = _function(*_array(row, 4), previous, lines)
        previous = line
        count -= number
        _check(count >= 0)
        statements = []
        for _ in range(number):
            key, weight, n = unpack(record, pos)
            total -= n
            _check(total >= 0)
            indices = (_INDICES[n](record, pos + 16) if n < len(_INDICES)
                       else struct.unpack_from(f">{n}I", record, pos + 16))
            pos += 16 + 4 * n
            if used < size:
                for idx in indices:
                    if idx >= used:
                        _check(idx == used and idx < size)
                        used += 1
            # itemgetter does the indexed copies and bounds checks in C. Its
            # one-index form returns a scalar, so handle both short rows here.
            if n > 1:
                tokens = itemgetter(*indices)(dictionary)
            else:
                tokens = (dictionary[indices[0]],) if n else ()
            statements.append(make(key, weight, tokens))
        result.append(FunctionFact(suffix, line, body, tuple(statements)))
    _check(count == total == 0 and used == len(dictionary))
    return tuple(result), pos


def _rust(record, pos, end, count, text, lines):
    _check(pos + 14 * count <= end)
    previous, previous_start, stop, tokens = 1, 0, 0, []
    unpack, kinds = _RUST.unpack_from, _KINDS
    ascii_view = None
    if count and text is not None and text.isascii():
        ascii_view = memoryview(text.encode("ascii"))
        data = memoryview(record)
    for _ in range(count):
        kind, line, start, length = unpack(record, pos)
        pos += 13
        if not length or pos + length > end or start < stop or line < previous or line > start + 1:
            _invalid()
        # Count from the previous start to include newlines inside multiline literals.
        # The lexer counts LF in each view, including the separately normalized stream.
        if text is not None and line != previous + text.count("\n", previous_start, start):
            _invalid()
        previous_start = start
        if length == 1 and text is not None:
            raw = text[start]
            if ord(raw) != record[pos] or record[pos] >= 128 or start == _UINT:
                _invalid()
            stop = start + 1
        elif ascii_view is not None:
            # Byte equality with an ASCII slice proves both UTF-8 validity and spelling.
            stop = start + length
            if stop > _UINT or data[pos:pos + length] != ascii_view[start:stop]:
                _invalid()
            raw = text[start:stop]
        else:
            raw = record[pos:pos + length].decode()
            stop = start + len(raw)
            if stop > _UINT or text is not None and text[start:stop] != raw:
                _invalid()
        pos += length
        tokens.append(RustTokenFact(kinds[kind], raw, line, start))
        previous = line
    _check(previous <= lines)
    return tuple(tokens), pos


def decode_record(record: bytes, key: bytes, *, expected_text: str | None = None,
                  pool: StatementPool | None = None) -> BlobFacts:
    pos = verify_record(record, key)
    end = len(record) - 32
    try:
        (tc, mc, skipped, rows, hits, decl, graph, layer, errors, state, dictionary,
         count, total, rust, second) = _metadata(record[HEADER.size:pos])
        _check(type(skipped) is bool)
        _uint(tc)
        _uint(mc)
        _counts(rows, hits, decl, graph, layer, errors)
        _check(_uint(rust, MAX_TOKENS) + (0 if second is None else _uint(second, MAX_TOKENS)) <= MAX_TOKENS)
        text = expected_text
        size = len(text) if text is not None else _UINT
        raw_lines = text.count("\n") + 1 if text is not None else _UINT
        lines = raw_lines
        if text is not None and "\r" in text:
            lines += text.count("\r") - text.count("\r\n")
        functions, pos = _functions(record, pos, end, rows, lines, dictionary, count, total, pool)
        tokens, pos = _rust(record, pos, end, rust, text, raw_lines)
        normalized = None
        if second is not None:
            if text is not None:
                text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
            normalized, pos = _rust(record, pos, end, second, text, lines)
        _check(pos == end)
        facts = BlobFacts(
            tc, mc, skipped, functions,
            tuple(SuppressionFact(*_hit(*_array(row, 3), lines)) for row in hits),
            tuple(_unpack_op(row, lines, size, "decl") for row in decl),
            tuple(_unpack_op(row, lines, size, "graph") for row in graph),
            tuple(_unpack_op(row, lines, size, "layer") for row in layer),
            tuple(ErrorFact(*_error(*_array(row, 2), lines)) for row in errors),
            _unpack_op(state, lines, size, "init"), tokens, normalized,
        )
        facts.validate_engine_positions(expected_text)
        return facts
    except (TypeError, IndexError, struct.error, RecursionError, OverflowError) as exc:
        raise ValueError("invalid GFB1 payload") from exc
