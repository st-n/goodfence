"""Python language frontend: stdlib ast + tokenize clones, package SCCs, and suppressions."""

from __future__ import annotations

import ast
import io
from bisect import bisect_left, bisect_right
import posixpath
import re
import sys
import tokenize
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from collections.abc import Iterator, Mapping
from hashlib import blake2s
from pathlib import Path

from goodfence.blob_facts import (
    BlobKeyContext, RawBlobs, active_blob_cache, classify_decode_profile, compute_blob_cache_key, get_or_extract_blob_facts,
)
from goodfence.langs._manifests import guarded
from goodfence.langs._python_layers import _FSTR_CLOSE, _FSTR_OPEN, _PythonLayers, import_request, normalize_bare_cr_with_map as normalize_bare_cr_with_map, portable_facts
from goodfence.model import (
    BlobFacts, ErrorFact, FuncInfo, FunctionFact, GraphBuilder, LayerSink, ManifestIndex, NormStmt,
    PackageGraph, PY_INIT_NA, PY_INIT_UNKNOWN, StatementFact, SuppressionFact, SuppressionHit,
)

PYTHON_EXTS: frozenset[str] = frozenset({".py"})

_SKIP_NAMES = frozenset({"skip", "skipIf", "skipUnless", "skipif", "skipTest", "SkipTest", "xfail", "expectedFailure"})
_PY_HEAD_LINES_RE = re.compile(rb"([^\r\n]*)(?:(?:\r\n|\r|\n)([^\r\n]*))?")
_PY_CODING_RE = re.compile(rb"coding[:=][ \t]*([A-Za-z0-9._-]+)")
_CP1252_UNDEFINED = frozenset((0x81, 0x8D, 0x8F, 0x90, 0x9D))


def decode_python_skip_source(raw: bytes) -> tuple[str, bool]:
    """Decode Python bytes with PEP 263 awareness; flag unsupported non-UTF-8 cookies fail-closed."""
    bom = raw.startswith(b"\xef\xbb\xbf")
    data = raw[3:] if bom else raw
    label: str | None = None
    if not bom and (match := _PY_HEAD_LINES_RE.match(data)):
        for line in (match.group(1), match.group(2)):
            if line is None or b"\x00" in line:
                break
            stripped = line.lstrip(b" \t\x0c")
            if stripped and not stripped.startswith(b"#"):
                break
            if stripped and (cm := _PY_CODING_RE.search(stripped)):
                label = cm.group(1).decode("ascii")
                break
    if label is None:
        return data.decode("utf-8", errors="replace"), False
    normal, full = label[:12].lower().replace("_", "-"), label.lower().replace("_", "-")
    if normal == "utf-8" or normal.startswith("utf-8-") or full in ("utf8", "utf", "ascii", "us-ascii"):
        return data.decode("utf-8", errors="replace"), False
    if any(normal == p or normal.startswith(p + "-") for p in ("latin-1", "iso-8859-1", "iso-latin-1")) or full in ("latin1", "iso8859-1", "l1", "latin", "cp819"):
        return data.decode("latin-1"), False
    if full in ("cp1252", "windows-1252"):
        return (data.decode("utf-8", errors="replace") if any(b in _CP1252_UNDEFINED for b in data) else data.decode("cp1252")), False
    return data.decode("utf-8", errors="replace"), True
_tokenized: ContextVar[set[str] | None] = ContextVar("goodfence_tokenized", default=None)


@contextmanager
def track_python_tokenization():
    """Share successful live tokenizer passes with the same check's diff scanner."""
    token = _tokenized.set(set())
    try:
        yield
    finally:
        _tokenized.reset(token)


def tokenized_without_skip_names(src: str) -> bool:
    seen = _tokenized.get()
    return seen is not None and src in seen


_SUPP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("# noqa", re.compile(r"#\s*(?:(?:ruff|flake8)\s*:\s*)?noqa\b([^\r\n]*)", re.IGNORECASE)),
    ("# type: ignore", re.compile(r"#\s*type:\s*ignore\b([^\r\n]*)", re.IGNORECASE)),
    ("# pylint: disable", re.compile(r"#\s*pylint:\s*disable\s*=\s*([^\s#]+)", re.IGNORECASE)),
)


def _is_test_py(rel: str) -> bool:
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    stem = Path(norm).stem
    return (
        any(p in ("tests", "test") for p in parts[:-1])
        or stem.startswith("test_")
        or stem.endswith("_test")
        or stem == "conftest"
    )


def _emit_ast_tokens(node: ast.AST, out: list[str], members: list[str]) -> None:
    """Iteratively emits normalized tokens for one AST expression/statement node."""
    stack: list[object] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            out.append(cur)
        elif isinstance(cur, tuple):
            members.append(cur[0])
        elif isinstance(cur, ast.Name):
            out.append("I")
        elif isinstance(cur, ast.Attribute):
            stack.extend(("." + cur.attr, (cur.attr,), cur.value))
        elif isinstance(cur, ast.Constant):
            if isinstance(cur.value, bool):
                out.append("true" if cur.value else "false")
            elif cur.value is None:
                out.append("none")
            elif isinstance(cur.value, (int, float, complex)):
                out.append("0")
            else:
                out.append("S")
        elif isinstance(cur, ast.Call):
            ops: list[object] = [cur.func, "("]
            for arg in cur.args:
                ops.extend((arg, ","))
            for kw in cur.keywords:
                if kw.arg:
                    ops.extend(((kw.arg,), kw.arg + "="))
                ops.extend((kw.value, ","))
            ops.append(")")
            stack.extend(reversed(ops))
        elif isinstance(cur, ast.BinOp):
            stack.extend((cur.right, type(cur.op).__name__, cur.left))
        elif isinstance(cur, ast.UnaryOp):
            out.append(type(cur.op).__name__)
            stack.append(cur.operand)
        elif isinstance(cur, ast.BoolOp):
            op_name = type(cur.op).__name__
            ops = []
            for idx, val in enumerate(cur.values):
                if idx:
                    ops.append(op_name)
                ops.append(val)
            stack.extend(reversed(ops))
        elif isinstance(cur, ast.Compare):
            ops = [cur.left]
            for op, comp in zip(cur.ops, cur.comparators):
                ops.extend((type(op).__name__, comp))
            stack.extend(reversed(ops))
        elif isinstance(cur, ast.Subscript):
            stack.extend(("]", cur.slice, "[", cur.value))
        elif isinstance(cur, (ast.List, ast.Tuple, ast.Set)):
            out.append(type(cur).__name__)
            ops = []
            for elt in cur.elts:
                ops.extend((elt, ","))
            stack.extend(reversed(ops))
        elif isinstance(cur, ast.Dict):
            out.append("Dict")
            ops = []
            for k, v in zip(cur.keys, cur.values):
                if k is not None:
                    ops.append(k)
                ops.extend((":", v))
            stack.extend(reversed(ops))
        elif isinstance(cur, ast.IfExp):
            out.append("ifexp")
            stack.extend((cur.orelse, cur.body, cur.test))
        else:
            out.append(type(cur).__name__)
            children = [c for c in ast.iter_child_nodes(cur) if not isinstance(c, (ast.Load, ast.Store, ast.Del))]
            stack.extend(reversed(children))


def _flatten_py_stmts(body: list[ast.stmt], index: tuple[list[tuple[int, int]], list[tuple[int, int]]] | None = None) -> list[StatementFact]:
    """Extracts normalized statement fingerprints recursively from a Python function body.

    `token_count` is the number of code lexemes in the statement's own extent (header only for
    compound statements): the same unit every brace-language frontend reports.
    """
    out: list[StatementFact] = []

    def lexemes(stmt: ast.stmt, inner: list[ast.stmt] | None) -> int | None:
        if index is None:
            return None
        starts, colons = index
        lo = bisect_left(starts, (stmt.lineno, stmt.col_offset))
        if inner:
            first = (getattr(inner[0], "decorator_list", None) or inner)[0]
            colon = colons[bisect_left(colons, (first.lineno, first.col_offset)) - 1]
            return bisect_right(starts, colon) - lo
        return bisect_left(starts, (stmt.end_lineno or stmt.lineno, stmt.end_col_offset or 0)) - lo

    def visit_block(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            toks: list[str] = []
            members: list[str] = []
            if isinstance(stmt, ast.If):
                toks.append("if")
                _emit_ast_tokens(stmt.test, toks, members)
                _append_if_big(toks, members, lexemes(stmt, stmt.body))
                visit_block(stmt.body)
                if stmt.orelse:
                    visit_block(stmt.orelse)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                toks.append("for")
                _emit_ast_tokens(stmt.target, toks, members)
                toks.append("in")
                _emit_ast_tokens(stmt.iter, toks, members)
                _append_if_big(toks, members, lexemes(stmt, stmt.body))
                visit_block(stmt.body)
            elif isinstance(stmt, ast.While):
                toks.append("while")
                _emit_ast_tokens(stmt.test, toks, members)
                _append_if_big(toks, members, lexemes(stmt, stmt.body))
                visit_block(stmt.body)
            elif isinstance(stmt, ast.With):
                toks.append("with")
                for item in stmt.items:
                    _emit_ast_tokens(item.context_expr, toks, members)
                _append_if_big(toks, members, lexemes(stmt, stmt.body))
                visit_block(stmt.body)
            elif isinstance(stmt, ast.Try):
                visit_block(stmt.body)
                for h in stmt.handlers:
                    visit_block(h.body)
                visit_block(stmt.orelse)
                visit_block(stmt.finalbody)
            else:
                _emit_ast_tokens(stmt, toks, members)
                _append_if_big(toks, members, lexemes(stmt, None))

    def _append_if_big(toks: list[str], members: list[str], weight: int | None) -> None:
        if len(toks) < 5:
            return
        shape = ["I" if t.startswith(".") else t for t in toks]
        key = blake2s((" ".join(shape) + "|" + ",".join(members)).encode("utf-8"), digest_size=8).digest()
        out.append(StatementFact(key8=key, token_count=len(toks) if weight is None else weight, norm_tokens=tuple(toks)))

    visit_block(body)
    return out


_PY311_SPLIT_IDENT = None if sys.version_info >= (3, 12) else re.compile(r"[^\x00-\x7f\w]")
_BARE_CR_RE = re.compile(r"\r(?!\n)")
_LAYOUT = (tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER)


def py_311_ident_feed(src: str) -> str:
    if _PY311_SPLIT_IDENT is None or src.isascii():
        return src
    return _PY311_SPLIT_IDENT.sub(lambda m: "_" if ("a" + m.group()).isidentifier() else m.group(), src)


def _count_py_code_tokens_and_suppressions(
    rel: str, pkg: str, src: str, *, parsed: bool,
) -> tuple[int, list[SuppressionHit], tuple[list[tuple[int, int]], list[tuple[int, int]]] | None]:
    """Counts Python code tokens and suppression comments; also returns the goodfence/2 lexeme index.

    Lexeme index = (`starts`, `colons`): `(line, utf8_col)` of every code lexeme / every `:` lexeme, in `ast`
    coordinates. One f-/t-string literal is ONE lexeme on every interpreter (PEP 701 pieces are folded). The 3.11
    regex tokenizer splits identifiers at XID_Continue characters outside `\\w` (combining marks); those characters
    are fed to it as `_` (same length, so columns hold).
    """
    tok_count, hits, index = _py_token_pass(rel, pkg, src, parsed)
    if _BARE_CR_RE.search(src):  # `ast` numbers lines with universal newlines, `tokenize` does not: index the text `ast` saw
        index = _py_token_pass(rel, pkg, src.replace("\r\n", "\n").replace("\r", "\n"), parsed)[2]
    return tok_count, hits, index


def _py_token_pass(
    rel: str, pkg: str, src: str, parsed: bool,
) -> tuple[int, list[SuppressionHit], tuple[list[tuple[int, int]], list[tuple[int, int]]] | None]:
    possible_skip = not src.isascii()
    tok_count = 0
    hits: list[SuppressionHit] = []
    starts: list[tuple[int, int]] = []
    colons: list[tuple[int, int]] = []
    lines = src.split("\n")
    feed = py_311_ident_feed(src)
    depth = 0
    cur_line, cur_col, cur_bytes, ascii_line = 0, 0, 0, True
    try:
        for tok in tokenize.generate_tokens(io.StringIO(feed).readline):
            ttype = tok.type
            if not possible_skip and ttype == tokenize.NAME and tok.string in _SKIP_NAMES:
                possible_skip = True
            if ttype == tokenize.COMMENT:
                comment_txt = lines[tok.start[0] - 1][tok.start[1] : tok.end[1]]
                for kind, pat in _SUPP_PATTERNS:
                    m = pat.search(comment_txt)
                    if m:
                        detail = m.group(1).strip(" :[]()")
                        hits.append(SuppressionHit(rel, pkg, "python", tok.start[0], kind, detail or kind))
                continue
            if ttype in _LAYOUT:
                continue
            tok_count += 1
            if ttype in _FSTR_CLOSE:
                depth -= 1
                continue
            if ttype in _FSTR_OPEN:
                depth += 1
                if depth > 1:
                    continue
            elif depth:
                continue
            line, col = tok.start
            if line != cur_line:
                cur_line, cur_col, cur_bytes = line, 0, 0
                ascii_line = lines[line - 1].isascii()
            if not ascii_line:
                cur_bytes += len(lines[line - 1][cur_col:col].encode("utf-8"))
                cur_col = col
                col = cur_bytes
            starts.append(tok.start if ascii_line else (line, col))
            if ttype == tokenize.OP and tok.string == ":":
                colons.append((line, col))
    except (tokenize.TokenError, SyntaxError, UnicodeDecodeError):
        if parsed:
            hits.append(SuppressionHit(rel, pkg, "python", 1, "tokenize-error", "whole file"))
        return tok_count, hits, None
    # Only remember the exact text accepted by tokenize, never a cache hit,
    # a failed pass or the original spelling of a transformed input.
    if not possible_skip and (seen := _tokenized.get()) is not None and len(seen) < 128 and len(feed) <= 131072:
        seen.add(feed)
    return tok_count, hits, (starts, colons)


def _python_module_info(files: Mapping[str, str | bytes]) -> dict[str, tuple[str, str]]:
    """Maps each non-test `.py` file to `(package_key, dotted_module_name)`."""
    dirs_with_init: set[str] = set()
    for rel in files:
        if posixpath.basename(rel) == "__init__.py":
            dirs_with_init.add(posixpath.dirname(rel))

    result: dict[str, tuple[str, str]] = {}
    for rel in sorted(files):
        if _is_test_py(rel):
            continue
        d = posixpath.dirname(rel)
        pkg_chain: list[str] = []
        cur = d
        while cur and cur in dirs_with_init:
            pkg_chain.append(posixpath.basename(cur))
            parent = posixpath.dirname(cur)
            if parent == cur:
                break
            cur = parent
        pkg_chain.reverse()
        stem = Path(rel).stem
        if pkg_chain:
            top_pkg = pkg_chain[0]
            mod_parts = pkg_chain if stem == "__init__" else [*pkg_chain, stem]
            result[rel] = (f"python:{top_pkg}", ".".join(mod_parts))
        else:
            top = rel.split("/")[0] if "/" in rel else "root"
            mod_name = rel[:-3].replace("/", ".")
            result[rel] = (f"python:{top}", mod_name)
    return result


def _runtime_blocks(stmt: ast.stmt) -> Iterator[list[ast.stmt]]:
    if isinstance(stmt, ast.If):
        test = stmt.test
        type_checking = (
            isinstance(test, ast.Name) and test.id == "TYPE_CHECKING"
            or isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
        )
        if not type_checking:
            yield stmt.body
        yield stmt.orelse
    elif isinstance(stmt, ast.Try):
        yield stmt.body
        for handler in stmt.handlers:
            yield handler.body
        yield stmt.orelse
        yield stmt.finalbody
    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
        yield stmt.body


def _graph_requests(stmts):
    for stmt in stmts:
        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.ClassDef)):
            yield from _graph_requests(stmt.body)
            yield from _graph_requests(getattr(stmt, "orelse", ()))
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            yield import_request(stmt, None)
        else:
            for block in _runtime_blocks(stmt):
                yield from _graph_requests(block)


def _functions(tree, starts):
    funcs = []
    seen: Counter[str] = Counter()

    def walk_defs(nodes: list[ast.stmt], scope: str = "") -> None:
        for node in nodes:
            if isinstance(node, ast.ClassDef):
                next_scope = f"{scope}::{node.name}" if scope else node.name
                walk_defs(node.body, next_scope)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stmts = tuple(_flatten_py_stmts(node.body, starts))
                body_toks = sum(s.token_count for s in stmts)
                base = f"::{scope}::{node.name}" if scope else f"::{node.name}"
                seen[base] += 1
                fid = f"{base}#{seen[base]}" if seen[base] > 1 else base
                funcs.append(FunctionFact(fid, node.lineno, body_toks, stmts))
            else:
                for block in _runtime_blocks(node):
                    walk_defs(block, scope)

    walk_defs(tree.body)

    return tuple(funcs)


class _UncacheableParse(Exception):
    """A resource limit depends on this invocation's stack, not just the blob."""


def _extract_python(rel, src, production, initializer, guarded_file, layered):
    state, tree, ops, errors = PY_INIT_NA, None, (), ()
    if guarded_file or initializer:
        tree, state, ops, errors = portable_facts(rel, src, initializer, guarded_file)
    limited = any(err.cause == "python-parse-cap" for err in errors)
    count, hits, functions, graph = 0, (), (), ()
    if production:
        if tree is None:
            try:
                tree = ast.parse(src, filename=rel)
            except SyntaxError:
                pass
            except RecursionError:
                if not layered:
                    raise
                limited = True
        count, supps, starts = _count_py_code_tokens_and_suppressions("", "", src, parsed=tree is not None)
        hits = tuple(SuppressionFact(h.line, h.kind, h.lint) for h in supps)
        if tree is not None:
            functions = _functions(tree, starts)
            graph = tuple(_graph_requests(tree.body))
    facts = BlobFacts(count, 0, tree is None, functions, hits, (), graph, ops, errors, state)
    if limited:
        raise _UncacheableParse(facts)
    return facts


def _python_blob(rel, source, production, layers, raw_blobs):
    initializer = layers is not None and posixpath.basename(rel) == "__init__.py"
    guarded_file = layers is not None and guarded(rel, layers.rules)
    raw = raw_blobs.get(rel) if raw_blobs and active_blob_cache() is not None else None
    if isinstance(source, bytes):
        try:
            physical = source if production else source.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            encoding, _ = tokenize.detect_encoding(io.BytesIO(physical).readline)
            src = source.decode(encoding)
        except (SyntaxError, UnicodeError, LookupError):
            return BlobFacts(0, 0, True, (), (), (), (), (), (ErrorFact("python-decode", None),),
                             PY_INIT_UNKNOWN if initializer else PY_INIT_NA)
        if raw is not None:
            raw = source, classify_decode_profile(source, src, mode="python-cookie", codec=encoding)
    else:
        src = source.removeprefix("\ufeff")
    key = None
    if raw is not None:
        profile = f"production={production},init={initializer},guarded={guarded_file}"
        context = BlobKeyContext("python", posixpath.splitext(rel)[1], "python", profile, raw[1])
        key = compute_blob_cache_key(context, raw[0])
    try:
        return get_or_extract_blob_facts(
            key, lambda: _extract_python(rel, src, production, initializer, guarded_file, layers is not None),
            expected_text=src,
        )
    except _UncacheableParse as exc:
        return exc.args[0]


def scan_python(
    files: dict[str, str], *, layer_sink: LayerSink | None = None, manifest_index: ManifestIndex | None = None,
    raw_blobs: RawBlobs | None = None,
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans Python files via stdlib `ast` + `tokenize`."""
    initializers = {}

    def load(rel, resolver):
        if rel in initializers:
            return initializers[rel]
        facts = _python_blob(rel, files[rel], rel in mod_info, resolver, raw_blobs)
        if facts.py_init_state.kind != "na":
            initializers[rel] = facts
        return facts

    layers = _PythonLayers(files, layer_sink, manifest_index, load) if layer_sink is not None else None
    mod_info = _python_module_info(files)
    funcs: list[FuncInfo] = []
    tok_counts: dict[str, int] = {}
    macro_counts: dict[str, int] = {}
    suppressions: list[SuppressionHit] = []

    gb = GraphBuilder("python")
    module_owners: dict[str, str | None] = {}
    for pkg, mod in mod_info.values():
        gb.add_node(pkg, mod)
        if module_owners.setdefault(mod, pkg) != pkg:
            module_owners[mod] = None

    for rel, (pkg, mod) in sorted(mod_info.items()):
        facts = load(rel, layers)
        if layers is not None:
            layers.replay(rel, facts)
        macro_counts[rel] = facts.macro_count
        tok_counts[rel] = facts.token_count
        suppressions.extend(SuppressionHit(rel, pkg, "python", h.line, h.kind, h.lint) for h in facts.suppressions)
        if facts.parse_skipped:
            gb.add_parse_skipped(pkg, rel)
            continue
        for fn in facts.functions:
            stmts = tuple(NormStmt(st.key8, st.token_count, st.norm_tokens) for st in fn.statements)
            funcs.append(FuncInfo(rel + fn.id_suffix, rel, "python", fn.body_tokens, stmts, fn.line))

        known = gb.nodes_of(pkg)
        top_pkg_name = pkg.split(":", 1)[1] if ":" in pkg else pkg
        is_pkg_init = posixpath.basename(rel) == "__init__.py"
        mod_pkg_parts = mod.split(".") if is_pkg_init else mod.split(".")[:-1]

        def record_target(cand: str, line: int) -> bool:
            parts = cand.split(".")
            for k in range(len(parts), 0, -1):
                prefix = ".".join(parts[:k])
                owner = pkg if prefix in known else module_owners.get(prefix)
                if owner is not None:
                    gb.add_edge(pkg, mod, prefix, dst_pkg=owner, at=(rel, line))
                    return True
            return False

        for op in facts.graph_ops:
            line, _, *args = op.args
            if op.tag == "py-import":
                for name in args[0]:
                    if not record_target(name, line) and (name == top_pkg_name or name.startswith(top_pkg_name + ".")):
                        gb.add_unresolved(pkg)
                continue
            name, level, children, aliases = args
            if level:
                up = level - 1
                base = mod_pkg_parts[:len(mod_pkg_parts) - up] if up <= len(mod_pkg_parts) else []
                name = ".".join([*base, name] if name else base)
            resolved = False
            if name:
                resolved = record_target(name, line)
                for child in children:
                    if child != "*" and record_target(f"{name}.{child}", line):
                        resolved = True
            if not resolved and (level or name == top_pkg_name or name.startswith(top_pkg_name + ".")):
                gb.add_unresolved(pkg)

    if layers is not None:
        for rel in sorted(files.keys() - mod_info.keys()):
            if guarded(rel, layers.rules):
                layers.replay(rel, load(rel, layers))
    return funcs, tok_counts, macro_counts, gb.build(), suppressions
