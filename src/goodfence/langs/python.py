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
from collections.abc import Iterator, Mapping
from hashlib import blake2s
from pathlib import Path

from goodfence.langs._manifests import guarded
from goodfence.langs._python_layers import _FSTR_CLOSE, _FSTR_OPEN, _PythonLayers, _decode_python
from goodfence.model import FuncInfo, GraphBuilder, LayerSink, ManifestIndex, NormStmt, PackageGraph, SuppressionHit

PYTHON_EXTS: frozenset[str] = frozenset({".py"})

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
    """Recursively emits normalized tokens for one AST expression/statement node."""
    if isinstance(node, ast.Name):
        out.append("I")
        return
    if isinstance(node, ast.Attribute):
        _emit_ast_tokens(node.value, out, members)
        members.append(node.attr)
        out.append("." + node.attr)
        return
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            out.append("true" if node.value else "false")
        elif node.value is None:
            out.append("none")
        elif isinstance(node.value, (int, float, complex)):
            out.append("0")
        else:
            out.append("S")
        return
    if isinstance(node, ast.Call):
        _emit_ast_tokens(node.func, out, members)
        out.append("(")
        for arg in node.args:
            _emit_ast_tokens(arg, out, members)
            out.append(",")
        for kw in node.keywords:
            if kw.arg:
                members.append(kw.arg)
                out.append(kw.arg + "=")
            _emit_ast_tokens(kw.value, out, members)
            out.append(",")
        out.append(")")
        return
    if isinstance(node, ast.BinOp):
        _emit_ast_tokens(node.left, out, members)
        out.append(type(node.op).__name__)
        _emit_ast_tokens(node.right, out, members)
        return
    if isinstance(node, ast.UnaryOp):
        out.append(type(node.op).__name__)
        _emit_ast_tokens(node.operand, out, members)
        return
    if isinstance(node, ast.BoolOp):
        op_name = type(node.op).__name__
        for idx, val in enumerate(node.values):
            if idx:
                out.append(op_name)
            _emit_ast_tokens(val, out, members)
        return
    if isinstance(node, ast.Compare):
        _emit_ast_tokens(node.left, out, members)
        for op, comp in zip(node.ops, node.comparators):
            out.append(type(op).__name__)
            _emit_ast_tokens(comp, out, members)
        return
    if isinstance(node, ast.Subscript):
        _emit_ast_tokens(node.value, out, members)
        out.append("[")
        _emit_ast_tokens(node.slice, out, members)
        out.append("]")
        return
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out.append(type(node).__name__)
        for elt in node.elts:
            _emit_ast_tokens(elt, out, members)
            out.append(",")
        return
    if isinstance(node, ast.Dict):
        out.append("Dict")
        for k, v in zip(node.keys, node.values):
            if k is not None:
                _emit_ast_tokens(k, out, members)
            out.append(":")
            _emit_ast_tokens(v, out, members)
        return
    if isinstance(node, ast.IfExp):
        out.append("ifexp")
        _emit_ast_tokens(node.test, out, members)
        _emit_ast_tokens(node.body, out, members)
        _emit_ast_tokens(node.orelse, out, members)
        return

    out.append(type(node).__name__)
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.Load, ast.Store, ast.Del)):
            continue
        _emit_ast_tokens(child, out, members)


def _flatten_py_stmts(body: list[ast.stmt], index: tuple[list[tuple[int, int]], list[tuple[int, int]]] | None = None) -> list[NormStmt]:
    """Extracts normalized statement fingerprints recursively from a Python function body.

    `token_count` is the number of code lexemes in the statement's own extent (header only for
    compound statements): the same unit every brace-language frontend reports.
    """
    out: list[NormStmt] = []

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
        out.append(NormStmt(key=key, token_count=len(toks) if weight is None else weight, norm_tokens=tuple(toks)))

    visit_block(body)
    return out


_PY311_SPLIT_IDENT = None if sys.version_info >= (3, 12) else re.compile(r"[^\x00-\x7f\w]")
_BARE_CR_RE = re.compile(r"\r(?!\n)")
_LAYOUT = (tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER)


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
    tok_count = 0
    hits: list[SuppressionHit] = []
    starts: list[tuple[int, int]] = []
    colons: list[tuple[int, int]] = []
    lines = src.split("\n")
    feed = src
    if _PY311_SPLIT_IDENT is not None and not src.isascii():
        feed = _PY311_SPLIT_IDENT.sub(lambda m: "_" if ("a" + m.group()).isidentifier() else m.group(), src)
    depth = 0
    cur_line, cur_col, cur_bytes, ascii_line = 0, 0, 0, True
    try:
        for tok in tokenize.generate_tokens(io.StringIO(feed).readline):
            ttype = tok.type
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
            starts.append((line, col))
            if ttype == tokenize.OP and tok.string == ":":
                colons.append((line, col))
    except (tokenize.TokenError, SyntaxError):
        if parsed:
            hits.append(SuppressionHit(rel, pkg, "python", 1, "tokenize-error", "whole file"))
        return tok_count, hits, None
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


def scan_python(
    files: dict[str, str], *, layer_sink: LayerSink | None = None, manifest_index: ManifestIndex | None = None,
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans Python files via stdlib `ast` + `tokenize`."""
    layers = _PythonLayers(files, layer_sink, manifest_index) if layer_sink is not None else None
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
        src = files[rel]
        macro_counts[rel] = 0
        if isinstance(src, bytes):
            try:
                encoding, _ = tokenize.detect_encoding(io.BytesIO(src).readline)
                src = src.decode(encoding)
            except (SyntaxError, UnicodeError, LookupError):
                if layers is not None:
                    layers.decode_error(rel)
                gb.add_parse_skipped(pkg, rel)
                tok_counts[rel] = 0
                continue
        else:
            src = src.removeprefix("\ufeff")
        try:
            tree = layers.scan(rel, src) if layers is not None else None
            if tree is None:
                tree = ast.parse(src, filename=rel)
        except SyntaxError:
            gb.add_parse_skipped(pkg, rel)
            tree = None
        except RecursionError:
            if layers is None:
                raise
            gb.add_parse_skipped(pkg, rel)
            tree = None  # The guarded parse reports its own limit.
        tc, supps, starts = _count_py_code_tokens_and_suppressions(rel, pkg, src, parsed=tree is not None)
        tok_counts[rel] = tc
        suppressions.extend(supps)
        if tree is None:
            continue

        seen: Counter[str] = Counter()

        def walk_defs(nodes: list[ast.stmt], scope: str = "") -> None:
            for node in nodes:
                if isinstance(node, ast.ClassDef):
                    next_scope = f"{scope}::{node.name}" if scope else node.name
                    walk_defs(node.body, next_scope)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    stmts = tuple(_flatten_py_stmts(node.body, starts))
                    body_toks = sum(s.token_count for s in stmts)
                    base = f"{rel}::{scope}::{node.name}" if scope else f"{rel}::{node.name}"
                    seen[base] += 1
                    fid = f"{base}#{seen[base]}" if seen[base] > 1 else base
                    funcs.append(FuncInfo(fid, rel, "python", body_toks, stmts, node.lineno))
                else:
                    for block in _runtime_blocks(node):
                        walk_defs(block, scope)

        walk_defs(tree.body)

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

        def walk_module_imports(stmts: list[ast.stmt]) -> None:
            for stmt in stmts:
                if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.ClassDef)):
                    walk_module_imports(stmt.body)
                    if hasattr(stmt, "orelse") and isinstance(stmt.orelse, list):
                        walk_module_imports(stmt.orelse)
                elif isinstance(stmt, ast.Import):
                    for alias in stmt.names:
                        if not record_target(alias.name, stmt.lineno):
                            if alias.name == top_pkg_name or alias.name.startswith(top_pkg_name + "."):
                                gb.add_unresolved(pkg)
                elif isinstance(stmt, ast.ImportFrom):
                    if stmt.level > 0:
                        up = stmt.level - 1
                        base = mod_pkg_parts[: len(mod_pkg_parts) - up] if up <= len(mod_pkg_parts) else []
                        if stmt.module:
                            base = [*base, *stmt.module.split(".")]
                        resolved_any = False
                        if base:
                            base_mod = ".".join(base)
                            if record_target(base_mod, stmt.lineno):
                                resolved_any = True
                            for alias in stmt.names:
                                if alias.name != "*" and record_target(f"{base_mod}.{alias.name}", stmt.lineno):
                                    resolved_any = True
                        if not resolved_any:
                            gb.add_unresolved(pkg)
                    elif stmt.module:
                        resolved_any = record_target(stmt.module, stmt.lineno)
                        for alias in stmt.names:
                            if alias.name != "*" and record_target(f"{stmt.module}.{alias.name}", stmt.lineno):
                                resolved_any = True
                        if not resolved_any and (
                            stmt.module == top_pkg_name or stmt.module.startswith(top_pkg_name + ".")
                        ):
                            gb.add_unresolved(pkg)
                else:
                    for block in _runtime_blocks(stmt):
                        walk_module_imports(block)

        walk_module_imports(tree.body)

    if layers is not None:
        for rel in sorted(files.keys() - mod_info.keys()):
            if not guarded(rel, layers.rules):
                continue
            try:
                layers.scan(rel, _decode_python(files[rel]))
            except (SyntaxError, UnicodeError, LookupError):
                layers.decode_error(rel)
    return funcs, tok_counts, macro_counts, gb.build(), suppressions
