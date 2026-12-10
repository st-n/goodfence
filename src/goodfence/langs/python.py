"""Python language frontend: stdlib ast + tokenize clones, package SCCs, and suppressions."""

from __future__ import annotations

import ast
import io
import posixpath
import re
import tokenize
from collections import Counter
from hashlib import blake2s
from pathlib import Path

from goodfence.model import FuncInfo, GraphBuilder, NormStmt, PackageGraph, SuppressionHit

PYTHON_EXTS: frozenset[str] = frozenset({".py"})

_SUPP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("# noqa", re.compile(r"#\s*noqa\b([^\r\n]*)", re.IGNORECASE)),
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


def _collect_local_names(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Collects parameter and local variable names inside `fn_node` for alpha-renaming."""
    locals_set: set[str] = set()
    args = fn_node.args
    for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
        locals_set.add(arg.arg)
    if args.vararg:
        locals_set.add(args.vararg.arg)
    if args.kwarg:
        locals_set.add(args.kwarg.arg)
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            locals_set.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            locals_set.add(node.name)
    return locals_set


def _emit_ast_tokens(node: ast.AST, locals_set: set[str], out: list[str], members: list[str]) -> None:
    """Recursively emits normalized tokens for one AST expression/statement node."""
    if isinstance(node, ast.Name):
        out.append("I" if node.id in locals_set else "I")
        return
    if isinstance(node, ast.Attribute):
        _emit_ast_tokens(node.value, locals_set, out, members)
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
        _emit_ast_tokens(node.func, locals_set, out, members)
        out.append("(")
        for arg in node.args:
            _emit_ast_tokens(arg, locals_set, out, members)
            out.append(",")
        for kw in node.keywords:
            if kw.arg:
                members.append(kw.arg)
                out.append(kw.arg + "=")
            _emit_ast_tokens(kw.value, locals_set, out, members)
            out.append(",")
        out.append(")")
        return
    if isinstance(node, ast.BinOp):
        _emit_ast_tokens(node.left, locals_set, out, members)
        out.append(type(node.op).__name__)
        _emit_ast_tokens(node.right, locals_set, out, members)
        return
    if isinstance(node, ast.UnaryOp):
        out.append(type(node.op).__name__)
        _emit_ast_tokens(node.operand, locals_set, out, members)
        return
    if isinstance(node, ast.BoolOp):
        op_name = type(node.op).__name__
        for idx, val in enumerate(node.values):
            if idx:
                out.append(op_name)
            _emit_ast_tokens(val, locals_set, out, members)
        return
    if isinstance(node, ast.Compare):
        _emit_ast_tokens(node.left, locals_set, out, members)
        for op, comp in zip(node.ops, node.comparators):
            out.append(type(op).__name__)
            _emit_ast_tokens(comp, locals_set, out, members)
        return
    if isinstance(node, ast.Subscript):
        _emit_ast_tokens(node.value, locals_set, out, members)
        out.append("[")
        _emit_ast_tokens(node.slice, locals_set, out, members)
        out.append("]")
        return
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out.append(type(node).__name__)
        for elt in node.elts:
            _emit_ast_tokens(elt, locals_set, out, members)
            out.append(",")
        return
    if isinstance(node, ast.Dict):
        out.append("Dict")
        for k, v in zip(node.keys, node.values):
            if k is not None:
                _emit_ast_tokens(k, locals_set, out, members)
            out.append(":")
            _emit_ast_tokens(v, locals_set, out, members)
        return
    if isinstance(node, ast.IfExp):
        out.append("ifexp")
        _emit_ast_tokens(node.test, locals_set, out, members)
        _emit_ast_tokens(node.body, locals_set, out, members)
        _emit_ast_tokens(node.orelse, locals_set, out, members)
        return

    out.append(type(node).__name__)
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.Load, ast.Store, ast.Del)):
            continue
        _emit_ast_tokens(child, locals_set, out, members)


def _flatten_py_stmts(body: list[ast.stmt], locals_set: set[str]) -> list[NormStmt]:
    """Extracts normalized statement fingerprints recursively from a Python function body."""
    out: list[NormStmt] = []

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
                _emit_ast_tokens(stmt.test, locals_set, toks, members)
                _append_if_big(toks, members)
                visit_block(stmt.body)
                if stmt.orelse:
                    visit_block(stmt.orelse)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                toks.append("for")
                _emit_ast_tokens(stmt.target, locals_set, toks, members)
                toks.append("in")
                _emit_ast_tokens(stmt.iter, locals_set, toks, members)
                _append_if_big(toks, members)
                visit_block(stmt.body)
            elif isinstance(stmt, ast.While):
                toks.append("while")
                _emit_ast_tokens(stmt.test, locals_set, toks, members)
                _append_if_big(toks, members)
                visit_block(stmt.body)
            elif isinstance(stmt, ast.With):
                toks.append("with")
                for item in stmt.items:
                    _emit_ast_tokens(item.context_expr, locals_set, toks, members)
                _append_if_big(toks, members)
                visit_block(stmt.body)
            elif isinstance(stmt, ast.Try):
                visit_block(stmt.body)
                for h in stmt.handlers:
                    visit_block(h.body)
                visit_block(stmt.orelse)
                visit_block(stmt.finalbody)
            else:
                _emit_ast_tokens(stmt, locals_set, toks, members)
                _append_if_big(toks, members)

    def _append_if_big(toks: list[str], members: list[str]) -> None:
        if len(toks) < 5:
            return
        shape = ["I" if t.startswith(".") else t for t in toks]
        key = blake2s((" ".join(shape) + "|" + ",".join(members)).encode("utf-8"), digest_size=8).digest()
        out.append(NormStmt(key=key, token_count=len(toks), norm_tokens=tuple(toks)))

    visit_block(body)
    return out


def _count_py_code_tokens_and_suppressions(
    rel: str, pkg: str, src: str
) -> tuple[int, list[SuppressionHit]]:
    """Counts non-comment/non-whitespace Python tokens and `# noqa`/`# type: ignore`/`# pylint: disable`."""
    tok_count = 0
    hits: list[SuppressionHit] = []
    try:
        gen = tokenize.generate_tokens(io.StringIO(src).readline)
        for tok in gen:
            if tok.type == tokenize.COMMENT:
                comment_txt = tok.string
                for kind, pat in _SUPP_PATTERNS:
                    m = pat.search(comment_txt)
                    if m:
                        detail = m.group(1).strip(" :[]()")
                        hits.append(SuppressionHit(rel, pkg, "python", tok.start[0], kind, detail or kind))
            elif tok.type not in (
                tokenize.NL,
                tokenize.NEWLINE,
                tokenize.INDENT,
                tokenize.DEDENT,
                tokenize.ENCODING,
                tokenize.ENDMARKER,
            ):
                tok_count += 1
    except (tokenize.TokenError, IndentationError):
        pass
    return tok_count, hits


def _python_module_info(files: dict[str, str]) -> dict[str, tuple[str, str]]:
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


def scan_python(
    files: dict[str, str],
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans Python files via stdlib `ast` + `tokenize`."""
    mod_info = _python_module_info(files)
    funcs: list[FuncInfo] = []
    tok_counts: dict[str, int] = {}
    macro_counts: dict[str, int] = {}
    suppressions: list[SuppressionHit] = []

    gb = GraphBuilder("python")
    for _rel, (pkg, mod) in mod_info.items():
        gb.add_node(pkg, mod)

    for rel, (pkg, mod) in sorted(mod_info.items()):
        src = files[rel]
        tc, supps = _count_py_code_tokens_and_suppressions(rel, pkg, src)
        tok_counts[rel] = tc
        macro_counts[rel] = 0
        suppressions.extend(supps)
        try:
            tree = ast.parse(src, filename=rel)
        except SyntaxError:
            continue

        seen: Counter[str] = Counter()

        def walk_defs(nodes: list[ast.stmt], scope: str = "") -> None:
            for node in nodes:
                if isinstance(node, ast.ClassDef):
                    next_scope = f"{scope}::{node.name}" if scope else node.name
                    walk_defs(node.body, next_scope)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    locals_set = _collect_local_names(node)
                    stmts = tuple(_flatten_py_stmts(node.body, locals_set))
                    body_toks = sum(s.token_count for s in stmts)
                    base = f"{rel}::{scope}::{node.name}" if scope else f"{rel}::{node.name}"
                    seen[base] += 1
                    fid = f"{base}#{seen[base]}" if seen[base] > 1 else base
                    funcs.append(FuncInfo(fid, rel, "python", body_toks, stmts))

        walk_defs(tree.body)

        known = gb.nodes_of(pkg)
        top_pkg_name = pkg.split(":", 1)[1] if ":" in pkg else pkg
        is_pkg_init = posixpath.basename(rel) == "__init__.py"
        mod_pkg_parts = mod.split(".") if is_pkg_init else mod.split(".")[:-1]

        def record_target(cand: str) -> bool:
            parts = cand.split(".")
            for k in range(len(parts), 0, -1):
                prefix = ".".join(parts[:k])
                if prefix in known:
                    gb.add_edge(pkg, mod, prefix)
                    return True
            return False

        def is_type_checking_guard(test: ast.expr) -> bool:
            if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
                return True
            if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
                return True
            return False

        def walk_module_imports(stmts: list[ast.stmt]) -> None:
            for stmt in stmts:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                if isinstance(stmt, ast.If):
                    if is_type_checking_guard(stmt.test):
                        walk_module_imports(stmt.orelse)
                        continue
                    walk_module_imports(stmt.body)
                    walk_module_imports(stmt.orelse)
                elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.ClassDef)):
                    walk_module_imports(stmt.body)
                    if hasattr(stmt, "orelse") and isinstance(stmt.orelse, list):
                        walk_module_imports(stmt.orelse)
                elif isinstance(stmt, ast.Try):
                    walk_module_imports(stmt.body)
                    for h in stmt.handlers:
                        walk_module_imports(h.body)
                    walk_module_imports(stmt.orelse)
                    walk_module_imports(stmt.finalbody)
                elif isinstance(stmt, ast.Import):
                    for alias in stmt.names:
                        if not record_target(alias.name):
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
                            if record_target(base_mod):
                                resolved_any = True
                            for alias in stmt.names:
                                if alias.name != "*" and record_target(f"{base_mod}.{alias.name}"):
                                    resolved_any = True
                        if not resolved_any:
                            gb.add_unresolved(pkg)
                    elif stmt.module:
                        resolved_any = record_target(stmt.module)
                        for alias in stmt.names:
                            if alias.name != "*" and record_target(f"{stmt.module}.{alias.name}"):
                                resolved_any = True
                        if not resolved_any and (
                            stmt.module == top_pkg_name or stmt.module.startswith(top_pkg_name + ".")
                        ):
                            gb.add_unresolved(pkg)

        walk_module_imports(tree.body)

    return funcs, tok_counts, macro_counts, gb.build(), suppressions
