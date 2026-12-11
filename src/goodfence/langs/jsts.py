"""JavaScript / TypeScript / JSX / TSX language frontend."""

from __future__ import annotations

import posixpath
import re

from goodfence.langs._cfamily import Tok, match_delim, scan_brace_corpus
from goodfence.model import FuncInfo, GraphBuilder, PackageGraph, SuppressionHit

JSTS_EXTS: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
JSX_EXTS: frozenset[str] = frozenset({".jsx", ".tsx", ".js", ".mjs", ".cjs"})
_NODE_NEXT_EXTS = {".js": (".ts", ".tsx"), ".mjs": (".mts",), ".cjs": (".cts",)}

_DECL_KW = frozenset({"import", "export", "type", "interface", "enum", "class", "namespace", "declare"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "do", "switch", "try", "catch", "const", "let", "var"})
_KEPT_KW = frozenset({
    "if", "else", "for", "of", "in", "while", "do", "switch", "case", "default",
    "return", "break", "continue", "try", "catch", "finally", "throw", "yield",
    "await", "async", "const", "let", "var", "new", "null", "undefined", "true", "false",
    "typeof", "instanceof", "void",
})

_SUPP_RE = re.compile(r"(eslint-disable(?:-next-line|-line)?|@ts-ignore|@ts-expect-error|@ts-nocheck)([^\r\n*]*)")


def _unquote_js_str(raw: str) -> str | None:
    if len(raw) >= 2 and raw[0] in ('"', "'") and raw[-1] == raw[0]:
        return raw[1:-1]
    return None


def _all_brace_specifiers_type_only(inner: list[Tok]) -> bool:
    """Returns True if `{ ... }` import/export specifiers are non-empty and every item starts with `type <ident>`."""
    items: list[list[Tok]] = []
    cur: list[Tok] = []
    for tok in inner:
        if tok.raw == ",":
            if cur:
                items.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        items.append(cur)
    if not items:
        return False
    return all(len(it) >= 2 and it[0].kind == "IDENT" and it[0].raw == "type" for it in items)


def _extract_jsts_import_specs(code_toks: list[Tok]) -> list[tuple[str, int]]:
    """Token-based, statement-aware JS/TS import/re-export/require extractor.

    Strings and comments are already tokenized by `lex_cfamily`, preventing `"api/*"` from
    swallowing imports and preventing semicolon-free `export type ...\\nimport ...` bleed-through.
    """
    specs: list[tuple[str, int]] = []
    n = len(code_toks)
    i = 0

    while i < n:
        tok = code_toks[i]
        prev_raw = code_toks[i - 1].raw if i > 0 else ""

        if tok.kind == "IDENT" and tok.raw == "import" and prev_raw not in (".", "?."):
            if i + 1 >= n:
                break
            nxt = code_toks[i + 1]
            # Side-effect import: `import "./side"`
            if nxt.kind == "STR":
                spec = _unquote_js_str(nxt.raw)
                if spec:
                    specs.append((spec, tok.line))
                i += 2
                continue

            j = i + 1
            # `import type ... from "..."` (but NOT `import type from "..."` or `import type, { x } from "..."`)
            if (
                code_toks[j].kind == "IDENT"
                and code_toks[j].raw == "type"
                and j + 1 < n
                and code_toks[j + 1].raw not in ("from", ",")
            ):
                # Advance past this type-only import statement up to `from <STR>`
                k = j + 1
                while k < n and code_toks[k].raw not in (";",):
                    if code_toks[k].raw == "{":
                        k = match_delim(code_toks, k) + 1
                        continue
                    if code_toks[k].kind == "IDENT" and code_toks[k].raw == "from" and k + 1 < n and code_toks[k + 1].kind == "STR":
                        k += 2
                        break
                    k += 1
                i = k
                continue

            has_default_or_ns = False
            brace_inner: list[Tok] | None = None
            k = j
            matched_from: int = -1
            while k < n:
                kr = code_toks[k].raw
                if kr == "{":
                    close_b = match_delim(code_toks, k)
                    brace_inner = code_toks[k + 1 : close_b]
                    k = close_b + 1
                    continue
                if code_toks[k].kind == "IDENT" and kr == "from" and k + 1 < n and code_toks[k + 1].kind == "STR":
                    matched_from = k
                    break
                if kr in (";", "=", "}", ")"):
                    break
                if kr in ("*",) or (code_toks[k].kind == "IDENT" and kr not in ("as",)):
                    has_default_or_ns = True
                k += 1

            if matched_from != -1:
                is_type_only = (not has_default_or_ns) and (brace_inner is not None) and _all_brace_specifiers_type_only(brace_inner)
                if not is_type_only:
                    spec = _unquote_js_str(code_toks[matched_from + 1].raw)
                    if spec:
                        specs.append((spec, tok.line))
                i = matched_from + 2
                continue

        elif tok.kind == "IDENT" and tok.raw == "export" and prev_raw not in (".", "?."):
            j = i + 1
            if j < n:
                is_type_kw = code_toks[j].kind == "IDENT" and code_toks[j].raw == "type"
                k = j + 1 if is_type_kw else j
                if k < n and code_toks[k].raw == "*":
                    # `export [type] * [as ns] from "spec"`
                    m = k + 1
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "as":
                        m += 2
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "from" and code_toks[m + 1].kind == "STR":
                        if not is_type_kw:
                            spec = _unquote_js_str(code_toks[m + 1].raw)
                            if spec:
                                specs.append((spec, tok.line))
                        i = m + 2
                        continue
                elif k < n and code_toks[k].raw == "{":
                    # `export [type] { ... } from "spec"`
                    close_b = match_delim(code_toks, k)
                    m = close_b + 1
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "from" and code_toks[m + 1].kind == "STR":
                        inner = code_toks[k + 1 : close_b]
                        if not is_type_kw and not _all_brace_specifiers_type_only(inner):
                            spec = _unquote_js_str(code_toks[m + 1].raw)
                            if spec:
                                specs.append((spec, tok.line))
                        i = m + 2
                        continue

        elif tok.kind == "IDENT" and tok.raw == "require" and prev_raw not in (".", "?."):
            if i + 3 < n and code_toks[i + 1].raw == "(" and code_toks[i + 2].kind == "STR" and code_toks[i + 3].raw == ")":
                spec = _unquote_js_str(code_toks[i + 2].raw)
                if spec:
                    specs.append((spec, tok.line))
                i += 4
                continue

        i += 1

    return specs


def _pkg_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    return f"jsts:{parts[0]}" if len(parts) > 1 else "jsts:root"


def _resolve_rel_import(rel: str, spec: str, known: set[str]) -> str | None:
    base_dir = posixpath.dirname(rel)
    joined = posixpath.normpath(posixpath.join(base_dir, spec)) if base_dir else posixpath.normpath(spec)
    if joined in known:
        return joined
    stem, suffix = posixpath.splitext(joined)
    for ext in _NODE_NEXT_EXTS.get(suffix, ()):
        if (cand := stem + ext) in known:
            return cand
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"):
        if joined + ext in known:
            return joined + ext
    for idx_name in ("index.ts", "index.tsx", "index.js", "index.jsx"):
        cand = posixpath.join(joined, idx_name)
        if cand in known:
            return cand
    return None


def scan_jsts(
    files: dict[str, str],
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans JS/TS/JSX/TSX source files."""
    prod_files, toks_by_file, funcs, tok_counts = scan_brace_corpus(
        files,
        lang="jsts",
        lex_kwargs={"template_strings": True, "single_quote_string": True, "js_regex_literals": True},
        jsx_exts=JSX_EXTS,
        extract_kwargs={
            "decl_kw": _DECL_KW,
            "ctrl_kw": _CTRL_KW,
            "kept_kw": _KEPT_KW,
            "fn_kw": frozenset({"function"}),
            "allow_arrow": True,
            "allow_c_style_defs": True,
            "split_on_newline": True,
            "member_ops": frozenset({".", "?."}),
        },
    )
    known = set(prod_files)
    suppressions: list[SuppressionHit] = []
    gb = GraphBuilder("jsts")

    for rel, _src in prod_files.items():
        pkg = _pkg_of(rel)
        gb.add_node(pkg, rel)
        toks = toks_by_file[rel]
        code_toks: list[Tok] = []
        for tok in toks:
            if tok.kind == "COMMENT":
                for m in _SUPP_RE.finditer(tok.raw):
                    line = tok.line + tok.raw.count("\n", 0, m.start())
                    suppressions.append(SuppressionHit(rel, pkg, "jsts", line, m.group(1), m.group(2).strip() or m.group(1)))
            else:
                code_toks.append(tok)

        for spec, line in _extract_jsts_import_specs(code_toks):
            if spec.startswith("."):
                tgt = _resolve_rel_import(rel, spec, known)
                if tgt is not None:
                    gb.add_edge(pkg, rel, tgt, dst_pkg=_pkg_of(tgt), at=(rel, line))
                else:
                    gb.add_unresolved(pkg)
            elif spec.startswith("@/"):
                gb.add_unresolved(pkg)

    macro_counts = {rel: 0 for rel in prod_files}
    return funcs, tok_counts, macro_counts, gb.build(), suppressions
