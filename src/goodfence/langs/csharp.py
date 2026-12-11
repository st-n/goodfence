"""C# language frontend: tokenizer, namespace/using SCC graph, and suppressions."""

from __future__ import annotations

import re

from goodfence.langs._cfamily import is_test_path, scan_brace_corpus
from goodfence.langs._cfamily_expr import delim_ends
from goodfence.langs._cfamily_lex import Tok, lex_cfamily
from goodfence.model import FuncInfo, GraphBuilder, PackageGraph, SuppressionHit

CSHARP_EXTS: frozenset[str] = frozenset({".cs"})

_DECL_KW = frozenset({"using", "namespace", "class", "struct", "interface", "enum", "record", "delegate"})
_CTRL_KW = frozenset({"if", "else", "for", "foreach", "while", "do", "switch", "try", "catch", "lock", "using"})
_KEPT_KW = frozenset({
    "if", "else", "for", "foreach", "in", "while", "do", "switch", "case", "default",
    "return", "break", "continue", "try", "catch", "finally", "throw", "yield",
    "await", "async", "var", "new", "null", "true", "false", "is", "as", "ref", "out",
})

_PRAGMA_RE = re.compile(r"#\s*pragma\s+warning\s+disable\b([^\r\n]*)")
_SUPPRESS_NAMES = {"SuppressMessage", "System.Diagnostics.CodeAnalysis.SuppressMessage"}
_LEX_KWARGS = {"csharp_strings": True, "preproc_lines": True}


def attribute_name_start(code: list[Tok], start: int, end: int) -> int:
    if start + 1 < end and code[start].kind == "IDENT" and code[start + 1].raw == ":":
        return start + 2
    return start


def _pkg_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    return f"csharp:{parts[0]}" if len(parts) > 1 else "csharp:root"


def _code_tokens(toks: list[Tok]) -> list[Tok]:
    return [tok for tok in toks if tok.kind not in ("COMMENT", "PREPROC")]


def _qualified_name(toks: list[Tok], i: int) -> tuple[str, int]:
    if i + 1 < len(toks) and toks[i].raw == "global" and toks[i + 1].raw == "::":
        i += 2
    if i >= len(toks) or toks[i].kind != "IDENT":
        return "", i
    parts = [toks[i].raw]
    i += 1
    while i + 1 < len(toks) and toks[i].raw == "." and toks[i + 1].kind == "IDENT":
        parts.append(toks[i + 1].raw)
        i += 2
    return ".".join(parts), i


def _csharp_module_info(
    files: dict[str, str], code_by_file: dict[str, list[Tok]] | None = None
) -> dict[str, tuple[str, str]]:
    modules = {}
    for rel, src in files.items():
        if rel.lower().endswith(".cs") and not is_test_path(rel):
            code = code_by_file[rel] if code_by_file is not None else _code_tokens(lex_cfamily(src, **_LEX_KWARGS))
            namespace = rel[:-3].replace("/", ".")
            for i, tok in enumerate(code):
                if tok.kind == "IDENT" and tok.raw == "namespace":
                    name, end = _qualified_name(code, i + 1)
                    if name and end < len(code) and code[end].raw in ("{", ";"):
                        namespace = name
                        break
            modules[rel] = (_pkg_of(rel), namespace)
    return modules


def scan_csharp(
    files: dict[str, str],
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans C# `.cs` source files."""
    prod_files, toks_by_file, funcs, tok_counts = scan_brace_corpus(
        files,
        lang="csharp",
        lex_kwargs=_LEX_KWARGS,
        extract_kwargs={
            "decl_kw": _DECL_KW,
            "ctrl_kw": _CTRL_KW,
            "kept_kw": _KEPT_KW,
            "allow_c_style_defs": True,
            "member_ops": frozenset({"."}),
        },
        skip_kinds=frozenset({"COMMENT", "PREPROC"}),
    )
    code_by_file = {rel: _code_tokens(toks) for rel, toks in toks_by_file.items()}
    modules = _csharp_module_info(prod_files, code_by_file)
    gb = GraphBuilder("csharp")
    suppressions: list[SuppressionHit] = []

    for pkg, ns in modules.values():
        gb.add_node(pkg, ns)

    for rel, (pkg, ns) in modules.items():
        src = prod_files[rel]
        known_ns = gb.nodes_of(pkg)
        for tok in toks_by_file[rel]:
            if tok.kind == "PREPROC":
                m = _PRAGMA_RE.search(tok.raw)
                if m:
                    suppressions.append(
                        SuppressionHit(rel, pkg, "csharp", tok.line, "#pragma warning disable", m.group(1).strip() or "all")
                    )
        code = code_by_file[rel]
        ends = None
        for i, tok in enumerate(code[:-1]):
            j = i + 1
            if tok.raw == "[":
                if ends is None:
                    ends = delim_ends(code)
                close = ends[i]
                j = first = attribute_name_start(code, j, close)
                while j < close:
                    line = tok.line if j == first else code[j].line
                    name, j = _qualified_name(code, j)
                    if not name:
                        break
                    if code[j].raw == "(":
                        args_end = ends[j]
                        if not j < args_end < close:
                            break
                        if name.removesuffix("Attribute") in _SUPPRESS_NAMES:
                            lint = src[code[j].end : code[args_end].start].strip()[:48]
                            suppressions.append(SuppressionHit(rel, pkg, "csharp", line, "[SuppressMessage]", lint))
                        j = args_end + 1
                    if code[j].raw != ",":
                        break
                    j += 1
            elif tok.raw == "using":
                if code[j].raw == "static":
                    j += 1
                elif j + 1 < len(code) and code[j].kind == "IDENT" and code[j + 1].raw == "=":
                    j += 2
                name, end = _qualified_name(code, j)
                if not name or end >= len(code) or code[end].raw != ";":
                    continue
                parts = name.split(".")
                for k in range(len(parts), 0, -1):
                    cand = ".".join(parts[:k])
                    if cand in known_ns:
                        gb.add_edge(pkg, ns, cand, at=(rel, tok.line))
                        break

    macro_counts = {rel: 0 for rel in prod_files}
    return funcs, tok_counts, macro_counts, gb.build(), suppressions
