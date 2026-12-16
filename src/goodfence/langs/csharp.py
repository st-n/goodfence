"""C# language frontend: tokenizer, namespace/using SCC graph, and suppressions."""

from __future__ import annotations

import re
from functools import partial

from goodfence.blob_facts import RawBlobs
from goodfence.langs._cfamily import BraceReplay, brace_facts, brace_tokens, get_brace_blob, is_test_path
from goodfence.langs._cfamily_expr import delim_ends
from goodfence.langs._cfamily_lex import Tok, lex_cfamily
from goodfence.langs._cfamily_literals import csharp_identifier
from goodfence.model import BlobFacts, BlobOpFact, FuncInfo, GraphBuilder, PackageGraph, SuppressionFact, SuppressionHit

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
    if i + 1 < len(toks) and csharp_identifier(toks[i].raw) == "global" and toks[i + 1].raw == "::":
        i += 2
    if i >= len(toks) or toks[i].kind != "IDENT":
        return "", i
    parts = [csharp_identifier(toks[i].raw)]
    i += 1
    while i + 1 < len(toks) and toks[i].raw == "." and toks[i + 1].kind == "IDENT":
        parts.append(csharp_identifier(toks[i + 1].raw))
        i += 2
    return ".".join(parts), i


def _namespace(code: list[Tok]) -> str:
    for i, tok in enumerate(code):
        if tok.kind == "IDENT" and tok.raw == "namespace":
            name, end = _qualified_name(code, i + 1)
            if name and end < len(code) and code[end].raw in ("{", ";"):
                return name
    return ""


def _module(rel: str, namespace: str) -> tuple[str, str]:
    return _pkg_of(rel), namespace or rel[:-3].replace("/", ".")


def _csharp_module_info(
    files: dict[str, str], code_by_file: dict[str, list[Tok]] | None = None
) -> dict[str, tuple[str, str]]:
    modules = {}
    for rel, src in files.items():
        if rel.lower().endswith(".cs") and not is_test_path(rel):
            code = code_by_file[rel] if code_by_file is not None else _code_tokens(lex_cfamily(src, **_LEX_KWARGS))
            modules[rel] = _module(rel, _namespace(code))
    return modules


def _csharp_facts(src: str) -> BlobFacts:
    toks, structural = brace_tokens(src, _LEX_KWARGS, frozenset({"COMMENT", "PREPROC"}))
    # Namespace and using lookup historically see all branches, even those omitted from function bodies.
    code = _code_tokens(toks)
    namespace = _namespace(code)
    hits = []
    directives = []
    for tok in toks:
        if tok.kind == "PREPROC" and (m := _PRAGMA_RE.search(tok.raw)):
            hits.append(SuppressionFact(tok.line, "#pragma warning disable", m.group(1).strip() or "all"))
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
                        hits.append(SuppressionFact(line, "[SuppressMessage]", lint))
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
            directives.append(BlobOpFact("cs-using", (name, tok.line)))
    return brace_facts(
        "csharp", structural, suppressions=tuple(hits), graph_ops=tuple(directives),
        declarations=(BlobOpFact("cs-namespace", (namespace,)),) if namespace else (),
        extract_kwargs={
            "decl_kw": _DECL_KW,
            "ctrl_kw": _CTRL_KW,
            "kept_kw": _KEPT_KW,
            "allow_c_style_defs": True,
            "member_ops": frozenset({"."}),
        },
    )


def scan_csharp(
    files: dict[str, str],
    *, raw_blobs: RawBlobs | None = None,
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans C# `.cs` source files."""
    gb = GraphBuilder("csharp")
    replay = BraceReplay()
    modules = {}
    for rel, src in sorted(files.items()):
        if is_test_path(rel):
            continue
        facts = get_brace_blob(rel, src, raw_blobs, "csharp", "csharp", partial(_csharp_facts, src))
        name = facts.declarations[0].args[0] if facts.declarations else ""
        pkg, ns = _module(rel, name)
        if rel.lower().endswith(".cs"):
            gb.add_node(pkg, ns)
            modules[rel] = pkg, ns, facts.graph_ops
        replay.add(rel, "csharp", pkg if rel in modules else None, facts)

    for rel, (pkg, ns, directives) in modules.items():
        known_ns = gb.nodes_of(pkg)
        for op in directives:
            name, line = op.args
            parts = name.split(".")
            for k in range(len(parts), 0, -1):
                cand = ".".join(parts[:k])
                if cand in known_ns:
                    gb.add_edge(pkg, ns, cand, at=(rel, line))
                    break
    return replay.result(gb.build())
