"""C# language frontend: tokenizer, namespace/using SCC graph, and suppressions."""

from __future__ import annotations

import re

from goodfence.langs._cfamily import scan_brace_corpus
from goodfence.model import FuncInfo, GraphBuilder, PackageGraph, SuppressionHit

CSHARP_EXTS: frozenset[str] = frozenset({".cs"})

_DECL_KW = frozenset({"using", "namespace", "class", "struct", "interface", "enum", "record", "delegate"})
_CTRL_KW = frozenset({"if", "else", "for", "foreach", "while", "do", "switch", "try", "catch", "lock", "using"})
_KEPT_KW = frozenset({
    "if", "else", "for", "foreach", "in", "while", "do", "switch", "case", "default",
    "return", "break", "continue", "try", "catch", "finally", "throw", "yield",
    "await", "async", "var", "new", "null", "true", "false", "is", "as", "ref", "out",
})

_NS_RE = re.compile(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_.]*)")
_USING_RE = re.compile(r"^\s*(?:global\s+)?using\s+(?:static\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s*=\s*)?([A-Za-z_][A-Za-z0-9_.]*)\s*;", re.MULTILINE)
_PRAGMA_RE = re.compile(r"#\s*pragma\s+warning\s+disable\b([^\r\n]*)")
_SUPPRESS_ATTR_RE = re.compile(r"\[\s*(?:global::)?(?:System\.Diagnostics\.CodeAnalysis\.)?SuppressMessage\s*\(([^)]*)\)")


def _pkg_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    return f"csharp:{parts[0]}" if len(parts) > 1 else "csharp:root"


def scan_csharp(
    files: dict[str, str],
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans C# `.cs` source files."""
    prod_files, toks_by_file, funcs, tok_counts = scan_brace_corpus(
        files,
        lang="csharp",
        lex_kwargs={"csharp_strings": True, "preproc_lines": True},
        extract_kwargs={
            "decl_kw": _DECL_KW,
            "ctrl_kw": _CTRL_KW,
            "kept_kw": _KEPT_KW,
            "allow_c_style_defs": True,
            "member_ops": frozenset({"."}),
        },
        skip_kinds=frozenset({"COMMENT", "PREPROC"}),
    )
    file_ns: dict[str, str] = {}
    gb = GraphBuilder("csharp")
    suppressions: list[SuppressionHit] = []

    for rel, src in prod_files.items():
        pkg = _pkg_of(rel)
        m_ns = _NS_RE.search(src)
        ns = m_ns.group(1) if m_ns else rel[:-3].replace("/", ".")
        file_ns[rel] = ns
        gb.add_node(pkg, ns)

    for rel, src in prod_files.items():
        pkg = _pkg_of(rel)
        ns = file_ns[rel]
        known_ns = gb.nodes_of(pkg)
        for tok in toks_by_file[rel]:
            if tok.kind == "PREPROC":
                m = _PRAGMA_RE.search(tok.raw)
                if m:
                    suppressions.append(
                        SuppressionHit(rel, pkg, "csharp", tok.line, "#pragma warning disable", m.group(1).strip() or "all")
                    )
        for m in _SUPPRESS_ATTR_RE.finditer(src):
            line_no = src.count("\n", 0, m.start()) + 1
            suppressions.append(SuppressionHit(rel, pkg, "csharp", line_no, "[SuppressMessage]", m.group(1).strip()[:48]))
        for m in _USING_RE.finditer(src):
            parts = m.group(1).split(".")
            for k in range(len(parts), 0, -1):
                cand = ".".join(parts[:k])
                if cand in known_ns:
                    gb.add_edge(pkg, ns, cand)
                    break

    macro_counts = {rel: 0 for rel in prod_files}
    return funcs, tok_counts, macro_counts, gb.build(), suppressions
