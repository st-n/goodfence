"""C/C++ language frontend: tokenizer, #include SCC graph, and suppression scanner."""

from __future__ import annotations

import posixpath
import re

from goodfence.langs._cfamily import scan_brace_corpus
from goodfence.model import FuncInfo, GraphBuilder, PackageGraph, SuppressionHit

CPP_EXTS: frozenset[str] = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"})

_DECL_KW = frozenset({"typedef", "using", "namespace", "struct", "class", "enum", "template", "extern"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "do", "switch", "try", "catch"})
_KEPT_KW = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default", "return",
    "break", "continue", "goto", "try", "catch", "throw", "const", "constexpr",
    "static", "auto", "true", "false", "nullptr", "sizeof", "new", "delete",
})

_INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"')
_NOLINT_RE = re.compile(r"\bNOLINT(?:NEXTLINE|BEGIN)?(?:\(([^)]*)\))?")
_PRAGMA_SUPP_RE = re.compile(
    r"#\s*pragma\s+(?:warning\s*\(\s*disable\b([^)]*)\)|(?:GCC|clang)\s+diagnostic\s+ignored\s+([^\r\n]+))"
)


def _pkg_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    return f"cpp:{parts[0]}" if len(parts) > 1 else "cpp:root"


def _resolve_include(rel: str, inc: str, known: set[str]) -> str | None:
    inc_norm = inc.replace("\\", "/")
    cur_dir = posixpath.dirname(rel)
    cands = [
        posixpath.normpath(posixpath.join(cur_dir, inc_norm)) if cur_dir else posixpath.normpath(inc_norm),
        posixpath.normpath(inc_norm),
    ]
    for cand in cands:
        if cand in known:
            return cand
    suffix = "/" + inc_norm.lstrip("/")
    matches = [k for k in known if k == inc_norm or k.endswith(suffix)]
    return sorted(matches)[0] if len(matches) == 1 else None


def scan_cpp(
    files: dict[str, str],
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans C/C++ source and header files."""
    prod_files, toks_by_file, funcs, tok_counts = scan_brace_corpus(
        files,
        lang="cpp",
        lex_kwargs={"cpp_raw_strings": True, "preproc_lines": True},
        extract_kwargs={
            "decl_kw": _DECL_KW,
            "ctrl_kw": _CTRL_KW,
            "kept_kw": _KEPT_KW,
            "allow_c_style_defs": True,
            "member_ops": frozenset({".", "->"}),
        },
        skip_kinds=frozenset({"COMMENT", "PREPROC"}),
    )
    known = set(prod_files)
    macro_counts: dict[str, int] = {}
    suppressions: list[SuppressionHit] = []
    gb = GraphBuilder("cpp")

    for rel, toks in toks_by_file.items():
        pkg = _pkg_of(rel)
        gb.add_node(pkg, rel)
        macro_counts[rel] = sum(1 for t in toks if t.kind == "PREPROC" and "#define" in t.raw.replace(" ", ""))
        for tok in toks:
            if tok.kind == "COMMENT":
                for m in _NOLINT_RE.finditer(tok.raw):
                    suppressions.append(SuppressionHit(rel, pkg, "cpp", tok.line, "NOLINT", (m.group(1) or "all").strip()))
            elif tok.kind == "PREPROC":
                m_inc = _INCLUDE_RE.match(tok.raw)
                if m_inc:
                    tgt = _resolve_include(rel, m_inc.group(1), known)
                    if tgt is not None:
                        gb.add_edge(pkg, rel, tgt)
                    else:
                        gb.add_unresolved(pkg)
                m_prag = _PRAGMA_SUPP_RE.search(tok.raw)
                if m_prag:
                    lint = (m_prag.group(1) or m_prag.group(2) or "pragma").strip()
                    suppressions.append(SuppressionHit(rel, pkg, "cpp", tok.line, "#pragma", lint))

    return funcs, tok_counts, macro_counts, gb.build(), suppressions
