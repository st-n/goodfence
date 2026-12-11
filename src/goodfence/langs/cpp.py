"""C/C++ language frontend: tokenizer, #include SCC graph, and suppression scanner."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from itertools import takewhile

from goodfence.langs._cfamily import scan_brace_corpus
from goodfence.langs._cfamily_lex import Tok, lex_cfamily
from goodfence.model import FuncInfo, GraphBuilder, PackageGraph, SuppressionHit

CPP_EXTS: frozenset[str] = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"})

_DECL_KW = frozenset({"typedef", "using", "namespace", "struct", "class", "enum", "template", "extern"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "do", "switch", "try", "catch"})
_KEPT_KW = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default", "return",
    "break", "continue", "goto", "try", "catch", "throw", "const", "constexpr",
    "static", "auto", "true", "false", "nullptr", "sizeof", "new", "delete",
})

_INCLUDE_RE = re.compile(r'\s+"([^"]+)"')
_NOLINT_RE = re.compile(r"\bNOLINT(?:NEXTLINE|BEGIN)?(?![A-Z])(?:\(([^)]*)\))?")
_DIRECTIVE_RE = re.compile(r"#(?:\s|/\*(?:[^*]|\*(?!/))*\*/)*(\w+)")
_PRAGMA_SUPP_RE = re.compile(
    r"\s+(?:warning\s*\(\s*disable\b([^)]*)\)|(?:GCC|clang)\s+diagnostic\s+ignored\s+([^\r\n]+))"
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
    if len(matches) < 2:
        return matches[0] if matches else None

    directory = rel.split("/")[:-1]
    best, best_depth = None, -1
    for match in matches:
        common = takewhile(lambda pair: pair[0] == pair[1], zip(directory, match.split("/")[:-1]))
        depth = sum(1 for _ in common)
        if depth > best_depth:
            best, best_depth = match, depth
        elif depth == best_depth:
            best = None
    return best


def _nolint_hits(tok: Tok, rel: str, pkg: str) -> Iterator[SuppressionHit]:
    if tok.kind == "PREPROC":
        comments = lex_cfamily(tok.raw[1:], cpp_raw_strings=True, preproc_lines=False)
        offset = tok.line - 1
    else:
        comments = [tok]
        offset = 0
    for sub in comments:
        if sub.kind == "COMMENT":
            for match in _NOLINT_RE.finditer(sub.raw):
                line = offset + sub.line + sub.raw.count("\n", 0, match.start())
                yield SuppressionHit(rel, pkg, "cpp", line, "NOLINT", (match.group(1) or "all").strip())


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
        macro_count = 0
        for tok in toks:
            if tok.kind in ("COMMENT", "PREPROC") and "NOLINT" in tok.raw:
                suppressions.extend(_nolint_hits(tok, rel, pkg))
            if tok.kind != "PREPROC" or not (directive := _DIRECTIVE_RE.match(tok.raw)):
                continue
            keyword = directive.group(1)
            if keyword == "define":
                macro_count += 1
            elif keyword == "include":
                m_inc = _INCLUDE_RE.match(tok.raw, directive.end())
                if m_inc:
                    tgt = _resolve_include(rel, m_inc.group(1), known)
                    if tgt is not None:
                        gb.add_edge(pkg, rel, tgt, dst_pkg=_pkg_of(tgt), at=(rel, tok.line))
                    else:
                        gb.add_unresolved(pkg)
            elif keyword == "pragma" and (m_prag := _PRAGMA_SUPP_RE.match(tok.raw, directive.end())):
                lint = (m_prag.group(1) or m_prag.group(2) or "pragma").strip()
                suppressions.append(SuppressionHit(rel, pkg, "cpp", tok.line, "#pragma", lint))
        macro_counts[rel] = macro_count

    return funcs, tok_counts, macro_counts, gb.build(), suppressions
