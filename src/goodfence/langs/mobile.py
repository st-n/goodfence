"""Swift and Kotlin language frontend."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict

from goodfence.langs._cfamily import (
    Tok,
    extract_brace_functions,
    is_test_path,
    lex_cfamily,
    match_delim,
)
from goodfence.langs._cfamily_literals import block_comment_end
from goodfence.model import FuncInfo, PackageGraph, SuppressionHit

MOBILE_EXTS: frozenset[str] = frozenset({".swift", ".kt", ".kts"})

_DECL_KW = frozenset({"import", "package", "class", "struct", "enum", "protocol", "interface", "object", "extension", "typealias"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "repeat", "switch", "when", "guard", "try", "catch", "let", "var", "val"})
_KEPT_KW = frozenset({
    "if", "else", "for", "in", "while", "repeat", "switch", "when", "case", "default",
    "guard", "return", "break", "continue", "try", "catch", "throw", "defer",
    "let", "var", "val", "true", "false", "nil", "null", "is", "as", "await", "async",
})

_SWIFT_IMPORT_KINDS = frozenset({"struct", "class", "enum", "protocol", "func", "typealias", "var", "let"})
_SWIFTLINT_RE = re.compile(r"swiftlint:disable(?::(?:next|this|previous))?\s+([^\r\n*]+)")


def _swift_module_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    if len(parts) >= 3 and parts[0].lower() in ("sources", "src", "modules"):
        return parts[1]
    return parts[0] if len(parts) > 1 else posixpath.splitext(parts[0])[0]


def _first_on_line(code: list[Tok], i: int) -> bool:
    return i == 0 or code[i - 1].line + code[i - 1].raw.count("\n") < code[i].line


def _same_declaration_line(src: str, left: Tok, right: Tok) -> bool:
    if left.line == right.line:
        return True
    j = left.end
    while j < right.start:
        if src[j] in " \t\r":
            j += 1
        elif src.startswith("/*", j):
            j = block_comment_end(src, j, nested=True)
        else:
            return False
    return True


def _kotlin_path(src: str, code: list[Tok], i: int, *, wildcard: bool = False) -> str:
    if i + 1 >= len(code) or not _same_declaration_line(src, code[i], code[i + 1]):
        return ""
    i += 1
    line = code[i].line
    parts: list[str] = []
    while i < len(code) and code[i].line == line and code[i].kind == "IDENT" and code[i].raw != "as":
        parts.append(code[i].raw.strip("`"))
        if i + 2 >= len(code) or code[i + 1].line != line or code[i + 1].raw != ".":
            break
        i += 2
        if wildcard and code[i].line == line and code[i].raw == "*":
            parts.append("*")
            break
    return ".".join(parts)


def _kotlin_pkg_mod(rel: str, src: str, code: list[Tok] | None = None) -> tuple[str, str]:
    if code is None:
        code = [t for t in lex_cfamily(src, nested_block_comments=True, kotlin_strings=True) if t.kind != "COMMENT"]
    kpkg = rel.rsplit(".", 1)[0].replace("/", ".")
    for i, tok in enumerate(code):
        if tok.raw == "package" and _first_on_line(code, i):
            kpkg = _kotlin_path(src, code, i) or kpkg
            break
    return f"kotlin:{kpkg.split('.')[0]}", kpkg


def _imports(src: str, code: list[Tok], is_swift: bool) -> list[tuple[str, int]]:
    imports: list[tuple[str, int]] = []
    for i, tok in enumerate(code):
        if tok.raw != "import" or i + 1 >= len(code):
            continue
        testable = (
            is_swift and i >= 2 and code[i - 2].raw == "@" and code[i - 1].raw == "testable"
            and code[i - 2].line == tok.line == code[i - 1].line
        )
        if not testable and not _first_on_line(code, i):
            continue
        if is_swift:
            j = i + 1
            if not _same_declaration_line(src, tok, code[j]):
                continue
            if code[j].raw in _SWIFT_IMPORT_KINDS:
                j += 1
                if j == len(code) or not _same_declaration_line(src, code[j - 1], code[j]):
                    continue
            if code[j].kind == "IDENT":
                imports.append((code[j].raw, tok.line))
        elif path := _kotlin_path(src, code, i, wildcard=True):
            imports.append((path, tok.line))
    return imports


def _kt_suppressions(code: list[Tok], src: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for i, tok in enumerate(code):
        if tok.raw != "@":
            continue
        j = i + 1
        if j + 1 < len(code) and code[j].raw == "file" and code[j + 1].raw == ":":
            j += 2
        if j + 1 >= len(code) or code[j].raw != "Suppress" or code[j + 1].raw != "(":
            continue
        close = match_delim(code, j + 1)
        if code[close].raw != ")":
            continue
        if close == len(code) - 1:
            # match_delim also returns the last index when the outer parenthesis is unclosed.
            balance = 0
            for k in range(j + 1, close + 1):
                balance += (code[k].raw == "(") - (code[k].raw == ")")
            if balance:
                continue
        detail = src[code[j + 1].end : code[close].start].strip()[:48]
        hits.append((tok.line, detail))
    return hits


def scan_mobile(
    files: dict[str, str],
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans Swift (`.swift`) and Kotlin (`.kt`, `.kts`) source files."""
    prod_files = {rel: src for rel, src in sorted(files.items()) if not is_test_path(rel)}
    funcs: list[FuncInfo] = []
    tok_counts: dict[str, int] = {}
    macro_counts: dict[str, int] = {}
    suppressions: list[SuppressionHit] = []

    swift_mods: set[str] = set()
    swift_edges: dict[str, set[str]] = defaultdict(set)
    kt_pkgs: set[str] = set()
    kt_edges: dict[str, set[str]] = defaultdict(set)
    swift_sites: dict[tuple[str, str], tuple[str, int]] = {}
    kt_sites: dict[tuple[str, str], tuple[str, int]] = {}
    file_kt_pkg: dict[str, tuple[str, str]] = {}
    file_tokens: dict[str, tuple[list[Tok], list[Tok]]] = {}

    for rel, src in prod_files.items():
        is_swift = rel.lower().endswith(".swift")
        toks = lex_cfamily(src, nested_block_comments=True, swift_strings=is_swift, kotlin_strings=not is_swift)
        code = [t for t in toks if t.kind != "COMMENT"]
        file_tokens[rel] = (toks, code)
        if is_swift:
            swift_mods.add(_swift_module_of(rel))
        else:
            file_kt_pkg[rel] = _kotlin_pkg_mod(rel, src, code)
            kt_pkgs.add(file_kt_pkg[rel][1])

    for rel, src in prod_files.items():
        is_swift = rel.lower().endswith(".swift")
        sublang = "swift" if is_swift else "kotlin"
        pkg = f"swift:{_swift_module_of(rel)}" if is_swift else file_kt_pkg[rel][0]

        toks, code = file_tokens[rel]
        tok_counts[rel] = len(code)
        macro_counts[rel] = 0

        funcs.extend(
            extract_brace_functions(
                rel,
                sublang,
                code,
                decl_kw=_DECL_KW,
                ctrl_kw=_CTRL_KW,
                kept_kw=_KEPT_KW,
                fn_kw=frozenset({"func" if is_swift else "fun"}),
                split_on_newline=True,
                member_ops=frozenset({".", "?."}),
            )
        )

        if is_swift:
            for tok in toks:
                if tok.kind == "COMMENT":
                    for m in _SWIFTLINT_RE.finditer(tok.raw):
                        line_no = tok.line + tok.raw.count("\n", 0, m.start())
                        suppressions.append(
                            SuppressionHit(rel, pkg, "swift", line_no, "swiftlint:disable", m.group(1).strip())
                        )
            cur_mod = _swift_module_of(rel)
            for tgt, line in _imports(src, code, is_swift):
                if tgt in swift_mods and tgt != cur_mod:
                    swift_edges[cur_mod].add(tgt)
                    swift_sites[cur_mod, tgt] = min((rel, line), swift_sites.get((cur_mod, tgt), (rel, line)))
        else:
            for line_no, detail in _kt_suppressions(code, src):
                suppressions.append(SuppressionHit(rel, pkg, "kotlin", line_no, "@Suppress", detail))
            cur_pkg = file_kt_pkg[rel][1]
            for raw_imp, line in _imports(src, code, is_swift):
                parts = raw_imp.removesuffix(".*").split(".")
                for k in range(len(parts), 0, -1):
                    cand = ".".join(parts[:k])
                    if cand in kt_pkgs:
                        if cand != cur_pkg:
                            kt_edges[cur_pkg].add(cand)
                            kt_sites[cur_pkg, cand] = min((rel, line), kt_sites.get((cur_pkg, cand), (rel, line)))
                        break

    graphs: dict[str, PackageGraph] = {}
    if swift_mods:
        nodes = tuple(sorted(swift_mods))
        graphs["swift:workspace"] = PackageGraph(
            package="swift:workspace",
            lang="swift",
            nodes=nodes,
            edges={n: tuple(sorted(swift_edges.get(n, set()))) for n in nodes},
            edge_sites=swift_sites,
        )
    if kt_pkgs:
        nodes = tuple(sorted(kt_pkgs))
        graphs["kotlin:workspace"] = PackageGraph(
            package="kotlin:workspace",
            lang="kotlin",
            nodes=nodes,
            edges={n: tuple(sorted(kt_edges.get(n, set()))) for n in nodes},
            edge_sites=kt_sites,
        )

    return funcs, tok_counts, macro_counts, graphs, suppressions
