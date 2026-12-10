"""Swift and Kotlin language frontend."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict

from goodfence.langs._cfamily import (
    extract_brace_functions,
    is_test_path,
    lex_cfamily,
)
from goodfence.model import FuncInfo, PackageGraph, SuppressionHit

MOBILE_EXTS: frozenset[str] = frozenset({".swift", ".kt", ".kts"})

_DECL_KW = frozenset({"import", "package", "class", "struct", "enum", "protocol", "interface", "object", "extension", "typealias"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "repeat", "switch", "when", "guard", "try", "catch", "let", "var", "val"})
_KEPT_KW = frozenset({
    "if", "else", "for", "in", "while", "repeat", "switch", "when", "case", "default",
    "guard", "return", "break", "continue", "try", "catch", "throw", "defer",
    "let", "var", "val", "true", "false", "nil", "null", "is", "as", "await", "async",
})

_SWIFT_IMPORT_RE = re.compile(r"^\s*(?:@testable\s+)?import\s+(?:(?:struct|class|enum|protocol|func|typealias|var|let)\s+)?([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
_KT_PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)", re.MULTILINE)
_KT_IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.*]*)", re.MULTILINE)
_SWIFTLINT_RE = re.compile(r"swiftlint:disable(?::(?:next|this|previous))?\s+([^\r\n*]+)")
_KT_SUPPRESS_RE = re.compile(r"@(?:file:)?Suppress\s*\(([^)]*)\)")


def _swift_module_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    if len(parts) >= 3 and parts[0].lower() in ("sources", "src", "modules"):
        return parts[1]
    return parts[0] if len(parts) > 1 else posixpath.splitext(parts[0])[0]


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
    file_kt_pkg: dict[str, str] = {}

    for rel, src in prod_files.items():
        if rel.endswith(".swift"):
            swift_mods.add(_swift_module_of(rel))
        else:
            m = _KT_PACKAGE_RE.search(src)
            kpkg = m.group(1) if m else rel.rsplit(".", 1)[0].replace("/", ".")
            file_kt_pkg[rel] = kpkg
            kt_pkgs.add(kpkg)

    for rel, src in prod_files.items():
        is_swift = rel.endswith(".swift")
        sublang = "swift" if is_swift else "kotlin"
        pkg = f"swift:{_swift_module_of(rel)}" if is_swift else f"kotlin:{file_kt_pkg[rel].split('.')[0]}"

        toks = lex_cfamily(src, nested_block_comments=True, swift_strings=is_swift)
        code = [t for t in toks if t.kind != "COMMENT"]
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
                        suppressions.append(
                            SuppressionHit(rel, pkg, "swift", tok.line, "swiftlint:disable", m.group(1).strip())
                        )
            cur_mod = _swift_module_of(rel)
            no_comments = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", " ", src)
            for m in _SWIFT_IMPORT_RE.finditer(no_comments):
                tgt = m.group(1)
                if tgt in swift_mods and tgt != cur_mod:
                    swift_edges[cur_mod].add(tgt)
        else:
            for m in _KT_SUPPRESS_RE.finditer(src):
                line_no = src.count("\n", 0, m.start()) + 1
                suppressions.append(SuppressionHit(rel, pkg, "kotlin", line_no, "@Suppress", m.group(1).strip()[:48]))
            cur_pkg = file_kt_pkg[rel]
            no_comments = re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", " ", src)
            for m in _KT_IMPORT_RE.finditer(no_comments):
                raw_imp = m.group(1).rstrip(".*")
                parts = raw_imp.split(".")
                for k in range(len(parts), 0, -1):
                    cand = ".".join(parts[:k])
                    if cand in kt_pkgs:
                        if cand != cur_pkg:
                            kt_edges[cur_pkg].add(cand)
                        break

    graphs: dict[str, PackageGraph] = {}
    if swift_mods:
        nodes = tuple(sorted(swift_mods))
        graphs["swift:workspace"] = PackageGraph(
            package="swift:workspace",
            lang="swift",
            nodes=nodes,
            edges={n: tuple(sorted(swift_edges.get(n, set()))) for n in nodes},
        )
    if kt_pkgs:
        nodes = tuple(sorted(kt_pkgs))
        graphs["kotlin:workspace"] = PackageGraph(
            package="kotlin:workspace",
            lang="kotlin",
            nodes=nodes,
            edges={n: tuple(sorted(kt_edges.get(n, set()))) for n in nodes},
        )

    return funcs, tok_counts, macro_counts, graphs, suppressions
