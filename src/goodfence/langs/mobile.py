"""Swift and Kotlin language frontend."""

from __future__ import annotations

import posixpath
import re
from functools import partial

from goodfence.blob_facts import RawBlobs
from goodfence.langs._cfamily import (
    Tok,
    BraceReplay,
    brace_facts,
    get_brace_blob,
    is_test_path,
    lex_cfamily,
    match_delim,
)
from goodfence.langs._cfamily_literals import block_comment_end
from goodfence.model import BlobFacts, BlobOpFact, FuncInfo, GraphBuilder, PackageGraph, SuppressionFact, SuppressionHit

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


def _kotlin_package(src: str, code: list[Tok]) -> str:
    for i, tok in enumerate(code):
        if tok.raw == "package" and _first_on_line(code, i):
            return _kotlin_path(src, code, i)
    return ""


def _kotlin_pkg_mod(rel: str, src: str, code: list[Tok] | None = None) -> tuple[str, str]:
    if code is None:
        code = [t for t in lex_cfamily(src, nested_block_comments=True, kotlin_strings=True) if t.kind != "COMMENT"]
    return _kotlin_module(rel, _kotlin_package(src, code))


def _kotlin_module(rel: str, declared: str) -> tuple[str, str]:
    kpkg = declared or rel.rsplit(".", 1)[0].replace("/", ".")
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
                imports.append((code[j].raw.strip("`"), tok.line))
        elif path := _kotlin_path(src, code, i, wildcard=True):
            imports.append((path, tok.line))
    return imports


def _kt_suppressions(code: list[Tok], src: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for i, tok in enumerate(code):
        if tok.raw != "@":
            continue
        j = i + 1
        if j + 1 < len(code) and code[j].raw.strip("`") == "file" and code[j + 1].raw == ":":
            j += 2
        if j + 1 >= len(code) or code[j].kind != "IDENT" or code[j].raw.strip("`") != "Suppress" or code[j + 1].raw != "(":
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


def _mobile_facts(src: str, dialect: str) -> BlobFacts:
    swift = dialect == "swift"
    toks = lex_cfamily(src, nested_block_comments=True, swift_strings=swift, kotlin_strings=not swift)
    code = [tok for tok in toks if tok.kind != "COMMENT"]
    declarations = ()
    hits = []
    if swift:
        for tok in toks:
            if tok.kind == "COMMENT":
                for m in _SWIFTLINT_RE.finditer(tok.raw):
                    line = tok.line + tok.raw.count("\n", 0, m.start())
                    hits.append(SuppressionFact(line, "swiftlint:disable", m.group(1).strip()))
    else:
        if package := _kotlin_package(src, code):
            declarations = (BlobOpFact("kotlin-package", (package,)),)
        hits.extend(SuppressionFact(line, "@Suppress", detail) for line, detail in _kt_suppressions(code, src))
    return brace_facts(
        dialect, code, declarations=declarations, suppressions=tuple(hits),
        graph_ops=tuple(BlobOpFact(f"{dialect}-import", item) for item in _imports(src, code, swift)),
        extract_kwargs={
            "decl_kw": _DECL_KW, "ctrl_kw": _CTRL_KW, "kept_kw": _KEPT_KW,
            "fn_kw": frozenset({"func" if swift else "fun"}),
            "split_on_newline": True, "member_ops": frozenset({".", "?."}),
        },
    )


def scan_mobile(
    files: dict[str, str],
    *, raw_blobs: RawBlobs | None = None,
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans Swift (`.swift`) and Kotlin (`.kt`, `.kts`) source files."""
    replay = BraceReplay()
    builders = {lang: GraphBuilder(lang) for lang in ("swift", "kotlin")}
    modules = {}
    for rel, src in sorted(files.items()):
        if is_test_path(rel):
            continue
        dialect = "swift" if rel.lower().endswith(".swift") else "kotlin"
        facts = get_brace_blob(rel, src, raw_blobs, "mobile", dialect, partial(_mobile_facts, src, dialect))
        if dialect == "swift":
            node = _swift_module_of(rel)
            pkg = f"swift:{node}"
        else:
            declared = facts.declarations[0].args[0] if facts.declarations else ""
            pkg, node = _kotlin_module(rel, declared)
        replay.add(rel, dialect, pkg, facts)
        builders[dialect].add_node(f"{dialect}:workspace", node)
        modules[rel] = dialect, node, facts.graph_ops

    for rel, (dialect, node, imports) in modules.items():
        builder = builders[dialect]
        workspace = f"{dialect}:workspace"
        known = builder.nodes_of(workspace)
        for op in imports:
            name, line = op.args
            if dialect == "kotlin":
                name = name.removesuffix(".*")
                while name not in known and "." in name:
                    name = name.rpartition(".")[0]
            if name in known:
                builder.add_edge(workspace, node, name, at=(rel, line))
    return replay.result(builders["swift"].build() | builders["kotlin"].build())
