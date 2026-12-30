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
from goodfence.langs._cfamily_expr import delim_ends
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


_SWIFT_TEST_DIRS = frozenset({"tests", "test", "spec", "specs"})
_KT_TEST_ATTRS = frozenset({"Test", "ParameterizedTest", "RepeatedTest"})
_KT_MEMBER_STARTS = frozenset({
    "@", "fun", "val", "var", "class", "object", "interface", "override", "private", "public", "internal",
    "protected", "suspend", "inline", "companion", "init", "constructor", "open", "abstract", "final",
    "sealed", "data", "enum", "annotation",
})


def _is_test_swift(rel: str) -> bool:
    parts = rel.replace("\\", "/").split("/")
    if any(p.lower() in _SWIFT_TEST_DIRS or p.endswith(("Tests", "Test")) for p in parts[:-1]):
        return True
    stem = parts[-1].rsplit(".", 1)[0]
    return stem.endswith(("Tests", "Test", "Spec", "Specs")) or stem.startswith(("Test", "test_"))


def _kotlin_expr_body_end(toks, start: int, closes) -> int:
    n, end = len(toks), start
    while end < n and toks[end].raw not in (";", "}"):
        r = toks[end].raw
        if end > start and toks[end].line > toks[end - 1].line:
            pr = toks[end - 1].raw
            if (r in _KT_MEMBER_STARTS
                    or (pr == "}" and r not in (".", "?.", "?:", ")", "else", "catch", "finally"))
                    or (pr == ")" and r not in ("{", ".", "?.", "?:", "+", "-", "*", "/", "&&", "||", "==", "!=", "<", ">", "<=", ">="))):
                break
        end = (closes.get(end, end) if r in ("(", "[", "{") else end) + 1
    return end


def analyze_mobile_tests(rel: str, toks, *, lang: str) -> list[tuple[str, int, int, list[tuple[str, str, int, str]], bool]]:
    """Extract Kotlin & Swift test-integrity records `(fn_name, fn_line, asserts, raw_hits, skipped)`."""
    from goodfence.script_ratchet import (
        canon_ident, delim_closes, ti_check_assert_args, ti_eval_const_bool, ti_is_brace_empty,
        ti_split_commas, ti_truncate_brace_return, ti_walk_brace_body, ti_walk_expr_body,
    )
    n, closes, records, is_swift = len(toks), delim_closes(toks), [], lang == "swift"
    swift_test_file, kw = is_swift and _is_test_swift(rel), ("func" if is_swift else "fun")
    pending_test = pending_skip = False
    skipped_scopes: list[int] = []
    xctest_scopes: list[int] = []
    i = 0
    while i < n:
        while skipped_scopes and i > skipped_scopes[-1]:
            skipped_scopes.pop()
        while xctest_scopes and i > xctest_scopes[-1]:
            xctest_scopes.pop()
        if toks[i].raw == "@":
            j = i + 1
            while j < n and toks[j].kind == "IDENT":
                head = canon_ident(toks[j].raw, lang)
                if j + 1 < n and toks[j + 1].raw == ".":
                    j += 2
                    continue
                pending_test |= head in (("Test",) if is_swift else _KT_TEST_ATTRS)
                pending_skip |= head in ("Ignore", "Disabled")
                j += 1
                if j < n and toks[j].raw == "(":
                    cp = closes.get(j, j)
                    if is_swift and head in ("Test", "Suite") and cp > j:
                        pending_skip |= any(toks[k].raw == "." and k + 1 < cp and canon_ident(toks[k + 1].raw, lang) == "disabled" for k in range(j + 1, cp))
                    j = cp + 1
                break
            i = j
            continue
        if toks[i].kind == "IDENT" and toks[i].raw in ("class", "struct", "enum", "object", "interface", "actor"):
            j, is_xc = i + 1, False
            while j < n and toks[j].raw not in ("{", ";"):
                if is_swift and toks[j].kind == "IDENT" and canon_ident(toks[j].raw, lang) == "XCTestCase":
                    is_xc = True
                j = (closes.get(j, j) if toks[j].raw in ("(", "[") else j) + 1
            if j < n and toks[j].raw == "{" and (cb := closes.get(j, j)) > j:
                if pending_skip:
                    skipped_scopes.append(cb)
                if is_xc:
                    xctest_scopes.append(cb)
            pending_test = pending_skip = False
            i += 1
            continue
        if toks[i].kind == "IDENT" and canon_ident(toks[i].raw, lang) == kw and i + 1 < n and toks[i + 1].kind == "IDENT":
            fn_name, fn_line = canon_ident(toks[i + 1].raw, lang), toks[i].line
            is_xctest = is_swift and (swift_test_file or bool(xctest_scopes)) and fn_name.startswith("test") and len(fn_name) > 4
            j = i + 2
            while j < n and toks[j].raw not in ("{", "=", ";", "}"):
                j = (closes.get(j, j) if toks[j].raw in ("(", "[") else j) + 1
            if (pending_test or is_xctest) and j < n and toks[j].raw in ("{", "="):
                is_expr = toks[j].raw == "="
                if not is_expr:
                    cb = closes.get(j, j)
                    body, nxt = (toks[j + 1 : cb] if cb > j else ()), cb + 1
                else:
                    end = _kotlin_expr_body_end(toks, j + 1, closes)
                    body, nxt = toks[j + 1 : end], end
                a_cnt, hits = _inspect_mobile_body(
                    fn_name, fn_line, body, lang, is_expr, canon_ident, delim_closes, ti_check_assert_args,
                    ti_eval_const_bool, ti_is_brace_empty, ti_split_commas, ti_truncate_brace_return,
                    ti_walk_brace_body, ti_walk_expr_body,
                )
                records.append((fn_name, fn_line, a_cnt, hits, pending_skip or bool(skipped_scopes)))
                pending_test = pending_skip = False
                i = nxt
                continue
            pending_test = pending_skip = False
        i += 1
    return records


def _inspect_mobile_body(
    fn_name, fn_line, body, lang, is_expr, canon_ident, delim_closes, ti_check_assert_args,
    ti_eval_const_bool, ti_is_brace_empty, ti_split_commas, ti_truncate_brace_return,
    ti_walk_brace_body, ti_walk_expr_body,
):
    if is_expr and (not body or (len(body) == 1 and body[0].raw == "Unit")):
        return 0, [(fn_name, "empty", fn_line, "= Unit")]
    eff = body if is_expr else ti_truncate_brace_return(body, delim_closes(body), lang)
    if not is_expr and ti_is_brace_empty(eff, lang):
        return 0, [(fn_name, "empty", fn_line, "{}")]

    def _on_tok(k, cl, hits, asserts):
        m, t = len(eff), eff[k]
        if lang == "swift" and t.kind == "IDENT" and t.raw in ("if", "guard"):
            stop = "{" if t.raw == "if" else "else"
            j = k + 1
            while j < m and eff[j].raw != stop:
                j = (cl.get(j, j) if eff[j].raw in ("(", "[", "{") else j) + 1
            if j < m and ti_eval_const_bool(eff[k + 1 : j], lang) is False:
                hits.append((fn_name, "dead-guard", t.line, f"{t.raw} false"))
        elif lang == "swift" and t.raw == "#" and k + 2 < m and eff[k + 1].kind == "IDENT" and eff[k + 2].raw == "(":
            macro = canon_ident(eff[k + 1].raw, lang)
            if macro in ("expect", "require"):
                asserts[0] += 1
                if (cp := cl.get(k + 2, k + 2)) > k + 2:
                    ti_check_assert_args(
                        fn_name, t.line, f"#{macro}", macro, ti_split_commas(eff[k + 3 : cp]), lang,
                        frozenset({"expect", "require"}), frozenset(), frozenset(), hits,
                    )
        elif t.kind == "IDENT" and k + 1 < m and eff[k + 1].raw == "(":
            name, is_dotted = canon_ident(t.raw, lang), (k > 0 and eff[k - 1].raw in (".", "?."))
            cp = cl.get(k + 1, k + 1)
            if lang == "kotlin" and ((name.startswith("assert") and not (name == "assert" and is_dotted)) or (not is_dotted and name in ("check", "fail"))):
                asserts[0] += 1
                if cp > k + 1:
                    ti_check_assert_args(
                        fn_name, t.line, name, name, ti_split_commas(eff[k + 2 : cp]), lang,
                        frozenset({"assertTrue", "assert", "check"}), frozenset({"assertFalse"}),
                        frozenset({"assertEquals", "assertSame"}), hits,
                    )
            elif lang == "swift" and (name.startswith("XCTAssert") or name == "XCTFail" or (not is_dotted and name in ("assert", "precondition"))):
                asserts[0] += 1
                if cp > k + 1:
                    ti_check_assert_args(
                        fn_name, t.line, name, name, ti_split_commas(eff[k + 2 : cp]), lang,
                        frozenset({"XCTAssert", "XCTAssertTrue", "assert", "precondition"}),
                        frozenset({"XCTAssertFalse"}), frozenset({"XCTAssertEqual", "XCTAssertIdentical"}), hits,
                    )
        return None

    return ti_walk_expr_body(eff, _on_tok) if is_expr else ti_walk_brace_body(fn_name, eff, lang, _on_tok)


def swift_calls(code: list[Tok]) -> tuple[list[int], list[int]]:
    """Partner of each bracket as `match_delim` answers, and the first token from each place on that is not `(`."""
    closes = [end if end >= 0 else len(code) - 1 for end in delim_ends(code)]
    inner = list(range(len(code)))
    for i in range(len(code) - 2, -1, -1):
        if code[i].raw == "(":
            inner[i] = inner[i + 1]
    return closes, inner
