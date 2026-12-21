"""C# language frontend: tokenizer, namespace/using SCC graph, and suppressions."""

from __future__ import annotations

import re
from functools import partial

from goodfence.blob_facts import RawBlobs
from goodfence.langs._cfamily import BraceReplay, brace_facts, brace_tokens, get_brace_blob, is_test_path, match_delim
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


_CS_TEST_ATTRS = frozenset({
    "Fact", "Theory", "Test", "TestCase", "TestCaseSource", "TestMethod", "DataTestMethod", "SkippableFact",
})
_CS_SKIP_ATTRS = frozenset({"Ignore", "Explicit"})
_CS_DATA_ATTRS = frozenset({"InlineData", "MemberData", "ClassData"})
_CS_METHOD_SKIP_PARAM = frozenset({"Fact", "Theory", "Test", "TestMethod", "DataTestMethod", "SkippableFact"})


def analyze_csharp_tests(toks) -> list[tuple[str, int, int, list[tuple[str, str, int, str]], bool]]:
    """Extract C# test-integrity records `(fn_name, fn_line, asserts, raw_hits, skipped)`."""
    from goodfence.script_ratchet import (
        canon_ident, delim_closes, ti_check_assert_args, ti_eval_const_bool, ti_is_brace_empty,
        ti_is_tautology_cond, ti_same_pure, ti_split_commas, ti_truncate_brace_return,
        ti_walk_brace_body, ti_walk_expr_body,
    )
    tl = list(toks)
    n, closes = len(tl), delim_closes(tl)
    records = []
    pending_test = pending_skip = False
    data_total = data_skipped = i = 0
    skipped_scopes: list[int] = []
    while i < n:
        while skipped_scopes and i > skipped_scopes[-1]:
            skipped_scopes.pop()
        if tl[i].raw == "[":
            cb = closes.get(i, i)
            lo = attribute_name_start(tl, i + 1, cb) if cb > i else i
            for attr in ti_split_commas(tl[lo:cb] if cb > lo else ()):
                name, pos = _qualified_name(attr, 0)
                head = name.rsplit(".", 1)[-1].removesuffix("Attribute") if name else ""
                pending_test |= head in _CS_TEST_ATTRS
                has_skip = False
                if pos < len(attr) and attr[pos].raw == "(":
                    ap = min(match_delim(attr, pos), len(attr))
                    has_skip = any(
                        attr[k].kind == "IDENT" and canon_ident(attr[k].raw, "csharp") == "Skip"
                        and k + 1 < ap and attr[k + 1].raw == "="
                        for k in range(pos + 1, ap)
                    )
                if head in _CS_SKIP_ATTRS or (head in _CS_METHOD_SKIP_PARAM and has_skip):
                    pending_skip = True
                elif head in _CS_DATA_ATTRS:
                    data_total += 1
                    data_skipped += int(has_skip)
            i = cb + 1
            continue
        if tl[i].kind == "IDENT" and tl[i].raw in ("class", "struct", "record"):
            if pending_skip:
                j = i + 1
                while j < n and tl[j].raw not in ("{", ";"):
                    j = (closes.get(j, j) if tl[j].raw in ("(", "[") else j) + 1
                if j < n and tl[j].raw == "{" and (cb := closes.get(j, j)) > j:
                    skipped_scopes.append(cb)
            pending_test = pending_skip = False
            data_total = data_skipped = 0
            i += 1
            continue
        if pending_test and tl[i].kind == "IDENT":
            j, fn_name, fn_line = i, "", tl[i].line
            while j < n and tl[j].raw not in ("{", "=>", ";", "}"):
                if tl[j].raw == "(" and j > i and tl[j - 1].kind == "IDENT":
                    fn_name, fn_line, j = canon_ident(tl[j - 1].raw, "csharp"), tl[j - 1].line, closes.get(j, j) + 1
                else:
                    j += 1
            if fn_name and j < n and tl[j].raw in ("{", "=>"):
                is_expr = tl[j].raw == "=>"
                if not is_expr:
                    cb = closes.get(j, j)
                    body, nxt = (tl[j + 1 : cb] if cb > j else ()), cb + 1
                else:
                    end = j + 1
                    while end < n and tl[end].raw not in (";", "}"):
                        end = closes.get(end, end) + 1
                    body, nxt = tl[j + 1 : end], end + 1
                is_skip = bool(skipped_scopes) or pending_skip or (data_total > 0 and data_skipped == data_total)
                a_cnt, hits = _inspect_cs_body(
                    fn_name, fn_line, body, is_expr, canon_ident, delim_closes, ti_check_assert_args,
                    ti_eval_const_bool, ti_is_brace_empty, ti_is_tautology_cond, ti_same_pure,
                    ti_split_commas, ti_truncate_brace_return, ti_walk_brace_body, ti_walk_expr_body,
                )
                records.append((fn_name, fn_line, a_cnt, hits, is_skip))
                pending_test = pending_skip = False
                data_total = data_skipped = 0
                i = nxt
                continue
            pending_test = pending_skip = False
            data_total = data_skipped = 0
        i += 1
    return records


def _inspect_cs_body(
    fn_name, fn_line, body, is_expr, canon_ident, delim_closes, ti_check_assert_args,
    ti_eval_const_bool, ti_is_brace_empty, ti_is_tautology_cond, ti_same_pure,
    ti_split_commas, ti_truncate_brace_return, ti_walk_brace_body, ti_walk_expr_body,
):
    if is_expr and not body:
        return 0, [(fn_name, "empty", fn_line, "{}")]
    eff = body if is_expr else ti_truncate_brace_return(body, delim_closes(body), "csharp")
    if not is_expr and ti_is_brace_empty(eff, "csharp"):
        return 0, [(fn_name, "empty", fn_line, "{}")]

    def _on_tok(k, cl, hits, asserts):
        m, t = len(eff), eff[k]
        if t.kind == "IDENT" and k + 3 < m and eff[k + 1].raw == "." and eff[k + 2].kind == "IDENT" and eff[k + 3].raw == "(":
            obj, mem = canon_ident(t.raw, "csharp"), canon_ident(eff[k + 2].raw, "csharp")
            if obj in ("Assert", "CollectionAssert", "StringAssert") or (obj == "Debug" and mem == "Assert"):
                asserts[0] += 1
                if (cp := cl.get(k + 3, k + 3)) > k + 3:
                    args = ti_split_commas(eff[k + 4 : cp])
                    if (obj == "Assert" and mem == "That" and len(args) >= 2 and len(args[1]) >= 3
                            and args[1][0].kind == "IDENT" and canon_ident(args[1][0].raw, "csharp") == "Is" and args[1][1].raw == "."):
                        prop = canon_ident(args[1][2].raw, "csharp")
                        if prop == "True" and ti_is_tautology_cond(args[0], "csharp"):
                            hits.append((fn_name, "tautology", t.line, "Assert.That(..., Is.True)"))
                        elif prop == "False" and ti_eval_const_bool(args[0], "csharp") is False:
                            hits.append((fn_name, "tautology", t.line, "Assert.That(..., Is.False)"))
                        elif prop in ("EqualTo", "SameAs") and len(args[1]) >= 5 and args[1][3].raw == "(":
                            rhs = args[1][4 : match_delim(list(args[1]), 3)]
                            if rhs and ti_same_pure(args[0], rhs, "csharp"):
                                hits.append((fn_name, "tautology", t.line, f"Assert.That(x, Is.{prop}(x))"))
                    else:
                        ti_check_assert_args(
                            fn_name, t.line, f"{obj}.{mem}", mem, args, "csharp",
                            frozenset({"True", "IsTrue", "Assert"}), frozenset({"False", "IsFalse"}),
                            frozenset({"Equal", "AreEqual", "Same", "AreSame"}), hits,
                        )
        elif t.kind == "IDENT" and canon_ident(t.raw, "csharp") == "Should" and k > 0 and eff[k - 1].raw == "." and k + 1 < m and eff[k + 1].raw == "(":
            asserts[0] += 1
        return None

    return ti_walk_expr_body(eff, _on_tok) if is_expr else ti_walk_brace_body(fn_name, eff, "csharp", _on_tok)
