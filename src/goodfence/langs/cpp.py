"""C/C++ language frontend: tokenizer, #include SCC graph, and suppression scanner."""

from __future__ import annotations

import posixpath
import re
import tempfile
from collections.abc import Iterator
from contextlib import suppress

from goodfence.blob_facts import (
    BlobKeyContext, RawBlob, RawBlobs, active_blob_cache, blob_cache_scope, compute_blob_cache_key,
    get_or_extract_blob_facts,
)
from goodfence.langs._cfamily import BraceReplay, is_test_path, scan_brace_corpus
from goodfence.langs._cfamily_lex import Tok, lex_cfamily
from goodfence.model import (
    BlobFacts, BlobOpFact, FuncInfo, FunctionFact, GraphBuilder, PackageGraph, StatementFact,
    SuppressionFact, SuppressionHit,
)

CPP_EXTS: frozenset[str] = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"})

_DECL_KW = frozenset({"typedef", "using", "namespace", "struct", "class", "enum", "template", "extern"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "do", "switch", "try", "catch"})
_KEPT_KW = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default", "return",
    "break", "continue", "goto", "try", "catch", "throw", "const", "constexpr",
    "static", "auto", "true", "false", "nullptr", "sizeof", "new", "delete",
})

_INCLUDE_RE = re.compile(r'(?:\s|/\*(?:[^*]|\*(?!/))*\*/)*"([^"]+)"')
_NOLINT_RE = re.compile(r"\bNOLINT(?:NEXTLINE|BEGIN)?(?![A-Z])(?:\(([^)]*)\))?")
_DIRECTIVE_RE = re.compile(r"#(?:\s|/\*(?:[^*]|\*(?!/))*\*/)*(\w+)")
_SPLICE_RE = re.compile(r"\\[ \t\v\f]*\r?\n")
_PRAGMA_SUPP_RE = re.compile(
    r"(?:\s|/\*(?:[^*]|\*(?!/))*\*/)+(?:warning\s*\(\s*disable\b([^)]*)\)|(?:GCC|clang)\s+diagnostic\s+ignored\s+([^\r\n]+))"
)


def cpp_dialect(rel: str) -> str:
    """Use the physical file's dialect, including for cross-language includes."""
    return "c" if posixpath.splitext(rel)[1] == ".c" else "cpp"


def _pkg_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    return f"cpp:{parts[0]}" if len(parts) > 1 else "cpp:root"


def _resolve_include(rel: str, inc: str, known: set[str]) -> str | None:
    inc_norm = inc.replace("\\", "/")
    local = posixpath.join(posixpath.dirname(rel), inc_norm)
    for cand in (posixpath.normpath(local), posixpath.normpath(inc_norm)):
        if cand in known:
            return cand
    suffix = "/" + inc_norm.lstrip("/")
    directory = rel.split("/")[:-1]
    best, best_depth = None, -1
    for match in known:
        if match != inc_norm and not match.endswith(suffix):
            continue
        depth = len(posixpath.commonprefix([directory, match.split("/")[:-1]]))
        if depth >= best_depth:
            best = match if depth > best_depth else None
            best_depth = depth
    return best


def _nolint_hits(tok: Tok, rel: str, pkg: str, dialect: str) -> Iterator[SuppressionHit]:
    directive = tok.kind == "PREPROC"
    comments = lex_cfamily(tok.raw[1:], cpp_raw_strings=(dialect != "c")) if directive else [tok]
    offset = tok.line - 1 if directive else 0
    for sub in comments:
        if sub.kind == "COMMENT":
            for match in _NOLINT_RE.finditer(sub.raw):
                line = offset + sub.line + sub.raw.count("\n", 0, match.start())
                yield SuppressionHit(rel, pkg, "cpp", line, "NOLINT", (match.group(1) or "all").strip())


def _structural(rel, source, dialect):
    _, tokens, funcs, counts = scan_brace_corpus(
        {rel: source}, lang="cpp",
        lex_kwargs={"cpp_raw_strings": dialect != "c", "preproc_lines": True},
        extract_kwargs={
            "decl_kw": _DECL_KW, "ctrl_kw": _CTRL_KW, "kept_kw": _KEPT_KW,
            "allow_c_style_defs": True, "member_ops": frozenset({".", "->"}),
        },
        skip_kinds=frozenset({"COMMENT", "PREPROC"}),
    )
    suppressions, includes = [], []
    pkg = _pkg_of(rel)
    macro_count = 0
    for tok in tokens[rel]:
        if tok.kind in ("COMMENT", "PREPROC") and "NOLINT" in tok.raw:
            suppressions.extend(_nolint_hits(tok, rel, pkg, dialect))
        if tok.kind != "PREPROC":
            continue
        raw = _SPLICE_RE.sub("", tok.raw)
        if not (directive := _DIRECTIVE_RE.match(raw)):
            continue
        keyword = directive.group(1)
        if keyword == "define":
            macro_count += 1
        elif keyword == "include" and (m_inc := _INCLUDE_RE.match(raw, directive.end())):
            includes.append(BlobOpFact("cpp-include", (tok.line, m_inc.group(1))))
        elif keyword == "pragma" and (m_prag := _PRAGMA_SUPP_RE.match(raw, directive.end())):
            lint = (m_prag.group(1) or m_prag.group(2) or "pragma").strip()
            suppressions.append(SuppressionHit(rel, pkg, "cpp", tok.line, "#pragma", lint))
    return funcs, counts[rel], macro_count, suppressions, tuple(includes)


class _Uncacheable(Exception):
    """Keep resource failures out of the backend even when layers are inactive."""


def scan_cpp_ops(source: bytes | str, *, dialect: str = "cpp"):
    from goodfence.langs._cpp_scan import scan_cpp_ops as scan
    return scan(source, dialect=dialect)


def cpp_facts(
    rel: str, source: str | bytes, blob: RawBlob | None, *, production: bool = False, dialect: str | None = None,
) -> BlobFacts:
    if dialect is None:
        dialect = cpp_dialect(rel)
    elif dialect not in ("c", "cpp"):
        raise ValueError("dialect must be 'c' or 'cpp'")
    key = None
    if blob is not None and active_blob_cache() is not None:
        profile = "production" if production else "layers"
        context = BlobKeyContext("cpp", posixpath.splitext(rel)[1], dialect, profile, blob[1])
        key = compute_blob_cache_key(context, blob[0])

    def extract() -> BlobFacts:
        raw = blob[0] if blob is not None else source
        ops, errors = scan_cpp_ops(raw, dialect=dialect)
        count = macros = 0
        functions = suppressions = graph = ()
        if production:
            text = source.decode(errors="replace") if isinstance(source, bytes) else source
            funcs, count, macros, hits, graph = _structural(rel, text, dialect)
            suppressions = tuple(SuppressionFact(h.line, h.kind, h.lint) for h in hits)
            functions = tuple(FunctionFact(
                f.fn_id[len(rel):], f.line, f.body_tokens,
                tuple(StatementFact(s.key, s.token_count, s.norm_tokens) for s in f.stmts),
            ) for f in funcs)
        facts = BlobFacts(count, macros, False, functions, suppressions, (), graph, ops, errors)
        if any(err.cause.endswith("-cap") for err in errors):
            raise _Uncacheable(facts)
        return facts

    try:
        return get_or_extract_blob_facts(key, extract, expected_text=source if isinstance(source, str) else None)
    except _Uncacheable as exc:
        return exc.args[0]


_SPOOL_BYTES = 256 << 20
_SPOOL_KEYS = 100_000
_CACHE_ERRORS = (OSError, ValueError, OverflowError)


class _Spool:
    """Keep only frame locations in memory. Discard all pending writes on storage failure."""

    def __init__(self, backend):
        self.backend = backend
        self.file = None
        self.index: dict[bytes, tuple[int, int]] = {}
        self.degraded = False
        self.overlay_hits = 0

    def _discard(self):
        self.degraded = True
        self.index.clear()

    def _read(self, key, expected_text=None):
        from goodfence.cache_ir import decode_record
        offset, length = self.index[key]
        try:
            self.file.seek(offset)
            return decode_record(self.file.read(length), key, expected_text=expected_text)
        except _CACHE_ERRORS:
            self._discard()
            return None

    def get(self, key, *, expected_text=None):
        if key not in self.index:
            return self.backend.get(key, expected_text=expected_text)
        facts = self._read(key, expected_text)
        self.overlay_hits += facts is not None
        return facts

    def put(self, key, facts):
        from goodfence.cache_ir import encode_record
        if self.degraded:
            return
        record = encode_record(key, facts)  # Inadmissible records are individual misses.
        try:
            if self.file is None:
                self.file = tempfile.TemporaryFile()
            offset = self.file.seek(0, 2)
            if (len(self.index) >= _SPOOL_KEYS or offset + len(record) > _SPOOL_BYTES
                    or self.file.write(record) != len(record)):
                return self._discard()
            self.index[key] = offset, len(record)
        except _CACHE_ERRORS:
            self._discard()

    def publish(self):
        for key in self.index:
            if (facts := self._read(key)) is None:
                return
            with suppress(*_CACHE_ERRORS):
                self.backend.put(key, facts)
            del facts


def scan_cpp(
    files: dict[str, str], *, raw_blobs: RawBlobs | None = None,
    layer_facts: dict[str, BlobFacts] | None = None,
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Resolve structural quoted includes only against the live production set."""
    known = {p for p in files if not is_test_path(p)}
    gb = GraphBuilder("cpp")
    replay = BraceReplay()
    staged = {}
    backend = active_blob_cache() if raw_blobs else None
    spool = _Spool(backend) if backend is not None else None

    def visit(rel):
        text = files[rel]
        pkg = _pkg_of(rel)
        if spool is None and layer_facts is None:
            if rel not in known:
                return
            funcs, count, macros, hits, dependencies = _structural(rel, text, cpp_dialect(rel))
            replay.functions.extend(funcs)
            replay.tokens[rel] = count
            replay.macros[rel] = macros
            replay.hits.extend(hits)
        else:
            blob = raw_blobs.get(rel) if raw_blobs is not None else None
            facts = cpp_facts(rel, text, blob, production=rel in known)
            if layer_facts is not None:
                staged[rel] = BlobFacts(0, 0, False, (), (), (), (), facts.layer_ops, facts.errors)
            if rel not in known:
                return
            replay.add(rel, "cpp", pkg, facts)
            dependencies = facts.graph_ops
        gb.add_node(pkg, rel)
        for op in dependencies:
            line, inc = op.args
            tgt = _resolve_include(rel, inc, known)
            if tgt is None:
                gb.add_unresolved(pkg)
            else:
                gb.add_edge(pkg, rel, tgt, dst_pkg=_pkg_of(tgt), at=(rel, line))

    try:
        with blob_cache_scope(spool):
            for rel in sorted(files):
                visit(rel)
            result = replay.result(gb.build())
        if spool is not None:
            spool.publish()
    finally:
        if spool is not None and spool.file is not None:
            with suppress(*_CACHE_ERRORS):
                spool.file.close()
    if layer_facts is not None:
        layer_facts.update(staged)
    return result


_CPP_TEST_MACROS = frozenset({
    "TEST", "TEST_F", "TEST_P", "TYPED_TEST", "TYPED_TEST_P", "TEST_CASE", "SCENARIO", "TEMPLATE_TEST_CASE",
})


def _cpp_preproc_kind(raw: str) -> tuple[str, str]:
    s = raw.lstrip()
    if not s.startswith("#"):
        return "", ""
    s = s[1:].lstrip()
    for kw in ("ifdef", "ifndef", "endif", "elif", "else", "if"):
        if s.startswith(kw) and (len(s) == len(kw) or not (s[len(kw)].isalnum() or s[len(kw)] == "_")):
            return kw, s[len(kw) :].strip()
    return "", ""


def analyze_cpp_tests(toks) -> list[tuple[str, int, int, list[tuple[str, str, int, str]], bool]]:
    """Extract C/C++ test-integrity records `(fn_name, fn_line, asserts, raw_hits, skipped)`."""
    from goodfence.langs._cfamily_lex import lex_cfamily
    from goodfence.script_ratchet import (
        canon_ident, delim_closes, ti_check_assert_args, ti_eval_const_bool, ti_is_brace_empty,
        ti_split_commas, ti_truncate_brace_return, ti_walk_brace_body,
    )
    n, closes, records, i = len(toks), delim_closes(toks), [], 0
    while i < n:
        if toks[i].kind == "IDENT" and canon_ident(toks[i].raw, "cpp") in _CPP_TEST_MACROS and i + 1 < n and toks[i + 1].raw == "(":
            macro, cp = canon_ident(toks[i].raw, "cpp"), closes.get(i + 1, i + 1)
            if cp > i + 1 and cp + 1 < n and toks[cp + 1].raw == "{":
                cb = closes.get(cp + 1, cp + 1)
                args = ti_split_commas(toks[i + 2 : cp])
                if not any(p and p[0].kind == "IDENT" and canon_ident(p[0].raw, "cpp").startswith("DISABLED_") for p in args[:2]):
                    if macro.startswith(("TEST_CASE", "SCENARIO", "TEMPLATE_TEST_CASE")):
                        fn_name = args[0][0].raw.strip('"') if args and args[0] else f"{macro}@L{toks[i].line}"
                    else:
                        parts = [canon_ident(p[0].raw, "cpp") for p in args[:2] if p and p[0].kind == "IDENT"]
                        fn_name = ".".join(parts) if parts else f"{macro}@L{toks[i].line}"
                    body = toks[cp + 2 : cb] if cb > cp + 1 else ()
                    eff = ti_truncate_brace_return(body, delim_closes(body), "cpp")
                    if ti_is_brace_empty(eff, "cpp"):
                        a_cnt, hits = 0, [(fn_name, "empty", toks[i].line, "{}")]
                    else:
                        def _on_tok(k, cl, hlist, asserts, _eff=eff, _fn=fn_name):
                            m, t = len(_eff), _eff[k]
                            if t.kind == "PREPROC":
                                kw, rest = _cpp_preproc_kind(t.raw)
                                if kw == "if" and rest and ti_eval_const_bool([x for x in lex_cfamily(rest, cpp_raw_strings=True) if x.kind != "COMMENT"], "cpp") is False:
                                    hlist.append((_fn, "dead-guard", t.line, "#if 0"))
                                    depth, j = 1, k + 1
                                    while j < m and depth > 0:
                                        if _eff[j].kind == "PREPROC":
                                            pkw, _ = _cpp_preproc_kind(_eff[j].raw)
                                            if pkw in ("if", "ifdef", "ifndef"):
                                                depth += 1
                                            elif pkw == "endif":
                                                depth -= 1
                                            elif depth == 1 and pkw in ("else", "elif"):
                                                return j
                                        j += 1
                                    return j
                                return None
                            if t.kind == "IDENT" and k + 1 < m and _eff[k + 1].raw == "(":
                                name = canon_ident(t.raw, "cpp")
                                if name.startswith(("EXPECT_", "ASSERT_", "REQUIRE", "CHECK")) or name in ("assert", "FAIL", "ADD_FAILURE"):
                                    asserts[0] += 1
                                    if (acp := cl.get(k + 1, k + 1)) > k + 1:
                                        ti_check_assert_args(
                                            _fn, t.line, name, name, ti_split_commas(_eff[k + 2 : acp]), "cpp",
                                            frozenset({"EXPECT_TRUE", "ASSERT_TRUE", "REQUIRE", "CHECK", "assert"}),
                                            frozenset({"EXPECT_FALSE", "ASSERT_FALSE", "REQUIRE_FALSE", "CHECK_FALSE"}),
                                            frozenset({"EXPECT_EQ", "ASSERT_EQ", "EXPECT_STREQ", "ASSERT_STREQ", "REQUIRE_EQ", "CHECK_EQ"}), hlist,
                                        )
                            return None
                        a_cnt, hits = ti_walk_brace_body(fn_name, eff, "cpp", _on_tok)
                    records.append((fn_name, toks[i].line, a_cnt, hits, False))
                i = cb + 1
                continue
        i += 1
    return records
