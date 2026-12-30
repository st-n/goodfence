"""File-size limits, dated waiver expiry enforcement, and 7-language lexing diff test-skip detector."""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Mapping, Sequence
import ast
from contextlib import contextmanager
import contextvars
import io
import re
import tokenize
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from goodfence.cycles import evaluate_scan_warnings as evaluate_scan_warnings
from goodfence.langs._cfamily import Tok, lex_cfamily, match_delim
from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS
from goodfence.langs._cfamily_literals import EXTRA_WS, csharp_identifier, js_identifier
from goodfence.langs._rust_syntax import _ident as _rust_ident
from goodfence.langs.cpp import CPP_EXTS, cpp_dialect
from goodfence.langs.csharp import CSHARP_EXTS, _qualified_name, attribute_name_start
from goodfence.langs.jsts import JSTS_EXTS, JSX_EXTS, jsts_computed_members, jsts_direct_str_literals
from goodfence.langs.mobile import MOBILE_EXTS, swift_calls
from goodfence.langs.python import (
    PYTHON_EXTS, _SKIP_NAMES, decode_python_skip_source, normalize_bare_cr_with_map, py_311_ident_feed, tokenized_without_skip_names,
)
from goodfence.langs.rust import RustToken, lex_rust
from goodfence.model import Finding
from goodfence.script_ratchet import (
    JS_CALLS, JS_GLOBALS, JS_ROOTS, SkipBindings, added_line_numbers, canon_ident,
    delim_closes, has_reproducer, join_cpp_splices, jsts_header_end, parse_jsts_callee,
)
from goodfence.policy_layers import (
    DEFAULT_HARD_FAIL_LINES as DEFAULT_HARD_FAIL_LINES,
    DEFAULT_WARN_LINES as DEFAULT_WARN_LINES,
    PY_PREFIX_KW,
    evaluate_file_sizes as evaluate_file_sizes,
    has_allow_module_level_true,
    read_py_callee,
)
from goodfence.waivers import (
    NON_WAIVABLE_RULES as NON_WAIVABLE_RULES,
    WAIVERS_REL as WAIVERS_REL,
    Waiver as Waiver,
    apply_waivers_tracked as apply_waivers_tracked,
    load_and_check_waivers as load_and_check_waivers,
)

_BARE_CR_RE = re.compile(r"\r(?!\n)")
_LEXED_EXTS = PYTHON_EXTS | CSHARP_EXTS | MOBILE_EXTS | {".rs"} | JSTS_EXTS | CPP_EXTS
_LEXED_CAPTURE: contextvars.ContextVar[dict[str, tuple[str, Sequence[Any], set[int] | None, list[_SkipHit]]] | None] = (
    contextvars.ContextVar("_goodfence_lexed_capture", default=None)
)


@contextmanager
def capture_lexed_head():
    """Capture single-pass lexed tokens during `scan_diff_test_skips` without altering its call signature."""
    buf: dict[str, tuple[str, Sequence[Any], set[int] | None, list[_SkipHit]]] = {}
    tok = _LEXED_CAPTURE.set(buf)
    try:
        yield buf
    finally:
        _LEXED_CAPTURE.reset(tok)


def merge_compression_warnings(
    target: list[Finding], proposed: list[Finding], counts: Mapping[str, int], fail_lines: int,
) -> list[Finding]:
    """Keep one warning per path, preferring tighter limits and deferring to physical failures."""
    warnings = {f.file: f for f in target if counts.get(f.file, 0) <= fail_lines}
    warnings.update((f.file, f) for f in proposed)
    return list(warnings.values())


# ---------------------------------------------------------------------------
# 7-language lexing diff test-skip detector
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _SkipHit:
    label: str
    lines: frozenset[int] | None  # None covers the entire file.
    snippet: str
    exempt: bool
    supports_reproducer: bool = True
    identity: tuple[bytes, ...] = (b"",)
    group_members: tuple[tuple[bytes, bytes], ...] = ()


def _make_hit(
    bindings: SkipBindings, start: int, mode: str, span: Sequence[Any], label: str, exempt: bool, *,
    covered: list[tuple[int, str]], snippet: str | None = None, use_end_line: bool = False,
    supports_reproducer: bool = True,
) -> _SkipHit:
    covered.append((start, mode))
    return _SkipHit(
        label, _token_lines(span, use_end_line=use_end_line),
        _snippet_from_tokens(span) if snippet is None else snippet, exempt,
        supports_reproducer=supports_reproducer,
        identity=(b"",) if exempt else bindings.key(start, span, mode=mode),
        group_members=bindings.exempt_group_members(start, span, mode=mode) if exempt else (),
    )


def _synthesize_source(added_lines: list[tuple[int, str]]) -> str:
    if not added_lines:
        return ""
    max_ln = max(ln for ln, _ in added_lines)
    buf = [""] * max_ln
    for ln, txt in added_lines:
        if 1 <= ln <= max_ln:
            buf[ln - 1] = txt
    return "\n".join(buf) + "\n"


def _match_rust_delim(toks: list[RustToken], open_idx: int) -> int:
    open_ch = toks[open_idx].raw
    close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
    depth = 0
    for idx in range(open_idx, len(toks)):
        depth += (toks[idx].raw == open_ch) - (toks[idx].raw == close_ch)
        if depth == 0:
            return idx
    return len(toks) - 1


def _has_reproducer_in_str_tokens(toks: list[Tok] | list[RustToken], *, stop_at_brace: bool = False) -> bool:
    """Checks for `reproducer:` strictly inside string literal tokens (never comments or test bodies)."""
    brace_depth = 0
    for tok in toks:
        if stop_at_brace:
            if tok.raw == "{":
                brace_depth += 1
                continue
            if tok.raw == "}":
                brace_depth = max(0, brace_depth - 1)
                continue
            if brace_depth > 0:
                continue
        if tok.kind == "STR" and has_reproducer(tok.raw):
            return True
    return False


def _snippet_from_tokens(toks: Sequence[Tok] | Sequence[RustToken]) -> str:
    return " ".join(t.raw for t in toks)[:80]


def _token_lines(toks: Sequence[Tok] | Sequence[RustToken], *, use_end_line: bool = False) -> frozenset[int]:
    if use_end_line:
        return frozenset(ln for t in toks for ln in range(t.line, max(t.line, t.end) + 1))
    return frozenset(ln for t in toks for ln in range(t.line, t.line + t.raw.count("\n") + 1))


def _split_top_level_commas(toks: Sequence[Any]) -> list[list[Any]]:
    parts: list[list[Any]] = []
    cur: list[Any] = []
    depth = 0
    for tok in toks:
        r = tok.raw
        if r in ("(", "[", "{"):
            depth += 1
        elif r in (")", "]", "}"):
            depth = max(0, depth - 1)
        if r == "," and depth == 0:
            if cur:
                parts.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        parts.append(cur)
    return parts


def _read_dotted_ident(
    toks: Sequence[Tok], start: int, canon: Callable[[str], str] | None = None,
) -> tuple[tuple[str, ...], int]:
    """Reads `IDENT (. IDENT)*` starting at `start`; returns `(chain, next_index)`."""
    n = len(toks)
    if start >= n or toks[start].kind != "IDENT":
        return (), start
    norm = canon or (lambda s: s)
    names = [norm(toks[start].raw)]
    j = start + 1
    while j + 1 < n and toks[j].raw == "." and toks[j + 1].kind == "IDENT":
        names.append(norm(toks[j + 1].raw))
        j += 2
    return tuple(names), j


_PY_FSTRING_STR = frozenset(t for t in (
    getattr(tokenize, "FSTRING_START", None),
    getattr(tokenize, "FSTRING_MIDDLE", None),
    getattr(tokenize, "FSTRING_END", None),
) if t is not None)


def _scan_python_skips(
    src: str, *, active_out: list[frozenset[bytes]] | None = None, lex_out: list[Any] | None = None,
) -> list[_SkipHit]:
    """Tokenizes Python source via `tokenize` (incl. 3.12+ f-strings) and matches structural skip forms."""
    src = src.removeprefix("\ufeff")
    if active_out is None and lex_out is None and tokenized_without_skip_names(src):
        return []
    scan_src, phys_to_lf = normalize_bare_cr_with_map(src)
    toks: list[Tok] = []
    line_starts: set[int] = set()
    at_start = True
    feed = py_311_ident_feed(scan_src)
    lines = scan_src.split("\n") if feed != scan_src else None
    try:
        tokens = tokenize.generate_tokens(io.StringIO(feed).readline)
        if active_out is None and lex_out is None and scan_src.isascii() and not any(name in scan_src for name in _SKIP_NAMES):
            # Cache hits provide no proof that tokenize succeeded. Drain the
            # stream to preserve the fail-closed handling below.
            deque(tokens, maxlen=0)
            return []
        for t in tokens:
            if t.type == tokenize.NEWLINE:
                at_start = True
                continue
            if t.type in (tokenize.COMMENT, tokenize.NL, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER):
                continue
            raw = lines[t.start[0] - 1][t.start[1] : t.end[1]] if lines is not None and t.type == tokenize.NAME else t.string
            if t.type == tokenize.STRING or t.type in _PY_FSTRING_STR:
                kind = "STR"
            elif t.type == tokenize.NAME and (lines is None or raw.isidentifier()):
                kind = "IDENT"
            else:
                kind = "OP"
            if at_start:
                line_starts.add(len(toks))
                at_start = False
            toks.append(Tok(kind, raw, phys_to_lf[t.start[0]] if phys_to_lf else t.start[0], t.start[1],
                            phys_to_lf[t.end[0]] if phys_to_lf else t.end[0]))
    except (tokenize.TokenError, SyntaxError, UnicodeDecodeError):
        try:
            ast.parse(src)
        except (SyntaxError, RecursionError):
            pass
        else:
            return [_SkipHit(
                "Python tokenization failed", None,
                "valid Python source could not be scanned for test skips", False, supports_reproducer=False,
            )]

    py_canon = lambda s: canon_ident(s, "python")
    bindings = SkipBindings(toks, "python", line_starts=line_starts)
    n = len(toks)
    skip_decorator_chains = {
        ("mark", "skip"), ("mark", "skipif"), ("mark", "xfail"),
        ("unittest", "skip"), ("unittest", "skipIf"), ("unittest", "skipUnless"),
        ("unittest", "expectedFailure"),
    }

    imported_skip_decs: set[str] = set()
    imported_skip_calls: set[str] = set()
    imported_mark_names: set[str] = set()
    imported_skiptest: set[str] = set()
    import_spans: list[tuple[int, int]] = []

    # Pass 1: collect imported skip symbols & simple module-level aliases
    k = 0
    while k < n:
        if toks[k].kind == "IDENT" and toks[k].raw == "from":
            mod_start = k + 1
            while mod_start < n and toks[mod_start].raw == ".":
                mod_start += 1
            mod_chain, imp_idx = _read_dotted_ident(toks, mod_start, py_canon)
            if imp_idx < n and toks[imp_idx].kind == "IDENT" and toks[imp_idx].raw == "import":
                j = imp_idx + 1
                in_paren = j < n and toks[j].raw == "("
                if in_paren:
                    end_p = match_delim(toks, j)
                    items_toks = toks[j + 1 : end_p]
                    span_end = end_p + 1
                else:
                    # Read `name [as alias] (, name [as alias])*`
                    end_j = j
                    while end_j < n and toks[end_j].kind == "IDENT":
                        end_j += 1
                        if end_j + 1 < n and toks[end_j].kind == "IDENT" and toks[end_j].raw == "as" and toks[end_j + 1].kind == "IDENT":
                            end_j += 2
                        if end_j < n and toks[end_j].raw == ",":
                            end_j += 1
                            continue
                        break
                    items_toks = toks[j:end_j]
                    span_end = end_j
                import_spans.append((k, span_end))
                mod_name = ".".join(mod_chain)
                for item in _split_top_level_commas(items_toks):
                    if not item or item[0].kind != "IDENT":
                        continue
                    orig = py_canon(item[0].raw)
                    local = py_canon(item[2].raw) if len(item) >= 3 and item[1].raw == "as" and item[2].kind == "IDENT" else orig
                    if mod_name == "unittest" or mod_name.startswith("unittest."):
                        if orig in ("skip", "skipIf", "skipUnless", "expectedFailure"):
                            imported_skip_decs.add(local)
                        elif orig == "SkipTest":
                            imported_skiptest.add(local)
                    elif mod_name == "pytest" or mod_name.startswith("pytest."):
                        if orig in ("skip", "xfail"):
                            imported_skip_calls.add(local)
                        elif orig == "mark":
                            imported_mark_names.add(local)
                k = span_end
                continue
        if (
            toks[k].kind == "IDENT"
            and k + 2 < n
            and toks[k + 1].raw == "="
            and toks[k + 2].kind == "IDENT"
        ):
            rhs_chain, rhs_end = _read_dotted_ident(toks, k + 2, py_canon)
            if rhs_chain[-2:] in skip_decorator_chains and (
                rhs_end >= n or toks[rhs_end].raw != "("
            ):
                imported_skip_decs.add(py_canon(toks[k].raw))
        k += 1

    def _is_skip_chain(chain_t: tuple[str, ...]) -> bool:
        if chain_t[-2:] in skip_decorator_chains:
            return True
        if len(chain_t) >= 2 and chain_t[-2] in imported_mark_names and chain_t[-1] in ("skip", "skipif", "xfail"):
            return True
        return False

    # Match parentheses once, including nested calls and incomplete input.
    # Keep imports and aliases file-wide, then filter whole candidate spans.
    closes, stack = {}, []
    for idx, tok in enumerate(toks):
        if tok.raw == "(":
            stack.append(idx)
        elif tok.raw == ")" and stack:
            closes[stack.pop()] = idx
    import_skip_idx = {idx for lo, hi in import_spans for idx in range(lo, hi)}
    hits: list[_SkipHit] = []
    covered: list[tuple[int, str]] = []
    i = 0
    while i < n:
        if i in import_skip_idx:
            i += 1
            continue
        prefix = toks[i].raw == "@" or (
            toks[i].kind == "IDENT" and toks[i].raw == "raise" and i + 1 < n and (toks[i + 1].kind == "IDENT" or toks[i + 1].raw == "(")
        )
        start = i + int(prefix)
        if start >= n or (not prefix and i and (toks[i - 1].raw == "." or (toks[i].raw == "(" and (
            toks[i - 1].raw in (")", "]") or toks[i - 1].kind == "STR" or (toks[i - 1].kind == "IDENT" and toks[i - 1].raw not in PY_PREFIX_KW)
        )))):
            i += 1
            continue
        parsed_py = read_py_callee(toks, start, n, closes, py_canon)
        if parsed_py is None:
            i += 1
            continue
        chain_t, j = parsed_py
        has_call = j < n and toks[j].raw == "("
        end_idx = closes.get(j, n - 1) if has_call else j - 1

        label = "Python pytest/unittest skip"
        is_exc = chain_t in (("pytest", "skip", "Exception"), ("pytest", "xfail", "Exception")) or (
            len(chain_t) == 2 and chain_t[0] in imported_skip_calls and chain_t[1] == "Exception"
        )
        if toks[i].raw == "@":
            skip = _is_skip_chain(chain_t) or (len(chain_t) == 1 and chain_t[0] in imported_skip_decs)
        elif prefix:
            skip = chain_t[-1] == "SkipTest" or (len(chain_t) == 1 and chain_t[0] in imported_skiptest) or is_exc
            label = "Python pytest.skip()" if is_exc else "Python unittest.SkipTest"
        else:
            direct = has_call and (
                chain_t in (("pytest", "skip"), ("pytest", "xfail"))
                or (len(chain_t) == 1 and chain_t[0] in imported_skip_calls)
                or (len(chain_t) >= 2 and chain_t[-1] in ("skipTest", "SkipTest"))
                or (len(chain_t) == 1 and chain_t[0] in imported_skiptest)
            )
            skip = direct or _is_skip_chain(chain_t)
            if direct:
                label = "Python pytest.xfail()" if chain_t == ("pytest", "xfail") else "Python pytest.skip()"
        if not skip:
            i += 1
            continue
        span = toks[i:end_idx + 1]
        arg_slice = toks[j + 1:end_idx] if has_call else ()
        mode = bindings.py_mode(i, toks[i].raw == "@", prefix and toks[i].raw == "raise", has_call and has_allow_module_level_true(arg_slice, py_canon))
        exempt = has_call and _has_reproducer_in_str_tokens(arg_slice)
        hits.append(_make_hit(bindings, i, mode, span, label, exempt, covered=covered, use_end_line=True))
        i = end_idx + 1
    if active_out is not None:
        active_out.append(bindings.active_signatures(covered))
    if lex_out is not None:
        lex_out.append(("python", toks, line_starts))
    return hits


def _rust_attr_ignore_args(inner: list[RustToken]) -> list[RustToken] | None:
    """Returns argument tokens if a Rust attribute body is `ignore` or `cfg_attr(..., ignore...)`."""
    pending = [inner]
    while pending:
        cur = pending.pop()
        if not cur or cur[0].kind not in ("IDENT", "RAW_IDENT"):
            continue
        name = _rust_ident(cur[0])
        if name == "ignore":
            return cur[1:]
        if name == "cfg_attr" and len(cur) >= 3 and cur[1].raw == "(":
            cp = _match_rust_delim(cur, 1)
            pending.extend(reversed(_split_top_level_commas(cur[2:cp])[1:]))
    return None


def _scan_rust_skips(
    src: str, *, active_out: list[frozenset[bytes]] | None = None, lex_out: list[Any] | None = None,
) -> list[_SkipHit]:
    code = [t for t in lex_rust(src) if t.kind != "COMMENT" and not (t.kind == "OP" and t.raw in EXTRA_WS["rs"])]
    bindings = SkipBindings(code, "rust")
    hits: list[_SkipHit] = []
    covered: list[tuple[int, str]] = []
    n = len(code)
    i = 0
    while i < n:
        if code[i].raw == "#":
            inner_attr = i + 2 < n and code[i + 1].raw == "!" and code[i + 2].raw == "["
            bracket = i + 2 if inner_attr else i + 1
            if inner_attr or (bracket < n and code[bracket].raw == "["):
                cb = _match_rust_delim(code, bracket)
                ignore_args = _rust_attr_ignore_args(code[bracket + 1 : cb])
                if ignore_args is not None:
                    mode = "enclosing_attr" if inner_attr else "next"
                    hits.append(_make_hit(
                        bindings, i, mode, code[i : cb + 1], "Rust #[ignore]",
                        _has_reproducer_in_str_tokens(ignore_args), covered=covered,
                    ))
                i = cb + 1
                continue
        i += 1
    if active_out is not None:
        active_out.append(bindings.active_signatures(covered))
    if lex_out is not None:
        lex_out.append(("rust", code, None))
    return hits


_JSTS_SKIP_CALLS = JS_CALLS
_JSTS_SKIP_MEMBERS = ("skip", "skipIf", "todo", "only")
# Sound prefilter: run the lexer on any skip name, \u/\x escape, or root/global + `[`.
_JSTS_SKIP_HINT = re.compile("|".join((*JS_CALLS, *_JSTS_SKIP_MEMBERS)) + r"|\\[ux]")
_JSTS_COMPUTED_ROOT = re.compile(r"\b(?:" + "|".join((*JS_ROOTS, *JS_GLOBALS)) + r")\b")


def _jsts_has_direct_reproducer(arg_toks: Sequence[Tok]) -> bool:
    """Accept `reproducer:` only in a literal that is itself a direct call argument."""
    return any(has_reproducer(lit) for lit in jsts_direct_str_literals(arg_toks))


def _scan_jsts_skips(
    src: str, *, jsx: bool = False, typescript: bool = False,
    active_out: list[frozenset[bytes]] | None = None, lex_out: list[Any] | None = None,
) -> list[_SkipHit]:
    if active_out is None and lex_out is None and not (_JSTS_SKIP_HINT.search(src) or ("[" in src and _JSTS_COMPUTED_ROOT.search(src))):
        return []
    expressions: list[list[Tok]] = []
    code = [
        t
        for t in lex_cfamily(
            src, template_strings=True, single_quote_string=True, js_regex_literals=True, jsx=jsx,
            typescript=typescript, template_expressions=expressions,
        )
        if t.kind != "COMMENT"
    ]
    if lex_out is not None:
        lex_out.append(("jsts", code, None))
    assertions = typescript and not jsx
    hits = _jsts_skip_tokens(code, expressions, typescript=typescript, assertions=assertions, active_out=active_out)
    for expression in expressions:
        hits.extend(_jsts_skip_tokens(expression, expressions, typescript=typescript, assertions=assertions))
    return hits


def _jsts_skip_tokens(
    code: list[Tok],
    expressions: Sequence[Sequence[Tok]] = (),
    *,
    typescript: bool = False,
    assertions: bool = False,
    active_out: list[frozenset[bytes]] | None = None,
) -> list[_SkipHit]:
    eval_bracket = lambda br, cb, names: jsts_computed_members(code, br, cb, names, expressions)
    decode_str = lambda tok: next(iter(jsts_direct_str_literals([tok])), None)
    closes = delim_closes(code)
    bindings = SkipBindings(
        code, "jsts", typescript=typescript, assertions=assertions, eval_bracket=eval_bracket, decode_str=decode_str,
    )
    hits: list[_SkipHit] = []
    covered: list[tuple[int, str]] = []
    js_cache: dict = {}
    n = len(code)
    i = 0
    while i < n:
        start = i
        i += 1
        parsed = parse_jsts_callee(code, start, closes, typescript, assertions, eval_bracket, js_cache)
        if parsed is None:
            continue
        ident, this, simple, members, calls, tagged, j = parsed
        names = ("skip",) if this else _JSTS_SKIP_MEMBERS
        has_call = bool(calls) or tagged is not None
        if not (simple or any(m in names for m in members)) or (not has_call and (this or "todo" not in members)):
            continue
        focused = "only" in members or (simple and not ident.startswith("x"))
        exempt = not focused and any(_jsts_has_direct_reproducer(code[lo + 1:hi]) for lo, hi in calls)
        # Bind against the full declaration index, but attribute edits only to header tokens.
        header = code[start:jsts_header_end(code, calls, j, closes)]
        label = "JS/TS this.skip()" if this else "JS/TS test.skip/.only/xit"
        hits.append(_make_hit(
            bindings, start, "enclosing", header, label, exempt, covered=covered, supports_reproducer=not focused,
        ))
        args = calls[0][0] + 1 if calls else j
        i = next((k + 1 for k in range(args, j) if code[k].raw in ("{", "=>")), j)
    if active_out is not None:
        active_out.append(bindings.active_signatures(covered))
    return hits


def _scan_csharp_skips(
    src: str, *, active_out: list[frozenset[bytes]] | None = None, lex_out: list[Any] | None = None,
) -> list[_SkipHit]:
    code = [t for t in lex_cfamily(src, csharp_strings=True, preproc_lines=True) if t.kind not in ("COMMENT", "PREPROC")]
    bindings = SkipBindings(code, "csharp")
    hits: list[_SkipHit] = []
    covered: list[tuple[int, str]] = []
    skip_param_attrs = {"Fact", "Theory", "InlineData", "MemberData", "ClassData"}
    n = len(code)
    i = 0
    while i < n:
        if code[i].raw == "[":
            cb = match_delim(code, i)
            inner = code[attribute_name_start(code, i + 1, cb) : cb]
            for attr in _split_top_level_commas(inner):
                name, arg_pos = _qualified_name(attr, 0)
                if not name:
                    continue
                head = name.rsplit(".", 1)[-1].removesuffix("Attribute")
                has_args = arg_pos < len(attr) and attr[arg_pos].raw == "("
                arg_toks = attr[arg_pos + 1 : match_delim(attr, arg_pos)] if has_args else []
                is_skip = head in ("Ignore", "Explicit") or (
                    head in skip_param_attrs
                    and has_args
                    and any(
                        arg_toks[k].kind == "IDENT"
                        and csharp_identifier(arg_toks[k].raw) == "Skip"
                        and k + 1 < len(arg_toks)
                        and arg_toks[k + 1].raw == "="
                        for k in range(len(arg_toks))
                    )
                )
                if is_skip:
                    hits.append(_make_hit(
                        bindings, i, "next", [code[i], *attr, code[cb]],
                        "C# [Ignore] / [Explicit] / [Fact(Skip=...)]",
                        _has_reproducer_in_str_tokens(arg_toks), covered=covered, snippet=_snippet_from_tokens(attr),
                    ))
            i = cb + 1
            continue

        # `Assert.Ignore(...)` / `Assert.Inconclusive(...)`
        if code[i].kind == "IDENT" and (i == 0 or code[i - 1].raw != "."):
            chain, j = _read_dotted_ident(code, i, csharp_identifier)
            if len(chain) >= 2 and chain[-2] == "Assert" and chain[-1] in ("Ignore", "Inconclusive") and j < n and code[j].raw == "(":
                cp = match_delim(code, j)
                hits.append(_make_hit(
                    bindings, i, "enclosing", code[i : cp + 1], "C# Assert.Ignore/Inconclusive",
                    _has_reproducer_in_str_tokens(code[j + 1 : cp]), covered=covered,
                ))
                i = cp + 1
                continue
        i += 1
    if active_out is not None:
        active_out.append(bindings.active_signatures(covered))
    if lex_out is not None:
        lex_out.append(("csharp", code, None))
    return hits


def _scan_cpp_skips(
    src: str, *, dialect: str = "cpp", active_out: list[frozenset[bytes]] | None = None, lex_out: list[Any] | None = None,
) -> list[_SkipHit]:
    all_toks = [t for t in lex_cfamily(src, cpp_raw_strings=(dialect != "c"), preproc_lines=True) if t.kind != "COMMENT"]
    code = join_cpp_splices([t for t in all_toks if t.kind != "PREPROC"], src)
    bindings = SkipBindings(code, "cpp")
    hits: list[_SkipHit] = []
    covered: list[tuple[int, str]] = []
    gtest_macros = frozenset({"TEST", "TEST_F", "TEST_P", "TYPED_TEST", "TYPED_TEST_P"})
    n = len(code)
    i = 0
    while i < n:
        ident = canon_ident(code[i].raw, "cpp") if code[i].kind == "IDENT" else ""
        if ident == "GTEST_SKIP" and i + 1 < n and code[i + 1].raw == "(":
            cp = match_delim(code, i + 1)
            end = cp + 1
            if end < n and code[end].raw == "<<":
                while end < n and code[end].raw not in (";", "}", ")", "]"):
                    if code[end].raw in ("(", "{", "["):
                        end = match_delim(code, end)
                    end += 1
                if end < n and code[end].raw == ";":
                    end += 1
            span_toks = code[i:end]
            hits.append(_make_hit(
                bindings, i, "enclosing", span_toks, "C/C++ DISABLED_ / GTEST_SKIP",
                _has_reproducer_in_str_tokens(span_toks), covered=covered,
            ))
            i = cp + 1
            continue
        if ident in gtest_macros and i + 1 < n and code[i + 1].raw == "(":
            cp = match_delim(code, i + 1)
            arg_parts = _split_top_level_commas(code[i + 2 : cp])
            has_disabled = any(
                part and part[0].kind == "IDENT" and canon_ident(part[0].raw, "cpp").startswith("DISABLED_")
                for part in arg_parts[:2]
            )
            if has_disabled:
                hits.append(_make_hit(
                    bindings, i, "enclosing", code[i : cp + 1], "C/C++ DISABLED_ / GTEST_SKIP",
                    False, covered=covered, supports_reproducer=False,
                ))
            i = cp + 1
            continue
        i += 1
    if active_out is not None:
        active_out.append(bindings.active_signatures(covered))
    if lex_out is not None:
        lex_out.append(("cpp", join_cpp_splices(all_toks, src), None))
    return hits


def _match_swift_xctskip(code: Sequence[Tok], i: int, closes, inner, mob_canon: Callable[[str], str]) -> tuple[int, int] | None:
    n = len(code)
    is_xct = lambda k: k < n and code[k].kind == "IDENT" and mob_canon(code[k].raw) in ("XCTSkip", "XCTSkipIf", "XCTSkipUnless")
    is_init = lambda k: k + 1 < n and code[k].raw == "." and code[k + 1].kind == "IDENT" and mob_canon(code[k + 1].raw) == "init"
    if code[i].raw == "(":
        outer = closes[i]
        if not is_xct(inner[i]) or outer <= i + 1 or outer >= n or code[outer].raw != ")": return None
        lo, hi = i + 1, outer
        while lo + 1 < hi and code[lo].raw == "(" and closes[lo] == hi - 1: lo, hi = lo + 1, hi - 1
        if not is_xct(lo) or (lo + 3 if lo + 2 < hi and is_init(lo + 1) else lo + 1) != hi: return None
        call_pos = outer + 1
    elif is_xct(i): call_pos = i + 3 if i + 2 < n and is_init(i + 1) else i + 1
    else: return None
    if call_pos + 1 < n and is_init(call_pos): call_pos += 2
    return (call_pos + 1, closes[call_pos]) if call_pos < n and code[call_pos].raw == "(" else None


def _scan_swift_kotlin_skips(
    src: str, *, is_swift: bool, active_out: list[frozenset[bytes]] | None = None, lex_out: list[Any] | None = None,
) -> list[_SkipHit]:
    lang = "swift" if is_swift else "kotlin"
    mob_canon = lambda s: canon_ident(s, lang)
    toks = lex_cfamily(src, nested_block_comments=True, swift_strings=is_swift, kotlin_strings=not is_swift)
    code = [t for t in toks if t.kind != "COMMENT"]
    calls = swift_calls(code) if is_swift else ([], [])
    bindings = SkipBindings(code, lang)
    hits: list[_SkipHit] = []
    covered: list[tuple[int, str]] = []
    n = len(code)
    i = 0
    while i < n:
        if code[i].raw == "@":
            pos = i + 1
            if not is_swift and pos + 1 < n and code[pos].kind == "IDENT" and code[pos + 1].raw == ":":
                pos += 2
            if not is_swift and pos < n and code[pos].raw == "[":
                cb = match_delim(code, pos)
                k = pos + 1
                while k < cb:
                    if code[k].kind != "IDENT":
                        k = min(match_delim(code, k), cb) + 1 if code[k].raw in ("(", "[", "{") else k + 1
                        continue
                    chain, j = _read_dotted_ident(code, k, mob_canon)
                    head = chain[-1] if chain else ""
                    if j < cb and code[j].raw == "(":
                        cp = min(match_delim(code, j), cb)
                        item_end, arg_toks = cp, code[j + 1 : cp]
                    else:
                        item_end, arg_toks = j - 1, []
                    if head in ("Ignore", "Disabled"):
                        hits.append(_make_hit(
                            bindings, i, "next", [code[i], code[pos], *code[k : item_end + 1], code[cb]],
                            "Swift/Kotlin test skip", _has_reproducer_in_str_tokens(arg_toks), covered=covered,
                        ))
                    k = item_end + 1
                i = cb + 1
                continue
            if pos < n and code[pos].kind == "IDENT":
                chain, j = _read_dotted_ident(code, pos, mob_canon)
                head = chain[-1] if chain else ""
                if head in ("Ignore", "Disabled"):
                    end_idx, arg_toks = (match_delim(code, j), []) if j < n and code[j].raw == "(" else (j - 1, [])
                    if end_idx >= j:
                        arg_toks = code[j + 1 : end_idx]
                    hits.append(_make_hit(
                        bindings, i, "next", code[i : end_idx + 1], "Swift/Kotlin test skip",
                        _has_reproducer_in_str_tokens(arg_toks), covered=covered,
                    ))
                    i = end_idx + 1
                    continue
                if is_swift and head in ("Test", "Suite") and j < n and code[j].raw == "(":
                    cp = match_delim(code, j)
                    arg_toks = code[j + 1 : cp]
                    for k in range(len(arg_toks) - 1):
                        if arg_toks[k].raw == "." and arg_toks[k + 1].kind == "IDENT" and mob_canon(arg_toks[k + 1].raw) == "disabled":
                            dis_args = arg_toks[k + 3 : match_delim(arg_toks, k + 2)] if k + 2 < len(arg_toks) and arg_toks[k + 2].raw == "(" else []
                            hits.append(_make_hit(
                                bindings, i, "next", code[i : cp + 1], "Swift @Test(.disabled)",
                                _has_reproducer_in_str_tokens(dis_args), covered=covered,
                            ))
                            break
                    i = cp + 1
                    continue
        if is_swift and (xct := _match_swift_xctskip(code, i, *calls, mob_canon)) is not None:
            arg_lo, cp = xct
            hits.append(_make_hit(
                bindings, i, "enclosing", code[i : cp + 1], "Swift/Kotlin test skip",
                _has_reproducer_in_str_tokens(code[arg_lo:cp]), covered=covered,
            ))
            i = cp + 1
            continue
        i += 1
    if active_out is not None:
        active_out.append(bindings.active_signatures(covered))
    if lex_out is not None:
        lex_out.append((lang, code, None))
    return hits


def _lex_file_skips(
    ext: str, src: str, *, rel: str, active_out: list[frozenset[bytes]] | None = None, lex_out: list[Any] | None = None,
) -> list[_SkipHit]:
    if ext in PYTHON_EXTS:
        return _scan_python_skips(src, active_out=active_out, lex_out=lex_out)
    if ext == ".rs":
        return _scan_rust_skips(src, active_out=active_out, lex_out=lex_out)
    if ext in JSTS_EXTS:
        return _scan_jsts_skips(src, jsx=ext in JSX_EXTS, typescript=ext in TYPESCRIPT_EXTS, active_out=active_out, lex_out=lex_out)
    if ext in CSHARP_EXTS:
        return _scan_csharp_skips(src, active_out=active_out, lex_out=lex_out)
    if ext in CPP_EXTS:
        return _scan_cpp_skips(src, dialect=cpp_dialect(rel), active_out=active_out, lex_out=lex_out)
    if ext in MOBILE_EXTS:
        return _scan_swift_kotlin_skips(src, is_swift=ext == ".swift", active_out=active_out, lex_out=lex_out)
    return []


def _decode_skip_hits(
    rel: str, ext: str, raw: str | bytes, lexed: bool, *,
    scan: bool = True, keep_exempt: bool = False, active_out: list[frozenset[bytes]] | None = None,
    lex_out: list[Any] | None = None,
) -> tuple[str | None, list[_SkipHit]]:
    bad = False
    if isinstance(raw, bytes):
        if not lexed and b"\r" not in raw:
            return None, []
        try:
            src, bad = decode_python_skip_source(raw) if ext in PYTHON_EXTS else (
                raw.decode("utf-8", errors="replace" if lexed else "strict"), False
            )
        except UnicodeDecodeError:
            return None, []
    else:
        src = raw
    if not scan or not lexed:
        return src, []
    if bad:
        return src, [_SkipHit(
            "Python unsupported coding cookie", None,
            "non-UTF-8 coding cookie cannot be verified for test skips", False, supports_reproducer=False,
        )]
    hits = _lex_file_skips(ext, src, rel=rel, active_out=active_out, lex_out=lex_out)
    return src, [h for h in hits if not h.exempt or (keep_exempt and h.group_members)]


def scan_diff_test_skips(
    added_lines_by_file: dict[str, list[tuple[int, str]]],
    *,
    head_sources: Mapping[str, str | bytes] | None = None,
    base_sources: Mapping[str, str | bytes] | None = None,
    lexed_head: dict[str, tuple[str, Sequence[Any], set[int] | None, list[_SkipHit]]] | None = None,
) -> list[Finding]:
    """Checks changed files for bare CRs and enforces symmetric diff + multiset test-skip ratchets."""
    if lexed_head is None:
        lexed_head = _LEXED_CAPTURE.get()
    findings: list[Finding] = []
    sources = head_sources or {}
    meta = base_sources.get("\x00meta") if base_sources is not None else None
    origin, deleted_base = meta if isinstance(meta, tuple) else ({}, {})
    removed_active: frozenset[bytes] | None = None

    def _get_removed_active() -> frozenset[bytes]:
        nonlocal removed_active
        if removed_active is not None: return removed_active
        rem: set[bytes] = set()
        if base_sources is not None:
            for p, rb in (*((k, v) for k, v in base_sources.items() if k != "\x00meta"), *deleted_base.items()):
                bp = origin.get(p, p); be = Path(bp).suffix.lower()
                if be not in _LEXED_EXTS or not isinstance(rb, (str, bytes)): continue
                ba: list[frozenset[bytes]] = []
                _decode_skip_hits(bp, be, rb, True, active_out=ba)
                if not ba or not ba[0]: continue
                ha: list[frozenset[bytes]] = []
                if (rh := sources.get(p)) is not None and (he := Path(p).suffix.lower()) in _LEXED_EXTS: _decode_skip_hits(p, he, rh, True, active_out=ha)
                rem.update(ba[0] - (ha[0] if ha else frozenset()))
        removed_active = frozenset(rem)
        return removed_active

    for rel in sorted(added_lines_by_file.keys() | sources.keys()):
        added_lines = added_lines_by_file.get(rel, [])
        raw_head = sources.get(rel); added_nums = {ln for ln, _ in added_lines}
        scan_skips = bool(added_nums) or (base_sources is not None and raw_head is not None and raw_head != base_sources.get(rel))
        ext = Path(rel).suffix.lower(); lexed = ext in _LEXED_EXTS
        lex_buf: list[Any] | None = [] if (lexed_head is not None and lexed and raw_head is not None and scan_skips) else None
        src, hits = _decode_skip_hits(
            rel, ext, _synthesize_source(added_lines) if raw_head is None else raw_head, lexed,
            scan=scan_skips, keep_exempt=base_sources is not None, lex_out=lex_buf,
        )
        if lex_buf and lexed_head is not None:
            lexed_head[rel] = (*lex_buf[0], hits)
        if src is None: continue
        if (lexed or "\x00" not in src) and _BARE_CR_RE.search(src):
            findings.append(Finding(
                "HARD FAIL", "goodfence-bare-cr", rel, 1, rel, "LF or CRLF line endings", "bare carriage return",
                "replace carriage returns that are not followed by a line feed",
            ))
        if hits and base_sources is not None and raw_head is not None:
            old, new = base_sources.get(rel, b""), raw_head
            # Git's added lines without a CR from a CRLF file: the checkout converted the line ends, nobody edited them.
            if isinstance(old, bytes) and isinstance(new, bytes) and b"\r\n" not in old and not any(t.endswith("\r") for _, t in added_lines):
                new = new.replace(b"\r\n", b"\n")
            added_nums = added_line_numbers(old, new)
        has_exempt = any(h.exempt for h in hits)
        base_counts: Counter[tuple[str, bytes]] | None = None
        base_exempt: Counter[tuple[str, bytes]] = Counter(); base_active: frozenset[bytes] = frozenset(); ordinals: dict[str, int] = {}

        def _load_base() -> None:
            nonlocal base_counts, base_exempt, base_active
            raw_base = base_sources.get(rel) if base_sources is not None else None
            base_rel = origin.get(rel, rel); base_ext = Path(base_rel).suffix.lower()
            act: list[frozenset[bytes]] = []
            bhits = _decode_skip_hits(base_rel, base_ext, raw_base, base_ext in _LEXED_EXTS, keep_exempt=True, active_out=act if has_exempt else None)[1] if raw_base is not None else []
            base_counts = Counter((bh.label, key) for bh in bhits if not bh.exempt for key in bh.identity)
            base_exempt = Counter((bh.label, cov) for bh in bhits if bh.exempt for cov, _ in bh.group_members)
            base_active = act[0] if act else frozenset()

        for hit in hits:
            if hit.exempt:
                if base_sources is None or rel not in base_sources or hit.lines is None or (hit.lines & added_nums):
                    continue
                if base_counts is None:
                    _load_base()
                moved = False
                for cov, sig in hit.group_members:
                    key = (hit.label, cov)
                    if base_exempt[key] > 0:
                        base_exempt[key] -= 1
                    elif sig in base_active or sig in _get_removed_active():
                        moved = True
                if not moved:
                    continue
                hit_line = min(hit.lines)
            elif hit.lines is None:
                hit_line = min(added_nums) if added_nums else 1
            elif overlap := hit.lines & added_nums:
                hit_line = min(overlap)
            elif base_sources is not None:
                if base_counts is None:
                    _load_base()
                required = Counter((hit.label, key) for key in hit.identity)
                if all(base_counts[key] >= count for key, count in required.items()):
                    base_counts.subtract(required)
                    continue
                hit_line = min(hit.lines)
            else:
                continue
            ord_idx = ordinals.get(hit.label, 0)
            ordinals[hit.label] = ord_idx + 1
            findings.append(Finding(
                "HARD FAIL", "goodfence-test-skip-added", rel, hit_line, hit.label,
                "active test (or explicit `reproducer:` reason in the skip directive)"
                if hit.supports_reproducer else "active test",
                hit.snippet,
                "cannot verify added lines for test skips" if hit.lines is None
                else "diff adds test skip/weakening directive",
                anchor=f"{rel}\x00{hit.label}\x00{ord_idx}",
            ))
    return findings
