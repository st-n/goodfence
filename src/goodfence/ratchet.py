"""File-size limits, dated waiver expiry enforcement, and 7-language lexing diff test-skip detector."""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Callable, Mapping, Sequence
import ast
import io
import re
import tokenize
from unicodedata import normalize
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from goodfence.cycles import evaluate_scan_warnings as evaluate_scan_warnings
from goodfence.langs._cfamily import Tok, lex_cfamily, match_delim
from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS
from goodfence.langs._cfamily_literals import csharp_identifier, js_identifier
from goodfence.langs._rust_syntax import _ident as _rust_ident
from goodfence.langs.cpp import CPP_EXTS, cpp_dialect
from goodfence.langs.csharp import CSHARP_EXTS, _qualified_name, attribute_name_start
from goodfence.langs.jsts import JSTS_EXTS, JSX_EXTS, jsts_computed_members, jsts_direct_str_literals
from goodfence.langs.mobile import MOBILE_EXTS
from goodfence.langs.python import (
    PYTHON_EXTS, _SKIP_NAMES, decode_python_skip_source, normalize_bare_cr_with_map, py_311_ident_feed, tokenized_without_skip_names,
)
from goodfence.langs.rust import RustToken, lex_rust
from goodfence.model import Finding
from goodfence.waivers import (
    NON_WAIVABLE_RULES as NON_WAIVABLE_RULES,
    WAIVERS_REL as WAIVERS_REL,
    Waiver as Waiver,
    apply_waivers_tracked as apply_waivers_tracked,
    load_and_check_waivers as load_and_check_waivers,
)

DEFAULT_WARN_LINES = 1200
DEFAULT_HARD_FAIL_LINES = 2500

_REPRODUCER_RE = re.compile(r"reproducer\s*:", re.IGNORECASE)
_BARE_CR_RE = re.compile(r"\r(?!\n)")
_LEXED_EXTS = PYTHON_EXTS | CSHARP_EXTS | MOBILE_EXTS | {".rs"} | JSTS_EXTS | CPP_EXTS


def merge_compression_warnings(
    target: list[Finding], proposed: list[Finding], counts: Mapping[str, int], fail_lines: int,
) -> list[Finding]:
    """Keep one warning per path, preferring tighter limits and deferring to physical failures."""
    warnings = {f.file: f for f in target if counts.get(f.file, 0) <= fail_lines}
    warnings.update((f.file, f) for f in proposed)
    return list(warnings.values())


def evaluate_file_sizes(
    file_line_counts: dict[str, int],
    *,
    warn_lines: int = DEFAULT_WARN_LINES,
    hard_fail_lines: int = DEFAULT_HARD_FAIL_LINES,
) -> list[Finding]:
    """Checks source files against soft warning and hard-fail line-count backstops."""
    findings: list[Finding] = []
    for rel, lines in sorted(file_line_counts.items()):
        if lines > hard_fail_lines:
            findings.append(Finding(
                "HARD FAIL", "goodfence-file-size-limit", rel, 1, rel, f"<= {hard_fail_lines} lines",
                f"{lines} lines", "split along real stage seams instead of growing monoliths", anchor=f"{rel}\x00fail",
            ))
        elif lines > warn_lines:
            findings.append(Finding(
                "WARN", "goodfence-file-size-warn", rel, 1, rel, f"<= {warn_lines} lines",
                f"{lines} lines", "approaching hard-fail file-size limit", anchor=f"{rel}\x00warn",
            ))
    return findings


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
        if tok.kind == "STR" and _REPRODUCER_RE.search(tok.raw):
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


def _py_canon(raw: str) -> str:
    return raw if raw.isascii() else normalize("NFKC", raw)


def _strip_backticks(raw: str) -> str:
    return raw.strip("`")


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


_PY_FSTRING_MIDDLE = getattr(tokenize, "FSTRING_MIDDLE", None)


def _scan_python_skips(src: str) -> list[_SkipHit]:
    """Tokenizes Python source via `tokenize` (incl. 3.12+ f-strings) and matches structural skip forms."""
    src = src.removeprefix("\ufeff")
    if tokenized_without_skip_names(src):
        return []
    scan_src, phys_to_lf = normalize_bare_cr_with_map(src)
    toks: list[Tok] = []
    feed = py_311_ident_feed(scan_src)
    lines = scan_src.split("\n") if feed != scan_src else None
    try:
        tokens = tokenize.generate_tokens(io.StringIO(feed).readline)
        if scan_src.isascii() and not any(name in scan_src for name in _SKIP_NAMES):
            # Cache hits provide no proof that tokenize succeeded. Drain the
            # stream to preserve the fail-closed handling below.
            deque(tokens, maxlen=0)
            return []
        for t in tokens:
            if t.type in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER):
                continue
            raw = lines[t.start[0] - 1][t.start[1] : t.end[1]] if lines is not None and t.type == tokenize.NAME else t.string
            if t.type == tokenize.STRING or (_PY_FSTRING_MIDDLE is not None and t.type == _PY_FSTRING_MIDDLE):
                kind = "STR"
            elif t.type == tokenize.NAME and (lines is None or raw.isidentifier()):
                kind = "IDENT"
            else:
                kind = "OP"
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
            mod_chain, imp_idx = _read_dotted_ident(toks, mod_start, _py_canon)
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
                    orig = _py_canon(item[0].raw)
                    local = _py_canon(item[2].raw) if len(item) >= 3 and item[1].raw == "as" and item[2].kind == "IDENT" else orig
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
            rhs_chain, rhs_end = _read_dotted_ident(toks, k + 2, _py_canon)
            if rhs_chain[-2:] in skip_decorator_chains and (
                rhs_end >= n or toks[rhs_end].raw != "("
            ):
                imported_skip_decs.add(_py_canon(toks[k].raw))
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
    i = 0
    while i < n:
        if i in import_skip_idx:
            i += 1
            continue
        prefix = toks[i].raw == "@" or (
            toks[i].kind == "IDENT" and toks[i].raw == "raise" and i + 1 < n and toks[i + 1].kind == "IDENT"
        )
        start = i + int(prefix)
        if start >= n or toks[start].kind != "IDENT" or (not prefix and i and toks[i - 1].raw == "."):
            i += 1
            continue
        chain_t, j = _read_dotted_ident(toks, start, _py_canon)
        has_call = j < n and toks[j].raw == "("
        end_idx = closes.get(j, n - 1) if has_call else j - 1

        label = "Python pytest/unittest skip"
        if toks[i].raw == "@":
            skip = _is_skip_chain(chain_t) or (len(chain_t) == 1 and chain_t[0] in imported_skip_decs)
        elif prefix:
            skip = chain_t[-1] == "SkipTest" or (len(chain_t) == 1 and chain_t[0] in imported_skiptest)
            label = "Python unittest.SkipTest"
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
        exempt = has_call and _has_reproducer_in_str_tokens(toks[j + 1:end_idx])
        hits.append(_SkipHit(label, _token_lines(span, use_end_line=True), _snippet_from_tokens(span), exempt))
        i = end_idx + 1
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


def _scan_rust_skips(src: str) -> list[_SkipHit]:
    code = [t for t in lex_rust(src) if t.kind != "COMMENT"]
    hits: list[_SkipHit] = []
    n = len(code)
    i = 0
    while i < n:
        if code[i].raw == "#" and i + 1 < n and code[i + 1].raw == "[":
            cb = _match_rust_delim(code, i + 1)
            inner = code[i + 2 : cb]
            ignore_args = _rust_attr_ignore_args(inner)
            if ignore_args is not None:
                span_toks = code[i : cb + 1]
                exempt = _has_reproducer_in_str_tokens(ignore_args)
                hits.append(_SkipHit("Rust #[ignore]", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
            i = cb + 1
            continue
        i += 1
    return hits


def _jsts_header_toks(toks: list[Tok]) -> list[Tok]:
    """Extracts JS/TS call header and argument tokens outside callback `{ ... }` bodies."""
    out: list[Tok] = []
    brace_depth = 0
    for tok in toks:
        if tok.raw == "{":
            brace_depth += 1
            continue
        if tok.raw == "}":
            brace_depth = max(0, brace_depth - 1)
            continue
        if brace_depth == 0:
            out.append(tok)
    return out


_JSTS_SKIP_CALLS = ("xit", "xtest", "xdescribe", "fit", "fdescribe")
_JSTS_SKIP_MEMBERS = ("skip", "skipIf", "todo", "only")
# Sound prefilter: run the lexer on any skip name, \u/\x escape, or root + `[` (incl. `this[`).
_JSTS_SKIP_HINT = re.compile("|".join((*_JSTS_SKIP_CALLS, *_JSTS_SKIP_MEMBERS)) + r"|\\[ux]")
_JSTS_COMPUTED_ROOT = re.compile(r"\b(?:test|it|describe|this)\b")


def _jsts_has_direct_reproducer(arg_toks: Sequence[Tok]) -> bool:
    """Accept `reproducer:` only in a literal that is itself a direct call argument."""
    return any(_REPRODUCER_RE.search(lit) for lit in jsts_direct_str_literals(arg_toks))


def _scan_jsts_skips(src: str, *, jsx: bool = False, typescript: bool = False) -> list[_SkipHit]:
    if not (_JSTS_SKIP_HINT.search(src) or ("[" in src and _JSTS_COMPUTED_ROOT.search(src))):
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
    hits = _jsts_skip_tokens(code, expressions)
    for expression in expressions:
        hits.extend(_jsts_skip_tokens(expression, expressions))
    return hits


def _jsts_skip_tokens(code: list[Tok], expressions: Sequence[Sequence[Tok]] = ()) -> list[_SkipHit]:
    hits: list[_SkipHit] = []
    n = len(code)
    i = 0
    while i < n:
        prev_raw = code[i - 1].raw if i > 0 else ""
        ident = js_identifier(code[i].raw) if code[i].kind == "IDENT" else ""

        # Mocha `this.skip(...)` and computed `this['skip'](...)` / `this['sk'+'ip'](...)`
        if ident == "this" and prev_raw not in (".", "?."):
            k = i + 1
            hit_this = False
            if k + 1 < n and code[k].raw in (".", "?.") and code[k + 1].kind == "IDENT":
                hit_this = js_identifier(code[k + 1].raw) == "skip"
                k += 2
            elif k < n and (code[k].raw == "[" or (code[k].raw == "?." and k + 1 < n and code[k + 1].raw == "[")):
                br = k if code[k].raw == "[" else k + 1
                cb = match_delim(code, br)
                hit_this = "skip" in jsts_computed_members(code, br, cb, ("skip",), expressions)
                k = cb + 1
            if hit_this and k < n and code[k].raw == "?.":
                k += 1
            if hit_this and k < n and code[k].raw == "(":
                close_p = match_delim(code, k)
                span_toks = _jsts_header_toks(code[i : close_p + 1])
                exempt = _jsts_has_direct_reproducer(code[k + 1 : close_p])
                hits.append(_SkipHit("JS/TS this.skip()", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
                first_body = next((m for m in range(k + 1, close_p) if code[m].raw in ("{", "=>")), -1)
                i = first_body + 1 if first_body != -1 else close_p + 1
                continue

        # Structural member/call chain on `test` / `it` / `describe` (dotted and computed keys)
        if ident in ("test", "it", "describe") and prev_raw not in (".", "?."):
            j = i + 1
            members: list[str] = []
            calls: list[tuple[int, int]] = []
            while j < n:
                if code[j].raw in (".", "?.") and j + 1 < n and code[j + 1].kind == "IDENT":
                    members.append(js_identifier(code[j + 1].raw))
                    j += 2
                    continue
                if code[j].raw == "[" or (code[j].raw == "?." and j + 1 < n and code[j + 1].raw == "["):
                    br = j if code[j].raw == "[" else j + 1
                    cb = match_delim(code, br)
                    members.extend(jsts_computed_members(code, br, cb, _JSTS_SKIP_MEMBERS, expressions))
                    j = cb + 1
                    continue
                if code[j].raw == "(" or (code[j].raw == "?." and j + 1 < n and code[j + 1].raw == "("):
                    op = j if code[j].raw == "(" else j + 1
                    cp = match_delim(code, op)
                    calls.append((op, cp))
                    j = cp + 1
                    if j < n and code[j].raw in (".", "?.", "(", "["):
                        continue
                    break
                break
            if any(m in _JSTS_SKIP_MEMBERS for m in members) and (calls or "todo" in members):
                chain_end = j - 1
                span_toks = _jsts_header_toks(code[i : chain_end + 1])
                is_only = "only" in members
                exempt = (not is_only) and any(_jsts_has_direct_reproducer(code[lo + 1 : hi]) for lo, hi in calls)
                hits.append(
                    _SkipHit(
                        "JS/TS test.skip/.only/xit", _token_lines(span_toks), _snippet_from_tokens(span_toks),
                        exempt, supports_reproducer=not is_only,
                    )
                )
                scan_from = calls[0][0] + 1 if calls else chain_end + 1
                first_body = next((k for k in range(scan_from, chain_end + 1) if code[k].raw in ("{", "=>")), -1)
                i = first_body + 1 if first_body != -1 else chain_end + 1
                continue

        # `xit(...)` / `xit?.(...)`, `xtest`, `xdescribe`, `fit`, `fdescribe`
        if ident in _JSTS_SKIP_CALLS and prev_raw not in (".", "?."):
            op = i + 2 if i + 1 < n and code[i + 1].raw == "?." else i + 1
            if op < n and code[op].raw == "(":
                close_p = match_delim(code, op)
                span_toks = _jsts_header_toks(code[i : close_p + 1])
                is_skip = ident.startswith("x")
                exempt = is_skip and _jsts_has_direct_reproducer(code[op + 1 : close_p])
                hits.append(
                    _SkipHit(
                        "JS/TS test.skip/.only/xit", _token_lines(span_toks), _snippet_from_tokens(span_toks),
                        exempt, supports_reproducer=is_skip,
                    )
                )
                first_body = next((k for k in range(op + 1, close_p) if code[k].raw in ("{", "=>")), -1)
                i = first_body + 1 if first_body != -1 else close_p + 1
                continue
        i += 1
    return hits


def _scan_csharp_skips(src: str) -> list[_SkipHit]:
    code = [t for t in lex_cfamily(src, csharp_strings=True, preproc_lines=True) if t.kind not in ("COMMENT", "PREPROC")]
    hits: list[_SkipHit] = []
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
                    span_toks = [code[i], *attr, code[cb]]
                    hits.append(_SkipHit(
                        "C# [Ignore] / [Explicit] / [Fact(Skip=...)]",
                        _token_lines(span_toks),
                        _snippet_from_tokens(attr),
                        _has_reproducer_in_str_tokens(arg_toks),
                    ))
            i = cb + 1
            continue

        # `Assert.Ignore(...)` / `Assert.Inconclusive(...)`
        if code[i].kind == "IDENT" and (i == 0 or code[i - 1].raw != "."):
            chain, j = _read_dotted_ident(code, i, csharp_identifier)
            if len(chain) >= 2 and chain[-2] == "Assert" and chain[-1] in ("Ignore", "Inconclusive") and j < n and code[j].raw == "(":
                cp = match_delim(code, j)
                span_toks = code[i : cp + 1]
                arg_toks = code[j + 1 : cp]
                exempt = _has_reproducer_in_str_tokens(arg_toks)
                hits.append(_SkipHit("C# Assert.Ignore/Inconclusive", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
                i = cp + 1
                continue
        i += 1
    return hits


def _scan_cpp_skips(src: str, *, dialect: str = "cpp") -> list[_SkipHit]:
    code = [
        t for t in lex_cfamily(src, cpp_raw_strings=(dialect != "c"), preproc_lines=True)
        if t.kind not in ("COMMENT", "PREPROC")
    ]
    hits: list[_SkipHit] = []
    gtest_macros = frozenset({"TEST", "TEST_F", "TEST_P", "TYPED_TEST", "TYPED_TEST_P"})
    n = len(code)
    i = 0
    while i < n:
        if code[i].kind == "IDENT" and code[i].raw == "GTEST_SKIP" and i + 1 < n and code[i + 1].raw == "(":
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
            exempt = _has_reproducer_in_str_tokens(span_toks)
            hits.append(_SkipHit("C/C++ DISABLED_ / GTEST_SKIP", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
            i = cp + 1
            continue
        if code[i].kind == "IDENT" and code[i].raw in gtest_macros and i + 1 < n and code[i + 1].raw == "(":
            cp = match_delim(code, i + 1)
            arg_parts = _split_top_level_commas(code[i + 2 : cp])
            has_disabled = any(
                part and part[0].kind == "IDENT" and part[0].raw.startswith("DISABLED_")
                for part in arg_parts[:2]
            )
            if has_disabled:
                span_toks = code[i : cp + 1]
                hits.append(
                    _SkipHit(
                        "C/C++ DISABLED_ / GTEST_SKIP", _token_lines(span_toks), _snippet_from_tokens(span_toks),
                        exempt=False, supports_reproducer=False,
                    )
                )
            i = cp + 1
            continue
        i += 1
    return hits


def _scan_swift_kotlin_skips(src: str, *, is_swift: bool) -> list[_SkipHit]:
    toks = lex_cfamily(src, nested_block_comments=True, swift_strings=is_swift, kotlin_strings=not is_swift)
    code = [t for t in toks if t.kind != "COMMENT"]
    hits: list[_SkipHit] = []
    n = len(code)
    i = 0
    while i < n:
        if code[i].raw == "@" and i + 1 < n and code[i + 1].kind == "IDENT":
            chain, j = _read_dotted_ident(code, i + 1, _strip_backticks)
            head = chain[-1] if chain else ""
            if head in ("Ignore", "Disabled"):
                end_idx = j - 1
                arg_toks: list[Tok] = []
                if j < n and code[j].raw == "(":
                    cp = match_delim(code, j)
                    arg_toks = code[j + 1 : cp]
                    end_idx = cp
                span_toks = code[i : end_idx + 1]
                exempt = _has_reproducer_in_str_tokens(arg_toks)
                hits.append(_SkipHit("Swift/Kotlin test skip", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
                i = end_idx + 1
                continue
            if is_swift and head in ("Test", "Suite") and j < n and code[j].raw == "(":
                cp = match_delim(code, j)
                arg_toks = code[j + 1 : cp]
                for k in range(len(arg_toks) - 1):
                    if (
                        arg_toks[k].raw == "."
                        and arg_toks[k + 1].kind == "IDENT"
                        and _strip_backticks(arg_toks[k + 1].raw) == "disabled"
                    ):
                        dis_args: list[Tok] = []
                        if k + 2 < len(arg_toks) and arg_toks[k + 2].raw == "(":
                            d_cp = match_delim(arg_toks, k + 2)
                            dis_args = arg_toks[k + 3 : d_cp]
                        span_toks = code[i : cp + 1]
                        exempt = _has_reproducer_in_str_tokens(dis_args)
                        hits.append(_SkipHit("Swift @Test(.disabled)", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
                        break
                i = cp + 1
                continue
        if (
            is_swift
            and code[i].kind == "IDENT"
            and _strip_backticks(code[i].raw) in ("XCTSkip", "XCTSkipIf", "XCTSkipUnless")
            and i + 1 < n
            and code[i + 1].raw == "("
        ):
            cp = match_delim(code, i + 1)
            span_toks = code[i : cp + 1]
            arg_toks = code[i + 2 : cp]
            exempt = _has_reproducer_in_str_tokens(arg_toks)
            hits.append(_SkipHit("Swift/Kotlin test skip", _token_lines(span_toks), _snippet_from_tokens(span_toks), exempt))
            i = cp + 1
            continue
        i += 1
    return hits


def _lex_file_skips(ext: str, src: str, *, rel: str) -> list[_SkipHit]:
    if ext in PYTHON_EXTS:
        return _scan_python_skips(src)
    if ext == ".rs":
        return _scan_rust_skips(src)
    if ext in JSTS_EXTS:
        return _scan_jsts_skips(src, jsx=ext in JSX_EXTS, typescript=ext in TYPESCRIPT_EXTS)
    if ext in CSHARP_EXTS:
        return _scan_csharp_skips(src)
    if ext in CPP_EXTS:
        return _scan_cpp_skips(src, dialect=cpp_dialect(rel))
    if ext in MOBILE_EXTS:
        return _scan_swift_kotlin_skips(src, is_swift=ext == ".swift")
    return []


def _decode_skip_hits(
    rel: str, ext: str, raw: str | bytes, lexed: bool, *, scan: bool = True,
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
    return src, [h for h in _lex_file_skips(ext, src, rel=rel) if not h.exempt]


def scan_diff_test_skips(
    added_lines_by_file: dict[str, list[tuple[int, str]]],
    *,
    head_sources: Mapping[str, str | bytes] | None = None,
    base_sources: Mapping[str, str | bytes] | None = None,
) -> list[Finding]:
    """Checks changed files for bare CRs and enforces symmetric diff + multiset test-skip ratchets."""
    findings: list[Finding] = []
    sources = head_sources or {}
    for rel in sorted(added_lines_by_file.keys() | sources.keys()):
        added_lines = added_lines_by_file.get(rel, [])
        raw_head = sources.get(rel)
        added_nums = {ln for ln, _ in added_lines}
        scan_skips = bool(added_nums) or (
            base_sources is not None and raw_head is not None and raw_head != base_sources.get(rel)
        )
        ext = Path(rel).suffix.lower()
        lexed = ext in _LEXED_EXTS
        src, hits = _decode_skip_hits(
            rel, ext, _synthesize_source(added_lines) if raw_head is None else raw_head, lexed, scan=scan_skips,
        )
        if src is None:
            continue
        if (lexed or "\x00" not in src) and _BARE_CR_RE.search(src):
            findings.append(Finding(
                "HARD FAIL", "goodfence-bare-cr", rel, 1, rel, "LF or CRLF line endings", "bare carriage return",
                "replace carriage returns that are not followed by a line feed",
            ))
        base_counts: Counter[tuple[str, str]] | None = None
        ordinals: dict[str, int] = {}
        for hit in hits:
            if hit.lines is None:
                hit_line = min(added_nums) if added_nums else 1
            elif overlap := hit.lines & added_nums:
                hit_line = min(overlap)
            elif base_sources is not None:
                if base_counts is None:
                    raw_base = base_sources.get(rel)
                    bhits = _decode_skip_hits(rel, ext, raw_base, lexed)[1] if raw_base is not None else []
                    base_counts = Counter((bh.label, bh.snippet) for bh in bhits)
                key = (hit.label, hit.snippet)
                if base_counts[key] > 0:
                    base_counts[key] -= 1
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
