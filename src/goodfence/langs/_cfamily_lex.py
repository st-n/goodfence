"""Tokenization and literal lookahead for brace-delimited languages."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Collection

from goodfence.langs._cfamily_literals import (
    Body,
    block_comment_end,
    csharp_body,
    js_escaped_ident_end,
    js_ident_continue_end,
    js_ident_start,
    js_regex_span,
    kotlin_ident_end,
    probe_template_end,
    scan_cpp_raw_string,
    scan_kotlin_string,
    scan_quoted,
    scan_swift_regex,
    scan_template_body,
    swift_body,
)

DEFAULT_MULTI_OPS: tuple[str, ...] = (
    "===",
    "!==",
    ">>>",
    "<<=",
    ">>=",
    "..=",
    "...",
    "..",
    "<=",
    ">=",
    "==",
    "!=",
    "&&",
    "||",
    "::",
    "->",
    "=>",
    "??",
    "?.",
    "<<",
    ">>",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "&=",
    "|=",
    "^=",
    "++",
    "--",
)


@lru_cache(maxsize=16)
def _ops_by_first(multi_ops: tuple[str, ...]) -> dict[str, tuple[str, ...]]:
    groups: dict[str, list[str]] = {}
    for op in multi_ops:
        groups.setdefault(op[0], []).append(op)
    return {ch: tuple(ops) for ch, ops in groups.items()}


_DEFAULT_OPS_BY_FIRST = _ops_by_first(DEFAULT_MULTI_OPS)
_JS_CONTROL_PARENS = ("if", "while", "for", "with", "switch", "catch")
_JS_MEMBER_ACCESS = (".", "?.", "#")
TYPESCRIPT_EXTS = frozenset({".ts", ".tsx", ".mts", ".cts"})
_LINE_COMMENT_BREAK = re.compile("[\n\u2028\u2029]")
_JS_LINE_BREAK = re.compile("[\r\n\u2028\u2029]")
_CS_LINE_COMMENT_BREAK = re.compile("[\n\u0085\u2028\u2029]")

_JS_REGEX_PREV_KW: frozenset[str] = frozenset(
    {
        "return",
        "throw",
        "case",
        "in",
        "instanceof",
        "typeof",
        "void",
        "delete",
        "yield",
        "await",
        "new",
        "else",
        "do",
        "export",
        "default",
    }
)


@dataclass(frozen=True, slots=True)
class Tok:
    """Single lexed token for C-family and brace-delimited languages."""

    kind: str  # "IDENT", "NUM", "STR", "CHAR", "REGEX", "OP", "COMMENT", "PREPROC"
    raw: str
    line: int
    start: int
    end: int
    js_role: str = ""


@dataclass
class _Context:
    kind: str
    depth: int = 0
    close: str = "}"
    paren_depth: int = 0
    cs_group_depth: int = 0
    js_group_depth: int = 0


_JSX_PREV_OP: frozenset[str] = frozenset(
    {"(", "[", "{", ",", ";", "=", "=>", ":", "?", "&&", "||", "??", "!"}
)
_JS_EXPR_BRACE_OPS = {
    "(", "[", "=", ",", "?", "&&", "||", "??", "+", "-", "*", "**", "/", "%", "&", "|", "^", "~", "!",
    "==", "!=", "===", "!==", "<", "<=", ">", ">=", "<<", ">>", ">>>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
}
_JS_EXPR_BRACE_KW = _JS_REGEX_PREV_KW - {"else", "do", "export"} | {"extends"}


def _token_is(src: str, tok: Tok | None, spellings: Collection[str]) -> bool:
    if tok is None:
        return False
    if tok.raw:
        return tok.raw in spellings
    # Tokens inside a literal hole keep offsets without copying their text.
    width = tok.end - tok.start
    return any(len(s) == width and src.startswith(s, tok.start) for s in spellings)


@dataclass
class _JSGroup:
    close: str
    kind: str = ""
    ternaries: int = 0
    angles: int = 0
    headers: list[bool] = field(default_factory=list)


def _js_expression_brace(src: str, prev: Tok | None, before: Tok | None, start: int) -> bool:
    if prev is None:
        return False
    if prev.js_role in ("expr-colon", "hole"):
        return True
    if _token_is(src, prev, _JS_EXPR_BRACE_OPS):
        return prev.js_role not in ("type-close", "jsx-close", "non-null")
    return (prev.kind == "IDENT" and prev.js_role != "type-word" and _token_is(src, prev, _JS_EXPR_BRACE_KW)
            and not _token_is(src, before, _JS_MEMBER_ACCESS)
            and (not _token_is(src, prev, ("return", "yield")) or not _JS_LINE_BREAK.search(src, prev.end, start)))


def _js_group_role(src, raw, kind, prev, prev2, prev3, start, groups, *, typescript=False,
                   control_close=False, for_head=False, hole=False):
    group = groups[-1]
    if kind == "IDENT" and raw in ("class", "function") and not _token_is(src, prev, _JS_MEMBER_ACCESS):
        before, earlier = (prev2, prev3) if _token_is(src, prev, ("async",)) else (prev, prev2)
        expression = (_js_expression_brace(src, before, earlier, start)
                      and not (_token_is(src, before, ("default",)) and _token_is(src, earlier, ("export",))))
        group.headers.append(expression)
    elif kind == "IDENT" and raw == "void" and typescript and _token_is(src, prev, (":",)) and group.headers:
        return "type-word"
    elif kind == "OP":
        if raw == "{" and hole:
            groups.append(_JSGroup("}", "hole"))
            return "hole"
        if raw == "{":
            if group.headers and not group.angles and not (
                typescript and _token_is(src, prev, (":", "|", "&"))
            ):
                role = "expression" if group.headers.pop() else ""
            else:
                role = "object" if (_js_expression_brace(src, prev, prev2, start)
                                    or _js_after_for_of(src, prev, prev2, for_head)) else ""
            groups.append(_JSGroup("}", role))
            return role
        if raw in ("(", "["):
            groups.append(_JSGroup(")" if raw == "(" else "]"))
        elif raw == group.close and len(groups) > 1:
            groups.pop()
            if group.kind in ("object", "expression"):
                return "expr-close"
            if control_close:
                return "control-close"
        elif raw == "?":
            group.ternaries += 1
        elif raw == ":":
            if _token_is(src, prev, ("class", "function")) and group.headers:
                group.headers.pop()  # An object key.
            if group.ternaries:
                group.ternaries -= 1
                return "expr-colon"
            if group.kind == "object":
                return "expr-colon"
        elif typescript and raw == "<" and prev is not None and (prev.kind == "IDENT" or group.angles):
            group.angles += 1
        elif raw in (">", ">>", ">>>") and group.angles >= len(raw):
            group.angles -= len(raw)
            return "type-close"
        elif raw == "=" and _token_is(src, prev, ("class", "function")) and group.headers:
            group.headers.pop()  # A field name.
        elif raw in ("&&", "||", "==", "!=", "===", "!==") or raw == "=" and not group.headers:
            group.angles = 0
        elif raw == ";":
            group.angles = group.ternaries = 0
            group.headers.clear()
        elif (typescript and raw == "!" and prev is not None and prev.js_role != "control-close"
              and not _JS_LINE_BREAK.search(src, prev.end, start)):
            if (prev.kind in ("NUM", "STR", "REGEX")
                    or prev.js_role in ("expr-close", "type-close", "jsx-close", "non-null")
                    or _token_is(src, prev, (")", "]"))
                    or prev.kind == "IDENT" and (not _token_is(src, prev, _JS_REGEX_PREV_KW)
                                                or _token_is(src, prev2, _JS_MEMBER_ACCESS))):
                return "non-null"
    return ""


def _js_after_for_of(src, prev, before, for_head):
    return (for_head and _token_is(src, prev, ("of",)) and before is not None
            and (before.kind == "IDENT" or _token_is(src, before, ("]", "}"))))


def _can_start_js_regex(
    src: str, prev: Tok | None, prev2: Tok | None, cur_pos: int, *,
    jsx: bool = False, control_close: bool = False, for_head: bool = False,
) -> bool:
    if jsx and src.startswith(">", cur_pos + 1) and _token_is(src, prev, ("}", ">")):
        return False  # JSX self-closing tag
    if prev is None:
        return True
    if prev.kind == "IDENT":
        if _token_is(src, prev, ("of",)):
            return _js_after_for_of(src, prev, prev2, for_head)
        return _token_is(src, prev, _JS_REGEX_PREV_KW) and not _token_is(src, prev2, _JS_MEMBER_ACCESS)
    if prev.kind == "OP":
        if prev.end == cur_pos and _token_is(src, prev, ("<",)):
            return False  # JSX closing tag
        return (prev.js_role not in ("expr-close", "type-close", "jsx-close", "non-null")
                and (control_close or not _token_is(src, prev, (")", "]", "++", "--"))))
    return False


def _update_js_parens(src: str, ch: str, prev: Tok | None, prev2: Tok | None, parens: list[str]) -> bool:
    if ch == "(":
        control = ""
        if prev is not None and _token_is(src, prev, _JS_CONTROL_PARENS) and not _token_is(src, prev2, _JS_MEMBER_ACCESS):
            control = src[prev.start:prev.end]
        elif _token_is(src, prev, ("await",)) and _token_is(src, prev2, ("for",)):
            control = "for"
        parens.append(control)
    elif ch == ")" and parens:
        return bool(parens.pop())
    elif ch == ";" and parens and parens[-1] == "for":
        parens[-1] = "loop"
    return False


def _can_start_jsx(src: str, prev: Tok | None, prev2: Tok | None) -> bool:
    if prev is None:
        return True
    if prev.kind == "IDENT":
        return _token_is(src, prev, _JS_REGEX_PREV_KW) and not _token_is(src, prev2, _JS_MEMBER_ACCESS)
    return prev.kind == "OP" and prev.js_role != "non-null" and _token_is(src, prev, _JSX_PREV_OP)


def _skip_ws_comments(src: str, j: int, fuel: list[int] | None = None) -> int:
    n = len(src)
    while j < n:
        start = j
        if src[j].isspace():
            j += 1
        elif src.startswith("//", j):
            j = _line_end(src, j + 2, splice=False, comment_break=_LINE_COMMENT_BREAK)
        elif src.startswith("/*", j):
            j = block_comment_end(src, j, nested=False)
        else:
            break
        if fuel is not None:
            fuel[0] -= j - start
            if fuel[0] < 0:
                return -1
    return j


def _after_ts_group(src: str, j: int, fuel: list[int]) -> int:
    """Find the end of a parameter list or braced expression during JSX lookahead."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    stack = [pairs[src[j]]]
    j += 1
    fuel[0] -= 1
    while stack and j < len(src) and fuel[0] >= 0:
        start = j
        ch = src[j]
        if ch == "`":
            j = probe_template_end(src, j, fuel)
            if j == -1:
                return -1
            continue
        if ch in "'\"":
            j, _ = scan_quoted(src, j, ch, 1)
        elif src.startswith(("//", "/*"), j):
            j = _skip_ws_comments(src, j, fuel)
            if j == -1:
                return -1
            continue
        else:
            if ch in pairs:
                stack.append(pairs[ch])
            elif ch in ")}]":
                if stack.pop() != ch:
                    return -1
            elif src.startswith("</", j):
                return -1
            j += 1
        fuel[0] -= j - start
    return -1 if stack or fuel[0] < 0 else j


def _has_closing_jsx_tag_in_scope(
    src: str, j: int, tag_name: str, fuel: list[int], *, js_regex_literals: bool, typescript: bool
) -> bool:
    close_tag = "</" + tag_name
    hit = src.find(close_tag, j)
    fuel[0] -= ((len(src) if hit == -1 else hit) - j) >> 6
    if hit == -1:
        return False
    depth = 0
    parens: list[str] = []
    groups = [_JSGroup("")]
    control_close = False
    prev = prev2 = prev3 = None
    while j < len(src) and fuel[0] >= 0:
        ch = src[j]
        if depth == 0:
            if ch == "}":
                return False
            if src.startswith(close_tag, j):
                k = _skip_ws_comments(src, j + len(close_tag), fuel)
                if k == -1:
                    return False
                fuel[0] -= len(close_tag)
                if src.startswith(">", k):
                    return fuel[0] >= 0
                j = k
                continue
            if ch == "{":
                depth = 1
                parens.clear()
                groups[:] = [_JSGroup("")]
                control_close = False
                prev = prev2 = prev3 = None
            fuel[0] -= 1
            j += 1
            continue

        if src.startswith(("//", "/*"), j):
            end = _skip_ws_comments(src, j, fuel)
            if end == -1:
                return False
            j = end
            continue
        if ch.isspace():
            fuel[0] -= 1
            j += 1
            continue

        end = j + 1
        kind = "OP"
        if ch == "`":
            end = probe_template_end(src, j, fuel)
            if end == -1:
                return False
            kind = "STR"
        else:
            if ch in "'\"":
                end, _ = scan_quoted(src, j, ch, 1)
                kind = "STR"
            elif ch == "/" and js_regex_literals and _can_start_js_regex(
                src, prev, prev2, j, jsx=True, control_close=control_close,
                for_head=bool(parens and parens[-1] == "for"),
            ):
                span_end, closed = js_regex_span(src, j)
                if closed:
                    end, kind = span_end, "REGEX"
                else:
                    fuel[0] -= span_end - end
            elif ch.isalpha() or ch in "_$":
                end, kind = _ident_end(src, end), "IDENT"
            elif ch.isdigit():
                end, kind = _scan_number(src, j, strict_dot=False, cpp_sep=False), "NUM"
            elif src.startswith(("?.", "++", "--"), j):
                end += 1
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            fuel[0] -= end - j
        control_close = kind == "OP" and ch in "();" and _update_js_parens(src, ch, prev, prev2, parens)
        role = _js_group_role(src, src[j:end] if kind in ("OP", "IDENT") else "", kind,
                              prev, prev2, prev3, j, groups, control_close=control_close,
                              for_head=bool(parens and parens[-1] == "for"), typescript=typescript)
        prev3, prev2, prev = prev2, prev, Tok(kind, "", 0, j, end, role)
        j = end
    return False


def _looks_like_ts_generic_sig_after_gt(
    src: str, gt_idx: int, tag_name: str, fuel: list[int], *, js_regex_literals: bool, typescript: bool
) -> bool:
    j = gt_idx + 1
    while j < len(src) and src[j].isspace():
        j += 1
    fuel[0] -= j - gt_idx - 1
    # Once the budget is spent, a visible '(' is still an ambiguous candidate.
    if fuel[0] >= 0 and src.startswith(("//", "/*"), j):
        j = _skip_ws_comments(src, j, fuel)
        if j == -1:
            return False
    if not src.startswith("(", j):
        return False
    end = _after_ts_group(src, j, fuel)
    if end == -1:
        return fuel[0] < 0
    q = _skip_ws_comments(src, end, fuel)
    if q == -1 or src.startswith("=>", q):
        return True
    return src.startswith((":", ";"), q) and not _has_closing_jsx_tag_in_scope(
        src, q + 1, tag_name, fuel, js_regex_literals=js_regex_literals, typescript=typescript
    )


def _ident_end(src: str, j: int, dollar_string_openers: tuple[str, ...] = ()) -> int:
    while j < len(src) and (src[j].isalnum() or src[j] in "_$"):
        if src[j] == "$" and dollar_string_openers:
            end = j + 1
            while src.startswith("$", end):
                end += 1
            if src.startswith(dollar_string_openers, end):
                break
            j = end
        else:
            j += 1
    return j


def _tag_name_end(src: str, j: int) -> int:
    while j < len(src) and (src[j].isalnum() or src[j] in "_$.:-"):
        j += 1
    return j


def _jsx_attr_end(src: str, i: int) -> int:
    end = src.find(src[i], i + 1)
    if end == -1:
        return _line_end(src, i + 1, splice=False)
    return end + 1


def _is_jsx_open_tag(
    src: str, lt_idx: int, fuel: list[int], *, in_children: bool, js_regex_literals: bool, typescript: bool
) -> bool:
    """Distinguish JSX fragments and opening tags from TypeScript type parameters."""
    n = len(src)
    start = lt_idx + 1
    if src.startswith(">", start):
        return True
    if start >= n or not (src[start].isalpha() or src[start] in "_$"):
        return False
    name_end = _tag_name_end(src, start)
    j = _skip_ws_comments(src, name_end)
    if in_children and src.startswith(">", j):
        return True
    if name_end - start == 5 and src.startswith("const", start) and j < n and (src[j].isalpha() or src[j] in "_$"):
        # A const type parameter can also look like a JSX attribute.
        j = _skip_ws_comments(src, _ident_end(src, j))
        if src.startswith(("-", ":"), j):
            return True
        if src.startswith("=", j):
            value = _skip_ws_comments(src, j + 1)
            if in_children:
                return value < n and src[value] in "'\"{<"
            if value < n and src[value] in "'\"":
                end = _jsx_attr_end(src, value)
            elif src.startswith("{", value):
                end = _after_ts_group(src, value, fuel)
                if end == -1:
                    return fuel[0] >= 0
            else:
                return src.startswith("<", value)
            j = _skip_ws_comments(src, end)
    if j >= n:
        return False
    c = src[j]
    if c == ">":
        return in_children or not _looks_like_ts_generic_sig_after_gt(
            src, j, src[start:name_end], fuel, js_regex_literals=js_regex_literals, typescript=typescript
        )
    if src.startswith("extends", j) and _ident_end(src, j) == j + 7:
        k = _skip_ws_comments(src, j + 7)
        if k < n and src[k] not in "=/>":
            return False
    return c.isalpha() or c in "_${<" or src.startswith("/>", j)


def _scan_number(src: str, i: int, *, strict_dot: bool, cpp_sep: bool) -> int:
    n = len(src)
    j = i
    digits = "0123456789"
    exponent = "eE"
    prefix = src[i + 1] if src[i] == "0" and i + 1 < n else ""
    is_hex = prefix in ("x", "X")
    if prefix and prefix in "xXbBoO":
        j += 2
        if is_hex:
            digits += "abcdefABCDEF"
            exponent = "pP"
        else:
            digits = "01" if prefix in "bB" else "01234567"
            exponent = ""
    dot = False
    while j < n:
        ch = src[j]
        if ch in digits or ch == "_" or (ch.isdigit() and exponent == "eE"):
            j += 1
        elif ch == "." and not dot and (
            not strict_dot or (j + 1 < n and (src[j + 1] in digits if is_hex else src[j + 1].isdigit()))
        ):
            dot = True
            j += 1
        elif cpp_sep and ch == "'" and j + 1 < n and src[j + 1].isalnum():
            j += 2
        else:
            break
    if j < n and src[j] in exponent:
        digit = j + 1
        if digit < n and src[digit] in "+-":
            digit += 1
        if digit < n and src[digit].isdigit():
            j = digit + 1
    while j < n:
        if src[j].isalnum() or src[j] == "_":
            j += 1
        elif cpp_sep and src[j] == "'" and j + 1 < n and src[j + 1].isalnum():
            j += 2
        else:
            break
    return j


def _line_end(src: str, j: int, *, splice: bool, comment_break: re.Pattern[str] | None = None) -> int:
    while True:
        if comment_break is None:
            nl = src.find("\n", j)
        else:
            match = comment_break.search(src, j)
            nl = match.start() if match else -1
        if nl == -1:
            return len(src)
        if not splice or src[nl] != "\n" or not (src.endswith("\\", j, nl) or src.endswith("\\\r", j, nl)):
            return nl
        j = nl + 1


def _scan_preproc_line(src: str, i: int, line: int, *, splice: bool, cpp: bool) -> tuple[int, int]:
    if not cpp:
        end = _line_end(src, i + 1, splice=splice)
        return end, line + src.count("\n", i, end)

    j = i + 1
    n = len(src)
    while j < n and src[j] != "\n":
        ch = src[j]
        if splice and src.startswith(("\\\n", "\\\r\n"), j):
            j += 3 if src[j + 1] == "\r" else 2
            continue
        if src.startswith("//", j):
            j = _line_end(src, j + 2, splice=splice, comment_break=_LINE_COMMENT_BREAK)
            break
        if src.startswith("/*", j):
            end = src.find("*/", j + 2)
            if end == -1 or src.find("\n", j + 2, end) != -1:
                break
            j = end + 2
            continue
        at_word_start = not (src[j - 1].isalnum() or src[j - 1] == "_")
        if at_word_start and ch in "uUL":
            if ch == "u" and src.startswith("8'", j + 1):
                j += 2
                ch = "'"
            elif src.startswith("'", j + 1):
                j += 1
                ch = "'"
        if ch == '"' or (ch == "'" and at_word_start):
            end, end_line = scan_quoted(src, j, ch, 0)
            if ch == '"':
                j = end
                continue
            if end_line == 0 and end > j + 1 and src[end - 1] == "'":
                escape = end - 2
                while src[escape] == "\\":
                    escape -= 1
                if (end - escape) % 2 == 0:
                    j = end
                    continue
        if ch in "RuUL" and at_word_start:
            end = scan_cpp_raw_string(src, j)
            if end != -1:
                j = end
                continue
        j += 1
    return j, line + src.count("\n", i, j)


def lex_cfamily(
    src: str,
    *,
    nested_block_comments: bool = False,
    cpp_raw_strings: bool = False,
    csharp_strings: bool = False,
    template_strings: bool = False,
    preproc_lines: bool = False,
    single_quote_string: bool = False,
    js_regex_literals: bool = False,
    typescript: bool = False,
    jsx: bool = False,
    swift_strings: bool = False,
    kotlin_strings: bool = False,
    multi_ops: tuple[str, ...] = DEFAULT_MULTI_OPS,
    template_expressions: list[list[Tok]] | None = None,
) -> list[Tok]:
    """Lex source into typed tokens, with literal holes kept inside their strings."""
    n = len(src)
    fuel = [8 * n + 4096]
    absent_close_widths: set[int] = set()
    toks: list[Tok] = []
    prev: Tok | None = None
    prev2: Tok | None = None
    prev3: Tok | None = None
    ops_by_first = _DEFAULT_OPS_BY_FIRST if multi_ops is DEFAULT_MULTI_OPS else _ops_by_first(multi_ops)
    ctx_stack: list[_Context] = []
    tmpl_starts: list[tuple[int, int, Body, bool]] = []
    hole_tokens: list[list[Tok]] = []
    js_parens: list[str] = []
    js_groups = [_JSGroup("")]
    js_control_close = False
    failed_regex_end = 0
    strict_dot = swift_strings or kotlin_strings or csharp_strings
    dollar_string_openers: tuple[str, ...] = ()
    if csharp_strings:
        dollar_string_openers = ('"', '@"')
    elif kotlin_strings:
        dollar_string_openers = ('"',)
    i = 0
    line = 1
    at_line_start = True

    def _emit(
        kind: str, start: int, end: int, start_line: int, *,
        capture: bool = True, jsx_end: bool = False, interpolated: bool = False, jsx_tag: bool = False,
        hole: bool = False,
    ) -> None:
        nonlocal prev, prev2, prev3, js_control_close
        if kind in ("COMMENT", "PREPROC"):
            toks.append(Tok(kind, src[start:end], start_line, start, end))
            return
        keep_raw = not tmpl_starts or (hole_tokens and capture and not interpolated)
        raw = src[start:end] if keep_raw else ""
        role = "jsx-close" if jsx_end else ""
        if js_regex_literals:
            js_control_close = False
            if not (jsx_tag or jsx_end):
                group_raw = raw
                if not keep_raw and kind == "OP":
                    group_raw = src[start] if end == start + 1 else src[start:end]
                elif not keep_raw and kind == "IDENT":
                    group_raw = next((word for word in ("class", "function", "void")
                                      if end - start == len(word) and src.startswith(word, start)), "")
                if kind == "OP" and group_raw in ("(", ")", ";"):
                    js_control_close = _update_js_parens(src, group_raw, prev, prev2, js_parens)
                role = _js_group_role(
                    src, group_raw, kind, prev, prev2, prev3, start, js_groups, typescript=typescript,
                    control_close=js_control_close, for_head=bool(js_parens and js_parens[-1] == "for"), hole=hole,
                )
        if tmpl_starts:
            tok = Tok(kind, "", start_line, start, end, role)
            if hole_tokens and capture:
                # An interpolated string has its own expression streams. Copying it
                # into each containing expression would copy deeply nested text repeatedly.
                hole_tokens[-1].append(tok if interpolated else Tok(kind, raw, start_line, start, end, role))
        else:
            tok = Tok(kind, raw, start_line, start, end, role)
            toks.append(tok)
        prev3, prev2, prev = prev2, prev, tok

    if (js_regex_literals or template_strings or jsx) and src.startswith("#!"):
        i = _line_end(src, 2, splice=False)

    while i < n:
        ch = src[i]
        top = ctx_stack[-1] if ctx_stack else None
        if ch == "\n":
            while tmpl_starts and tmpl_starts[-1][3]:
                while (ctx := ctx_stack.pop()).kind != "TMPL":
                    pass
                del js_parens[ctx.paren_depth:]
                del js_groups[ctx.js_group_depth:]
                if hole_tokens:
                    hole_tokens.pop()
                literal_start, literal_line, _, _ = tmpl_starts.pop()
                _emit("STR", literal_start, i, literal_line, interpolated=True)
            line += 1
            i += 1
            at_line_start = True
            continue

        in_children = top is not None and top.kind == "CHILDREN"
        if in_children and src.startswith("</", i):
            _emit("OP", i, i + 1, line, jsx_tag=True)
            _emit("OP", i + 1, i + 2, line, jsx_tag=True)
            j = i + 2
            while j < n and src[j] in " \t\r\n":
                j += 1
            line += src.count("\n", i, j)
            end = _tag_name_end(src, j)
            if end > j:
                _emit("IDENT", j, end, line, jsx_tag=True)
            j = end
            while j < n and src[j] in " \t\r\n":
                j += 1
            line += src.count("\n", end, j)
            if src.startswith(">", j):
                _emit("OP", j, j + 1, line, jsx_end=True)
                j += 1
            ctx_stack.pop()
            i = j
            at_line_start = False
            continue

        in_jsx_tag = top is not None and top.kind == "TAG"
        if jsx and not in_jsx_tag and ch == "<" and (in_children or _can_start_jsx(src, prev, prev2)):
            if _is_jsx_open_tag(src, i, fuel, in_children=in_children,
                                js_regex_literals=js_regex_literals, typescript=typescript):
                _emit("OP", i, i + 1, line, jsx_tag=True)
                i += 1
                if src.startswith(">", i):
                    _emit("OP", i, i + 1, line, jsx_tag=True)
                    ctx_stack.append(_Context("CHILDREN"))
                    i += 1
                else:
                    ctx_stack.append(_Context("TAG"))
                at_line_start = False
                continue

        if in_children:
            if ch == "{":
                _emit("OP", i, i + 1, line, hole=True)
                ctx_stack.append(_Context("EXPR", 1, paren_depth=len(js_parens)))
                i += 1
            else:
                j = i + 1
                while j < n and src[j] not in "<{":
                    j += 1
                line += src.count("\n", i, j)
                i = j
            at_line_start = False
            continue

        if ch in " \t\r\u2028\u2029" or (csharp_strings and ch == "\u0085"):
            i += 1
            continue
        start = i
        start_line = line

        if preproc_lines and at_line_start and ch == "#":
            i, line = _scan_preproc_line(src, i, line, splice=not csharp_strings, cpp=cpp_raw_strings)
            _emit("PREPROC", start, i, start_line)
            at_line_start = False
            continue
        if ch == "/" and src.startswith("/*", i):
            i = block_comment_end(src, i, nested=nested_block_comments)
            line += src.count("\n", start, i)
            at_line_start |= line != start_line
            _emit("COMMENT", start, i, start_line)
            continue

        at_line_start = False
        if ch == "/" and src.startswith("//", i):
            comment_break = _CS_LINE_COMMENT_BREAK if csharp_strings else _LINE_COMMENT_BREAK
            i = _line_end(src, i + 2, splice=cpp_raw_strings, comment_break=comment_break)
            line += src.count("\n", start, i)
            _emit("COMMENT", start, i, start_line)
            continue

        if in_jsx_tag:
            angle_depth = top.depth
            if ch in "'\"" and _token_is(src, prev, ("=",)):
                i = _jsx_attr_end(src, i)
                line += src.count("\n", start, i)
                _emit("STR", start, i, start_line, jsx_tag=True)
                continue
            if ch == "{":
                ctx_stack.append(_Context("EXPR", 1, paren_depth=len(js_parens)))
            elif ch == "/" and angle_depth == 0 and src.startswith(">", i + 1):
                _emit("OP", i, i + 1, line, jsx_tag=True)
                _emit("OP", i + 1, i + 2, line, jsx_end=True)
                ctx_stack.pop()
                i += 2
                continue
            elif ch == "<":
                top.depth = angle_depth + 1
            elif ch == ">":
                if angle_depth:
                    top.depth = angle_depth - 1
                else:
                    top.kind = "CHILDREN"
            elif ch == ";" and angle_depth == 0:
                ctx_stack.pop()
            if ch in "{<>;":
                _emit("OP", start, i + 1, line, jsx_tag=ch != "{", hole=ch == "{")
                i += 1
                continue

        if (
            js_regex_literals and ch == "/" and i >= failed_regex_end and not in_jsx_tag
            and _can_start_js_regex(
                src, prev, prev2, i, jsx=jsx, control_close=js_control_close,
                for_head=bool(js_parens and js_parens[-1] == "for"),
            )
        ):
            end, closed = js_regex_span(src, i)
            if closed:
                _emit("REGEX", start, end, start_line)
                i = end
                continue
            failed_regex_end = end

        body = None
        one_line = False
        resumed = False
        j = i + 1
        if top is not None and top.kind == "TMPL" and csharp_strings and ch == ":" and top.depth == 1 and not top.cs_group_depth:
            if not src.startswith("::", i):
                end = src.find(top.close, i + 1)
                end = n if end == -1 else end
                line += src.count("\n", i, end)
                i = end
                continue
        if ch in ")}" and top is not None and top.kind == "TMPL" and top.depth == 1 and src.startswith(top.close, i):
            resumed = True
            j = i + len(top.close)
            ctx_stack.pop()
            del js_parens[top.paren_depth:]
            del js_groups[top.js_group_depth:]
            if hole_tokens:
                hole_tokens.pop()
            start, start_line, body, one_line = tmpl_starts.pop()
        elif template_strings and ch == "`":
            body = scan_template_body
        elif swift_strings and ch in '"#':
            body, j, one_line = swift_body(src, i)
            if body is None and ch == "#":
                end = scan_swift_regex(src, i, absent_close_widths)
                if end != -1:
                    line += src.count("\n", i, end)
                    _emit("REGEX", start, end, start_line)
                    i = end
                    continue
        elif csharp_strings and ch in '@$"':
            body, j = csharp_body(src, i)
        if body is not None:
            i, line, close = body(src, j, line)
            if close:
                tmpl_starts.append((start, start_line, body, one_line))
                ctx_stack.append(_Context("TMPL", 1, close, len(js_parens), js_group_depth=len(js_groups)))
                _emit("OP", i - 1, i, line, capture=False, hole=True)
                if template_expressions is not None:
                    expression: list[Tok] = []
                    template_expressions.append(expression)
                    hole_tokens.append(expression)
            else:
                _emit("STR", start, i, start_line, interpolated=resumed)
            continue

        if cpp_raw_strings and ch in "RuUL":
            end = scan_cpp_raw_string(src, i)
            if end != -1:
                line += src.count("\n", i, end)
                _emit("STR", start, end, start_line)
                i = end
                continue

        if kotlin_strings:
            if ch == "`":
                i = kotlin_ident_end(src, i)
                _emit("IDENT", start, i, start_line)
                continue
            if ch in '"$':
                end, end_line = scan_kotlin_string(src, i, line, _emit)
                if end != i:
                    i, line = end, end_line
                    _emit("STR", start, i, start_line)
                    continue

        if ch in "\"'":
            i, line = scan_quoted(src, i, ch, line)
            _emit("STR" if ch == '"' or single_quote_string else "CHAR", start, i, start_line)
            continue
        if ch.isalpha() or ch in "_$" or (js_regex_literals and not ch.isascii() and js_ident_start(ch)):
            i = js_ident_continue_end(src, i + 1) if js_regex_literals else _ident_end(src, i + 1, dollar_string_openers)
            _emit("IDENT", start, i, start_line, jsx_tag=in_jsx_tag)
            continue
        if js_regex_literals and ch == "\\" and (end := js_escaped_ident_end(src, i)) > i:
            i = end
            _emit("IDENT", start, i, start_line, jsx_tag=in_jsx_tag)
            continue
        if ch.isdigit():
            i = _scan_number(src, i, strict_dot=strict_dot, cpp_sep=cpp_raw_strings)
            _emit("NUM", start, i, start_line)
            continue

        if top is not None and top.kind in ("EXPR", "TMPL") and ch in "{}()[]":
            close_ch = top.close[0]
            if csharp_strings:
                if ch in "([":
                    top.cs_group_depth += 1
                elif ch in ")]" and top.cs_group_depth:
                    top.cs_group_depth -= 1
            if ch == ("(" if close_ch == ")" else "{"):
                top.depth += 1
            elif ch == close_ch:
                if top.depth > 1:
                    top.depth -= 1
                elif top.kind == "EXPR":
                    ctx_stack.pop()
                    del js_parens[top.paren_depth:]

        matched_op = next((op for op in ops_by_first.get(ch, ()) if src.startswith(op, i)), None)
        i += len(matched_op) if matched_op is not None else 1
        _emit("OP", start, i, start_line, jsx_tag=in_jsx_tag)

    if tmpl_starts:
        start, start_line, _, _ = tmpl_starts[0]
        toks.append(Tok("STR", src[start:n], start_line, start, n))
    return toks
