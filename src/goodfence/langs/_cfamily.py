"""Shared parameterized lexer and statement normalizer for brace-delimited languages."""

from __future__ import annotations

import posixpath
from collections import Counter
from dataclasses import dataclass
from hashlib import blake2s

from goodfence.model import FuncInfo, NormStmt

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

NON_FN_HEADER_KW: frozenset[str] = frozenset(
    {
        "if",
        "else",
        "for",
        "foreach",
        "while",
        "switch",
        "catch",
        "lock",
        "using",
        "fixed",
        "checked",
        "unchecked",
        "synchronized",
        "when",
        "guard",
        "repeat",
        "return",
        "throw",
        "yield",
        "await",
        "new",
        "delete",
        "sizeof",
        "typeof",
        "decltype",
        "alignof",
    }
)


_JS_REGEX_PREV_KW: frozenset[str] = frozenset(
    {
        "return",
        "throw",
        "case",
        "of",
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


@dataclass(frozen=True)
class Tok:
    """Single lexed token for C-family and brace-delimited languages."""

    kind: str  # "IDENT", "NUM", "STR", "CHAR", "REGEX", "OP", "COMMENT", "PREPROC"
    raw: str
    line: int
    start: int
    end: int


_JSX_PREV_OP: frozenset[str] = frozenset(
    {"(", "[", "{", ",", ";", "=", "=>", ":", "?", "&&", "||", "??", "!"}
)


def _can_start_js_regex(src: str, prev: Tok | None, cur_pos: int, *, jsx: bool = False) -> bool:
    if jsx and cur_pos + 1 < len(src) and src[cur_pos + 1] == ">" and prev is not None and prev.raw in ("}", ">"):
        return False  # JSX self-closing tag `/>` after `attr={expr}` or `<Comp<T> />`
    if prev is None:
        return True
    if prev.kind == "IDENT":
        return prev.raw in _JS_REGEX_PREV_KW
    if prev.kind == "OP":
        if prev.raw == "<" and prev.end == cur_pos:
            return False  # JSX closing tag `</tag>`
        return prev.raw not in (")", "]", "++", "--")
    return False


def _can_start_jsx(prev: Tok | None) -> bool:
    if prev is None:
        return True
    if prev.kind == "IDENT":
        return prev.raw in _JS_REGEX_PREV_KW
    if prev.kind == "OP":
        return prev.raw in _JSX_PREV_OP
    return False


def _is_jsx_open_tag(src: str, lt_idx: int) -> bool:
    """Returns True if `<` at `lt_idx` opens a JSX fragment `<>` or element `<Tag ...>` (not TS `<T,>` / `<T extends ...>`)."""
    n = len(src)
    if lt_idx + 1 >= n:
        return False
    nxt = src[lt_idx + 1]
    if nxt == ">":
        return True
    if not (nxt.isalpha() or nxt in ("_", "$")):
        return False
    j = lt_idx + 2
    while j < n and (src[j].isalnum() or src[j] in ("_", "$", ".", ":", "-")):
        j += 1
    while j < n:
        if src[j] in " \t\r\n":
            j += 1
        elif src.startswith("//", j):
            nl = src.find("\n", j + 2)
            j = n if nl == -1 else nl + 1
        elif src.startswith("/*", j):
            end_c = src.find("*/", j + 2)
            j = n if end_c == -1 else end_c + 2
        else:
            break
    if j >= n:
        return False
    c = src[j]
    if c in (">", "<", "{"):
        return True
    if c == "/" and j + 1 < n and src[j + 1] == ">":
        return True
    if c.isalpha() or c in ("_", "$"):
        if src.startswith("extends", j) and (j + 7 >= n or not (src[j + 7].isalnum() or src[j + 7] in ("_", "$"))):
            k = j + 7
            while k < n and src[k] in " \t\r\n":
                k += 1
            if k < n and src[k] not in ("=", "/", ">"):
                return False
        return True
    return False


def _scan_js_regex(src: str, slash_idx: int) -> int:
    """Scans a JS/TS regex literal `/pattern/flags` on a single line; returns end index or -1 if invalid."""
    n = len(src)
    j = slash_idx + 1
    in_class = False
    while j < n:
        c = src[j]
        if c in ("\n", "\r"):
            return -1
        if c == "\\":
            if j + 1 >= n or src[j + 1] in ("\n", "\r"):
                return -1
            j += 2
            continue
        if c == "[":
            in_class = True
            j += 1
            continue
        if c == "]" and in_class:
            in_class = False
            j += 1
            continue
        if c == "/" and not in_class:
            j += 1
            while j < n and src[j].isalpha():
                j += 1
            return j
        j += 1
    return -1


def _scan_swift_extended_string(src: str, start: int) -> int:
    """Scans Swift extended raw string `#+"..."#+` or `#+\"\"\"...\"\"\"#+`; returns end index or -1."""
    n = len(src)
    j = start
    while j < n and src[j] == "#":
        j += 1
    hashes = j - start
    if hashes == 0 or j >= n or src[j] != '"':
        return -1
    is_triple = src.startswith('"""', j)
    closing = ('"""' if is_triple else '"') + ("#" * hashes)
    esc_prefix = "\\" + ("#" * hashes)
    k = j + (3 if is_triple else 1)
    while k < n:
        if src.startswith(esc_prefix, k):
            k += len(esc_prefix) + 1
            continue
        if src.startswith(closing, k):
            return k + len(closing)
        k += 1
    return n


def _scan_quoted(
    src: str, quote_idx: int, quote_ch: str, line: int, *, stop_at_newline: bool = True
) -> tuple[int, int]:
    n = len(src)
    j = quote_idx + 1
    while j < n:
        ch = src[j]
        if ch == "\\":
            if j + 1 < n and src[j + 1] == "\n":
                line += 1
            elif j + 2 < n and src[j + 1] == "\r" and src[j + 2] == "\n":
                line += 1
                j += 3
                continue
            j = min(n, j + 2)
            continue
        if ch == quote_ch:
            return j + 1, line
        if ch == "\n":
            if stop_at_newline:
                return j, line
            line += 1
        j += 1
    return n, line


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
    jsx: bool = False,
    swift_strings: bool = False,
    multi_ops: tuple[str, ...] = DEFAULT_MULTI_OPS,
) -> list[Tok]:
    """Lexes source into typed tokens while faithfully skipping comments, strings, and JSX text."""
    n = len(src)
    toks: list[Tok] = []
    last_code_tok: Tok | None = None
    jsx_stack: list[list[int | str]] = []  # frames: ["TAG", angle_depth] | ["CHILDREN", 0] | ["EXPR", brace_depth]
    i = 0
    line = 1
    at_line_start = True

    def _emit(tok: Tok) -> None:
        nonlocal last_code_tok
        toks.append(tok)
        if tok.kind not in ("COMMENT", "PREPROC"):
            last_code_tok = tok

    while i < n:
        ch = src[i]
        if jsx_stack and jsx_stack[-1][0] == "CHILDREN":
            if ch == "{":
                _emit(Tok("OP", "{", line, i, i + 1))
                jsx_stack.append(["EXPR", 1])
                i += 1
                at_line_start = False
                continue
            if ch == "<":
                if i + 1 < n and src[i + 1] == "/":
                    _emit(Tok("OP", "<", line, i, i + 1))
                    _emit(Tok("OP", "/", line, i + 1, i + 2))
                    j = i + 2
                    while j < n and src[j] in " \t\r\n":
                        if src[j] == "\n":
                            line += 1
                        j += 1
                    tstart = j
                    tline = line
                    while j < n and (src[j].isalnum() or src[j] in ("_", "$", ".", ":", "-")):
                        j += 1
                    if j > tstart:
                        _emit(Tok("IDENT", src[tstart:j], tline, tstart, j))
                    while j < n and src[j] in " \t\r\n":
                        if src[j] == "\n":
                            line += 1
                        j += 1
                    if j < n and src[j] == ">":
                        _emit(Tok("OP", ">", line, j, j + 1))
                        j += 1
                    jsx_stack.pop()
                    i = j
                    at_line_start = False
                    continue
                if _is_jsx_open_tag(src, i):
                    if i + 1 < n and src[i + 1] == ">":
                        _emit(Tok("OP", "<", line, i, i + 1))
                        _emit(Tok("OP", ">", line, i + 1, i + 2))
                        jsx_stack.append(["CHILDREN", 0])
                        i += 2
                    else:
                        _emit(Tok("OP", "<", line, i, i + 1))
                        jsx_stack.append(["TAG", 0])
                        i += 1
                    at_line_start = False
                    continue
            j = i + 1 if ch == "<" else i
            while j < n and src[j] not in ("<", "{"):
                if src[j] == "\n":
                    line += 1
                j += 1
            i = j
            at_line_start = i > 0 and src[i - 1] == "\n"
            continue

        if ch == "\n":
            line += 1
            i += 1
            at_line_start = True
            continue
        if ch in " \t\r":
            i += 1
            continue

        start = i
        start_line = line

        if preproc_lines and at_line_start and ch == "#":
            j = i + 1
            while j < n:
                if src[j] == "\\" and j + 1 < n and src[j + 1] == "\n":
                    line += 1
                    j += 2
                    continue
                if src[j] == "\n":
                    break
                j += 1
            _emit(Tok("PREPROC", src[start:j], start_line, start, j))
            i = j
            at_line_start = False
            continue

        at_line_start = False

        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            j = i + 2
            while j < n and src[j] != "\n":
                j += 1
            _emit(Tok("COMMENT", src[start:j], start_line, start, j))
            i = j
            continue

        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            j = i + 2
            depth = 1
            while j < n and depth > 0:
                if nested_block_comments and src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    if src[j] == "\n":
                        line += 1
                    j += 1
            _emit(Tok("COMMENT", src[start:j], start_line, start, j))
            i = j
            continue

        in_jsx_tag = bool(jsx_stack and jsx_stack[-1][0] == "TAG")
        if in_jsx_tag:
            angle_depth = int(jsx_stack[-1][1])
            if ch == "{":
                _emit(Tok("OP", "{", start_line, start, i + 1))
                jsx_stack.append(["EXPR", 1])
                i += 1
                continue
            if ch == "/" and i + 1 < n and src[i + 1] == ">" and angle_depth == 0:
                _emit(Tok("OP", "/", start_line, i, i + 1))
                _emit(Tok("OP", ">", start_line, i + 1, i + 2))
                jsx_stack.pop()
                i += 2
                continue
            if ch == "<":
                jsx_stack[-1][1] = angle_depth + 1
                _emit(Tok("OP", "<", start_line, start, i + 1))
                i += 1
                continue
            if ch == ">":
                _emit(Tok("OP", ">", start_line, start, i + 1))
                if angle_depth > 0:
                    jsx_stack[-1][1] = angle_depth - 1
                else:
                    jsx_stack[-1] = ["CHILDREN", 0]
                i += 1
                continue
            if ch == ";" and angle_depth == 0:
                jsx_stack.pop()
                _emit(Tok("OP", ";", start_line, start, i + 1))
                i += 1
                continue

        if js_regex_literals and not in_jsx_tag and ch == "/" and _can_start_js_regex(src, last_code_tok, i, jsx=jsx):
            re_end = _scan_js_regex(src, i)
            if re_end != -1:
                _emit(Tok("REGEX", src[start:re_end], start_line, start, re_end))
                i = re_end
                continue

        if jsx and not in_jsx_tag and ch == "<" and _can_start_jsx(last_code_tok) and _is_jsx_open_tag(src, i):
            if i + 1 < n and src[i + 1] == ">":
                _emit(Tok("OP", "<", start_line, i, i + 1))
                _emit(Tok("OP", ">", start_line, i + 1, i + 2))
                jsx_stack.append(["CHILDREN", 0])
                i += 2
            else:
                _emit(Tok("OP", "<", start_line, start, i + 1))
                jsx_stack.append(["TAG", 0])
                i += 1
            continue

        if swift_strings and ch == "#":
            sw_end = _scan_swift_extended_string(src, i)
            if sw_end != -1:
                line += src.count("\n", start, sw_end)
                _emit(Tok("STR", src[start:sw_end], start_line, start, sw_end))
                i = sw_end
                continue

        if cpp_raw_strings:
            r_idx = -1
            if ch == "R" and i + 1 < n and src[i + 1] == '"':
                r_idx = i
            elif src.startswith('u8R"', i):
                r_idx = i + 2
            elif ch in ("u", "U", "L") and i + 2 < n and src[i + 1] == "R" and src[i + 2] == '"':
                r_idx = i + 1
            if r_idx != -1:
                paren = src.find("(", r_idx + 2)
                if paren != -1 and paren - (r_idx + 2) <= 16:
                    delim = src[r_idx + 2 : paren]
                    if not any(c in " \t\r\n()\\" for c in delim):
                        closing = ")" + delim + '"'
                        end_idx = src.find(closing, paren + 1)
                        end = n if end_idx == -1 else end_idx + len(closing)
                        line += src.count("\n", start, end)
                        _emit(Tok("STR", src[start:end], start_line, start, end))
                        i = end
                        continue

        if csharp_strings and ch in ("@", "$"):
            prefix_end = i
            is_verbatim = False
            while prefix_end < n and src[prefix_end] in ("@", "$") and prefix_end - i < 2:
                if src[prefix_end] == "@":
                    is_verbatim = True
                prefix_end += 1
            if prefix_end < n and src[prefix_end] == '"':
                if is_verbatim:
                    j = prefix_end + 1
                    while j < n:
                        if src[j] == '"':
                            if j + 1 < n and src[j + 1] == '"':
                                j += 2
                                continue
                            j += 1
                            break
                        if src[j] == "\n":
                            line += 1
                        j += 1
                    _emit(Tok("STR", src[start:j], start_line, start, j))
                    i = j
                    continue
                end, line = _scan_quoted(src, prefix_end, '"', line, stop_at_newline=True)
                _emit(Tok("STR", src[start:end], start_line, start, end))
                i = end
                continue

        if ch == '"' and src.startswith('"""', i):
            end_idx = src.find('"""', i + 3)
            end = n if end_idx == -1 else end_idx + 3
            line += src.count("\n", start, end)
            _emit(Tok("STR", src[start:end], start_line, start, end))
            i = end
            continue

        if ch == '"':
            end, line = _scan_quoted(src, i, '"', line, stop_at_newline=True)
            _emit(Tok("STR", src[start:end], start_line, start, end))
            i = end
            continue

        if template_strings and ch == "`":
            end, line = _scan_quoted(src, i, "`", line, stop_at_newline=False)
            _emit(Tok("STR", src[start:end], start_line, start, end))
            i = end
            continue

        if ch == "'":
            end, line = _scan_quoted(src, i, "'", line, stop_at_newline=True)
            kind = "STR" if single_quote_string else "CHAR"
            _emit(Tok(kind, src[start:end], start_line, start, end))
            i = end
            continue

        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in ("_", "$")):
                j += 1
            _emit(Tok("IDENT", src[start:j], start_line, start, j))
            i = j
            continue

        if ch.isdigit():
            j = i + 1
            while j < n:
                if src[j].isalnum() or src[j] in ("_", "."):
                    j += 1
                elif cpp_raw_strings and src[j] == "'" and j + 1 < n and src[j + 1].isalnum():
                    j += 2
                else:
                    break
            _emit(Tok("NUM", src[start:j], start_line, start, j))
            i = j
            continue

        if jsx_stack and jsx_stack[-1][0] == "EXPR":
            if ch == "{":
                jsx_stack[-1][1] = int(jsx_stack[-1][1]) + 1
            elif ch == "}":
                new_depth = int(jsx_stack[-1][1]) - 1
                if new_depth <= 0:
                    jsx_stack.pop()
                else:
                    jsx_stack[-1][1] = new_depth

        matched_op = next((op for op in multi_ops if src.startswith(op, i)), None)
        end = i + len(matched_op) if matched_op is not None else i + 1
        _emit(Tok("OP", src[start:end], start_line, start, end))
        i = end

    return toks


def match_delim(toks: list[Tok], open_idx: int) -> int:
    """Returns index of matching closing delimiter for `toks[open_idx]`, or `len(toks) - 1`."""
    open_ch = toks[open_idx].raw
    close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
    depth = 0
    for idx in range(open_idx, len(toks)):
        raw = toks[idx].raw
        if raw == open_ch:
            depth += 1
        elif raw == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    return len(toks) - 1


def split_brace_stmts(
    body: list[Tok],
    *,
    decl_kw: frozenset[str],
    ctrl_kw: frozenset[str],
    min_tokens: int = 5,
    split_on_newline: bool = False,
) -> list[list[Tok]]:
    """Splits a function body token stream into normalized candidate statement segments."""
    segs: list[list[Tok]] = []
    cur: list[Tok] = []
    paren_depth = 0
    brace_stack: list[int] = []
    prev_line = body[0].line if body else 0

    for tok in body:
        if (
            split_on_newline
            and cur
            and paren_depth == 0
            and tok.line > prev_line
            and cur[-1].raw not in (",", "(", "[", "{", "+", "-", "*", "/", "=", "==", "!=", "&&", "||", ".", "->", "=>", "?", ":")
            and tok.raw not in (".", "->", "?", ":", "{", "}", ")", "]")
        ):
            segs.append(cur)
            cur = []
        raw = tok.raw
        cur.append(tok)
        prev_line = tok.line
        if raw in ("(", "["):
            paren_depth += 1
        elif raw in (")", "]"):
            paren_depth = max(0, paren_depth - 1)
        elif raw == "{":
            brace_stack.append(paren_depth)
            paren_depth = 0
            segs.append(cur)
            cur = []
        elif raw == "}":
            if len(cur) > 1:
                segs.append(cur[:-1])
            paren_depth = brace_stack.pop() if brace_stack else 0
            segs.append([tok])
            cur = []
        elif raw == ";" and paren_depth == 0:
            segs.append(cur)
            cur = []
    if cur:
        segs.append(cur)

    out: list[list[Tok]] = []
    for seg in segs:
        if len(seg) < min_tokens or seg[0].raw in decl_kw or seg[-1].raw == "}":
            continue
        if seg[-1].raw == "{" and seg[0].raw not in ctrl_kw:
            continue
        out.append(seg)
    return out


def normalize_stmt(
    seg: list[Tok],
    *,
    kept_kw: frozenset[str],
    member_ops: frozenset[str] = frozenset({".", "->"}),
) -> NormStmt:
    """Computes an evasion-resistant normalized fingerprint for a statement segment."""
    shape: list[str] = []
    members: list[str] = []
    norm: list[str] = []
    prev_member_op = False

    for tok in seg:
        kind = tok.kind
        raw = tok.raw
        if kind == "IDENT":
            if prev_member_op:
                members.append(raw)
                shape.append("I")
                norm.append("." + raw)
            elif raw in kept_kw:
                shape.append(raw)
                norm.append(raw)
            else:
                shape.append("I")
                norm.append("I")
        elif kind == "NUM":
            shape.append("0")
            norm.append("0")
        elif kind in ("STR", "CHAR", "REGEX"):
            shape.append("S")
            norm.append("S")
        else:
            shape.append(raw)
            norm.append(raw)
        prev_member_op = kind == "OP" and raw in member_ops

    key_bytes = (" ".join(shape) + "|" + ",".join(members)).encode("utf-8")
    digest = blake2s(key_bytes, digest_size=8).digest()
    return NormStmt(key=digest, token_count=len(seg), norm_tokens=tuple(norm))


def extract_brace_functions(
    rel: str,
    lang: str,
    code_toks: list[Tok],
    *,
    decl_kw: frozenset[str],
    ctrl_kw: frozenset[str],
    kept_kw: frozenset[str],
    fn_kw: frozenset[str] = frozenset(),
    allow_arrow: bool = False,
    allow_c_style_defs: bool = False,
    split_on_newline: bool = False,
    member_ops: frozenset[str] = frozenset({".", "->"}),
) -> list[FuncInfo]:
    """Extracts production functions/methods and normalized statement lists from brace-language tokens."""
    n = len(code_toks)
    out: list[FuncInfo] = []
    seen: Counter[str] = Counter()

    def record(name: str, body: list[Tok]) -> None:
        base = f"{rel}::{name}"
        seen[base] += 1
        fid = f"{base}#{seen[base]}" if seen[base] > 1 else base
        stmts = tuple(
            normalize_stmt(seg, kept_kw=kept_kw, member_ops=member_ops)
            for seg in split_brace_stmts(
                body,
                decl_kw=decl_kw,
                ctrl_kw=ctrl_kw,
                split_on_newline=split_on_newline,
            )
        )
        out.append(FuncInfo(fn_id=fid, rel_path=rel, lang=lang, body_tokens=len(body), stmts=stmts))

    def scan_range(lo: int, hi: int, scope: str = "") -> None:
        i = lo
        while i < hi:
            tok = code_toks[i]
            raw = tok.raw

            if raw in ("class", "struct", "namespace", "interface", "object", "extension", "protocol", "enum"):
                if i + 1 < hi and code_toks[i + 1].kind == "IDENT":
                    cname = code_toks[i + 1].raw
                    j = i + 2
                    while j < hi and code_toks[j].raw not in ("{", ";"):
                        j += 1
                    if j < hi and code_toks[j].raw == "{":
                        close_c = match_delim(code_toks, j)
                        next_scope = f"{scope}::{cname}" if scope else cname
                        scan_range(j + 1, min(close_c, hi), next_scope)
                        i = close_c + 1
                        continue
                i += 1
                continue

            if fn_kw and raw in fn_kw:
                j = i + 1
                if j < hi and code_toks[j].raw == "<":
                    depth = 0
                    while j < hi:
                        if code_toks[j].raw == "<":
                            depth += 1
                        elif code_toks[j].raw in (">", ">>"):
                            depth -= 2 if code_toks[j].raw == ">>" else 1
                            if depth <= 0:
                                j += 1
                                break
                        j += 1
                fname = "anon"
                if j < hi and code_toks[j].kind == "IDENT":
                    fname = code_toks[j].raw
                    j += 1
                while j < hi and code_toks[j].raw not in ("{", ";"):
                    if code_toks[j].raw in ("(", "["):
                        j = match_delim(code_toks, j) + 1
                    else:
                        j += 1
                if j < hi and code_toks[j].raw == "{":
                    close_c = match_delim(code_toks, j)
                    full_name = f"{scope}::{fname}" if scope else fname
                    record(full_name, code_toks[j + 1 : min(close_c, hi)])
                    i = close_c + 1
                    continue
                i = j + 1
                continue

            if allow_arrow and raw == "=" and i > lo and code_toks[i - 1].kind == "IDENT":
                fname = code_toks[i - 1].raw
                j = i + 1
                if j < hi and code_toks[j].raw == "async":
                    j += 1
                if j < hi and code_toks[j].raw == "(":
                    close_p = match_delim(code_toks, j)
                    k = close_p + 1
                    if k < hi and code_toks[k].raw == ":":
                        k += 1
                        while k < hi and code_toks[k].raw not in ("=>", ";", "{"):
                            k += 1
                    if k + 1 < hi and code_toks[k].raw == "=>" and code_toks[k + 1].raw == "{":
                        close_c = match_delim(code_toks, k + 1)
                        full_name = f"{scope}::{fname}" if scope else fname
                        record(full_name, code_toks[k + 2 : min(close_c, hi)])
                        i = close_c + 1
                        continue

            if (
                allow_c_style_defs
                and tok.kind == "IDENT"
                and raw not in NON_FN_HEADER_KW
                and raw not in kept_kw
                and i + 1 < hi
                and code_toks[i + 1].raw == "("
            ):
                prev_raw = code_toks[i - 1].raw if i > lo else ""
                if prev_raw not in (".", "->", "=", ",", "(", "[", "return", "new", "throw", "&&", "||", "?", ":"):
                    close_p = match_delim(code_toks, i + 1)
                    k = close_p + 1
                    p_depth = 0
                    found_brace = -1
                    while k < hi and k - close_p <= 64:
                        kr = code_toks[k].raw
                        if kr in ("(", "["):
                            p_depth += 1
                        elif kr in (")", "]"):
                            p_depth = max(0, p_depth - 1)
                        elif p_depth == 0:
                            if kr == "{":
                                found_brace = k
                                break
                            if kr in (";", "=", "}"):
                                break
                        k += 1
                    if found_brace != -1:
                        close_c = match_delim(code_toks, found_brace)
                        full_name = f"{scope}::{raw}" if scope else raw
                        record(full_name, code_toks[found_brace + 1 : min(close_c, hi)])
                        i = close_c + 1
                        continue

            i += 1

    scan_range(0, n)
    return out


def is_test_path(rel_path: str) -> bool:
    """Generic test-file path filter across languages."""
    raw_norm = rel_path.replace("\\", "/")
    raw_parts = raw_norm.split("/")
    low_parts = [p.lower() for p in raw_parts]
    if any(p in ("tests", "test", "__tests__", "spec", "benches", "examples") for p in low_parts[:-1]):
        return True
    raw_name = raw_parts[-1]
    low_name = low_parts[-1]
    low_stem = low_name.rsplit(".", 1)[0]
    return (
        low_stem.startswith("test_")
        or low_stem.endswith(("_test", "_tests", ".test", ".spec"))
        or raw_name.endswith(
            (
                "Test.cs",
                "Tests.cs",
                "Test.kt",
                "Tests.kt",
                "Test.swift",
                "Tests.swift",
                "Test.cpp",
                "Tests.cpp",
                "Test.cc",
                "Tests.cc",
                "Test.ts",
                "Tests.ts",
                "Test.js",
                "Tests.js",
            )
        )
    )


def scan_brace_corpus(
    files: dict[str, str],
    *,
    lang: str,
    lex_kwargs: dict[str, object],
    extract_kwargs: dict[str, object],
    skip_kinds: frozenset[str] = frozenset({"COMMENT"}),
    jsx_exts: frozenset[str] = frozenset(),
) -> tuple[dict[str, str], dict[str, list[Tok]], list[FuncInfo], dict[str, int]]:
    """Shared corpus scanner for brace-delimited languages (filters tests, lexes, extracts functions)."""
    prod_files = {rel: src for rel, src in sorted(files.items()) if not is_test_path(rel)}
    toks_by_file: dict[str, list[Tok]] = {}
    funcs: list[FuncInfo] = []
    tok_counts: dict[str, int] = {}
    for rel, src in prod_files.items():
        if jsx_exts and posixpath.splitext(rel)[1].lower() in jsx_exts:
            toks = lex_cfamily(src, **lex_kwargs, jsx=True)
        else:
            toks = lex_cfamily(src, **lex_kwargs)
        code = [t for t in toks if t.kind not in skip_kinds]
        toks_by_file[rel] = toks
        tok_counts[rel] = len(code)
        funcs.extend(extract_brace_functions(rel, lang, code, **extract_kwargs))
    return prod_files, toks_by_file, funcs, tok_counts
