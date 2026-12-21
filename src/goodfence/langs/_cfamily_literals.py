"""Offset-based scanners for C-family literals and block comments."""

import operator
import re
import unicodedata
from functools import partial
from typing import Callable

Body = Callable[[str, int, int], tuple[int, int, str]]


def block_comment_end(src: str, i: int, *, nested: bool) -> int:
    return block_comment_span(src, i, nested=nested)[0]


def block_comment_span(src: str, i: int, *, nested: bool) -> tuple[int, bool]:
    if not nested:
        end = src.find("*/", i + 2)
        return (len(src), False) if end == -1 else (end + 2, True)
    j = i + 2
    depth = 1
    while j < len(src) and depth:
        if src.startswith("*/", j):
            depth -= 1
            j += 2
        elif src.startswith("/*", j):
            depth += 1
            j += 2
        else:
            j += 1
    return j, depth == 0


def scan_quoted(
    src: str, quote_idx: int, quote_ch: str, line: int, *, stop_at_newline: bool = True, splice: bool = False,
) -> tuple[int, int]:
    n = len(src)
    j = quote_idx + 1
    while j < n:
        ch = src[j]
        if ch == "\\":
            k = j + 1
            while splice and k < n and src[k] in " \t":
                k += 1
            if src.startswith("\r\n", k):
                line += 1
                j = k + 2
                continue
            if src.startswith("\n", k):
                line += 1
                j = k + 1
                continue
            j = min(n, j + 2)
            continue
        if ch == quote_ch:
            return j + 1, line
        if ch == "\n":
            if stop_at_newline:
                break
            line += 1
        j += 1
    return j, line


def js_regex_span(src: str, slash_idx: int) -> tuple[int, bool]:
    """Return the scanned boundary and whether a closing slash was found."""
    n = len(src)
    j = slash_idx + 1
    in_class = False
    while j < n:
        ch = src[j]
        if ch in "\n\r":
            break
        if ch == "\\":
            j += 1
            if j == n or src[j] in "\n\r":
                break
        elif ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            j += 1
            while j < n and src[j].isalpha():
                j += 1
            return j, True
        j += 1
    return j, False


def _template_segment(src: str, j: int) -> tuple[int, str]:
    n = len(src)
    while j < n:
        if src[j] == "\\":
            j = min(j + 2, n)
        elif src.startswith("${", j):
            return j + 2, "}"
        elif src[j] == "`":
            return j + 1, ""
        else:
            j += 1
    return n, ""


def scan_template_body(src: str, j: int, line: int) -> tuple[int, int, str]:
    end, close = _template_segment(src, j)
    return end, line + src.count("\n", j, end), close


def probe_template_end(src: str, start: int, fuel: list[int]) -> int:
    """Skip nested templates using offsets and a stack of expression brace depths."""
    n = len(src)
    stack = [0]  # Zero marks template text.
    j = start + 1
    fuel[0] -= 1
    prev = ""
    while stack and j < n and fuel[0] >= 0:
        pos = j
        if stack[-1] == 0:
            j, close = _template_segment(src, j)
            if close:
                stack[-1] = 1
                prev = "{"
            else:
                stack.pop()
                prev = "`"
        else:
            ch = src[j]
            j += 1
            if ch in "'\"":
                j, _ = scan_quoted(src, pos, ch, 1)
            elif src.startswith("//", pos):
                nl = src.find("\n", j + 1)
                j = n if nl == -1 else nl
                fuel[0] -= j - pos
                continue
            elif src.startswith("/*", pos):
                j = block_comment_end(src, pos, nested=False)
                fuel[0] -= j - pos
                continue
            elif ch == "/" and prev in "({[,;=:?!&|":
                end, closed = js_regex_span(src, pos)
                if closed:
                    j = end
                else:
                    fuel[0] -= end - j
            elif ch == "`":
                stack.append(0)
            elif ch == "{":
                stack[-1] += 1
            elif ch == "}":
                stack[-1] -= 1
            if not ch.isspace():
                prev = ch
        fuel[0] -= j - pos
    return j if fuel[0] >= 0 else -1


def _scan_swift_body(src: str, j: int, line: int, *, close: str, esc: str, one_line: bool) -> tuple[int, int, str]:
    start = j
    while j < len(src):
        ch = src[j]
        if ch == '"' and src.startswith(close, j):
            j += len(close)
            break
        if ch == "\\" and src.startswith(esc, j):
            j += len(esc)
            if src.startswith("(", j):
                return j + 1, line + src.count("\n", start, j), ")"
            if j < len(src) and src[j] != "\n":
                j += 1
        elif ch == "\n" and one_line:
            break
        else:
            j += 1
    return j, line + src.count("\n", start, j), ""


def swift_body(src: str, i: int) -> tuple[Body | None, int, bool]:
    j = i
    while src.startswith("#", j):
        j += 1
    if not src.startswith('"', j):
        return None, j, False
    quote = '"""' if src.startswith('"""', j) else '"'
    hashes = "#" * (j - i)
    one_line = len(quote) == 1
    body = partial(_scan_swift_body, close=quote + hashes, esc="\\" + hashes, one_line=one_line)
    return body, j + len(quote), one_line


def scan_swift_regex(src: str, i: int, absent_close_widths: set[int]) -> int:
    j = i
    while src.startswith("#", j):
        j += 1
    width = j - i
    if width == 0 or width in absent_close_widths or not src.startswith("/", j):
        return -1
    close = "/" + "#" * width
    j += 1
    while j < len(src):
        if src.startswith(close, j):
            return j + len(close)
        j += 2 if src[j] == "\\" else 1
    # A later opener's slash breaks any preceding run of backslashes, so its
    # body has the same escape parity at every potential closing slash.
    absent_close_widths.add(width)
    return -1


def _scan_csharp_body(
    src: str, j: int, line: int, *, width: int, hole: str, verbatim: bool
) -> tuple[int, int, str]:
    start = j
    raw = width > 1
    escaped = not raw and not verbatim
    while j < len(src):
        ch = src[j]
        if ch == '"':
            if raw:
                end = j + 1
                while src.startswith('"', end):
                    end += 1
                closed = end - j >= width
                j = end
                if closed:
                    break
                continue
            if verbatim and src.startswith('""', j):
                j += 2
                continue
            j += 1
            break
        elif ch == "{" and hole:
            k = j + 1
            while src.startswith("{", k):
                k += 1
            entered = k - j >= len(hole) if raw else (k - j) % 2 == 1
            j = k
            if entered:
                return j, line + src.count("\n", start, j), hole
            continue
        elif escaped:
            if ch in "\r\n":
                break
            if ch == "\\" and j + 1 < len(src) and src[j + 1] not in "\r\n":
                j += 1
        j += 1
    return j, line + src.count("\n", start, j), ""


def csharp_body(src: str, i: int) -> tuple[Body | None, int]:
    verbatim = src.startswith("@", i)
    dollars = i + 1 if verbatim else i
    j = dollars
    while src.startswith("$", j):
        j += 1
    arity = j - dollars
    if not verbatim and arity and src.startswith("@", j):
        verbatim = True
        j += 1
    q = j
    while src.startswith('"', q):
        q += 1
    if q == j:
        return None, j
    width = q - j if q - j >= 3 and not verbatim else 1
    body = partial(_scan_csharp_body, width=width, hole="}" * arity, verbatim=verbatim)
    return body, j + width


_JS_UNICODE_ESCAPE = re.compile(r"\\u(?:([a-fA-F0-9]{4})|\{([a-fA-F0-9]+)\})")
_CS_UNICODE_ESCAPE = re.compile(r"\\(?:u([a-fA-F0-9]{4})|U([a-fA-F0-9]{8}))")


def _js_escape_character(match: re.Match[str]) -> str:
    digits = (match[1] or match[2]).lstrip("0")
    return chr(code) if len(digits) <= 6 and (code := int(digits or "0", 16)) <= 0x10FFFF else ""


def js_identifier(raw: str) -> str:
    """Normalize Unicode escapes in a lexed JavaScript identifier."""
    return _JS_UNICODE_ESCAPE.sub(_js_escape_character, raw) if "\\" in raw else raw


def csharp_identifier(raw: str) -> str:
    """Decode C# Unicode escapes and strip a leading verbatim `@`."""
    raw = raw[1:] if raw.startswith("@") else raw
    return _CS_UNICODE_ESCAPE.sub(_js_escape_character, raw) if "\\" in raw else raw


def js_ident_start(ch: str) -> bool:
    return ch in ("_", "$", "\u309b", "\u309c") or ch.isalpha() or ch.isidentifier()


_JS_ASCII_TAIL = re.compile(r"[a-zA-Z0-9_$]*")


def js_ident_continue_end(src: str, i: int) -> int:
    i = _JS_ASCII_TAIL.match(src, i).end()
    while i < len(src):
        ch = src[i]
        end = i + 1
        if ch == "\\" and (escape := _JS_UNICODE_ESCAPE.match(src, i)):
            ch, end = _js_escape_character(escape), escape.end()
        if ch.isascii():
            valid = ch.isalnum() or ch in ("_", "$")
        else:
            valid = (
                js_ident_start(ch) or unicodedata.category(ch) in ("Mn", "Mc", "Nd", "Pc")
                or ch in "\u00b7\u0387\u19da\u200c\u200d\u30fb\uff65" or "\u1369" <= ch <= "\u1371"
            )
        if not valid:
            break
        i = end
    return i


def js_escaped_ident_end(src: str, i: int) -> int:
    escape = _JS_UNICODE_ESCAPE.match(src, i)
    if escape is not None and js_ident_start(_js_escape_character(escape)):
        return js_ident_continue_end(src, escape.end())
    return i


def kotlin_ident_end(src: str, i: int) -> int:
    j = i + 1
    while j < len(src) and src[j] not in "`\r\n":
        j += 1
    return j + 1 if src.startswith("`", j) else j


def _kotlin_string_start(src: str, i: int) -> tuple[str, int, int]:
    j = i
    while src.startswith("$", j):
        j += 1
    quote = '"""' if src.startswith('"""', j) else '"' if src.startswith('"', j) else ""
    return quote, max(1, j - i), j + len(quote)


def scan_kotlin_string(
    src: str, i: int, line: int, emit_comment: Callable[[str, int, int, int], None] | None = None,
) -> tuple[int, int]:
    """Stack each string's delimiter and interpolation arity, or a hole brace."""
    quote, arity, j = _kotlin_string_start(src, i)
    if not quote:
        return i, line
    stack = [(quote, arity)]
    comment_end, comment_line = i, line
    while stack and j < len(src):
        delim, arity = stack[-1]
        ch = src[j]
        if delim == "}":
            if ch == "{":
                stack.append(("}", 0))
            elif ch == "}":
                stack.pop()
            elif ch in '"$':
                quote, arity, j = _kotlin_string_start(src, j)
                if quote:
                    stack.append((quote, arity))
                continue
            elif ch == "'":
                j, _ = scan_quoted(src, j, ch, line)
                continue
            elif ch == "`":
                j = kotlin_ident_end(src, j)
                continue
            elif src.startswith(("//", "/*"), j):
                if src[j + 1] == "/":
                    end = src.find("\n", j + 2)
                    end = len(src) if end == -1 else end
                else:
                    end = block_comment_end(src, j, nested=True)
                if emit_comment is not None:
                    comment_line += src.count("\n", comment_end, j)
                    emit_comment("COMMENT", j, end, comment_line)
                    comment_line += src.count("\n", j, end)
                    comment_end = end
                j = end
                continue
        elif ch == "$":
            k = j + 1
            while src.startswith("$", k):
                k += 1
            if k - j >= arity and src.startswith("{", k):
                stack.append(("}", 0))
                k += 1
            j = k
            continue
        elif src.startswith(delim, j):
            j += len(delim)
            while delim == '"""' and src.startswith('"', j):
                j += 1
            stack.pop()
            continue
        elif delim == '"':
            if ch in "\n\r":
                stack.pop()
                continue
            if ch == "\\" and j + 1 < len(src) and src[j + 1] not in "\r\n":
                j += 2
                continue
        j += 1
    return j, line + src.count("\n", i, j)


def scan_cpp_raw_string(src: str, i: int) -> int:
    if src.startswith('R"', i):
        r_idx = i
    elif src.startswith('u8R"', i):
        r_idx = i + 2
    elif src[i] in "uUL" and src.startswith('R"', i + 1):
        r_idx = i + 1
    else:
        return -1
    start = r_idx + 2
    paren = src.find("(", start, start + 17)
    if paren == -1:
        return -1
    delim = src[start:paren]
    if any(ch in " \t\r\n()\\" for ch in delim):
        return -1
    close = ")" + delim + '"'
    end = src.find(close, paren + 1)
    return len(src) if end == -1 else end + len(close)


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
_ZS = "\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
JS_WS = frozenset(" \t\r\n\v\f\u2028\u2029\ufeff" + _ZS)
EXTRA_WS = {"js": JS_WS - {"\n"}, "cs": frozenset("\v\f\u0085" + _ZS), "cpp": frozenset("\v\f"), "sw": frozenset("\0\v\f"), "rs": frozenset("\v\f\u0085\u200e\u200f\u2028\u2029")}

_BRACE_CTRL = frozenset({"if", "else", "for", "while", "switch", "catch", "try", "do", "guard", "when", "match", "loop"})
_ASI_CONT = frozenset({".", "?.", "::", "=", "+", "-", "*", "/", "&&", "||", ",", "?", ":", "=>", "->", "("})


def truncate_brace_return(body, closes, lang: str):
    """Exclude statements following an unconditional outer-level `return`."""
    m = len(body)
    k = 0
    at_stmt = True
    asi = lang in ("jsts", "kotlin", "swift")
    while k < m:
        r = body[k].raw
        if r == ";":
            at_stmt = True
            k += 1
            continue
        if r in ("{", "(", "["):
            if r == "{":
                at_stmt = True
            k = closes.get(k, k) + 1
            continue
        if at_stmt and body[k].kind in ("IDENT", "RAW_IDENT"):
            txt = r.removeprefix("r#") if lang == "rust" else r.strip("`")
            if txt == "return":
                if asi and (k + 1 >= m or body[k + 1].raw in (";", "}") or body[k + 1].line > body[k].line):
                    end = k + 2 if (k + 1 < m and body[k + 1].raw == ";") else k + 1
                    return body[:end]
                j = k + 1
                while j < m:
                    rj = body[j].raw
                    if rj in ("(", "[", "{"):
                        j = closes.get(j, j) + 1
                    elif rj == ";":
                        return body[: j + 1]
                    elif rj == "}" or (asi and body[j].line > body[j - 1].line and body[j - 1].raw not in _ASI_CONT):
                        return body[:j]
                    else:
                        j += 1
                return body[:m]
            if txt in _BRACE_CTRL:
                k += 2 if (txt == "if" and lang == "cpp" and k + 1 < m and body[k + 1].raw == "constexpr") else 1
                if txt == "guard":
                    while k < m and body[k].raw != "else":
                        k = (closes.get(k, k) if body[k].raw in ("(", "[", "{") else k) + 1
                    if k < m:
                        k += 1
                elif txt in ("if", "for", "while", "switch", "catch", "when"):
                    if k < m and body[k].raw == "(":
                        k = closes.get(k, k) + 1
                    elif lang in ("rust", "swift"):
                        while k < m and body[k].raw != "{":
                            k = (closes.get(k, k) if body[k].raw in ("(", "[") else k) + 1
                if k < m and body[k].raw == "{":
                    k = closes.get(k, k) + 1
                else:
                    while k < m:
                        if body[k].raw in ("(", "[", "{"):
                            k = closes.get(k, k) + 1
                        elif body[k].raw == ";" or (asi and k + 1 < m and body[k + 1].line > body[k].line and body[k].raw not in _ASI_CONT):
                            k += 1
                            break
                        else:
                            k += 1
                at_stmt = True
                continue
        prev = k
        k += 1
        at_stmt = asi and k < m and body[k].line > body[prev].line and body[prev].raw not in _ASI_CONT
    return body


def is_brace_empty(body, lang: str) -> bool:
    """Return True when a brace-delimited test body contains only no-op statements."""
    raws = [t.raw for t in body]
    m = len(raws)
    k = 0
    while k < m:
        r = raws[k]
        if r == ";":
            k += 1
        elif r == "return":
            k += 1
            if k < m and raws[k] == ";":
                k += 1
            elif raws[k : k + 2] == ["(", ")"]:
                k += 2
            elif lang == "rust" and raws[k : k + 5] == ["Ok", "(", "(", ")", ")"]:
                k += 5
            elif (lang == "jsts" and k < m and raws[k] in ("undefined", "null")) or (lang == "kotlin" and k < m and raws[k] == "Unit"):
                k += 1
            elif k < m:
                return False
        elif lang in ("rust", "kotlin", "swift") and raws[k : k + 2] == ["(", ")"]:
            k += 2
        elif lang == "rust" and raws[k : k + 5] == ["Ok", "(", "(", ")", ")"]:
            k += 5
        elif lang == "cpp" and raws[k : k + 3] == ["(", "void", ")"]:
            j = k + 3
            while j < m and raws[j] != ";":
                if raws[j] == ",":
                    if raws[j + 1 : j + 4] == ["(", "void", ")"]:
                        j += 4
                        continue
                    return False
                if raws[j] in ("(", "{"):
                    return False
                j += 1
            k = j + 1
        else:
            return False
    return True


_TI_CPP_SPLICE_RE = re.compile(r"(?:\\|\?\?/)[ \t\v\f]*\r?\n")
_TI_SIDE_EFFECT = frozenset({"++", "--", "await", "yield", "new", "=", "+=", "-=", "*=", "/="})
_TI_REFLEXIVE = frozenset({"==", "===", "is", "<=", ">="})
_TI_CMP = frozenset({"==", "===", "!=", "!==", "<", "<=", ">", ">=", "is", "is not"})
_TI_INT_CMP = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge}
_TI_PURE_OPS = frozenset({"::", "[", "]", "-", "+", "~", "!", "(", ")"})
_TI_TS_VALUE_OPS = frozenset({"+", "-", "*", "/", "%", "**", "&&", "||", "??", "==", "===", "!=", "!==", "<=", ">=", "=", "+=", "-=", "*=", "/=", "?"})
_TI_TS_LOW_PREC = _TI_TS_VALUE_OPS | frozenset({"<", ">"})
_TI_PY_LITS = {"True": ("bool", True), "False": ("bool", False), "None": ("null", None)}
_TI_OTHER_LITS = {"true": ("bool", True), "false": ("bool", False), "null": ("null", None), "nullptr": ("null", None), "nil": ("null", None)}
_TI_PY_EMPTY_STR_RE = re.compile(r'^[rRbBuUfF]{0,2}(?:""|\'\'|""""""|\'\'\'\'\'\')$')
_TI_SIMPLE_STR_RE = re.compile(r'^("[^"\\\n]*"|\'[^\'\\\n]*\')$')


def _ti_canon_ident(raw: str, lang: str) -> str:
    if lang == "jsts":
        return js_identifier(raw)
    if lang == "python":
        return raw if raw.isascii() else unicodedata.normalize("NFKC", raw)
    if lang == "cpp":
        return _TI_CPP_SPLICE_RE.sub("", raw) if ("\\" in raw or "??/" in raw) else raw
    if lang == "csharp":
        return csharp_identifier(raw)
    if lang in ("swift", "kotlin", "mobile"):
        return raw.strip("`")
    return raw.removeprefix("r#") if lang == "rust" else raw


def _ti_delim_closes(toks) -> dict[int, int]:
    closes, stack = {}, []
    for i, tok in enumerate(toks):
        if tok.raw in ("(", "[", "{"):
            stack.append(i)
        elif tok.raw in (")", "]", "}") and stack:
            closes[stack.pop()] = i
    return closes


def ti_step_depth(raw: str, depth: int) -> int:
    return depth + 1 if raw in ("(", "[", "{") else (max(0, depth - 1) if raw in (")", "]", "}") else depth)


def ti_tok_text(tok, lang: str) -> str:
    return _ti_canon_ident(tok.raw, lang) if tok.kind in ("IDENT", "RAW_IDENT") else tok.raw


def ti_split_commas(toks) -> list:
    parts, cur, depth = [], [], 0
    for t in toks:
        if t.raw == "," and depth == 0:
            if cur:
                parts.append(cur)
                cur = []
            continue
        depth = ti_step_depth(t.raw, depth)
        cur.append(t)
    if cur:
        parts.append(cur)
    return parts


def _ti_strip_parens(toks):
    lo, hi = 0, len(toks)
    while hi - lo >= 2 and toks[lo].raw == "(" and toks[hi - 1].raw == ")":
        depth, wraps = 0, True
        for k in range(lo, hi - 1):
            depth = ti_step_depth(toks[k].raw, depth)
            if depth == 0:
                wraps = False
                break
        if not wraps:
            break
        lo, hi = lo + 1, hi - 1
    return toks[lo:hi]


def _ti_has_top_op(toks, ops, *, track_angles: bool = False) -> bool:
    depth = angles = 0
    for t in toks:
        r = t.raw
        if r in ("(", "[", "{", ")", "]", "}"):
            depth = ti_step_depth(r, depth)
        elif track_angles and depth == 0 and r == "<":
            angles += 1
        elif track_angles and depth == 0 and r == ">" and angles > 0:
            angles -= 1
        elif depth == 0 and angles == 0 and r in ops:
            return True
    return False


def ti_strip_ts_wrappers(toks) -> list:
    cur = list(_ti_strip_parens(toks))
    while cur:
        if cur[-1].raw == "!" and not _ti_has_top_op(cur[:-1], _TI_TS_LOW_PREC):
            cur = list(_ti_strip_parens(cur[:-1]))
            continue
        depth, cut = 0, -1
        for k, t in enumerate(cur):
            depth = ti_step_depth(t.raw, depth)
            if depth == 0 and t.kind == "IDENT" and t.raw in ("as", "satisfies"):
                cut = k
        if (
            cut > 0
            and cut + 1 < len(cur)
            and not _ti_has_top_op(cur[:cut], _TI_TS_LOW_PREC)
            and not _ti_has_top_op(cur[cut + 1 :], _TI_TS_VALUE_OPS, track_angles=True)
        ):
            cur = list(_ti_strip_parens(cur[:cut]))
            continue
        break
    return cur


def ti_unwrap(toks, lang: str):
    return ti_strip_ts_wrappers(toks) if lang == "jsts" else _ti_strip_parens(toks)


def ti_norm_expr(toks, lang: str):
    expr = ti_unwrap(toks, lang)
    if not expr:
        return None
    out = []
    for idx, t in enumerate(expr):
        r = ti_tok_text(t, lang)
        if r in _TI_SIDE_EFFECT or (
            r == "(" and idx > 0 and (expr[idx - 1].kind in ("IDENT", "RAW_IDENT") or expr[idx - 1].raw in (")", "]"))
        ):
            return None
        if t.kind in ("IDENT", "RAW_IDENT", "NUM", "STR", "CHAR") or (r and r[0].isdigit()) or r in _TI_PURE_OPS:
            out.append(r)
        else:
            return None
    return tuple(out)


def _ti_split_chain(toks, op: str):
    depth, start, parts = 0, 0, []
    for k, t in enumerate(toks):
        depth = ti_step_depth(t.raw, depth)
        if depth == 0 and t.raw == op:
            if k == start:
                return None
            parts.append(toks[start:k])
            start = k + 1
    return [*parts, toks[start:]] if (parts and start < len(toks)) else None


def _ti_split_binary(toks, ops, lang: str):
    depth, k, n, found = 0, 0, len(toks), None
    while k < n:
        r = toks[k].raw
        if r in ("(", "[", "{", ")", "]", "}"):
            depth = ti_step_depth(r, depth)
        elif depth == 0:
            if r in ("&&", "||", "and", "or", "?"):
                return None
            if lang == "python" and r == "is" and k + 1 < n and toks[k + 1].raw == "not" and "is not" in ops:
                if found is not None:
                    return None
                found, k = (k, k + 2, "is not"), k + 2
                continue
            if r in ops:
                if found is not None:
                    return None
                found = (k, k + 1, r)
        k += 1
    return (toks[: found[0]], found[2], toks[found[1] :]) if (found and 0 < found[0] and found[1] < n) else None


def ti_const_literal(toks, lang: str):
    expr = ti_unwrap(toks, lang)
    if len(expr) == 1:
        r = ti_tok_text(expr[0], lang)
        table = _TI_PY_LITS if lang == "python" else _TI_OTHER_LITS
        if r in table:
            return table[r]
        if lang == "python" and _TI_PY_EMPTY_STR_RE.match(r):
            return ("str", "")
        if _TI_SIMPLE_STR_RE.match(r):
            return ("str", r[1:-1])
        digits = r.replace("_", "")
        return ("int", int(digits)) if (digits.isascii() and digits.isdigit()) else None
    if len(expr) == 2 and expr[0].raw in ("-", "+"):
        digits = expr[1].raw.replace("_", "")
        if digits.isascii() and digits.isdigit():
            return ("int", -int(digits) if expr[0].raw == "-" else int(digits))
    return None


def ti_eval_const_bool(toks, lang: str, depth: int = 0) -> bool | None:
    if depth > 8 or not (expr := ti_unwrap(toks, lang)):
        return None
    if (
        lang == "rust"
        and len(expr) == 7
        and ti_tok_text(expr[0], "rust") == "cfg"
        and expr[1].raw == "!"
        and (expr[2].raw, expr[6].raw) in (("(", ")"), ("[", "]"), ("{", "}"))
        and ti_tok_text(expr[3], "rust") == "any"
        and expr[4].raw == "("
        and expr[5].raw == ")"
    ):
        return False
    if (parts := _ti_split_chain(expr, "or" if lang == "python" else "||")) is not None:
        vals = [ti_eval_const_bool(p, lang, depth + 1) for p in parts]
        return True if any(v is True for v in vals) else (False if all(v is False for v in vals) else None)
    if (parts := _ti_split_chain(expr, "and" if lang == "python" else "&&")) is not None:
        vals = [ti_eval_const_bool(p, lang, depth + 1) for p in parts]
        return False if any(v is False for v in vals) else (True if all(v is True for v in vals) else None)
    if len(expr) >= 2 and ti_tok_text(expr[0], lang) == ("not" if lang == "python" else "!"):
        inner = ti_eval_const_bool(expr[1:], lang, depth + 1)
        return (not inner) if inner is not None else None
    if (lit := ti_const_literal(expr, lang)) is not None:
        kind, val = lit
        if kind == "bool":
            return val
        if kind == "int":
            return True if val == 1 else (False if val == 0 else None)
        return False if (lang == "python" and (kind == "null" or (kind == "str" and val == ""))) else None
    if (cmp := _ti_split_binary(expr, _TI_CMP, lang)) is not None:
        lhs, op, rhs = cmp
        la, rb = ti_const_literal(lhs, lang), ti_const_literal(rhs, lang)
        if la is not None and rb is not None and la[0] == rb[0]:
            if op in ("==", "===", "is"):
                return la[1] == rb[1]
            if op in ("!=", "!==", "is not"):
                return la[1] != rb[1]
            if la[0] == "int" and op in _TI_INT_CMP:
                return _TI_INT_CMP[op](la[1], rb[1])
    return None


def ti_is_tautology_cond(toks, lang: str) -> bool:
    expr = ti_unwrap(toks, lang)
    if ti_eval_const_bool(expr, lang) is True:
        return True
    parts = _ti_split_binary(expr, _TI_REFLEXIVE, lang)
    return parts is not None and ti_same_pure(parts[0], parts[2], lang)


def ti_is_strict_bool_true(toks, lang: str) -> bool:
    expr = ti_unwrap(toks, lang)
    if ti_const_literal(expr, lang) == ("bool", True):
        return True
    neg = "not" if lang == "python" else "!"
    return len(expr) >= 2 and ti_tok_text(expr[0], lang) == neg and ti_const_literal(expr[1:], lang) == ("bool", False)


def ti_same_pure(a, b, lang: str) -> bool:
    na, nb = ti_norm_expr(a, lang), ti_norm_expr(b, lang)
    return na is not None and na == nb


def ti_check_assert_args(
    fn_name: str, line: int, label: str, name: str, args, lang: str, truthy, falsy, eq, hits: list,
) -> None:
    if name in truthy and args and ti_is_tautology_cond(args[0], lang):
        hits.append((fn_name, "tautology", line, f"{label}(...)"))
    elif name in falsy and args and ti_eval_const_bool(args[0], lang) is False:
        hits.append((fn_name, "tautology", line, f"{label}(false)"))
    elif name in eq and len(args) >= 2 and ti_same_pure(args[0], args[1], lang):
        hits.append((fn_name, "tautology", line, f"{label}(...)"))


def ti_walk_brace_body(fn_name: str, eff, lang: str, on_tok) -> tuple[int, list]:
    cl, asserts, hits, k, m = _ti_delim_closes(eff), [0], [], 0, len(eff)
    while k < m:
        if eff[k].kind == "IDENT" and eff[k].raw == "if":
            p = k + 2 if (lang == "cpp" and k + 1 < m and eff[k + 1].raw == "constexpr") else k + 1
            if p < m and eff[p].raw == "(":
                cp = cl.get(p, p)
                if cp > p and ti_eval_const_bool(eff[p + 1 : cp], lang) is False:
                    hits.append((fn_name, "dead-guard", eff[k].line, "if (false)"))
                k += 1
                continue
        nxt = on_tok(k, cl, hits, asserts)
        k = nxt if nxt is not None else k + 1
    return asserts[0], hits


def ti_walk_expr_body(eff, on_tok) -> tuple[int, list]:
    cl, hits, asserts = _ti_delim_closes(eff), [], [0]
    for k in range(len(eff)):
        on_tok(k, cl, hits, asserts)
    return asserts[0], hits
