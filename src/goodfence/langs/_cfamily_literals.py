"""Offset-based scanners for C-family literals and block comments."""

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
