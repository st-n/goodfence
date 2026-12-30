"""Lexical token streams for compression measurement."""

from __future__ import annotations

import ast
import io
import posixpath
import re
import tokenize
import warnings
from array import array
from bisect import bisect_right
from collections.abc import Iterable
from heapq import merge
from itertools import chain

from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS, lex_cfamily
from goodfence.langs._cfamily_literals import block_comment_span
from goodfence.langs.jsts import JSX_EXTS, _js_streams
from goodfence.langs.rust import lex_rust
from goodfence.langs.shaders import shader_tokens

_CPP_RAW = re.compile(r'(?:u8|u|U|L)?R"([^()\\\s]{0,16})\(')


def _depth(n):
    if n > 128:
        raise ValueError("compression nesting limit exceeded")
    return n


def _python_tokens(src, offset=0, *, expression=False):
    # An AST value can exclude grouping parentheses that allowed continuation.
    if expression:
        src = "(\n" + src + "\n)"
        end = src.count("\n") + 1
        offset -= 1
    depth = 0
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if expression and tok.start[0] in (1, end):
            continue
        kind = tokenize.tok_name[tok.type]
        if kind in ("FSTRING_START", "TSTRING_START"):
            if not depth:
                yield offset + tok.start[0], "0", False
            depth = _depth(depth + 1)
        elif kind in ("FSTRING_END", "TSTRING_END"):
            depth -= 1
        elif not depth and kind in ("NAME", "NUMBER", "OP", "STRING"):
            raw = "0" if kind in ("NUMBER", "STRING") else tok.string
            yield offset + tok.start[0], raw, kind == "NAME"


def _python(src):
    yield _python_tokens(src)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", (SyntaxWarning, DeprecationWarning))
        tree = ast.parse(src)
    data = src.encode()
    starts = array("I", [0])
    starts.extend(m.end() for m in re.finditer(b"\n", data))
    budget = 8 * len(data) + 4096
    expressions = (ast.FormattedValue, getattr(ast, "Interpolation", ast.FormattedValue))
    for node in ast.walk(tree):
        if isinstance(node, expressions):
            value = node.value
            start = starts[value.lineno - 1] + value.col_offset
            end = starts[value.end_lineno - 1] + value.end_col_offset
            budget -= end - start
            if budget < 0:
                raise ValueError("compression expression byte limit exceeded")
            yield _python_tokens(data[start:end].decode(), value.lineno - 1, expression=True)


def _tokens(toks, splices=(), start=0, offset=0, *, wgsl=False):
    for tok in toks:
        raw = tok.raw
        # Frontends can recover at EOF. Don't score a truncated literal as clean.
        if tok.kind == "COMMENT":
            if raw.startswith("/*"):
                closed = block_comment_span(raw, 0, nested=True)[1] if wgsl else raw.endswith("*/", 2)
                if not closed:
                    raise ValueError("unterminated block comment")
            continue
        if tok.kind in ("STR", "CHAR") and raw:
            if match := _CPP_RAW.match(raw):
                closed = raw.endswith(')' + match[1] + '"', match.end())
            elif match := re.match(r'[bc]?r(#*)"', raw):
                closed = raw.endswith('"' + match[1], match.end())
            else:
                quote = int(raw[0] in "bc")  # Rust byte and C string prefixes.
                escapes = 0 if getattr(tok, "js_role", "") == "jsx-attr" else len(raw) - 1 - len(raw[:-1].rstrip("\\"))
                closed = raw.endswith(raw[quote], quote + 1) and escapes % 2 == 0
            if not closed:
                raise ValueError("unterminated literal")
        line = offset + tok.line + bisect_right(splices, start + tok.start)
        if tok.kind in ("NUM", "CHAR", "STR", "REGEX", "PREPROC"):
            raw = "0"
        yield line, raw, tok.kind in ("IDENT", "RAW_IDENT")


def _javascript(src, ext):
    holes = []
    toks = lex_cfamily(src, template_strings=True, single_quote_string=True, js_regex_literals=True,
                       jsx=ext in JSX_EXTS, typescript=ext in TYPESCRIPT_EXTS, template_expressions=holes)
    levels = {None: 0}
    for code, parent in _js_streams(toks, holes, src):
        for tok in code:
            if tok.kind == "STR" and src.startswith("`", tok.start):
                levels[tok.start] = _depth(levels[parent] + 1)
        yield _tokens(code)


_SPACE = r"(?:[ \t\v\f]|/\*(?:[^*\n]|\*(?!/))*\*/)*"
_DEFINE = re.compile("#" + _SPACE + r"define\b")


def _block_lines(src, cpp, splices):
    # A newline inside a block comment doesn't end a directive. Keep offsets
    # stable and let the lexer distinguish comments from quoted lookalikes.
    removed, parts, start = array("I"), [], 0
    for tok in lex_cfamily(src, cpp_raw_strings=cpp):
        if tok.kind == "COMMENT" and "\n" in tok.raw:
            parts.extend((src[start:tok.start], tok.raw.replace("\n", " ")))
            removed.extend(tok.start + m.end() for m in re.finditer("\n", tok.raw))
            start = tok.end
    parts.append(src[start:])
    return "".join(parts), array("I", merge(splices, removed)) if removed else splices


def _cpp(src, cpp, *, shader=None):
    # Map logical offsets back to physical lines, including splices inside a word.
    spans = ()
    if cpp and 'R"' in src and "\\\n" in src:
        spans = ((t.start, t.end) for t in lex_cfamily(src, cpp_raw_strings=True)
                 if t.kind == "STR" and _CPP_RAW.match(t.raw))
    splices, parts, start = array("I"), [], 0
    for left, right in chain(spans, [(len(src), len(src))]):
        chunk = src[start:left]
        for m in re.finditer(r"\\\n", chunk):
            splices.append(start + m.start() - 2 * len(splices))
        parts.extend((chunk.replace("\\\n", ""), src[left:right]))
        start = right
    src = "".join(parts).replace("\f", " ").replace("\v", " ")
    if "/*" in src and ("#" in src or "%:" in src):
        src, splices = _block_lines(src, cpp, splices)
    src = re.sub(r"(?m)^(" + _SPACE + r")%:", r"\1# ", src)
    toks = shader_tokens(shader, src) if shader else lex_cfamily(src, cpp_raw_strings=cpp, preproc_lines=True)
    for tok in toks:
        if tok.kind == "PREPROC" and _DEFINE.match(tok.raw):
            macro = lex_cfamily(tok.raw, cpp_raw_strings=cpp, shader_numbers=bool(shader))
            yield _tokens(macro, splices, tok.start, tok.line - 1)
    normal = (t for t in toks if t.kind != "PREPROC" or not _DEFINE.match(t.raw))
    yield _tokens(normal, splices)


def _streams(lang, path, src) -> Iterable[Iterable[tuple[int, str, bool]]]:
    if lang == "wgsl":
        return (_tokens(shader_tokens(lang, src), wgsl=True),)
    if lang in ("hlsl", "gdshader"):
        return _cpp(src, False, shader=lang)
    ext = posixpath.splitext(path)[1]
    if lang == "python":
        return _python(src)
    if lang == "rust":
        return (_tokens(lex_rust(src)),)
    if lang == "jsts":
        return _javascript(src, ext.lower())
    return _cpp(src, ext != ".c")
