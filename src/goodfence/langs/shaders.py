"""Shader tokens, path-independent dependencies and structural facts."""

from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import replace
from heapq import merge
import re

from goodfence.langs._cfamily import _filter_code_tokens, brace_facts
from goodfence.langs._cfamily_lex import Tok, _WGSL_BREAK, lex_cfamily
from goodfence.langs._cfamily_literals import block_comment_span
from goodfence.langs._cpp_scan import _SPLICE
from goodfence.langs._include_layers import include_ops
from goodfence.langs._wgsl_ops import wgsl_ops
from goodfence.model import BlobFacts, SuppressionFact


def _directive(src: str, tokens: list[Tok], start: int) -> tuple[Tok, int]:
    first = tokens[start]
    end = first.end
    name = ""
    depth = 0
    index = start + 1
    while index < len(tokens):
        token = tokens[index]
        continuation = name == "import" and token.raw == "{" and tokens[index - 1].raw in ("import", "::")
        if not depth and not continuation and _WGSL_BREAK.search(src, end, token.start):
            break
        if token.kind != "COMMENT":
            if not name:
                name = token.raw
            elif name == "import":
                if token.raw == "{":
                    depth += 1
                    if depth > 64:
                        raise ValueError("import group depth exceeded")
                elif token.raw == "}":
                    depth -= 1
                    if depth < 0:
                        raise ValueError("unmatched import brace")
        end = token.end
        index += 1
        if not depth and token.kind == "COMMENT" and _WGSL_BREAK.search(token.raw):
            break
    if depth:
        raise ValueError("unterminated import group")
    return Tok("PREPROC", src[first.start:end], first.line, first.start, end), index


def shader_tokens(lang: str, src: str) -> list[Tok]:
    if lang in ("hlsl", "gdshader"):
        return lex_cfamily(src, preproc_lines=True, shader_numbers=True)
    if lang != "wgsl":
        raise ValueError(f"unknown shader language {lang!r}")
    tokens = lex_cfamily(src, wgsl=True, shader_numbers=True)
    for token in tokens:
        if token.kind == "COMMENT" and token.raw.startswith("/*"):
            if not block_comment_span(src, token.start, nested=True)[1]:
                raise ValueError("unterminated block comment")
    result = []
    index = end = 0
    logical_start = True
    while index < len(tokens):
        token = tokens[index]
        if _WGSL_BREAK.search(src, end, token.start):
            logical_start = True
        if logical_start and token.raw == "#":
            token, index = _directive(src, tokens, index)
        else:
            index += 1
        if token.kind == "COMMENT":
            logical_start |= bool(_WGSL_BREAK.search(token.raw))
        else:
            logical_start = False
        result.append(token)
        end = token.end
    return result


_WGSL_CTRL = frozenset("if else switch case default for while loop continuing".split())
_WGSL = {
    "decl_kw": frozenset({"struct", "alias", "fn"}),
    "ctrl_kw": _WGSL_CTRL,
    "kept_kw": _WGSL_CTRL | frozenset("return break continue discard let var const true false".split()),
    "member_ops": frozenset({"."}),
    "fn_kw": frozenset({"fn"}),
}
_C_CTRL = frozenset("if else for while do switch".split())
_C_STYLE = {
    "decl_kw": frozenset("struct class namespace cbuffer tbuffer typedef".split()),
    "ctrl_kw": _C_CTRL,
    "kept_kw": _C_CTRL | frozenset("case default return break continue discard const static true false".split()),
    "allow_c_style_defs": True,
}
_SKIP = frozenset({"COMMENT", "PREPROC"})


def _wgsl_diagnostics(tokens: list[Tok]) -> Iterator[SuppressionFact]:
    """Match a diagnostic control once, including when introduced by an attribute."""
    code = [t for t in tokens if t.kind != "COMMENT"]
    for i, tok in enumerate(code):
        if tok.raw != "diagnostic" or i + 5 >= len(code):
            continue
        prev = code[i - 1] if i else None
        attribute = prev is not None and prev.raw == "@"
        if prev and not attribute and prev.kind != "PREPROC" and prev.raw not in (";", "{", "}"):
            continue
        if [t.raw for t in code[i + 1:i + 4]] != ["(", "off", ","] or code[i + 4].kind != "IDENT":
            continue
        j = i + 5
        while j + 1 < len(code) and code[j].raw == "." and code[j + 1].kind == "IDENT":
            j += 2
        rule = "".join(t.raw for t in code[i + 4:j])
        if j < len(code) and code[j].raw == ",":
            j += 1
        if j < len(code) and code[j].raw == ")":
            if attribute:
                yield SuppressionFact(prev.line, "@diagnostic", rule)
            else:
                yield SuppressionFact(tok.line, "diagnostic", rule)


def _c_tokens(lang: str, src: str) -> list[Tok]:
    """Join preprocessing lines before lexing, then restore physical lines for structural sites."""
    splices = []
    removed = 0
    for match in _SPLICE.finditer(src):
        splices.append(match.start() - removed)
        removed += match.end() - match.start()
    if splices:
        src = _SPLICE.sub("", src)
    src = src.replace("\v", " ").replace("\f", " ")
    # A multiline block comment inside a directive must not expose the rest as code.
    breaks = []
    if "#" in src and "/*" in src:
        parts = []
        start = 0
        for tok in lex_cfamily(src, shader_numbers=True):
            if tok.kind == "COMMENT" and "\n" in tok.raw:
                parts.extend((src[start:tok.start], tok.raw.replace("\n", " ")))
                breaks.extend(tok.start + m.end() for m in re.finditer("\n", tok.raw))
                start = tok.end
        if parts:
            src = "".join((*parts, src[start:]))
    tokens = shader_tokens(lang, src)
    if splices or breaks:
        offsets = list(merge(splices, breaks))
        return [replace(t, line=t.line + bisect_right(offsets, t.start)) for t in tokens]
    return tokens


def _disabled_codes(words: list[str]) -> Iterator[str]:
    """Read semicolon-separated warning modes with one set of codes per pragma."""
    if words[:4] != ["#", "pragma", "warning", "("] or words[-1] != ")":
        return
    seen = set()
    start = 4
    for i in range(start, len(words)):
        if words[i] not in (";", ")"):
            continue
        if words[start:start + 2] == ["disable", ":"]:
            for code in words[start + 2:i]:
                if code.isascii() and code.isdecimal() and code not in seen:
                    seen.add(code)
                    yield code
        if words[i] == ")":
            break
        start = i + 1


def shader_facts(lang: str, src: str, *, dependencies_only: bool = False) -> BlobFacts:
    """Capture all dependency arms before selecting balanced branches for brace extraction."""
    if lang == "wgsl":
        tokens = shader_tokens(lang, src)
        decl, ops, errors = wgsl_ops(src, tokens)
    else:
        decl, ops, errors = include_ops(lang, src)
    if dependencies_only:
        return BlobFacts(0, 0, False, (), (), decl, (), ops, errors)

    if lang != "wgsl":
        tokens = _c_tokens(lang, src)
    hits = list(_wgsl_diagnostics(tokens)) if lang == "wgsl" else []
    macros = 0
    for i, tok in enumerate(tokens):
        if tok.kind != "PREPROC":
            continue
        words = [t.raw for t in lex_cfamily(tok.raw, wgsl=lang == "wgsl") if t.kind != "COMMENT"]
        if "/*" in tok.raw:
            # Expose conditional heads such as #/**/if to the shared branch filter.
            tokens[i] = replace(tok, raw=" ".join(words))
        if words[:2] == ["#", "define"]:
            macros += 1
        elif lang == "hlsl":
            hits.extend(SuppressionFact(tok.line, "#pragma warning", code) for code in _disabled_codes(words))
    return brace_facts(
        lang, _filter_code_tokens(tokens, _SKIP), extract_kwargs=_WGSL if lang == "wgsl" else _C_STYLE,
        macro_count=macros, suppressions=tuple(hits), declarations=decl, layer_ops=ops, errors=errors,
    )
