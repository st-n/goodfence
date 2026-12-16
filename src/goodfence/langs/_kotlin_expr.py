"""Kotlin declaration headers and expression body boundaries."""

from goodfence.langs._cfamily_lex import Tok, after_generic_params

_KT_DECL_KW = {"fun", "val", "var", "class", "interface", "object", "typealias", "package", "import"}
_KT_VISIBILITY = {"public", "private", "protected", "internal"}
_KT_DECL = _KT_DECL_KW | _KT_VISIBILITY | {
    "override", "open", "abstract", "final", "sealed", "data", "suspend", "inline", "operator",
    "infix", "companion", "tailrec", "external", "expect", "actual", "const", "lateinit", "inner",
    "enum", "annotation", "value", "constructor", "init", "@",
}
_KT_EXPR_CONT = {
    ".", "?.", "::", ",", "+", "-", "*", "/", "%", "&&", "||", "==", "!=", "===", "!==",
    "<", ">", "<=", ">=", "=", ":", "..", "->", "as", "is", "in", "else", "catch", "finally",
    "to", "until", "downTo", "step",
}
_KT_INFIX = {"or", "and", "xor", "shl", "shr", "ushr"}
_KT_CONTROL = {"if", "while", "for", "when", "catch"}


def _after_group(toks: list[Tok], ends: list[int], j: int) -> int:
    return ends[j] + 1 if ends[j] >= 0 else len(toks)


def _kotlin_annotation_end(toks: list[Tok], ends: list[int], j: int, hi: int) -> int:
    j += 1
    while j + 1 < hi and toks[j].kind == "IDENT" and toks[j + 1].raw == ".":
        j += 2
    if j < hi and toks[j].kind == "IDENT":
        j += 1
    if j < hi and toks[j].raw == "(":
        j = _after_group(toks, ends, j)
    return j


def _kotlin_constructor_start(toks: list[Tok], ends: list[int], j: int, hi: int) -> int:
    while j < hi and toks[j].raw == "@":
        j = _kotlin_annotation_end(toks, ends, j, hi)
    if j < hi and toks[j].raw in _KT_VISIBILITY:
        j += 1
    return j if j < hi and toks[j].raw == "constructor" else hi


def kotlin_header_end(
    toks: list[Tok], ends: list[int], j: int, hi: int, *, type_decl: bool = False
) -> int:
    """Stop at the body or the start of the next declaration, leaving its tokens intact."""
    while j < hi:
        raw = toks[j].raw
        prev = toks[j - 1].raw
        if raw in ("{", "=", ";", "}") or raw in _KT_DECL_KW:
            break
        if raw == "@" and not type_decl:
            if prev not in (":", "->", "suspend"):
                break
            while j < hi and toks[j].raw == "@":
                j = _kotlin_annotation_end(toks, ends, j, hi)
            continue
        if (
            toks[j].line > toks[j - 1].line
            and prev not in (":", ",", "by", ".", "?.", "->")
            and raw not in (":", ",", "where", "by", ".")
        ):
            if type_decl and (constructor := _kotlin_constructor_start(toks, ends, j, hi)) < hi:
                j = constructor + 1
                continue
            break
        if raw == "<":
            j = after_generic_params(toks, j, hi, strict=False)
        elif raw in ("(", "["):
            j = _after_group(toks, ends, j)
        else:
            j += 1
    return j


def kotlin_fun_header(toks: list[Tok], ends: list[int], j: int, hi: int) -> tuple[str, int]:
    name = ""
    while j < hi:
        raw = toks[j].raw
        if raw == "<":
            j = after_generic_params(toks, j, hi, strict=False)
        elif raw == "@":
            j = _kotlin_annotation_end(toks, ends, j, hi)
        elif raw == "(":
            j = _after_group(toks, ends, j)
            if j >= hi or toks[j].raw not in (".", "?", "?."):
                return name, kotlin_header_end(toks, ends, j, hi) if name else j
        elif raw in _KT_DECL_KW or raw in ("{", "}", ";", "="):
            break
        else:
            if toks[j].kind == "IDENT":
                name = raw
            j += 1
    return name, j


def kotlin_expr_body(toks: list[Tok], ends: list[int], start: int, hi: int) -> int:
    j = start
    pending_operand = False
    object_header = False
    while j < hi:
        raw = toks[j].raw
        if raw in (";", "}"):
            break
        prev = toks[j - 1].raw
        nxt = toks[j + 1].raw if j + 1 < hi else ""
        object_value = raw == "object" and nxt in (":", "{")
        anonymous_fun = raw == "fun" and nxt == "("
        if toks[j].line > toks[j - 1].line:
            # Modifier spellings can also be identifiers in an expression.
            modified_decl = raw in _KT_DECL and nxt in _KT_DECL and (
                j > start or toks[j].line == toks[j + 1].line or raw in _KT_VISIBILITY
            )
            if (raw in _KT_DECL_KW or raw in ("@", "constructor", "init") or modified_decl) and not (object_value or anonymous_fun):
                break
            # The lexer emits the Elvis operator as two tokens, '?' and ':'.
            elvis = raw == "?" and nxt == ":"
            if (
                j > start and not pending_operand and not object_header and not elvis
                and prev not in _KT_EXPR_CONT and prev not in _KT_INFIX
                and raw not in _KT_EXPR_CONT and raw not in _KT_INFIX and raw != "{"
            ):
                break
        pending_operand = (
            raw in ("try", "else", "finally", "when") or (raw == "(" and prev in _KT_CONTROL)
            or (raw == "?" and prev == "as")
        )
        object_header = raw != "{" and (object_header or object_value)
        j = _after_group(toks, ends, j) if raw in ("(", "[", "{") else j + 1
    return min(j, hi)
