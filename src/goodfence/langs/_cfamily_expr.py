"""Delimiter indexing and expression boundaries for brace-language extraction."""

from collections.abc import Sequence
from typing import Protocol

from goodfence.langs._cfamily_lex import Tok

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
_CLOSE_TO_OPEN = {")": "(", "]": "[", "}": "{"}
CS_NOT_FN_NAME = frozenset(
    "bool byte sbyte char decimal double float int uint nint nuint long ulong short ushort "
    "object string dynamic void delegate".split()
)


class _RawToken(Protocol):
    @property
    def raw(self) -> str: ...


def delim_ends(toks: Sequence[_RawToken]) -> list[int]:
    """Index each delimiter type independently, as a single-delimiter scan would."""
    ends = [-1] * len(toks)
    stacks: dict[str, list[int]] = {"(": [], "[": [], "{": []}
    for i, tok in enumerate(toks):
        raw = tok.raw
        if raw in stacks:
            stacks[raw].append(i)
        elif (opener := _CLOSE_TO_OPEN.get(raw)) and stacks[opener]:
            ends[stacks[opener].pop()] = i
    return ends


def after_generic_params(
    toks: list[Tok], j: int, hi: int, *, strict: bool = True, failed: set[int] | None = None,
) -> int:
    """Return the next token, or hi when '<' cannot introduce this parameter list."""
    depth = 0
    pending: list[int] = []
    while j < hi:
        raw = toks[j].raw
        if strict and raw in (";", "{", "}", "=", "&&", "||", "(", ")"):
            break
        if raw == "<" and failed is not None:
            if j in failed:
                break
            pending.append(j)
        j += 1
        if raw == "<":
            depth += 1
        elif raw in (">", ">>", ">>>"):
            depth -= len(raw)
            if depth == 0:
                return j
            if depth < 0:
                return hi if strict else j
            if failed is not None:
                del pending[depth:]
    if failed is not None:
        failed.update(pending)
    return hi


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


def cs_rhs_end(
    toks: list[Tok], ends: list[int], start: int, hi: int, not_type: frozenset[str], no_semi_starts: set[int]
) -> tuple[int, int]:
    """Return the member RHS semicolon and where to resume after a malformed RHS."""
    if start in no_semi_starts:
        return -1, start
    rhs_starts = [start]
    start_line = toks[start - 1].line
    j = start
    value_start = start
    while j < hi:
        tok = toks[j]
        raw = tok.raw
        if raw == ";":
            return (j, j + 1) if j > start else (-1, start)
        if raw in _CLOSE_TO_OPEN:
            break
        if raw in ("(", "[", "{"):
            if not j < ends[j] < hi:
                break
            next_j = ends[j] + 1
            if j == value_start and raw == "[":
                value_start = next_j
            j = next_j
            continue
        if raw in ("=", "=>"):
            rhs_starts.append(j + 1)
        if (
            j > value_start and tok.line > start_line and tok.kind == "IDENT"
            and raw not in not_type and raw not in CS_NOT_FN_NAME
        ):
            prev = toks[j - 1]
            if prev.raw in (">", ">>", "]", ")", "*") or (prev.kind == "IDENT" and prev.raw not in not_type):
                paren = j + 1
                if paren < hi and toks[paren].raw == "<":
                    paren = after_generic_params(toks, paren, hi)
                if paren < hi and toks[paren].raw == "(" and paren < ends[paren] < hi - 1:
                    if toks[ends[paren] + 1].raw in ("=>", "{", "where"):
                        return -1, j
        j += 1
    # Later RHS starts visited at this depth share the same failed search.
    # Skipped groups can have their own semicolons and sibling declarations.
    no_semi_starts.update(rhs_starts)
    return -1, start


_JS_EXPRESSION_PREFIX = frozenset({
    "as", "await", "delete", "extends", "in", "instanceof", "new", "satisfies", "typeof", "void", "yield",
})
_JS_AS_TYPE_STOP = frozenset({
    ",", "=", ";", "&&", "||", "??", "?", ":", "+", "-", "*", "/", "%", "**",
    "==", "!=", "===", "!==", "<", "<=", ">", ">=", "in", "instanceof",
})
_JS_AS_PREV_STOP = frozenset({
    "+", "-", "*", "/", "%", "**", "&&", "||", "??", "==", "!=", "===", "!==",
    "?", ":", "in", "instanceof",
})


def js_angle_ends(toks: list[Tok], ends: list[int]) -> dict[int, int]:
    """Pair TS angle lists while keeping nested delimiter groups independent."""
    groups: list[tuple[int, list[int]]] = [(len(toks), [])]
    angles: dict[int, int] = {}
    for i, tok in enumerate(toks):
        if i == groups[-1][0]:
            groups.pop()
            continue
        openings = groups[-1][1]
        if ends[i] >= 0:
            groups.append((ends[i], []))
        elif tok.raw == "<":
            openings.append(i)
        elif tok.raw in (">", ">>", ">>>") and len(openings) >= len(tok.raw):
            for _ in tok.raw:
                angles[openings.pop()] = i + 1
        elif tok.raw in (";", "&&", "||", "==", "!=", "===", "!=="):
            openings.clear()
    return angles


def js_in_case_label(toks: list[Tok], idx: int, close_to_open: dict[int, int]) -> bool:
    """Return True when toks[idx] sits inside a `switch` `case ...:` label."""
    k = close_to_open.get(idx, idx) - 1
    while k >= 0 and toks[k].raw not in (";", "{", "}", ":"):
        if toks[k].raw == "case" and not (k and toks[k - 1].raw in (".", "?.", "#")):
            return True
        k = close_to_open[k] - 1 if k in close_to_open else k - 1
    return False


def js_value_end(toks: list[Tok], scope: int, idx: int) -> bool:
    """Return True when toks[idx] unambiguously terminates a JS/TS expression."""
    if idx < scope:
        return False
    tok = toks[idx]
    if tok.raw in (")", "]", "}") or tok.kind in ("STR", "NUM", "REGEX") or tok.js_role in ("type-close", "jsx-close", "non-null"):
        return True
    if tok.kind == "IDENT":
        return tok.raw not in _JS_EXPRESSION_PREFIX or (idx > scope and toks[idx - 1].raw in (".", "?.", "#"))
    return False


def js_field_ended(toks: list[Tok], scope: int, first: int) -> bool:
    """Return True when a semicolon-free field initializer can end before toks[first]."""
    before = toks[first - 1]
    # Multiplication (`\n * expr`) continues the initializer rather than starting a generator method.
    if before.line == toks[first].line or toks[first].raw == "*":
        return False
    if js_value_end(toks, scope, first - 1):
        return True
    if before.raw == "!":
        k = first - 1
        while k >= scope and toks[k].raw == "!" and toks[k].line == before.line:
            k -= 1
        return k >= scope and toks[k].line == before.line and js_value_end(toks, scope, k)
    if before.raw in ("++", "--"):
        prev = toks[first - 2] if first - 2 >= scope else None
        return (
            prev is not None and prev.line == before.line
            and (prev.raw in (")", "]") or prev.kind == "IDENT" and js_value_end(toks, scope, first - 2))
        )
    return False


_JS_PREV_CONT = frozenset({
    ",", "=", ":", "|", "&", "as", "satisfies", "extends", "?", "+", "-", "*", "/", "%", "**",
    "&&", "||", "??", "=>", ".", "?.",
})
_JS_CURR_CONT = frozenset({"|", "&", "as", "satisfies", "extends", "?", ":", ".", "?."})


def js_prev_stmt_ended(toks: list[Tok], angles: dict[int, int], opening: int, typescript: bool) -> bool:
    """Return True when a semicolon-free previous statement ends non-callably before `(`."""
    before = toks[opening - 1]
    if before.line == toks[opening].line:
        return False
    prev_member = opening >= 2 and toks[opening - 2].raw in (".", "?.", "#")
    if before.raw in ("break", "continue", "debugger") and not prev_member:
        return True
    if (
        opening >= 2
        and before.kind == "STR"
        and toks[opening - 2].raw in ("import", "from")
        and not (opening >= 3 and toks[opening - 3].raw in (".", "?.", "#"))
    ):
        return True
    if (
        opening >= 2
        and toks[opening - 2].line == before.line
        and toks[opening - 2].raw in ("break", "continue")
        and not (opening >= 3 and toks[opening - 3].raw in (".", "?.", "#"))
    ):
        return True
    angle_open: dict[int, int] = {}
    if typescript and angles:
        for open_a, after_a in angles.items():
            if after_a - 1 < opening:
                prev_a = angle_open.get(after_a - 1)
                if prev_a is None or open_a < prev_a:
                    angle_open[after_a - 1] = open_a
    k, depth, saw_comma, has_eq, can_as, head, head_idx = opening - 1, 0, False, False, True, None, -1
    while k >= 0:
        if k < opening - 1 and not depth and toks[k].line < toks[k + 1].line:
            if toks[k].raw not in _JS_PREV_CONT and toks[k + 1].raw not in _JS_CURR_CONT:
                break
        if not depth and k in angle_open:
            k = angle_open[k] - 1
            continue
        raw = toks[k].raw
        if raw in (")", "]", "}"):
            depth += 1
        elif raw in ("(", "[", "{"):
            if not depth:
                break
            depth -= 1
        elif not depth:
            if raw == ";" or (raw == ":" and head in ("let", "var", "const", "import", "type", "declare")):
                break
            if raw == ",":
                saw_comma = True
                can_as = False
            elif raw == "=" and not saw_comma:
                has_eq = True
                can_as = False
            elif raw in _JS_AS_PREV_STOP:
                can_as = False
            elif typescript and can_as and raw in ("as", "satisfies") and not (k and toks[k - 1].raw in (".", "?.", "#")):
                return True
            if raw != "export":
                head, head_idx = raw, k
        k -= 1
    if head == "import" and head_idx + 1 < opening and toks[head_idx + 1].raw not in ("(", "."):
        return True
    if typescript and head in ("type", "declare") and head_idx + 1 < opening and toks[head_idx + 1].kind == "IDENT":
        return True
    return head in ("let", "var", "const") and not has_eq


def js_callee_span(
    toks: list[Tok], ends: list[int], angles: dict[int, int], start: int, after: int, typescript: bool,
) -> tuple[int, int]:
    """Extend a callee over postfix assertions and grouping parentheses."""
    while after < len(toks):
        if typescript and toks[after].js_role == "non-null":
            after += 1
            continue
        opening = start - 1
        if opening >= 2 and toks[opening].raw == "," and toks[opening - 1].raw == "0":
            opening -= 2
        if opening < 0 or toks[opening].raw != "(" or ends[opening] < after:
            break
        close = ends[opening]
        if typescript and toks[after].raw == "as":
            after, saw_extends, cond = after + 1, False, 0
            while after < close:
                raw = toks[after].raw
                if raw == "extends":
                    saw_extends = True
                elif raw == "?" and saw_extends:
                    saw_extends, cond = False, cond + 1
                elif raw == ":" and cond:
                    cond -= 1
                elif after not in angles and raw in _JS_AS_TYPE_STOP:
                    break
                after = angles.get(after, max(after, ends[after]) + 1)
            if cond:
                break
        if after != close:
            break
        if opening:
            before = toks[opening - 1]
            if before.raw == "?." or (
                before.raw not in ("else", "do", "return", "throw", "case")
                and before.js_role != "control-close"
                and (before.raw != "}" or before.js_role == "expr-close")
                and not js_prev_stmt_ended(toks, angles, opening, typescript)
                and js_value_end(toks, 0, opening - 1)
            ):
                break  # An argument to an enclosing call.
        start, after = opening, close + 1
    return start, after
