"""Delimiter indexing and expression boundaries for brace-language extraction."""

import re
from operator import attrgetter, itemgetter
from collections.abc import Sequence
from typing import Protocol

from goodfence.model import RustTokenFact
from goodfence.langs._cfamily_lex import Tok, after_generic_params
from goodfence.langs._kotlin_expr import (
    _KT_CONTROL as _KT_CONTROL, _KT_DECL as _KT_DECL, _KT_DECL_KW as _KT_DECL_KW,
    _KT_EXPR_CONT as _KT_EXPR_CONT, _KT_INFIX as _KT_INFIX, _KT_VISIBILITY as _KT_VISIBILITY,
    _after_group as _after_group,
    _kotlin_annotation_end as _kotlin_annotation_end,
    _kotlin_constructor_start as _kotlin_constructor_start,
    kotlin_expr_body as kotlin_expr_body,
    kotlin_fun_header as kotlin_fun_header,
    kotlin_header_end as kotlin_header_end,
)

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
    openings = {"(": [], "[": [], "{": []}
    closings = {key: openings[value] for key, value in _CLOSE_TO_OPEN.items()}
    raw_of = itemgetter(1) if toks and isinstance(toks[0], RustTokenFact) else attrgetter("raw")
    for i, raw in enumerate(map(raw_of, toks)):
        if raw in openings:
            openings[raw].append(i)
        elif raw in closings and (stack := closings[raw]):
            ends[stack.pop()] = i
    return ends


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


# A `}` before one of these tokens closes an expression or type, never a statement block.
_JS_AFTER_EXPR_CLOSE = frozenset({
    "&&", "||", "??", "?", ":", ",", ")", "]", ".", "?.", "*", "%", "**", "==", "!=", "===", "!==", "instanceof",
    "=>", "extends",
})


def _js_function_type_start(toks, opens, angle_opens, close):
    """First token of an [abstract new] [<...>] (...) => signature."""
    start = opens[close]
    start = angle_opens.get(start - 1, start)
    if start and toks[start - 1].raw == "new":
        start -= 1
        if start and toks[start - 1].raw == "abstract":
            start -= 1
    return start


def _js_annotation_operator(toks, k):
    """Distinguish a predicate or conditional from a dotted name or a type named `is`."""
    if toks[k].raw == "extends":
        return k > 0 and toks[k - 1].raw not in (".", "typeof", "infer")
    # In `asserts asserts is is`, the first same-line predicate already consumed its operator.
    if (k >= 3 and toks[k].raw == toks[k - 1].raw == "is" and toks[k - 2].raw == toks[k - 3].raw == "asserts"
            and toks[k - 3].line == toks[k - 2].line == toks[k - 1].line):
        return False
    # A predicate starts with a parameter name on the same line, which can itself be `is`.
    return (toks[k].raw == "is" and k >= 2 and toks[k - 2].raw in (":", "=>", "asserts")
            and toks[k - 1].kind == "IDENT" and toks[k].line == toks[k - 1].line
            and k + 1 < len(toks) and toks[k + 1].raw not in ("=>", ")", ",", ";", "?", ":", "}", "]")
            and (toks[k - 1].raw not in _JS_TYPE_WORDS
                 or (toks[k - 2].raw == "asserts" and toks[k - 1].raw != "typeof"))
            and (toks[k - 1].raw != "asserts" or toks[k - 2].raw == "asserts")
            and (toks[k - 2].raw != "asserts" or toks[k - 1].line == toks[k - 2].line))


def _js_assertion_head(toks, k):
    """An assertion predicate's 'is' must belong to a return annotation."""
    return (k >= 4 and toks[k - 4].raw == ")" and toks[k - 4].js_role != "control-close"
            and toks[k - 3].raw in (":", "=>") and toks[k - 2].raw == "asserts"
            and toks[k].raw == "is" and _js_annotation_operator(toks, k))


def js_assertion_body(toks, opening, close):
    """Resolve an ambiguous '): asserts name is {...}' at an expression boundary.

    A following value operator or case delimiter leaves no room for another
    function body. A second brace or an arrow can still follow an object type.
    """
    if not (0 <= opening < close < len(toks) - 1 and toks[opening].raw == "{"):
        return False
    after = toks[close + 1].raw
    return (after not in ("=>", "extends", ";") and (after in _JS_AFTER_EXPR_CLOSE or after in _JS_AS_TYPE_STOP)
            and _js_assertion_head(toks, opening - 1) and toks[opening - 4].raw == ":")


def _js_return_type_operand(toks, opens, angle_opens, end):
    """Step over one type operand and its enclosing signatures, predicates and modifiers."""
    k = end - (toks[end].raw == "...")
    k = _js_type_operand(toks, opens, angle_opens, k, annotation=True)
    if k == end:
        return -1
    if k >= 0 and toks[k].raw == "-" and toks[k + 1].kind == "NUM":
        k -= 1
    while k >= 1:
        raw = toks[k].raw
        if raw in ("|", "&") and (toks[k - 1].raw in (":", "?", "=>") or _js_annotation_operator(toks, k - 1)):
            k -= 1  # Leading union or intersection.
        elif raw == "=>" and toks[k - 1].raw == ")" and k - 1 in opens:
            k = _js_function_type_start(toks, opens, angle_opens, k - 1) - 1
        elif raw == "extends" and k >= 2 and toks[k - 2].raw == "infer":
            k -= 3  # `infer X extends U` constrains X within the current operand.
        elif raw == "is" and toks[k - 1].kind == "IDENT":
            k -= 2
        elif raw == "..." or (raw == "asserts" and toks[k - 1].raw in (":", "=>")
                              and toks[k].line == toks[k + 1].line):
            k -= 1
        else:
            break
    return k


def _js_return_type_close(toks, opens, angle_opens, k) -> int | None:
    """Find the parameter-list close before a complete return annotation ending at k.

    Cross each balanced group once. At the top level each conditional colon needs
    a question mark and then an `extends` before we can accept a header colon.
    """
    candidate, pending = None, []
    while k >= 0:
        k = _js_return_type_operand(toks, opens, angle_opens, k)
        if k < 1:
            break
        raw = toks[k].raw
        if raw == ":":
            if not pending and k - 1 in opens and toks[k - 1].raw == ")" and toks[k - 1].js_role != "control-close":
                # A parenthesized true branch also ends in `):`. Prefer a longer balanced annotation.
                candidate = k - 1
            pending.append("?")
        elif raw == "?" and pending and pending[-1] == "?":
            pending[-1] = "extends"
        elif raw == "extends" and pending and pending[-1] == "extends":
            pending.pop()
        elif raw not in ("|", "&"):
            break
        k -= 1
    return candidate


def js_function_header(toks, angle_opens, opening, in_class=False):
    """True when the parameter list at toks[opening] belongs to a function or method, which never has
    an arrow of its own: in `declare function f(): (x) => { ... };` the braces are the function type's object."""
    j = opening - 1
    j = angle_opens[j] - 1 if j in angle_opens else j
    if in_class and j >= 0 and toks[j].kind == "IDENT" and toks[j].raw != "async":
        return True
    j -= j > 0 and toks[j].kind == "IDENT" and toks[j].raw != "function"
    j -= j > 0 and toks[j].raw == "*"
    return j >= 0 and toks[j].raw == "function" and not (j and toks[j - 1].raw in (".", "?.", "#"))


def js_in_case_label(toks: list[Tok], idx: int, close_to_open: dict[int, int], angle_opens: dict[int, int]) -> bool:
    """Distinguish a case delimiter from a return annotation within the label."""
    opening = close_to_open.get(idx, idx)
    if toks[opening].raw == "(" and js_function_header(toks, angle_opens, opening):
        return False
    k, colons = opening - 1, 0
    while k >= 0 and toks[k].raw not in (";", "{"):
        raw = toks[k].raw
        if raw in ("}", "=>"):
            close = js_expr_body_close(toks, close_to_open, angle_opens, k)
            if close is not None:
                k = close
                continue
            if raw == "}" and not (k + 1 < len(toks) and toks[k + 1].raw in _JS_AFTER_EXPR_CLOSE):
                return False  # A statement block ends the label.
        if raw == "case" and not (k and toks[k - 1].raw in (".", "?.", "#")):
            return not colons
        if raw == ":":
            colons += 1  # Only a ternary `? ... :` pair can stay inside the label.
        elif raw == "?" and colons:
            colons -= 1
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
    assertions: bool = False,
) -> tuple[int, int]:
    """Extend a callee over assertions (`!`, `as`, `satisfies`, `<T>`) and grouping parentheses."""
    while after < len(toks):
        if typescript and toks[after].js_role == "non-null":
            after += 1
            continue
        if assertions and start and toks[start - 1].raw in (">", ">>", ">>>"):
            # Nested generics close with `>>`/`>>>`; the outermost pair is the whole assertion type.
            prefix = min((lo for lo, hi in angles.items() if hi == start), default=-1)
            if prefix > 0 and (toks[prefix - 1].raw in ("(", ">", ">>", ">>>")
                               or prefix >= 2 and toks[prefix - 1].raw == "," and toks[prefix - 2].raw == "0"):
                start = prefix  # Non-JSX angle-bracket assertion `(<T>require)` or `(0, <T>require)`.
                continue
        opening = start - 1
        if opening >= 2 and toks[opening].raw == "," and toks[opening - 1].raw == "0":
            opening -= 2
        if opening < 0 or toks[opening].raw != "(" or ends[opening] < after:
            break
        close = ends[opening]
        if typescript and toks[after].raw in ("as", "satisfies"):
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


_JS_TYPE_WORDS = frozenset({"typeof", "keyof", "readonly", "unique", "infer"})
_JS_NOT_OPERAND = _JS_TYPE_WORDS | {
    "as", "satisfies", "extends", "implements", "in", "instanceof", "is", "return", "case", "default", "new", "await",
    "yield", "delete", "throw", "else", "do", "type", "interface", "class", "let", "const", "var", "export",
}
_JS_EXPR_START = frozenset({"[", "{", "!", "~", "+", "-", "++", "--", "<", ">", "/", "/=", "...", "#", "@"})
_JS_MODIFIERS = frozenset({
    "readonly", "declare", "public", "private", "protected", "static", "abstract", "override", "accessor",
})
_JS_ANNOTATION_LEAD = _JS_MODIFIERS | {"let", "const", "var", "(", ",", "{", ";"}
# Expression-only tokens that can never sit at the top level of a TS type-argument/parameter list.
_JS_TYPE_LIST_STOP = frozenset({
    "+", "-", "*", "/", "%", "**", "??", "!", "~", "++", "--", "<=", ">=", "<<", "^", "?.", "...",
    "@", "#", "in", "instanceof", "as", "satisfies", "class", "function", "await", "yield", "delete", "new",
    "+=", "-=", "*=", "/=", "%=", "**=", "|=", "&=", "^=", "<<=", ">>=", ">>>=", "&&=", "||=", "??=",
})
# Expression-only tokens anywhere inside a type list, nested groups included (`(b + 1)`, `{ k: 1 * 2 }`).
_JS_TYPE_INNER_STOP = _JS_TYPE_LIST_STOP - {"+", "-", "...", "in", "as"} | {"&&", "||", "==", "!=", "===", "!=="}
# Words that may precede `(`, `[` or a template literal inside a type; any other value before them is a call.
_JS_TYPE_PREFIX_WORDS = _JS_TYPE_WORDS | {"extends", "is", "asserts", "in", "as", "import"}
# `void` is the void type only when no operand follows it.
_JS_VOID_TYPE_NEXT = frozenset({",", ">", ">>", ">>>", "|", "&", ")", "]", "}", "=", "?", ":", ";", "=>", "extends"})


def js_angle_opens(angles):
    """Map each closing angle token to its outermost opener (`>>` closes two lists)."""
    opens = {}
    for lo, hi in angles.items():
        opens[hi - 1] = min(lo, opens.get(hi - 1, lo))
    return opens


def js_type_position(toks, groups, i, literal):
    """Return True when `import` at toks[i] begins a TypeScript import type, not a call.

    Ambiguous contexts stay runtime loads: only unambiguous type syntax classifies as a type.
    """
    ends, angles, opens, angle_opens = groups
    k, arrow, via = i - 1, False, ""
    while k >= 0 and not (k and toks[k - 1].raw in (".", "?.", "#")):
        raw = toks[k].raw
        if raw in ("(", "[") or raw in _JS_TYPE_WORDS:
            k -= 1  # Parenthesized, tuple and prefixed types.
        elif raw == "is" and _js_assertion_head(toks, k):
            k -= 3  # Check the enclosing return annotation or function type below.
        elif raw in ("|", "&", "extends"):
            k, via = _js_type_operand(toks, opens, angle_opens, k - 1), raw  # A leading `|` has no left operand.
        elif raw == "=>" and k - 1 in opens and toks[k - 1].raw == ")":
            k, arrow = _js_function_type_start(toks, opens, angle_opens, k - 1) - 1, True
        else:
            break
    if k < 0 or (k and toks[k - 1].raw in (".", "?.", "#")):
        return False
    raw = toks[k].raw
    if raw in ("as", "satisfies"):  # A binary assertion needs a value on its left, on the same line.
        return k > 0 and toks[k - 1].line == toks[k].line and _js_assertion_operand(toks, k - 1)
    if raw == "interface":  # `interface I extends import(...)`, never `interface | import(...)`.
        return via == "extends" and k + 1 < i and toks[k + 1].kind == "IDENT" and toks[k + 1].line == toks[k].line
    if raw in ("<", ","):
        return literal and _js_type_list(toks, groups, k)
    if raw == "=":
        if literal and _js_type_list(toks, groups, k):
            return True  # A generic default `<T = import("x").T>`.
        return _js_alias_eq(toks, angles, k)
    if raw != ":" or not k:
        return False
    before = toks[k - 1]
    if before.raw == "?":
        return True  # `p?: T`; a ternary never has an empty middle operand.
    body = _js_enclosing(toks, opens, k)
    if body > 0 and toks[body].raw == "{" and _js_alias_eq(toks, angles, body - 1):
        return True  # A member of `type X = { ... }` is all type syntax.
    if toks[k].js_role == "expr-colon" or js_in_case_label(toks, k - 1, opens, angle_opens):
        return False
    if before.raw == ")":  # `(a): (B) => import(Y)` is an arrow function, so arrows stay runtime here.
        return not arrow and before.js_role != "control-close" and not js_after_ternary(toks, groups, k)
    if before.raw in ("}", "]") and k - 1 in opens:  # Destructuring annotation or index signature.
        start = opens[k - 1] - 1
        lead = toks[start].raw if start >= 0 else ""
        return lead in ("let", "const", "var", "(") or (lead == "," and _js_comma_lead(toks, groups, k, start)) or (
            before.raw == "]" and lead in ("{", ";") and _js_class_body(toks, groups, k))
    lead = toks[k - 2].raw if k >= 2 else ""
    if before.kind != "IDENT" or before.raw in ("case", "default") or lead not in _JS_ANNOTATION_LEAD:
        return False
    if lead in _JS_MODIFIERS:  # `readonly\nL:` is a statement label after an expression statement.
        return toks[k - 2].line == before.line and (_js_class_body(toks, groups, k) or _js_ctor_params(toks, opens, k))
    if lead == ",":
        return _js_comma_lead(toks, groups, k, k - 2)
    return lead not in ("{", ";") or _js_class_body(toks, groups, k)  # Otherwise a statement label.


_JS_STMT_PREFIX = frozenset({"return", "throw", "else", "do", "case", "default", "of", "export"})


def _js_assertion_operand(toks, k):
    """True when toks[k] ends a value that `as`/`satisfies` can assert, never a statement keyword or block."""
    tok = toks[k]
    if tok.js_role == "control-close" or tok.raw == "}" and tok.js_role != "expr-close":
        return False  # `if (c) as(...)`, `{} as | ...`: `as` starts a new expression statement.
    if tok.raw in _JS_STMT_PREFIX and not (k and toks[k - 1].raw in (".", "?.", "#")):
        return False
    return js_value_end(toks, 0, k)


def js_expr_body_close(toks, opens, angle_opens, k) -> int | None:
    """Resume before an expression body or arrow, skipping its entire return type if present."""
    arrow = toks[k].raw == "=>"
    before = k - 1 if arrow else opens.get(k, 0) - 1
    if before < 0:
        return None
    if not arrow and toks[before].raw == "=>":
        return before
    if not arrow and js_assertion_body(toks, before + 1, k) and before - 4 in opens:
        return before - 4
    close = _js_return_type_close(toks, opens, angle_opens, before)
    if close is not None:
        return close
    return before if arrow or toks[k].js_role == "expr-close" else None


def js_after_ternary(toks, groups, k):
    """True when a `?` precedes toks[k] in its expression: a typed arrow or function in the middle operand
    (`c ? (): T => (1) : x`, `c ? function(): T {}() : x`) can steal the ternary's `:`."""
    _, _, opens, angle_opens = groups
    j = k - 1
    while j >= 0 and toks[j].raw not in (";", ",", "{", "(", "["):
        if toks[j].raw == "?" and not (j + 1 < len(toks) and toks[j + 1].raw in (":", ")", ",")):
            return True  # Not the optional marker of `p?:` / `(p?)`.
        if toks[j].raw in ("}", "=>"):
            close = js_expr_body_close(toks, opens, angle_opens, j)
            if close is None:
                return False
            j = close
            continue
        j = angle_opens.get(j, opens.get(j, j)) - 1
    return False


def _js_enclosing(toks, opens, k):
    """Index of the innermost unclosed `(`, `[` or `{` before toks[k], or -1."""
    j = k - 1
    while j >= 0 and toks[j].raw not in ("{", "(", "["):
        j = opens.get(j, j) - 1
    return j


def _js_alias_eq(toks, angles, eq):
    """True when toks[eq] is the `=` of a same-line `type Name<...> =` declaration at statement start."""
    if eq < 0 or toks[eq].raw != "=":
        return False
    name = next((lo for lo, hi in angles.items() if hi == eq), eq) - 1
    if name < 1 or toks[name].kind != "IDENT" or toks[name - 1].raw != "type" or toks[name].line != toks[name - 1].line:
        return False
    head = name - 1
    if not head or toks[head - 1].raw in (";", "{", "}", "export", "declare"):
        return True
    # A line break ends the previous statement only after a complete value (`=\n type` continues an expression).
    prev = toks[head - 1]
    return prev.line < toks[head].line and prev.raw not in _JS_STMT_PREFIX and js_value_end(toks, 0, head - 1)


def _js_ctor_params(toks, opens, k):
    """True when toks[k] sits directly in a `constructor(...)` parameter list."""
    j = _js_enclosing(toks, opens, k)
    return j > 0 and toks[j].raw == "(" and toks[j - 1].raw == "constructor" and not (
        j >= 2 and toks[j - 2].raw in (".", "?.", "#"))


def _js_comma_lead(toks, groups, k, comma):
    """True when toks[comma] separates parameters, declarators or class/interface members, never a comma
    expression or a `case a, b:` label."""
    _, _, opens, angle_opens = groups
    j = comma - 1
    while j >= 0:
        raw = toks[j].raw
        if raw == "(":
            return True
        if raw == "{":
            return _js_class_body(toks, groups, k)
        if raw in ("[", ";", "case", "default") or (raw == "}" and j not in opens):
            return False
        if raw in ("let", "const", "var") and not (j and toks[j - 1].raw in (".", "?.", "#")):
            return True
        j = angle_opens.get(j, opens.get(j, j)) - 1
    return False


def _js_type_operand(toks, opens, angle_opens, k, *, annotation=False):
    """Index before the TS type operand ending at toks[k]: dotted names, literals, groups and type arguments."""
    # Contextual names like `type` are valid inside an annotation. Keep expression
    # keywords as boundaries when deciding whether a literal import is type-only.
    while k >= 0:
        if k in opens and toks[k].raw in (")", "]", "}"):
            k = opens[k] - 1
        elif k in angle_opens:
            k = angle_opens[k] - 1
        elif toks[k].kind in ("IDENT", "STR", "NUM"):
            stop = _js_annotation_operator(toks, k) if annotation else toks[k].raw in _JS_NOT_OPERAND
            if stop:
                break
            k -= 1
            if not (k >= 1 and toks[k].raw == "."):
                break
            k -= 1
        else:
            break
    while k >= 0 and toks[k].raw in _JS_TYPE_WORDS:
        k -= 1
    return k


def _js_type_list(toks, groups, k):
    """True when toks[k] sits directly in a TS type-argument/parameter list, not between comparisons."""
    ends, angles, _, _ = groups
    lo = max((lo for lo, hi in angles.items() if lo <= k < hi - 1), default=-1)
    if lo < 1 or any(ends[p] > k for p in range(lo + 1, k)):
        return False  # Comparisons around a nested group (`a < f(b, import(Y)) > c`).
    host, hi = toks[lo - 1], angles[lo]
    if not _js_type_span(toks, groups, lo, hi):
        return False
    if host.raw in ("=", ":", "=>"):  # A generic arrow or function type `<T = X>(...) => R`.
        return hi < len(toks) and toks[hi].raw == "(" and 0 <= ends[hi] < len(toks) - 1 and toks[ends[hi] + 1].raw == "=>"
    if host.kind != "IDENT" and host.raw not in (")", "]") or host.raw in _JS_NOT_OPERAND:
        return False
    if hi >= len(toks) or toks[hi].raw == "(":
        return True
    if toks[hi].raw == "{":  # `class C<T> {`, `interface I<T> {`, `extends B<T> {`
        j = lo - 1
        while j >= 2 and toks[j - 1].raw == ".":
            j -= 2
        return j >= 1 and toks[j - 1].raw in ("class", "interface", "extends", "implements")
    # TypeScript reads `<...>` as type arguments only when the next token cannot start an expression.
    nxt = toks[hi]
    if nxt.raw == "." and hi + 1 < len(toks) and toks[hi + 1].kind == "NUM":
        return False  # `> .5` compares with a number.
    return nxt.raw not in _JS_EXPR_START and (
        nxt.kind not in ("IDENT", "STR", "NUM", "REGEX") or nxt.raw in ("as", "satisfies", "in", "instanceof"))


def _js_type_span(toks, groups, lo, hi):
    """True when the top level of `<...>` holds only type syntax; a default `=` needs a declaration header."""
    ends, angles, _, _ = groups
    if not _js_type_tokens(toks, groups, lo, hi):
        return False
    p, extends, cond, has_eq = lo + 1, False, 0, False
    while p < hi - 1:
        tok = toks[p]
        raw = tok.raw
        if p in angles or ends[p] > p:
            p = angles[p] if p in angles else ends[p] + 1
            continue
        if raw == "-" and toks[p + 1].kind == "NUM" and toks[p - 1].raw in ("<", ",", "|", "&", "=", "?", ":", "=>", "extends"):
            p += 1  # A negative numeric literal type.
            continue
        if raw in _JS_TYPE_LIST_STOP or tok.kind == "REGEX":
            return False
        if raw == "extends":
            extends = True
        elif raw == "?":  # Only a conditional type `A extends B ? X : Y` has a top-level `?`.
            if not extends:
                return False
            extends, cond = False, cond + 1
        elif raw == ":":
            if not cond:
                return False
            cond -= 1
        elif raw == ",":
            extends = False
        elif raw == "=":
            has_eq = True
        p += 1
    return not cond and (not has_eq or _js_type_params(toks, groups, lo, hi))


def _js_value_tok(tok):
    """True when tok ends an operand, so a following `(`, template or `+` continues an expression."""
    return tok.raw in (")", "]", "}") or tok.kind in ("NUM", "STR") or (
        tok.kind == "IDENT" and tok.raw not in _JS_TYPE_PREFIX_WORDS and tok.raw not in _JS_NOT_OPERAND)


def _js_type_tokens(toks, groups, lo, hi):
    """True unless `<...>` holds expression-only syntax at any depth: operators, calls, tagged templates,
    untyped arrows, `void x`, or `in`/`as` outside a mapped-type key."""
    ends, angles, _, angle_opens = groups
    stack = []
    for p in range(lo + 1, hi - 1):
        while stack and ends[stack[-1]] < p:
            stack.pop()
        tok, prev, nxt = toks[p], toks[p - 1], toks[p + 1]
        raw = tok.raw
        if raw in _JS_TYPE_INNER_STOP or tok.kind == "REGEX":
            return False
        if raw == "void" and nxt.raw not in _JS_VOID_TYPE_NEXT:
            return False
        if raw == "=>" and prev.raw != ")":
            return False
        if raw in ("+", "-") and nxt.raw not in ("?", "readonly") and (
                raw == "+" or nxt.kind != "NUM" or _js_value_tok(prev)):
            return False  # Only mapped-type modifiers (`-readonly`, `+?`) and negative literals are types.
        if raw in ("in", "as") and stack and not _js_mapped_key(toks, stack[-1]):
            return False
        if raw == "=" and stack and not any(stack[-1] < a < p < b - 1 for a, b in angles.items()):
            return False  # An assignment `(b = 1)`; only a nested `<T = X>` default holds `=`.
        if stack and not _js_nested_type_tok(toks, groups, stack, p):
            return False
        if raw == "<" and p not in angles or raw in (">", ">>", ">>>") and p not in angle_opens:
            return False  # A comparison `(b < c)`: every angle bracket in a type pairs up.
        if tok.kind == "STR" and not _js_template_type(raw):
            return False  # `` `x${b + 1}` `` interpolates a value; `` `x${K}` `` is a template literal type.
        if raw == "(" or tok.kind == "STR" and p > lo + 1:
            callee = angle_opens[p - 1] - 1 if p - 1 in angle_opens else p - 1
            if callee > lo and _js_value_tok(toks[callee]) and not (
                    raw == "(" and toks[callee].kind == "IDENT" and _js_method_sig(toks, ends, stack, callee, p)):
                return False  # A call `g(b)`, instantiation `g<T>(b)` or tagged template `` g`x` ``.
        if ends[p] > p:
            stack.append(p)
    return True


# Statement keywords not already in `_JS_TYPE_INNER_STOP`; at a member start they begin a block body.
_JS_STMT_WORDS = frozenset({
    "return", "if", "for", "while", "do", "switch", "throw", "try", "const", "let", "var", "break", "continue",
    "debugger",
})
_JS_HOLE_TOKEN = re.compile(r"\s*(?:(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|[\w$]+)|([|&.,<>\[\]()]))")
_JS_HOLE_PREFIX = frozenset({"typeof", "keyof", "readonly", "unique", "infer"})


def _js_nested_type_tok(toks, groups, stack, p):
    """False when toks[p] inside a nested group is expression-only: a comma expression `(1, b)`, an object
    spread `{ ...b }`, an unguarded ternary `(b ? 1 : 2)` or a statement in an arrow body `{ return 1; }`."""
    ends, angles, opens, angle_opens = groups
    tok, group = toks[p], stack[-1]
    raw, opener, nxt = tok.raw, toks[group].raw, toks[p + 1].raw
    if raw == "," and opener == "(" and not any(group < a < p < b - 1 for a, b in angles.items()):
        head = toks[group - 1]  # Only parameter lists, method signatures and `import(...)` hold commas.
        return toks[ends[group] + 1].raw in ("=>", ":") or head.raw in ("?", ">") or (
            head.kind == "IDENT" and head.raw not in _JS_TYPE_PREFIX_WORDS - {"import"})
    if raw == "...":
        return opener != "{"  # Tuple `[...T]` and rest-parameter `(...a: T)` spreads are types.
    if raw == "?" and nxt not in (":", ")", ",", "]", "(", ";", "}", "<"):
        j = p - 1  # Only a conditional type `A extends B ? X : Y` holds a `?` that is not an optional marker.
        while j > group and toks[j].raw != ",":
            if toks[j].raw == "extends":
                return True
            j = angle_opens.get(j, opens.get(j, j)) - 1
        return False
    if raw in _JS_STMT_WORDS and opener == "{" and toks[p - 1].raw not in (".", "?.", "#"):
        if toks[p - 1].raw not in ("{", ";", ",", "get", "set", "readonly") and toks[p - 1].line == tok.line:
            return False  # Mid-member `L: break L` or `if (a) return 1` is a statement, never a member name.
        if nxt == "(" and ends[p + 1] > p:  # `if(a): void` is a method signature; `if (a) return` a statement.
            return toks[ends[p + 1] + 1].raw in (":", ";", ",", "}")
        return nxt in (":", "?", "<", ";", ",", "}")  # A member named `return`, never a statement.
    return True


def _js_template_type(raw):
    """True unless a template literal interpolates anything but type names: `` `x${b + 1}` ``, `` `${g()}` ``."""
    if not raw:
        return False  # A nested interpolated template keeps no text of its own.
    if not raw.startswith("`"):
        return True
    depth, start, holes, p = 0, -1, [], 1
    while p < len(raw):
        char = raw[p]
        if char == "\\" and not depth:
            p += 1  # An escaped `\${` is literal text.
        elif not depth and raw.startswith("${", p):
            depth, start, p = 1, p + 2, p + 1
        elif depth and char == "{":
            depth += 1
        elif depth and char == "}":
            depth -= 1
            if not depth:
                holes.append(raw[start:p])
        p += 1
    return not depth and all(_js_hole_type(hole) for hole in holes)


def _js_hole_type(hole):
    """True when a template hole reads as a type: names, literals, unions, type arguments, tuples, indexed
    access and parenthesized types (`${(K)}`). Calls, comma lists, comparisons and value operators
    (`${f()}`, `${(a, b)}`, `${(b < c)}`, `${void b}`, `${b in c}`) are expressions."""
    stack, last, pos, hole = [], "start", 0, hole.rstrip()
    while pos < len(hole):
        if (match := _JS_HOLE_TOKEN.match(hole, pos)) is None:
            return False
        tok, pos, value = match[1] or match[2], match.end(), last in ("name", "literal", "close")
        if match[1]:
            if value:
                return False  # Juxtaposed operands (`void b`, `b in c`); only `typeof`/`keyof`/... prefix a type.
            last = "prefix" if tok in _JS_HOLE_PREFIX else "literal" if tok[0] in "'\"" else "name"
            continue
        if tok in ("(", "[") and last != "dot" and (tok == "[" or not value) or tok == "<" and last == "name":
            stack.append(tok)  # `f(` is a call; `<` follows a type name; `[` opens a tuple or indexed access.
            last = "open"
        elif tok in (")", ">", "]") and stack and stack[-1] == "([<"[")]>".index(tok)] and (
                value or tok == "]" and last == "open"):
            stack.pop()
            last = "close"
        elif tok == "," and value and stack and stack[-1] != "(" or tok == "." and last == "name":
            last = "comma" if tok == "," else "dot"  # Only type-argument and tuple lists hold commas.
        elif tok in ("|", "&") and last not in ("dot", "prefix", "op"):
            last = "op"
        else:
            return False
    return not stack and last in ("name", "literal", "close")


def _js_mapped_key(toks, bracket):
    """True when toks[bracket] opens the `[K in T as U]` key of a mapped type `{ readonly [K in T]: X }`."""
    j = bracket - 1
    while j >= 0 and toks[j].raw in ("readonly", "+", "-"):
        j -= 1
    return toks[bracket].raw == "[" and j >= 0 and toks[j].raw == "{"


def _js_method_sig(toks, ends, stack, name, paren):
    """True when `name(...)` is a method signature in an object type: a member start with no body."""
    if not stack or toks[stack[-1]].raw != "{" or ends[paren] < 0:
        return False
    lead = toks[name - 1]
    if lead.raw in ("get", "set") and name >= 2:
        lead = toks[name - 2]
    after = ends[paren] + 1
    return (lead.raw in ("{", ";", ",") or lead.line < toks[name].line) and toks[after].raw != "{"


def _js_type_params(toks, groups, lo, hi):
    """True when `<...>` at toks[lo] is a declaration's type-parameter list, where `=` gives a default."""
    host = toks[lo - 1]
    if host.raw in ("=", ":", "=>"):
        return True  # Generic arrow/function types are checked by the caller.
    if host.kind != "IDENT" or lo < 2 or lo >= 3 and toks[lo - 3].raw in (".", "?.", "#"):
        return False
    head = toks[lo - 2].raw
    if head == "type":
        return hi < len(toks) and toks[hi].raw == "=" and _js_alias_eq(toks, groups[1], hi)
    if head == "*":
        return lo >= 3 and toks[lo - 3].raw == "function"
    return head in ("class", "interface", "function")


def _js_class_body(toks, groups, k):
    """True when toks[k] sits directly in a class or interface body, where `name:` annotates rather than labels."""
    _, _, opens, angle_opens = groups
    j = _js_enclosing(toks, opens, k)
    if j < 0 or toks[j].raw != "{":
        return False
    j -= 1
    # Never walk out of a group or past a function header: `extends (function () { L: ... }())` is code.
    while j >= 0 and toks[j].raw not in (";", "{", "}", "=", "=>", ":", "(", "[", "function"):
        if toks[j].raw in ("class", "interface") and not (j and toks[j - 1].raw in (".", "?.", "#")):
            # `interface` is a declaration only with its name on the same line (`interface\nf()` is ASI).
            return toks[j].raw == "class" or toks[j + 1].kind == "IDENT" and toks[j + 1].line == toks[j].line
        j = angle_opens.get(j, opens.get(j, j)) - 1
    return False
