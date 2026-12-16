"""Shared function extraction and statement normalization for brace-delimited languages."""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Callable
from hashlib import blake2s

from goodfence.blob_facts import (
    BlobKeyContext, RawBlobs, active_blob_cache, compute_blob_cache_key, get_or_extract_blob_facts,
)
from goodfence.langs._cfamily_expr import (
    CS_NOT_FN_NAME,
    _js_annotation_operator,
    after_generic_params,
    cs_rhs_end,
    delim_ends,
    kotlin_expr_body,
    kotlin_fun_header,
    kotlin_header_end,
)
from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS, Tok, lex_cfamily
from goodfence.model import (
    BlobFacts, BlobOpFact, CppLayerOp, ErrorFact, FuncInfo, FunctionFact, JsSiteFact, NormStmt, PackageGraph,
    StatementFact, SuppressionFact, SuppressionHit,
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
        "public", "private", "protected", "internal", "static", "virtual", "override",
        "abstract", "sealed", "readonly", "partial", "unsafe", "extern", "const",
        "constexpr", "inline", "explicit", "friend",
    }
)

_TYPE_KW = {
    "cpp": {"class", "struct", "namespace", "enum"},
    "csharp": {"class", "struct", "record", "namespace", "interface", "enum"},
    "kotlin": {"class", "interface", "object"},
    "swift": {"class", "struct", "enum", "protocol", "extension"},
    "jsts": {"class", "interface", "namespace", "enum"},
    "wgsl": {"struct"},
    "hlsl": {"struct", "class", "namespace"},
    "gdshader": {"struct"},
}
_MEMBER_ACCESS = ("::", ".", "?.")
_CS_NOT_TYPE = NON_FN_HEADER_KW | frozenset(
    "is as in await async or and not when case out ref switch with else "
    "select from let join on equals by into orderby group delegate".split()
)
_OPERATOR_SYMBOLS = frozenset(
    "+ - * / % ^ & | ~ ! = < > <= >= << >> == != += -= *= /= %= ^= &= |= <<= >>= ++ -- && || , ->".split()
)
_CS_OPERATOR_SYMBOLS = _OPERATOR_SYMBOLS | {">>>"}
_JSTS_DECL_START = frozenset(
    "function export import class interface type const let var async declare namespace enum abstract "
    "private protected public readonly override static if for while switch try return throw".split()
)
_SWIFT_DECL_START = frozenset(
    "func var let class struct enum protocol extension typealias associatedtype init deinit subscript import "
    "public private fileprivate internal open static mutating nonmutating override final required convenience "
    "actor nonisolated indirect @".split()
)
_JSTS_TYPE_PREFIX = {":", "|", "&", "<", ",", "=>", "?", "is", "extends", "keyof"}
_JSTS_TYPE_START = {"import", "readonly"}
_JSTS_TYPE_CONT = _JSTS_TYPE_PREFIX | {".", "extends", "readonly"}
_JSTS_TYPE_SUFFIX = _JSTS_TYPE_CONT | {">", ">>", ">>>", "["}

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


def _delim_close(toks: list[Tok], i: int, ends: list[int] | None) -> int:
    if ends is None:
        return match_delim(toks, i)
    return ends[i] if ends[i] >= 0 else len(toks) - 1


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
            and cur[-1].raw not in (
                ",", "(", "[", "{", "+", "-", "*", "/", "=", "==", "!=", "&&", "||", ".", "->", "=>", "?", ":"
            )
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


def _statement_fact(
    seg: list[Tok],
    *,
    kept_kw: frozenset[str],
    member_ops: frozenset[str] = frozenset({".", "->"}),
) -> StatementFact:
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
    return StatementFact(digest, len(seg), tuple(norm))


def _statement(fact: StatementFact) -> NormStmt:
    return NormStmt(fact.key8, fact.token_count, fact.norm_tokens)


def normalize_stmt(
    seg: list[Tok], *, kept_kw: frozenset[str], member_ops: frozenset[str] = frozenset({".", "->"}),
) -> NormStmt:
    return _statement(_statement_fact(seg, kept_kw=kept_kw, member_ops=member_ops))


def _cpp_attribute_end(toks: list[Tok], i: int, hi: int, ends: list[int] | None) -> int:
    """Return the first token after a declaration attribute, or i if absent."""
    if i + 1 < hi:
        raw, nxt = toks[i].raw, toks[i + 1].raw
        if raw == "[" and nxt == "[":
            return _delim_close(toks, i, ends) + 1
        if raw in ("__attribute__", "__declspec", "alignas") and nxt == "(":
            return _delim_close(toks, i + 1, ends) + 1
    return i


def _parse_type_decl_header(
    toks: list[Tok], i: int, hi: int, lang: str, ends: list[int] | None = None
) -> tuple[str, int] | None:
    """Find the declared type's name and opening brace within the current scope."""
    j = i + 1
    if lang == "cpp" and toks[i].raw in ("class", "struct", "enum"):
        if toks[i].raw == "enum" and j < hi and toks[j].raw in ("class", "struct"):
            j += 1
        name = ""
        while j < hi:
            after_attr = _cpp_attribute_end(toks, j, hi, ends)
            if after_attr != j:
                j = after_attr
                continue
            raw = toks[j].raw
            if name and raw == "<":
                j = after_generic_params(toks, j, hi, strict=False)
                continue
            if raw == "::":
                j += 1
                continue
            if toks[j].kind != "IDENT" or (name and raw == "final"):
                break
            if j + 1 < hi and toks[j + 1].raw == "(":
                if name:
                    return None  # elaborated return type: struct Foo make_foo()
                j = _delim_close(toks, j + 1, ends) + 1  # parameterized export macro
            else:
                name = raw  # the last identifier follows any bare export macros
                j += 1
        if not name or j >= hi or toks[j].raw not in ("{", ":", "final"):
            return None
    else:
        if lang == "csharp" and toks[i].raw == "record" and j < hi and toks[j].raw in ("class", "struct"):
            j += 1
        if j >= hi or toks[j].kind != "IDENT":
            return None
        name = toks[j].raw
        j += 1
        if lang in ("hlsl", "gdshader") and j < hi and toks[j].raw not in ("{", ":", "final"):
            return None  # A named struct can also introduce a function's return type.

    if lang == "kotlin":
        j = kotlin_header_end(toks, ends if ends is not None else delim_ends(toks), j, hi, type_decl=True)
        return (name, j) if j < hi and toks[j].raw == "{" else None

    while j < hi and toks[j].raw not in ("{", ";"):
        if toks[j].raw in ("(", "["):
            j = _delim_close(toks, j, ends) + 1
        else:
            j += 1
    return (name, j) if j < hi and toks[j].raw == "{" else None


def _jsts_type_brace(toks: list[Tok], k: int) -> bool:
    """Distinguish type operators before object types from names ending a return type."""
    if k < 1 or (raw := toks[k - 1].raw) not in _JSTS_TYPE_PREFIX:
        return False
    if raw == "is":
        return _js_annotation_operator(toks, k - 1)
    return not (raw in ("keyof", "extends") and k >= 2 and toks[k - 2].raw in (".", "typeof", "asserts", "infer"))


def _find_function_body(
    toks: list[Tok], ends: list[int], k: int, hi: int, lang: str, is_bare_macro: bool, no_semi_starts: set[int]
) -> tuple[int, int] | None:
    """Find the body without crossing the end of a declarator."""
    mode = "qual"
    angle_depth = 0
    if lang == "jsts" and (k >= hi or toks[k].raw not in ("{", ":")):
        return None
    k0 = k
    for _ in range(min(hi - k, 512) if lang == "cpp" else 128):
        if k >= hi:
            break
        raw = toks[k].raw
        if raw == "=>" and lang == "csharp" and (
            k == k0 or toks[k0].raw == "where"
            or (toks[k0].raw == ":" and toks[k0 + 1].raw in ("base", "this"))
        ):
            semi, _ = cs_rhs_end(toks, ends, k + 1, hi, _CS_NOT_TYPE, no_semi_starts)
            return (k, semi) if semi >= 0 else None
        if raw in (";", "=", "}", ")", "]") or (raw == "=>" and lang != "jsts"):
            return None
        if raw == "{":
            end = min(_delim_close(toks, k, ends), hi)
            if lang == "jsts" and _jsts_type_brace(toks, k):
                k = end + 1
                continue
            if end + 1 < hi:
                nxt = toks[end + 1].raw
                if (
                    (mode == "ctor" and nxt in ("{", ",", "..."))
                    or (mode == "requires" and nxt in ("{", "&&", "||", "and", "or"))
                ):
                    k = end + 1
                    continue
            return (k, end) if angle_depth == 0 else None
        if lang == "cpp" and mode == "qual":
            after_attr = _cpp_attribute_end(toks, k, hi, ends)
            if after_attr != k:
                k = after_attr
                continue
            if raw in ("const", "volatile", "&", "&&", "override", "final", "try"):
                k += 1
                continue
            if raw in ("->", "requires", ":"):
                mode = {"->": "ret", "requires": "requires", ":": "ctor"}[raw]
            elif raw in ("noexcept", "throw") or (toks[k].kind == "IDENT" and raw.isupper() and not is_bare_macro):
                if k + 1 < hi and toks[k + 1].raw == "(":
                    k = _delim_close(toks, k + 1, ends)
                elif raw == "throw":
                    return None
            else:
                return None
        elif lang == "jsts" and toks[k].line > toks[k - 1].line and (
            _jsts_decl_start(raw, toks[k - 1].raw)
            or (raw not in _JSTS_TYPE_SUFFIX and toks[k - 1].raw not in _JSTS_TYPE_CONT)
        ):
            return None
        elif raw in ("(", "["):
            k = _delim_close(toks, k, ends)
        elif lang == "cpp":
            if raw in ("class", "struct", "enum") and toks[k - 1].raw == "->":
                k += 1
                continue
            if raw in (
                "namespace", "class", "struct", "enum", "template", "static", "extern", "using",
                "typedef", "inline", "virtual", "constexpr", "consteval", "friend", "explicit",
            ):
                return None
            if mode == "ret":
                if raw == "<":
                    angle_depth += 1
                elif raw in (">", ">>", ">>>"):
                    angle_depth -= len(raw)
                    if angle_depth < 0:
                        return None
                elif raw == "requires" and angle_depth == 0:
                    mode = "requires"
            elif mode == "requires" and raw == ":":
                mode = "ctor"
        k += 1
    return None


def _csharp_type_end(toks: list[Tok], j: int, lo: int) -> bool:
    return j >= lo and (
        toks[j].raw in (">", ">>", ">>>", "]", ")", "*")
        or (toks[j].kind == "IDENT" and toks[j].raw not in NON_FN_HEADER_KW)
    )


def _explicit_interface_prefix(toks: list[Tok], dot: int, lo: int) -> bool:
    """Walk back over the qualified interface name to the method's return type."""
    j = dot
    while j >= lo and toks[j].raw in (".", "::"):
        j -= 1
        depth = 0
        while j >= lo:
            raw = toks[j].raw
            if raw in (">", ">>", ">>>"):
                depth += len(raw)
            elif depth == 0:
                break
            elif raw == "<":
                depth -= 1
            elif raw in (";", "{", "}", "="):
                return False
            j -= 1
        if depth or j < lo or toks[j].kind != "IDENT":
            return False
        j -= 1
    if j >= lo and toks[j].raw == "?":
        j -= 1
    return _csharp_type_end(toks, j, lo)


def _op_end(toks: list[Tok], j: int, hi: int, lang: str) -> int:
    if lang == "cpp":
        if j + 1 < hi:
            pair = toks[j].raw, toks[j + 1].raw
            if pair in (("[", "]"), ("(", ")")) or (
                pair in (("<=", ">"), ("->", "*")) and toks[j].end == toks[j + 1].start
            ):
                return j + 2
        return j + int(j < hi and toks[j].raw in _OPERATOR_SYMBOLS)
    while j < hi and toks[j].raw in _CS_OPERATOR_SYMBOLS:
        j += 1
    return j


def _operator_head(toks: list[Tok], ends: list[int], j: int, hi: int, lang: str) -> tuple[str, int]:
    start = j
    if j < hi and lang == "csharp" and toks[j].raw == "checked":
        j += 1
    if j < hi and toks[j].raw in ({"new", "delete", "co_await"} if lang == "cpp" else {"true", "false"}):
        name = "operator " + toks[j].raw
        j += 1
        if lang == "cpp" and j + 1 < hi and toks[j].raw == "[" and toks[j + 1].raw == "]":
            name += "[]"
            j += 2
        return name, j
    end = _op_end(toks, j, hi, lang)
    if end > j:
        prefix = "operator checked" if j > start else "operator"
        return prefix + ("" if toks[j].raw == "(" else "".join(t.raw for t in toks[j:end])), end
    if lang == "csharp" and toks[start - 2].raw not in ("implicit", "explicit"):
        return "operator", start
    name = "operator"
    if lang == "csharp" and j < hi and toks[j].raw == "(" and j < ends[j] < hi:
        next_tok = ends[j] + 1
        if next_tok < hi and toks[next_tok].raw == "(":
            return "".join(t.raw for t in toks[j:next_tok]), next_tok
    while j < hi:
        tok = toks[j]
        if tok.kind == "IDENT":
            if tok.raw not in ("const", "volatile", "typename", "unsigned", "signed"):
                name = tok.raw
        elif tok.raw == "<":
            j = after_generic_params(toks, j, hi)
            continue
        elif lang == "csharp" and tok.raw == "[" and j < ends[j] < hi:
            j = ends[j] + 1
            continue
        elif tok.raw not in ("::", ".", "*", "&", "&&", "?"):
            break
        j += 1
    return name, j


def _c_style_body(
    toks: list[Tok], ends: list[int], i: int, lo: int, hi: int, lang: str, scope_name: str, prev: str,
    no_semi_starts: set[int], failed_generics: set[int],
) -> tuple[str, int, int] | None:
    name = toks[i].raw
    if lang == "csharp" and name in CS_NOT_FN_NAME:
        # Keep the destination type as the name of a conversion operator.
        if prev != "operator" or i < lo + 2 or toks[i - 2].raw not in ("implicit", "explicit"):
            return None
    if prev in (".", "?") and lang == "csharp":
        if prev == "." and not _explicit_interface_prefix(toks, i - 1, lo):
            return None
        if prev == "?" and not _csharp_type_end(toks, i - 2, lo):
            return None
    elif prev == ":":
        if lang != "cpp" or i < lo + 2 or toks[i - 2].raw not in ("public", "private", "protected"):
            return None
    elif prev in (".", "?.", "->", "=>", "=", ",", "(", "[", "return", "new", "throw", "&&", "||", "?"):
        return None
    paren = i + 1
    if name == "operator" and lang in ("cpp", "csharp"):
        name, paren = _operator_head(toks, ends, paren, hi, lang)
    if paren < hi and toks[paren].raw == "<" and lang in ("csharp", "cpp"):
        paren = after_generic_params(toks, paren, hi, failed=failed_generics)
    if paren >= hi or toks[paren].raw != "(":
        return None
    k = _delim_close(toks, paren, ends) + 1
    if lang in ("hlsl", "gdshader"):
        # Require a return type and a definition, never a binding or an attribute invocation.
        if i == lo or (toks[i - 1].kind != "IDENT" and prev not in (">", ">>", ">>>", "::")):
            return None
        if name in ("register", "packoffset") or prev in ("cbuffer", "tbuffer"):
            return None
        if lang == "hlsl":
            while k < hi and toks[k].raw in ("const", "override", "final"):
                k += 1
            if k + 1 < hi and toks[k].raw == ":" and toks[k + 1].kind == "IDENT":
                k += 2
        return (name, k, ends[k]) if k < hi and toks[k].raw == "{" and k < ends[k] < hi else None
    if lang == "csharp" and prev in (".", "?") and (k >= hi or toks[k].raw not in ("{", "where", "=>")):
        return None
    is_ctor_name = name == scope_name
    is_bare_macro = name.isupper() and not is_ctor_name and (prev in ("", ";", "}", ")", "]") or prev.isupper())
    body = _find_function_body(toks, ends, k, hi, lang, is_bare_macro, no_semi_starts)
    return (name, *body) if body is not None else None


def _jsts_decl_start(raw: str, prev: str) -> bool:
    return raw in _JSTS_DECL_START and not (raw in _JSTS_TYPE_START and prev in _JSTS_TYPE_CONT)


def _keyword_header_end(
    toks: list[Tok], ends: list[int], j: int, hi: int, lang: str, *, arrow_type: bool = False,
) -> int:
    while j < hi:
        tok = toks[j]
        prev = toks[j - 1]
        if arrow_type and (tok.raw in ("=>", ")", "]") or (
            tok.line > prev.line and tok.raw not in _JSTS_TYPE_SUFFIX and prev.raw not in _JSTS_TYPE_CONT
        )):
            break
        if tok.raw in (";", "}") or (
            lang != "wgsl" and tok.line > prev.line
            and (_jsts_decl_start(tok.raw, prev.raw) if lang == "jsts" else tok.raw in _SWIFT_DECL_START)
        ):
            break
        if tok.raw == "{" and not (lang == "jsts" and _jsts_type_brace(toks, j)):
            break
        j = _delim_close(toks, j, ends) + 1 if tok.raw in ("(", "[", "{") else j + 1
    return j


def _csharp_property_end(toks: list[Tok], ends: list[int], i: int, hi: int) -> int:
    close = ends[i]
    j = i + 1
    while j < close < hi:
        raw = toks[j].raw
        if raw in ("get", "set", "init"):
            return close + 1
        if raw == "[" and j < ends[j] < close:
            j = ends[j] + 1
        elif raw in ("public", "private", "protected", "internal", "readonly"):
            j += 1
        else:
            break
    return i


def _function_facts(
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
) -> list[FunctionFact]:
    """Extracts production functions/methods and normalized statement lists from brace-language tokens."""
    type_kw = _TYPE_KW[lang]
    n = len(code_toks)
    ends = delim_ends(code_toks)
    out: list[FunctionFact] = []
    seen: Counter[str] = Counter()
    deferred: list[tuple[str, str, list[Tok], int]] = []

    def record(scope: str, name: str, body: list[Tok], line: int) -> None:
        base = f"::{scope}::{name}" if scope else f"::{name}"
        seen[base] += 1
        fid = f"{base}#{seen[base]}" if seen[base] > 1 else base
        stmts = tuple(
            _statement_fact(seg, kept_kw=kept_kw, member_ops=member_ops)
            for seg in split_brace_stmts(
                body,
                decl_kw=decl_kw,
                ctrl_kw=ctrl_kw,
                split_on_newline=split_on_newline,
            )
        )
        out.append(FunctionFact(fid, line, len(body), stmts))

    scope: list[str] = []
    stack: list[tuple[int, int, int, bool, int, set[int], set[int]]] = [(0, 0, n, False, 0, set(), set())]
    while stack:
        i, lo, hi, in_type, depth, no_semi_starts, failed_generics = stack.pop()
        del scope[depth:]
        while i < hi:
            tok = code_toks[i]
            raw = tok.raw
            prev_raw = code_toks[i - 1].raw if i > lo else ""

            if lang in ("hlsl", "gdshader") and raw in ("[", "(", "{") and i < ends[i] < hi:
                # Only explicit type scopes and function bodies have structural contents.
                i = ends[i] + 1
                continue

            if lang == "cpp":
                after_attr = _cpp_attribute_end(code_toks, i, hi, ends)
                if after_attr != i:
                    i = after_attr
                    continue

            if lang == "csharp" and in_type:
                if raw == "{" and (prop_end := _csharp_property_end(code_toks, ends, i, hi)) != i:
                    i = prop_end
                    continue
                if raw in ("(", "[") and i < ends[i] < hi:
                    i = ends[i] + 1
                    continue
                if raw in ("=", "=>"):
                    semi, resume = cs_rhs_end(code_toks, ends, i + 1, hi, _CS_NOT_TYPE, no_semi_starts)
                    if semi >= 0 or resume > i + 1:
                        i = semi + 1 if semi >= 0 else resume
                        continue

            if (
                raw in type_kw and prev_raw not in _MEMBER_ACCESS
                and not (i + 1 < hi and code_toks[i + 1].raw in fn_kw)
            ):
                header = _parse_type_decl_header(code_toks, i, hi, lang, ends)
                if header is not None:
                    cname, j = header
                    close_c = min(ends[j], hi) if ends[j] >= 0 else hi
                    stack.append((close_c + 1, lo, hi, in_type, depth, no_semi_starts, failed_generics))
                    stack.append((j + 1, j + 1, close_c, raw not in ("namespace", "enum"), depth + 1, set(), set()))
                    scope.append(cname)
                    break
                if raw != "record" or lang != "csharp":
                    i += 1
                    continue

            if raw in fn_kw and prev_raw not in _MEMBER_ACCESS:
                j = i + 1
                if lang == "wgsl" and (j + 1 >= hi or code_toks[j].kind != "IDENT" or code_toks[j + 1].raw != "("):
                    i += 1
                    continue
                if lang == "kotlin":
                    if j < hi and code_toks[j].raw == "interface":
                        i = j
                        continue
                    fname, j = kotlin_fun_header(code_toks, ends, j, hi)
                    if not fname:
                        i += 1
                        continue
                    if j < hi and code_toks[j].raw == "=":
                        end = kotlin_expr_body(code_toks, ends, j + 1, hi)
                        if end > j + 1:
                            record("::".join(scope), fname, code_toks[j + 1 : end], tok.line)
                        i = end
                        continue
                else:
                    if j < hi and code_toks[j].raw == "<":
                        j = after_generic_params(code_toks, j, hi, strict=False)
                    fname = "anon"
                    if j < hi and code_toks[j].kind == "IDENT":
                        fname = code_toks[j].raw
                        j += 1
                    j = _keyword_header_end(code_toks, ends, j, hi, lang)
                if j < hi and code_toks[j].raw == "{":
                    close_c = _delim_close(code_toks, j, ends)
                    record("::".join(scope), fname, code_toks[j + 1 : min(close_c, hi)], tok.line)
                    i = close_c + 1
                    continue
                i = j
                continue

            if allow_arrow and raw == "=" and i > lo and code_toks[i - 1].kind == "IDENT":
                fname = code_toks[i - 1].raw
                j = i + 1
                if j < hi and code_toks[j].raw == "async":
                    j += 1
                if j < hi and code_toks[j].raw == "<":
                    j = after_generic_params(code_toks, j, hi, failed=failed_generics)
                if j < hi and code_toks[j].raw == "(":
                    close_p = _delim_close(code_toks, j, ends)
                    k = close_p + 1
                    if k < hi and code_toks[k].raw == ":":
                        k = _keyword_header_end(code_toks, ends, k + 1, hi, lang, arrow_type=True)
                    if k + 1 < hi and code_toks[k].raw == "=>" and code_toks[k + 1].raw == "{":
                        close_c = _delim_close(code_toks, k + 1, ends)
                        record("::".join(scope), fname, code_toks[k + 2 : min(close_c, hi)], code_toks[i - 1].line)
                        i = close_c + 1
                        continue

            if (
                allow_c_style_defs
                and tok.kind == "IDENT"
                and raw not in NON_FN_HEADER_KW
                and raw not in kept_kw
                and not (lang == "cpp" and raw in ("requires", "noexcept"))
            ):
                body = _c_style_body(
                    code_toks, ends, i, lo, hi, lang, scope[-1] if scope else "", prev_raw,
                    no_semi_starts, failed_generics,
                )
                if body is not None:
                    name, open_c, close_c = body
                    body_toks = code_toks[open_c + 1 : close_c]
                    if code_toks[open_c].raw == "=>":
                        deferred.append(("::".join(scope), name, body_toks, tok.line))
                    else:
                        record("::".join(scope), name, body_toks, tok.line)
                    i = close_c + 1
                    continue

            i += 1

    # Block bodies keep their existing overload IDs even when an arrow precedes them.
    for scope, name, body, line in deferred:
        record(scope, name, body, line)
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


_CONDITIONAL = re.compile(r"#\s*(if|ifdef|ifndef|elif|elifdef|elifndef|else|endif)\b")
_DIRECTIVE_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)
_BRANCH_DELTA = {"(": ("(", 1), ")": ("(", -1), "[": ("[", 1), "]": ("[", -1), "{": ("{", 1), "}": ("{", -1)}


def _filter_code_tokens(toks: list[Tok], skip_kinds: frozenset[str]) -> list[Tok]:
    if "PREPROC" not in skip_kinds:
        return [t for t in toks if t.kind not in skip_kinds]
    code: list[Tok] = []
    # Positions in the filtered stream let nested groups resolve from the inside out.
    groups: list[tuple[list[int], list[Counter[str]], int]] = []
    for tok in toks:
        if tok.kind not in skip_kinds:
            code.append(tok)
            if groups and tok.kind == "OP" and (delta := _BRANCH_DELTA.get(tok.raw)):
                opener, change = delta
                groups[-1][1][-1][opener] += change
            continue
        if tok.kind != "PREPROC" or not (m := _CONDITIONAL.match(tok.raw)):
            continue
        directive = m.group(1)
        if directive in ("if", "ifdef", "ifndef"):
            disabled = directive == "if" and _DIRECTIVE_COMMENT.sub(" ", tok.raw[m.end():]).strip() == "0"
            groups.append(([len(code)], [Counter()], int(disabled)))
        elif groups and directive != "endif":
            groups[-1][0].append(len(code))
            groups[-1][1].append(Counter())
        elif groups:
            starts, balances, preferred = groups.pop()
            disabled_only = preferred and len(starts) == 1
            if disabled_only or (len(starts) > 1 and any(any(balance.values()) for balance in balances)):
                starts.append(len(code))
                code[starts[0]:] = code[starts[preferred]:starts[preferred + 1]] if preferred < len(balances) else []
                balances = balances[preferred:preferred + 1]
            if groups:
                for balance in balances:
                    groups[-1][1][-1].update(balance)
    return code


def brace_tokens(
    src: str, options: dict[str, object], skip_kinds: frozenset[str] = frozenset({"COMMENT"}), *,
    layer_scan: Callable[[str, list[Tok], list[list[Tok]]], None] | None = None, production: bool = True,
) -> tuple[list[Tok], list[Tok]]:
    """Share one lexer pass when structural and normalized layer views coincide."""
    if layer_scan is not None:
        holes: list[list[Tok]] = []
        normalized = src.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
        toks = lex_cfamily(normalized, **options, template_expressions=holes)
        code = _filter_code_tokens(toks, skip_kinds)
        layer_scan(normalized, code, holes)
        if not production:
            return [], []
        if normalized == src:
            return toks, code
    toks = lex_cfamily(src, **options)
    return toks, _filter_code_tokens(toks, skip_kinds)


def brace_facts(
    lang: str, code: list[Tok], *, extract_kwargs: dict[str, object], macro_count: int = 0,
    suppressions: tuple[SuppressionFact, ...] = (), declarations: tuple[BlobOpFact, ...] = (),
    graph_ops: tuple[BlobOpFact, ...] = (), layer_ops: tuple[JsSiteFact | CppLayerOp | BlobOpFact, ...] = (),
    errors: tuple[ErrorFact, ...] = (),
) -> BlobFacts:
    return BlobFacts(
        token_count=len(code), macro_count=macro_count, parse_skipped=False,
        functions=tuple(_function_facts(lang, code, **extract_kwargs)), suppressions=suppressions,
        declarations=declarations, graph_ops=graph_ops, layer_ops=layer_ops, errors=errors,
    )


def get_brace_blob(
    rel: str, src: str, raw_blobs: RawBlobs | None, language: str, dialect: str, extractor: Callable[[], BlobFacts],
    *, profile: str = "production",
) -> BlobFacts:
    """Use only the original bytes and decode profile supplied by the snapshot reader."""
    key = None
    if active_blob_cache() is not None and raw_blobs is not None and rel in raw_blobs:
        raw, decode = raw_blobs[rel]
        context = BlobKeyContext(language, posixpath.splitext(rel)[1].lower(), dialect, profile, decode)
        key = compute_blob_cache_key(context, raw)
    return get_or_extract_blob_facts(key, extractor, expected_text=src)


def _function(rel: str, lang: str, fact: FunctionFact) -> FuncInfo:
    return FuncInfo(rel + fact.id_suffix, rel, lang, fact.body_tokens,
                    tuple(_statement(stmt) for stmt in fact.statements), fact.line)


def extract_brace_functions(rel: str, lang: str, code_toks: list[Tok], **kwargs) -> list[FuncInfo]:
    return [_function(rel, lang, fact) for fact in _function_facts(lang, code_toks, **kwargs)]


class BraceReplay:
    """Attach current paths and packages in frontend order, keeping resolution in each language."""

    def __init__(self) -> None:
        self.functions: list[FuncInfo] = []
        self.tokens: dict[str, int] = {}
        self.macros: dict[str, int] = {}
        self.hits: list[SuppressionHit] = []

    def add(self, rel: str, lang: str, pkg: str | None, facts: BlobFacts) -> None:
        self.functions.extend(_function(rel, lang, fn) for fn in facts.functions)
        self.tokens[rel] = facts.token_count
        self.macros[rel] = facts.macro_count
        if pkg is not None:
            self.hits.extend(SuppressionHit(rel, pkg, lang, hit.line, hit.kind, hit.lint) for hit in facts.suppressions)

    def result(self, graphs: dict[str, PackageGraph]):
        return self.functions, self.tokens, self.macros, graphs, self.hits


def scan_brace_corpus(
    files: dict[str, str],
    *,
    lang: str,
    lex_kwargs: dict[str, object],
    extract_kwargs: dict[str, object],
    skip_kinds: frozenset[str] = frozenset({"COMMENT"}),
    jsx_exts: frozenset[str] = frozenset(),
    layer_scan: Callable[[str, list[Tok], list[list[Tok]]], None] | None = None,
    layer_guard: Callable[[str], bool] | None = None,
) -> tuple[dict[str, str], dict[str, list[Tok]], list[FuncInfo], dict[str, int]]:
    """Shared corpus scanner for brace-delimited languages (filters tests, lexes, extracts functions)."""
    prod_files = {rel: src for rel, src in sorted(files.items()) if not is_test_path(rel)}
    toks_by_file: dict[str, list[Tok]] = {}
    funcs: list[FuncInfo] = []
    tok_counts: dict[str, int] = {}
    for rel in (*prod_files, *sorted(files.keys() - prod_files.keys())):
        production = rel in prod_files
        guarded = layer_scan is not None and layer_guard is not None and layer_guard(rel)
        if not production and not guarded:
            continue
        ext = posixpath.splitext(rel)[1].lower()
        options = dict(lex_kwargs, jsx=ext in jsx_exts, typescript=ext in TYPESCRIPT_EXTS)
        callback = (lambda _, code, holes: layer_scan(rel, code, holes)) if guarded else None
        toks, code = brace_tokens(files[rel], options, skip_kinds, layer_scan=callback, production=production)
        if production:
            toks_by_file[rel] = toks
            tok_counts[rel] = len(code)
            funcs.extend(extract_brace_functions(rel, lang, code, **extract_kwargs))
    return prod_files, toks_by_file, funcs, tok_counts
