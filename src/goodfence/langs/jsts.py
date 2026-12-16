"""JavaScript / TypeScript / JSX / TSX language frontend."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from collections.abc import Sequence
from functools import partial

from goodfence.blob_facts import RawBlobs
from goodfence.langs._cfamily import (
    BraceReplay, Tok, _find_function_body, _jsts_decl_start, _jsts_type_brace, brace_facts, brace_tokens,
    get_brace_blob, is_test_path, match_delim,
)
from goodfence.langs._cfamily_lex import TYPESCRIPT_EXTS
from goodfence.langs._cfamily_expr import (
    delim_ends, js_after_ternary, js_angle_ends, js_angle_opens, js_callee_span, js_field_ended, js_in_case_label,
    js_assertion_body, js_function_header, js_type_position,
)
from goodfence.langs._cfamily_literals import js_identifier
from goodfence.langs._jsts_resolve import (
    JSTS_EXTS as JSTS_EXTS, _DECL_EXTS as _DECL_EXTS, _JS_PACKAGE as _JS_PACKAGE,
    _NODE_NEXT_EXTS as _NODE_NEXT_EXTS, _JSResolutionCap as _JSResolutionCap, _JSResolver,
    _js_candidates as _js_candidates, _js_mapping as _js_mapping,
)
from goodfence.langs._manifests import compact_json
from goodfence.model import (
    BlobFacts, BlobOpFact, ErrorFact, FuncInfo, GraphBuilder, JsSiteFact, LayerSink, ManifestIndex, PackageGraph,
    SuppressionFact, SuppressionHit,
)

JSX_EXTS: frozenset[str] = frozenset({".jsx", ".tsx", ".js", ".mjs", ".cjs"})
_DECL_KW = frozenset({"import", "export", "type", "interface", "enum", "class", "namespace", "declare"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "do", "switch", "try", "catch", "const", "let", "var"})
_KEPT_KW = frozenset({
    "if", "else", "for", "of", "in", "while", "do", "switch", "case", "default",
    "return", "break", "continue", "try", "catch", "finally", "throw", "yield",
    "await", "async", "const", "let", "var", "new", "null", "undefined", "true", "false",
    "typeof", "instanceof", "void",
})

_SUPP_RE = re.compile(r"(eslint-disable(?:-next-line|-line)?|@ts-ignore|@ts-expect-error|@ts-nocheck)([^\r\n*]*)")


def _unquote_js_str(raw: str) -> str | None:
    if len(raw) >= 2 and raw[0] in ('"', "'") and raw[-1] == raw[0]:
        return raw[1:-1]
    return None


def _all_brace_specifiers_type_only(inner: list[Tok]) -> bool:
    """Returns True if `{ ... }` import/export specifiers are non-empty and every item starts with `type <ident>`."""
    items: list[list[Tok]] = []
    cur: list[Tok] = []
    for tok in inner:
        if tok.raw == ",":
            if cur:
                items.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        items.append(cur)
    if not items:
        return False
    return all(
        # `{ type as }` imports `as` type-only; `{ type as X }` aliases the value `type`.
        len(it) >= 2 and it[0].kind == "IDENT" and it[0].raw == "type" and (it[1].raw != "as" or len(it) != 3)
        for it in items
    )


def _extract_jsts_import_specs(code_toks: list[Tok]) -> list[tuple[str, int]]:
    """Token-based, statement-aware JS/TS import/re-export/require extractor.

    Strings and comments are already tokenized by `lex_cfamily`, preventing `"api/*"` from
    swallowing imports and preventing semicolon-free `export type ...\\nimport ...` bleed-through.
    """
    specs: list[tuple[str, int]] = []
    n = len(code_toks)
    i = 0

    while i < n:
        tok = code_toks[i]
        prev_raw = code_toks[i - 1].raw if i > 0 else ""

        if tok.kind == "IDENT" and tok.raw == "import" and prev_raw not in (".", "?."):
            if i + 1 >= n:
                break
            nxt = code_toks[i + 1]
            # Side-effect import: `import "./side"`
            if nxt.kind == "STR":
                spec = _unquote_js_str(nxt.raw)
                if spec:
                    specs.append((spec, tok.line))
                i += 2
                continue

            j = i + 1
            # `import type ... from "..."` (but NOT `import type from "..."` or `import type, { x } from "..."`)
            if (
                code_toks[j].kind == "IDENT"
                and code_toks[j].raw == "type"
                and j + 1 < n
                and code_toks[j + 1].raw not in ("from", ",")
            ):
                # Advance past this type-only import statement up to `from <STR>`
                k = j + 1
                while k < n and code_toks[k].raw not in (";",):
                    if code_toks[k].raw == "{":
                        k = match_delim(code_toks, k) + 1
                        continue
                    if code_toks[k].kind == "IDENT" and code_toks[k].raw == "from" and k + 1 < n and code_toks[k + 1].kind == "STR":
                        k += 2
                        break
                    k += 1
                i = k
                continue

            has_default_or_ns = False
            brace_inner: list[Tok] | None = None
            k = j
            matched_from: int = -1
            while k < n:
                kr = code_toks[k].raw
                if kr == "{":
                    close_b = match_delim(code_toks, k)
                    brace_inner = code_toks[k + 1 : close_b]
                    k = close_b + 1
                    continue
                if code_toks[k].kind == "IDENT" and kr == "from" and k + 1 < n and code_toks[k + 1].kind == "STR":
                    matched_from = k
                    break
                if kr in (";", "=", "}", ")"):
                    break
                if kr in ("*",) or (code_toks[k].kind == "IDENT" and kr not in ("as",)):
                    has_default_or_ns = True
                k += 1

            if matched_from != -1:
                is_type_only = (not has_default_or_ns) and (brace_inner is not None) and _all_brace_specifiers_type_only(brace_inner)
                if not is_type_only:
                    spec = _unquote_js_str(code_toks[matched_from + 1].raw)
                    if spec:
                        specs.append((spec, tok.line))
                i = matched_from + 2
                continue

        elif tok.kind == "IDENT" and tok.raw == "export" and prev_raw not in (".", "?."):
            j = i + 1
            if j < n:
                is_type_kw = code_toks[j].kind == "IDENT" and code_toks[j].raw == "type"
                k = j + 1 if is_type_kw else j
                if k < n and code_toks[k].raw == "*":
                    # `export [type] * [as ns] from "spec"`
                    m = k + 1
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "as":
                        m += 2
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "from" and code_toks[m + 1].kind == "STR":
                        if not is_type_kw:
                            spec = _unquote_js_str(code_toks[m + 1].raw)
                            if spec:
                                specs.append((spec, tok.line))
                        i = m + 2
                        continue
                elif k < n and code_toks[k].raw == "{":
                    # `export [type] { ... } from "spec"`
                    close_b = match_delim(code_toks, k)
                    m = close_b + 1
                    if m + 1 < n and code_toks[m].kind == "IDENT" and code_toks[m].raw == "from" and code_toks[m + 1].kind == "STR":
                        inner = code_toks[k + 1 : close_b]
                        if not is_type_kw and not _all_brace_specifiers_type_only(inner):
                            spec = _unquote_js_str(code_toks[m + 1].raw)
                            if spec:
                                specs.append((spec, tok.line))
                        i = m + 2
                        continue

        elif tok.kind == "IDENT" and js_identifier(tok.raw) == "require" and prev_raw not in (".", "?."):
            if i + 3 < n and code_toks[i + 1].raw == "(" and code_toks[i + 2].kind == "STR" and code_toks[i + 3].raw == ")":
                spec = _unquote_js_str(code_toks[i + 2].raw)
                if spec:
                    specs.append((spec, tok.line))
                i += 4
                continue

        i += 1

    return specs


def _pkg_of(rel: str) -> str:
    parts = rel.replace("\\", "/").split("/")
    return f"jsts:{parts[0]}" if len(parts) > 1 else "jsts:root"


def _resolve_rel_import(rel: str, spec: str, known: set[str]) -> str | None:
    base_dir = posixpath.dirname(rel)
    joined = posixpath.normpath(posixpath.join(base_dir, spec)) if base_dir else posixpath.normpath(spec)
    if joined in known:
        return joined
    stem, suffix = posixpath.splitext(joined)
    for ext in _NODE_NEXT_EXTS.get(suffix, ()):
        if (cand := stem + ext) in known:
            return cand
    for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts"):
        if joined + ext in known:
            return joined + ext
    for idx_name in ("index.ts", "index.tsx", "index.js", "index.jsx"):
        cand = posixpath.join(joined, idx_name)
        if cand in known:
            return cand
    return None


def _jsts_facts(src: str, suffix: str, production: bool, guarded: bool) -> BlobFacts:
    sites: list[JsSiteFact] = []
    errors: list[ErrorFact] = []

    def collect(normalized, code, holes):
        _js_sites(normalized, code, holes, suffix, sites, errors)

    options = dict(template_strings=True, single_quote_string=True, js_regex_literals=True,
                   jsx=suffix in JSX_EXTS, typescript=suffix in TYPESCRIPT_EXTS)
    toks, code = brace_tokens(src, options, layer_scan=collect if guarded else None, production=production)
    hits = []
    for tok in toks:
        if tok.kind == "COMMENT":
            for m in _SUPP_RE.finditer(tok.raw):
                line = tok.line + tok.raw.count("\n", 0, m.start())
                hits.append(SuppressionFact(line, m.group(1), m.group(2).strip() or m.group(1)))
    return brace_facts(
        "jsts", code, suppressions=tuple(hits), layer_ops=tuple(sites), errors=tuple(errors),
        graph_ops=tuple(BlobOpFact("js-import", spec) for spec in _extract_jsts_import_specs(code)),
        extract_kwargs={
            "decl_kw": _DECL_KW,
            "ctrl_kw": _CTRL_KW,
            "kept_kw": _KEPT_KW,
            "fn_kw": frozenset({"function"}),
            "allow_arrow": True,
            "allow_c_style_defs": True,
            "split_on_newline": True,
            "member_ops": frozenset({".", "?."}),
        },
    )


def scan_jsts(
    files: dict[str, str], *, layer_sink: LayerSink | None = None, manifest_index: ManifestIndex | None = None,
    raw_blobs: RawBlobs | None = None,
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans JS/TS/JSX/TSX source files."""
    layer = _JSResolver(files, layer_sink, manifest_index) if layer_sink is not None else None
    production = sorted(rel for rel in files if not is_test_path(rel))
    known = set(production)
    replay = BraceReplay()
    gb = GraphBuilder("jsts")
    # Guarded test sources contribute layer sites only, after all production files.
    for rel in (*production, *sorted(files.keys() - known)):
        guarded = layer is not None and layer.guarded(rel)
        if rel not in known and not guarded:
            continue
        suffix = posixpath.splitext(rel)[1].lower()
        dialect = "ts" if suffix in TYPESCRIPT_EXTS else "js"
        profile = "production+layer" if guarded and rel in known else "layer" if guarded else "production"
        facts = get_brace_blob(
            rel, files[rel], raw_blobs, "jsts", dialect,
            partial(_jsts_facts, files[rel], suffix, rel in known, guarded), profile=profile,
        )
        if guarded:
            layer.replay(rel, facts)
        if rel not in known:
            continue
        pkg = _pkg_of(rel)
        replay.add(rel, "jsts", pkg, facts)
        gb.add_node(pkg, rel)
        for op in facts.graph_ops:
            spec, line = op.args
            if spec.startswith("."):
                tgt = _resolve_rel_import(rel, spec, known)
                if tgt is not None:
                    gb.add_edge(pkg, rel, tgt, dst_pkg=_pkg_of(tgt), at=(rel, line))
                else:
                    gb.add_unresolved(pkg)
            elif spec.startswith("@/"):
                gb.add_unresolved(pkg)

    return replay.result(gb.build())


_JS_ESCAPE = re.compile(r"\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([0-3][0-7]{0,2}|[4-7][0-7]?)|(\r\n|[\r\n\u2028\u2029])|([\s\S])|$)")
_JS_ESCAPE_CHARS = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "0": "\0"}
_JS_INTERP_RE = re.compile(r"(?<!\\)(?:\\\\)*\$\{")
_JS_BINDINGS = {"module", "require"}
_UNCERTAIN = object()


def _js_literal(tok: Tok, *, fail_closed: bool = False) -> str | object | None:
    raw = tok.raw
    if tok.kind != "STR" or not raw:
        return None
    bad = _UNCERTAIN if fail_closed else None
    if len(raw) < 2 or raw[0] != raw[-1] or raw[0] not in "\"'`":
        return bad
    inner = raw[1:-1]
    if raw[0] == "`" and _JS_INTERP_RE.search(inner):
        return None

    def replace(match: re.Match[str]) -> str:
        if number := (match[1] or match[2] or match[3]):
            if len(number.lstrip("0")) > 6 or (code := int(number, 16)) > 0x10FFFF:
                raise ValueError
            return chr(code)
        if oct_s := match[4]:
            if raw[0] == "`" and oct_s != "0":
                raise ValueError
            return chr(int(oct_s, 8))
        if match[5] or (ch := match[6]) is not None and ch not in ("u", "x"):
            return "" if match[5] else _JS_ESCAPE_CHARS.get(ch, ch)
        raise ValueError

    try:
        return _JS_ESCAPE.sub(replace, inner).encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    except (UnicodeError, ValueError, OverflowError):
        return bad


def _jsts_eval_key(toks: Sequence[Tok], *, limit: int = 64) -> str | object | None:
    if limit <= 0:
        return _UNCERTAIN
    while len(toks) >= 2 and toks[0].raw == "(" and toks[-1].raw == ")" and match_delim(toks, 0) == len(toks) - 1:
        toks = toks[1:-1]
    if len(toks) <= 1:
        return _js_literal(toks[0], fail_closed=True) if toks else None
    parts, start, depth = [], 0, 0
    for idx, tok in enumerate(toks):
        depth += (tok.raw in ("(", "[", "{")) - (tok.raw in (")", "]", "}") and depth > 0)
        if tok.raw == "+" and depth == 0:
            parts.append(toks[start:idx])
            start = idx + 1
    if not parts:
        return None
    folded = [_jsts_eval_key(part, limit=limit - 1) for part in (*parts, toks[start:])]
    return _UNCERTAIN if any(v is _UNCERTAIN for v in folded) else ("".join(folded) if all(isinstance(v, str) for v in folded) else None)


def jsts_computed_members(code: Sequence[Tok], br: int, cb: int, skip_names: Sequence[str], expressions: Sequence[Sequence[Tok]] = ()) -> list[str]:
    """Resolve a constant computed JS member key, or report skip/uncertain literals inside a non-constant key."""
    inner = code[br + 1 : cb]
    if (val := _jsts_eval_key(inner)) is not None:
        return [skip_names[0]] if val is _UNCERTAIN else [val]
    lo, hi = code[br].start, (code[cb].end if code[cb].raw == "]" else None)
    out: list[str] = []
    for seq in (inner, *(e for e in expressions if e and e[0].start > lo and (hi is None or e[-1].end <= hi))):
        vals = [sub] if seq is not inner and (sub := _jsts_eval_key(seq)) is not None else [_js_literal(t, fail_closed=True) for t in seq]
        out.extend(skip_names[0] if v is _UNCERTAIN else v for v in vals if v is _UNCERTAIN or (isinstance(v, str) and v in skip_names))
    return out


def jsts_direct_str_literals(arg_toks: Sequence[Tok]) -> list[str]:
    """Return decoded string/no-sub template literals that are direct call arguments."""
    out: list[str] = []
    start = depth = 0
    for idx in range(len(arg_toks) + 1):
        if idx < len(arg_toks):
            r = arg_toks[idx].raw
            depth += (r in ("(", "[", "{")) - (r in (")", "]", "}") and depth > 0)
            if r != "," or depth:
                continue
        if idx - start == 1 and arg_toks[start].kind == "STR" and (lit := _js_literal(arg_toks[start])) is not None:
            out.append(lit)
        start = idx + 1
    return out


def _js_sites(src, toks, holes, suffix, sites, errors):
    def record(site, form, literal, operand, provenance, uncertain=False):
        sites.append(JsSiteFact(site.line, site.start, form, literal, operand, provenance, uncertain))

    typescript = suffix in TYPESCRIPT_EXTS
    assertions = typescript and suffix not in JSX_EXTS  # `<T>expr` is JSX in .tsx.
    inherited = {}
    for code, template in _js_streams(toks, holes, src):
        ends = delim_ends(code)
        angles = js_angle_ends(code, ends) if typescript else {}
        groups = (ends, angles, {end: idx for idx, end in enumerate(ends) if end >= 0}, js_angle_opens(angles))
        outer = inherited.get(template, frozenset())
        shadowed, declarations, captures = _js_bindings(code, ends, angles, outer, typescript)
        inherited.update(captures)
        for i, tok in enumerate(code):
            if tok.kind != "IDENT":
                continue
            raw = js_identifier(tok.raw)
            if raw not in ("import", "export", "require", "module"):
                continue
            if i in declarations or i and code[i - 1].raw in (".", "?.", "#"):
                continue
            literal = _js_import_type_literal(code, ends, i) if raw == "import" and typescript else None
            # Only a literal import type is erased; anything else stays a fail-closed runtime load.
            if literal is not None and js_type_position(code, groups, i, True):
                record(tok, "js-import", literal, literal, "type-only")
                continue
            call = _js_loader_call(code, ends, angles, i, raw, typescript, assertions)
            if call is not None:
                loader, opening = call
                close = ends[opening]
                if close < 0:
                    errors.append(ErrorFact("jsts-loader-syntax", tok.line))
                    continue
                j = opening + 1
                stop = close
                while j < close:
                    if code[j].raw == ",":
                        stop = j
                        break
                    j = max(j, ends[j]) + 1
                args = code[opening + 1:stop]
                literal = None
                if len(args) == 1:
                    arg = args[0]
                    if not arg.raw and arg.kind == "STR":
                        arg = Tok(arg.kind, src[arg.start:arg.end], arg.line, arg.start, arg.end)
                    literal = _js_literal(arg)
                operand = literal if literal is not None else _js_computed(args, holes, src)
                record(tok, "js-load", literal, compact_json([loader, operand]), loader, i in shadowed)
            elif raw in ("import", "export"):
                result = _js_static(code, ends, i, importing=raw == "import")
                if result is not None:
                    arg, type_only = result
                    literal = _js_literal(arg)
                    record(tok, "js-import" if raw == "import" else "js-export", literal,
                           literal if literal is not None else compact_json([(arg.kind, arg.raw)]),
                           "type-only" if type_only else "value")


def _js_streams(toks, holes, src):
    """Pair each interpolation with the template token in its enclosing stream."""
    yield toks, None
    templates = sorted((tok.start, tok.end) for code in (toks, *holes) for tok in code
                       if tok.kind == "STR" and src.startswith("`", tok.start))
    pending = iter(templates)
    region = next(pending, None)
    nested = []
    for code in holes:
        if not code:
            continue
        start = code[0].start
        while region is not None and region[0] < start:
            while nested and nested[-1][1] <= region[0]:
                nested.pop()
            nested.append(region)
            region = next(pending, None)
        while nested and nested[-1][1] <= start:
            nested.pop()
        yield code, nested[-1][0] if nested else None


def _js_loader_call(toks, ends, angles, i, name, typescript, assertions=False):
    start, opening = i, i + 1
    if name in ("import", "export"):
        return (name, opening) if name == "import" and opening < len(toks) and toks[opening].raw == "(" else None
    if name == "module":
        start, opening = js_callee_span(toks, ends, angles, start, opening, typescript, assertions)
        if (opening + 1 >= len(toks) or toks[opening].raw not in (".", "?.")
                or js_identifier(toks[opening + 1].raw) != "require"):
            return None
        name, opening = "module.require", opening + 2
    # `new require(...)` still evaluates the module body: Node's require is an ordinary constructible function.
    _, opening = js_callee_span(toks, ends, angles, start, opening, typescript, assertions)
    if opening < len(toks) and toks[opening].raw == "?.":
        opening += 1
    opening = angles.get(opening, opening)
    return (name, opening) if opening < len(toks) and toks[opening].raw == "(" else None


def _js_import_type_literal(toks, ends, i):
    """Literal of `import("x")` or TS 5.3 `import("x", { with: {...} })`, else None."""
    if i + 3 >= len(toks) or toks[i + 1].raw != "(" or (literal := _js_literal(toks[i + 2])) is None:
        return None
    j = i + 3
    if toks[j].raw == "," and j + 1 < len(toks) and toks[j + 1].raw == "{" and ends[j + 1] > j:
        j = ends[j + 1] + 1
        j += j < len(toks) and toks[j].raw == ","
    return literal if ends[i + 1] == j else None


def _js_static(toks, ends, i, *, importing):
    j, n = i + 1, len(toks)
    if j >= n:
        return None
    if importing and toks[j].kind == "STR":
        return toks[j], False
    type_only = toks[j].raw == "type" and j + 1 < n and toks[j + 1].raw not in ("from", ",")
    j += type_only
    has_default = importing and j < n and toks[j].kind == "IDENT"
    if has_default:
        j += 1
        if j < n and toks[j].raw == ",":
            j += 1
    if j < n and toks[j].raw == "{" and ends[j] >= 0:
        end = ends[j]
        type_only |= not has_default and _all_brace_specifiers_type_only(toks[j + 1:end])
        j = end + 1
    elif j < n and toks[j].raw == "*":
        j += 3 if j + 2 < n and toks[j + 1].raw == "as" else 1
    elif not importing:
        return None
    if j + 1 < n and toks[j].raw == "from" and toks[j + 1].kind == "STR":
        return toks[j + 1], type_only
    return None


def _js_computed(args, holes, src):
    # The lexer captures interpolation expressions without lexing the file
    # again. Keep literal chunks and code tokens independently.
    def tokens(items):
        result = []
        for tok in items:
            if tok.kind == "STR" and src[tok.start:tok.start + 1] == "`":
                cursor = tok.start
                nested = [hole for hole in holes if hole and tok.start < hole[0].start < hole[-1].end <= tok.end]
                for hole in sorted(nested, key=lambda item: item[0].start):
                    if hole[0].start < cursor:
                        continue
                    boundary = src.rfind("${", cursor, hole[0].start)
                    close = src.find("}", hole[-1].end, tok.end)
                    if boundary < cursor or close < 0:
                        continue
                    result.append(("TEMPLATE", src[cursor:boundary + 2]))
                    result.extend(tokens(hole))
                    cursor = close
                result.append(("TEMPLATE", src[cursor:tok.end]))
            else:
                result.append((tok.kind, tok.raw))
        return result
    return compact_json(tokens(args))


_MEMBER_MODIFIERS = {"abstract", "async", "declare", "get", "override", "private", "protected",
                     "public", "readonly", "set", "static", "*"}


def _js_type_braces(toks, ends, angles, start, types, stop=None, arrow=False):
    """Mark object types in an annotation or a type alias, never past `stop` (a function body).

    An `arrow` return type is complete only before the arrow's own `=>`: `(): (A) => { ... };` ends in a body."""
    i, paren, stop = start, -1, len(toks) if stop is None else stop
    pending = set()
    destination = types
    while i < stop:
        raw = toks[i].raw
        if raw == "=>":
            # Only a later arrow in this annotation can prove the previous one was a type signature.
            types.update(pending)
            pending.clear()
            if paren < 0 or ends[paren] != i - 1 or not _js_param_list(toks, ends, angles, paren):
                break
            if arrow:
                destination = pending
        elif raw == "{" and (i == start or _jsts_type_brace(toks, i)):
            destination.add(i)
        elif raw not in ("&", "|", ".", "?", ":", "(", "[", "<") and toks[i].kind not in ("IDENT", "STR", "NUM"):
            break
        elif arrow and i > start and toks[i].line > toks[i - 1].line and (
                _jsts_decl_start(raw, toks[i - 1].raw) or toks[i - 1].raw in ("}", "]") and raw not in ("|", "&", "[")):
            break
        paren = i if raw == "(" else paren
        i = angles.get(i, max(i, ends[i]) + 1)


_JS_PARAM_MODIFIERS = frozenset({"public", "private", "protected", "readonly", "override"})
_JS_RESERVED = frozenset(
    "break case catch class const continue debugger default delete do else enum export extends false finally "
    "for function if import in instanceof new null return super switch this throw true try typeof var void "
    "while with".split()
)


def _js_param_tail(toks, ends, angles, i, close, annotation):
    """Skip a nonempty annotation or initializer, distinguishing generic commas from comparisons."""
    start = i
    while i < close and toks[i].raw != "," and not (annotation and toks[i].raw == "="):
        if toks[i].raw in (";", ")", "]", "}") or toks[i].raw in ("(", "[", "{") and ends[i] < 0:
            return -1
        end = angles.get(i)
        if end and (annotation or end < close and toks[end].raw == "("):
            i = end
        else:
            i = max(i, ends[i]) + 1
    return i if start < i <= close else -1


def _js_param_list(toks, ends, angles, opening, typed=False):
    """Validate binding positions iteratively. Only outer parameter annotations satisfy `typed`."""
    if opening < 0 or ends[opening] <= opening:
        return False
    groups = [opening]
    while groups:
        group = groups.pop()
        outer, obj = group == opening, toks[group].raw == "{"
        i, close = group + 1, ends[group]
        while i < close:
            if not outer and not obj and toks[i].raw == ",":  # Array elision.
                i += 1
                continue
            while outer and toks[i].raw in _JS_PARAM_MODIFIERS and toks[i + 1].kind == "IDENT":
                i += 1
            rest = toks[i].raw == "..."
            i += rest
            if obj and not rest:
                key = i
                if toks[i].raw == "[":
                    if not i + 1 < ends[i] < close:
                        return False
                    key = ends[i]
                elif toks[i].kind not in ("IDENT", "NUM", "STR"):
                    return False
                if toks[key + 1].raw == ":":
                    i = key + 2
                elif key != i:  # A computed key cannot be shorthand.
                    return False
            if toks[i].raw in ("{", "[") and not (obj and rest):
                if not i < ends[i] < close:
                    return False
                groups.append(i)
                i = ends[i] + 1
            elif toks[i].kind == "IDENT":
                name = js_identifier(toks[i].raw)
                if name in _JS_RESERVED and not (
                        outer and i == opening + 1 and name == "this" and toks[i + 1].raw == ":"):
                    return False
                i += 1
            else:
                return False
            if outer and not rest and toks[i].raw == "?":
                i += 1
            if outer and toks[i].raw == ":":
                typed = False
                i = _js_param_tail(toks, ends, angles, i + 1, close, True)
                if i < 0:
                    return False
            if not rest and toks[i].raw == "=":
                i = _js_param_tail(toks, ends, angles, i + 1, close, False)
                if i < 0:
                    return False
            if i != close and (rest or toks[i].raw != ","):
                return False
            i += 1
    return not typed


def _js_function_body(toks, ends, start):
    # Bound the forward scan at the same body as the backward case/ternary
    # walk, before an enclosing expression's colon can look like a type.
    opening = start + 4
    if opening < len(toks) and js_assertion_body(toks, opening, ends[opening]):
        return opening, ends[opening]
    return _find_function_body(toks, ends, start, len(toks), "jsts", False, set())


def _js_member_blocks(toks, ends, angles, typescript):
    """Find class, interface, type-alias and object-literal member lists."""
    blocks, classes, types = set(), set(), set()
    groups = []
    close_to_open = {end: idx for idx, end in enumerate(ends) if end >= 0 and toks[idx].raw in ("(", "[", "{")}
    ternary = (ends, angles, close_to_open, js_angle_opens(angles))
    for i, tok in enumerate(toks[:-1]):
        while groups and ends[groups[-1]] <= i:
            groups.pop()
        if typescript and tok.raw == ":" and i:
            optional = i > 1 and toks[i - 1].raw == "?"
            before = toks[i - 1 - optional]
            group = groups[-1] if groups else -1
            if ((tok.js_role != "expr-colon" or optional) and (
                    before.raw == ")" and before.js_role != "control-close"
                    and (group in blocks or group in types or not js_in_case_label(toks, i - 1, close_to_open, ternary[3]))
                    or before.kind == "IDENT" and (group in classes or group in types
                        or group >= 0 and toks[group].raw == "("
                        or i > 1 and toks[i - 2].raw in ("let", "const", "var")))
                    # `c ? (): T => (1) : { a: ... }` and `f(c ? x : { ... })`: a ternary's `:` is no annotation.
                    and (group in types or not js_after_ternary(toks, ternary, i))):
                region = None
                if before.raw == ")":  # A return type ends at its function body.
                    region = _js_function_body(toks, ends, i)
                arrow = (before.raw == ")" and group not in types and region is None
                         and not js_function_header(toks, ternary[3], close_to_open.get(i - 1, 0), group in classes))
                _js_type_braces(toks, ends, angles, i + 1, types, region and region[0], arrow)
        if ends[i] >= 0:
            groups.append(i)
        if tok.raw == "{" and tok.js_role == "object":
            blocks.add(i)
        if (tok.raw != "class" and (not typescript or tok.raw not in ("interface", "type"))
                or i and toks[i - 1].raw in (".", "?.", "#")):
            continue
        j = i + 1
        if toks[j].kind != "IDENT" and not (tok.raw == "class" and toks[j].raw == "{"):
            continue
        if tok.raw == "type":
            after = angles.get(j + 1, j + 1)
            if toks[j].line == tok.line and after < len(toks) and toks[after].raw == "=":
                _js_type_braces(toks, ends, angles, after + 1, types)
            continue
        if tok.raw == "interface" and (j + 1 == len(toks) or toks[j + 1].raw not in ("{", "extends", "<")):
            continue
        stops = ("{", ";", "=", ":", ")", "}", "]")
        if tok.raw == "class":
            stops += (",",)
        while j < len(toks) and toks[j].raw not in stops:
            j = angles.get(j, max(j, ends[j]) + 1)
        if j < len(toks) and toks[j].raw == "{":
            if tok.raw == "interface":
                types.add(j)
            else:
                blocks.add(j)
                classes.add(j)
    return blocks, classes, types


def _js_bindings(toks, ends, angles, inherited, typescript):
    """Index possible CommonJS shadows by lexical block and parameter scope."""
    scopes, stack = [0] * len(toks), [0]
    parents = {}
    bindings = defaultdict(set)
    declarations = set()
    member_blocks, class_blocks, type_blocks = _js_member_blocks(toks, ends, angles, typescript)
    initializers, member_group_ends = set(), {}
    functions = {0}
    parameter_ranges = []
    close_to_open = {end: i for i, end in enumerate(ends) if end >= 0 and toks[i].raw == "("}
    group_opens = {end: i for i, end in enumerate(ends) if end >= 0}
    ternary = (ends, angles, group_opens, js_angle_opens(angles))
    annotations = {}
    import_end, import_scope = -1, 0
    for i, tok in enumerate(toks):
        while len(stack) > 1 and ends[stack[-1] - 1] <= i:
            stack.pop()
        scope = scopes[i] = stack[-1]
        prev = toks[i - 1].raw if i else ""
        member = scope - 1 in member_blocks and i >= member_group_ends.get(scope, scope)
        if typescript and tok.raw == "(" and ends[i] >= 0:
            end = ends[i]
            after = end + 1
            if (after < len(toks) and toks[after].raw == ":" and toks[end].js_role != "control-close"
                    and (member or scope - 1 in type_blocks or not js_in_case_label(toks, i, group_opens, ternary[3]))
                    and (member or toks[after].js_role != "expr-colon")
                    and (scope - 1 in type_blocks or not js_after_ternary(toks, ternary, after))):
                region = _js_function_body(toks, ends, after)
                if region is not None:
                    annotations[region[0]] = end
                    _js_type_braces(toks, ends, angles, after + 1, type_blocks, region[0])
        if member:
            if i in angles:
                member_group_ends[scope] = angles[i]
            elif tok.raw in ("(", "[") and ends[i] >= 0:
                member_group_ends[scope] = ends[i] + 1
            elif tok.raw == "=":
                initializers.add(scope)
            elif tok.raw == ";" or (tok.raw == "," and scope - 1 not in class_blocks):
                initializers.discard(scope)
        if tok.raw == "{" and ends[i] >= 0:
            child = i + 1
            parents[child] = scope
            stack.append(child)
            if scope - 1 in type_blocks:
                type_blocks.add(i)
            if child not in functions and (prev == "=>" or i - 1 in close_to_open or i in annotations):
                end = annotations.get(i, i - (2 if prev == "=>" else 1))
                start = close_to_open.get(end, end - 1) + 1
                callee = toks[start - 2].raw if start > 1 else ""
                if prev == "=>" or toks[end].js_role != "control-close" or callee == "catch":
                    if callee != "catch":
                        functions.add(child)
                    names = _js_binding_names(toks, ends, start, max(start + 1, end))
                    bindings[child].update(names)
                    if names:
                        parameter_ranges.append((start, i, names))
        if tok.raw == "=>" and i + 1 < len(toks) and toks[i + 1].raw != "{":
            start = close_to_open.get(i - 1, i - 2) + 1
            names = _js_binding_names(toks, ends, start, i - int(i - 1 in close_to_open))
            if names:
                end = i + 1
                while end < len(toks) and toks[end].raw not in (",", ";", "}", ")", "]"):
                    end = max(end, ends[end]) + 1
                parameter_ranges.append((start, end, names))
        if tok.raw in ("const", "let", "var") and i + 1 < len(toks) and toks[i + 1].raw in ("{", "["):
            scope = scopes[i]
            if tok.raw == "var":
                while scope not in functions:
                    scope = parents[scope]
            bindings[scope].update(_js_binding_names(toks, ends, i + 1, ends[i + 1] + 1))
        name = js_identifier(tok.raw) if tok.kind == "IDENT" else ""
        if name not in _JS_BINDINGS and name != "import":
            continue
        if name == "import" and prev not in (".", "?.", "#"):
            result = _js_static(toks, ends, i, importing=True)
            if result is not None and not result[1]:
                import_end, import_scope = result[0].start, scope
        nxt = toks[i + 1].raw if i + 1 < len(toks) else ""
        keyword = i - (2 if prev == "*" else 1)
        if (keyword >= 0 and toks[keyword].raw in ("function", "class")
                and not (keyword and toks[keyword - 1].raw in (".", "?.", "#"))):
            declarations.add(i)
            start = keyword - (keyword > 0 and toks[keyword - 1].raw == "async")
            body = ends[i + 1] + 1 if nxt == "(" and ends[i + 1] >= 0 else i + 1
            expression = start and toks[start - 1].raw in ("=", "(", "[", ",", ":", "return", "=>")
            if expression and toks[keyword].raw == "function":
                region = _js_function_body(toks, ends, body)
                if region is not None:
                    opening = region[0]
                    functions.add(opening + 1)
                    bindings[opening + 1].add(name)
                    bindings[opening + 1].update(_js_binding_names(toks, ends, i + 2, body - 1))
                    type_blocks.update(j for j in range(body, opening) if toks[j].raw == "{")
                parameter_ranges.append((i + 1, region[0] if region else body, {name}))
            elif expression and body < len(toks) and toks[body].raw == "{":
                bindings[body + 1].add(name)
            else:
                bindings[scope].add(name)
        elif ((opening := angles.get(i + 1, i + 1)) < len(toks) and toks[opening].raw == "("
              and (member or scope - 1 in type_blocks) and ends[opening] >= 0):
            first, after = _js_member_start(toks, scope, i), ends[opening] + 1
            # `require(("x"))`, `import(a + b)`: only a parameter list declares, and a bare `import(Y);` is a load.
            if not _js_param_list(toks, ends, angles, opening) or name == "import" and (
                    after >= len(toks) or toks[after].raw not in ("{", ":")) and not _js_param_list(
                    toks, ends, angles, opening, typed=True):
                continue
            if scope - 1 in class_blocks:
                first = _js_decorator_start(toks, scope, first, close_to_open)
            if scope in initializers:
                if not js_field_ended(toks, scope, first):
                    continue
                initializers.discard(scope)
            is_object_literal = scope - 1 in member_blocks and scope - 1 not in class_blocks and scope - 1 not in type_blocks
            if (first == scope or toks[first - 1].raw == "," or not is_object_literal
                    and (toks[first - 1].raw in (";", "}") or toks[first - 1].line < toks[first].line)):
                if after < len(toks) and (
                    toks[after].raw in ("{", ":")
                    or (not is_object_literal and (toks[after].raw in (";", ",", "}")
                                                   or toks[after].line > toks[after - 1].line))
                ):
                    declarations.add(i)
        elif ((prev in ("import", "as") or prev in ("{", ",") and nxt != "as") and tok.start < import_end
              and not (typescript and prev == "as" and i >= 3 and toks[i - 3].raw == "type"
                       and toks[i - 2].kind == "IDENT")):
            bindings[import_scope].add(name)
        elif (prev in ("let", "const", "var") or nxt == "=" and prev not in (".", "?.", "#")
              and not (typescript and prev == "type") and not (
                  member and scope - 1 in class_blocks
                  and (scope not in initializers or js_field_ended(toks, scope, _js_member_start(toks, scope, i)))
              )):
            if prev == "var":
                while scope not in functions:
                    scope = parents[scope]
            bindings[scope].add(name)
        elif name == "module" and [js_identifier(t.raw) for t in toks[i + 1:i + 4]] == [".", "require", "="]:
            bindings[scope].add("module")
    shadowed, captures = set(), {}

    def bound(name, i):
        scope = scopes[i]
        while name not in bindings[scope] and scope:
            scope = parents[scope]
        return (name in bindings[scope] or name in inherited
                or any(lo <= i < hi and name in names for lo, hi, names in parameter_ranges))

    for i, tok in enumerate(toks):
        name = js_identifier(tok.raw) if tok.kind == "IDENT" else ""
        if name in _JS_BINDINGS and bound(name, i):
            shadowed.add(i)
        if tok.kind == "STR" and (not tok.raw or tok.raw.startswith("`")):
            captures[tok.start] = frozenset(name for name in _JS_BINDINGS if bound(name, i))
    return shadowed, declarations, captures


def _js_member_start(toks, scope, i):
    while (i > scope and toks[i - 1].raw in _MEMBER_MODIFIERS and toks[i - 1].line == toks[i].line
           and not (i - 2 >= scope and toks[i - 2].raw in (".", "?.", "#"))):
        i -= 1
    return i


def _js_decorator_start(toks, scope, first, close_to_open):
    line = toks[first].line
    while first > scope and toks[first - 1].line == line:
        name = close_to_open.get(first - 1, first) - 1
        if name < scope or toks[name].kind != "IDENT":
            break
        while name - 2 >= scope and toks[name - 1].raw == ".":
            name -= 2
        if name == scope or toks[name - 1].raw != "@":
            break
        first = name - 1
    return first


def _js_binding_names(toks, ends, lo, hi):
    """Read names at parameter starts and within destructuring patterns."""
    names = set()
    pending = [(lo, hi)]
    while pending:
        i, hi = pending.pop()
        while i < hi:
            raw = js_identifier(toks[i].raw)
            if raw == "...":
                i += 1
                continue
            if raw in ("{", "[") and ends[i] >= 0:
                end = ends[i]
                # Object pattern keys preceding ':' do not bind their own name.
                if raw == "{":
                    for j in range(i + 1, end):
                        name = js_identifier(toks[j].raw)
                        if name in _JS_BINDINGS and toks[j + 1].raw in (",", "}", "="):
                            names.add(name)
                else:
                    pending.append((i + 1, end))
                i = end + 1
            else:
                if raw in _JS_BINDINGS:
                    names.add(raw)
                i += 1
            while i < hi and toks[i].raw != ",":
                i = max(i, ends[i]) + 1
            i += 1
    return names
