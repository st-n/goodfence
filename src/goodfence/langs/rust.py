"""Rust language frontend: lexer, #[cfg(test)] exclusion, module graph, and #[allow] scan."""

from __future__ import annotations

from bisect import bisect_left
import gc
from operator import itemgetter
import posixpath
import re
import threading
from collections import Counter, defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from hashlib import blake2s
from pathlib import Path

from goodfence.blob_facts import (
    BlobKeyContext, RawBlobs, active_blob_cache, compute_blob_cache_key, get_or_extract_blob_facts,
)
from goodfence.langs._cfamily_expr import delim_ends
from goodfence.langs._manifests import _cargo_layouts, _cargo_targets, guarded, source_rules
from goodfence.langs._rust_layers import _inline_dirs, _module_files
from goodfence.langs._rust_syntax import _add_path_attribute, _expand_use, _ident, _module_dirs, _rust_string
from goodfence.model import (
    BlobFacts, FuncInfo, FunctionFact, LayerSink, ManifestIndex, NormStmt, PackageGraph,
    RustTokenFact, StatementFact, SuppressionFact, SuppressionHit,
)

# Repository readers select files by suffix. The registry passes through only Cargo.toml.
RUST_EXTS: frozenset[str] = frozenset({".rs", ".toml"})
_NUM_SUFFIX_RE = re.compile(r"_?(?:f32|f64|u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)$")
_MULTI_OPS: tuple[str, ...] = (
    "..=", "..", "<=", ">=", "==", "!=", "&&", "||", "::", "->", "=>", "<<", ">>", "+=", "-=", "*=", "/=",
)
_OP_PATTERN = re.compile("|".join(map(re.escape, _MULTI_OPS)) + r"|.")
_BLANKS = " \t\n\v\f\r\x85\u200e\u200f\u2028\u2029"  # Pattern_White_Space, as rustc reads it
_SPACE = re.compile(f"[{_BLANKS}]+")
_WORD = re.compile(r"\w+")
_DIGITS = re.compile(r"[\d_]*")
_QUOTED_SPECIAL = re.compile(r'["\\]')
_DECL_KW = frozenset({"use", "const", "static", "type", "struct", "enum", "trait", "impl", "mod", "fn", "pub", "extern", "#"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "loop", "match", "let"})
_KEPT_KW = frozenset({
    "let", "mut", "if", "else", "match", "for", "in", "while", "loop", "return",
    "break", "continue", "as", "ref", "move", "unsafe", "async", "await", "true", "false",
})
_UNARY_BANG_KW = frozenset({"return", "break", "if", "while", "match", "else", "in", "yield"})


@dataclass(frozen=True, slots=True)
class RustToken:
    kind: str  # "IDENT", "RAW_IDENT", "NUM", "STR", "CHAR", "OP", "COMMENT"
    raw: str
    line: int
    start: int
    end: int


def _digits(src, i):
    # \d excludes non-decimal digits (e.g. superscripts) accepted by isdigit().
    end = _DIGITS.match(src, i).end()
    while end < len(src) and src[end].isdigit():
        end = _DIGITS.match(src, end + 1).end()
    return end


def _scan_quoted(src: str, quote_idx: int, line: int) -> tuple[int, int]:
    n, j = len(src), quote_idx + 1
    while match := _QUOTED_SPECIAL.search(src, j):
        j = match.start()
        if src[j] == '"':
            return j + 1, line + src.count("\n", quote_idx, j)
        j += 2
    return n, line + src.count("\n", quote_idx)


def _scan_char_end(src: str, q: int) -> int:
    n = len(src)
    if q + 1 < n and src[q + 1] == "\\":
        if q + 2 >= n:
            return -1
        esc = src[q + 2]
        if esc == "u" and q + 3 < n and src[q + 3] == "{":
            j = q + 4
            while j < n and src[j] in "0123456789abcdefABCDEF_":
                j += 1
            return j + 2 if (j > q + 4 and j + 1 < n and src[j] == "}" and src[j + 1] == "'") else -1
        if esc == "x" and q + 5 < n and src[q + 5] == "'":
            return q + 6 if all(c in "0123456789abcdefABCDEF" for c in src[q + 3 : q + 5]) else -1
        return q + 4 if (q + 3 < n and esc not in ("\n", "\r") and src[q + 3] == "'") else -1
    if q + 2 < n and src[q + 1] not in ("'", "\n", "\r") and src[q + 2] == "'":
        return q + 3
    return -1


def lex_rust(src: str) -> list[RustToken]:
    """Public lexical view including comments and explicit end coordinates."""
    return _lex_rust(src, RustToken)


def _lex_rust(src, token):
    """Lex nested comments, raw strings, byte/c strings and char literals."""
    n, i, line = len(src), 0, 1
    tokens = []
    while i < n:
        ch = src[i]
        if ch in _BLANKS:
            end = _SPACE.match(src, i).end()
            line += src.count("\n", i, end)
            i = end
            continue
        start, sline = i, line
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            end = src.find("\n", i + 2)
            i = n if end < 0 else end
            tokens.append(token("COMMENT", src[start:i], sline, start, i))
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            depth = 1
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        line += 1
                    i += 1
            tokens.append(token("COMMENT", src[start:i], sline, start, i))
            continue
        if ch in ("r", "b", "c"):
            raw_p = i + 1 if ch == "r" else (i + 2 if i + 1 < n and src[i + 1] == "r" else -1)
            if raw_p != -1:
                j = raw_p
                while j < n and src[j] == "#":
                    j += 1
                if j < n and src[j] == '"':
                    closing = '"' + ("#" * (j - raw_p))
                    end_idx = src.find(closing, j + 1)
                    end = n if end_idx == -1 else end_idx + len(closing)
                    line += src.count("\n", j + 1, end)
                    tokens.append(token("STR", src[start:end], sline, start, end))
                    i = end
                    continue
            if ch == "r" and i + 2 < n and src[i + 1] == "#" and (src[i + 2].isalpha() or src[i + 2] == "_"):
                j = _WORD.match(src, i + 2).end()
                tokens.append(token("RAW_IDENT", src[start:j], sline, start, j))
                i = j
                continue
            if ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
                end, line = _scan_quoted(src, i + 1, line)
                tokens.append(token("STR", src[start:end], sline, start, end))
                i = end
                continue
            if ch == "b" and i + 1 < n and src[i + 1] == "'":
                end = _scan_char_end(src, i + 1)
                if end != -1:
                    tokens.append(token("CHAR", src[start:end], sline, start, end))
                    i = end
                    continue
        if ch == '"':
            end, line = _scan_quoted(src, i, line)
            tokens.append(token("STR", src[start:end], sline, start, end))
            i = end
            continue
        if ch == "'":
            end = _scan_char_end(src, i)
            if end != -1:
                tokens.append(token("CHAR", src[start:end], sline, start, end))
                i = end
            else:
                tokens.append(token("OP", "'", sline, start, start + 1))
                i += 1
            continue
        if ch.isalpha() or ch == "_":
            j = _WORD.match(src, i).end()
            tokens.append(token("IDENT", src[start:j], sline, start, j))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            if ch == "0" and j < n and src[j] in "xXbBoO":
                j = _WORD.match(src, j).end()
            else:
                j = _digits(src, j)
                if j + 1 < n and src[j] == "." and src[j + 1].isdigit():
                    j = _digits(src, j + 2)
                if j < n and src[j] in "eE":
                    k = j + 1 + (1 if j + 1 < n and src[j + 1] in "+-" else 0)
                    if k < n and src[k].isdigit():
                        j = _digits(src, k + 1)
                if j < n and (src[j].isalpha() or src[j] == "_"):
                    k = _WORD.match(src, j).end()
                    if _NUM_SUFFIX_RE.fullmatch(src[j:k]):
                        j = k
            tokens.append(token("NUM", src[start:j], sline, start, j))
            i = j
            continue
        end = _OP_PATTERN.match(src, i).end()
        tokens.append(token("OP", src[start:end], sline, start, end))
        i = end
    return tokens


def _match_delim(toks: Sequence[RustTokenFact], open_idx: int) -> int:
    open_ch = toks[open_idx].raw
    close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
    depth = 0
    for idx in range(open_idx, len(toks)):
        depth += (toks[idx].raw == open_ch) - (toks[idx].raw == close_ch)
        if depth == 0:
            return idx
    return len(toks) - 1


def _is_cfg_test(inner: Sequence[RustTokenFact]) -> bool:
    raws = [_ident(t) for t in inner]
    if raws == ["cfg", "(", "test", ")"]:
        return True
    if len(raws) >= 7 and raws[:4] == ["cfg", "(", "all", "("] and raws[-2:] == [")", ")"]:
        depth, part = 0, []
        for r in raws[4:-2]:
            if r == "," and depth == 0:
                if part == ["test"]:
                    return True
                part = []
            else:
                depth += (r == "(") - (r == ")")
                part.append(r)
        return part == ["test"]
    return False


def _is_macro_brace(toks: Sequence[RustTokenFact], i: int) -> bool:
    if (i >= 2 and toks[i - 1].raw == "!" and toks[i - 2].kind in ("IDENT", "RAW_IDENT")
            and toks[i - 2].raw not in _UNARY_BANG_KW):
        return True
    return (i >= 3 and _ident(toks[i - 3]) == "macro_rules" and toks[i - 2].raw == "!"
            and toks[i - 1].kind in ("IDENT", "RAW_IDENT"))


def _cfg_test_spans(toks: Sequence[RustTokenFact], src_len: int) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    n, i, p_depth, m_depth = len(toks), 0, 0, 0
    while i < n:
        r = toks[i][1]
        if r == "{":
            if m_depth > 0 or (p_depth == 0 and _is_macro_brace(toks, i)):
                m_depth += 1
            i += 1
            continue
        if r == "}":
            if m_depth > 0:
                m_depth -= 1
            i += 1
            continue
        if m_depth > 0 or r not in {"#", "(", "[", ")", "]"}:
            i += 1
            continue
        if r in ("(", "["):
            p_depth += 1
            i += 1
            continue
        if r in (")", "]"):
            p_depth = max(0, p_depth - 1)
            i += 1
            continue
        if p_depth == 0 and r == "#" and i + 1 < n and toks[i + 1].raw == "[":
            attr_start, has_cfg, cur = toks[i].start, False, i
            while cur + 1 < n and toks[cur].raw == "#" and toks[cur + 1].raw == "[":
                cb = _match_delim(toks, cur + 1)
                if _is_cfg_test(toks[cur + 2 : cb]):
                    has_cfg = True
                cur = cb + 1
            if not has_cfg:
                i = cur
                continue
            k, pd, bd, end_off = cur, 0, 0, src_len
            while k < n:
                tr = toks[k].raw
                if tr in ("(", "["):
                    pd += 1
                elif tr in (")", "]"):
                    pd = max(0, pd - 1)
                elif tr == "{":
                    if pd == 0 and bd == 0:
                        cc = _match_delim(toks, k)
                        end_off = toks[cc].start + len(toks[cc].raw)
                        k = cc + 1
                        break
                    bd += 1
                elif tr == "}":
                    if pd == 0 and bd == 0:
                        end_off = toks[k].start
                        break
                    bd = max(0, bd - 1)
                elif tr == ";" and pd == 0 and bd == 0:
                    end_off = toks[k].start + len(toks[k].raw)
                    k += 1
                    break
                k += 1
            spans.append((attr_start, end_off))
            i = k
            continue
        i += 1
    return spans


def _is_test_rs(rel: str) -> bool:
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    stem = Path(norm).stem
    return (
        any(p in ("tests", "benches", "examples") for p in parts[:-1])
        or stem in ("tests", "test")
        or stem.startswith("tests_")
        or stem.endswith(("_tests", "_test"))
    )


def _crate_of(rel: str) -> tuple[str, str]:
    parts = rel.replace("\\", "/").split("/")
    if "src" in parts:
        idx = parts.index("src")
        crate = "/".join(parts[:idx]) if idx > 0 else "root"
        return crate, "/".join(parts[idx:])
    return parts[0] if len(parts) > 1 else "root", rel


def _split_stmts(body: Sequence[RustTokenFact]) -> list[Sequence[RustTokenFact]]:
    segs: list[Sequence[RustTokenFact]] = []
    cur: list[RustTokenFact] = []
    pd = 0
    bstack: list[int] = []
    for tok in body:
        r = tok.raw
        cur.append(tok)
        if r in ("(", "["):
            pd += 1
        elif r in (")", "]"):
            pd = max(0, pd - 1)
        elif r == "{":
            bstack.append(pd)
            pd = 0
            segs.append(cur)
            cur = []
        elif r == "}":
            pd = bstack.pop() if bstack else 0
            segs.append(cur)
            cur = []
        elif r == ";" and pd == 0:
            segs.append(cur)
            cur = []
    if cur:
        segs.append(cur)
    return [
        seg for seg in segs
        if len(seg) >= 6
        and seg[0].raw not in _DECL_KW
        and seg[-1].raw != "}"
        and not (seg[-1].raw == "{" and (seg[0].raw not in _CTRL_KW or any(t.raw == "fn" for t in seg)))
    ]


def _norm_rust_stmt(seg: Sequence[RustTokenFact]) -> StatementFact:
    shape: list[str] = []
    members: list[str] = []
    norm: list[str] = []
    prev_dot = False
    for tok in seg:
        if tok.kind in ("IDENT", "RAW_IDENT"):
            name = _ident(tok)
            if prev_dot:
                members.append(name)
                shape.append("I")
                norm.append("." + name)
            elif name in _KEPT_KW:
                shape.append(name)
                norm.append(name)
            else:
                shape.append("I")
                norm.append("I")
        elif tok.kind == "NUM":
            shape.append("0")
            norm.append("0")
        elif tok.kind in ("STR", "CHAR"):
            shape.append("S")
            norm.append("S")
        else:
            shape.append(tok.raw)
            norm.append(tok.raw)
        prev_dot = tok.kind == "OP" and tok.raw == "."
    key = blake2s((" ".join(shape) + "|" + ",".join(members)).encode("utf-8"), digest_size=8).digest()
    return StatementFact(key8=key, token_count=len(seg), norm_tokens=tuple(norm))


def _extract_rust_fns(toks: Sequence[RustTokenFact]) -> list[FunctionFact]:
    out: list[FunctionFact] = []
    seen: Counter[str] = Counter()
    ends = delim_ends(toks)

    def header_end(j: int, hi: int) -> int:
        pd = 0
        while j < hi:
            r = toks[j].raw
            if r in ("(", "["):
                pd += 1
            elif r in (")", "]"):
                pd = max(0, pd - 1)
            elif pd == 0 and r in ("{", ";"):
                break
            j += 1
        return j

    scope: list[str] = []
    stack = [(0, len(toks), 0)]
    while stack:
        i, hi, depth = stack.pop()
        del scope[depth:]
        while i < hi:
            r = toks[i].raw
            if r == "macro_rules" and i + 3 < hi and toks[i + 1].raw == "!" and toks[i + 3].raw in ("{", "(", "["):
                i = ends[i + 3] + 1 if ends[i + 3] >= 0 else hi
                continue
            scope_name = ""
            if r == "mod" and i + 2 < hi and toks[i + 1].kind in ("IDENT", "RAW_IDENT") and toks[i + 2].raw == "{":
                j = i + 2
                scope_name = f"mod:{_ident(toks[i + 1])}"
            elif r == "impl":
                j = header_end(i + 1, hi)
                if j < hi and toks[j].raw == "{":
                    hdr = "".join(t.raw for t in toks[i + 1 : j])[:48]
                    scope_name = f"impl:{hdr}"
                else:
                    i = j + 1
                    continue
            if scope_name:
                cc = min(ends[j], hi) if ends[j] >= 0 else hi
                stack.append((cc + 1, hi, depth))
                stack.append((j + 1, cc, depth + 1))
                scope.append(scope_name)
                break
            if r == "fn" and i + 1 < hi and toks[i + 1].kind in ("IDENT", "RAW_IDENT"):
                fn_name = _ident(toks[i + 1])
                j = header_end(i + 2, hi)
                if j < hi and toks[j].raw == "{":
                    cc = ends[j] if ends[j] >= 0 else len(toks) - 1
                    body = toks[j + 1 : min(cc, hi)]
                    base = f"::{'::'.join(scope)}::{fn_name}" if scope else f"::{fn_name}"
                    seen[base] += 1
                    fid = f"{base}#{seen[base]}" if seen[base] > 1 else base
                    stmts = tuple(_norm_rust_stmt(seg) for seg in _split_stmts(body))
                    out.append(FunctionFact(fid, toks[i].line, len(body), stmts))
                    i = cc + 1
                    continue
                i = j + 1
                continue
            i += 1

    return out


def _lint_attributes(inner: Sequence[RustTokenFact]) -> Iterator[tuple[str, Sequence[RustTokenFact]]]:
    ends = delim_ends(inner)
    pending: list[tuple[int, int]] = [(0, len(inner))]
    while pending:
        lo, hi = pending.pop()
        if lo + 2 >= hi or inner[lo].kind not in ("IDENT", "RAW_IDENT") or inner[lo + 1].raw != "(":
            continue
        close = ends[lo + 1]
        end = close if lo + 1 < close < hi else hi
        name = _ident(inner[lo])
        if name in ("allow", "expect"):
            yield name, inner[lo + 2 : end]
        elif name == "cfg_attr":
            items: list[tuple[int, int]] = []
            i = lo + 2
            while i < end and inner[i].raw != ",":
                i = max(i, ends[i]) + 1
            while i < end:
                item_start = i + 1
                i = item_start
                while i < end and inner[i].raw != ",":
                    i = max(i, ends[i]) + 1
                if item_start < i:
                    items.append((item_start, i))
            pending.extend(reversed(items))


def _extract_allows(toks: Sequence[RustTokenFact]) -> list[SuppressionFact]:
    hits: list[SuppressionFact] = []
    n, i = len(toks), 0
    while i < n:
        if toks[i].raw == "#":
            is_inner = i + 1 < n and toks[i + 1].raw == "!"
            b_idx = i + 2 if is_inner else i + 1
            if b_idx < n and toks[b_idx].raw == "[":
                cb = _match_delim(toks, b_idx)
                for attr, args in _lint_attributes(toks[b_idx + 1 : cb]):
                    kind = f"#![{attr}]" if is_inner else f"#[{attr}]"
                    start = 0
                    for end in range(len(args) + 1):
                        if end < len(args) and args[end].raw != ",":
                            continue
                        lint = args[start:end]
                        if lint and all(t.raw != "=" for t in lint):
                            hits.append(SuppressionFact(lint[0].line, kind, "".join(t.raw for t in lint)))
                        start = end + 1
                i = cb + 1
                continue
        i += 1
    return hits


def _has_mod(toks: Sequence[RustTokenFact]) -> bool:
    return "mod" in map(itemgetter(1), toks)


class _ModuleIndex:
    """A logical module can have several physical sources under cfg_attr(path)."""

    def __init__(self):
        self.by_name: dict[tuple[str, ...], dict[str, Sequence[RustTokenFact]]] = defaultdict(dict)

    def items(self):
        for mid, sources in self.by_name.items():
            for path in sorted(sources):
                yield mid, (path, sources[path])


_MAX_MOUNTS = 65_536  # one crate; `#[path]` can mount a shared file once per way to it, so 2^depth times


def _walk_root_modules(
    root: str, file_toks: dict[str, Sequence[RustTokenFact]],
) -> tuple[_ModuleIndex, int]:
    """Visit each layout once, retaining a single token stream per physical source and name."""
    modules = _ModuleIndex()
    missing = set()
    seen = set()
    indexes: dict[str, list[int]] = {}
    stack = [((), root, 0, len(file_toks[root]), None, frozenset({root}))]
    while stack:
        mid, frel, i, n, base_override, ancestors = stack.pop()
        layout = mid, frel, i, base_override
        if layout in seen:
            continue
        seen.add(layout)
        if len(seen) > _MAX_MOUNTS:
            raise ValueError(f"module tree of `{root}` has more than {_MAX_MOUNTS} entries; mount shared `#[path]` files once")
        toks = file_toks[frel]
        if frel not in indexes:
            # Compacted leaves still own a node at each mount.
            if not toks:
                modules.by_name[mid][frel] = toks
                continue
            indexes[frel] = delim_ends(toks)
        ends = indexes[frel]
        path_dir, base = _module_dirs(frel, root, base_override, inline=i != 0)
        own: list[RustTokenFact] = []
        children = []
        absent = []
        has_body = False
        overrides = []
        while i < n:
            raw = toks[i][1]
            if raw not in {"#", "pub", "mod"}:
                overrides.clear()
                has_body = True
                own.append(toks[i])
                i += 1
                continue
            if raw == "#" and i + 1 < n and toks[i + 1].raw == "[":
                cb = min(ends[i + 1], n - 1) if ends[i + 1] >= 0 else n - 1
                _add_path_attribute(overrides, toks, i + 2, cb, ends)
                own.extend(toks[i : cb + 1])
                i = cb + 1
                continue
            j = i
            if toks[j].raw == "pub":
                j += 1
                if j < n and toks[j].raw == "(":
                    j = ends[j] + 1 if ends[j] >= 0 else n
            if (j + 2 < n and toks[j].raw == "mod" and toks[j + 1].kind in ("IDENT", "RAW_IDENT")
                    and toks[j + 2].raw in (";", "{")):
                mname = _ident(toks[j + 1])
                cid = mid + (mname,)
                if toks[j + 2].raw == "{":
                    cc = min(ends[j + 2], n) if ends[j + 2] >= 0 else n
                    for subdir in _inline_dirs(path_dir, base, mname, overrides):
                        children.append((cid, frel, j + 3, cc, subdir, ancestors))
                    i = cc + 1
                else:
                    candidates = _module_files(path_dir, base, mname, overrides, file_toks)
                    if not candidates:
                        absent.append(cid)
                    for tgt, via_path in candidates:
                        if tgt in ancestors:
                            missing.add(cid)
                            continue
                        child_base = posixpath.dirname(tgt) if via_path else None
                        children.append((cid, tgt, 0, len(file_toks[tgt]), child_base, ancestors | {tgt}))
                    i = j + 3
                overrides.clear()
                continue
            overrides.clear()
            own.append(toks[i])
            i += 1
        # A block containing only unreachable file declarations is one failed mount.
        if base is None and absent and not children and not has_body:
            missing.add(mid)
            continue
        missing.update(absent)
        modules.by_name[mid][frel] = own
        stack.extend(reversed(children))
    # Count a logical child once, and only if no conditional layout reached it.
    unresolved = len(missing.difference(modules.by_name))
    return modules, unresolved


def _module_label(mid: tuple[str, ...]) -> str:
    return "::".join(mid) or "crate"


def _graph_requests(toks: Sequence[RustTokenFact]) -> Iterator[tuple[str, int, tuple[str, ...]]]:
    """Yield references in source order, without binding them to a particular mount."""
    i, n = 0, len(toks)
    # Only a use keyword or a path separator can begin a reference.
    for index, raw in enumerate(map(itemgetter(1), toks)):
        if index < i:
            continue
        if raw == "use":
            i = index
            k, bd = i + 1, 0
            while k < n and not (toks[k].raw == ";" and bd == 0):
                bd += (toks[k].raw == "{") - (toks[k].raw == "}" and bd > 0)
                k += 1
            for full in _expand_use(toks, i + 1, k, []):
                yield "use", toks[i].line, tuple(full)
            i = k + 1
            continue
        if raw == "::" and index > i and index + 1 < n and toks[index - 1].kind in ("IDENT", "RAW_IDENT"):
            i = index - 1
            segs = [_ident(toks[i])]
            k = i + 1
            while k + 1 < n and toks[k].raw == "::" and toks[k + 1].kind in ("IDENT", "RAW_IDENT"):
                segs.append(_ident(toks[k + 1]))
                k += 2
            yield "path", toks[i].line, tuple(segs)
            i = k


def _build_single_root_graph(
    pkg_key: str, root: str, file_toks: dict[str, Sequence[RustTokenFact]], paths: dict[str, str],
    leaves: dict[str, tuple[tuple[str, int, tuple[str, ...]], ...]],
) -> PackageGraph:
    modules, unresolved = _walk_root_modules(root, file_toks)
    known = set(modules.by_name)

    def resolve(cur: tuple[str, ...], segs: tuple[str, ...]) -> tuple[tuple[str, ...] | None, bool]:
        if not segs:
            return None, False
        first = segs[0]
        internal_prefix = first in ("crate", "self", "super")
        if first == "crate":
            base, rest = (), segs[1:]
        elif first == "self":
            base, rest = cur, segs[1:]
        elif first == "super":
            parts = list(cur)
            k = 0
            while k < len(segs) and segs[k] == "super":
                parts = parts[:-1]
                k += 1
            base, rest = tuple(parts), segs[k:]
        elif (cur + (first,)) in known:
            base, rest = cur, segs
        else:
            return None, False
        mod, k = base, 0
        while k < len(rest) and (mod + (rest[k],)) in known:
            mod = mod + (rest[k],)
            k += 1
        if internal_prefix and rest and k == 0 and first == "crate" and rest[0] not in known:
            return mod, True
        return mod, False

    edges: dict[tuple[str, ...], set[tuple[str, ...]]] = {m: set() for m in known}
    sites: dict[tuple[str, str], tuple[str, int]] = {}

    def link(m: tuple[str, ...], dst: tuple[str, ...], inner: str, line: int) -> None:
        edges[m].add(dst)
        edge, at = (_module_label(m), _module_label(dst)), (paths[inner], line)
        sites[edge] = min(at, sites.get(edge, at))

    for m, (inner, toks) in modules.items():
        requests = leaves[inner] if inner in leaves else _graph_requests(toks)
        for form, line, segs in requests:
            dst, miss = resolve(m, segs)
            if dst is not None and dst != m:
                link(m, dst, inner, line)
            elif form == "use" and miss:
                unresolved += 1

    nodes = tuple(sorted(_module_label(m) for m in known))
    edge_map = {_module_label(m): tuple(sorted(_module_label(d) for d in dsts)) for m, dsts in edges.items()}
    return PackageGraph(
        package=pkg_key, lang="rust", nodes=nodes, edges=edge_map, unresolved_edges=unresolved, edge_sites=sites,
    )


def _code(src):
    def fact(kind, raw, line, start, end):
        return RustTokenFact(kind, raw, line, start)

    return tuple(t for t in _lex_rust(src, fact) if t[0] != "COMMENT")


def _production(code, src):
    if "cfg" not in src or "test" not in src or not any(_ident(t) == "test" for t in code):
        return code
    spans = _cfg_test_spans(code, len(src))
    if not spans:
        return code
    result, i = [], 0
    position = itemgetter(3)
    for start, end in spans:
        lo = bisect_left(code, start, i, key=position)
        result.extend(code[i:lo])
        i = bisect_left(code, end, lo, key=position)
    result.extend(code[i:])
    return tuple(result)


def _layer_text(src: str) -> str:
    return src.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")


def _rust_blob(rel, src, test, capture, raw_blobs):
    # Carry the filtered view out of a miss to avoid walking the same spans twice.
    prod = None

    def extract():
        nonlocal prod
        code = _code(src)
        normalized = _layer_text(src) if capture else src
        layer = _code(normalized) if normalized != src else None
        if layer == code:
            layer = None
        prod = () if test else _production(code, src)
        macros = sum(1 for a, b in zip(prod, prod[1:]) if a.raw in ("include", "macro_rules") and b.raw == "!")
        return BlobFacts(len(prod), macros, False, tuple(_extract_rust_fns(prod)), tuple(_extract_allows(prod)),
                         (), (), (), (), rust_tokens=code, rust_layer_tokens=layer)

    key = None
    if raw_blobs and active_blob_cache() is not None and rel in raw_blobs:
        raw, profile = raw_blobs[rel]
        separate = capture and ("\r" in src or src.startswith("\ufeff"))
        modes = f"test={test},normalized={separate}"
        context = BlobKeyContext("rust", posixpath.splitext(rel)[1], "rust", modes, profile)
        key = compute_blob_cache_key(context, raw)
    facts = get_or_extract_blob_facts(key, extract, expected_text=src)
    if prod is None and not test:
        prod = _production(facts.rust_tokens, src)
    return facts, prod


def _location(rel, layouts):
    directory = posixpath.dirname(rel)
    while layouts and directory and directory not in layouts:
        directory = posixpath.dirname(directory)
    if directory in layouts:
        return directory, rel.removeprefix(directory + "/")
    return _crate_of(rel)


def _rust_module_info(files: dict[str, str]) -> dict[str, list[tuple[str, str]]]:
    """Map each production source to all graph nodes it owns across Cargo targets."""
    crate_files: dict[str, dict[str, Sequence[RustTokenFact]]] = defaultdict(dict)
    paths = {}
    result: dict[str, list[tuple[str, str]]] = {}
    layouts = _cargo_layouts(files)
    for rel, src in sorted(files.items()):
        if not rel.lower().endswith(".rs") or _is_test_rs(rel):
            continue
        crate, inner_rel = _location(rel, layouts)
        prod = _production(_code(src), src)
        paths[crate, inner_rel] = rel
        result[rel] = []
        crate_files[crate][inner_rel] = prod if _has_mod(prod) else ()
        del prod
    for crate, cfiles in crate_files.items():
        for pkg_key, root in _cargo_targets(crate or "root", cfiles, layouts.get(crate, {})):
            modules, _ = _walk_root_modules(root, cfiles)
            for mid, (inner_rel, _) in modules.items():
                result[paths[crate, inner_rel]].append((pkg_key, _module_label(mid)))
    return result


def scan_rust(
    files: dict[str, str], *, layer_sink: LayerSink | None = None, manifest_index: ManifestIndex | None = None,
    raw_blobs: RawBlobs | None = None,
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans Rust files for normalized functions, module graphs, and #[allow] suppressions."""
    # Avoid repeatedly tracing the whole graph in single-threaded CLI scans.
    pause = gc.isenabled() and threading.active_count() == 1
    try:
        if pause:
            gc.disable()
        return _scan_rust(files, layer_sink, manifest_index, raw_blobs)
    finally:
        if pause:
            gc.enable()


def _scan_rust(files, layer_sink, manifest_index, raw_blobs):
    layouts = _cargo_layouts(files)
    rules = source_rules(manifest_index, "rust") if layer_sink is not None else ()
    crates = defaultdict(dict)
    for rel, src in sorted(files.items()):
        if rel.lower().endswith(".rs"):
            crate, inner = _location(rel, layouts)
            crates[crate][rel] = inner, src
    capture = layer_sink is not None and any(guarded(p, rules) for group in crates.values() for p in group)
    jobs = [(name, layouts.get(name, {}), group, capture, rules) for name, group in sorted(crates.items())]
    dispatch = getattr(active_blob_cache(), "map_groups", None)
    results = None
    if dispatch and raw_blobs and len(jobs) > 1:
        groups = [(sum(len(src) for _, src in job[2].values()), job[2], job) for job in jobs]
        if sum(size for size, _, _ in groups) >= 8 << 20:
            results = dispatch(_scan_crate, groups, raw_blobs)
    if results is None:
        results = (_scan_crate(job, raw_blobs) for job in jobs)
    rows, graphs, code = {}, {}, {}
    for summaries, targets, layers in results:
        rows.update(summaries)
        graphs.update(targets)
        code.update(layers)
    funcs, counts, macros, hits = [], {}, {}, []
    for rel in sorted(rows):
        counts[rel], macros[rel], functions, suppressions = rows[rel]
        funcs.extend(functions)
        hits.extend(suppressions)
    if layer_sink is not None:
        from goodfence.langs._rust_layers import _scan_rust_layers

        def replay(path):
            tokens = _code(_layer_text(files[path]))
            return tokens, delim_ends(tokens)

        _scan_rust_layers(files, layer_sink, manifest_index, code if capture else None, replay=replay)
    return funcs, counts, macros, graphs, hits


def _scan_crate(job, raw_blobs):
    """Cargo graphs are crate-local. Keep all cross-crate layer binding in the caller."""
    from goodfence.langs._rust_layers import layer_code

    crate, layout, files, capture, rules = job
    rows, paths, production, layers, leaves = {}, {}, {}, {}, {}
    for rel, (inner, src) in files.items():
        test = _is_test_rs(rel)
        if test and not capture:
            continue
        facts, prod = _rust_blob(rel, src, test, capture, raw_blobs)
        if capture:
            tokens = facts.rust_tokens if facts.rust_layer_tokens is None else facts.rust_layer_tokens
            selected = guarded(rel, rules)
            if selected or ("mod" in src and _has_mod(tokens)):
                layers[rel] = layer_code(tokens, selected)
            del tokens
        if test:
            del facts, prod
            continue
        paths[inner] = rel
        funcs = []
        for fn in facts.functions:
            stmts = tuple(NormStmt(st.key8, st.token_count, st.norm_tokens) for st in fn.statements)
            funcs.append(FuncInfo(rel + fn.id_suffix, rel, "rust", fn.body_tokens, stmts, fn.line))
        pkg = f"rust:{crate or 'root'}"
        hits = [SuppressionHit(rel, pkg, "rust", h.line, h.kind, h.lint) for h in facts.suppressions]
        rows[rel] = facts.token_count, facts.macro_count, funcs, hits
        del facts
        if _has_mod(prod):
            production[inner] = prod
            leaves.pop(inner, None)
        else:
            production[inner] = ()
            leaves[inner] = tuple(_graph_requests(prod))
        del prod
    graphs = {key: _build_single_root_graph(key, root, production, paths, leaves)
              for key, root in _cargo_targets(crate or "root", production, layout)}
    return rows, graphs, layers
