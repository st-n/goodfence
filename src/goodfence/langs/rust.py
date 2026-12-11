"""Rust language frontend: lexer, #[cfg(test)] exclusion, module graph, and #[allow] scan."""

from __future__ import annotations

import posixpath
import re
import tomllib
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from hashlib import blake2s
from pathlib import Path

from goodfence.langs._cfamily_expr import delim_ends
from goodfence.model import FuncInfo, NormStmt, PackageGraph, SuppressionHit

# Repository readers select files by suffix. The registry passes through only Cargo.toml.
RUST_EXTS: frozenset[str] = frozenset({".rs", ".toml"})
_NUM_SUFFIX_RE = re.compile(r"_?(?:f32|f64|u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)$")
_MULTI_OPS: tuple[str, ...] = (
    "..=", "..", "<=", ">=", "==", "!=", "&&", "||", "::", "->", "=>", "<<", ">>", "+=", "-=", "*=", "/=",
)
_DECL_KW = frozenset({"use", "const", "static", "type", "struct", "enum", "trait", "impl", "mod", "fn", "pub", "extern", "#"})
_CTRL_KW = frozenset({"if", "else", "for", "while", "loop", "match", "let"})
_KEPT_KW = frozenset({
    "let", "mut", "if", "else", "match", "for", "in", "while", "loop", "return",
    "break", "continue", "as", "ref", "move", "unsafe", "async", "await", "true", "false",
})


@dataclass(frozen=True, slots=True)
class RustToken:
    kind: str  # "IDENT", "RAW_IDENT", "NUM", "STR", "CHAR", "OP", "COMMENT"
    raw: str
    line: int
    start: int
    end: int


def _scan_quoted(src: str, quote_idx: int, line: int) -> tuple[int, int]:
    n, j = len(src), quote_idx + 1
    while j < n:
        c = src[j]
        if c == "\\":
            if j + 1 < n and src[j + 1] == "\n":
                line += 1
            j = min(n, j + 2)
            continue
        if c == '"':
            return j + 1, line
        if c == "\n":
            line += 1
        j += 1
    return n, line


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
    """Lexes Rust source handling nested comments, raw strings, byte/c strings, and char literals."""
    n, i, line = len(src), 0, 1
    tokens: list[RustToken] = []
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        start, sline = i, line
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            i += 2
            while i < n and src[i] != "\n":
                i += 1
            tokens.append(RustToken("COMMENT", src[start:i], sline, start, i))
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
            tokens.append(RustToken("COMMENT", src[start:i], sline, start, i))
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
                    tokens.append(RustToken("STR", src[start:end], sline, start, end))
                    i = end
                    continue
            if ch == "r" and i + 2 < n and src[i + 1] == "#" and (src[i + 2].isalpha() or src[i + 2] == "_"):
                j = i + 3
                while j < n and (src[j].isalnum() or src[j] == "_"):
                    j += 1
                tokens.append(RustToken("RAW_IDENT", src[start:j], sline, start, j))
                i = j
                continue
            if ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
                end, line = _scan_quoted(src, i + 1, line)
                tokens.append(RustToken("STR", src[start:end], sline, start, end))
                i = end
                continue
            if ch == "b" and i + 1 < n and src[i + 1] == "'":
                end = _scan_char_end(src, i + 1)
                if end != -1:
                    tokens.append(RustToken("CHAR", src[start:end], sline, start, end))
                    i = end
                    continue
        if ch == '"':
            end, line = _scan_quoted(src, i, line)
            tokens.append(RustToken("STR", src[start:end], sline, start, end))
            i = end
            continue
        if ch == "'":
            end = _scan_char_end(src, i)
            if end != -1:
                tokens.append(RustToken("CHAR", src[start:end], sline, start, end))
                i = end
            else:
                tokens.append(RustToken("OP", "'", sline, start, start + 1))
                i += 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            tokens.append(RustToken("IDENT", src[start:j], sline, start, j))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            if ch == "0" and j < n and src[j] in "xXbBoO":
                j += 1
                while j < n and (src[j].isalnum() or src[j] == "_"):
                    j += 1
            else:
                while j < n and (src[j].isdigit() or src[j] == "_"):
                    j += 1
                if j + 1 < n and src[j] == "." and src[j + 1].isdigit():
                    j += 1
                    while j < n and (src[j].isdigit() or src[j] == "_"):
                        j += 1
                if j < n and src[j] in "eE":
                    k = j + 1 + (1 if j + 1 < n and src[j + 1] in "+-" else 0)
                    if k < n and src[k].isdigit():
                        j = k + 1
                        while j < n and (src[j].isdigit() or src[j] == "_"):
                            j += 1
                if j < n and (src[j].isalpha() or src[j] == "_"):
                    k = j + (1 if src[j] == "_" else 0)
                    while k < n and (src[k].isalnum() or src[k] == "_"):
                        k += 1
                    if _NUM_SUFFIX_RE.fullmatch(src[j:k]):
                        j = k
            tokens.append(RustToken("NUM", src[start:j], sline, start, j))
            i = j
            continue
        matched = next((op for op in _MULTI_OPS if src.startswith(op, i)), None)
        end = i + len(matched) if matched else i + 1
        tokens.append(RustToken("OP", src[start:end], sline, start, end))
        i = end
    return tokens


def _ident(tok: RustToken) -> str:
    return tok.raw[2:] if tok.kind == "RAW_IDENT" else tok.raw


def _match_delim(toks: list[RustToken], open_idx: int) -> int:
    open_ch = toks[open_idx].raw
    close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
    depth = 0
    for idx in range(open_idx, len(toks)):
        depth += (toks[idx].raw == open_ch) - (toks[idx].raw == close_ch)
        if depth == 0:
            return idx
    return len(toks) - 1


def _is_cfg_test(inner: list[RustToken]) -> bool:
    raws = [t.raw for t in inner]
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


def _cfg_test_spans(toks: list[RustToken], src_len: int) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    n, i, p_depth = len(toks), 0, 0
    while i < n:
        r = toks[i].raw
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
                        end_off = toks[cc].end
                        k = cc + 1
                        break
                    bd += 1
                elif tr == "}":
                    if pd == 0 and bd == 0:
                        end_off = toks[k].start
                        break
                    bd = max(0, bd - 1)
                elif tr == ";" and pd == 0 and bd == 0:
                    end_off = toks[k].end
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
        return crate, "/".join(parts[idx + 1 :])
    return parts[0] if len(parts) > 1 else "root", rel


def _split_stmts(body: list[RustToken]) -> list[list[RustToken]]:
    segs: list[list[RustToken]] = []
    cur: list[RustToken] = []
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


def _norm_rust_stmt(seg: list[RustToken]) -> NormStmt:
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
    return NormStmt(key=key, token_count=len(seg), norm_tokens=tuple(norm))


def _extract_rust_fns(rel: str, toks: list[RustToken]) -> list[FuncInfo]:
    out: list[FuncInfo] = []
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
                    base = f"{rel}::{'::'.join(scope)}::{fn_name}" if scope else f"{rel}::{fn_name}"
                    seen[base] += 1
                    fid = f"{base}#{seen[base]}" if seen[base] > 1 else base
                    stmts = tuple(_norm_rust_stmt(seg) for seg in _split_stmts(body))
                    out.append(FuncInfo(fid, rel, "rust", len(body), stmts, toks[i].line))
                    i = cc + 1
                    continue
                i = j + 1
                continue
            i += 1

    return out


def _lint_attributes(inner: list[RustToken]) -> Iterator[tuple[str, list[RustToken]]]:
    if len(inner) < 3 or inner[1].raw != "(":
        return
    if inner[0].raw != "cfg_attr":
        if inner[0].raw in ("allow", "expect"):
            yield inner[0].raw, inner[2 : _match_delim(inner, 1)]
        return

    ends = delim_ends(inner)
    end = ends[1]
    i = 2
    while i < end:
        if inner[i].raw == "," and i + 2 < end and inner[i + 1].raw in ("allow", "expect"):
            arg_end = ends[i + 2]
            if inner[i + 2].raw == "(" and i + 2 < arg_end < end:
                yield inner[i + 1].raw, inner[i + 3 : arg_end]
                i = arg_end
        i = max(i, ends[i]) + 1


def _extract_allows(rel: str, pkg: str, toks: list[RustToken]) -> list[SuppressionHit]:
    hits: list[SuppressionHit] = []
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
                            hits.append(SuppressionHit(rel, pkg, "rust", lint[0].line, kind, "".join(t.raw for t in lint)))
                        start = end + 1
                i = cb + 1
                continue
        i += 1
    return hits


def _expand_use(toks: list[RustToken], lo: int, hi: int, pfx: list[str]) -> list[list[str]]:
    out: list[list[str]] = []
    path = list(pfx)
    lengths = [len(path)]
    alias = has_segment = False
    for i in range(lo, hi + 1):
        raw = toks[i].raw if i < hi else ","
        if raw == "{":
            lengths.append(len(path))
            alias = has_segment = False
        elif raw in (",", "}"):
            if has_segment:
                end = len(path) - int(len(path) > lengths[-1] and path[-1] == "self")
                full = path[:end]
                if full:
                    out.append(full)
            if raw == "}" and len(lengths) > 1:
                lengths.pop()
            del path[lengths[-1]:]
            alias = has_segment = False
        else:
            has_segment = True
            if raw == "as":
                alias = True
            elif not alias and toks[i].kind in ("IDENT", "RAW_IDENT"):
                path.append(_ident(toks[i]))
    return out


def _parse_path_attr(inner: list[RustToken]) -> str | None:
    """Extracts string path from `#[path = "..."]` inner tokens."""
    if len(inner) >= 3 and inner[0].raw == "path" and inner[1].raw == "=" and inner[2].kind == "STR":
        raw = inner[2].raw
        if raw.startswith('"') and raw.endswith('"'):
            return raw[1:-1]
        if raw.startswith("r"):
            prefix, quote, body = raw.partition('"')
            closing = quote + prefix[1:]
            if quote and body.endswith(closing):
                return body[:-len(closing)]
    return None


def _cargo_layouts(files: dict[str, str]) -> dict[str, dict[str, str]]:
    """Map manifest directories to their explicit target paths."""
    layouts: dict[str, dict[str, str]] = {}
    for rel, src in files.items():
        if posixpath.basename(rel) != "Cargo.toml":
            continue
        targets: dict[str, str] = {}
        layouts[posixpath.dirname(rel)] = targets
        try:
            manifest = tomllib.loads(src)
        except (tomllib.TOMLDecodeError, RecursionError):
            continue
        lib = manifest.get("lib")
        if isinstance(lib, dict) and isinstance(path := lib.get("path"), str) and path:
            targets["lib"] = posixpath.normpath(path)
        bins = manifest.get("bin")
        if isinstance(bins, list):
            for bin_target in bins:
                if not isinstance(bin_target, dict) or not isinstance(path := bin_target.get("path"), str) or not path:
                    continue
                name = bin_target.get("name")
                tag = name if isinstance(name, str) and name else Path(path).stem
                targets[f"bin/{tag}"] = posixpath.normpath(path)
    return layouts


def _cargo_roots(file_toks: dict[str, list[RustToken]], targets: dict[str, str]) -> list[tuple[str, str]]:
    """Discovers every independent Cargo target root (`lib.rs`, `main.rs`, `bin/*.rs`, `bin/*/main.rs`)."""
    prefix = "src/" if targets else ""
    explicit_paths = set(targets.values())
    inferred = [("lib", prefix + "lib.rs"), ("main", prefix + "main.rs")]
    for path in sorted(file_toks):
        if not path.startswith(prefix):
            continue
        rel = path.removeprefix(prefix)
        parts = rel.split("/")
        if len(parts) == 2 and parts[0] == "bin" and parts[1].endswith(".rs"):
            inferred.append((f"bin/{parts[1][:-3]}", path))
        elif len(parts) == 3 and parts[0] == "bin" and parts[2] == "main.rs":
            inferred.append((f"bin/{parts[1]}", path))
    roots = [(tag, path) for tag, path in targets.items() if path in file_toks]
    roots.extend(
        (tag, path) for tag, path in inferred
        if path in file_toks and tag not in targets and path not in explicit_paths
    )
    return roots


def _walk_root_modules(
    root: str, file_toks: dict[str, list[RustToken]],
) -> tuple[dict[tuple[str, ...], tuple[str, list[RustToken]]], int]:
    """Associate each module of this target with its physical source and its own tokens."""
    modules: dict[tuple[str, ...], tuple[str, list[RustToken]]] = {}
    unresolved = 0

    indexes: dict[str, list[int]] = {}
    stack = [((), root, 0, len(file_toks[root]), 0, frozenset({root}))]
    while stack:
        mid, frel, i, n, inline_depth, ancestors = stack.pop()
        if mid in modules:
            continue
        toks = file_toks[frel]
        if frel not in indexes:
            indexes[frel] = delim_ends(toks)
        ends = indexes[frel]
        own: list[RustToken] = []
        children = []
        pending_path: str | None = None
        while i < n:
            if toks[i].raw == "#" and i + 1 < n and toks[i + 1].raw == "[":
                cb = min(ends[i + 1], n - 1) if ends[i + 1] >= 0 else n - 1
                parsed_p = _parse_path_attr(toks[i + 2 : cb])
                if parsed_p is not None:
                    pending_path = parsed_p
                own.extend(toks[i : cb + 1])
                i = cb + 1
                continue
            j = i
            if toks[j].raw == "pub":
                j += 1
                if j < n and toks[j].raw == "(":
                    j = ends[j] + 1 if ends[j] >= 0 else n
            if j + 2 < n and toks[j].raw == "mod" and toks[j + 1].kind in ("IDENT", "RAW_IDENT") and toks[j + 2].raw in (";", "{"):
                mname = _ident(toks[j + 1])
                cid = mid + (mname,)
                explicit_path = pending_path
                pending_path = None
                if toks[j + 2].raw == "{":
                    cc = min(ends[j + 2], n) if ends[j + 2] >= 0 else n
                    children.append((cid, frel, j + 3, cc, inline_depth + 1, ancestors))
                    i = cc + 1
                    continue
                if explicit_path is not None:
                    rel_base = posixpath.dirname(frel)
                    cands = [
                        posixpath.normpath(posixpath.join(rel_base, explicit_path)) if rel_base else posixpath.normpath(explicit_path),
                        posixpath.normpath(explicit_path),
                    ]
                else:
                    fdir, fstem = posixpath.dirname(frel), Path(frel).stem
                    bdir = fdir if frel == root or fstem in ("lib", "main", "mod") else posixpath.join(fdir, fstem)
                    bdir = posixpath.join(bdir, *mid[len(mid) - inline_depth:])
                    cands = [posixpath.normpath(posixpath.join(bdir, r)) for r in (f"{mname}.rs", f"{mname}/mod.rs")]
                tgt = next((c for c in cands if c in file_toks), None)
                if tgt is not None and tgt not in ancestors:
                    children.append((cid, tgt, 0, len(file_toks[tgt]), 0, ancestors | {tgt}))
                else:
                    unresolved += 1
                i = j + 3
                continue
            if toks[i].raw not in (";",):
                pending_path = None
            own.append(toks[i])
            i += 1
        modules[mid] = frel, own
        stack.extend(reversed(children))
    return modules, unresolved


def _module_label(mid: tuple[str, ...]) -> str:
    return "::".join(mid) or "crate"


def _build_single_root_graph(
    pkg_key: str, root: str, file_toks: dict[str, list[RustToken]], paths: dict[str, str],
) -> PackageGraph:
    modules, unresolved = _walk_root_modules(root, file_toks)
    known = set(modules)

    def resolve(cur: tuple[str, ...], segs: list[str]) -> tuple[tuple[str, ...] | None, bool]:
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

    def link(m: tuple[str, ...], dst: tuple[str, ...], tok: RustToken) -> None:
        edges[m].add(dst)
        inner = modules[m][0]
        edge, at = (_module_label(m), _module_label(dst)), (paths[inner], tok.line)
        sites[edge] = min(at, sites.get(edge, at))

    for m, (_, toks) in modules.items():
        i, n = 0, len(toks)
        while i < n:
            if toks[i].raw == "use":
                k, bd = i + 1, 0
                while k < n and not (toks[k].raw == ";" and bd == 0):
                    bd += (toks[k].raw == "{") - (toks[k].raw == "}" and bd > 0)
                    k += 1
                for full in _expand_use(toks, i + 1, k, []):
                    dst, miss = resolve(m, full)
                    if dst is not None and dst != m:
                        link(m, dst, toks[i])
                    elif miss:
                        unresolved += 1
                i = k + 1
                continue
            if toks[i].kind in ("IDENT", "RAW_IDENT") and i + 2 < n and toks[i + 1].raw == "::":
                segs = [_ident(toks[i])]
                k = i + 1
                while k + 1 < n and toks[k].raw == "::" and toks[k + 1].kind in ("IDENT", "RAW_IDENT"):
                    segs.append(_ident(toks[k + 1]))
                    k += 2
                dst, _ = resolve(m, segs)
                if dst is not None and dst != m:
                    link(m, dst, toks[i])
                i = k
                continue
            i += 1

    nodes = tuple(sorted(_module_label(m) for m in known))
    edge_map = {_module_label(m): tuple(sorted(_module_label(d) for d in dsts)) for m, dsts in edges.items()}
    return PackageGraph(
        package=pkg_key, lang="rust", nodes=nodes, edges=edge_map, unresolved_edges=unresolved, edge_sites=sites,
    )


def _cargo_targets(
    crate: str, file_toks: dict[str, list[RustToken]], targets: dict[str, str],
) -> Iterator[tuple[str, str]]:
    """Walks every Cargo root independently (`lib.rs`, `main.rs`, `src/bin/**`) so `lib.rs` never shadows binary cycles."""
    roots = _cargo_roots(file_toks, targets)
    multi = len(roots) > 1
    for rtag, rfile in roots:
        if not multi or rtag == "lib":
            pkg_key = f"rust:{crate}"
        else:
            pkg_key = f"rust:{crate}::{rtag}"
        yield pkg_key, rfile


def _production_sources(
    files: dict[str, str], layouts: dict[str, dict[str, str]],
) -> Iterator[tuple[str, str, str, list[RustToken]]]:
    for rel, src in sorted(files.items()):
        if not rel.lower().endswith(".rs") or _is_test_rs(rel):
            continue
        code = [t for t in lex_rust(src) if t.kind != "COMMENT"]
        spans = _cfg_test_spans(code, len(src))
        prod = [t for t in code if not any(s0 <= t.start < e0 for s0, e0 in spans)]
        directory = posixpath.dirname(rel)
        while layouts and directory and directory not in layouts:
            directory = posixpath.dirname(directory)
        if layouts.get(directory):
            crate = directory
            inner_rel = rel.removeprefix(directory + "/")
        else:
            crate, inner_rel = _crate_of(rel)
        yield rel, crate, inner_rel, prod


def _rust_module_info(files: dict[str, str]) -> dict[str, list[tuple[str, str]]]:
    """Map each production source to all graph nodes it owns across Cargo targets."""
    crate_files: dict[str, dict[str, list[RustToken]]] = defaultdict(dict)
    paths = {}
    result: dict[str, list[tuple[str, str]]] = {}
    layouts = _cargo_layouts(files)
    for rel, crate, inner_rel, prod in _production_sources(files, layouts):
        paths[crate, inner_rel] = rel
        result[rel] = []
        crate_files[crate][inner_rel] = prod
    for crate, cfiles in crate_files.items():
        for pkg_key, root in _cargo_targets(crate or "root", cfiles, layouts.get(crate, {})):
            modules, _ = _walk_root_modules(root, cfiles)
            for mid, (inner_rel, _) in modules.items():
                result[paths[crate, inner_rel]].append((pkg_key, _module_label(mid)))
    return result


def scan_rust(
    files: dict[str, str],
) -> tuple[list[FuncInfo], dict[str, int], dict[str, int], dict[str, PackageGraph], list[SuppressionHit]]:
    """Scans Rust files for normalized functions, module graphs, and #[allow] suppressions."""
    funcs: list[FuncInfo] = []
    tok_counts: dict[str, int] = {}
    macro_counts: dict[str, int] = {}
    suppressions: list[SuppressionHit] = []
    crate_files: dict[str, dict[str, list[RustToken]]] = defaultdict(dict)
    crate_paths: dict[str, dict[str, str]] = defaultdict(dict)

    layouts = _cargo_layouts(files)
    for rel, crate, inner_rel, prod in _production_sources(files, layouts):
        crate_paths[crate][inner_rel] = rel
        tok_counts[rel] = len(prod)
        macro_counts[rel] = sum(1 for a, b in zip(prod, prod[1:]) if a.raw in ("include", "macro_rules") and b.raw == "!")
        funcs.extend(_extract_rust_fns(rel, prod))
        pkg = f"rust:{crate or 'root'}"
        suppressions.extend(_extract_allows(rel, pkg, prod))
        crate_files[crate][inner_rel] = prod

    graphs: dict[str, PackageGraph] = {}
    for crate, cfiles in sorted(crate_files.items()):
        for pkg_key, root in _cargo_targets(crate or "root", cfiles, layouts.get(crate, {})):
            graphs[pkg_key] = _build_single_root_graph(pkg_key, root, cfiles, crate_paths[crate])
    return funcs, tok_counts, macro_counts, graphs, suppressions
