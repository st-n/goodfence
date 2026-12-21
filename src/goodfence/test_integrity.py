"""Test-integrity & assertion-gutting ratchet across 6 test-lexed language families."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

from goodfence.agent.safeio import UnsafePathError, safe_read_repo_file
from goodfence.config import GoodfenceConfig
from goodfence.langs._cfamily import match_delim
from goodfence.langs._rust_syntax import _ident as _rust_ident
from goodfence.langs.cpp import CPP_EXTS, analyze_cpp_tests
from goodfence.langs.csharp import CSHARP_EXTS, analyze_csharp_tests
from goodfence.langs.jsts import JSTS_EXTS, jsts_direct_str_literals
from goodfence.langs.mobile import MOBILE_EXTS, analyze_mobile_tests
from goodfence.langs.python import PYTHON_EXTS, _is_test_py
from goodfence.model import Finding
from goodfence.ratchet import _LEXED_EXTS, _decode_skip_hits, _match_rust_delim, _split_top_level_commas
from goodfence.script_ratchet import (
    canon_ident,
    delim_closes,
    parse_jsts_callee,
    ti_check_assert_args,
    ti_const_literal,
    ti_eval_const_bool,
    ti_is_brace_empty,
    ti_is_strict_bool_true,
    ti_is_tautology_cond,
    ti_same_pure,
    ti_step_depth,
    ti_strip_ts_wrappers,
    ti_truncate_brace_return,
    ti_walk_brace_body,
    ti_walk_expr_body,
)

RULE_GUTTED = "goodfence-test-gutted"
RULE_SURFACE_DROPPED = "goodfence-test-surface-dropped"
RULE_ORACLE_TOUCHED = "goodfence-test-oracle-touched"
RULE_UNEXECUTED = "goodfence-test-unexecuted"
MAX_JUNIT_BYTES = 16 * 1024 * 1024
MAX_XML_DEPTH = 256

_TOP_TEST_DIRS = frozenset({"tests", "test", "spec", "specs", "__tests__"})
_JSTS_TEST_DIRS = _TOP_TEST_DIRS | frozenset({"e2e"})
_PKG_MARKERS = ("src", "tests", "test", "spec", "__tests__")
_RUST_TEST_ATTRS = frozenset({"test", "rstest", "wasm_bindgen_test", "test_case"})
_RUST_ASSERTS = frozenset({
    "assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq",
    "debug_assert_ne", "assert_matches", "panic", "unreachable",
})
_PY_SKIP_DECS = frozenset({"skip", "skipif", "skipIf", "skipUnless", "xfail", "expectedFailure"})
_PY_STUB_DECS = frozenset({"abstractmethod", "overload"})
_PY_BLOCK_HDRS = frozenset({
    "if", "elif", "else", "for", "while", "try", "except", "finally", "with", "def", "async", "class", "match", "case",
})
_JS_EQ_MATCHERS = frozenset({"toBe", "toEqual", "toStrictEqual", "eql", "equal"})
_JS_ASSERT_EQ = frozenset({"equal", "strictEqual", "deepEqual", "deepStrictEqual"})
_JUNIT_NONEXEC_STATUS = frozenset({"notrun", "skipped", "disabled", "suppressed", "ignored"})
_JUNIT_NONEXEC_RESULT = frozenset({"suppressed", "skipped", "notrun", "ignored"})
_GUTTED_DETAILS = {
    "empty": "test body is empty or no-op",
    "tautology": "test contains a literal tautology assertion",
    "dead-guard": "test contains a constant-false dead-branch guard",
}


@dataclass(frozen=True)
class GuttedHit:
    fn_name: str
    kind: str  # "empty" | "tautology" | "dead-guard"
    line: int
    snippet: str
    skipped: bool = False


@dataclass(frozen=True)
class TestIntegrityFacts:
    active_tests: int = 0
    assert_calls: int = 0
    gutted: tuple[GuttedHit, ...] = ()
    active_names: tuple[tuple[str, int], ...] = ()


class _Acc:
    __slots__ = ("active", "asserts", "gutted", "names")

    def __init__(self) -> None:
        self.active = self.asserts = 0
        self.gutted: list[GuttedHit] = []
        self.names: list[tuple[str, int]] = []

    def record(self, fn_name: str, line: int, asserts: int, hits: list[GuttedHit], *, skipped: bool = False) -> None:
        if skipped:
            self.gutted.extend(GuttedHit(h.fn_name, h.kind, h.line, h.snippet, True) for h in hits)
            return
        self.gutted.extend(hits)
        self.names.append((fn_name, line))
        if not hits:
            self.active += 1
            self.asserts += asserts

    def finish(self) -> TestIntegrityFacts:
        return TestIntegrityFacts(self.active, self.asserts, tuple(self.gutted), tuple(self.names))


def lang_for_ext(ext: str) -> str | None:
    if ext in PYTHON_EXTS:
        return "python"
    if ext == ".rs":
        return "rust"
    if ext in JSTS_EXTS:
        return "jsts"
    if ext in CSHARP_EXTS:
        return "csharp"
    if ext in CPP_EXTS:
        return "cpp"
    return "swift" if ext == ".swift" else ("kotlin" if ext in MOBILE_EXTS else None)


def test_package_of(rel: str, lang: str) -> str:
    """Deterministic per-package key for `[tests.<pkg>]` floors (parity-identical with Rust)."""
    parts = rel.replace("\\", "/").split("/")
    if len(parts) <= 1 or parts[0] == "src":
        pkg = "root"
    elif parts[0] in _TOP_TEST_DIRS:
        pkg = parts[0]
    else:
        pkg = parts[0]
        for marker in _PKG_MARKERS:
            if marker in parts[:-1] and (idx := parts.index(marker)) > 0:
                pkg = "/".join(parts[:idx])
                break
    return f"{lang}:{pkg}"


def _is_test_jsts(rel: str) -> bool:
    parts = rel.replace("\\", "/").split("/")
    if any(p.lower() in _JSTS_TEST_DIRS for p in parts[:-1]):
        return True
    stem = Path(parts[-1]).stem.lower()
    return (
        stem in ("test", "spec")
        or stem.startswith(("test_", "test.", "spec_", "spec."))
        or stem.endswith((".test", ".spec", "_test", "_spec", "-test", "-spec"))
        or ".test." in stem or ".spec." in stem
    )


def _check_assert_args(
    fn_name: str, line: int, label: str, name: str, args: Sequence[Sequence[Any]], lang: str,
    truthy: frozenset[str], falsy: frozenset[str], eq: frozenset[str], hits: list[GuttedHit],
) -> None:
    raw: list[tuple[str, str, int, str]] = []
    ti_check_assert_args(fn_name, line, label, name, args, lang, truthy, falsy, eq, raw)
    hits.extend(GuttedHit(*r) for r in raw)


def _records_to_facts(records) -> TestIntegrityFacts:
    acc = _Acc()
    for fn_name, fn_line, a_cnt, raw_hits, skipped in records:
        acc.record(fn_name, fn_line, a_cnt, [GuttedHit(*h) for h in raw_hits], skipped=skipped)
    return acc.finish()


# ---------------------------------------------------------------------------
# Python analyzer
# ---------------------------------------------------------------------------

def _py_dec_info(toks: Sequence[Any], start: int, end: int, closes: Mapping[int, int]) -> tuple[str, bool]:
    last_id, args_lo, args_hi, j = "", -1, -1, start
    while j < end:
        if toks[j].kind == "IDENT":
            last_id = canon_ident(toks[j].raw, "python")
        elif toks[j].raw == "(":
            cp = closes.get(j, j)
            args_lo, args_hi, j = j + 1, cp, cp
        j += 1
    if last_id not in _PY_SKIP_DECS:
        return last_id, False
    if args_hi > args_lo and (args := _split_top_level_commas(toks[args_lo:args_hi])):
        cond = ti_eval_const_bool(args[0], "python")
        if (last_id in ("skipif", "skipIf") and cond is False) or (last_id == "skipUnless" and cond is True):
            return last_id, False
    return last_id, True


def _analyze_python(rel: str, toks: Sequence[Any], line_starts: set[int] | None) -> TestIntegrityFacts:
    if rel.lower().endswith(".pyi") or not _is_test_py(rel):
        return TestIntegrityFacts()
    n, closes, acc = len(toks), delim_closes(toks), _Acc()
    starts = line_starts if line_starts is not None else {i for i in range(n) if i == 0 or toks[i].line > toks[i - 1].end}
    class_stack: list[tuple[int, str, bool]] = []
    pending_decs: list[tuple[int, str, bool]] = []
    i = 0
    while i < n:
        tok, is_start = toks[i], i in starts
        if is_start:
            while class_stack and tok.start <= class_stack[-1][0]:
                class_stack.pop()
            if tok.raw != "@" and not (tok.kind == "IDENT" and tok.raw in ("def", "async", "class")):
                pending_decs.clear()
        if is_start and tok.raw == "@":
            dec_col, j = tok.start, i + 1
            while j < n and (j not in starts or j == i + 1):
                j = (closes.get(j, j) if toks[j].raw == "(" else j) + 1
            pending_decs.append((dec_col, *_py_dec_info(toks, i + 1, j, closes)))
            i = j
            continue
        if is_start and tok.kind == "IDENT" and tok.raw == "class" and i + 1 < n:
            cls_skip = any(sk for _, _, sk in class_stack) or any(sk for col, _, sk in pending_decs if col == tok.start)
            cls_name = canon_ident(toks[i + 1].raw, "python") if toks[i + 1].kind == "IDENT" else ""
            class_stack.append((tok.start, cls_name, cls_skip))
            pending_decs.clear()
            i += 1
            continue
        if not (is_start and tok.kind == "IDENT" and (tok.raw == "def" or (tok.raw == "async" and i + 1 < n and toks[i + 1].raw == "def"))):
            i += 1
            continue
        def_col, def_idx = tok.start, i + int(tok.raw == "async")
        if def_idx + 1 >= n or toks[def_idx + 1].kind != "IDENT":
            pending_decs.clear()
            i += 1
            continue
        fn_name, fn_line = canon_ident(toks[def_idx + 1].raw, "python"), toks[def_idx].line
        decs = [(nm, sk) for col, nm, sk in pending_decs if col == def_col]
        pending_decs.clear()
        k, depth, colon = def_idx + 2, 0, -1
        while k < n:
            depth = ti_step_depth(toks[k].raw, depth)
            if toks[k].raw == ":" and depth == 0:
                colon = k
                break
            k += 1
        if colon < 0:
            i += 1
            continue
        body_lo = body_hi = colon + 1
        if body_lo < n and body_lo not in starts:
            while body_hi < n and body_hi not in starts:
                body_hi += 1
        else:
            while body_hi < n and not (body_hi in starts and toks[body_hi].start <= def_col):
                body_hi += 1
        in_skipped_class = any(sk for col, _, sk in class_stack if def_col > col)
        if fn_name.startswith("test") and not any(nm in _PY_STUB_DECS for nm, _ in decs):
            a_cnt, hits = _inspect_python_body(fn_name, fn_line, toks[body_lo:body_hi], starts, body_lo, closes)
            qual_name = ".".join([*(nm for col, nm, _ in class_stack if def_col > col and nm), fn_name])
            acc.record(qual_name, fn_line, a_cnt, hits, skipped=in_skipped_class or any(sk for _, sk in decs))
        i = def_idx + 1
    return acc.finish()


def _py_skip_nested(body: Sequence[Any], k: int, starts: set[int], base_offset: int) -> int:
    col, j, m = body[k].start, k + 1, len(body)
    while j < m and not ((base_offset + j) in starts and body[j].start <= col):
        j += 1
    return j


def _py_truncate_return(body: Sequence[Any], starts: set[int], base_offset: int) -> Sequence[Any]:
    m = len(body)
    if m == 0:
        return body
    inline = base_offset not in starts
    base_col = None if inline else body[0].start
    line_outer, depth, k = inline, 0, 0
    while k < m:
        gidx, t = base_offset + k, body[k]
        if depth == 0 and gidx in starts:
            if t.kind == "IDENT" and (t.raw in ("def", "class") or (t.raw == "async" and k + 1 < m and body[k + 1].raw == "def")):
                k = _py_skip_nested(body, k, starts, base_offset)
                continue
            line_outer = (t.start == base_col) and not (t.kind == "IDENT" and t.raw in _PY_BLOCK_HDRS)
        at_stmt = depth == 0 and (
            (gidx in starts and line_outer)
            or (k == 0 and inline and not (t.kind == "IDENT" and t.raw in _PY_BLOCK_HDRS))
            or (k > 0 and body[k - 1].raw == ";" and line_outer)
        )
        if at_stmt and t.kind == "IDENT" and t.raw == "return":
            j, rdepth = k + 1, 0
            while j < m:
                if rdepth == 0 and ((base_offset + j) in starts or body[j].raw == ";"):
                    return body[: j + int(body[j].raw == ";")]
                rdepth = ti_step_depth(body[j].raw, rdepth)
                j += 1
            return body[:m]
        depth = ti_step_depth(t.raw, depth)
        k += 1
    return body


def _py_strip_kwargs(args: Sequence[Sequence[Any]]) -> list[Sequence[Any]]:
    out: list[Sequence[Any]] = []
    for arg in args:
        if len(arg) >= 2 and arg[0].kind == "IDENT" and arg[1].raw == "=":
            if canon_ident(arg[0].raw, "python") != "msg":
                out.append(arg[2:])
        else:
            out.append(arg)
    return out


def _inspect_python_body(
    fn_name: str, fn_line: int, body: Sequence[Any], starts: set[int], base_offset: int, closes: dict[int, int],
) -> tuple[int, list[GuttedHit]]:
    body = _py_truncate_return(body, starts, base_offset)
    m, idx, meaningful = len(body), 0, False
    while idx < m:
        r = body[idx].raw
        if r in (";", "pass", "..."):
            idx += 1
        elif idx + 2 < m and r == "." and body[idx + 1].raw == "." and body[idx + 2].raw == ".":
            idx += 3
        elif body[idx].kind == "STR":
            nxt = idx + 1
            while nxt < m and body[nxt].kind == "STR":
                nxt += 1
            if nxt >= m or (base_offset + nxt) in starts or body[nxt].raw == ";":
                idx = nxt
            else:
                meaningful = True
                break
        elif body[idx].kind == "IDENT" and r == "return":
            nxt = idx + 1
            if nxt < m and body[nxt].raw == "None":
                nxt += 1
            elif nxt + 1 < m and body[nxt].raw == "(" and body[nxt + 1].raw == ")":
                nxt += 2
            if nxt >= m or (base_offset + nxt) in starts or body[nxt].raw == ";":
                idx = nxt
            else:
                meaningful = True
                break
        else:
            meaningful = True
            break
    if not meaningful:
        return 0, [GuttedHit(fn_name, "empty", fn_line, "empty body")]

    assert_calls, hits, k = 0, [], 0
    while k < m:
        t, gidx = body[k], base_offset + k
        if gidx in starts and t.kind == "IDENT" and (t.raw in ("def", "class") or (t.raw == "async" and k + 1 < m and body[k + 1].raw == "def")):
            k = _py_skip_nested(body, k, starts, base_offset)
            continue
        if t.kind == "IDENT" and t.raw == "assert":
            assert_calls += 1
            stmt_end, depth, comma = k + 1, 0, -1
            while stmt_end < m and not (depth == 0 and ((base_offset + stmt_end) in starts or body[stmt_end].raw == ";")):
                if body[stmt_end].raw == "," and depth == 0 and comma < 0:
                    comma = stmt_end
                depth = ti_step_depth(body[stmt_end].raw, depth)
                stmt_end += 1
            if ti_is_tautology_cond(body[k + 1 : (comma if comma >= 0 else stmt_end)], "python"):
                hits.append(GuttedHit(fn_name, "tautology", t.line, "assert ..."))
            k = stmt_end
            continue
        if t.kind == "IDENT" and t.raw in ("if", "elif") and (gidx in starts or (k > 0 and body[k - 1].raw == ";")):
            c_end, depth = k + 1, 0
            while c_end < m and not (depth == 0 and body[c_end].raw == ":"):
                depth = ti_step_depth(body[c_end].raw, depth)
                c_end += 1
            if c_end < m and body[c_end].raw == ":":
                if ti_eval_const_bool(body[k + 1 : c_end], "python") is False:
                    hits.append(GuttedHit(fn_name, "dead-guard", t.line, f"{t.raw} ..."))
                k = c_end + 1
                continue
        if t.kind == "IDENT" and k + 1 < m and body[k + 1].raw == "(":
            name = canon_ident(t.raw, "python")
            is_dotted = k > 0 and body[k - 1].raw == "."
            prev_obj = canon_ident(body[k - 2].raw, "python") if is_dotted and k >= 2 and body[k - 2].kind == "IDENT" else ""
            if name.lower().startswith("assert") or (is_dotted and name in ("raises", "warns", "fail") and prev_obj in ("pytest", "unittest", "self")):
                assert_calls += 1
                cp = min(m - 1, closes.get(gidx + 1, gidx + 1) - base_offset)
                if cp > k + 1:
                    _check_assert_args(
                        fn_name, t.line, name, name, _py_strip_kwargs(_split_top_level_commas(body[k + 2 : cp])), "python",
                        frozenset({"assertTrue", "assert_true"}), frozenset({"assertFalse", "assert_false"}),
                        frozenset({"assertEqual", "assertEquals", "assertIs", "assert_equal"}), hits,
                    )
        k += 1
    return assert_calls, hits


# ---------------------------------------------------------------------------
# Rust analyzer
# ---------------------------------------------------------------------------

def _is_cfg_any_attr(inner: Sequence[Any]) -> bool:
    return (
        len(inner) == 6 and _rust_ident(inner[0]) == "cfg" and inner[1].raw == "("
        and _rust_ident(inner[2]) == "any" and [t.raw for t in inner[3:6]] == ["(", ")", ")"]
    )


def _rust_attr_info(inner: Sequence[Any]) -> tuple[bool, bool, bool, bool]:
    is_test = is_ignore = is_panic = is_dead_cfg = False
    pending = [list(inner)]
    while pending:
        cur = pending.pop()
        if not cur or cur[0].kind not in ("IDENT", "RAW_IDENT"):
            continue
        if _is_cfg_any_attr(cur):
            is_dead_cfg = True
            continue
        j, last = 0, _rust_ident(cur[0])
        while j + 2 < len(cur) and cur[j + 1].raw == "::" and cur[j + 2].kind in ("IDENT", "RAW_IDENT"):
            j, last = j + 2, _rust_ident(cur[j + 2])
        if last in _RUST_TEST_ATTRS:
            is_test = True
        elif last == "ignore":
            is_ignore = True
        elif last == "should_panic":
            is_panic = True
        elif last == "cfg_attr" and j + 2 < len(cur) and cur[j + 1].raw == "(":
            pending.extend(reversed(_split_top_level_commas(cur[j + 2 : _match_rust_delim(cur, j + 1)])[1:]))
    return is_test, is_ignore, is_panic, is_dead_cfg


def _analyze_rust(toks: Sequence[Any]) -> TestIntegrityFacts:
    n, acc, i = len(toks), _Acc(), 0
    pending_test = pending_ignore = pending_panic = pending_dead_cfg = False
    while i < n:
        if toks[i].raw == "#" and i + 1 < n and toks[i + 1].raw == "[":
            cb = _match_rust_delim(toks, i + 1)
            t, ig, sp, dc = _rust_attr_info(toks[i + 2 : cb])
            pending_test, pending_ignore, pending_panic, pending_dead_cfg = (
                pending_test or t, pending_ignore or ig, pending_panic or sp, pending_dead_cfg or dc,
            )
            i = cb + 1
            continue
        if pending_test and toks[i].kind in ("IDENT", "RAW_IDENT") and _rust_ident(toks[i]) in ("pub", "async", "unsafe", "const", "extern"):
            i = (_match_rust_delim(toks, i + 1) + 1) if (toks[i].raw == "pub" and i + 1 < n and toks[i + 1].raw == "(") else i + 1
            continue
        if pending_test and toks[i].kind in ("IDENT", "RAW_IDENT") and _rust_ident(toks[i]) == "fn" and i + 1 < n:
            fn_name, fn_line, j = _rust_ident(toks[i + 1]), toks[i].line, i + 2
            while j < n and toks[j].raw not in ("{", ";"):
                j = (_match_rust_delim(toks, j) + 1) if toks[j].raw in ("(", "[") else j + 1
            if j < n and toks[j].raw == "{":
                cb = _match_rust_delim(toks, j)
                if pending_dead_cfg:
                    acc.record(fn_name, fn_line, 0, [GuttedHit(fn_name, "dead-guard", fn_line, "#[cfg(any())]")], skipped=pending_ignore)
                else:
                    a_cnt, hits = _inspect_rust_body(fn_name, fn_line, toks[j + 1 : cb], should_panic=pending_panic)
                    acc.record(fn_name, fn_line, a_cnt, hits, skipped=pending_ignore)
                pending_test = pending_ignore = pending_panic = pending_dead_cfg = False
                i = cb + 1
                continue
        if toks[i].raw != "#":
            pending_test = pending_ignore = pending_panic = pending_dead_cfg = False
        i += 1
    return acc.finish()


def _inspect_rust_body(fn_name: str, fn_line: int, body: Sequence[Any], *, should_panic: bool) -> tuple[int, list[GuttedHit]]:
    eff = ti_truncate_brace_return(body, delim_closes(body), "rust")
    if ti_is_brace_empty(eff, "rust"):
        return 0, [GuttedHit(fn_name, "empty", fn_line, "{}")]
    m, assert_calls, hits, k = len(eff), int(should_panic), [], 0
    while k < m:
        t = eff[k]
        if t.raw == "#" and k + 1 < m and eff[k + 1].raw == "[":
            cb = _match_rust_delim(eff, k + 1)
            if _is_cfg_any_attr(eff[k + 2 : cb]):
                hits.append(GuttedHit(fn_name, "dead-guard", t.line, "#[cfg(any())]"))
            k = cb + 1
            continue
        if t.kind in ("IDENT", "RAW_IDENT") and _rust_ident(t) == "if":
            j, depth = k + 1, 0
            while j < m and not (depth == 0 and eff[j].raw == "{"):
                depth = ti_step_depth(eff[j].raw, depth) if eff[j].raw in ("(", "[", ")", "]") else depth
                j += 1
            if j < m and eff[j].raw == "{" and ti_eval_const_bool(eff[k + 1 : j], "rust") is False:
                hits.append(GuttedHit(fn_name, "dead-guard", t.line, "if false"))
        elif t.kind in ("IDENT", "RAW_IDENT") and k + 2 < m and eff[k + 1].raw == "!" and eff[k + 2].raw in ("(", "[", "{"):
            name = _rust_ident(t)
            if name in _RUST_ASSERTS:
                assert_calls += 1
                cp = _match_rust_delim(eff, k + 2)
                _check_assert_args(
                    fn_name, t.line, f"{name}!", name, _split_top_level_commas(eff[k + 3 : cp]), "rust",
                    frozenset({"assert", "debug_assert"}), frozenset(), frozenset({"assert_eq", "debug_assert_eq"}), hits,
                )
                k = cp + 1
                continue
        k += 1
    return assert_calls, hits


# ---------------------------------------------------------------------------
# JS / TS analyzer
# ---------------------------------------------------------------------------

def _js_opts_has_skip(arg: Sequence[Any]) -> bool:
    if len(arg) < 4 or arg[0].raw != "{":
        return False
    depth = 0
    for k, t in enumerate(arg):
        depth = ti_step_depth(t.raw, depth)
        if depth == 1 and t.kind == "IDENT" and canon_ident(t.raw, "jsts") == "skip" and k + 2 < len(arg) and arg[k + 1].raw == ":" and arg[k + 2].raw == "true":
            return True
    return False


def _analyze_jsts(rel: str, toks: Sequence[Any], *, typescript: bool = False) -> TestIntegrityFacts:
    if not _is_test_jsts(rel):
        return TestIntegrityFacts()
    n, closes, acc, js_cache, i = len(toks), delim_closes(toks), _Acc(), {}, 0
    while i < n:
        parsed = parse_jsts_callee(toks, i, closes, typescript, False, None, js_cache)
        if parsed is None:
            i += 1
            continue
        root, this, simple, members, calls, _, end = parsed
        is_desc = root.endswith("describe") or "describe" in members
        has_skip = any(m in ("skip", "skipIf", "todo") for m in members) or root in ("xdescribe", "xit", "xtest")
        if is_desc:
            if has_skip:
                i = end
                continue
            if calls and len(dargs := _split_top_level_commas(toks[calls[-1][0] + 1 : calls[-1][1]])) >= 3 and _js_opts_has_skip(dargs[1]):
                i = end
                continue
            i += 1
            continue
        if this or simple or has_skip or "only" in members or not calls or root not in ("test", "it"):
            i += 1
            continue
        op, cp = calls[-1]
        args = _split_top_level_commas(toks[op + 1 : cp])
        if len(args) < 2:
            i = end
            continue
        fn_line = toks[i].line
        lits = jsts_direct_str_literals(args[0])
        fn_name = lits[0] if lits else f"{root}@L{fn_line}"
        cb_arg, opts_skip = (args[2], _js_opts_has_skip(args[1])) if (len(args) >= 3 and args[1] and args[1][0].raw == "{") else (args[1], False)
        body_toks, is_expr = _extract_js_callback_body(cb_arg)
        if body_toks is not None:
            a_cnt, hits = _inspect_jsts_body(fn_name, fn_line, body_toks, is_expr=is_expr)
            acc.record(fn_name, fn_line, a_cnt, hits, skipped=opts_skip)
        i = end
    return acc.finish()


def _extract_js_callback_body(cb: Sequence[Any]) -> tuple[Sequence[Any] | None, bool]:
    depth = 0
    for k, t in enumerate(cb):
        depth = ti_step_depth(t.raw, depth)
        if depth == 0 and t.raw == "=>":
            rest = cb[k + 1 :]
            return (rest[1 : match_delim(list(rest), 0)], False) if (rest and rest[0].raw == "{") else (rest, True)
    last_brace, k = -1, 0
    while k < len(cb):
        if cb[k].raw in ("(", "["):
            k = match_delim(list(cb), k) + 1
        elif cb[k].raw == "{":
            last_brace = k
            k = match_delim(list(cb), k) + 1
        else:
            k += 1
    return (cb[last_brace + 1 : match_delim(list(cb), last_brace)], False) if last_brace >= 0 else (None, False)


def _inspect_jsts_body(fn_name: str, fn_line: int, body: Sequence[Any], *, is_expr: bool) -> tuple[int, list[GuttedHit]]:
    if is_expr:
        stripped = ti_strip_ts_wrappers(body)
        if not stripped or (len(stripped) == 1 and stripped[0].raw in ("undefined", "null", "true", "false", "0", "1")):
            return 0, [GuttedHit(fn_name, "empty", fn_line, "empty arrow test")]
        eff = body
    else:
        eff = ti_truncate_brace_return(body, delim_closes(body), "jsts")
        if ti_is_brace_empty(eff, "jsts"):
            return 0, [GuttedHit(fn_name, "empty", fn_line, "{}")]

    def _on_tok(k: int, cl: Mapping[int, int], hits: list, asserts: list[int]) -> int | None:
        m, t = len(eff), eff[k]
        if t.kind == "IDENT" and canon_ident(t.raw, "jsts") == "expect" and k + 1 < m and eff[k + 1].raw == "(":
            asserts[0] += 1
            cp = cl.get(k + 1, k + 1)
            actual, j, negated = (eff[k + 2 : cp] if cp > k + 1 else ()), cp + 1, False
            while j + 1 < m and eff[j].raw == "." and eff[j + 1].kind == "IDENT":
                mem = canon_ident(eff[j + 1].raw, "jsts")
                if mem in ("not", "resolves", "rejects"):
                    negated = (not negated) if mem == "not" else negated
                    j += 2
                    continue
                if not negated and j + 2 < m and eff[j + 2].raw == "(":
                    mcp = cl.get(j + 2, j + 2)
                    margs = _split_top_level_commas(eff[j + 3 : mcp]) if mcp > j + 2 else []
                    if mem == "toBeTruthy" and ti_eval_const_bool(actual, "jsts") is True:
                        hits.append((fn_name, "tautology", t.line, "expect(true).toBeTruthy()"))
                    elif mem == "toBeFalsy" and ti_eval_const_bool(actual, "jsts") is False:
                        hits.append((fn_name, "tautology", t.line, "expect(false).toBeFalsy()"))
                    elif mem in _JS_EQ_MATCHERS and margs:
                        bool_taut = ti_is_strict_bool_true(margs[0], "jsts") and (
                            ti_is_strict_bool_true(actual, "jsts") or (ti_const_literal(actual, "jsts") is None and ti_is_tautology_cond(actual, "jsts"))
                        )
                        if ti_same_pure(actual, margs[0], "jsts") or bool_taut:
                            hits.append((fn_name, "tautology", t.line, f"expect(x).{mem}(x)"))
                break
        elif t.kind == "IDENT" and (k == 0 or eff[k - 1].raw != "."):
            cname = canon_ident(t.raw, "jsts")
            if cname in ("assert", "assertEquals", "assertThrows", "assertMatch") and k + 1 < m and eff[k + 1].raw == "(":
                asserts[0] += 1
                if (cp := cl.get(k + 1, k + 1)) > k + 1:
                    ti_check_assert_args(fn_name, t.line, cname, cname, _split_top_level_commas(eff[k + 2 : cp]), "jsts",
                                         frozenset({"assert"}), frozenset(), frozenset({"assertEquals"}), hits)
            elif cname == "assert" and k + 3 < m and eff[k + 1].raw == "." and eff[k + 2].kind == "IDENT" and eff[k + 3].raw == "(":
                asserts[0] += 1
                mem = canon_ident(eff[k + 2].raw, "jsts")
                if (cp := cl.get(k + 3, k + 3)) > k + 3:
                    ti_check_assert_args(fn_name, t.line, f"assert.{mem}", mem, _split_top_level_commas(eff[k + 4 : cp]), "jsts",
                                         frozenset({"ok"}), frozenset(), _JS_ASSERT_EQ, hits)
        return None

    a_cnt, raw_hits = ti_walk_expr_body(eff, _on_tok) if is_expr else ti_walk_brace_body(fn_name, eff, "jsts", _on_tok)
    return a_cnt, [GuttedHit(*h) for h in raw_hits]


# ---------------------------------------------------------------------------
# Entry points, diff ratchet, JUnit XML parsing, and policy diff
# ---------------------------------------------------------------------------

def analyze_tokens(rel: str, lang: str, toks: Sequence[Any], *, line_starts: set[int] | None = None) -> TestIntegrityFacts:
    if lang == "python":
        return _analyze_python(rel, toks, line_starts)
    if lang == "rust":
        return _analyze_rust(toks)
    if lang == "jsts":
        return _analyze_jsts(rel, toks, typescript=Path(rel).suffix.lower() in (".ts", ".tsx", ".mts", ".cts"))
    if lang == "csharp":
        return _records_to_facts(analyze_csharp_tests(toks))
    if lang == "cpp":
        return _records_to_facts(analyze_cpp_tests(toks))
    return _records_to_facts(analyze_mobile_tests(rel, toks, lang=lang)) if lang in ("kotlin", "swift") else TestIntegrityFacts()


def _sanitize_invalid_utf8_python(raw: str | bytes) -> str | bytes:
    if isinstance(raw, bytes):
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace").replace("\ufffd", "")
    return raw


def scan_file_test_integrity(rel: str, raw: str | bytes) -> TestIntegrityFacts:
    """Single-pass test-integrity scan reusing `ratchet._decode_skip_hits`."""
    ext = Path(rel).suffix.lower()
    if ext not in _LEXED_EXTS:
        return TestIntegrityFacts()
    if ext in PYTHON_EXTS:
        raw = _sanitize_invalid_utf8_python(raw)
    lex_buf: list[Any] = []
    _decode_skip_hits(rel, ext, raw, True, scan=True, lex_out=lex_buf)
    return analyze_tokens(rel, *lex_buf[0][:2], line_starts=lex_buf[0][2]) if lex_buf else TestIntegrityFacts()


def scan_diff_test_integrity(
    head_sources: Mapping[str, str | bytes] | None,
    base_sources: Mapping[str, str | bytes] | None = None,
    *,
    lexed_head: Mapping[str, tuple[str, Sequence[Any], set[int] | None, Any]] | None = None,
) -> list[Finding]:
    """Compare changed/added files `T -> P` and emit `goodfence-test-gutted` for newly gutted active tests."""
    if not head_sources:
        return []
    meta = base_sources.get("\x00meta") if base_sources is not None else None
    origin = meta[0] if isinstance(meta, tuple) else {}
    findings: list[Finding] = []
    for rel in sorted(head_sources):
        ext = Path(rel).suffix.lower()
        if ext not in _LEXED_EXTS:
            continue
        raw_head = head_sources[rel]
        if base_sources is not None and raw_head == base_sources.get(rel):
            continue
        if lexed_head is not None and rel in lexed_head and not (ext in PYTHON_EXTS and isinstance(raw_head, bytes) and _sanitize_invalid_utf8_python(raw_head) != raw_head):
            lang, toks, line_starts, _ = lexed_head[rel]
            head_facts = analyze_tokens(rel, lang, toks, line_starts=line_starts)
        else:
            head_facts = scan_file_test_integrity(rel, raw_head)
        if not head_facts.gutted:
            continue
        base_counts: Counter[tuple[str, str]] = Counter()
        if base_sources is not None and (raw_base := base_sources.get(rel)) is not None:
            base_counts = Counter((h.fn_name, h.kind) for h in scan_file_test_integrity(origin.get(rel, rel), raw_base).gutted if not h.skipped)
        ordinals: dict[tuple[str, str], int] = {}
        for hit in head_facts.gutted:
            if hit.skipped:
                continue
            key = (hit.fn_name, hit.kind)
            if base_counts[key] > 0:
                base_counts[key] -= 1
                continue
            ord_idx = ordinals.get(key, 0)
            ordinals[key] = ord_idx + 1
            findings.append(Finding(
                "HARD FAIL", RULE_GUTTED, rel, hit.line, f"{rel}::{hit.fn_name}",
                "non-trivial active test assertion", hit.kind, _GUTTED_DETAILS[hit.kind],
                anchor=f"{rel}\x00{hit.fn_name}\x00{hit.kind}\x00{ord_idx}",
            ))
    return findings


def collect_package_test_counts(
    files_by_lang: Mapping[str, Mapping[str, str]],
) -> tuple[dict[str, tuple[int, int]], list[tuple[str, str, int]]]:
    """Aggregate `(active_tests, assert_calls)` per package and collect `(rel, fn_name, line)`."""
    counts: dict[str, list[int]] = {}
    active_list: list[tuple[str, str, int]] = []
    for lang_key, files in sorted(files_by_lang.items()):
        if lang_key in ("shell", "powershell", "wgsl", "hlsl", "gdshader"):
            continue
        for rel, src in sorted(files.items()):
            if (lang := lang_for_ext(Path(rel).suffix.lower())) is None:
                continue
            facts = scan_file_test_integrity(rel, src)
            if facts.active_tests or facts.assert_calls:
                slot = counts.setdefault(test_package_of(rel, lang), [0, 0])
                slot[0] += facts.active_tests
                slot[1] += facts.assert_calls
            if facts.active_names:
                active_list.extend((rel, fn_name, line) for fn_name, line in facts.active_names)
    return {k: (v[0], v[1]) for k, v in sorted(counts.items())}, active_list


def resolve_junit_rel(repo: Path, junit_path: str) -> str:
    """Validate and return the canonical repo-relative POSIX path for `--junit PATH`."""
    if not junit_path or "\x00" in junit_path:
        raise UnsafePathError("invalid --junit path")
    raw_p = Path(junit_path)
    if raw_p.is_absolute():
        try:
            rel = raw_p.relative_to(repo.resolve()).as_posix()
        except ValueError as exc:
            raise UnsafePathError(f"--junit path must reside inside workspace: {junit_path!r}") from exc
    else:
        rel = junit_path.replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
    if not rel or rel.startswith("/"):
        raise UnsafePathError(f"invalid --junit path: {junit_path!r}")
    return rel


def read_junit_safe_labeled(repo: Path, junit_path: str) -> tuple[str, bytes]:
    """Read `--junit PATH` strictly inside `repo` via no-follow `safeio`, returning `(rel_posix, bytes)`."""
    rel = resolve_junit_rel(repo, junit_path)
    return rel, safe_read_repo_file(repo, rel, limit=MAX_JUNIT_BYTES)


def read_junit_safe(repo: Path, junit_path: str) -> bytes:
    """Read `--junit PATH` strictly inside `repo` via no-follow `safeio` (refuses symlinks/FIFOs/>16 MiB)."""
    return read_junit_safe_labeled(repo, junit_path)[1]


def _check_xml_no_dtd(text: str) -> None:
    i = 0
    while (pos := text.find("<!", i)) >= 0:
        if text.startswith("<!--", pos):
            if (end := text.find("-->", pos + 4)) < 0:
                raise ValueError("malformed JUnit XML: unclosed comment")
            i = end + 3
        elif text.startswith("<![CDATA[", pos):
            if (end := text.find("]]>", pos + 9)) < 0:
                raise ValueError("malformed JUnit XML: unclosed CDATA")
            i = end + 3
        else:
            raise ValueError("JUnit XML forbids DOCTYPE and ENTITY declarations")


def parse_junit_cases(raw: bytes) -> list[tuple[str, str]]:
    """Fail-closed stdlib JUnit XML parser returning executed `(classname, name)` records."""
    if len(raw) > MAX_JUNIT_BYTES:
        raise ValueError("JUnit XML exceeds 16 MiB limit")
    if b"\x00" in raw:
        raise ValueError("JUnit XML contains NUL byte")
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"JUnit XML is not valid UTF-8: {exc}") from exc
    _check_xml_no_dtd(text)
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"malformed JUnit XML: {exc}") from exc
    if (tag := root.tag.rsplit("}", 1)[-1]) not in ("testsuite", "testsuites"):
        raise ValueError(f"unexpected JUnit XML root element `{tag}`")
    stack: list[tuple[ET.Element, int]] = [(root, 1)]
    cases: list[tuple[str, str]] = []
    while stack:
        elem, depth = stack.pop()
        if depth > MAX_XML_DEPTH:
            raise ValueError(f"malformed JUnit XML: nesting depth exceeds {MAX_XML_DEPTH}")
        if elem.tag.rsplit("}", 1)[-1] == "testcase":
            skipped = any(c.tag.rsplit("}", 1)[-1] == "skipped" for c in elem)
            status = (elem.attrib.get("status") or "").strip().lower()
            result = (elem.attrib.get("result") or "").strip().lower()
            if not skipped and status not in _JUNIT_NONEXEC_STATUS and result not in _JUNIT_NONEXEC_RESULT:
                if name := (elem.attrib.get("name") or "").strip():
                    cases.append(((elem.attrib.get("classname") or "").strip(), name))
        for child in reversed(list(elem)):
            stack.append((child, depth + 1))
    return cases


def parse_junit_xml(raw: bytes) -> frozenset[str]:
    """Compatibility wrapper returning executed testcase name tokens from `parse_junit_cases`."""
    executed: set[str] = set()
    for _, name in parse_junit_cases(raw):
        executed.add(name)
        if base := name.split("[", 1)[0].strip():
            executed.add(base)
            if "::" in base:
                executed.add(base.rsplit("::", 1)[-1])
            if "." in base:
                executed.add(base.rsplit(".", 1)[-1])
    return frozenset(executed)


def diff_test_policy(
    old_cfg: GoodfenceConfig, new_cfg: GoodfenceConfig,
    old_tests: Mapping[str, Any] | None, new_tests: Mapping[str, Any] | None,
    loosened: list[str], tightened: list[str],
) -> None:
    """Diff `[tests.integrity]` config and monotonic `[tests.<pkg>]` baseline floors."""
    oti, nti = old_cfg.test_integrity, new_cfg.test_integrity
    for item in sorted(set(oti.oracle_globs) - set(nti.oracle_globs)):
        loosened.append(f"config.tests.integrity.oracle_globs removed `{item}`")
    for item in sorted(set(nti.oracle_globs) - set(oti.oracle_globs)):
        tightened.append(f"config.tests.integrity.oracle_globs added `{item}`")
    for name, ov, nv in (("junit_enabled", oti.junit_enabled, nti.junit_enabled), ("per_package_floor", oti.per_package_floor, nti.per_package_floor)):
        if ov != nv:
            (tightened if nv else loosened).append(f"config.tests.integrity.{name} changed ({str(ov).lower()} -> {str(nv).lower()})")
    ot, nt = old_tests or {}, new_tests or {}
    for pkg in sorted(set(ot) | set(nt)):
        if pkg not in nt:
            loosened.append(f"tests.{pkg} dropped from baseline")
        elif pkg not in ot:
            tightened.append(f"tests.{pkg} added baseline floor")
        else:
            for field in ("active_tests", "assert_calls"):
                ov, nv = int(ot[pkg][field]), int(nt[pkg][field])
                if nv < ov:
                    loosened.append(f"tests.{pkg}.{field} lowered ({ov} -> {nv})")
                elif nv > ov:
                    tightened.append(f"tests.{pkg}.{field} raised ({ov} -> {nv})")
