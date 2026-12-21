"""Adapt snapshot-local script facts to the existing graph, clone and policy reducers."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import PurePosixPath
import re
from unicodedata import normalize as _nfkc

from goodfence.config_values import SCRIPT_LANGS, matches_any_glob
from goodfence.layer_match import (
    _backtrack as _backtrack, added_line_numbers as added_line_numbers,
    parse_py_class_bases, scan_py_class_stmt,
)
from goodfence.langs._cfamily_literals import (
    csharp_identifier, is_brace_empty as ti_is_brace_empty, js_identifier,
    ti_check_assert_args as ti_check_assert_args, ti_const_literal as ti_const_literal,
    ti_eval_const_bool as ti_eval_const_bool, ti_is_strict_bool_true as ti_is_strict_bool_true,
    ti_is_tautology_cond as ti_is_tautology_cond, ti_norm_expr as ti_norm_expr,
    ti_same_pure as ti_same_pure, ti_split_commas as ti_split_commas,
    ti_step_depth as ti_step_depth, ti_strip_ts_wrappers as ti_strip_ts_wrappers,
    ti_tok_text as ti_tok_text, ti_unwrap as ti_unwrap,
    ti_walk_brace_body as ti_walk_brace_body, ti_walk_expr_body as ti_walk_expr_body,
    truncate_brace_return as ti_truncate_brace_return,
)
from goodfence.langs._script_common import ScriptFacts, edge_form, edge_status, snapshot_lookup
from goodfence.model import (
    Finding, FuncInfo, GraphBuilder, LayerCandidate, LayerRef, LayerSite, NormStmt,
    ScanSnapshot, SuppressionHit,
)
from goodfence.script_config import DEFAULT_SCRIPT_CONFIG

EXTENSIONS = {"shell": frozenset({".sh", ".bash"}), "powershell": frozenset({".ps1", ".psm1"})}
BYPASS = "goodfence-gate-bypass-added"
TRAP = "goodfence-gate-trap-warn"
PARSE = "goodfence-parse-limit"
WIDE = "goodfence-script-suppression-widened"


@dataclass
class ScriptSnapshot(ScanSnapshot):
    scripts: dict[str, ScriptFacts] = field(default_factory=dict)
    ends: dict[str, int] = field(default_factory=dict)
    digests: dict[str, bytes] = field(default_factory=dict)


class ScriptDiff(dict):
    """Share comparison bytes across both policy passes, including deleted scripts."""

    def __init__(self, added, before):
        super().__init__(added)
        self.before = before


def script_lang(path):
    ext = PurePosixPath(path).suffix.lower()
    return next((lang for lang, exts in EXTENSIONS.items() if ext in exts), None)


def _record_edges(graph, package, lang, path, facts, sink):
    graph.add_node(package, path)
    for index, edge in enumerate(facts.edges):
        status = edge_status(edge)
        target = edge.target or edge.raw
        if status == "path":
            graph.add_edge(package, path, target, at=(path, edge.line))
        elif status == "unresolved":
            graph.add_unresolved(package)
        if sink is not None:
            site = LayerSite(path, edge.line, index, edge_form(lang, edge.kind), "")
            candidates = () if status == "unresolved" else (LayerCandidate(status, target, status, target),)
            sink.record(LayerRef(lang, path, site, edge.raw, candidates))


def scan_scripts(lang, scanner, files, *, config=DEFAULT_SCRIPT_CONFIG, paths=None,
                 raw_blobs=None, layer_sink=None, snap=None):
    """Keep config-, path- and lookup-dependent facts out of the blob cache."""
    lookup = snapshot_lookup(files if paths is None else paths, insensitive=lang == "powershell")
    graph = GraphBuilder(lang)
    package = f"{lang}:root"
    functions, suppressions, counts = [], [], {}
    for path, src in sorted(files.items()):
        raw = raw_blobs[path][0] if raw_blobs and path in raw_blobs else src.encode("utf-8", "surrogatepass")
        facts = scanner(raw, path, config, lookup)
        counts[path] = facts.token_count
        if snap is not None:
            snap.scripts[path] = facts
            snap.digests[path] = sha256(raw).digest()
            snap.file_line_counts[path] = facts.line_count
        if facts.limit:
            continue
        _record_edges(graph, package, lang, path, facts, layer_sink)
        seen = Counter()
        for fn in facts.functions:
            seen[fn.name] += 1
            suffix = "" if seen[fn.name] == 1 else f"#{seen[fn.name]}"
            symbol = f"{path}::{fn.name}{suffix}"
            statements = tuple(NormStmt(s.key8, s.token_count, s.norm_tokens) for s in fn.statements)
            functions.append(FuncInfo(symbol, path, lang, fn.body_tokens, statements, fn.line))
            if snap is not None:
                snap.ends[symbol] = fn.end_line
        suppressions.extend(SuppressionHit(path, package, lang, s.line, s.kind, s.lint)
                            for s in facts.suppressions)
    return functions, counts, {}, graph.build(), suppressions


def script_rows(snap, errors, skips, include_skips):
    for path, facts in snap.scripts.items():
        if limit := facts.limit:
            errors[path].append(dict(cause="parse-limit", line=limit.line, rule=PARSE, detail=limit.cause))
        elif include_skips:
            for hit in facts.bypasses:
                skips[path].append(dict(rule=TRAP if hit.rule == TRAP else BYPASS, line=hit.line,
                                        symbol=f"{hit.kind}:{hit.gate}", actual=hit.statement))


def _structural(snap, cfg):
    for path, facts in snap.scripts.items():
        if limit := facts.limit:
            yield Finding("HARD FAIL", PARSE, path, limit.line, limit.cause, "complete script scan",
                          limit.cause, "script parse limit reached", anchor=path)
            continue
        for i, hit in enumerate(facts.bypasses):
            if hit.rule == TRAP:
                yield Finding("WARN", TRAP, path, hit.line, f"{hit.kind}:{hit.gate}", "preserve error handling",
                              hit.statement, "check the error trap", anchor=f"{path}\0{i}")
    for fn in snap.functions:
        if fn.lang not in SCRIPT_LANGS:
            continue
        policy = getattr(cfg, fn.lang)
        if policy.function_fail_lines is None:
            continue
        size = max(1, snap.ends[fn.fn_id] - fn.line + 1)
        for level, suffix, limit in (("HARD FAIL", "limit", policy.function_fail_lines),
                                     ("WARN", "warn", policy.function_warn_lines)):
            if size > limit:
                yield Finding(level, f"goodfence-function-size-{suffix}", fn.rel_path, fn.line, fn.fn_id,
                              f"<= {limit} lines", f"{size} lines", "split the script function", anchor=fn.fn_id)
                break


def _wide(hit):
    return hit.kind in ("shellcheck-file", "pssa-wide") or (
        hit.kind == "shellcheck" and (hit.lint == "all" or "-" in hit.lint)
    )


def _bypasses(rows):
    for path, facts in rows.items():
        if facts.limit is None:
            for hit in facts.bypasses:
                if hit.rule != TRAP:
                    yield (path, hit.enclosing_function, hit.kind, hit.gate), hit


def _new_bypasses(before, after):
    """Preserve exact matches first, then match within a function before moving statements."""
    old, pending, additions, removed = defaultdict(Counter), [], [], Counter()
    for key, hit in _bypasses(before): old[key][hit.statement] += 1
    for key, hit in _bypasses(after):
        if old[key][hit.statement]: old[key][hit.statement] -= 1
        else: pending.append((key, hit))
    available = {key: list(sorted(+counts)) for key, counts in old.items()}
    for key, hit in pending:
        if available[key]:
            stmt = available[key][-1]; old[key][stmt] -= 1
            if not old[key][stmt]: available[key].pop()
        else: additions.append((key, hit))
    for (_, _, kind, gate), counts in old.items():
        for statement, count in counts.items():
            if statement: removed[kind, gate, statement] += count
    for (path, fn, kind, gate), hit in additions:
        if removed[match := (kind, gate, hit.statement)]: removed[match] -= 1
        else: yield path, fn, hit


def _changes(before, after, config):
    for path, facts in after.items():
        if facts.limit:
            continue
        prior = before.get(path, ScriptFacts())
        existing = {(s.kind, s.lint) for s in prior.suppressions if _wide(s)} if not prior.limit else set()
        for s in facts.suppressions:
            if _wide(s) and (s.kind, s.lint) not in existing and s.lint not in config.allow_suppressions:
                yield Finding("HARD FAIL", WIDE, path, s.line, f"{s.kind}:{s.lint}", "no wider suppression",
                              s.lint, "script suppression coverage increased", anchor=f"{path}\0{s.kind}\0{s.lint}")
                existing.add((s.kind, s.lint))
    for i, (path, fn, hit) in enumerate(_new_bypasses(before, after)):
        symbol = f"{hit.kind}:{hit.gate}"
        yield Finding("HARD FAIL", BYPASS, path, hit.line, symbol, "preserve gate failure", hit.statement,
                      "script masks a gate failure", anchor=f"{path}\0{fn}\0{symbol}\0{i}")


def _unpaired(snap, before, after):
    """Pair identical contents one-to-one, even across a swap or duplicate paths."""
    by_digest = defaultdict(list)
    for path in sorted(before):
        digest = sha256(before[path]).digest()
        if path in after and snap.digests[path] == digest:
            del before[path]
            del after[path]
        else:
            by_digest[digest].append(path)
    for path in sorted(tuple(after)):
        if matches := by_digest.get(snap.digests[path]):
            del before[matches.pop()]
            del after[path]


def evaluate_scripts(snap, cfg, added, head, base, scanners):
    if not isinstance(snap, ScriptSnapshot):
        return
    yield from _structural(snap, cfg)
    if head is None:
        return
    sources = added.before if isinstance(added, ScriptDiff) else base or {}
    for lang in SCRIPT_LANGS:
        config = getattr(cfg, lang)
        after = {p: facts for p, facts in snap.scripts.items() if p in head and script_lang(p) == lang}
        if not after:
            continue
        before = {p: src if isinstance(src, bytes) else src.encode() for p, src in sources.items()
                  if script_lang(p) == lang and not set(p.split("/")).intersection(cfg.exclude_dirs)
                  and not matches_any_glob(p, cfg.generated_globs + cfg.vendor_globs)}
        _unpaired(snap, before, after)
        lookup = snapshot_lookup(before, insensitive=lang == "powershell")
        prior = {p: scanners[lang].scan(raw, p, config, lookup) for p, raw in before.items()}
        yield from _changes(prior, after, config)


# Contract X6 / I2-55: Unicode White_Space (25 code points), excluding U+001C..U+001F.
UNICODE_WHITE_SPACE = frozenset(
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)
_REPRODUCER_RE = re.compile(r"reproducer[" + "".join(sorted(UNICODE_WHITE_SPACE)) + r"]*:", re.IGNORECASE)
_CPP_SPLICE_RE = re.compile(r"(?:\\|\?\?/)[ \t\v\f]*\r?\n")
JS_CALLS = ("xit", "xtest", "xdescribe", "fit", "fdescribe")
JS_ROOTS = ("test", "it", "describe", "this")
JS_GLOBALS = ("globalThis", "window", "self", "global")
_JS_PREFIX_KW = frozenset("return throw yield await typeof void delete new in of instanceof case else do export default".split())
_CS_NON_METHOD = frozenset("if for while switch catch using lock when new return throw typeof sizeof nameof checked unchecked default where case else await yield".split())
_CS_NON_RET = frozenset("return throw new await yield case else in is as goto delete typeof sizeof nameof where".split())


def has_reproducer(text: str) -> bool:
    return _REPRODUCER_RE.search(text) is not None


def canon_ident(raw: str, lang: str) -> str:
    """I2-46: Single canonical identifier normalizer shared by skip scanners and scope indexes."""
    if lang == "jsts": return js_identifier(raw)
    if lang == "python": return raw if raw.isascii() else _nfkc("NFKC", raw)
    if lang == "cpp": return _CPP_SPLICE_RE.sub("", raw) if ("\\" in raw or "??/" in raw) else raw
    if lang == "csharp": return csharp_identifier(raw)
    if lang in ("swift", "kotlin", "mobile"): return raw.strip("`")
    return raw.removeprefix("r#") if lang == "rust" else raw


def _match_cpp_splice(toks, probe: int, src: str, expected: int | None):
    n = len(toks)
    if probe >= n or toks[probe].kind != "OP" or (expected is not None and toks[probe].start != expected): return None
    r = toks[probe].raw
    if r == "\\" and (m := _CPP_SPLICE_RE.match(src, toks[probe].start)): return 1, m.end()
    if r == "??" and probe + 1 < n and toks[probe + 1].kind == "OP" and toks[probe + 1].raw == "/" and toks[probe + 1].start == toks[probe].end and (m := _CPP_SPLICE_RE.match(src, toks[probe].start)): return 2, m.end()
    if r == "?" and probe + 2 < n and toks[probe + 1].raw == "?" and toks[probe + 2].raw == "/" and toks[probe + 1].start == toks[probe].end and toks[probe + 2].start == toks[probe + 1].end and (m := _CPP_SPLICE_RE.match(src, toks[probe].start)): return 3, m.end()
    return None
def join_cpp_splices(toks, src: str):
    """I2-50 / D8: Join C/C++ backslash-newline and `??/` trigraph splices across identifier tokens."""
    if "\\" not in src and "??/" not in src: return list(toks)
    out, i, n = [], 0, len(toks)
    while i < n:
        if (sp := _match_cpp_splice(toks, i, src, None)) is not None: i += sp[0]; continue
        tok = toks[i]
        if tok.kind == "IDENT":
            end, k = tok.end, i + 1
            while True:
                probe, pos, saw = k, end, False
                while (sp := _match_cpp_splice(toks, probe, src, pos)) is not None: saw, pos, probe = True, sp[1], probe + sp[0]
                if saw and probe < n and toks[probe].start == pos and (toks[probe].kind == "IDENT" or (toks[probe].kind == "NUM" and all(c.isascii() and (c.isalnum() or c == "_") for c in toks[probe].raw))): end, k = toks[probe].end, probe + 1
                else: break
            out.append(tok if end == tok.end else type(tok)("IDENT", src[tok.start:end], tok.line, tok.start, end))
            i = k; continue
        out.append(tok); i += 1
    return out
def delim_closes(toks) -> dict[int, int]:
    closes, stack = {}, []
    for i, tok in enumerate(toks):
        if tok.raw in ("(", "[", "{"): stack.append(i)
        elif tok.raw in (")", "]", "}") and stack: closes[stack.pop()] = i
    return closes
def _can_start_paren(code, start: int) -> bool:
    if not start: return True
    prev = code[start - 1]
    if prev.raw == "?." or prev.kind in ("NUM", "STR", "REGEX") or prev.raw == "]": return False
    if prev.kind in ("IDENT", "RAW_IDENT"): return prev.raw in _JS_PREFIX_KW
    if prev.raw == ")": return prev.js_role == "control-close"
    return prev.js_role != "expr-close" if prev.raw == "}" else True
def _skip_ts_angle(code, j: int, hi: int, closes: dict[int, int]) -> int | None:
    if j >= hi or code[j].raw != "<": return None
    depth = 0
    while j < hi:
        r = code[j].raw
        if r in ("(", "[", "{"):
            if (c := closes.get(j)) is None or c >= hi: return None
            j = c + 1
        elif r in (";", "&&", "||", "="): return None
        elif r == "<": depth, j = depth + 1, j + 1
        elif r in (">", ">>", ">>>"):
            depth, j = depth - len(r), j + 1
            if depth <= 0: return j if depth == 0 else None
        else: j += 1
    return None
_JSTS_REL_MEMBERS = frozenset(("skip", "skipIf", "todo", "only", "describe"))
def _scan_js_postfix(code, pos: int, hi: int, closes, ts: bool):
    steps = []
    while pos < hi:
        r = code[pos].raw
        if ts and r == "!" and code[pos].line == code[pos - 1].line: pos += 1
        elif r in (".", "?.") and pos + 1 < hi and code[pos + 1].kind == "IDENT": steps.append(("I", js_identifier(code[pos + 1].raw))); pos += 2
        elif (op := pos + int(r == "?.")) < hi and code[op].raw == "[" and (close := closes.get(op)) is not None and close < hi: steps.append(("B", (op, close))); pos = close + 1
        elif ts and r == "<" and (after := _skip_ts_angle(code, pos, hi, closes)) is not None and (after == hi or code[after].raw in ("(", ")", "!", "as", "satisfies") or (code[after].kind == "STR" and code[after].raw.startswith("`"))): pos = after
        else: break
    return steps, pos
def _skip_ts_tail(code, pos: int, lo: int, hi: int, closes, ts: bool) -> bool:
    while pos < hi:
        r = code[pos].raw
        if ts and r == "!" and pos > lo and code[pos].line == code[pos - 1].line: pos += 1
        elif ts and code[pos].kind == "IDENT" and r in ("as", "satisfies"):
            pos, angles = pos + 1, 0
            if pos >= hi: return False
            while pos < hi:
                tr = code[pos].raw
                if not angles and (tr in ("as", "satisfies") or (tr == "!" and code[pos].line == code[pos - 1].line)): break
                if tr in ("(", "[", "{"):
                    if (c := closes.get(pos)) is None or c >= hi: return False
                    pos = c + 1
                elif tr == "<": angles, pos = angles + 1, pos + 1
                elif tr in (">", ">>", ">>>"): angles, pos = max(0, angles - len(tr)), pos + 1
                elif not angles and tr in (",", ";"): return False
                else: pos += 1
        else: return False
    return True
def _acc_js_steps(steps, this: bool, eval_bracket):
    names, rel, each_only = (("skip",) if this else ("skip", "skipIf", "todo", "only")), set(), True
    for sk, sv in steps:
        if sk == "I":
            if sv in _JSTS_REL_MEMBERS and (not this or sv == "skip"): rel.add(sv)
            each_only = each_only and sv == "each"
        else:
            each_only = False
            if eval_bracket is not None: rel.update(m for m in eval_bracket(sv[0], sv[1], names) if m in _JSTS_REL_MEMBERS and (not this or m == "skip"))
    return len(steps), frozenset(rel), each_only
def _eval_js_steps(steps, stripped: bool, eb):
    idx, n = 0, len(steps)
    while idx < n and ((steps[idx][1] in JS_GLOBALS) if steps[idx][0] == "I" else (eb is not None and len(g := eb(steps[idx][1][0], steps[idx][1][1], ("\x00",))) == 1 and g[0] in JS_GLOBALS)): stripped, idx = True, idx + 1
    if idx >= n: return ("G",) if stripped else None
    kind, val = steps[idx]
    root = val if kind == "I" else (g[0] if stripped and eb is not None and len(g := eb(val[0], val[1], ("\x00",))) == 1 and g[0] != "\x00" else None)
    this, simple = root == "this" and not stripped, root in JS_CALLS
    if not simple and not this and root not in ("test", "it", "describe"): return None
    tlen, rel, each_only = _acc_js_steps(steps[idx + 1:], this, eb)
    return None if (this and tlen > 1) or (simple and tlen and not each_only) else ("R", root, min(2, tlen), rel, each_only)
def _apply_js_steps(child_sum, steps, eb, out: list, seen: set):
    if not child_sum: return
    if not steps: out.extend(bs for bs in child_sum if bs not in seen and not seen.add(bs)); return
    pg, acc = [False, None], [None, None]
    for bs in child_sum:
        if bs[0] == "G":
            if not pg[0]: pg[0], pg[1] = True, _eval_js_steps(steps, True, eb)
            if pg[1] is not None and pg[1] not in seen: seen.add(pg[1]); out.append(pg[1])
            continue
        _, root, tlen, rel, each_only = bs; ti = int(root == "this")
        if acc[ti] is None: acc[ti] = _acc_js_steps(steps, bool(ti), eb)
        sl, sr, se = acc[ti]; nt, nr, ne = min(2, tlen + sl), rel | sr, each_only and se
        if not ((ti and nt > 1) or (root in JS_CALLS and nt and not ne)) and (nxt := ("R", root, nt, nr, ne)) not in seen: seen.add(nxt); out.append(nxt)
def _build_js_frame(code, open_idx: int, closes, ts: bool, assertions: bool, eb):
    if (close := closes.get(open_idx)) is None or close >= len(code): return [open_idx, (), 0, [], set()]
    eff_lo, ops, k = open_idx + 1, [], open_idx + 1
    while k < close:
        r = code[k].raw
        if r in ("(", "[", "{"):
            if (c := closes.get(k)) is None or c >= close: return [open_idx, (), 0, [], set()]
            k = c + 1; continue
        if r == ",": ops.clear(); eff_lo = k + 1
        elif r in ("?", ":", "||", "&&", "??"): ops.append((k, 0 if r == "?" else 1 if r == ":" else 2))
        k += 1
    m = len(ops); match_c, q_st, next_q = [m] * m, [], [m] * (m + 1)
    for idx, (_, kd) in enumerate(ops):
        if kd == 0: q_st.append(idx)
        elif kd == 1 and q_st: match_c[q_st.pop()] = idx
    for idx in range(m - 1, -1, -1): next_q[idx] = idx if ops[idx][1] == 0 else next_q[idx + 1]
    parts, work = [], [(eff_lo, close, 0, m)]
    while work:
        lo, hi, olo, ohi = work.pop()
        if lo >= hi: continue
        if (qi := next_q[olo]) < ohi and (ci := match_c[qi]) < ohi: work.extend(((ops[ci][0] + 1, hi, ci + 1, ohi), (ops[qi][0] + 1, ops[ci][0], qi + 1, ci))); continue
        prev, prev_o, segs = lo, olo, []
        for oi in range(olo, ohi):
            if ops[oi][1] == 2: segs.append((prev, ops[oi][0], prev_o, oi)); prev, prev_o = ops[oi][0] + 1, oi + 1
        if segs: segs.append((prev, hi, prev_o, ohi)); work.extend(reversed(segs)); continue
        pos = lo
        if assertions and code[pos].raw == "<" and (after := _skip_ts_angle(code, pos, hi, closes)) is not None and after < hi: pos = after
        if code[pos].raw == "(" and (cl := closes.get(pos)) is not None and cl < hi:
            psteps, end_p = _scan_js_postfix(code, cl + 1, hi, closes, ts)
            if _skip_ts_tail(code, end_p, lo, hi, closes, ts): parts.append((1, pos, psteps))
        elif code[pos].kind == "IDENT":
            psteps, end_p = _scan_js_postfix(code, pos + 1, hi, closes, ts)
            if _skip_ts_tail(code, end_p, lo, hi, closes, ts) and (bs := _eval_js_steps([("I", js_identifier(code[pos].raw)), *psteps], False, eb)) is not None: parts.append((0, bs, None))
    return [open_idx, parts, 0, [], set()]
def parse_jsts_callee(code, start: int, closes, ts: bool, assertions: bool, eval_bracket=None, cache=None):
    n = len(code)
    if code[start].raw == "(":
        if not _can_start_paren(code, start) or (close0 := closes.get(start)) is None or close0 >= n: return None
        outer_steps, j = _scan_js_postfix(code, close0 + 1, n, closes, ts); cache = {} if cache is None else cache
        if start not in cache:
            st = [_build_js_frame(code, start, closes, ts, assertions, eval_bracket)]
            while st:
                top = st[-1]; parts, idx = top[1], top[2]
                if idx >= len(parts): cache[top[0]] = tuple(top[3]); st.pop(); continue
                kind, val, steps = parts[idx]
                if kind == 0:
                    if val not in top[4]: top[4].add(val); top[3].append(val)
                    top[2] = idx + 1
                elif val in cache: _apply_js_steps(cache[val], steps, eval_bracket, top[3], top[4]); top[2] = idx + 1
                else: st.append(_build_js_frame(code, val, closes, ts, assertions, eval_bracket))
        if not outer_steps: summary = cache[start]
        else: summary, seen = [], set(); _apply_js_steps(cache[start], outer_steps, eval_bracket, summary, seen)
    elif code[start].kind == "IDENT":
        if (start and code[start - 1].raw in (".", "?.", "#")) or js_identifier(code[start].raw) not in (*JS_CALLS, *JS_ROOTS, *JS_GLOBALS): return None
        psteps, j = _scan_js_postfix(code, start + 1, n, closes, ts)
        bs = _eval_js_steps([("I", js_identifier(code[start].raw)), *psteps], False, eval_bracket)
        summary = () if bs is None else (bs,)
    else: return None
    best = None
    for bs in summary:
        if bs[0] != "R": continue
        _, root, tlen, rel, each_only = bs; this, simple = root == "this", root in JS_CALLS
        if (this and tlen != 1) or (simple and tlen and not each_only): continue
        focused, is_skip = ("only" in rel and not this) or (simple and not root.startswith("x")), simple or ("skip" in rel) or ("skipIf" in rel and not this)
        rank = 3 if focused else 2 if is_skip else 1 if ("todo" in rel and not this) else 0
        if best is None or rank > best[0]: best = (rank, root, this, simple, list(rel), tlen > 0)
    if best is None: return None
    _, root, this, simple, members, tail = best; calls, tagged = [], None
    while j < n:
        r = code[j].raw
        if ts and r == "!" and code[j].line == code[j - 1].line: j += 1
        elif ts and (op := j + int(r == "?.")) < n and code[op].raw == "<" and (after := _skip_ts_angle(code, op, n, closes)) is not None and after < n and (code[after].raw == "(" or (code[after].kind == "STR" and code[after].raw.startswith("`"))): j = after
        elif (op := j + int(r == "?.")) < n and code[op].raw == "(":
            end = closes.get(op, n - 1); calls.append((op, end)); j = end + 1
            if this or (simple and not tail): break
        elif code[j].kind == "STR" and r.startswith("`"):
            tagged, j = j, j + 1
            if this: break
        else: break
    return root, this, simple, members, calls, tagged, j
def jsts_header_end(code, calls, end: int, closes: dict[int, int]) -> int:
    """I2-49: Keep args through block callback `{`; expression-bodied arrows belong to header."""
    if not calls: return end
    op, close = calls[-1]; i = op + 1
    while i < close:
        raw = code[i].raw
        if raw == "=>" and i + 1 < close and code[i + 1].raw == "{": return i + 2
        if raw == "{" and code[i - 1].raw == ")": return i + 1
        i = closes.get(i, i) + 1 if raw in ("(", "[", "{") else i + 1
    return end
def jsts_first_arg_digest(code, lo: int, hi: int, decode_str=None) -> str:
    h, depth = sha256(), 0
    for tok in code[lo:hi]:
        r = tok.raw
        if r == "," and not depth: break
        depth += (r in ("(", "[", "{")) - (depth > 0 and r in (")", "]", "}"))
        val = decode_str(tok) if decode_str is not None and tok.kind == "STR" else None
        if val is not None: word = val.encode("utf-8", "surrogatepass"); h.update(b"\x01")
        else: word = (js_identifier(r) if tok.kind == "IDENT" else r).encode("utf-8", "surrogatepass"); h.update(b"\x00")
        h.update(len(word).to_bytes(8, "big")); h.update(word)
    return h.hexdigest()


def _after_generic(words, j: int, hi: int) -> int:
    depth = 0
    while j < hi:
        raw = words[j]
        if raw in (";", "{", "}", "=", "&&", "||", "(", ")"): break
        j += 1
        if raw == "<": depth += 1
        elif raw in (">", ">>", ">>>"):
            depth -= len(raw)
            if depth <= 0: return j if depth == 0 else hi
    return hi


def _looks_like_cs_ret(tokens, cwords, i: int) -> bool:
    if not i: return False
    prev = tokens[i - 1]
    if prev.kind in ("IDENT", "RAW_IDENT"): return cwords[i - 1] not in _CS_NON_RET
    return prev.raw in (">", ">>", ">>>", "]") or (prev.raw == "?" and i >= 2 and (tokens[i - 2].kind in ("IDENT", "RAW_IDENT") or tokens[i - 2].raw in (">", "]")))


_PY_COMPOUND = frozenset("if elif else for while with try except finally match case".split())
def _python_index(tokens, cwords, line_starts):
    n, closes, scopes, depth, end = len(tokens), delim_closes(tokens), [], 0, 0
    table, bases, setup_cls, mod_uncond = {}, {}, {}, set()
    s_lo, s_cls, s_comp, u_mod, u_setup = None, False, False, False, None
    for i, tok in enumerate(tokens):
        logical = (i in line_starts) if line_starts is not None else (tok.line > end)
        if not depth and logical:
            if s_cls and s_lo is not None and s_lo < i: scan_py_class_stmt(tokens, cwords, s_lo, i, table)
            while scopes and tok.start <= scopes[-1][0]: table[scopes[-1][1]] = (i, scopes[-1][2], scopes[-1][3]); scopes.pop()
            s_lo, s_cls = i, bool(scopes and scopes[-1][3])
            s_comp = tok.raw in _PY_COMPOUND or (tok.raw == "async" and i + 1 < n and tokens[i + 1].raw in ("for", "with"))
            u_mod, u_setup = not scopes and tok.start == 0 and not s_comp, None
            if scopes and not scopes[-1][3] and scopes[-1][2] in ("setUp", "setUpClass", "setup_method") and scopes[-1][4] is not None:
                sc = scopes[-1]
                if sc[5] is None: sc[5] = tok.start
                if tok.start == sc[5]:
                    if s_comp: sc[7] = True
                    elif not sc[7]: u_setup = sc[4]
        if not depth and s_lo == i:
            if u_mod: mod_uncond.add(i)
            if u_setup is not None: setup_cls[i] = u_setup
        end = tok.end
        if tok.raw in ("class", "def") and i + 1 < n:
            first, is_cls = (i - 1 if i and tokens[i - 1].raw == "async" else i), tok.raw == "class"
            pcls = scopes[-1][1] if scopes and scopes[-1][3] else None
            table[i] = (n, cwords[i + 1], is_cls)
            if is_cls and i + 2 < n and tokens[i + 2].raw == "(" and (cl := closes.get(i + 2)) is not None:
                if b := parse_py_class_bases(tokens, cwords, i + 2, cl): bases[i] = b
            scopes.append([tokens[first].start, i, cwords[i + 1], is_cls, pcls, None, False, False])
            s_lo, s_cls, s_comp, u_mod, u_setup = None, False, False, False, None
        r = tok.raw
        if r in ("(", "[", "{"): depth += 1
        elif r in (")", "]", "}"): depth = max(0, depth - 1)
        elif not depth and r == ";":
            if s_cls and s_lo is not None and s_lo < i: scan_py_class_stmt(tokens, cwords, s_lo, i, table)
            s_lo, s_cls, s_comp = i + 1, bool(scopes and scopes[-1][3]), False
        elif not depth and r == ":":
            if s_comp:
                if s_cls and s_lo is not None and s_lo < i: scan_py_class_stmt(tokens, cwords, s_lo, i, table)
                s_lo, s_cls, s_comp = i + 1, bool(scopes and scopes[-1][3]), False
            elif scopes and not scopes[-1][6]:
                sc = scopes[-1]; sc[6] = True
                if i + 1 < n and not ((i + 1 in line_starts) if line_starts is not None else (tokens[i + 1].line > tok.end)):
                    if not sc[3] and sc[2] in ("setUp", "setUpClass", "setup_method") and sc[4] is not None:
                        if tokens[i + 1].raw in _PY_COMPOUND: sc[7] = True
                        else: s_lo, u_setup = i + 1, sc[4]
                    elif sc[3]: s_lo, s_cls = i + 1, True
    if s_cls and s_lo is not None and s_lo < n: scan_py_class_stmt(tokens, cwords, s_lo, n, table)
    return table, bases, setup_cls, mod_uncond


def _brace_declarations(tokens, cwords, lang, ts=False, assertions=False, eval_bracket=None, decode_str=None):
    raw_words, closes, n, js_cache = [t.raw for t in tokens], delim_closes(tokens), len(tokens), {}
    for i in range(n - 1):
        if lang == "jsts":
            if (parsed := parse_jsts_callee(tokens, i, closes, ts, assertions, eval_bracket, js_cache)) is None: continue
            root, this, _, members, calls, tagged, end = parsed
            if this or (not calls and tagged is None): continue
            ad = jsts_first_arg_digest(tokens, calls[-1][0] + 1, calls[-1][1], decode_str) if calls else jsts_first_arg_digest(tokens, tagged, tagged + 1, decode_str)
            nr = {"it": "test", "xit": "xtest", "fit": "ftest"}.get(root, root)
            yield i, end, f"{nr}:{ad}", root.endswith("describe") or "describe" in members
            continue
        w = cwords[i]
        group = w in ("class", "struct", "enum", "namespace", "mod", "object", "extension") or (lang == "swift" and w in ("actor", "protocol")) or (lang in ("kotlin", "csharp") and w == "interface")
        if group or w in ("fn", "func", "fun"):
            k = _after_generic(raw_words, i + 1, n) if i + 1 < n and raw_words[i + 1] == "<" else i + 1
            if k >= n: k = i + 1
            if k >= n: continue
            name_end = k + 1
            if lang == "kotlin":
                m = name_end
                while m < n:
                    probe = _after_generic(raw_words, m, n) if raw_words[m] == "<" else m
                    if probe >= n: break
                    if raw_words[probe] == "?": probe += 1
                    if probe + 1 < n and raw_words[probe] == "." and tokens[probe + 1].kind in ("IDENT", "RAW_IDENT"): name_end = m = probe + 2
                    else: break
            j = name_end
            while j < n and raw_words[j] not in ("{", ";", "=", "}") and cwords[j] not in ("fun", "func", "fn", "class", "actor", "protocol", "interface"):
                j = closes.get(j, j) + 1
            decl_end = closes.get(j, j) + 1 if j < n and raw_words[j] == "{" else (j + 1 if j < n and raw_words[j] in (";", "=") else j)
            yield i, max(decl_end, i + 1), "".join(cwords[k:name_end]), group
        elif lang in ("cpp", "csharp") and tokens[i].kind in ("IDENT", "RAW_IDENT") and w not in _CS_NON_METHOD:
            p = _after_generic(raw_words, i + 1, n) if lang == "csharp" and i + 1 < n and raw_words[i + 1] == "<" else i + 1
            if p >= n: p = i + 1
            if p < n and raw_words[p] == "(" and p in closes:
                j, saw_where = closes[p] + 1, False
                while j < n:
                    if cwords[j] in ("const", "override", "noexcept", "final"): j += 1
                    elif lang == "csharp" and cwords[j] == "where":
                        saw_where, j = True, j + 1
                        while j < n and raw_words[j] not in ("{", "=>", ";", "}"):
                            j = closes.get(j, j) + 1 if raw_words[j] in ("(", "[") else j + 1
                    else: break
                if j < n and raw_words[j] == "{": yield i, closes.get(j, j) + 1, " ".join(cwords[i:j]), False
                elif j < n and raw_words[j] == "=>":
                    bend = j + 1
                    while bend < n and raw_words[bend] not in (";", "}"): bend = closes.get(bend, bend) + 1
                    yield i, bend + int(bend < n and raw_words[bend] == ";"), " ".join(cwords[i:j]), False
                elif lang == "csharp" and j < n and raw_words[j] == ";" and (saw_where or _looks_like_cs_ret(tokens, cwords, i)):
                    yield i, j + 1, " ".join(cwords[i:j]), False


def member_sig(name: str, group: bool) -> bytes:
    return sha256((b"\x01" if group else b"\x00") + name.encode("utf-8", "surrogatepass")).digest()


class SkipBindings:
    """Index named scopes lazily, only in files with a lexical directive."""

    def __init__(self, tokens, lang, *, line_starts=None, typescript=False, assertions=False, eval_bracket=None, decode_str=None):
        self.tokens, self.lang, self.line_starts = tokens, lang, line_starts
        self.ts, self.assertions, self.eval_bracket, self.decode_str, self.owners = typescript, assertions, eval_bracket, decode_str, None

    def _index(self):
        self.words = [t.raw for t in self.tokens]
        self.cwords = [canon_ident(t.raw, self.lang) if t.kind in ("IDENT", "RAW_IDENT") else t.raw for t in self.tokens]
        if self.lang == "python":
            table, bases, setup_cls, self.mod_uncond = _python_index(self.tokens, self.cwords, self.line_starts)
        else:
            table = {i: (end, name, group) for i, end, name, group in _brace_declarations(
                self.tokens, self.cwords, self.lang, self.ts, self.assertions, self.eval_bracket, self.decode_str)}
            bases, setup_cls, self.mod_uncond = {}, {}, set()
        self.starts, self.owners, self.scopes, self.members, self.meta = sorted(table), [], {}, defaultdict(list), {}
        stack, self.marks, mark, depth = [], set(), False, 0
        for i, word in enumerate(self.words):
            while stack and stack[-1][0] <= i: stack.pop()
            owner, owner_group = (stack[-1][1], stack[-1][2]) if stack else (b"", True)
            self.owners.append((owner, owner_group))
            if self.lang == "python":
                logical = (i in self.line_starts) if self.line_starts is not None else (i > 0 and self.tokens[i].line > self.tokens[i - 1].end)
                if not depth and logical: mark = False
                if self.tokens[i].kind == "IDENT" and self.cwords[i] == "pytestmark" and self.words[i + 1:i + 2] == ["="]: mark = True
                if mark: self.marks.add(i)
                depth = max(0, depth + (word in ("(", "[", "{")) - (word in (")", "]", "}")))
            if i in table:
                end, name, group = table[i]
                scope = sha256(owner + name.encode("utf-8", "surrogatepass")).digest()
                self.scopes[i], self.meta[scope] = (scope, group), (name, group)
                self.members[owner].append((scope, group))
                stack.append((end, scope, group))
        for sub_i, bnames in bases.items():
            sub_id = self.scopes[sub_i][0]
            for bname in bnames:
                for bid, (name, grp) in self.meta.items():
                    if grp and name == bname and bid != sub_id: self.members[bid].append((sub_id, True))
        self.wide_class = {ti: self.scopes[ci][0] for ti, ci in setup_cls.items() if ci in self.scopes}

    def py_mode(self, i: int, is_at: bool, is_raise: bool, allow_mod: bool) -> str:
        if self.owners is None: self._index()
        if is_at: return "next"
        if i in self.wide_class: return "enclosing_class"
        if i in self.mod_uncond and (is_raise or allow_mod): return "enclosing_attr"
        return "enclosing"

    def _resolve(self, i: int, mode: str):
        from bisect import bisect_left
        if self.owners is None: self._index()
        if mode == "enclosing_class" and i in self.wide_class: return self.wide_class[i], True
        owner, owner_group = self.owners[i]
        group = i in self.marks
        if not group:
            if mode == "enclosing_attr": group = owner_group
            elif mode == "next":
                idx = bisect_left(self.starts, i)
                if idx < len(self.starts): owner, group = self.scopes[self.starts[idx]]
            elif i in self.scopes: owner, group = self.scopes[i]
        return owner, group

    def _descendants(self, owner: bytes):
        pending, visited = [owner], set()
        while pending:
            if (parent := pending.pop()) in visited: continue
            visited.add(parent)
            for child, group in self.members[parent]:
                yield child
                if group: pending.append(child)

    def _digest(self, owner: bytes, span) -> bytes:
        h = sha256(owner)
        for tok in span:
            raw = (canon_ident(tok.raw, self.lang) if tok.kind in ("IDENT", "RAW_IDENT") else tok.raw).encode("utf-8", "surrogatepass")
            h.update(len(raw).to_bytes(8, "big")); h.update(raw)
        return h.digest()

    def key(self, i: int, span, *, mode: str | None = None):
        mode = mode or ("next" if self.tokens[i].raw in ("@", "#", "[") else "enclosing")
        owner, group = self._resolve(i, mode)
        digest = self._digest(owner, span)
        return (digest, *(sha256(digest + c).digest() for c in self._descendants(owner))) if group else (digest,)

    def exempt_group_members(self, i: int, span, *, mode: str | None = None):
        mode = mode or ("next" if self.tokens[i].raw in ("@", "#", "[") else "enclosing")
        owner, group = self._resolve(i, mode)
        if not group: return ()
        digest = self._digest(owner, span)
        return tuple((sha256(digest + c).digest(), member_sig(*self.meta[c])) for c in self._descendants(owner))

    def active_signatures(self, directives) -> frozenset[bytes]:
        if self.owners is None: self._index()
        covered = set()
        for i, mode in directives:
            owner, group = self._resolve(i, mode)
            covered.add(owner)
            if group: covered.update(self._descendants(owner))
        return frozenset(member_sig(name, group) for scope, (name, group) in self.meta.items() if scope not in covered)
