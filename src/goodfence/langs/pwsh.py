"""PowerShell scanner entrypoint, flow analyzer, and edge extraction (rank 5)."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import re

from goodfence.langs._csharp_layers import (
    _RawEdge, _collect_comma_items, _expand_module_chunk, _expand_module_tok,
    _extract_manifest_edges, _extract_requires_edges, _is_absolute_path,
    _norm_path_expr, _raw_dynamic, _resolve_edge, _script_dir,
)
from goodfence.langs._pwsh_gate import (
    BLOCK_KWS, BOOL_OPS, CTRL_KWS, DEFERRED_SB_CMDS, INLINE_SB_CMDS, LOG_CMDS,
    SCOPE_PREFIX_RE, SET_VAR_CMDS, SINGLE_PIPE, FuncDef, PwshFlowState, PwshScopeFrame,
    _FnEffects, _body_has_mask, _compute_guards, _extract_functions, _is_ea, _is_noop,
    _lec_target, _resets_status, _trap_masks, classify_builtin_gate, classify_cond_branch,
    ea_value, is_discard_stmt, join_fn_effects, join_pwsh_states, lookup_top_def, parse_extra_gates,
)
from goodfence.langs._pwsh_lex import MAX_DEPTH, PwshLimit, Token, count_lines, decode_pwsh, lex_pwsh
from goodfence.langs._script_common import BypassHit, FunctionSpan, Match, ParseLimit, ScriptFacts, SuppressionHit
from goodfence.model import StatementFact
from goodfence.script_config import (
    PWSH_PIPE_OPS as PIPE_OPS, ScriptConfig, cmd_head, cmd_name, cond_truth, consume_comma_list,
    exit_is_zero, extract_assign_chain, find_assign_eq, flat_tokens, group_stmts, is_qualified_cmd,
    iter_stmts, nat_pref_is_true, norm_stmt_tokens, parse_set_var, split_if_branches, split_tokens,
    split_try_parts, strip_leading_cast, token_lists, unwrap_single_cmd_group, var_scope, var_scope_qual,
)

__all__ = ["_is_absolute_path", "scan"]

_COMMA_OP = frozenset({","})
_SUPP_ATTR_RE = re.compile(r"(system\.)?(diagnostics\.codeanalysis\.)?suppressmessage(attribute)?")
_ANCHORED_FN_TARGET_RE = re.compile(r"\^[A-Za-z0-9_-]+\$")
_IMPORT_SWITCH_PARS = frozenset({
    "ascustomobject", "cf", "confirm", "db", "debug", "disablenamechecking",
    "force", "global", "noclobber", "passthru", "skipeditioncheck",
    "usewindowspowershell", "vb", "verbose", "whatif", "wi",
})


def _extract_suppressions(root: list[Token]) -> tuple[SuppressionHit, ...]:
    hits: list[SuppressionHit] = []
    for seq in token_lists(root):
        for i, tok in enumerate(seq):
            if tok.k == "op" and tok.v == "[":
                j, nm_parts = i + 1, []
                while j < len(seq):
                    if seq[j].k == "nl":
                        j += 1
                    elif seq[j].k == "id" or (seq[j].k == "op" and seq[j].v == "."):
                        nm_parts.append(seq[j].v)
                        j += 1
                    else:
                        break
                if _SUPP_ATTR_RE.fullmatch("".join(nm_parts).lower()) and j < len(seq) and seq[j].k == "grp" and seq[j].op == "(":
                    parts = split_tokens([x for x in (seq[j].kids or []) if x.k != "nl"], _COMMA_OP)[0]
                    first = parts[0] if parts else []
                    lint = first[0].v if len(first) == 1 and first[0].k == "str" and not first[0].dyn else "\0"
                    named = {p[0].v.lower(): p[2].v for p in parts if len(p) == 3 and p[0].k == "id" and p[1].k == "op" and p[1].v == "=" and p[2].k in ("str", "id", "word") and not p[2].dyn}
                    lint = named["category"] if (lint == "\0" and "category" in named) else lint
                    tgt = named.get("target", "")
                    narrow_top = named.get("scope", "").lower() == "function" and bool(_ANCHORED_FN_TARGET_RE.fullmatch(tgt))
                    hits.append(SuppressionHit(tok.line, "pssa-wide" if (seq is root and not narrow_top) else "pssa", lint if lint != "\0" else "*dynamic*", tgt))
    hits.sort(key=lambda s: (s.line, s.kind, s.lint, s.target))
    return tuple(hits)


def _build_function_spans(fdefs: list[FuncDef]) -> tuple[FunctionSpan, ...]:
    spans: list[FunctionSpan] = []
    for fdef in fdefs:
        raw, stack = [], [fdef.body.kids or []]
        while stack:
            for stmt in iter_stmts(stack.pop()):
                if heads := [tok for tok in stmt if not (tok.k == "grp" and tok.op == "{")]:
                    raw.append((stmt[0].s, heads))
                stack.extend(tok.kids for tok in stmt if tok.kids is not None and tok.op == "{")
        raw.sort(key=lambda item: item[0])
        stmts_out = tuple(
            StatementFact(hashlib.blake2s(" ".join(normed).encode("utf-8"), digest_size=8).digest(), len(normed), tuple(normed))
            for _, heads in raw if len(normed := norm_stmt_tokens(heads)) >= 3
        )
        spans.append(FunctionSpan(fdef.display_name, fdef.line, fdef.end_line, sum(s.token_count for s in stmts_out), stmts_out))
    spans.sort(key=lambda s: (s.line, s.end_line, s.name))
    return tuple(spans)


def _extract_raw_edges(root: list[Token], comments: list[tuple[int, str]] = ()) -> list[_RawEdge]:
    edges: list[_RawEdge] = []
    tok_lines: set[int] = set()
    for seq in token_lists(root):
        for tok in seq:
            if tok.k != "nl":
                tok_lines.add(tok.line)
        for stmt in iter_stmts(seq):
            for part in split_tokens(stmt, PIPE_OPS)[0]:
                if part and part[0].k == "kw" and part[0].v == "using" and len(part) > 1 and part[1].v.lower() == "module":
                    tail = part[2:]
                    if not tail:
                        edges.append(_RawEdge(part[0].line, "using", None, ""))
                    else:
                        for chunk in split_tokens(tail, _COMMA_OP)[0]:
                            edges.extend(_RawEdge(part[0].line, "using", expr, raw) for expr, raw, _ in _expand_module_chunk(chunk, 0, manifest=False))
                    continue
                head_tok, args, inv = cmd_head(part)
                n = cmd_name(head_tok)
                if inv == "." and head_tok is not None:
                    if head_tok.k == "grp" and head_tok.op == "{":
                        continue
                    expr = _norm_path_expr(head_tok)
                    edges.append(_RawEdge(head_tok.line, "dot", expr, expr if expr is not None else _raw_dynamic(head_tok)))
                    continue
                if n in ("import-module", "ipmo") and head_tok is not None:
                    start, k = None, 0
                    while k < len(args):
                        if args[k].k == "par":
                            pv = args[k].v
                            if pv in ("n", "na", "nam", "name") or (len(pv) >= 2 and "fullyqualifiedname".startswith(pv)):
                                start = k + 1
                                break
                            k = (k + 1) if (args[k].op != ":" and pv in _IMPORT_SWITCH_PARS) else consume_comma_list(args, k + 1)
                            continue
                        start = k
                        break
                    items = _collect_comma_items(args, start) if start is not None else []
                    if not items:
                        edges.append(_RawEdge(head_tok.line, "import", None, ""))
                    else:
                        edges.extend(_RawEdge(head_tok.line, "import", expr, raw) for it in items for expr, raw, _ in _expand_module_tok(it, 0, manifest=False))
    edges.extend(_extract_requires_edges(comments, tok_lines))
    edges.sort(key=lambda e: (e.line, e.kind, e.raw))
    return edges


class _FlowAnalyzer:
    def __init__(
        self, fdefs: list[FuncDef], by_body_s: dict[int, int], top_defs: dict[str, list[tuple[int, int]]],
        fn_vis_step: list[int], kinds: list[str], sccs: list[list[int]], guard: set[str],
        root: list[Token], extra_gates: list[tuple[str, ...]],
    ) -> None:
        self.fdefs, self.by_body_s, self.top_defs = fdefs, by_body_s, top_defs
        self.fn_vis_step, self.kinds, self.sccs = fn_vis_step, kinds, sccs
        self.root, self.extra_gates, self.guard = root, extra_gates, guard
        self.out: list[BypassHit] = []
        self.fn_effects: list[_FnEffects] = [_FnEffects() for _ in fdefs]
        self._solve_fn_effects()

    def _lookup_fn(self, head_tok: Token | None, vis_local: dict[str, int], vis_step: int | None) -> int | None:
        if head_tok is None or is_qualified_cmd(head_tok):
            return None
        n = cmd_name(head_tok)
        if n in vis_local:
            return vis_local[n]
        return lookup_top_def(self.top_defs, n, vis_step) if vis_step is not None else None

    def _solve_fn_effects(self) -> None:
        for comp in self.sccs:
            max_it = 2 if len(comp) == 1 else len(comp) * 8 + 4
            for _ in range(max_it):
                changed = False
                for u in comp:
                    st = PwshFlowState([PwshScopeFrame(), PwshScopeFrame(), PwshScopeFrame()])
                    lec_flags = [False, False, False]
                    self._walk(self.fdefs[u].body.kids or [], st, {}, self.fn_vis_step[u], False, 0, None, None, None, False, False, lec_flags, {}, {})
                    eff = _FnEffects(st.frames[0].eap, st.frames[0].nat, st.frames[1].eap, st.frames[1].nat, st.frames[2].eap, st.frames[2].nat, lec_flags[0], lec_flags[1], lec_flags[2])
                    merged = join_fn_effects(self.fn_effects[u], eff)
                    if merged != self.fn_effects[u]:
                        self.fn_effects[u] = merged
                        changed = True
                if not changed:
                    break

    def _reads_status(self, raw_stmt: list[Token]) -> bool:
        if is_discard_stmt(raw_stmt):
            return False
        stmt, _ = strip_leading_cast(raw_stmt)
        if not stmt:
            return False
        if len(stmt) == 1 and stmt[0].k == "grp" and stmt[0].op in ("(", "$(", "@("):
            return any(self._reads_status(s) for s in group_stmts(stmt[0].kids or []))
        kw = stmt[0].v if stmt[0].k == "kw" else ""
        if kw in ("function", "filter", "workflow", "trap"):
            return False
        if kw == "if":
            always = False
            for cond, body in split_if_branches(stmt):
                if always:
                    break
                truth = "unknown" if cond is None else cond_truth(cond)
                if truth == "false":
                    continue
                bs = group_stmts(body.kids or [])
                if (cond is not None and any(self._reads_status(q) for q in group_stmts(cond.kids or [])) and any(not is_discard_stmt(q) for q in bs)) or any(self._reads_status(q) for q in bs):
                    return True
                always = truth == "true"
            return False
        if kw in CTRL_KWS or kw in BLOCK_KWS:
            for t in stmt:
                if t.k == "grp" and t.op in ("(", "{") and any(self._reads_status(q) for q in group_stmts(t.kids or [])):
                    return True
            return False
        targets, rhs = extract_assign_chain(stmt)
        if targets:
            un, _ = strip_leading_cast([t for t in rhs if t.k != "nl"])
            while len(un) == 1 and un[0].k == "grp" and un[0].op in ("(", "$(", "@("):
                un, _ = strip_leading_cast([t for t in (un[0].kids or []) if t.k != "nl"])
            if len(un) == 1 and un[0].status:
                return any(b != "null" and b in self.guard for _, b in targets)
            return self._reads_status(rhs)
        for t in stmt:
            if t.k == "grp" and t.op in ("(", "$(", "@(", "{"):
                if any(self._reads_status(q) for q in group_stmts(t.kids or [])):
                    return True
            elif t.status or any(self._reads_status(q) for sub in t.subs for q in group_stmts(sub.kids or [])):
                return True
        return False

    def _resolve_eap_rhs(self, st: PwshFlowState, rhs: list[Token]) -> str:
        ts, _ = strip_leading_cast([t for t in rhs if t.k != "nl"])
        while len(ts) == 1 and ts[0].k == "grp" and ts[0].op in ("(", "$(", "@("):
            ts, _ = strip_leading_cast([t for t in (ts[0].kids or []) if t.k != "nl"])
        if len(ts) == 1 and ts[0].k == "var" and not ts[0].op:
            _, base, qual = var_scope_qual(ts[0].v)
            if base == "erroractionpreference":
                return st.eff_eap()
            return sv if (sv := st.lookup_saved(base, qual)) else ("silent" if st.eff_eap() == "silent" else "unknown")
        return ea_value(rhs)

    @staticmethod
    def _throws(st: PwshFlowState, kind: str) -> bool:
        return kind in ("cmdlet", "script") or (st.eff_nat() and st.eff_eap() == "stop")

    def _apply_effects(self, st: PwshFlowState, eff: _FnEffects, dot: bool, lec_out: list[bool] | None) -> None:
        pairs = [("global", eff.global_eap, eff.global_nat), ("script", eff.script_eap, eff.script_nat)]
        if dot:
            pairs.append(("local", eff.local_eap, eff.local_nat))
        for scope, eap, nat in pairs:
            if eap is not None and (eap != "unknown" or st.eff_eap(st.scope_idx(scope)) != "silent"):
                st.set_eap(scope, eap)
            if nat is not None:
                st.set_nat(scope, nat)
        if lec_out is not None:
            lec_out[0] |= eff.global_lec
            lec_out[1] |= eff.script_lec
            if dot:
                lec_out[2] |= eff.local_lec

    def _apply_var_write(self, scope: str, base: str, rhs: list[Token], st: PwshFlowState, lec_out: list[bool] | None) -> None:
        if base == "erroractionpreference":
            st.set_eap(scope, self._resolve_eap_rhs(st, rhs) if rhs else "unknown")
        elif base == "psnativecommanduseerroractionpreference":
            st.set_nat(scope, nat_pref_is_true(rhs))
        elif base == "lastexitcode":
            if lec_out is not None and exit_is_zero(rhs):
                lec_out[0 if scope == "global" else 1 if scope == "script" else 2] = True
        elif base != "null":
            un = [t for t in rhs if t.k != "nl"]
            while len(un) == 1 and un[0].k == "grp" and un[0].op in ("(", "$(", "@("):
                un = [t for t in (un[0].kids or []) if t.k != "nl"]
            if len(un) == 1 and un[0].k == "var" and not un[0].op and var_scope(un[0].v)[1] == "erroractionpreference":
                st.set_saved(scope, base, st.eff_eap())
            else:
                st.set_saved(scope, base, "silent" if rhs and ea_value(rhs) == "silent" else "")

    @staticmethod
    def _find_trap(seq: list[Token]) -> int | None:
        for z in group_stmts(seq):
            if z[0].k == "kw" and z[0].v == "trap":
                body = next((t for t in z if t.k == "grp" and t.op == "{"), None)
                if body is not None and _trap_masks(body.kids or []):
                    return z[0].line
        return None

    def _emit(self, line: int, kind: str, gate_id: str, fn: str, stmt_text: str) -> None:
        self.out.append(BypassHit(line, kind, gate_id, fn, stmt_text, "goodfence-gate-bypass-added"))

    def run(self) -> tuple[BypassHit, ...]:
        init = PwshFlowState([PwshScopeFrame("default", False), PwshScopeFrame()])
        self._walk(self.root, init, {}, None, True, 0, None, None, None, True, False, None, {}, {})
        seen: dict[tuple[int, str, str, str], BypassHit] = {}
        for hit in self.out:
            seen.setdefault((hit.line, hit.kind, hit.gate, hit.enclosing_function), hit)
        return tuple(sorted(seen.values(), key=lambda h: (h.line, h.kind, h.gate, h.enclosing_function, h.statement, h.rule)))

    def _classify_call(self, head_tok: Token, args: list[Token], vis_local: dict[str, int], vis_step: int | None) -> tuple[str, str] | None:
        if (fidx := self._lookup_fn(head_tok, vis_local, vis_step)) is not None:
            k = self.kinds[fidx]
            return (k, cmd_name(head_tok)) if k else None
        return classify_builtin_gate(head_tok, args, self.extra_gates)

    def _arg_captured(self, z: list[Token], assign_cap: bool) -> bool:
        if len(z) > 2 and z[0].k == "var" and z[1].k == "op" and z[1].v == "=":
            return assign_cap
        if is_discard_stmt(z):
            return False
        return (z[0].k == "kw" and z[0].v in ("if", "elseif", "while", "until", "foreach", "switch", "return")) or z[0].k in ("word", "inv")

    def _walk_params(self, par_tok: Token, st: PwshFlowState, vl: dict[str, int], vs: int | None, depth: int, emit: bool, pend: tuple[str, int, str] | None, gate_log: list[tuple[str, bool]] | None, lec_out: list[bool] | None, eg: dict, rg: dict) -> tuple[str, int, str] | None:
        for chunk in split_tokens([t for t in (par_tok.kids or []) if t.k != "nl"], _COMMA_OP)[0]:
            if chunk:
                pend = self._walk(chunk, st, vl, vs, False, depth + 1, None, pend, gate_log, emit, False, lec_out, eg, rg)
        return pend

    def _walk(
        self, seq: list[Token], st: PwshFlowState, vis_local: dict[str, int], vis_step: int | None,
        allow_reg: bool, depth: int, trap_line: int | None, pend: tuple[str, int, str] | None,
        gate_log: list[tuple[str, bool]] | None, emit: bool, in_loop: bool,
        lec_out: list[bool] | None, err_gates: dict[str, tuple[str, int, str]], res_gates: dict[str, tuple[str, int, str]],
    ) -> tuple[str, int, str] | None:
        if depth > MAX_DEPTH:
            if emit:
                raise PwshLimit("powershell-nesting", seq[0].line if seq else 1)
            return None
        tr = (self._find_trap(seq) or trap_line) if emit else None
        for orig_z in group_stmts(seq):
            z, is_void = strip_leading_cast(orig_z)
            if not z:
                continue
            if len(z) == 1 and z[0].k == "grp" and z[0].op in ("(", "$(", "@("):
                c0 = st.cap
                if is_void:
                    st.cap = False
                pend = self._walk(z[0].kids or [], st, vis_local, vis_step, allow_reg, depth + 1, tr, pend, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                st.cap = c0
                continue
            kw = z[0].v if z[0].k == "kw" else ""
            if kw in ("function", "filter", "workflow"):
                body = next((t for t in z if t.k == "grp" and t.op == "{"), None)
                if emit and body is not None:
                    child_st = st.copy()
                    child_st.frames.append(PwshScopeFrame())
                    child_st.fn = SCOPE_PREFIX_RE.sub("", z[1].v.lower()) if len(z) > 1 else ""
                    child_st.cap = False
                    fidx = self.by_body_s.get(body.s)
                    fstep = self.fn_vis_step[fidx] if fidx is not None else vis_step
                    par_g = next((t for t in z if t.k == "grp" and t.op == "(" and t.s < body.s), None)
                    c_eg, c_rg = {}, {}
                    c_pend = self._walk_params(par_g, child_st, {}, fstep, depth, True, None, None, None, c_eg, c_rg) if par_g is not None else None
                    self._walk(body.kids or [], child_st, {}, fstep, True, depth + 1, None, c_pend, None, True, False, None, c_eg, c_rg)
                if allow_reg and body is not None and body.s in self.by_body_s:
                    fd = self.fdefs[self.by_body_s[body.s]]
                    vis_local[fd.clean_lower] = fd.idx
                continue
            if kw == "trap":
                continue
            if kw == "param":
                if (par_g := next((t for t in z if t.k == "grp" and t.op == "("), None)) is not None:
                    pend = self._walk_params(par_g, st, vis_local, vis_step, depth, emit, pend, gate_log, lec_out, err_gates, res_gates)
                continue
            if kw in BLOCK_KWS:
                blk = next((t for t in z if t.k == "grp" and t.op == "{"), None)
                if blk is not None:
                    pend = self._walk(blk.kids or [], st, vis_local, vis_step, allow_reg, depth + 1, tr, pend, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                continue
            stmt_cache: list[str] = []

            def cur_text(raw: list[Token] = orig_z, box: list[str] = stmt_cache) -> str:
                if not box:
                    box.append(" ".join(norm_stmt_tokens(raw)))
                return box[0]

            lec = _lec_target(z)
            if lec_out is not None and lec:
                lec_out[0 if lec == "global" else 2] = True
            if emit:
                if pend is not None and not lec and kw not in ("if", "try", "switch") and self._reads_status(orig_z):
                    pend = None
                if pend is not None:
                    if kw == "exit":
                        if exit_is_zero(z[1:]):
                            self._emit(pend[1], "exit-0", pend[0], st.fn, f"{pend[2]} ; {cur_text()}" if pend[2] else cur_text())
                        pend = None
                    elif lec and (lec == "global" or not st.fn):
                        self._emit(pend[1], "status-reset", pend[0], st.fn, f"{pend[2]} ; {cur_text()}" if pend[2] else cur_text())
                        pend = None
                    elif kw in ("throw", "return"):
                        pend = None
            targets, chain_rhs = extract_assign_chain(z)
            for sc, bv in reversed(targets):
                self._apply_var_write(sc, bv, chain_rhs, st, lec_out)
            assign_cap, assign_targets = False, targets
            if targets:
                assign_cap = emit and (not is_void) and any(b != "null" and b in self.guard for _, b in targets)
                rhs, rhs_void = strip_leading_cast(chain_rhs)
                if rhs and rhs[0].k == "kw" and rhs[0].v in CTRL_KWS:
                    z, kw, assign_cap, is_void = rhs, rhs[0].v, False, rhs_void
                elif len(rhs) == 1 and rhs[0].k == "grp" and rhs[0].op in ("(", "$(", "@("):
                    c0 = st.cap
                    st.cap = False if (is_void or rhs_void) else (c0 or assign_cap)
                    pend = self._walk(rhs[0].kids or [], st, vis_local, vis_step, allow_reg, depth + 1, tr, pend, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                    st.cap = c0
                    continue
                elif len(rhs) == 1 and rhs[0].k == "grp" and rhs[0].op == "{":
                    if emit:
                        ds = st.copy()
                        ds.frames.append(PwshScopeFrame())
                        ds.cap = False
                        self._walk(rhs[0].kids or [], ds, dict(vis_local), vis_step, True, depth + 1, None, None, gate_log, True, False, None, {}, {})
                    continue
            elif (eq := find_assign_eq(z)) is not None and z[0].k == "var":
                assign_cap = emit and (not is_void) and any(v != "null" and v in self.guard for v in (var_scope(t.v)[1] for t in z[:eq] if t.k == "var"))
            if kw == "if":
                entry, joined, always, has_else = st.copy(), None, False, False
                prev_succ_gate: tuple[str, int, str] | None = None
                checked_status, new_pend = False, None
                for cond, body in split_if_branches(z):
                    if cond is not None:
                        c0 = entry.cap
                        entry.cap = True
                        cp = self._walk(cond.kids or [], entry, vis_local, vis_step, False, depth + 1, tr, None, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                        entry.cap = c0
                        if emit and cp is not None:
                            new_pend = cp
                    if always:
                        continue
                    truth = "unknown" if cond is None else cond_truth(cond)
                    if truth == "false":
                        continue
                    has_else |= cond is None
                    cls, src = ("failure" if prev_succ_gate is not None else "other", "prev") if cond is None else classify_cond_branch(cond, set(err_gates), set(res_gates))
                    active = prev_succ_gate if src == "prev" else (pend if src == "status" else err_gates.get(src[4:]) if src.startswith("err:") else res_gates.get(src[4:]) if src.startswith("res:") else None)
                    prev_succ_gate = active if (cls == "success" and active is not None) else None
                    bs = group_stmts(body.kids or [])
                    if src == "status" and any(not is_discard_stmt(q) for q in bs):
                        checked_status = True
                    b_pend = active if (cls == "failure" and active is not None) else (None if cls in ("success", "specific") else pend)
                    br = entry.copy()
                    br.cap = False
                    inner = self._walk(body.kids or [], br, vis_local, vis_step, False, depth + 1, tr, b_pend, gate_log, emit, in_loop, lec_out, dict(err_gates), dict(res_gates))
                    if emit and inner is not None and (b_pend is None or inner != b_pend):
                        new_pend = inner
                    if any(self._reads_status(q) for q in bs):
                        checked_status = True
                    joined = br if joined is None else join_pwsh_states(joined, br)
                    always = truth == "true"
                if not always and not has_else:
                    joined = entry if joined is None else join_pwsh_states(joined, entry)
                if joined is not None:
                    st.frames = joined.frames
                if emit:
                    pend = new_pend if new_pend is not None else (None if checked_status else pend)
                continue
            if kw == "try":
                entry, (tb, handlers) = st.copy(), split_try_parts(z)
                try_st = entry.copy()
                try_st.cap = False
                inner_log: list[tuple[str, bool]] = []
                try_pend = pend
                if tb is not None:
                    try_pend = self._walk(tb.kids or [], try_st, vis_local, vis_step, False, depth + 1, tr, pend, inner_log if emit else None, emit, in_loop, lec_out, err_gates, res_gates)
                if emit and gate_log is not None:
                    gate_log.extend(inner_log)
                throwing = [g for g, th in inner_log if th]
                after, out_pend = try_st.copy(), try_pend
                for hk, blk in handlers:
                    if hk == "catch":
                        if emit and throwing and all(_is_noop(x, 0, in_loop) for x in group_stmts(blk.kids or [])):
                            self._emit(z[0].line, "empty-catch", throwing[0], st.fn, cur_text())
                        cs = join_pwsh_states(entry, try_st)
                        cs.cap = False
                        inner = self._walk(blk.kids or [], cs, vis_local, vis_step, False, depth + 1, tr, None, gate_log, emit, in_loop, lec_out, dict(err_gates), dict(res_gates))
                        if emit and inner is not None:
                            out_pend = inner
                        after = join_pwsh_states(after, cs)
                    else:
                        had_mask = bool(emit and inner_log and _body_has_mask(blk.kids or [], False))
                        if had_mask:
                            self._emit(z[0].line, "finally-exit", inner_log[0][0], st.fn, cur_text())
                        after.cap = False
                        out_pend = self._walk(blk.kids or [], after, vis_local, vis_step, False, depth + 1, tr, None if had_mask else out_pend, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                st.frames = after.frames
                if emit:
                    pend = out_pend
                continue
            if kw == "switch":
                for tok in z:
                    if tok.k == "grp" and tok.op == "(":
                        c0 = st.cap
                        st.cap = True
                        cp = self._walk(tok.kids or [], st, vis_local, vis_step, False, depth + 1, tr, None, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                        st.cap = c0
                        if emit and cp is not None:
                            pend = cp
                sb = next((t for t in z if t.k == "grp" and t.op == "{"), None)
                if sb is not None:
                    entry, joined, has_def, out_pend = st.copy(), None, False, pend
                    kids = sb.kids or []
                    for ci, tok in enumerate(kids):
                        if tok.k in ("word", "id") and tok.v.lower() == "default":
                            has_def = True
                        elif tok.k == "grp" and tok.op == "{":
                            br = entry.copy()
                            br.cap = False
                            inner = self._walk(tok.kids or [], br, vis_local, vis_step, False, depth + 1, tr, pend, gate_log, emit, True, lec_out, dict(err_gates), dict(res_gates))
                            if emit and inner is not None:
                                out_pend = inner
                            joined = br if joined is None else join_pwsh_states(joined, br)
                    if not has_def:
                        joined = entry if joined is None else join_pwsh_states(joined, entry)
                    if joined is not None:
                        st.frames = joined.frames
                    if emit:
                        pend = out_pend
                continue
            if kw in ("foreach", "for", "while", "until", "do"):
                for tok in z:
                    if tok.k == "grp" and tok.op == "(":
                        c0 = st.cap
                        st.cap = True
                        cp = self._walk(tok.kids or [], st, vis_local, vis_step, False, depth + 1, tr, None, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                        st.cap = c0
                        if emit and cp is not None:
                            pend = cp
                entry, body_st = st.copy(), st.copy()
                for tok in z:
                    if tok.k == "grp" and tok.op == "{":
                        body_st.cap = False
                        inner = self._walk(tok.kids or [], body_st, vis_local, vis_step, False, depth + 1, tr, pend, gate_log, emit, True, lec_out, err_gates, res_gates)
                        if emit and inner is not None:
                            pend = inner
                st.frames = body_st.frames if kw == "do" else join_pwsh_states(entry, body_st).frames
                continue
            max_status_s = -1
            if emit:
                for t in reversed(z):
                    if any(x.status for x in flat_tokens([t])):
                        max_status_s = t.s
                        break
            parts, seps = split_tokens(z, BOOL_OPS)
            for pi, pp in enumerate(parts):
                pipe = split_tokens(pp, SINGLE_PIPE)[0]
                pipe_discard = (cmd_name(cmd_head(pipe[-1])[0]) in LOG_CMDS) if pipe else True
                for qi, p in enumerate(pipe):
                    p_stripped, p_void = strip_leading_cast(p)
                    p_cap = (not is_void and not p_void) and (st.cap or assign_cap or (qi + 1 < len(pipe) and not pipe_discard))
                    if len(p_stripped) == 1 and p_stripped[0].k == "grp" and p_stripped[0].op in ("(", "$(", "@(") and unwrap_single_cmd_group(p_stripped) is None:
                        c0 = st.cap
                        st.cap = p_cap
                        pend = self._walk(p_stripped[0].kids or [], st, vis_local, vis_step, allow_reg, depth + 1, tr, pend, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                        st.cap = c0
                        continue
                    head_tok, args, inv = cmd_head(p)
                    n = cmd_name(head_tok)
                    if n in SET_VAR_CMDS and (pv := parse_set_var(n, args)) is not None:
                        self._apply_var_write(pv[1], pv[0], pv[2], st, lec_out)
                    if (fidx := self._lookup_fn(head_tok, vis_local, vis_step)) is not None:
                        eff = self.fn_effects[fidx]
                        self._apply_effects(st, eff, inv == ".", lec_out)
                        if emit and pend is not None and (eff.global_lec or eff.script_lec or (inv == "." and eff.local_lec)):
                            self._emit(pend[1], "status-reset", pend[0], st.fn, f"{pend[2]} ; {cur_text()}" if pend[2] else cur_text())
                            pend = None
                    if emit and head_tok is not None and (g := self._classify_call(head_tok, args, vis_local, vis_step)) is not None:
                        kind, gid = g
                        if gate_log is not None:
                            gate_log.append((gid, self._throws(st, kind)))
                        cap = p_cap
                        ev = next((args[q + 1] for q, x in enumerate(args[:-1]) if x.k == "par" and (x.v == "ev" or x.v.startswith("errorv"))), None)
                        if ev is not None and (evn := ev.v.lstrip("+").lower()) in self.guard:
                            cap = True
                            err_gates[evn] = (gid, head_tok.line, cur_text())
                        if kind == "cmdlet" and assign_cap:
                            for _, bv in assign_targets:
                                if bv != "null" and bv in self.guard:
                                    res_gates[bv] = (gid, head_tok.line, cur_text())
                        if kind not in ("native", "wrapped") and not cap:
                            for q, x in enumerate(args):
                                if x.k == "par" and _is_ea(x.v) and q + 1 < len(args):
                                    v = args[q + 1]
                                    ec = ea_value([v])
                                    if ec == "silent":
                                        self._emit(head_tok.line, "ea-silent", gid, st.fn, cur_text())
                                    elif ec == "unknown" and (v.dyn or v.k == "grp"):
                                        self._emit(head_tok.line, "ea-dynamic", gid, st.fn, cur_text())
                        own = any(x.k == "par" and _is_ea(x.v) for x in args)
                        if st.eff_eap() == "silent" and not own and not cap and (kind not in ("native", "wrapped", "custom") or st.eff_nat()):
                            self._emit(head_tok.line, "eap-silent", gid, st.fn, cur_text())
                        if tr is not None and self._throws(st, kind):
                            self._emit(head_tok.line, "trap", gid, st.fn, cur_text())
                        if pi + 1 < len(parts) and seps[pi] == "||" and kind != "wrapped" and _resets_status(parts[pi + 1]):
                            self._emit(head_tok.line, "or-noop", gid, st.fn, cur_text())
                        elif kind != "cmdlet" and not self._throws(st, "native") and not any(x == "||" for x in seps[pi:]) and max_status_s <= head_tok.s:
                            pend = (gid, head_tok.line, cur_text())
                    walk_list = list(args) if (len(p_stripped) == 1 and p_stripped[0].k == "grp" and p_stripped[0].op in ("(", "$(", "@(")) else p
                    for tok in walk_list:
                        kids_lists = ([tok.kids] if tok.kids is not None else []) + [sub.kids for sub in tok.subs if sub.kids is not None]
                        for klist in kids_lists:
                            c0 = st.cap
                            if tok.k == "grp" and tok.op == "{":
                                if n in DEFERRED_SB_CMDS:
                                    if emit:
                                        ds = st.copy()
                                        ds.frames.append(PwshScopeFrame())
                                        ds.cap = False
                                        self._walk(klist, ds, dict(vis_local), vis_step, True, depth + 1, None, None, gate_log, True, False, None, {}, {})
                                elif (inv == "." and head_tok is tok) or n in ("foreach-object", "%", "foreach", "where-object", "?", "where", "measure-command"):
                                    st.cap = False
                                    pend = self._walk(klist, st, vis_local, vis_step, allow_reg, depth + 1, tr, pend, gate_log, emit, in_loop or n in ("foreach-object", "%", "foreach", "where-object", "?", "where"), lec_out, err_gates, res_gates)
                                    st.cap = c0
                                elif (inv == "&" and head_tok is tok) or n in INLINE_SB_CMDS:
                                    st.frames.append(PwshScopeFrame())
                                    st.cap = False
                                    pend = self._walk(klist, st, dict(vis_local), vis_step, True, depth + 1, tr, pend, gate_log, emit, in_loop, lec_out, err_gates, res_gates)
                                    st.frames.pop()
                                    st.cap = c0
                                else:
                                    st.frames.append(PwshScopeFrame())
                                    st.cap = False
                                    self._walk(klist, st, dict(vis_local), vis_step, True, depth + 1, tr, None, gate_log, emit, False, lec_out, {}, {})
                                    st.frames.pop()
                                    st.cap = c0
                            elif tok.op == "@{":
                                if emit:
                                    ch = st.copy()
                                    ch.cap = True
                                    self._walk(klist, ch, vis_local, vis_step, False, depth + 1, tr, None, gate_log, True, in_loop, None, err_gates, res_gates)
                            elif emit:
                                st.cap = (not is_void and not p_void) and (c0 or self._arg_captured(z, assign_cap))
                                inner = self._walk(klist, st, vis_local, vis_step, False, depth + 1, tr, pend, gate_log, True, in_loop, lec_out, err_gates, res_gates)
                                st.cap = c0
                                if inner is not None:
                                    pend = inner
        return pend


def scan(source: bytes, path: str, config: ScriptConfig, lookup: Callable[[str], Match]) -> ScriptFacts:
    """Scan a PowerShell script without touching the filesystem."""
    try:
        text = decode_pwsh(source)
    except PwshLimit as lim:
        return ScriptFacts(limit=ParseLimit(lim.cause, lim.line, "goodfence-parse-limit"), line_count=0, token_count=0)
    lines = count_lines(text)
    try:
        lex_res = lex_pwsh(text)
        if path.lower().endswith(".psd1"):
            sdir = _script_dir(path)
            edges = tuple(_resolve_edge(e, sdir, config.source_roots, lookup, from_manifest=True) for e in _extract_manifest_edges(lex_res.tokens))
            return ScriptFacts(edges=edges, line_count=lex_res.line_count, token_count=lex_res.token_count)
        extra_gates = parse_extra_gates(config)
        fdefs, by_body_s, top_defs, fn_vis_step, kinds, sccs = _extract_functions(lex_res.tokens, extra_gates)
        guard = _compute_guards(lex_res.tokens)
        bypasses = _FlowAnalyzer(fdefs, by_body_s, top_defs, fn_vis_step, kinds, sccs, guard, lex_res.tokens, extra_gates).run()
        functions = _build_function_spans(fdefs)
    except PwshLimit as lim:
        return ScriptFacts(limit=ParseLimit(lim.cause, lim.line, "goodfence-parse-limit"), line_count=lines, token_count=0)
    suppressions = _extract_suppressions(lex_res.tokens)
    sdir = _script_dir(path)
    edges = tuple(_resolve_edge(e, sdir, config.source_roots, lookup) for e in _extract_raw_edges(lex_res.tokens, lex_res.comments))
    return ScriptFacts(functions=functions, suppressions=suppressions, bypasses=bypasses, edges=edges, limit=None, line_count=lex_res.line_count, token_count=lex_res.token_count)
