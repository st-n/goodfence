#![forbid(unsafe_code)]
//! PowerShell flow walker for gate-bypass detection.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use crate::authority::script::{BypassHit, FunctionSpan, ScriptConfig};
use crate::pwsh::effects::{
    FlowState, FnEffects, FuncGraph, ScopeFrame, apply_effects, apply_var_write,
    classify_builtin_gate, extract_functions, join_fn_effects, join_states, lookup_top_def,
    norm_stmt_tokens,
};
use crate::pwsh::gate::{
    arg_captured, body_has_mask, classify_cond_branch, compute_guards, find_trap, is_ctrl_kw,
    is_discard_stmt, is_noop, lec_target, reads_status, resets_status,
};
use crate::pwsh::lex::{MAX_DEPTH, PwshLimit, TokKind, Token};
use crate::pwsh::literal::{
    cond_truth, ea_value, exit_is_zero, extract_assign_chain, parse_set_var, var_scope,
};
use crate::pwsh::util::{
    BOOL_OPS, SINGLE_PIPE, cmd_head, cmd_name, find_assign_eq, flat_token_refs, group_stmts,
    is_block_kw, is_deferred_sb_cmd, is_ea, is_inline_sb_cmd, is_log_cmd, is_qualified_cmd,
    is_set_var_cmd, parse_extra_gates, py_lower, split_if_branches, split_tokens, split_try_parts,
    strip_leading_cast, strip_scope_prefix, unwrap_single_cmd_group,
};

type Pend = (String, u32, Rc<str>);
type GateMap = HashMap<String, Pend>;

#[derive(Clone, Copy)]
struct WalkCtx {
    allow_reg: bool,
    depth: usize,
    trap_line: Option<u32>,
    emit: bool,
    in_loop: bool,
    vis_step: Option<usize>,
}

impl WalkCtx {
    fn step(self, allow_reg: bool, trap_line: Option<u32>, emit: bool, in_loop: bool) -> Self {
        Self { allow_reg, depth: self.depth + 1, trap_line, emit, in_loop, vis_step: self.vis_step }
    }
}

struct WalkEnv<'b> {
    st: &'b mut FlowState,
    vis_local: &'b mut HashMap<String, usize>,
    gate_log: Option<&'b mut Vec<(String, bool)>>,
    lec_out: Option<&'b mut [bool; 3]>,
    err_gates: &'b mut GateMap,
    res_gates: &'b mut GateMap,
}

impl<'b> WalkEnv<'b> {
    fn new(
        st: &'b mut FlowState,
        vis_local: &'b mut HashMap<String, usize>,
        gate_log: Option<&'b mut Vec<(String, bool)>>,
        lec_out: Option<&'b mut [bool; 3]>,
        err_gates: &'b mut GateMap,
        res_gates: &'b mut GateMap,
    ) -> Self {
        Self { st, vis_local, gate_log, lec_out, err_gates, res_gates }
    }
}

pub(crate) struct FlowAnalyzer<'a> {
    graph: &'a FuncGraph<'a>,
    root: &'a [Token],
    extra_gates: &'a [Vec<String>],
    guard: HashSet<String>,
    fn_effects: Vec<FnEffects>,
    out: Vec<BypassHit>,
}

impl<'a> FlowAnalyzer<'a> {
    pub(crate) fn new(
        graph: &'a FuncGraph<'a>,
        root: &'a [Token],
        extra_gates: &'a [Vec<String>],
    ) -> Self {
        let guard = compute_guards(root);
        let mut this = Self {
            graph,
            root,
            extra_gates,
            guard,
            fn_effects: vec![FnEffects::default(); graph.fdefs.len()],
            out: Vec::new(),
        };
        this.solve_fn_effects();
        this
    }

    fn lookup_fn(&self, head_tok: Option<&Token>, vl: &HashMap<String, usize>, vs: Option<usize>) -> Option<usize> {
        let h = head_tok?;
        if is_qualified_cmd(Some(h)) {
            return None;
        }
        let n = cmd_name(Some(h));
        vl.get(&n).copied().or_else(|| vs.and_then(|step| lookup_top_def(&self.graph.top_defs, &n, step)))
    }

    fn solve_fn_effects(&mut self) {
        for comp in &self.graph.sccs {
            let max_it = if comp.len() == 1 { 2 } else { comp.len() * 8 + 4 };
            for _ in 0..max_it {
                let mut changed = false;
                for &u in comp {
                    crate::pwsh::lex_match::work(1);
                    let mut st = FlowState::new(vec![ScopeFrame::default(); 3]);
                    let (mut vl, mut lec, mut eg, mut rg) = (HashMap::new(), [false; 3], HashMap::new(), HashMap::new());
                    let mut env = WalkEnv::new(&mut st, &mut vl, None, Some(&mut lec), &mut eg, &mut rg);
                    let ctx = WalkCtx { allow_reg: false, depth: 0, trap_line: None, emit: false, in_loop: false, vis_step: Some(self.graph.fn_vis_step[u]) };
                    let _ = self.walk(self.graph.fdefs[u].body.kids.as_deref().unwrap_or(&[]), &mut env, ctx, None);
                    let eff = FnEffects {
                        global_eap: st.frames[0].eap.clone(), global_nat: st.frames[0].nat,
                        script_eap: st.frames[1].eap.clone(), script_nat: st.frames[1].nat,
                        local_eap: st.frames[2].eap.clone(), local_nat: st.frames[2].nat,
                        global_lec: lec[0], script_lec: lec[1], local_lec: lec[2],
                    };
                    let merged = join_fn_effects(&self.fn_effects[u], &eff);
                    if merged != self.fn_effects[u] {
                        self.fn_effects[u] = merged;
                        changed = true;
                    }
                }
                if !changed { break; }
            }
        }
    }

    fn throws(st: &FlowState, kind: &str) -> bool {
        matches!(kind, "cmdlet" | "script") || (st.eff_nat(None) && st.eff_eap(None) == "stop")
    }

    fn emit(&mut self, line: u32, kind: &str, gate: &str, fn_name: &str, statement: &str) {
        self.out.push(BypassHit {
            line,
            kind: kind.to_owned(),
            gate: gate.to_owned(),
            enclosing_function: fn_name.to_owned(),
            statement: statement.to_owned(),
            rule: "goodfence-gate-bypass-added".to_owned(),
        });
    }

    fn classify_call(&self, h: &Token, args: &[&Token], vl: &HashMap<String, usize>, vs: Option<usize>) -> Option<(&'static str, String)> {
        if let Some(fidx) = self.lookup_fn(Some(h), vl, vs) {
            let k = self.graph.kinds[fidx];
            return (!k.is_empty()).then(|| (k, cmd_name(Some(h))));
        }
        classify_builtin_gate(h, args, self.extra_gates)
    }

    pub(crate) fn run(mut self) -> Result<Vec<BypassHit>, PwshLimit> {
        let mut st = FlowState::new(vec![
            ScopeFrame { eap: Some("default".to_owned()), nat: Some(false), saved: HashMap::new() },
            ScopeFrame::default(),
        ]);
        let (mut vl, mut eg, mut rg) = (HashMap::new(), HashMap::new(), HashMap::new());
        let mut env = WalkEnv::new(&mut st, &mut vl, None, None, &mut eg, &mut rg);
        let ctx = WalkCtx { allow_reg: true, depth: 0, trap_line: None, emit: true, in_loop: false, vis_step: None };
        self.walk(self.root, &mut env, ctx, None)?;
        let mut seen: BTreeMap<(u32, String, String, String), BypassHit> = BTreeMap::new();
        for hit in self.out {
            seen.entry((hit.line, hit.kind.clone(), hit.gate.clone(), hit.enclosing_function.clone())).or_insert(hit);
        }
        let mut res: Vec<BypassHit> = seen.into_values().collect();
        res.sort_by(|a, b| {
            (a.line, &a.kind, &a.gate, &a.enclosing_function, &a.statement, &a.rule)
                .cmp(&(b.line, &b.kind, &b.gate, &b.enclosing_function, &b.statement, &b.rule))
        });
        Ok(res)
    }

    fn walk_params(&mut self, par_tok: &'a Token, env: &mut WalkEnv<'_>, ctx: WalkCtx, mut pend: Option<Pend>) -> Result<Option<Pend>, PwshLimit> {
        let non_nl: Vec<&'a Token> = par_tok.kids.as_deref().unwrap_or(&[]).iter().filter(|t| t.k != TokKind::Nl).collect();
        let sub_ctx = WalkCtx { allow_reg: false, depth: ctx.depth + 1, trap_line: None, emit: ctx.emit, in_loop: false, vis_step: ctx.vis_step };
        for chunk in split_tokens(&non_nl, &[","]).0 {
            if !chunk.is_empty() {
                if sub_ctx.depth > MAX_DEPTH {
                    if sub_ctx.emit { return Err(PwshLimit { cause: "powershell-nesting", line: chunk[0].line }); }
                    continue;
                }
                let mut sub_env = WalkEnv::new(env.st, env.vis_local, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), env.err_gates, env.res_gates);
                pend = self.walk_one(&chunk, &mut sub_env, sub_ctx, None, pend)?;
            }
        }
        Ok(pend)
    }

    fn walk(&mut self, seq: &'a [Token], env: &mut WalkEnv<'_>, ctx: WalkCtx, mut pend: Option<Pend>) -> Result<Option<Pend>, PwshLimit> {
        if ctx.depth > MAX_DEPTH {
            return if ctx.emit { Err(PwshLimit { cause: "powershell-nesting", line: seq.first().map_or(1, |t| t.line) }) } else { Ok(None) };
        }
        let tr = if ctx.emit { find_trap(seq).or(ctx.trap_line) } else { None };
        for orig_z in group_stmts(seq) {
            pend = self.walk_one(&orig_z, env, ctx, tr, pend)?;
        }
        Ok(pend)
    }

    fn walk_one(&mut self, orig_z: &[&'a Token], env: &mut WalkEnv<'_>, ctx: WalkCtx, tr: Option<u32>, mut pend: Option<Pend>) -> Result<Option<Pend>, PwshLimit> {
        crate::pwsh::lex_match::work(1);
        let (mut z, mut is_void) = strip_leading_cast(orig_z);
        if z.is_empty() {
            return Ok(pend);
        }
        if z.len() == 1 && z[0].k == TokKind::Grp && matches!(z[0].op.as_str(), "(" | "$(" | "@(") {
            let c0 = env.st.cap;
            if is_void { env.st.cap = false; }
            pend = self.walk(z[0].kids.as_deref().unwrap_or(&[]), env, ctx.step(ctx.allow_reg, tr, ctx.emit, ctx.in_loop), pend)?;
            env.st.cap = c0;
            return Ok(pend);
        }
        let mut kw = if z[0].k == TokKind::Kw { z[0].v.as_str() } else { "" };
        if matches!(kw, "function" | "filter" | "workflow") {
            let body = z.iter().copied().find(|t| t.k == TokKind::Grp && t.op == "{");
            if ctx.emit && let Some(b) = body {
                let mut child_st = env.st.clone();
                child_st.frames.push(ScopeFrame::default());
                child_st.fn_name = z.get(1).map(|t| strip_scope_prefix(&py_lower(&t.v)).to_owned()).unwrap_or_default();
                child_st.cap = false;
                let fstep = self.graph.by_body_s.get(&b.s).map(|&fi| self.graph.fn_vis_step[fi]).or(ctx.vis_step);
                let par_g = z.iter().copied().find(|t| t.k == TokKind::Grp && t.op == "(" && t.s < b.s);
                let (mut c_eg, mut c_rg, mut c_vl) = (HashMap::new(), HashMap::new(), HashMap::new());
                let mut child_env = WalkEnv::new(&mut child_st, &mut c_vl, None, None, &mut c_eg, &mut c_rg);
                let fctx = WalkCtx { allow_reg: true, depth: ctx.depth, trap_line: None, emit: true, in_loop: false, vis_step: fstep };
                let c_pend = if let Some(pg) = par_g {
                    self.walk_params(pg, &mut child_env, fctx, None)?
                } else {
                    None
                };
                self.walk(b.kids.as_deref().unwrap_or(&[]), &mut child_env, fctx.step(true, None, true, false), c_pend)?;
            }
            if ctx.allow_reg && let Some(b) = body && let Some(&fidx) = self.graph.by_body_s.get(&b.s) {
                env.vis_local.insert(self.graph.fdefs[fidx].clean_lower.clone(), fidx);
            }
            return Ok(pend);
        }
        if kw == "trap" {
            return Ok(pend);
        }
        if kw == "param" {
            if let Some(pg) = z.iter().copied().find(|t| t.k == TokKind::Grp && t.op == "(") {
                pend = self.walk_params(pg, env, ctx, pend)?;
            }
            return Ok(pend);
        }
        if is_block_kw(kw) {
            if let Some(blk) = z.iter().copied().find(|t| t.k == TokKind::Grp && t.op == "{") {
                pend = self.walk(blk.kids.as_deref().unwrap_or(&[]), env, ctx.step(ctx.allow_reg, tr, ctx.emit, ctx.in_loop), pend)?;
            }
            return Ok(pend);
        }
        let mut text_cache: Option<Rc<str>> = None;
        let get_text = |cache: &mut Option<Rc<str>>| -> Rc<str> {
            Rc::clone(cache.get_or_insert_with(|| Rc::from(norm_stmt_tokens(orig_z).join(" "))))
        };
        let lec = lec_target(&z);
        if let Some(lo) = env.lec_out.as_deref_mut() && !lec.is_empty() {
            lo[if lec == "global" { 0 } else { 2 }] = true;
        }
        if ctx.emit {
            if pend.is_some() && lec.is_empty() && !matches!(kw, "if" | "try" | "switch") && reads_status(&self.guard, orig_z) {
                pend = None;
            }
            if let Some((ref pg, pline, ref pstmt)) = pend {
                if kw == "exit" {
                    if exit_is_zero(&z[1..]) {
                        let ct = get_text(&mut text_cache);
                        let comb = if pstmt.is_empty() { ct.to_string() } else { format!("{pstmt} ; {ct}") };
                        self.emit(pline, "exit-0", pg, &env.st.fn_name, &comb);
                    }
                    pend = None;
                } else if !lec.is_empty() && (lec == "global" || env.st.fn_name.is_empty()) {
                    let ct = get_text(&mut text_cache);
                    let comb = if pstmt.is_empty() { ct.to_string() } else { format!("{pstmt} ; {ct}") };
                    self.emit(pline, "status-reset", pg, &env.st.fn_name, &comb);
                    pend = None;
                } else if matches!(kw, "throw" | "return") {
                    pend = None;
                }
            }
        }
        let (assign_targets, chain_rhs) = extract_assign_chain(&z);
        for (sc, bv) in assign_targets.iter().rev() {
            apply_var_write(sc, bv, &chain_rhs, env.st, env.lec_out.as_deref_mut());
        }
        let mut assign_cap = false;
        if !assign_targets.is_empty() {
            assign_cap = ctx.emit && !is_void && assign_targets.iter().any(|(_, b)| b != "null" && self.guard.contains(b));
            let (rhs, rhs_void) = strip_leading_cast(&chain_rhs);
            if rhs.first().is_some_and(|t| t.k == TokKind::Kw && is_ctrl_kw(&t.v)) {
                z = rhs;
                kw = z[0].v.as_str();
                assign_cap = false;
                is_void = rhs_void;
            } else if rhs.len() == 1 && rhs[0].k == TokKind::Grp && matches!(rhs[0].op.as_str(), "(" | "$(" | "@(") {
                let c0 = env.st.cap;
                env.st.cap = if is_void || rhs_void { false } else { c0 || assign_cap };
                pend = self.walk(rhs[0].kids.as_deref().unwrap_or(&[]), env, ctx.step(ctx.allow_reg, tr, ctx.emit, ctx.in_loop), pend)?;
                env.st.cap = c0;
                return Ok(pend);
            } else if rhs.len() == 1 && rhs[0].k == TokKind::Grp && rhs[0].op == "{" {
                if ctx.emit {
                    let (mut ds, mut dvl, mut deg, mut drg) = (env.st.clone(), env.vis_local.clone(), HashMap::new(), HashMap::new());
                    ds.frames.push(ScopeFrame::default());
                    ds.cap = false;
                    let mut denv = WalkEnv::new(&mut ds, &mut dvl, env.gate_log.as_deref_mut(), None, &mut deg, &mut drg);
                    self.walk(rhs[0].kids.as_deref().unwrap_or(&[]), &mut denv, ctx.step(true, None, true, false), None)?;
                }
                return Ok(pend);
            }
        } else if let Some(eq) = find_assign_eq(&z) && z[0].k == TokKind::Var {
            assign_cap = ctx.emit && !is_void && z[..eq].iter().filter(|t| t.k == TokKind::Var).any(|t| {
                let b = var_scope(&t.v).1;
                b != "null" && self.guard.contains(&b)
            });
        }
        if kw == "if" { return self.walk_if(&z, env, ctx, tr, pend); }
        if kw == "try" { return self.walk_try(&z, orig_z, env, ctx, tr, pend); }
        if kw == "switch" { return self.walk_switch(&z, env, ctx, tr, pend); }
        if matches!(kw, "foreach" | "for" | "while" | "until" | "do") { return self.walk_loop(&z, kw, env, ctx, tr, pend); }
        let max_status_s: Option<usize> = if ctx.emit {
            z.iter().rev().find(|&&t| flat_token_refs(&[t]).iter().any(|x| x.status)).map(|t| t.s)
        } else {
            None
        };
        let (parts, seps) = split_tokens(&z, BOOL_OPS);
        let last_or = seps.iter().rposition(|sep| *sep == "||");
        let mut captured = None;
        for (pi, pp) in parts.iter().enumerate() {
            let pipe = split_tokens(pp, SINGLE_PIPE).0;
            let pipe_discard = pipe.last().is_none_or(|p| is_log_cmd(&cmd_name(cmd_head(p).0)));
            for (qi, p) in pipe.iter().enumerate() {
                crate::pwsh::lex_match::work(1);
                let (p_stripped, p_void) = strip_leading_cast(p);
                let p_cap = !is_void && !p_void && (env.st.cap || assign_cap || (qi + 1 < pipe.len() && !pipe_discard));
                if p_stripped.len() == 1 && p_stripped[0].k == TokKind::Grp && matches!(p_stripped[0].op.as_str(), "(" | "$(" | "@(") && unwrap_single_cmd_group(&p_stripped).is_none() {
                    let c0 = env.st.cap;
                    env.st.cap = p_cap;
                    pend = self.walk(p_stripped[0].kids.as_deref().unwrap_or(&[]), env, ctx.step(ctx.allow_reg, tr, ctx.emit, ctx.in_loop), pend)?;
                    env.st.cap = c0;
                    continue;
                }
                let (head_tok, args, inv) = cmd_head(p);
                let n = cmd_name(head_tok);
                if is_set_var_cmd(&n) && let Some((bv, sc, vt)) = parse_set_var(&n, &args) {
                    apply_var_write(&sc, &bv, &vt, env.st, env.lec_out.as_deref_mut());
                }
                if let Some(fidx) = self.lookup_fn(head_tok, env.vis_local, ctx.vis_step) {
                    let eff = self.fn_effects[fidx].clone();
                    apply_effects(env.st, &eff, inv == ".", env.lec_out.as_deref_mut());
                    if ctx.emit && let Some((ref pg, pline, ref pstmt)) = pend && (eff.global_lec || eff.script_lec || (inv == "." && eff.local_lec)) {
                        let ct = get_text(&mut text_cache);
                        let comb = if pstmt.is_empty() { ct.to_string() } else { format!("{pstmt} ; {ct}") };
                        self.emit(pline, "status-reset", pg, &env.st.fn_name, &comb);
                        pend = None;
                    }
                }
                if ctx.emit && let Some(h) = head_tok && let Some((kind, gid)) = self.classify_call(h, &args, env.vis_local, ctx.vis_step) {
                    if let Some(gl) = env.gate_log.as_deref_mut() {
                        gl.push((gid.clone(), Self::throws(env.st, kind)));
                    }
                    let mut cap = p_cap;
                    if let Some(ev) = args.windows(2).find(|w| w[0].k == TokKind::Par && (w[0].v == "ev" || w[0].v.starts_with("errorv"))).map(|w| w[1]) {
                        let evn = py_lower(ev.v.trim_start_matches('+'));
                        if self.guard.contains(&evn) {
                            cap = true;
                            env.err_gates.insert(evn, (gid.clone(), h.line, get_text(&mut text_cache)));
                        }
                    }
                    if kind == "cmdlet" && assign_cap {
                        for (_, bv) in &assign_targets {
                            if bv != "null" && self.guard.contains(bv) {
                                env.res_gates.insert(bv.clone(), (gid.clone(), h.line, get_text(&mut text_cache)));
                            }
                        }
                    }
                    if !matches!(kind, "native" | "wrapped") && !cap {
                        for (q, x) in args.iter().enumerate() {
                            if x.k == TokKind::Par && is_ea(&x.v) && let Some(&v) = args.get(q + 1) {
                                let ec = ea_value(&[v]);
                                if ec == "silent" {
                                    let ct = get_text(&mut text_cache);
                                    self.emit(h.line, "ea-silent", &gid, &env.st.fn_name, &ct);
                                } else if ec == "unknown" && (v.dyn_val || v.k == TokKind::Grp) {
                                    let ct = get_text(&mut text_cache);
                                    self.emit(h.line, "ea-dynamic", &gid, &env.st.fn_name, &ct);
                                }
                            }
                        }
                    }
                    let own = args.iter().any(|x| x.k == TokKind::Par && is_ea(&x.v));
                    if env.st.eff_eap(None) == "silent" && !own && !cap && (!matches!(kind, "native" | "wrapped" | "custom") || env.st.eff_nat(None)) {
                        let ct = get_text(&mut text_cache);
                        self.emit(h.line, "eap-silent", &gid, &env.st.fn_name, &ct);
                    }
                    if tr.is_some() && Self::throws(env.st, kind) {
                        let ct = get_text(&mut text_cache);
                        self.emit(h.line, "trap", &gid, &env.st.fn_name, &ct);
                    }
                    if pi + 1 < parts.len() && seps[pi] == "||" && kind != "wrapped" && resets_status(&parts[pi + 1], 0) {
                        let ct = get_text(&mut text_cache);
                        self.emit(h.line, "or-noop", &gid, &env.st.fn_name, &ct);
                    } else if kind != "cmdlet" && !Self::throws(env.st, "native") && last_or.is_none_or(|last| last < pi) && max_status_s.is_none_or(|ms| ms <= h.s) {
                        pend = Some((gid, h.line, get_text(&mut text_cache)));
                    }
                }
                let walk_list: &[&'a Token] = if p_stripped.len() == 1 && p_stripped[0].k == TokKind::Grp && matches!(p_stripped[0].op.as_str(), "(" | "$(" | "@(") {
                    &args
                } else {
                    p
                };
                for &tok in walk_list {
                    let mut kids_lists: Vec<&'a [Token]> = Vec::new();
                    if let Some(kids) = tok.kids.as_deref() { kids_lists.push(kids); }
                    for sub in &tok.subs {
                        if let Some(kids) = sub.kids.as_deref() { kids_lists.push(kids); }
                    }
                    for klist in kids_lists {
                        let c0 = env.st.cap;
                        if tok.k == TokKind::Grp && tok.op == "{" {
                            let is_head = head_tok.is_some_and(|h| std::ptr::eq(h, tok));
                            if is_deferred_sb_cmd(&n) {
                                if ctx.emit {
                                    let (mut ds, mut dvl, mut deg, mut drg) = (env.st.clone(), env.vis_local.clone(), HashMap::new(), HashMap::new());
                                    ds.frames.push(ScopeFrame::default());
                                    ds.cap = false;
                                    let mut denv = WalkEnv::new(&mut ds, &mut dvl, env.gate_log.as_deref_mut(), None, &mut deg, &mut drg);
                                    self.walk(klist, &mut denv, ctx.step(true, None, true, false), None)?;
                                }
                            } else if (inv == "." && is_head) || matches!(n.as_str(), "foreach-object" | "%" | "foreach" | "where-object" | "?" | "where" | "measure-command") {
                                env.st.cap = false;
                                let sub_loop = ctx.in_loop || matches!(n.as_str(), "foreach-object" | "%" | "foreach" | "where-object" | "?" | "where");
                                pend = self.walk(klist, env, ctx.step(ctx.allow_reg, tr, ctx.emit, sub_loop), pend)?;
                                env.st.cap = c0;
                            } else if (inv == "&" && is_head) || is_inline_sb_cmd(&n) {
                                env.st.frames.push(ScopeFrame::default());
                                env.st.cap = false;
                                let mut cvl = env.vis_local.clone();
                                let mut cenv = WalkEnv::new(env.st, &mut cvl, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), env.err_gates, env.res_gates);
                                pend = self.walk(klist, &mut cenv, ctx.step(true, tr, ctx.emit, ctx.in_loop), pend)?;
                                env.st.frames.pop();
                                env.st.cap = c0;
                            } else {
                                env.st.frames.push(ScopeFrame::default());
                                env.st.cap = false;
                                let (mut cvl, mut deg, mut drg) = (env.vis_local.clone(), HashMap::new(), HashMap::new());
                                let mut cenv = WalkEnv::new(env.st, &mut cvl, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), &mut deg, &mut drg);
                                self.walk(klist, &mut cenv, ctx.step(true, tr, ctx.emit, false), None)?;
                                env.st.frames.pop();
                                env.st.cap = c0;
                            }
                        } else if tok.op == "@{" {
                            if ctx.emit {
                                let mut ch = env.st.clone();
                                ch.cap = true;
                                let mut cenv = WalkEnv::new(&mut ch, env.vis_local, env.gate_log.as_deref_mut(), None, env.err_gates, env.res_gates);
                                self.walk(klist, &mut cenv, ctx.step(false, tr, true, ctx.in_loop), None)?;
                            }
                        } else if ctx.emit {
                            env.st.cap = !is_void && !p_void && (c0 || *captured.get_or_insert_with(|| arg_captured(&z, assign_cap)));
                            let inner = self.walk(klist, env, ctx.step(false, tr, true, ctx.in_loop), pend.clone())?;
                            env.st.cap = c0;
                            if inner.is_some() { pend = inner; }
                        }
                    }
                }
            }
        }
        Ok(pend)
    }

    fn walk_if(&mut self, z: &[&'a Token], env: &mut WalkEnv<'_>, ctx: WalkCtx, tr: Option<u32>, mut pend: Option<Pend>) -> Result<Option<Pend>, PwshLimit> {
        let mut entry = env.st.clone();
        let (mut joined, mut always, mut has_else) = (None::<FlowState>, false, false);
        let mut prev_succ_gate: Option<Pend> = None;
        let (mut checked_status, mut new_pend) = (false, None::<Pend>);
        for (cond, body) in split_if_branches(z) {
            if let Some(c) = cond {
                let c0 = entry.cap;
                entry.cap = true;
                let mut cenv = WalkEnv::new(&mut entry, env.vis_local, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), env.err_gates, env.res_gates);
                let cp = self.walk(c.kids.as_deref().unwrap_or(&[]), &mut cenv, ctx.step(false, tr, ctx.emit, ctx.in_loop), None)?;
                entry.cap = c0;
                if ctx.emit && cp.is_some() { new_pend = cp; }
            }
            if always { continue; }
            let truth = if cond.is_none() { "unknown" } else { cond_truth(cond) };
            if truth == "false" { continue; }
            has_else |= cond.is_none();
            let err_keys: HashSet<String> = env.err_gates.keys().cloned().collect();
            let res_keys: HashSet<String> = env.res_gates.keys().cloned().collect();
            let (cls, src) = if cond.is_none() {
                (if prev_succ_gate.is_some() { "failure" } else { "other" }, "prev".to_owned())
            } else {
                classify_cond_branch(cond, &err_keys, &res_keys)
            };
            let active: Option<Pend> = if src == "prev" {
                prev_succ_gate.clone()
            } else if src == "status" {
                pend.clone()
            } else if let Some(k) = src.strip_prefix("err:") {
                env.err_gates.get(k).cloned()
            } else if let Some(k) = src.strip_prefix("res:") {
                env.res_gates.get(k).cloned()
            } else {
                None
            };
            prev_succ_gate = if cls == "success" { active.clone() } else { None };
            let bkids = body.kids.as_deref().unwrap_or(&[]);
            let bs = group_stmts(bkids);
            if src == "status" && bs.iter().any(|q| !is_discard_stmt(q, 0)) { checked_status = true; }
            let b_pend = if cls == "failure" && active.is_some() {
                active
            } else if matches!(cls, "success" | "specific") {
                None
            } else {
                pend.clone()
            };
            let mut br = entry.clone();
            br.cap = false;
            let (mut beg, mut brg) = (env.err_gates.clone(), env.res_gates.clone());
            let mut benv = WalkEnv::new(&mut br, env.vis_local, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), &mut beg, &mut brg);
            let inner = self.walk(bkids, &mut benv, ctx.step(false, tr, ctx.emit, ctx.in_loop), b_pend.clone())?;
            if ctx.emit && inner.is_some() && (b_pend.is_none() || inner != b_pend) { new_pend = inner; }
            if bs.iter().any(|q| reads_status(&self.guard, q)) { checked_status = true; }
            joined = Some(match joined { None => br, Some(prev) => join_states(&prev, &br) });
            always = truth == "true";
        }
        if !always && !has_else {
            joined = Some(match joined { None => entry, Some(prev) => join_states(&prev, &entry) });
        }
        if let Some(j) = joined { env.st.frames = j.frames; }
        if ctx.emit {
            pend = if new_pend.is_some() { new_pend } else if checked_status { None } else { pend };
        }
        Ok(pend)
    }

    fn walk_try(&mut self, z: &[&'a Token], orig_z: &[&'a Token], env: &mut WalkEnv<'_>, ctx: WalkCtx, tr: Option<u32>, mut pend: Option<Pend>) -> Result<Option<Pend>, PwshLimit> {
        let mut text_cache: Option<Rc<str>> = None;
        let entry = env.st.clone();
        let (tb, handlers) = split_try_parts(z);
        let mut try_st = entry.clone();
        try_st.cap = false;
        let mut inner_log: Vec<(String, bool)> = Vec::new();
        let mut try_pend = pend.clone();
        if let Some(b) = tb {
            let mut tenv = WalkEnv::new(&mut try_st, env.vis_local, if ctx.emit { Some(&mut inner_log) } else { None }, env.lec_out.as_deref_mut(), env.err_gates, env.res_gates);
            try_pend = self.walk(b.kids.as_deref().unwrap_or(&[]), &mut tenv, ctx.step(false, tr, ctx.emit, ctx.in_loop), pend.clone())?;
        }
        if ctx.emit && let Some(gl) = env.gate_log.as_deref_mut() { gl.extend(inner_log.iter().cloned()); }
        let throwing: Vec<&str> = inner_log.iter().filter(|(_, th)| *th).map(|(g, _)| g.as_str()).collect();
        let (mut after, mut out_pend) = (try_st.clone(), try_pend);
        for (hk, blk) in handlers {
            let bkids = blk.kids.as_deref().unwrap_or(&[]);
            if hk == "catch" {
                if ctx.emit && !throwing.is_empty() && group_stmts(bkids).iter().all(|x| is_noop(x, 0, ctx.in_loop)) {
                    let ct = Rc::clone(text_cache.get_or_insert_with(|| Rc::from(norm_stmt_tokens(orig_z).join(" "))));
                    self.emit(z[0].line, "empty-catch", throwing[0], &env.st.fn_name, &ct);
                }
                let mut cs = join_states(&entry, &try_st);
                cs.cap = false;
                let (mut ceg, mut crg) = (env.err_gates.clone(), env.res_gates.clone());
                let mut cenv = WalkEnv::new(&mut cs, env.vis_local, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), &mut ceg, &mut crg);
                let inner = self.walk(bkids, &mut cenv, ctx.step(false, tr, ctx.emit, ctx.in_loop), None)?;
                if ctx.emit && inner.is_some() { out_pend = inner; }
                after = join_states(&after, &cs);
            } else {
                let had_mask = ctx.emit && !inner_log.is_empty() && body_has_mask(bkids, false, 0);
                if had_mask {
                    let ct = Rc::clone(text_cache.get_or_insert_with(|| Rc::from(norm_stmt_tokens(orig_z).join(" "))));
                    self.emit(z[0].line, "finally-exit", &inner_log[0].0, &env.st.fn_name, &ct);
                }
                after.cap = false;
                let mut fenv = WalkEnv::new(&mut after, env.vis_local, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), env.err_gates, env.res_gates);
                out_pend = self.walk(bkids, &mut fenv, ctx.step(false, tr, ctx.emit, ctx.in_loop), if had_mask { None } else { out_pend })?;
            }
        }
        env.st.frames = after.frames;
        if ctx.emit { pend = out_pend; }
        Ok(pend)
    }

    fn walk_switch(&mut self, z: &[&'a Token], env: &mut WalkEnv<'_>, ctx: WalkCtx, tr: Option<u32>, mut pend: Option<Pend>) -> Result<Option<Pend>, PwshLimit> {
        for &tok in z {
            if tok.k == TokKind::Grp && tok.op == "(" {
                let c0 = env.st.cap;
                env.st.cap = true;
                let cp = self.walk(tok.kids.as_deref().unwrap_or(&[]), env, ctx.step(false, tr, ctx.emit, ctx.in_loop), None)?;
                env.st.cap = c0;
                if ctx.emit && cp.is_some() { pend = cp; }
            }
        }
        if let Some(sb) = z.iter().copied().find(|t| t.k == TokKind::Grp && t.op == "{") {
            let entry = env.st.clone();
            let (mut joined, mut has_def, mut out_pend) = (None::<FlowState>, false, pend.clone());
            for tok in sb.kids.as_deref().unwrap_or(&[]) {
                if matches!(tok.k, TokKind::Word | TokKind::Id) && tok.v.eq_ignore_ascii_case("default") {
                    has_def = true;
                } else if tok.k == TokKind::Grp && tok.op == "{" {
                    let mut br = entry.clone();
                    br.cap = false;
                    let (mut beg, mut brg) = (env.err_gates.clone(), env.res_gates.clone());
                    let mut benv = WalkEnv::new(&mut br, env.vis_local, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), &mut beg, &mut brg);
                    let inner = self.walk(tok.kids.as_deref().unwrap_or(&[]), &mut benv, ctx.step(false, tr, ctx.emit, true), pend.clone())?;
                    if ctx.emit && inner.is_some() { out_pend = inner; }
                    joined = Some(match joined { None => br, Some(prev) => join_states(&prev, &br) });
                }
            }
            if !has_def {
                joined = Some(match joined { None => entry, Some(prev) => join_states(&prev, &entry) });
            }
            if let Some(j) = joined { env.st.frames = j.frames; }
            if ctx.emit { pend = out_pend; }
        }
        Ok(pend)
    }

    fn walk_loop(&mut self, z: &[&'a Token], kw: &str, env: &mut WalkEnv<'_>, ctx: WalkCtx, tr: Option<u32>, mut pend: Option<Pend>) -> Result<Option<Pend>, PwshLimit> {
        for &tok in z {
            if tok.k == TokKind::Grp && tok.op == "(" {
                let c0 = env.st.cap;
                env.st.cap = true;
                let cp = self.walk(tok.kids.as_deref().unwrap_or(&[]), env, ctx.step(false, tr, ctx.emit, ctx.in_loop), None)?;
                env.st.cap = c0;
                if ctx.emit && cp.is_some() { pend = cp; }
            }
        }
        let (entry, mut body_st) = (env.st.clone(), env.st.clone());
        for &tok in z {
            if tok.k == TokKind::Grp && tok.op == "{" {
                body_st.cap = false;
                let mut benv = WalkEnv::new(&mut body_st, env.vis_local, env.gate_log.as_deref_mut(), env.lec_out.as_deref_mut(), env.err_gates, env.res_gates);
                let inner = self.walk(tok.kids.as_deref().unwrap_or(&[]), &mut benv, ctx.step(false, tr, ctx.emit, true), pend.clone())?;
                if ctx.emit && inner.is_some() { pend = inner; }
            }
        }
        env.st.frames = if kw == "do" { body_st.frames } else { join_states(&entry, &body_st).frames };
        Ok(pend)
    }
}

pub fn analyze_gates_and_functions(
    root: &[Token],
    config: &ScriptConfig,
) -> Result<(Vec<FunctionSpan>, Vec<BypassHit>), PwshLimit> {
    let extra_gates = parse_extra_gates(config);
    let (graph, spans) = extract_functions(root, &extra_gates);
    let bypasses = FlowAnalyzer::new(&graph, root, &extra_gates).run()?;
    Ok((spans, bypasses))
}
