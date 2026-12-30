#![forbid(unsafe_code)]
//! PowerShell function extraction, classification, and function-effect definitions.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use crate::authority::script::FunctionSpan;
use crate::blake2s::blake2s;
use crate::facts_types::Statement;
use crate::pwsh::lex::{MAX_DEPTH, TokKind, Token};
use crate::pwsh::literal::{
    cond_truth, ea_value, exit_is_zero, live_if_branches, nat_pref_is_true, var_scope,
    var_scope_qual,
};
use crate::pwsh::util::{
    PIPE_OPS, cmd_head, cmd_name, flat_token_refs, group_stmts, has_gate_stem, head_kw,
    is_gate_cmdlet, is_qualified_cmd, is_sub_gate, is_sub_root, is_sys_bin_test, is_tool,
    iter_stmts, match_extra_gate, py_lower, single_group_kids, split_tokens, strip_known_ext,
    strip_leading_cast, strip_scope_prefix, token_lists, unwrap_expr_toks,
};

const INF_STEP: usize = 1_000_000_000;

#[derive(Clone, Default)]
pub struct ScopeFrame {
    pub eap: Option<String>,
    pub nat: Option<bool>,
    pub saved: HashMap<String, String>,
}

#[derive(Clone)]
pub struct FlowState {
    pub frames: Vec<ScopeFrame>,
    pub fn_name: String,
    pub cap: bool,
}

impl FlowState {
    pub fn new(frames: Vec<ScopeFrame>) -> Self {
        Self {
            frames,
            fn_name: String::new(),
            cap: false,
        }
    }

    pub fn eff_eap(&self, up_to: Option<usize>) -> &str {
        let hi = up_to.unwrap_or_else(|| self.frames.len().saturating_sub(1));
        for i in (0..=hi.min(self.frames.len().saturating_sub(1))).rev() {
            if let Some(ref e) = self.frames[i].eap {
                return e.as_str();
            }
        }
        "default"
    }

    pub fn eff_nat(&self, up_to: Option<usize>) -> bool {
        let hi = up_to.unwrap_or_else(|| self.frames.len().saturating_sub(1));
        for i in (0..=hi.min(self.frames.len().saturating_sub(1))).rev() {
            if let Some(n) = self.frames[i].nat {
                return n;
            }
        }
        false
    }

    pub fn eff_saved(&self, up_to: usize, var: &str) -> &str {
        for i in (0..=up_to.min(self.frames.len().saturating_sub(1))).rev() {
            if let Some(v) = self.frames[i].saved.get(var) {
                return v.as_str();
            }
        }
        ""
    }

    pub fn lookup_saved(&self, var: &str, qual: &str) -> &str {
        match qual {
            "global" => self
                .frames
                .first()
                .and_then(|f| f.saved.get(var))
                .map_or("", String::as_str),
            "script" => self
                .frames
                .get(1)
                .and_then(|f| f.saved.get(var))
                .map_or("", String::as_str),
            "local" | "private" => self
                .frames
                .last()
                .and_then(|f| f.saved.get(var))
                .map_or("", String::as_str),
            _ => self.eff_saved(self.frames.len().saturating_sub(1), var),
        }
    }

    pub fn scope_idx(&self, scope: &str) -> usize {
        let last = self.frames.len().saturating_sub(1);
        if scope == "global" {
            0
        } else if scope == "script" {
            usize::from(self.frames.len() > 1)
        } else if let Some(rest) = scope.strip_prefix("up:") {
            let k: usize = rest.parse().unwrap_or(0);
            last.saturating_sub(k)
        } else {
            last
        }
    }

    pub fn set_eap(&mut self, scope: &str, val: String) {
        let idx = self.scope_idx(scope);
        let is_silent = val == "silent";
        if let Some(f) = self.frames.get_mut(idx) {
            f.eap = Some(val);
        }
        if idx == 0
            && is_silent
            && self.frames.len() > 1
            && self.frames[1].eap.as_deref() != Some("silent")
        {
            self.frames[1].eap = None;
        }
    }

    pub fn set_nat(&mut self, scope: &str, val: bool) {
        let idx = self.scope_idx(scope);
        if let Some(f) = self.frames.get_mut(idx) {
            f.nat = Some(val);
        }
    }

    pub fn set_saved(&mut self, scope: &str, var: String, val: String) {
        let idx = self.scope_idx(scope);
        if let Some(f) = self.frames.get_mut(idx) {
            f.saved.insert(var, val);
        }
    }
}

pub fn join_states(a: &FlowState, b: &FlowState) -> FlowState {
    let count = a.frames.len().min(b.frames.len());
    let mut frames = Vec::with_capacity(count);
    for i in 0..count {
        let (fa, fb) = (&a.frames[i], &b.frames[i]);
        let je = if fa.eap == fb.eap {
            fa.eap.clone()
        } else if a.eff_eap(Some(i)) == "silent" || b.eff_eap(Some(i)) == "silent" {
            Some("silent".to_owned())
        } else {
            Some("unknown".to_owned())
        };
        let jn = if fa.nat == fb.nat {
            fa.nat
        } else {
            Some(a.eff_nat(Some(i)) && b.eff_nat(Some(i)))
        };
        let mut keys: HashSet<&str> = HashSet::new();
        for k in fa.saved.keys() {
            keys.insert(k.as_str());
        }
        for k in fb.saved.keys() {
            keys.insert(k.as_str());
        }
        let mut js = HashMap::new();
        for k in keys {
            let (va, vb) = (a.eff_saved(i, k), b.eff_saved(i, k));
            let val = if va == vb {
                va
            } else if va == "silent" || vb == "silent" {
                "silent"
            } else {
                ""
            };
            js.insert(k.to_owned(), val.to_owned());
        }
        frames.push(ScopeFrame {
            eap: je,
            nat: jn,
            saved: js,
        });
    }
    FlowState {
        frames,
        fn_name: a.fn_name.clone(),
        cap: a.cap,
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct FnEffects {
    pub(crate) global_eap: Option<String>,
    pub(crate) global_nat: Option<bool>,
    pub(crate) script_eap: Option<String>,
    pub(crate) script_nat: Option<bool>,
    pub(crate) local_eap: Option<String>,
    pub(crate) local_nat: Option<bool>,
    pub(crate) global_lec: bool,
    pub(crate) script_lec: bool,
    pub(crate) local_lec: bool,
}

fn je_opt(x: &Option<String>, y: &Option<String>) -> Option<String> {
    if x == y {
        x.clone()
    } else if x.is_none() {
        y.clone()
    } else if y.is_none() {
        x.clone()
    } else if x.as_deref() == Some("silent") || y.as_deref() == Some("silent") {
        Some("silent".to_owned())
    } else {
        Some("unknown".to_owned())
    }
}

fn jn_opt(x: Option<bool>, y: Option<bool>) -> Option<bool> {
    if x == y {
        x
    } else if x.is_none() {
        y
    } else if y.is_none() {
        x
    } else {
        Some(x.unwrap_or(false) && y.unwrap_or(false))
    }
}

pub(crate) fn join_fn_effects(a: &FnEffects, b: &FnEffects) -> FnEffects {
    FnEffects {
        global_eap: je_opt(&a.global_eap, &b.global_eap),
        global_nat: jn_opt(a.global_nat, b.global_nat),
        script_eap: je_opt(&a.script_eap, &b.script_eap),
        script_nat: jn_opt(a.script_nat, b.script_nat),
        local_eap: je_opt(&a.local_eap, &b.local_eap),
        local_nat: jn_opt(a.local_nat, b.local_nat),
        global_lec: a.global_lec || b.global_lec,
        script_lec: a.script_lec || b.script_lec,
        local_lec: a.local_lec || b.local_lec,
    }
}

pub(crate) fn resolve_eap_rhs(st: &FlowState, rhs: &[&Token]) -> String {
    let ts = unwrap_expr_toks(rhs);
    if ts.len() == 1 && ts[0].k == TokKind::Var && ts[0].op.is_empty() {
        let (_, base, qual) = var_scope_qual(&ts[0].v);
        if base == "erroractionpreference" {
            return st.eff_eap(None).to_owned();
        }
        let sv = st.lookup_saved(&base, qual);
        return if !sv.is_empty() {
            sv.to_owned()
        } else if st.eff_eap(None) == "silent" {
            "silent".to_owned()
        } else {
            "unknown".to_owned()
        };
    }
    ea_value(rhs).to_owned()
}

pub(crate) fn apply_effects(
    st: &mut FlowState,
    eff: &FnEffects,
    dot: bool,
    lec_out: Option<&mut [bool; 3]>,
) {
    let list: [(&str, &Option<String>, Option<bool>); 3] = [
        ("global", &eff.global_eap, eff.global_nat),
        ("script", &eff.script_eap, eff.script_nat),
        ("local", &eff.local_eap, eff.local_nat),
    ];
    for (idx, (scope, eap, nat)) in list.iter().enumerate() {
        if idx == 2 && !dot {
            break;
        }
        if let Some(ev) = eap {
            let si = st.scope_idx(scope);
            if ev != "unknown" || st.eff_eap(Some(si)) != "silent" {
                st.set_eap(scope, ev.clone());
            }
        }
        if let Some(nv) = nat {
            st.set_nat(scope, *nv);
        }
    }
    if let Some(lo) = lec_out {
        lo[0] |= eff.global_lec;
        lo[1] |= eff.script_lec;
        if dot {
            lo[2] |= eff.local_lec;
        }
    }
}

pub(crate) fn apply_var_write(
    scope: &str,
    base: &str,
    rhs: &[&Token],
    st: &mut FlowState,
    lec_out: Option<&mut [bool; 3]>,
) {
    if base == "erroractionpreference" {
        let val = if rhs.is_empty() { "unknown".to_owned() } else { resolve_eap_rhs(st, rhs) };
        st.set_eap(scope, val);
    } else if base == "psnativecommanduseerroractionpreference" {
        st.set_nat(scope, nat_pref_is_true(rhs));
    } else if base == "lastexitcode" {
        if let Some(lo) = lec_out
            && exit_is_zero(rhs)
        {
            lo[if scope == "global" { 0 } else if scope == "script" { 1 } else { 2 }] = true;
        }
    } else if base != "null" {
        let mut un: Vec<&Token> = rhs.iter().copied().filter(|t| t.k != TokKind::Nl).collect();
        while let Some(kids) = single_group_kids(&un) {
            un = kids.iter().filter(|t| t.k != TokKind::Nl).collect();
        }
        if un.len() == 1
            && un[0].k == TokKind::Var
            && un[0].op.is_empty()
            && var_scope(&un[0].v).1 == "erroractionpreference"
        {
            st.set_saved(scope, base.to_owned(), st.eff_eap(None).to_owned());
        } else {
            let val = if !rhs.is_empty() && ea_value(rhs) == "silent" { "silent" } else { "" };
            st.set_saved(scope, base.to_owned(), val.to_owned());
        }
    }
}

pub(crate) fn lookup_top_def(
    top_defs: &HashMap<String, Vec<(usize, usize)>>,
    name: &str,
    max_step: usize,
) -> Option<usize> {
    top_defs
        .get(name)?
        .iter()
        .rev()
        .find(|(s, _)| *s <= max_step)
        .map(|(_, fidx)| *fidx)
}

fn tarjan_sccs(n: usize, callees: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut idx_c: usize = 0;
    let mut indices = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on_st = vec![false; n];
    let mut tstack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();
    for start in 0..n {
        if indices[start] != usize::MAX {
            continue;
        }
        let mut cstack: Vec<(usize, usize)> = vec![(start, 0)];
        indices[start] = idx_c;
        low[start] = idx_c;
        idx_c += 1;
        tstack.push(start);
        on_st[start] = true;
        while let Some((u, ei)) = cstack.last().copied() {
            if ei < callees[u].len() {
                if let Some(top) = cstack.last_mut() {
                    top.1 = ei + 1;
                }
                let v = callees[u][ei];
                if indices[v] == usize::MAX {
                    indices[v] = idx_c;
                    low[v] = idx_c;
                    idx_c += 1;
                    tstack.push(v);
                    on_st[v] = true;
                    cstack.push((v, 0));
                } else if on_st[v] && indices[v] < low[u] {
                    low[u] = indices[v];
                }
            } else {
                cstack.pop();
                if let Some(&(p, _)) = cstack.last()
                    && low[u] < low[p]
                {
                    low[p] = low[u];
                }
                if low[u] == indices[u] {
                    let mut comp = Vec::new();
                    while let Some(w) = tstack.pop() {
                        on_st[w] = false;
                        comp.push(w);
                        if w == u {
                            break;
                        }
                    }
                    sccs.push(comp);
                }
            }
        }
    }
    sccs
}

pub(crate) struct FuncDef<'a> {
    pub(crate) clean_lower: String,
    pub(crate) display_name: String,
    pub(crate) line: u32,
    pub(crate) end_line: u32,
    pub(crate) body: &'a Token,
}

pub(crate) fn classify_builtin_gate(
    head_tok: &Token,
    args: &[&Token],
    extra_gates: &[Vec<String>],
) -> Option<(&'static str, String)> {
    let n = cmd_name(Some(head_tok));
    let base = strip_known_ext(&n);
    if is_gate_cmdlet(&n) {
        return Some(("cmdlet", n));
    }
    let words: Vec<String> = args
        .iter()
        .filter(|x| matches!(x.k, TokKind::Word | TokKind::Str) && !x.v.starts_with('-'))
        .map(|x| py_lower(&x.v))
        .collect();
    let pars: Vec<&str> = args
        .iter()
        .filter(|x| x.k == TokKind::Par)
        .map(|x| x.v.as_str())
        .collect();
    if is_tool(base) {
        let is_ver = args.first().is_some_and(|a| {
            (a.k == TokKind::Par && a.v == "version")
                || (a.k == TokKind::Word && a.v.eq_ignore_ascii_case("--version"))
        });
        if is_ver {
            return None;
        }
        if base == "goodfence"
            && matches!(words.first().map(String::as_str), Some("init" | "doctor"))
        {
            return None;
        }
        return Some(("native", base.to_owned()));
    }
    if is_sub_root(base) {
        let sub_words: &[String] =
            if base == "cargo" && words.first().is_some_and(|w| w.starts_with('+')) {
                &words[1..]
            } else {
                &words
            };
        if let Some(w0) = sub_words.first()
            && is_sub_gate(base, w0)
        {
            return Some(("native", format!("{base} {w0}")));
        }
        if let Some(w0) = words.first() {
            if base.starts_with("py") && pars.contains(&"m") && is_tool(w0) {
                return Some(("native", w0.clone()));
            }
            if base.starts_with("py") {
                let tail = w0.replace('\\', "/");
                if has_gate_stem(tail.rsplit('/').next().unwrap_or("")) {
                    return Some(("native", w0.clone()));
                }
            }
            if matches!(base, "npm" | "pnpm" | "yarn")
                && w0 == "run"
                && let Some(w1) = words.get(1)
                && has_gate_stem(w1)
            {
                return Some(("native", format!("{base} run {w1}")));
            }
        }
        return match_extra_gate(head_tok, &n, base, sub_words, extra_gates);
    }
    if let Some(custom) = match_extra_gate(head_tok, &n, base, &words, extra_gates) {
        return Some(custom);
    }
    let has_path =
        head_tok.v.contains('/') || head_tok.v.contains('\\') || head_tok.v.contains("\0/");
    if has_path
        && !is_sys_bin_test(&head_tok.v)
        && has_gate_stem(base)
        && !head_tok.v.ends_with('\0')
    {
        return Some((
            if n.ends_with(".ps1") {
                "script"
            } else {
                "native"
            },
            base.to_owned(),
        ));
    }
    None
}

pub fn norm_stmt_tokens(stmt: &[&Token]) -> Vec<String> {
    let mut out = Vec::new();
    let mut first = true;
    for tok in flat_token_refs(stmt) {
        match tok.k {
            TokKind::Kw => out.push(tok.v.clone()),
            TokKind::Word => {
                out.push(if first && !tok.dyn_val {
                    py_lower(&tok.v)
                } else {
                    "S".to_owned()
                });
                first = false;
            }
            TokKind::Par => out.push(format!("-{}", tok.v)),
            TokKind::Str | TokKind::Redir => out.push("S".to_owned()),
            TokKind::Id => {
                let is_num = tok.v.chars().next().is_some_and(|c| c.is_ascii_digit());
                out.push(if is_num {
                    "N".to_owned()
                } else {
                    py_lower(&tok.v)
                });
            }
            TokKind::Var => out.push("$".to_owned()),
            TokKind::Grp => {
                out.push(tok.op.clone());
                first = true;
            }
            TokKind::Op | TokKind::Inv => out.push(tok.v.clone()),
            TokKind::Nl | TokKind::Sub => {}
        }
        if matches!(tok.k, TokKind::Op | TokKind::Kw)
            && matches!(tok.v.as_str(), "|" | "=" | "||" | "&&" | ";")
        {
            first = true;
        }
    }
    out
}

fn collect_func_stmts(body_kids: &[Token]) -> Vec<Statement> {
    let mut raw: Vec<(usize, Vec<&Token>)> = Vec::new();
    let mut stack: Vec<&[Token]> = vec![body_kids];
    while let Some(seq) = stack.pop() {
        for stmt in iter_stmts(seq) {
            let heads: Vec<&Token> = stmt
                .iter()
                .copied()
                .filter(|t| !(t.k == TokKind::Grp && t.op == "{"))
                .collect();
            if !heads.is_empty() {
                raw.push((stmt[0].s, heads));
            }
            for tok in stmt {
                if tok.op == "{"
                    && let Some(kids) = tok.kids.as_deref()
                {
                    stack.push(kids);
                }
            }
        }
    }
    raw.sort_by_key(|(pos, _)| *pos);
    let mut out = Vec::new();
    for (_, heads) in raw {
        let normed = norm_stmt_tokens(&heads);
        if normed.len() >= 3 {
            let key = u64::from_be_bytes(blake2s(normed.join(" ").as_bytes()));
            out.push(Statement {
                key,
                weight: normed.len() as u32,
                tokens: normed.iter().collect(),
            });
        }
    }
    out
}

fn find_func_body(seq: &[Token], i: usize) -> Option<&Token> {
    let (mut j, n) = (i + 2, seq.len());
    while j < n && seq[j].k == TokKind::Nl {
        j += 1;
    }
    if j < n && seq[j].k == TokKind::Grp && seq[j].op == "(" {
        j += 1;
        while j < n && seq[j].k == TokKind::Nl {
            j += 1;
        }
    }
    (j < n && seq[j].k == TokKind::Grp && seq[j].op == "{").then(|| &seq[j])
}

pub(crate) struct FuncGraph<'a> {
    pub(crate) fdefs: Vec<FuncDef<'a>>,
    pub(crate) by_body_s: HashMap<usize, usize>,
    pub(crate) top_defs: HashMap<String, Vec<(usize, usize)>>,
    pub(crate) fn_vis_step: Vec<usize>,
    pub(crate) kinds: Vec<&'static str>,
    pub(crate) sccs: Vec<Vec<usize>>,
}

type CallSite<'a> = (String, Option<usize>, &'a Token, Vec<&'a Token>, bool);

fn scan_calls_in_stmts<'a>(
    seq: &'a [Token],
    by_body_s: &HashMap<usize, usize>,
    fdefs: &[FuncDef<'a>],
) -> Vec<CallSite<'a>> {
    let mut calls = Vec::new();
    let mut local_vis: HashMap<String, usize> = HashMap::new();
    let mut work: Vec<(&'a [Token], bool)> = vec![(seq, true)];
    while let Some((cur_seq, can_reg)) = work.pop() {
        for raw_z in group_stmts(cur_seq) {
            let (z, _) = strip_leading_cast(&raw_z);
            if z.is_empty() {
                continue;
            }
            let kw = if z[0].k == TokKind::Kw { z[0].v.as_str() } else { "" };
            if matches!(kw, "function" | "filter" | "workflow") {
                if can_reg
                    && let Some(b) = z.iter().copied().find(|t| t.k == TokKind::Grp && t.op == "{")
                    && let Some(&sidx) = by_body_s.get(&b.s)
                {
                    local_vis.insert(fdefs[sidx].clean_lower.clone(), sidx);
                }
                continue;
            }
            for p in split_tokens(&z, PIPE_OPS).0 {
                let (ht, args, _) = cmd_head(&p);
                if let Some(h) = ht {
                    let nm = cmd_name(Some(h));
                    let is_q = is_qualified_cmd(Some(h));
                    let loc = if is_q { None } else { local_vis.get(&nm).copied() };
                    calls.push((nm, loc, h, args, is_q));
                }
            }
            for tok in &z {
                if let Some(kids) = tok.kids.as_deref() {
                    work.push((kids, false));
                }
                for sub in &tok.subs {
                    if let Some(kids) = sub.kids.as_deref() {
                        work.push((kids, false));
                    }
                }
            }
            if can_reg && matches!(kw, "exit" | "throw" | "return") {
                break;
            }
        }
    }
    calls
}

fn record_top_calls(
    toks: &[&Token],
    cur_step: usize,
    top_defs: &HashMap<String, Vec<(usize, usize)>>,
    earliest: &mut [usize],
) {
    let mut w: Vec<Vec<&Token>> = vec![toks.to_vec()];
    while let Some(cur) = w.pop() {
        let mut stmts: Vec<Vec<&Token>> = Vec::new();
        let mut part: Vec<&Token> = Vec::new();
        for tok in cur {
            if tok.k == TokKind::Nl || (tok.k == TokKind::Op && tok.v == ";") {
                if !part.is_empty() {
                    stmts.push(std::mem::take(&mut part));
                }
            } else {
                part.push(tok);
            }
        }
        if !part.is_empty() {
            stmts.push(part);
        }
        for raw_z in stmts {
            let (z, _) = strip_leading_cast(&raw_z);
            if z.is_empty()
                || (z[0].k == TokKind::Kw
                    && matches!(z[0].v.as_str(), "function" | "filter" | "workflow"))
            {
                continue;
            }
            for p in split_tokens(&z, PIPE_OPS).0 {
                let (ht, _, _) = cmd_head(&p);
                if let Some(h) = ht
                    && !is_qualified_cmd(Some(h))
                    && let Some(fi) = lookup_top_def(top_defs, &cmd_name(Some(h)), cur_step)
                    && cur_step < earliest[fi]
                {
                    earliest[fi] = cur_step;
                }
            }
            for t in &z {
                if let Some(kids) = t.kids.as_deref() {
                    w.push(kids.iter().collect());
                }
                for s in &t.subs {
                    if let Some(kids) = s.kids.as_deref() {
                        w.push(kids.iter().collect());
                    }
                }
            }
        }
    }
}

struct TopWalker<'a, 'b> {
    step: &'b mut usize,
    fdefs: &'b [FuncDef<'a>],
    by_body_s: &'b HashMap<usize, usize>,
    top_defs: &'b mut HashMap<String, Vec<(usize, usize)>>,
    earliest: &'b mut [usize],
}

impl<'a> TopWalker<'a, '_> {
    fn walk(&mut self, seq: &'a [Token], uncond: bool, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        for raw_z in group_stmts(seq) {
            let (z, _) = strip_leading_cast(&raw_z);
            if z.is_empty() {
                continue;
            }
            if let Some(kids) = single_group_kids(&z) {
                self.walk(kids, uncond, depth + 1);
                continue;
            }
            if z[0].k == TokKind::Inv
                && z[0].v == "."
                && z.len() == 2
                && z[1].k == TokKind::Grp
                && z[1].op == "{"
            {
                self.walk(z[1].kids.as_deref().unwrap_or(&[]), uncond, depth + 1);
                continue;
            }
            let kw = head_kw(&z);
            if matches!(kw, "function" | "filter" | "workflow") {
                if uncond
                    && let Some(body) = z.iter().copied().find(|t| t.k == TokKind::Grp && t.op == "{")
                    && let Some(&fidx) = self.by_body_s.get(&body.s)
                {
                    *self.step += 1;
                    self.top_defs
                        .entry(self.fdefs[fidx].clean_lower.clone())
                        .or_default()
                        .push((*self.step, fidx));
                }
                continue;
            }
            if kw == "if" {
                for (cond, body) in live_if_branches(&z) {
                    let truth = if cond.is_none() { "unknown" } else { cond_truth(cond) };
                    if let Some(c) = cond {
                        let ck: Vec<&Token> = c.kids.as_deref().unwrap_or(&[]).iter().collect();
                        record_top_calls(&ck, *self.step, self.top_defs, self.earliest);
                    }
                    self.walk(
                        body.kids.as_deref().unwrap_or(&[]),
                        uncond && truth == "true",
                        depth + 1,
                    );
                }
                continue;
            }
            record_top_calls(&z, *self.step, self.top_defs, self.earliest);
            if uncond && matches!(kw, "exit" | "throw" | "return") {
                break;
            }
        }
    }
}

pub(crate) fn extract_functions<'a>(
    root: &'a [Token],
    extra_gates: &[Vec<String>],
) -> (FuncGraph<'a>, Vec<FunctionSpan>) {
    let mut fdefs: Vec<FuncDef<'a>> = Vec::new();
    let mut by_body_s: HashMap<usize, usize> = HashMap::new();
    for seq in token_lists(root) {
        if seq.len() < 2 {
            continue;
        }
        for i in 0..seq.len() - 1 {
            let (tok, nm) = (&seq[i], &seq[i + 1]);
            if tok.k == TokKind::Kw
                && matches!(tok.v.as_str(), "function" | "filter" | "workflow")
                && matches!(nm.k, TokKind::Word | TokKind::Id | TokKind::Str)
                && !nm.dyn_val
                && let Some(body) = find_func_body(seq, i)
            {
                let idx = fdefs.len();
                let clean_lower = strip_scope_prefix(&py_lower(&nm.v)).to_owned();
                fdefs.push(FuncDef {
                    clean_lower,
                    display_name: nm.v.clone(),
                    line: tok.line,
                    end_line: body.eline,
                    body,
                });
                by_body_s.insert(body.s, idx);
            }
        }
    }
    let mut top_defs: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut earliest = vec![INF_STEP; fdefs.len()];
    let mut step: usize = 0;
    TopWalker {
        step: &mut step,
        fdefs: &fdefs,
        by_body_s: &by_body_s,
        top_defs: &mut top_defs,
        earliest: &mut earliest,
    }
    .walk(root, true, 0);
    let fn_calls: Vec<Vec<CallSite<'a>>> = fdefs
        .iter()
        .map(|fd| scan_calls_in_stmts(fd.body.kids.as_deref().unwrap_or(&[]), &by_body_s, &fdefs))
        .collect();
    let mut pq: BinaryHeap<Reverse<(usize, usize)>> = earliest
        .iter()
        .enumerate()
        .filter(|(_, s)| **s < INF_STEP)
        .map(|(i, s)| Reverse((*s, i)))
        .collect();
    let mut settled = vec![false; fdefs.len()];
    while let Some(Reverse((t, u))) = pq.pop() {
        crate::pwsh::lex_match::work(1);
        if settled[u] {
            continue;
        }
        settled[u] = true;
        for (nm, loc, _, _, is_q) in &fn_calls[u] {
            if !*is_q
                && let Some(v) = loc.or_else(|| lookup_top_def(&top_defs, nm, t))
                && t < earliest[v]
            {
                earliest[v] = t;
                pq.push(Reverse((t, v)));
            }
        }
    }
    let fn_vis_step: Vec<usize> = earliest
        .into_iter()
        .map(|s| if s < INF_STEP { s } else { step })
        .collect();
    let mut kinds: Vec<&'static str> = vec![""; fdefs.len()];
    let mut callees: Vec<Vec<usize>> = vec![Vec::new(); fdefs.len()];
    let mut callers: Vec<HashSet<usize>> = vec![HashSet::new(); fdefs.len()];
    for (u, calls) in fn_calls.iter().enumerate() {
        let mut seen_c: HashSet<usize> = HashSet::new();
        for (nm, loc, ht, args, is_q) in calls {
            let tgt = if *is_q {
                None
            } else {
                loc.or_else(|| lookup_top_def(&top_defs, nm, fn_vis_step[u]))
            };
            if let Some(cidx) = tgt {
                if seen_c.insert(cidx) {
                    callees[u].push(cidx);
                }
                callers[cidx].insert(u);
            } else if let Some((k, _)) = classify_builtin_gate(ht, args, extra_gates)
                && (k == "cmdlet" || kinds[u] != "cmdlet")
            {
                kinds[u] = if k == "cmdlet" { "cmdlet" } else { "wrapped" };
            }
        }
    }
    for target in ["cmdlet", "wrapped"] {
        let mut q: VecDeque<usize> = kinds
            .iter()
            .enumerate()
            .filter(|(_, k)| **k == target)
            .map(|(i, _)| i)
            .collect();
        while let Some(cur) = q.pop_front() {
            crate::pwsh::lex_match::work(1);
            for &caller in &callers[cur] {
                if (target == "cmdlet" && kinds[caller] != "cmdlet")
                    || (target == "wrapped" && kinds[caller].is_empty())
                {
                    kinds[caller] = target;
                    q.push_back(caller);
                }
            }
        }
    }
    let sccs = tarjan_sccs(fdefs.len(), &callees);
    let mut spans: Vec<FunctionSpan> = fdefs
        .iter()
        .map(|fdef| {
            let stmts = collect_func_stmts(fdef.body.kids.as_deref().unwrap_or(&[]));
            let body_tokens: u32 = stmts.iter().map(|s| s.weight).sum();
            FunctionSpan {
                name: fdef.display_name.clone(),
                line: fdef.line,
                end_line: fdef.end_line,
                body_tokens,
                statements: stmts,
            }
        })
        .collect();
    spans.sort_by(|a, b| (a.line, a.end_line, &a.name).cmp(&(b.line, b.end_line, &b.name)));
    (
        FuncGraph {
            fdefs,
            by_body_s,
            top_defs,
            fn_vis_step,
            kinds,
            sccs,
        },
        spans,
    )
}
