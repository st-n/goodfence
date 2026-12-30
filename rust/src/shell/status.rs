#![forbid(unsafe_code)]
//! Shell static status, test evaluation, dead-code reachability, trap analysis, and scalar writes.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::shell::arith::{
    ASCII_SH_WS, apply_arith_mut, eval_arith_i64, eval_assign_word, exit_class, find_assign_params,
    find_idents, parse_signed_dec_i64, resolve_static_word,
};
use crate::shell::edges::{
    Item, SimpleCmd, cmd_head, exit_arg_word, is_status_var_word, set_flags, shopt_flags,
    split_var_name, trunc_chars, unwrap_cmd_words, unwrap_status_words,
};
use crate::shell::ast::{
    AoItem, CapMap, Env, FnFlags, Group, Node, RULE_BYPASS, ShellAnalyzer, WalkCtx, build_tree,
};
use crate::shell::lex::{Token, Word};

struct StatusFrame {
    grp: Rc<Group>,
    idx: usize,
    cur: String,
    depth: usize,
    neg: bool,
    cycled: bool,
    call: Option<((String, String), bool)>,
}

fn negate_status(s: String, neg: bool) -> String {
    if !neg {
        return s;
    }
    match s.as_str() {
        "Z" => "F".to_string(),
        "F" => "Z".to_string(),
        _ => s,
    }
}

pub(super) fn fmt_node(node: &Node, limit: usize) -> String {
    match node {
        Node::Cmd(c) => {
            let mut parts: Vec<&str> = Vec::with_capacity(c.assigns.len() + c.words.len());
            for a in &c.assigns { parts.push(&a.raw); }
            for w in &c.words { parts.push(&w.raw); }
            trunc_chars(&parts.join(" "), limit)
        }
        Node::Grp(g) => {
            let mut inner: Vec<String> = Vec::new();
            let mut used = 0usize;
            'outer: for seg in &g.segs {
                for ao in seg {
                    let part = fmt_ao(ao, limit);
                    used += part.len() + 2;
                    inner.push(part);
                    if used >= limit { break 'outer; }
                }
            }
            let body = inner.join("; ");
            let text = match (g.open_tok.as_str(), body.is_empty()) {
                ("{", true) => "{ }".to_string(),
                ("{", false) => format!("{{ {body}; }}"),
                ("(", true) => "( )".to_string(),
                ("(", false) => format!("( {body} )"),
                _ => format!("{} {} {}", g.open_tok, body, g.close_tok).trim().to_string(),
            };
            trunc_chars(&text, limit)
        }
    }
}

pub(super) fn fmt_ao(ao: &[AoItem], limit: usize) -> String {
    let mut chunks: Vec<String> = Vec::new();
    for (idx, item) in ao.iter().enumerate() {
        if idx > 0 && !item.op.is_empty() { chunks.push(item.op.clone()); }
        if item.neg { chunks.push("!".to_string()); }
        chunks.push(item.pipe.iter().map(|c| fmt_node(c, limit)).collect::<Vec<_>>().join(" | "));
    }
    trunc_chars(&chunks.join(" "), limit)
}

impl<'a> ShellAnalyzer<'a> {
    pub(super) fn eval_test_args(args: &[Word], env: &Env, depth: usize) -> Option<bool> {
        if depth > 8 {
            return None;
        }
        if args.is_empty() {
            return Some(false);
        }
        if !args[0].dyn_part && args[0].val == "!" && args.len() >= 2 {
            return Self::eval_test_args(&args[1..], env, depth + 1).map(|r| !r);
        }
        if args.len() == 1 {
            return resolve_static_word(&args[0], env).map(|v| !v.is_empty());
        }
        if args.len() == 2 && !args[0].dyn_part && matches!(args[0].val.as_str(), "-n" | "-z") {
            let v = resolve_static_word(&args[1], env)?;
            return Some(if args[0].val == "-n" { !v.is_empty() } else { v.is_empty() });
        }
        if args.len() == 3 && !args[1].dyn_part {
            let lv = resolve_static_word(&args[0], env)?;
            let rv = resolve_static_word(&args[2], env)?;
            match args[1].val.as_str() {
                "=" | "==" => return Some(lv == rv),
                "!=" => return Some(lv != rv),
                op @ ("-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge") => {
                    let (li, ri) = (parse_signed_dec_i64(&lv)?, parse_signed_dec_i64(&rv)?);
                    return Some(match op {
                        "-eq" => li == ri,
                        "-ne" => li != ri,
                        "-lt" => li < ri,
                        "-le" => li <= ri,
                        "-gt" => li > ri,
                        "-ge" => li >= ri,
                        _ => unreachable!(),
                    });
                }
                _ => {}
            }
        }
        None
    }

    pub(super) fn eval_test_cmd(uw: &[Word], env: &Env) -> Option<bool> {
        let b = uw[0].val.rsplit('/').next().unwrap_or(&uw[0].val);
        if b == "[" {
            if uw.len() < 2 || uw[uw.len() - 1].dyn_part || uw[uw.len() - 1].val != "]" {
                return None;
            }
            Self::eval_test_args(&uw[1..uw.len() - 1], env, 0)
        } else {
            Self::eval_test_args(&uw[1..], env, 0)
        }
    }

    fn cmd_status(&self, c: &SimpleCmd, env: &Env, prev: &str, in_trap: bool) -> Result<String, (String, Rc<Group>)> {
        if c.words.is_empty() {
            let a = c.assigns.last().expect("assign");
            let has_sub = !a.subs.is_empty()
                || a.arr.as_ref().is_some_and(|v| v.iter().any(|y| !y.subs.is_empty()));
            return Ok(if has_sub { "U".to_string() } else { format!("C:{}", split_var_name(&a.raw)) });
        }
        let (uw, is_exec) = unwrap_status_words(&c.words);
        if uw.is_empty() || uw[0].dyn_part {
            if !uw.is_empty() && uw[0].raw == "((" && !uw[0].arith.is_empty()
                && let Some(av) = eval_arith_i64(&uw[0].arith[0], Some(env))
            {
                return Ok(if av != 0 { "Z" } else { "F" }.to_string());
            }
            return Ok("U".to_string());
        }
        let b = uw[0].val.rsplit('/').next().unwrap_or(&uw[0].val);
        if matches!(b, "true" | ":" | "echo" | "printf") {
            return Ok(if is_exec { "Z!" } else { "Z" }.to_string());
        }
        if b == "false" {
            return Ok(if is_exec { "N" } else { "F" }.to_string());
        }
        if matches!(b, "test" | "[") {
            return Ok(match Self::eval_test_cmd(uw, env) {
                Some(true) => if is_exec { "Z!" } else { "Z" }.to_string(),
                Some(false) => if is_exec { "N" } else { "F" }.to_string(),
                None => "U".to_string(),
            });
        }
        if matches!(b, "exit" | "return") {
            if in_trap && b == "return" {
                return Ok("U".to_string());
            }
            let arg = exit_arg_word(uw);
            if arg.is_none() || arg.is_some_and(is_status_var_word) {
                if arg.is_none() && in_trap && b == "exit" {
                    return Ok("U".to_string());
                }
                if prev == "Z" || prev.starts_with("C:") {
                    return Ok("Z!".to_string());
                }
                return Ok(if prev == "F" { "N" } else { "U" }.to_string());
            }
            return Ok(match exit_class(arg.expect("arg"), env) {
                "zero" => "Z!".to_string(),
                "nonzero" => "N".to_string(),
                _ => "U".to_string(),
            });
        }
        if b != "let" && !uw[0].val.contains('/')
            && let Some(body) = self.fnbody.get(b)
            && !(in_trap && body.open_tok == "(")
        {
            return Err((b.to_string(), Rc::clone(body)));
        }
        Ok("U".to_string())
    }

    pub(super) fn pipe_status_plain(&self, neg: bool, pipe: &[Node], env: &Env, prev: &str) -> String {
        if pipe.len() == 1 {
            self.status_plain(&pipe[0], env, prev, neg)
        } else {
            "U".to_string()
        }
    }

    /// Iterative status evaluator for non-trap contexts so deep call chains use heap frames instead of call stack.
    pub(super) fn status_plain(&self, root: &Node, env: &Env, prev: &str, root_neg: bool) -> String {
        let mut memo: HashMap<(String, String), (String, bool)> = HashMap::new();
        let mut stack: Vec<StatusFrame> = Vec::new();
        let enter = |node: &Node,
                     cur_prev: &str,
                     depth: usize,
                     memo: &mut HashMap<(String, String), (String, bool)>,
                     stack: &mut Vec<StatusFrame>|
         -> Option<(String, bool)> {
            crate::shell::lex_tables::work(1);
            if depth > 8 {
                return Some(("U".to_string(), false));
            }
            match node {
                Node::Cmd(c) => match self.cmd_status(c, env, cur_prev, false) {
                    Ok(s) => Some((s, false)),
                    Err((b, body)) => {
                        let ck = (b, cur_prev.to_string());
                        if let Some((known, hit_cycle)) = memo.get(&ck) {
                            return Some((known.trim_end_matches('!').to_string(), *hit_cycle));
                        }
                        let is_outer = memo.is_empty() && stack.is_empty();
                        if let Some((_, known, cycle_free)) =
                            self.call_status.borrow().get(&ck).filter(|(seen, _, _)| seen == env)
                            && (*cycle_free || is_outer)
                        {
                            return Some((known.trim_end_matches('!').to_string(), false));
                        }
                        memo.insert(ck.clone(), ("U".to_string(), true));
                        crate::shell::lex_tables::work(1);
                        if body.open_tok != "{" && body.open_tok != "(" {
                            let res = "U".to_string();
                            self.call_status.borrow_mut().insert(ck.clone(), (env.clone(), res.clone(), true));
                            memo.insert(ck, (res.clone(), false));
                            return Some((res, false));
                        }
                        stack.push(StatusFrame {
                            grp: body,
                            idx: 0,
                            cur: cur_prev.to_string(),
                            depth: 0,
                            neg: false,
                            cycled: false,
                            call: Some((ck, is_outer)),
                        });
                        None
                    }
                },
                Node::Grp(g) => {
                    if g.open_tok != "{" && g.open_tok != "(" {
                        return Some(("U".to_string(), false));
                    }
                    stack.push(StatusFrame {
                        grp: Rc::clone(g),
                        idx: 0,
                        cur: cur_prev.to_string(),
                        depth,
                        neg: false,
                        cycled: false,
                        call: None,
                    });
                    None
                }
            }
        };
        let finish = |done: StatusFrame,
                      mut res: String,
                      memo: &mut HashMap<(String, String), (String, bool)>|
         -> (String, bool) {
            if let Some((ck, is_outer)) = done.call {
                if !done.cycled || is_outer {
                    self.call_status
                        .borrow_mut()
                        .insert(ck.clone(), (env.clone(), res.clone(), !done.cycled));
                }
                memo.insert(ck, (res.clone(), done.cycled));
                res = res.trim_end_matches('!').to_string();
            }
            (res, done.cycled)
        };
        let mut val = enter(root, prev, 0, &mut memo, &mut stack);
        while let Some(frame) = stack.last_mut() {
            if let Some((s, child_cycled)) = val.take() {
                let s = negate_status(s, frame.neg);
                frame.cycled |= child_cycled;
                if s == "N" || s == "Z!" {
                    let done = stack.pop().expect("frame");
                    val = Some(finish(done, s, &mut memo));
                    continue;
                }
                frame.cur = s;
                frame.idx += 1;
            }
            if frame.idx >= frame.grp.segs[0].len() {
                let done = stack.pop().expect("frame");
                let res = if done.grp.segs[0].is_empty() { "Z".to_string() } else { done.cur.clone() };
                val = Some(finish(done, res, &mut memo));
                continue;
            }
            let ao = &frame.grp.segs[0][frame.idx];
            if ao[0].op == "&" {
                frame.cur = "Z".to_string();
                frame.idx += 1;
            } else if ao.len() > 1 {
                frame.cur = match Self::eval_ao(ao, env).0 {
                    Some(true) => "Z",
                    Some(false) => "F",
                    None => "U",
                }
                .to_string();
                frame.idx += 1;
            } else if ao[0].pipe.len() != 1 {
                frame.cur = "U".to_string();
                frame.idx += 1;
            } else {
                frame.neg = ao[0].neg;
                let (grp, idx, next_depth, cur_prev) =
                    (Rc::clone(&frame.grp), frame.idx, frame.depth + 1, frame.cur.clone());
                val = enter(&grp.segs[0][idx][0].pipe[0], &cur_prev, next_depth, &mut memo, &mut stack);
            }
        }
        negate_status(val.expect("status").0, root_neg)
    }

    fn status_trap(
        &self,
        node: &Node,
        env: &Env,
        prev: &str,
        depth: usize,
        in_call: bool,
        memo: &mut HashMap<(String, String), String>,
    ) -> String {
        crate::shell::lex_tables::work(1);
        if depth > 64 {
            return "U".to_string();
        }
        match node {
            Node::Cmd(c) => match self.cmd_status(c, env, prev, true) {
                Ok(s) => s,
                Err((b, body)) => {
                    let ck = (b, prev.to_string());
                    if !memo.contains_key(&ck) {
                        memo.insert(ck.clone(), "U".to_string());
                        let res = self.status_trap(&Node::Grp(body), env, prev, depth + 1, true, memo);
                        memo.insert(ck.clone(), res);
                    }
                    memo.get(&ck).map_or("U", String::as_str).to_string()
                }
            },
            Node::Grp(g) => {
                if g.open_tok == "(" || (g.fn_info.is_some() && !in_call) {
                    return "U".to_string();
                }
                let is_br = matches!(g.open_tok.as_str(), "if" | "case");
                let mut br_abort = false;
                for seg in Self::reachable_segs(g, env) {
                    let (mut cur_p, mut lenv) = (prev.to_string(), env.clone());
                    for ao in seg {
                        let items = Self::eval_ao(ao, &lenv).1;
                        let uncond = items.len() == 1;
                        for p in items {
                            let r = if p.len() == 1 {
                                self.status_trap(&p[0], &lenv, &cur_p, depth + 1, false, memo)
                            } else {
                                "U".to_string()
                            };
                            if r == "Z!" || (r == "N" && !is_br && uncond) {
                                return r;
                            }
                            br_abort |= r == "N";
                            cur_p = r;
                            if p.len() == 1 && let Node::Cmd(sc) = &p[0] && sc.words.is_empty() {
                                for a in &sc.assigns {
                                    let (nm, val) = eval_assign_word(a, &lenv);
                                    if !nm.is_empty() {
                                        lenv.insert(nm, val);
                                    }
                                }
                            }
                        }
                    }
                }
                if br_abort { "N" } else { "U" }.to_string()
            }
        }
    }

    pub(super) fn trap_tree(&self, act: &str) -> Option<Group> {
        if act.trim_matches(ASCII_SH_WS).is_empty() {
            return None;
        }
        let Ok((lres, items_lists)) = (self.lex_fn)(act, false) else {
            return None;
        };
        if items_lists.is_empty() {
            return None;
        }
        let top_idx = lres.top_count.saturating_sub(1).min(items_lists.len() - 1);
        build_tree(&items_lists[top_idx], None).ok()
    }

    pub(super) fn trapped(&self, act: &str, env: &Env) -> &'static str {
        let Some(root) = self.trap_tree(act) else { return "" };
        let mut memo = HashMap::new();
        let env_clone = env.clone();
        let r = self.status_trap(&Node::Grp(Rc::new(root)), &env_clone, "U", 0, false, &mut memo);
        match r.as_str() {
            "Z!" => "zero",
            "N" => "abort",
            _ => "",
        }
    }

    pub(super) fn is_uncond_term(ao: &[AoItem]) -> bool {
        if ao.len() != 1 || ao[0].op == "&" || ao[0].pipe.len() != 1 {
            return false;
        }
        let Node::Cmd(sc) = &ao[0].pipe[0] else { return false };
        let uw = unwrap_cmd_words(&sc.words);
        if uw.is_empty() || uw[0].dyn_part {
            return false;
        }
        let b = uw[0].val.rsplit('/').next().unwrap_or(&uw[0].val);
        matches!(b, "exit" | "return") || (b == "exec" && !unwrap_status_words(uw).0.is_empty())
    }

    pub(super) fn const_truth_pipe(neg: bool, pipe: &[Node], env: &Env) -> Option<bool> {
        if pipe.len() != 1 {
            return None;
        }
        let t = match &pipe[0] {
            Node::Cmd(c) => {
                let (uw, _) = unwrap_status_words(&c.words);
                if !uw.is_empty() && uw[0].raw == "((" && !uw[0].arith.is_empty() {
                    eval_arith_i64(&uw[0].arith[0], Some(env)).map(|av| av != 0)
                } else if !uw.is_empty() && !uw[0].dyn_part {
                    let h = uw[0].val.rsplit('/').next().unwrap_or(&uw[0].val);
                    match h {
                        "true" | ":" => Some(true),
                        "false" => Some(false),
                        "test" | "[" => Self::eval_test_cmd(uw, env),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            Node::Grp(g) if matches!(g.open_tok.as_str(), "{" | "(") && g.segs[0].len() == 1 => {
                Self::eval_ao(&g.segs[0][0], env).0
            }
            Node::Grp(_) => None,
        };
        t.map(|v| if neg { !v } else { v })
    }

    pub(super) fn eval_ao<'b>(ao: &'b [AoItem], env: &Env) -> (Option<bool>, Vec<&'b [Node]>) {
        let (mut cur, mut live) = (None, Vec::new());
        for (idx, item) in ao.iter().enumerate() {
            if idx > 0 && ((item.op == "&&" && cur == Some(false)) || (item.op == "||" && cur == Some(true))) {
                continue;
            }
            live.push(item.pipe.as_slice());
            let tk = Self::const_truth_pipe(item.neg, &item.pipe, env);
            cur = if idx == 0 {
                tk
            } else if item.op == "&&" {
                if cur == Some(true) { tk } else if tk == Some(false) { Some(false) } else { None }
            } else if item.op == "||" {
                if cur == Some(false) { tk } else if tk == Some(true) { Some(true) } else { None }
            } else {
                cur
            };
        }
        (cur, live)
    }

    fn case_pat_match(subj: &str, pat: &(String, bool, bool)) -> Option<bool> {
        let (pval, pdyn, pquoted) = pat;
        if *pdyn {
            return None;
        }
        if *pquoted || !pval.bytes().any(|c| matches!(c, b'*' | b'?' | b'[' | b'(')) {
            return Some(pval == subj);
        }
        if pval == "*" { Some(true) } else { None }
    }

    pub(super) fn reachable_segs<'b>(g: &'b Group, env: &Env) -> Vec<&'b Vec<Vec<AoItem>>> {
        if g.open_tok == "if" {
            let (mut out, mut prior_true, mut i) = (Vec::new(), false, 0);
            while i < g.kinds.len() {
                let (k, seg) = (g.kinds[i].as_str(), &g.segs[i]);
                if k == "if" || k == "elif" {
                    let has_then = g.kinds.get(i + 1).map(String::as_str) == Some("then");
                    if !prior_true {
                        out.push(seg);
                        let ct = seg.last().and_then(|ao| Self::eval_ao(ao, env).0);
                        if has_then && ct != Some(false) {
                            out.push(&g.segs[i + 1]);
                        }
                        prior_true = ct == Some(true);
                    }
                    i += if has_then { 2 } else { 1 };
                } else {
                    if k != "else" || !prior_true {
                        out.push(seg);
                    }
                    i += 1;
                }
            }
            return out;
        }
        if matches!(g.open_tok.as_str(), "while" | "until") && g.segs.len() >= 2 {
            let ct = g.segs[0].last().and_then(|ao| Self::eval_ao(ao, env).0);
            if (g.open_tok == "while" && ct == Some(false)) || (g.open_tok == "until" && ct == Some(true)) {
                return vec![&g.segs[0]];
            }
        }
        if g.open_tok == "for" && g.hdr_words.len() == 2 && !g.hdr_words[1].1 && g.hdr_words[1].0 == "in" {
            return Vec::new();
        }
        if g.open_tok == "case" && !g.hdr_words.is_empty() && !g.hdr_words[0].1 {
            let subj = g.hdr_words[0].0.as_str();
            let (mut out, mut fall) = (Vec::new(), false);
            for ((seg, pats), term) in g.segs.iter().zip(&g.arm_pats).zip(&g.arm_terms) {
                let ms: Vec<Option<bool>> = pats.iter().map(|p| Self::case_pat_match(subj, p)).collect();
                let hit = fall || pats.is_empty() || ms.contains(&Some(true));
                if hit || ms.contains(&None) {
                    if !seg.is_empty() || !pats.is_empty() {
                        out.push(seg);
                    }
                    fall = term == ";&";
                    if hit && !pats.is_empty() && term == ";;" {
                        break;
                    }
                }
            }
            return out;
        }
        g.segs.iter().collect()
    }

    pub(super) fn word_names(w: &Word) -> Vec<&str> {
        let mut out: Vec<&str> = w.parts.iter().chain(&w.aparts).map(String::as_str).collect();
        if let Some(arr) = &w.arr {
            for y in arr { out.extend(y.parts.iter().chain(&y.aparts).map(String::as_str)); }
        }
        out
    }

    pub(super) fn logs(c: &SimpleCmd, infn: bool, sub: bool, piped: bool) -> bool {
        if !matches!(cmd_head(c), "echo" | "printf") || infn || sub || piped {
            return false;
        }
        !c.redir.iter().any(|(op, tgt)| {
            matches!(op.as_str(), ">" | ">>" | "&>" | "&>>" | ">|")
                && !matches!(tgt.as_str(), "/dev/null" | "/dev/stderr" | "/dev/stdout" | "/dev/tty")
        })
    }

    pub(super) fn guarded_from(&self, seeds: Vec<(Rc<Group>, bool, bool)>) -> HashSet<String> {
        let (mut used, mut vis_subs, mut vis_fns, mut vis_traps) = (HashSet::new(), HashSet::new(), HashSet::new(), HashSet::new());
        let mut st = seeds;
        let empty_env = Env::new();
        while let Some((g, infn, sub)) = st.pop() {
            used.extend(g.hdr_parts.iter().cloned());
            for &sid in &g.hdr_subs {
                if sid < self.trees.len() && vis_subs.insert(sid) {
                    st.push((Rc::clone(&self.trees[sid]), false, true));
                }
            }
            for seg in Self::reachable_segs(&g, &empty_env) {
                for ao in seg {
                    for p in Self::eval_ao(ao, &empty_env).1 {
                        let piped = p.len() > 1;
                        for c in p {
                            match c {
                                Node::Grp(cg) => {
                                    if cg.fn_info.is_none() {
                                        st.push((Rc::clone(cg), infn, sub));
                                    }
                                }
                                Node::Cmd(sc) => {
                                    for w in sc.words.iter().chain(&sc.assigns) {
                                        for &sid in &w.subs {
                                            if sid < self.trees.len() && vis_subs.insert(sid) {
                                                st.push((Rc::clone(&self.trees[sid]), false, true));
                                            }
                                        }
                                        if let Some(arr) = &w.arr {
                                            for y in arr {
                                                for &sid in &y.subs {
                                                    if sid < self.trees.len() && vis_subs.insert(sid) {
                                                        st.push((Rc::clone(&self.trees[sid]), false, true));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    let head = cmd_head(sc);
                                    if let Some(body) = self.fnbody.get(head) && vis_fns.insert(head.to_string()) {
                                        st.push((Rc::clone(body), true, sub));
                                    }
                                    if head == "trap" {
                                        let tw = unwrap_cmd_words(&sc.words);
                                        let k = if tw.len() > 2 && !tw[1].dyn_part && tw[1].val == "--" { 2 } else { 1 };
                                        if k + 1 < tw.len() && !tw[k].dyn_part
                                            && !matches!(tw[k].val.as_str(), "-p" | "-l" | "" | "-")
                                            && vis_traps.insert(tw[k].val.clone())
                                            && let Some(tg) = self.trap_tree(&tw[k].val)
                                        {
                                            st.push((Rc::new(tg), false, sub));
                                        }
                                    }
                                    if matches!(head, ":" | "true" | "false") || Self::logs(sc, infn, sub, piped) {
                                        continue;
                                    }
                                    if sc.words.is_empty() {
                                        for a in &sc.assigns {
                                            let lhs = split_var_name(&a.raw);
                                            for n in Self::word_names(a) { if n != lhs { used.insert(n.to_string()); } }
                                        }
                                    } else if matches!(head, "local" | "declare" | "typeset" | "readonly") {
                                        for a in &sc.assigns { for n in Self::word_names(a) { used.insert(n.to_string()); } }
                                        for x in &sc.words[1..] {
                                            let lhs = if x.raw.contains('=') && !x.raw.starts_with('-') { split_var_name(&x.raw) } else { "" };
                                            for n in Self::word_names(x) { if n != lhs { used.insert(n.to_string()); } }
                                        }
                                    } else {
                                        for x in sc.words.iter().chain(&sc.assigns) {
                                            for n in Self::word_names(x) { used.insert(n.to_string()); }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if Self::is_uncond_term(ao) {
                        break;
                    }
                }
            }
        }
        used
    }

    pub(super) fn compute_guarded(&self) -> HashSet<String> {
        let mut ref_subs: HashSet<usize> = HashSet::new();
        for toks in &self.lex_res.lists {
            for tok in toks {
                if let Token::Word(w) = tok {
                    ref_subs.extend(w.subs.iter().copied());
                    if let Some(arr) = &w.arr {
                        for y in arr { ref_subs.extend(y.subs.iter().copied()); }
                    }
                }
            }
        }
        let seeds: Vec<(Rc<Group>, bool, bool)> = self.trees.iter().enumerate()
            .filter(|(idx, r)| !r.sub || !ref_subs.contains(idx))
            .map(|(_, r)| (Rc::clone(r), false, r.sub))
            .collect();
        self.guarded_from(seeds)
    }

    pub(super) fn is_guarded(&self, name: &str, fn_name: &str) -> bool {
        if self.guard.contains(name) || fn_name.is_empty() {
            return self.guard.contains(name);
        }
        if !self.fn_guard.borrow().contains_key(fn_name)
            && let Some(body) = self.fnbody.get(fn_name)
        {
            let gset = self.guarded_from(vec![(Rc::clone(body), true, false)]);
            self.fn_guard.borrow_mut().insert(fn_name.to_string(), gset);
        }
        self.fn_guard.borrow().get(fn_name).is_some_and(|s| s.contains(name))
    }

    pub(super) fn cmd_mut_targets(c: &SimpleCmd) -> HashSet<String> {
        let uw = unwrap_cmd_words(&c.words);
        if uw.is_empty() { return HashSet::new(); }
        if uw[0].raw == "((" { return uw[0].aparts.iter().cloned().collect(); }
        if uw[0].dyn_part { return HashSet::new(); }
        let h = uw[0].val.rsplit('/').next().unwrap_or(&uw[0].val);
        if h == "let" {
            let mut out = HashSet::new();
            for w in &uw[1..] { out.extend(find_idents(if w.dyn_part { &w.raw } else { &w.val })); }
            return out;
        }
        if h == "unset" {
            if uw[1..].iter().any(|w| !w.dyn_part && w.val.starts_with('-') && w.val[1..].contains('f')) {
                return HashSet::new();
            }
            return uw[1..].iter().filter(|w| !w.dyn_part && !w.val.starts_with('-'))
                .map(|w| split_var_name(&w.val).to_string()).collect();
        }
        if h == "printf" {
            let mut out = HashSet::new();
            for i in 1..uw.len() {
                if !uw[i].dyn_part && uw[i].val.starts_with("-v") {
                    if uw[i].val.len() > 2 {
                        out.insert(split_var_name(&uw[i].val[2..]).to_string());
                    } else if i + 1 < uw.len() && !uw[i + 1].dyn_part {
                        out.insert(split_var_name(&uw[i + 1].val).to_string());
                    }
                }
            }
            return out;
        }
        if matches!(h, "read" | "mapfile" | "readarray") {
            let arg_ch = if h == "read" { "adinNptu" } else { "dnOsuCc" };
            let (mut i, mut out) = (1usize, HashSet::new());
            while i < uw.len() && !uw[i].dyn_part && uw[i].val.starts_with('-') && uw[i].val.len() > 1 {
                if uw[i].val == "--" { i += 1; break; }
                let last = uw[i].val.as_bytes()[uw[i].val.len() - 1] as char;
                if h == "read" && last == 'a' && i + 1 < uw.len() && !uw[i + 1].dyn_part {
                    out.insert(uw[i + 1].val.clone());
                }
                i += if arg_ch.contains(last) { 2 } else { 1 };
            }
            // An option that takes a value can be the last word.
            let pos: Vec<String> = uw[i.min(uw.len())..].iter().filter(|w| !w.dyn_part && !w.val.is_empty())
                .map(|w| split_var_name(&w.val).to_string()).collect();
            if h == "read" {
                out.extend(pos);
                if out.is_empty() { out.insert("REPLY".to_string()); }
                return out;
            }
            let mut m = HashSet::new();
            m.insert(pos.last().cloned().unwrap_or_else(|| "MAPFILE".to_string()));
            return m;
        }
        HashSet::new()
    }

    pub(super) fn collect_file_scalars(items_by_list: &[Vec<Item>]) -> Env {
        let (mut seen, mut tainted, empty) = (Env::new(), false, Env::new());
        for items in items_by_list {
            for it in items {
                match it {
                    Item::Cmd(c) => {
                        let h = cmd_head(c);
                        tainted |= matches!(h, "eval" | "source" | ".")
                            || (matches!(h, "declare" | "local" | "typeset")
                                && c.words[1..].iter().any(|w| !w.dyn_part && w.val.starts_with('-') && w.val[1..].contains('n')));
                        for w in c.words.iter().chain(&c.assigns) {
                            for nm in find_assign_params(&w.raw) { seen.insert(nm, None); }
                        }
                        for nm in Self::cmd_mut_targets(c) { seen.insert(nm, None); }
                        if c.words.is_empty() || matches!(h, "local" | "declare" | "typeset" | "export" | "readonly") {
                            let iter_words: Vec<&Word> = if c.words.is_empty() {
                                c.assigns.iter().collect()
                            } else {
                                c.words[1..].iter().filter(|w| w.raw.contains('=') && !w.raw.starts_with('-')).collect()
                            };
                            for a in iter_words {
                                let (nm, val) = eval_assign_word(a, &empty);
                                if !nm.is_empty() {
                                    let keep = val.filter(|v| !seen.contains_key(&nm) || seen.get(&nm).and_then(Option::as_ref) == Some(v));
                                    seen.insert(nm, keep);
                                }
                            }
                            if matches!(h, "local" | "declare" | "typeset") {
                                for w in &c.words[1..] {
                                    if !w.dyn_part && !w.val.starts_with('-') && !w.raw.contains('=') {
                                        seen.insert(w.val.clone(), None);
                                    }
                                }
                            }
                        }
                    }
                    Item::Mark(mk) => {
                        if matches!(mk.mark.as_str(), "for" | "select") && !mk.hdr_words.is_empty() && !mk.hdr_words[0].1 {
                            seen.insert(mk.hdr_words[0].0.clone(), None);
                        }
                    }
                }
            }
        }
        if tainted {
            seen.into_keys().map(|k| (k, None)).collect()
        } else {
            seen
        }
    }

    pub(super) fn direct_calls(&self, root: &Group) -> HashSet<String> {
        let (mut out, mut st) = (HashSet::new(), vec![root]);
        while let Some(g) = st.pop() {
            for seg in &g.segs {
                for ao in seg {
                    for item in ao {
                        for p in &item.pipe {
                            match p {
                                Node::Cmd(sc) => {
                                    let h = cmd_head(sc);
                                    if self.fnbody.contains_key(h) { out.insert(h.to_string()); }
                                }
                                Node::Grp(cg) if cg.fn_info.is_none() => st.push(cg),
                                Node::Grp(_) => {}
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub(super) fn written_vars(&self, root: &Group) -> (HashSet<String>, bool) {
        let (mut ws, mut taint, mut st) = (HashSet::new(), false, vec![root]);
        while let Some(g) = st.pop() {
            if matches!(g.open_tok.as_str(), "for" | "select") && !g.hdr_words.is_empty() && !g.hdr_words[0].1 {
                ws.insert(g.hdr_words[0].0.clone());
            }
            for seg in &g.segs {
                for ao in seg {
                    for item in ao {
                        for p in &item.pipe {
                            match p {
                                Node::Cmd(x) => {
                                    let h = cmd_head(x);
                                    taint |= matches!(h, "eval" | "source" | ".")
                                        || (matches!(h, "declare" | "local" | "typeset")
                                            && x.words[1..].iter().any(|w| !w.dyn_part && w.val.starts_with('-') && w.val[1..].contains('n')));
                                    for w in x.words.iter().chain(&x.assigns) {
                                        ws.extend(find_assign_params(&w.raw));
                                    }
                                    ws.extend(Self::cmd_mut_targets(x));
                                    if x.words.is_empty() {
                                        for a in &x.assigns { ws.insert(split_var_name(&a.raw).to_string()); }
                                    } else if matches!(h, "local" | "declare" | "typeset" | "export" | "readonly") {
                                        for w in &x.words[1..] {
                                            if !w.dyn_part && !w.val.starts_with('-') {
                                                ws.insert(split_var_name(&w.raw).to_string());
                                            }
                                        }
                                    } else if let Some((cw, ct)) = self.fn_writes.get(h) {
                                        ws.extend(cw.iter().cloned());
                                        taint |= *ct;
                                    }
                                }
                                Node::Grp(cg) if cg.fn_info.is_none() => st.push(cg),
                                Node::Grp(_) => {}
                            }
                        }
                    }
                }
            }
        }
        (ws, taint)
    }

    pub(super) fn update_env_cmd(&self, c: &SimpleCmd, env: &mut Env) {
        for w in c.words.iter().chain(&c.assigns) {
            for nm in find_assign_params(&w.raw) { env.insert(nm, None); }
        }
        if c.words.is_empty() {
            for a in &c.assigns {
                let (nm, val) = eval_assign_word(a, env);
                if !nm.is_empty() { env.insert(nm, val); }
            }
            return;
        }
        let uw = unwrap_cmd_words(&c.words);
        if uw.is_empty() { return; }
        if uw[0].raw == "((" {
            if !uw[0].arith.is_empty() {
                apply_arith_mut(&uw[0].arith[0], env);
            } else {
                for nm in &uw[0].aparts { env.insert(nm.clone(), None); }
            }
            return;
        }
        if uw[0].dyn_part { return; }
        let h = uw[0].val.rsplit('/').next().unwrap_or(&uw[0].val);
        if matches!(h, "eval" | "source" | ".") {
            for v in env.values_mut() { *v = None; }
        } else if h == "let" {
            for w in &uw[1..] {
                if !w.dyn_part {
                    apply_arith_mut(&w.val, env);
                } else {
                    for nm in Self::cmd_mut_targets(c) { env.insert(nm, None); }
                }
            }
        } else if matches!(h, "declare" | "local" | "typeset" | "export" | "readonly") {
            if h != "export" && uw[1..].iter().any(|w| !w.dyn_part && w.val.starts_with('-') && w.val[1..].contains('n')) {
                for v in env.values_mut() { *v = None; }
                return;
            }
            for w in &uw[1..] {
                if w.raw.starts_with('-') { continue; }
                if w.raw.contains('=') {
                    let (nm, val) = eval_assign_word(w, env);
                    if !nm.is_empty() { env.insert(nm, val); }
                } else if matches!(h, "declare" | "local" | "typeset") && !w.dyn_part {
                    env.insert(w.val.clone(), None);
                }
            }
        } else if matches!(h, "read" | "printf" | "mapfile" | "readarray" | "unset") {
            for nm in Self::cmd_mut_targets(c) { env.insert(nm, None); }
        } else if !uw[0].val.contains('/') && let Some((ws, taint)) = self.fn_writes.get(h) {
            if *taint {
                for v in env.values_mut() { *v = None; }
            } else {
                for nm in ws { env.insert(nm.clone(), None); }
            }
        }
    }

    pub(super) fn fnflags(body: &Group) -> FnFlags {
        if body.open_tok != "{" { return (None, None); }
        let (mut e, mut p) = (None, None);
        for ao in &body.segs[0] {
            let c = if ao.len() == 1 && ao[0].pipe.len() == 1 {
                match &ao[0].pipe[0] { Node::Cmd(sc) => Some(sc), Node::Grp(_) => None }
            } else { None };
            let Some(sc) = c else { continue };
            let uw = unwrap_cmd_words(&sc.words);
            let w: Vec<&str> = uw.iter().map(|x| x.val.as_str()).collect();
            if w.len() >= 2 && w[0] == "local" && w[1] == "-" { return (None, None); }
            if !uw.is_empty() && !uw[0].dyn_part && matches!(w[0], "set" | "shopt") {
                let (e2, p2) = if w[0] == "set" { set_flags(&w[1..]) } else { shopt_flags(&w[1..]) };
                if e2.is_some() { e = e2; }
                if p2.is_some() { p = p2; }
            }
        }
        (e, p)
    }

    pub(super) fn consume_cap_reads(c: &SimpleCmd, cap: &mut CapMap, fn_name: &str, sub: bool, piped: bool) {
        if matches!(cmd_head(c), ":" | "true" | "false") || Self::logs(c, !fn_name.is_empty(), sub, piped) {
            return;
        }
        if c.words.is_empty() {
            for a in &c.assigns {
                let lhs = split_var_name(&a.raw);
                for nm in Self::word_names(a) {
                    if nm != lhs { cap.remove(nm); }
                }
            }
            return;
        }
        for w in c.words.iter().chain(&c.assigns) {
            for nm in Self::word_names(w) { cap.remove(nm); }
        }
    }

    pub(super) fn check_cap_clobber(&self, c: &SimpleCmd, cap: &mut CapMap, ctx: &mut WalkCtx, fn_name: &str, sub: bool) {
        Self::consume_cap_reads(c, cap, fn_name, sub, false);
        if c.words.is_empty() {
            for a in &c.assigns {
                let nm = split_var_name(&a.raw);
                if cap.contains_key(nm) && !Self::word_names(a).contains(&nm)
                    && let Some((gn, _)) = cap.remove(nm)
                {
                    ctx.push("or-unread", Some(gn), c.line, fn_name, fmt_node(&Node::Cmd(c.clone()), 200), RULE_BYPASS);
                }
            }
        } else if cmd_head(c) == "unset" {
            for nm in Self::cmd_mut_targets(c) {
                if let Some((gn, _)) = cap.remove(&nm) {
                    ctx.push("or-unread", Some(gn), c.line, fn_name, fmt_node(&Node::Cmd(c.clone()), 200), RULE_BYPASS);
                }
            }
        }
    }

    pub(super) fn reads_status_first(g: &Group) -> bool {
        let Some(ao) = g.segs.first().and_then(|s| s.first()) else { return false };
        ao.iter().any(|item| {
            item.pipe.iter().any(|c| matches!(c, Node::Cmd(sc) if sc.words.iter().chain(&sc.assigns).any(|x| x.status)))
        })
    }
}
