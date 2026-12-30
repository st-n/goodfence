#![forbid(unsafe_code)]
//! PowerShell gate-bypass predicates, guards, and analyzer entry point.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::pwsh::lex::{MAX_DEPTH, TokKind, Token, is_dash, is_ws};
use crate::pwsh::literal::{
    Lit, cond_truth, eval_literal, exit_is_zero, extract_assign_chain, live_if_branches,
    parse_pwsh_number, parse_set_var, var_scope,
};
use crate::pwsh::util::{
    PIPE_OPS, cmd_head, cmd_name, find_assign_eq, flat_token_refs, group_stmts, head_kw,
    is_block_kw, is_log_cmd, is_noop_cmd, is_set_var_cmd, py_lower, single_group_kids,
    split_if_branches, split_tokens, strip_leading_cast, unwrap_expr_toks,
};

pub(crate) fn is_ctrl_kw(w: &str) -> bool {
    matches!(
        w,
        "try" | "if" | "switch" | "foreach" | "for" | "while" | "do" | "until"
    )
}

pub(crate) fn is_noop(stmt: &[&Token], depth: usize, in_loop: bool) -> bool {
    if depth > 16 {
        return false;
    }
    let (part, _) = strip_leading_cast(stmt);
    if part.is_empty() {
        return true;
    }
    if part.len() == 1
        && part[0].k == TokKind::Grp
        && matches!(part[0].op.as_str(), "(" | "$(" | "@(" | "@{")
    {
        return group_stmts(part[0].kids.as_deref().unwrap_or(&[]))
            .iter()
            .all(|s| is_noop(s, depth + 1, in_loop));
    }
    let kw = if part[0].k == TokKind::Kw {
        part[0].v.as_str()
    } else {
        ""
    };
    if kw == "throw" {
        return false;
    }
    if in_loop && matches!(kw, "continue" | "break") {
        return true;
    }
    if kw == "if" {
        return live_if_branches(&part).into_iter().all(|(_, body)| {
            group_stmts(body.kids.as_deref().unwrap_or(&[]))
                .iter()
                .all(|s| is_noop(s, depth + 1, in_loop))
        });
    }
    if matches!(
        kw,
        "foreach" | "for" | "while" | "until" | "do" | "switch" | "try"
    ) {
        let sub = in_loop || kw != "try";
        return part
            .iter()
            .filter(|t| t.k == TokKind::Grp && t.op == "{")
            .all(|b| {
                group_stmts(b.kids.as_deref().unwrap_or(&[]))
                    .iter()
                    .all(|s| is_noop(s, depth + 1, sub))
            });
    }
    if kw == "exit" {
        return exit_is_zero(&part[1..]);
    }
    if kw == "return" {
        if part.len() == 1 {
            return true;
        }
        return !flat_token_refs(&part[1..]).iter().any(|t| t.status)
            && (eval_literal(&part[1..], 0) != Lit::Unk
                || (part.len() == 2 && matches!(part[1].k, TokKind::Var | TokKind::Str)));
    }
    let (parts, _) = split_tokens(&part, PIPE_OPS);
    if parts.len() > 1 {
        return parts.iter().all(|p| is_noop(p, depth + 1, in_loop));
    }
    let (head_tok, _, _) = cmd_head(&part);
    if let Some(h) = head_tok
        && h.kids.as_deref().is_none_or(<[Token]>::is_empty)
    {
        return is_noop_cmd(&cmd_name(Some(h)));
    }
    if let Some(last) = part.last()
        && part.len() <= 2
        && last.k == TokKind::Grp
        && matches!(last.op.as_str(), "$(" | "(" | "{" | "@(" | "@{")
    {
        return group_stmts(last.kids.as_deref().unwrap_or(&[]))
            .iter()
            .all(|s| is_noop(s, depth + 1, in_loop));
    }
    if part.iter().any(|t| t.k == TokKind::Op && t.v == "=") {
        return !part.iter().any(|t| t.k == TokKind::Kw && t.v == "throw");
    }
    part.iter().all(|t| {
        matches!(t.k, TokKind::Var | TokKind::Str | TokKind::Id)
            || (t.k == TokKind::Op && matches!(t.v.as_str(), "." | "::"))
    })
}

pub(crate) fn lec_target(stmt: &[&Token]) -> &'static str {
    let (part, _) = strip_leading_cast(stmt);
    let (targets, rhs) = extract_assign_chain(&part);
    if !targets.is_empty() && exit_is_zero(&rhs) {
        let mut saw_lec = false;
        let mut saw_global = false;
        for (sc, base) in &targets {
            if base == "lastexitcode" {
                saw_lec = true;
                if matches!(*sc, "global" | "script") {
                    saw_global = true;
                }
            }
        }
        if saw_lec {
            return if saw_global { "global" } else { "local" };
        }
    }
    let (head_tok, args, _) = cmd_head(&part);
    let n = cmd_name(head_tok);
    if is_set_var_cmd(&n)
        && let Some((base, scope, vals)) = parse_set_var(&n, &args)
        && base == "lastexitcode"
        && exit_is_zero(&vals)
    {
        return if matches!(scope.as_str(), "global" | "script") {
            "global"
        } else {
            "local"
        };
    }
    ""
}

pub(crate) fn resets_status(stmt: &[&Token], depth: usize) -> bool {
    let (part, _) = strip_leading_cast(stmt);
    if part.is_empty() {
        return false;
    }
    let target = lec_target(&part);
    if !target.is_empty() {
        return target == "global" || depth == 0;
    }
    if part[0].k == TokKind::Kw && part[0].v == "exit" {
        return depth > 0 && exit_is_zero(&part[1..]);
    }
    if part.len() == 1 && part[0].k == TokKind::Grp && part[0].op == "(" && depth < 8 {
        let ss = group_stmts(part[0].kids.as_deref().unwrap_or(&[]));
        return !ss.is_empty() && ss.iter().any(|s| resets_status(s, depth));
    }
    if let Some(last) = part.last()
        && part.len() <= 2
        && last.k == TokKind::Grp
        && matches!(last.op.as_str(), "$(" | "@(" | "{")
        && depth < 8
    {
        let ss = group_stmts(last.kids.as_deref().unwrap_or(&[]));
        return !ss.is_empty() && ss.iter().any(|s| resets_status(s, depth + 1));
    }
    let (head_tok, args, _) = cmd_head(&part);
    if let Some(h) = head_tok
        && h.kids.as_deref().is_none_or(<[Token]>::is_empty)
    {
        let n = cmd_name(Some(h));
        if n == "true" {
            return true;
        }
        if matches!(n.as_str(), "cmd" | "cmd.exe") {
            let w: Vec<String> = args.iter().map(|x| py_lower(&x.v)).collect();
            if w.len() >= 2
                && w[w.len() - 2] == "exit"
                && parse_pwsh_number(&w[w.len() - 1]) == Some(0)
            {
                return true;
            }
            if let Some(last) = w.last() {
                let sub: Vec<&str> = last.split(is_ws).filter(|p| !p.is_empty()).collect();
                if sub.len() >= 2
                    && sub[sub.len() - 2] == "exit"
                    && parse_pwsh_number(sub[sub.len() - 1]) == Some(0)
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn body_has_mask(seq: &[Token], allow_continue: bool, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    for raw_z in group_stmts(seq) {
        let (z, _) = strip_leading_cast(&raw_z);
        if z.is_empty() {
            continue;
        }
        if let Some(kids) = single_group_kids(&z) {
            if body_has_mask(kids, allow_continue, depth + 1) {
                return true;
            }
            continue;
        }
        let kw = head_kw(&z);
        if matches!(kw, "function" | "filter" | "workflow") {
            continue;
        }
        if matches!(kw, "break" | "throw") {
            break;
        }
        if (kw == "continue" && allow_continue) || (kw == "exit" && exit_is_zero(&z[1..])) {
            return true;
        }
        if kw == "if" {
            if live_if_branches(&z).into_iter().any(|(_, body)| {
                body_has_mask(
                    body.kids.as_deref().unwrap_or(&[]),
                    allow_continue,
                    depth + 1,
                )
            }) {
                return true;
            }
            continue;
        }
        let is_dot = z[0].k == TokKind::Inv && z[0].v == ".";
        let is_loop = matches!(kw, "foreach" | "for" | "while" | "until" | "do");
        for tok in &z {
            if tok.k == TokKind::Grp && matches!(tok.op.as_str(), "(" | "$(" | "@(" | "{") {
                let sub_cont = if is_loop {
                    false
                } else if tok.op != "{" || is_dot || matches!(kw, "switch" | "try") {
                    allow_continue
                } else {
                    false
                };
                if body_has_mask(tok.kids.as_deref().unwrap_or(&[]), sub_cont, depth + 1) {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn body_always_aborts(seq: &[Token], depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    for raw_z in group_stmts(seq) {
        let (z, _) = strip_leading_cast(&raw_z);
        if z.is_empty() {
            continue;
        }
        if let Some(kids) = single_group_kids(&z) {
            if body_always_aborts(kids, depth + 1) {
                return true;
            }
            continue;
        }
        let kw = head_kw(&z);
        if matches!(kw, "function" | "filter" | "workflow") {
            continue;
        }
        if kw == "continue" {
            return false;
        }
        if matches!(kw, "break" | "throw") {
            return true;
        }
        if kw == "exit" {
            return !exit_is_zero(&z[1..]);
        }
        if kw == "if" {
            let live = live_if_branches(&z);
            let exhaustive = live.iter().any(|(c, _)| c.is_none())
                || live.last().is_some_and(|(c, _)| cond_truth(*c) == "true");
            if !live.is_empty()
                && exhaustive
                && live
                    .into_iter()
                    .all(|(_, b)| body_always_aborts(b.kids.as_deref().unwrap_or(&[]), depth + 1))
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn trap_masks(body_kids: &[Token]) -> bool {
    body_has_mask(body_kids, true, 0) || !body_always_aborts(body_kids, 0)
}

fn cond_op_kind(
    toks: &[&Token],
    err_vars: &HashSet<String>,
    res_vars: &HashSet<String>,
) -> (&'static str, String) {
    let ts = unwrap_expr_toks(toks);
    if ts.is_empty() {
        return ("other", String::new());
    }
    if ts[0].k == TokKind::Var {
        let b = var_scope(&ts[0].v).1;
        if ts.len() == 1 && ts[0].op.is_empty() {
            if b == "lastexitcode" {
                return ("lec", "status".to_owned());
            }
            if b == "?" {
                return ("ok", "status".to_owned());
            }
        }
        if err_vars.contains(&b) {
            return ("err", format!("err:{b}"));
        }
        if res_vars.contains(&b) {
            let mut props: String = ts[1..]
                .iter()
                .filter(|t| matches!(t.k, TokKind::Id | TokKind::Word))
                .map(|t| py_lower(&t.v))
                .collect();
            props.push_str(&py_lower(&ts[0].op));
            let kind = if props.contains("fail") || props.contains("error") {
                "failcount"
            } else if props.contains("pass") || props.contains("success") {
                "passflag"
            } else {
                "res"
            };
            return (kind, format!("res:{b}"));
        }
    }
    let kind = match eval_literal(&ts, 0) {
        Lit::Num(ea, _) => {
            if ea == 0 {
                "zero"
            } else {
                "nonzero"
            }
        }
        Lit::Bool(true) => "true",
        Lit::Bool(false) => "false",
        Lit::Null => "zero",
        _ => "other",
    };
    (kind, String::new())
}

fn is_dash_op(t: &Token) -> bool {
    t.k == TokKind::Op && t.v.chars().count() == 1 && t.v.chars().next().is_some_and(is_dash)
}

pub(crate) fn classify_cond_branch(
    cond_tok: Option<&Token>,
    err_vars: &HashSet<String>,
    res_vars: &HashSet<String>,
) -> (&'static str, String) {
    let Some(ct) = cond_tok else {
        return ("other", String::new());
    };
    if ct.k != TokKind::Grp || ct.op != "(" {
        return ("other", String::new());
    }
    let mut ts: Vec<&Token> = ct
        .kids
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|t| t.k != TokKind::Nl)
        .collect();
    let mut neg = false;
    while !ts.is_empty() {
        ts = strip_leading_cast(&ts).0;
        if ts.is_empty() {
            break;
        }
        if ts.len() == 1
            && ts[0].k == TokKind::Grp
            && matches!(ts[0].op.as_str(), "(" | "$(" | "@(")
        {
            ts = ts[0]
                .kids
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .filter(|t| t.k != TokKind::Nl)
                .collect();
        } else if ts[0].k == TokKind::Op && ts[0].v == "!" {
            neg = !neg;
            ts = ts[1..].to_vec();
        } else if ts.len() >= 2
            && is_dash_op(ts[0])
            && ts[1].k == TokKind::Id
            && ts[1].v.eq_ignore_ascii_case("not")
        {
            neg = !neg;
            ts = ts[2..].to_vec();
        } else if ts[0].k == TokKind::Par && ts[0].v == "not" {
            neg = !neg;
            ts = ts[1..].to_vec();
        } else {
            break;
        }
    }
    if ts.is_empty() {
        return ("other", String::new());
    }
    let (mut cmp_i, mut cmp_op, mut step) = (None::<usize>, "", 0usize);
    for (i, &t) in ts.iter().enumerate() {
        if is_dash_op(t)
            && i + 1 < ts.len()
            && ts[i + 1].k == TokKind::Id
            && let Some(op) = match ts[i + 1].v.to_ascii_lowercase().as_str() {
                "eq" => Some("eq"),
                "ne" => Some("ne"),
                "gt" => Some("gt"),
                "lt" => Some("lt"),
                "ge" => Some("ge"),
                "le" => Some("le"),
                _ => None,
            }
        {
            cmp_i = Some(i);
            cmp_op = op;
            step = 2;
            break;
        }
        if t.k == TokKind::Par
            && matches!(t.v.as_str(), "eq" | "ne" | "gt" | "lt" | "ge" | "le")
        {
            cmp_i = Some(i);
            cmp_op = t.v.as_str();
            step = 1;
            break;
        }
    }
    let (cls, src) = if let Some(ci) = cmp_i {
        let (mut lk, mut ls) = cond_op_kind(&ts[..ci], err_vars, res_vars);
        let (mut rk, rs) = cond_op_kind(&ts[ci + step..], err_vars, res_vars);
        if matches!(lk, "zero" | "nonzero" | "true" | "false")
            && matches!(rk, "lec" | "ok" | "err" | "failcount" | "passflag" | "res")
        {
            (lk, ls, rk) = (rk, rs, lk);
            cmp_op = match cmp_op {
                "gt" => "lt",
                "lt" => "gt",
                "ge" => "le",
                "le" => "ge",
                other => other,
            };
        }
        let c = if matches!(lk, "lec" | "err" | "failcount") {
            if matches!(cmp_op, "ne" | "gt") && rk == "zero" {
                "failure"
            } else if cmp_op == "eq" && rk == "zero" {
                "success"
            } else if cmp_op == "eq" && rk == "nonzero" {
                "specific"
            } else {
                "other"
            }
        } else if matches!(lk, "ok" | "passflag") {
            if (cmp_op == "eq" && rk == "false") || (cmp_op == "ne" && rk == "true") {
                "failure"
            } else if (cmp_op == "eq" && rk == "true") || (cmp_op == "ne" && rk == "false") {
                "success"
            } else {
                "other"
            }
        } else {
            "other"
        };
        (c, ls)
    } else {
        let (lk, s) = cond_op_kind(&ts, err_vars, res_vars);
        let c = if matches!(lk, "lec" | "err" | "failcount") {
            "failure"
        } else if matches!(lk, "ok" | "passflag") {
            "success"
        } else {
            "other"
        };
        (c, s)
    };
    let final_cls = if neg && matches!(cls, "failure" | "success") {
        if cls == "failure" { "success" } else { "failure" }
    } else {
        cls
    };
    (final_cls, src)
}

pub(crate) fn is_discard_stmt(raw_stmt: &[&Token], depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    let (stmt, is_void) = strip_leading_cast(raw_stmt);
    if is_void || stmt.is_empty() {
        return true;
    }
    if stmt.len() == 1
        && stmt[0].k == TokKind::Grp
        && matches!(stmt[0].op.as_str(), "(" | "$(" | "@(")
    {
        return group_stmts(stmt[0].kids.as_deref().unwrap_or(&[]))
            .iter()
            .all(|s| is_discard_stmt(s, depth + 1));
    }
    if stmt.len() >= 3 && stmt[0].k == TokKind::Var && stmt[1].k == TokKind::Op && stmt[1].v == "="
    {
        return var_scope(&stmt[0].v).1 == "null";
    }
    let (parts, _) = split_tokens(&stmt, PIPE_OPS);
    if !stmt.iter().any(|t| t.k == TokKind::Kw)
        && parts
            .last()
            .is_some_and(|p| is_log_cmd(&cmd_name(cmd_head(p).0)))
    {
        return true;
    }
    if stmt
        .iter()
        .any(|t| t.k == TokKind::Kw || (t.k == TokKind::Op && t.v == "="))
        || cmd_head(&stmt).0.is_some()
    {
        return false;
    }
    !stmt
        .windows(2)
        .any(|w| w[0].k == TokKind::Id && w[1].k == TokKind::Grp && w[1].op == "(")
}

fn add_vars(toks: &[&Token], target: &mut HashSet<String>) {
    for tok in flat_token_refs(toks) {
        for nm in &tok.names {
            let b = var_scope(nm).1;
            if b != "null" && !b.is_empty() {
                target.insert(b);
            }
        }
    }
}

fn walk_guard_stmt(
    raw_z: &[&Token],
    depth: usize,
    direct: &mut HashSet<String>,
    deps: &mut HashMap<String, HashSet<String>>,
) {
    if depth > MAX_DEPTH {
        return;
    }
    let (z, is_void) = strip_leading_cast(raw_z);
    if is_void || z.is_empty() {
        return;
    }
    if z.len() == 1 && z[0].k == TokKind::Grp && matches!(z[0].op.as_str(), "(" | "$(" | "@(") {
        walk_guards(z[0].kids.as_deref().unwrap_or(&[]), depth + 1, direct, deps);
        return;
    }
    let kw = if z[0].k == TokKind::Kw { z[0].v.as_str() } else { "" };
    if kw == "if" {
        for (cond, body) in live_if_branches(&z) {
            let bk = body.kids.as_deref().unwrap_or(&[]);
            if let Some(c) = cond
                && group_stmts(bk).iter().any(|s| !is_discard_stmt(s, 0))
            {
                add_vars(&[c], direct);
            }
            walk_guards(bk, depth + 1, direct, deps);
        }
        return;
    }
    if matches!(kw, "exit" | "return" | "throw") {
        add_vars(&z[1..], direct);
        return;
    }
    if matches!(kw, "function" | "filter" | "workflow" | "param") {
        for &tok in &z {
            if tok.k == TokKind::Grp && tok.op == "(" {
                let non_nl: Vec<&Token> = tok
                    .kids
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|t| t.k != TokKind::Nl)
                    .collect();
                for ch in split_tokens(&non_nl, &[","]).0 {
                    if !ch.is_empty() {
                        walk_guard_stmt(&ch, depth + 1, direct, deps);
                    }
                }
            } else if tok.k == TokKind::Grp && tok.op == "{" {
                walk_guards(tok.kids.as_deref().unwrap_or(&[]), depth + 1, direct, deps);
            }
        }
        return;
    }
    if is_ctrl_kw(kw) || kw == "trap" || is_block_kw(kw) {
        for &tok in &z {
            if tok.k == TokKind::Grp && tok.op == "(" {
                add_vars(&[tok], direct);
            } else if tok.k == TokKind::Grp && tok.op == "{" {
                walk_guards(tok.kids.as_deref().unwrap_or(&[]), depth + 1, direct, deps);
            }
        }
        return;
    }
    if is_discard_stmt(raw_z, 0) {
        return;
    }
    let (targets, rhs) = extract_assign_chain(&z);
    if !targets.is_empty() {
        let (rhs_clean, _) = strip_leading_cast(&rhs);
        if rhs_clean
            .first()
            .is_some_and(|t| t.k == TokKind::Kw && is_ctrl_kw(&t.v))
        {
            walk_guard_stmt(&rhs_clean, depth + 1, direct, deps);
        } else {
            for (_, lhs_base) in targets {
                if lhs_base != "null" {
                    add_vars(&rhs, deps.entry(lhs_base).or_default());
                }
            }
        }
        return;
    }
    if let Some(eq) = find_assign_eq(&z)
        && z[0].k == TokKind::Var
    {
        let lhs_base = var_scope(&z[0].v).1;
        if lhs_base != "null" {
            add_vars(&z[eq + 1..], deps.entry(lhs_base).or_default());
        }
        return;
    }
    add_vars(&z, direct);
}

fn walk_guards(
    seq: &[Token],
    depth: usize,
    direct: &mut HashSet<String>,
    deps: &mut HashMap<String, HashSet<String>>,
) {
    if depth > MAX_DEPTH {
        return;
    }
    for raw_z in group_stmts(seq) {
        walk_guard_stmt(&raw_z, depth, direct, deps);
    }
}

pub(crate) fn compute_guards(root: &[Token]) -> HashSet<String> {
    let (mut direct, mut deps) = (HashSet::new(), HashMap::new());
    walk_guards(root, 0, &mut direct, &mut deps);
    let mut q: VecDeque<String> = direct.iter().cloned().collect();
    while let Some(cur) = q.pop_front() {
        if let Some(vs) = deps.get(&cur) {
            for v in vs {
                if direct.insert(v.clone()) {
                    q.push_back(v.clone());
                }
            }
        }
    }
    direct.remove("null");
    direct
}

pub(crate) fn reads_status(guard: &HashSet<String>, raw_stmt: &[&Token]) -> bool {
    if is_discard_stmt(raw_stmt, 0) {
        return false;
    }
    let (stmt, _) = strip_leading_cast(raw_stmt);
    if stmt.is_empty() {
        return false;
    }
    if stmt.len() == 1
        && stmt[0].k == TokKind::Grp
        && matches!(stmt[0].op.as_str(), "(" | "$(" | "@(")
    {
        return group_stmts(stmt[0].kids.as_deref().unwrap_or(&[]))
            .iter()
            .any(|s| reads_status(guard, s));
    }
    let kw = if stmt[0].k == TokKind::Kw { stmt[0].v.as_str() } else { "" };
    if matches!(kw, "function" | "filter" | "workflow" | "trap") {
        return false;
    }
    if kw == "if" {
        let mut always = false;
        for (cond, body) in split_if_branches(&stmt) {
            if always {
                break;
            }
            let truth = if cond.is_none() { "unknown" } else { cond_truth(cond) };
            if truth == "false" {
                continue;
            }
            let bs = group_stmts(body.kids.as_deref().unwrap_or(&[]));
            let cond_reads = cond.is_some_and(|c| {
                group_stmts(c.kids.as_deref().unwrap_or(&[]))
                    .iter()
                    .any(|q| reads_status(guard, q))
            });
            if (cond_reads && bs.iter().any(|q| !is_discard_stmt(q, 0)))
                || bs.iter().any(|q| reads_status(guard, q))
            {
                return true;
            }
            always = truth == "true";
        }
        return false;
    }
    if is_ctrl_kw(kw) || is_block_kw(kw) {
        return stmt.iter().any(|t| {
            t.k == TokKind::Grp
                && matches!(t.op.as_str(), "(" | "{")
                && group_stmts(t.kids.as_deref().unwrap_or(&[]))
                    .iter()
                    .any(|q| reads_status(guard, q))
        });
    }
    let (targets, rhs) = extract_assign_chain(&stmt);
    if !targets.is_empty() {
        let un = unwrap_expr_toks(&rhs);
        if un.len() == 1 && un[0].status {
            return targets.iter().any(|(_, b)| b != "null" && guard.contains(b));
        }
        return reads_status(guard, &rhs);
    }
    for &t in &stmt {
        if t.k == TokKind::Grp && matches!(t.op.as_str(), "(" | "$(" | "@(" | "{") {
            if group_stmts(t.kids.as_deref().unwrap_or(&[]))
                .iter()
                .any(|q| reads_status(guard, q))
            {
                return true;
            }
        } else if t.status
            || t.subs.iter().any(|sub| {
                group_stmts(sub.kids.as_deref().unwrap_or(&[]))
                    .iter()
                    .any(|q| reads_status(guard, q))
            })
        {
            return true;
        }
    }
    false
}

pub(crate) fn find_trap(seq: &[Token]) -> Option<u32> {
    for z in group_stmts(seq) {
        if z[0].k == TokKind::Kw
            && z[0].v == "trap"
            && let Some(body) = z.iter().copied().find(|t| t.k == TokKind::Grp && t.op == "{")
            && trap_masks(body.kids.as_deref().unwrap_or(&[]))
        {
            return Some(z[0].line);
        }
    }
    None
}

pub(crate) fn arg_captured(z: &[&Token], assign_cap: bool) -> bool {
    if z.len() > 2 && z[0].k == TokKind::Var && z[1].k == TokKind::Op && z[1].v == "=" {
        return assign_cap;
    }
    if is_discard_stmt(z, 0) {
        return false;
    }
    (z[0].k == TokKind::Kw
        && matches!(
            z[0].v.as_str(),
            "if" | "elseif" | "while" | "until" | "foreach" | "switch" | "return"
        ))
        || matches!(z[0].k, TokKind::Word | TokKind::Inv)
}
