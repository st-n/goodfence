#![forbid(unsafe_code)]
//! Bash/POSIX shell gate-bypass analyzer and sequential flow walker for v0.13.0 Shard A.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::authority::script::{BypassHit, ScriptConfig};
use crate::shell::arith::{ASCII_SH_WS, join_envs, resolve_trap_word};
pub use crate::shell::ast::{LexFn, RULE_BYPASS, RULE_TRAP_WARN};
use crate::shell::ast::{
    AoItem, CapMap, Env, Group, Node, ShellAnalyzer, WalkCtx, build_tree,
};
use crate::shell::edges::{
    Item, PyCmd, RUN2_OPT_ARGS, SimpleCmd, cmd_head, is_gate_sub, is_interp, is_mod, is_multi_sub, is_run2,
    is_shell_name, is_stem, is_tool, parse_other_interp, parse_python_cmd, parse_shell_cmd,
    set_flags, shebang_has_e, shopt_flags, skip_lead_opts, split_var_name, stem_gate, stem_name,
    strip_wrappers, sub_cmds, sub_name, test_runner, tool_name, tool_opt_args, unwrap_cmd_words,
};
use crate::shell::lex::{LexResult, ShellLimit};
use crate::shell::status::{fmt_ao, fmt_node};

const VAR_EVAL_LIMIT: usize = 100_000;

#[derive(Clone)]
struct ShellState {
    e: bool,
    e_set: bool,
    off: Option<(u32, String)>,
    poff: Option<(u32, String)>,
    err: bool,
    clr: Option<(u32, String)>,
}

struct PendingGate {
    gate: String,
    line: u32,
    off: Option<(u32, String)>,
    followed: bool,
}

#[derive(Clone, Copy)]
struct WalkScope<'a> {
    fn_name: &'a str,
    sub: bool,
    depth: usize,
}

struct WalkVars<'a> {
    st: &'a mut ShellState,
    env: &'a mut Env,
    cap: &'a mut CapMap,
}

impl<'a> ShellAnalyzer<'a> {
    fn new(lex_res: &'a LexResult, items_by_list: &[Vec<Item>], src: &str, config: &ScriptConfig, lex_fn: LexFn) -> Result<Self, ShellLimit> {
        let extra_gates: Vec<Vec<String>> = config
            .gate_commands
            .iter()
            .map(|e| e.split([' ', '\t', '\n']).filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>())
            .filter(|v| !v.is_empty())
            .collect();
        let mut vars: HashMap<String, Vec<Vec<String>>> = HashMap::new();
        let mut seen_vars: HashMap<String, HashSet<Vec<String>>> = HashMap::new();
        for items in items_by_list {
            for it in items {
                let Item::Cmd(c) = it else { continue };
                let extra_w = c.words.iter().filter(|w| w.raw.contains('=') && !w.raw.starts_with('-'));
                for a in c.assigns.iter().chain(extra_w) {
                    crate::shell::lex_tables::work(1);
                    let name = split_var_name(&a.raw).to_string();
                    let vals: Vec<String> = if let Some(arr) = &a.arr {
                        arr.iter().map(|w| w.val.clone()).collect()
                    } else {
                        let rhs = a.val.split_once('=').map_or("", |(_, r)| r);
                        rhs.split([' ', '\t', '\n']).filter(|s| !s.is_empty()).map(str::to_string).collect()
                    };
                    if seen_vars.entry(name.clone()).or_default().insert(vals.clone()) {
                        vars.entry(name).or_default().push(vals);
                    }
                }
            }
        }
        let vars: HashMap<String, Rc<Vec<Vec<String>>>> = vars.into_iter().map(|(k, v)| (k, Rc::new(v))).collect();
        let file_scalars = Self::collect_file_scalars(items_by_list);
        let mut fnbody: HashMap<String, Rc<Group>> = HashMap::new();
        let mut trees = Vec::with_capacity(items_by_list.len());
        for (idx, items) in items_by_list.iter().enumerate() {
            let mut root = build_tree(items, Some(&mut fnbody))?;
            root.sub = lex_res.subs.contains(&idx);
            trees.push(Rc::new(root));
        }
        let mut an = Self {
            shebang_e: shebang_has_e(src),
            lex_res,
            lex_fn,
            extra_gates,
            vars,
            var_cache: HashMap::new(),
            var_evals: 0,
            inline_active: HashSet::new(),
            file_scalars,
            fn_flags: fnbody.iter().map(|(name, body)| (name.clone(), Self::fnflags(body))).collect(),
            call_status: RefCell::default(),
            fnbody,
            trees,
            guard: HashSet::new(),
            fn_guard: RefCell::default(),
            fn_writes: HashMap::new(),
            gatefn: HashSet::new(),
        };
        an.guard = an.compute_guarded();
        let mut fnames: Vec<String> = an.fnbody.keys().cloned().collect();
        fnames.sort();
        for _ in 0..8 {
            let mut newly = Vec::new();
            for name in &fnames {
                if an.gatefn.contains(name) { continue; }
                let body = Rc::clone(&an.fnbody[name]);
                if !an.gates_group(&body, true)?.is_empty() {
                    newly.push(name.clone());
                }
            }
            if newly.is_empty() { break; }
            an.gatefn.extend(newly);
        }
        for name in &fnames {
            let body = Rc::clone(&an.fnbody[name]);
            let wv = an.written_vars(&body);
            an.fn_writes.insert(name.clone(), wv);
        }
        for _ in 0..8 {
            let mut changed = false;
            for name in &fnames {
                let body = Rc::clone(&an.fnbody[name]);
                let (mut ws, mut taint) = an.fn_writes[name].clone();
                for callee in an.direct_calls(&body) {
                    if let Some((cw, ct)) = an.fn_writes.get(&callee)
                        && ((*ct && !taint) || !cw.is_subset(&ws))
                    {
                        ws.extend(cw.iter().cloned());
                        taint |= *ct;
                        changed = true;
                    }
                }
                an.fn_writes.insert(name.clone(), (ws, taint));
            }
            if !changed { break; }
        }
        Ok(an)
    }

    fn match_extra_gate(&self, words: &[(String, bool)], base: &str) -> Option<String> {
        // The value of an option is no command: `cargo --config test run` runs no test.
        let tail = skip_lead_opts(&words[1..], tool_opt_args(base));
        for spec in &self.extra_gates {
            let head = &spec[0];
            let ok = if head.contains('/') { words[0].0 == *head } else { base == head };
            if !ok { continue; }
            if spec.len() == 1 { return Some(base.to_string()); }
            let rest: Vec<&str> = tail
                .iter()
                .map(|(word, _)| word.as_str())
                .filter(|a| !a.starts_with('-') && !a.starts_with('+') && *a != "\0")
                .collect();
            if rest.len() >= spec.len() - 1
                && rest[..spec.len() - 1].iter().zip(&spec[1..]).all(|(a, b)| *a == b)
            {
                return Some(spec.join(" "));
            }
        }
        None
    }

    fn gate(&mut self, c: &SimpleCmd) -> Result<Option<String>, ShellLimit> {
        if c.words.is_empty() { return Ok(None); }
        let x0 = &c.words[0];
        let mut res: Option<String> = None;
        if x0.dyn_part {
            let v = if x0.parts.len() == 1 && x0.val == "\0" { Some(x0.parts[0].clone()) } else { None };
            let rest: Vec<(String, bool)> = c.words[1..]
                .iter()
                .map(|y| if y.dyn_part { ("\0".to_string(), true) } else { (y.val.clone(), false) })
                .collect();
            if let Some(ref vn) = v && self.vars.contains_key(vn) {
                let key = (vn.clone(), rest.clone());
                if let Some(cached) = self.var_cache.get(&key) {
                    res = cached.clone();
                } else {
                    let vals_list = Rc::clone(&self.vars[vn]);
                    let mut found = None;
                    let mut joined: Vec<(String, bool)> = Vec::new();
                    for vals in vals_list.iter() {
                        crate::shell::lex_tables::work(vals.len() + rest.len() + 1);
                        self.var_evals += vals.len().max(rest.len()).max(1);
                        if self.var_evals > VAR_EVAL_LIMIT {
                            return Err(ShellLimit { cause: "shell-expansion", line: c.line });
                        }
                        joined.clear();
                        joined.reserve(vals.len() + rest.len());
                        joined.extend(vals.iter().map(|s| (s.clone(), false)));
                        joined.extend(rest.iter().cloned());
                        if let Some(g) = self.static_gate(&joined) {
                            found = Some(g);
                            break;
                        }
                    }
                    self.var_cache.insert(key, found.clone());
                    res = found;
                }
            }
            if res.is_none() && let Some(ref vn) = v {
                let lower = vn.to_ascii_lowercase();
                if lower.split('_').any(is_stem) || is_tool(&lower) {
                    res = Some(format!("${vn}"));
                }
            }
            if res.is_none() && let PyCmd::Mod(m, _) = parse_python_cmd(&rest) && is_mod(&m) {
                let mut py = vec![("python".to_string(), false)];
                py.extend(rest);
                res = self.static_gate(&py);
            }
            if res.is_none() && x0.val.contains('\0') && x0.val.contains('/') && stem_gate(&x0.val) {
                res = Some(x0.val.rsplit('/').next().unwrap_or(&x0.val).to_string());
            }
        } else {
            let all: Vec<(String, bool)> = c.words.iter().map(|y| (y.val.clone(), y.dyn_part)).collect();
            res = self.static_gate(&all);
        }
        if res.is_none() && !c.inline_subs.is_empty() {
            for &lid in &c.inline_subs {
                if lid < self.trees.len() && self.inline_active.insert(lid) {
                    let tree = Rc::clone(&self.trees[lid]);
                    let esc = self.escapes(&Node::Grp(tree), 0, true);
                    self.inline_active.remove(&lid);
                    let esc = esc?;
                    if !esc.is_empty() {
                        return Ok(Some(esc[0].0.clone()));
                    }
                }
            }
        }
        Ok(res)
    }

    fn static_gate(&self, words: &[(String, bool)]) -> Option<String> {
        let mut cur: Vec<(String, bool)> = words.to_vec();
        for _ in 0..32 {
            if cur.is_empty() { break; }
            cur = strip_wrappers(&cur, false).0;
            if cur.is_empty() || cur[0].1 { break; }
            let b = cur[0].0.rsplit('/').next().unwrap_or(&cur[0].0);
            if cur[0].0 == "." || cur[0].0 == "source" {
                let arg = if cur.len() > 2 && cur[1].0 == "--" && !cur[1].1 { cur[2].0.as_str() }
                    else if cur.len() > 1 { cur[1].0.as_str() } else { "" };
                return (!arg.is_empty() && stem_name(arg))
                    .then(|| arg.rsplit('/').next().unwrap_or(arg).to_string());
            }
            let tool_opts = tool_opt_args(b);
            let sub_tail = if tool_opts.is_empty() { &cur[1..] } else { skip_lead_opts(&cur[1..], tool_opts) };
            if !sub_tail.is_empty() && !sub_tail[0].1 && is_run2(b, &sub_tail[0].0) {
                if matches!(b, "npm" | "pnpm" | "yarn" | "bun") && sub_tail[0].0 == "run" {
                    return (sub_tail.len() > 1 && sub_tail[1].0.split(['-', '_', '.', ':']).any(is_stem))
                        .then(|| format!("{b} run {}", sub_tail[1].0));
                }
                cur = skip_lead_opts(&sub_tail[1..], RUN2_OPT_ARGS).to_vec();
                continue;
            }
            if matches!(b, "npx" | "bunx" | "uvx") {
                cur = skip_lead_opts(&cur[1..], tool_opts).to_vec();
                continue;
            }
            break;
        }
        if cur.is_empty() || cur[0].1 { return None; }
        let w: Vec<String> = cur.iter().map(|(v, _)| v.clone()).collect();
        let b = w[0].rsplit('/').next().unwrap_or(&w[0]);
        if self.gatefn.contains(b) && !w[0].contains('/') { return Some(b.to_string()); }
        if let Some(gate) = test_runner(&w) { return Some(gate); }
        if let Some(extra) = self.match_extra_gate(&cur, b) { return Some(extra); }
        let b = tool_name(b);
        if b == "goodfence" {
            let ok = w[1..w.len().min(3)].iter().any(|x| matches!(x.as_str(), "check" | "lease-check" | "hook"));
            if !ok { return None; }
        }
        // Asked for its version or its help and nothing else, a tool checks nothing.
        if let [_, middle @ .., last] = &w[..]
            && matches!(last.as_str(), "--version" | "--help")
            && (middle.is_empty() || b == "cargo" && matches!(middle, [sub] if !sub.starts_with(['-', '+', '\0'])))
            && (is_tool(b) || sub_cmds(b).is_some())
        {
            return None;
        }
        if is_tool(b) { return Some(b.to_string()); }
        if sub_cmds(b).is_some() {
            let tool_opts = tool_opt_args(b);
            let sub_tail = if tool_opts.is_empty() { &cur[1..] } else { skip_lead_opts(&cur[1..], tool_opts) };
            for (a, _) in sub_tail {
                if a.starts_with('-') || a.starts_with('+') || a == "\0" { continue; }
                let a = sub_name(b, a);
                if is_gate_sub(b, a, &w) { return Some(format!("{b} {a}")); }
                if !is_multi_sub(b) { break; }
            }
            return None;
        }
        if is_interp(b) {
            let target = if is_shell_name(b) {
                let (has_c, has_s, first_pos) = parse_shell_cmd(&cur[1..]);
                if has_c || has_s { return None; }
                first_pos.map(|x| x.0.as_str())
            } else if b.starts_with("python") {
                match parse_python_cmd(&cur[1..]) {
                    PyCmd::Mod(m, rest) => {
                        if !is_mod(&m) { return None; }
                        let mut sub_w = vec![(m.clone(), false)];
                        sub_w.extend(rest.iter().cloned());
                        let inner = self.static_gate(&sub_w);
                        return if m == "goodfence" { inner } else { inner.or(Some(m)) };
                    }
                    PyCmd::Script(s) => Some(s),
                    PyCmd::None => None,
                }
            } else {
                parse_other_interp(b, &cur[1..])
            };
            let t = target?;
            let cand = if t.contains('/') { t.to_string() } else { format!("./{t}") };
            return stem_gate(&cand).then(|| t.rsplit('/').next().unwrap_or(t).to_string());
        }
        stem_gate(&w[0]).then(|| b.to_string())
    }

    fn gates(&mut self, node: &Node) -> Result<Vec<(String, u32)>, ShellLimit> {
        match node {
            Node::Cmd(c) => Ok(self.gate(c)?.map_or_else(Vec::new, |g| vec![(g, c.line)])),
            Node::Grp(g) => self.gates_group(g, true),
        }
    }

    fn gates_group(&mut self, root: &Rc<Group>, is_root_fn: bool) -> Result<Vec<(String, u32)>, ShellLimit> {
        let mut out = Vec::new();
        let mut st: Vec<(Rc<Group>, bool)> = vec![(Rc::clone(root), is_root_fn)];
        while let Some((g, ok)) = st.pop() {
            if g.fn_info.is_some() && !ok { continue; }
            for seg in &g.segs {
                for ao in seg {
                    for item in ao {
                        for p in &item.pipe {
                            match p {
                                Node::Cmd(c) => if let Some(gn) = self.gate(c)? { out.push((gn, c.line)); },
                                Node::Grp(cg) => st.push((Rc::clone(cg), false)),
                            }
                        }
                    }
                }
            }
        }
        out.sort_by_key(|pair| pair.1);
        Ok(out)
    }

    fn subgates(&mut self, node: &Node, fn_name: &str) -> Result<Vec<(String, u32)>, ShellLimit> {
        let Node::Cmd(c) = node else { return Ok(Vec::new()) };
        if !c.words.is_empty() || c.assigns.is_empty() { return Ok(Vec::new()); }
        let a = c.assigns.last().expect("assign");
        let (lhs, val) = a.val.split_once('=').unwrap_or((a.val.as_str(), ""));
        let name = lhs.split(['[', '+']).next().unwrap_or(lhs);
        if a.subs.len() != 1 || val != "\0" || self.is_guarded(name, fn_name) || a.subs[0] >= self.trees.len() {
            return Ok(Vec::new());
        }
        let tree = Rc::clone(&self.trees[a.subs[0]]);
        self.escapes_group(&tree, 0, true)
    }

    fn escapes(&mut self, node: &Node, depth: usize, ignore_fn: bool) -> Result<Vec<(String, u32)>, ShellLimit> {
        match node {
            Node::Cmd(c) => match self.gate(c)? {
                Some(g) => Ok(vec![(g, c.line)]),
                None => self.subgates(node, ""),
            },
            Node::Grp(g) => self.escapes_group(g, depth, ignore_fn),
        }
    }

    fn escapes_group(&mut self, g: &Rc<Group>, depth: usize, ignore_fn: bool) -> Result<Vec<(String, u32)>, ShellLimit> {
        if (g.fn_info.is_some() && !ignore_fn) || depth > 8 { return Ok(Vec::new()); }
        let mut out = Vec::new();
        for (kind, seg) in g.kinds.iter().zip(&g.segs) {
            if matches!(kind.as_str(), "if" | "while" | "until" | "elif") || seg.is_empty() { continue; }
            let ao = seg.last().expect("ao");
            for (k, item) in ao.iter().enumerate() {
                if !item.neg && !ao[k + 1..].iter().any(|x| x.op == "||") && let Some(last_p) = item.pipe.last() {
                    out.extend(self.escapes(last_p, depth + 1, false)?);
                }
            }
        }
        Ok(out)
    }

    /// The first gate that the commands would run. A function that they only define runs none.
    fn first_gate(&mut self, commands: &[Vec<AoItem>]) -> Result<Option<String>, ShellLimit> {
        for node in commands.iter().flatten().flat_map(|item| &item.pipe) {
            if matches!(node, Node::Grp(g) if g.fn_info.is_some()) { continue; }
            if let Some((gate, _)) = self.gates(node)?.into_iter().next() { return Ok(Some(gate)); }
        }
        Ok(None)
    }

    /// Whether a function with this name takes the place of a gate tool.
    fn hides_tool(&self, name: &str) -> bool {
        let tool = tool_name(name);
        is_tool(tool) || sub_cmds(tool).is_some() || self.extra_gates.iter().any(|spec| spec[0] == name)
    }

    /// Whether the function runs nothing but functions that do nothing, and always succeeds.
    fn is_idle(&self, body: &Rc<Group>, idle_fns: &HashMap<String, (u32, String)>) -> bool {
        let does_nothing = |name: &str| {
            idle_fns.contains_key(name)
                || matches!(name, ":" | "true" | "echo" | "printf" | "return" | "exit") && !self.fnbody.contains_key(name)
        };
        let is_idle = |ao: &Vec<AoItem>| {
            matches!(&ao[..], [AoItem { op, neg: false, pipe }] if op != "&" && matches!(&pipe[..], [Node::Cmd(c)]
                if does_nothing(cmd_head(c))
                    && c.inline_subs.is_empty() && c.words.iter().all(|word| word.subs.is_empty())))
        };
        body.open_tok == "{" && body.segs[0].iter().all(is_idle)
            && self.status_plain(&Node::Grp(Rc::clone(body)), &self.file_scalars, "Z", false).starts_with('Z')
    }

    fn hits(&mut self) -> Result<Vec<BypassHit>, ShellLimit> {
        let mut ctx = WalkCtx::default();
        let roots: Vec<Rc<Group>> = self.trees.clone();
        for root in &roots {
            let mut st = ShellState {
                e: self.shebang_e && !root.sub, e_set: false, off: None, poff: None, err: false, clr: None,
            };
            let (mut env, mut cap) = (Env::new(), CapMap::new());
            let mut vars = WalkVars { st: &mut st, env: &mut env, cap: &mut cap };
            let scope = WalkScope { fn_name: "", sub: root.sub, depth: 0 };
            self.walk(root, &mut vars, &mut ctx, scope)?;
        }
        let first_gate = ctx.seen.first().cloned();
        let mut out: Vec<BypassHit> = Vec::new();
        for h in ctx.out {
            let Some(gate) = h.gate.or_else(|| first_gate.clone()) else { continue };
            out.push(BypassHit {
                line: h.line, kind: h.kind.to_string(), gate, enclosing_function: h.fn_name,
                statement: h.stmt, rule: h.rule.to_string(),
            });
        }
        out.sort_by(|a, b| {
            (a.line, &a.rule, &a.kind, &a.gate, &a.enclosing_function, &a.statement)
                .cmp(&(b.line, &b.rule, &b.kind, &b.gate, &b.enclosing_function, &b.statement))
        });
        out.dedup();
        Ok(out)
    }

    fn walk_seg(
        &mut self,
        seg: &[Vec<AoItem>],
        cond: bool,
        vars: &mut WalkVars<'_>,
        ctx: &mut WalkCtx,
        scope: WalkScope<'_>,
    ) -> Result<bool, ShellLimit> {
        let WalkScope { fn_name, sub, depth } = scope;
        let mut pend: Option<PendingGate> = None;
        let mut last_status = "U".to_string();
        let last_idx = seg.len().saturating_sub(1);
        let mut terminated = false;
        for (idx, ao) in seg.iter().enumerate() {
            let bg = ao[0].op == "&";
            let simple: Option<&Node> = if ao.len() == 1 && ao[0].pipe.len() == 1 { Some(&ao[0].pipe[0]) } else { None };
            if let Some(Node::Grp(g)) = simple && let Some((ref gfn, _)) = g.fn_info {
                let mut fn_st = ShellState {
                    e: vars.st.e, e_set: vars.st.e_set, off: vars.st.off.clone(), poff: vars.st.poff.clone(), err: false, clr: None,
                };
                let mut fn_env = self.file_scalars.clone();
                let mut fn_cap = CapMap::new();
                let mut fn_vars = WalkVars { st: &mut fn_st, env: &mut fn_env, cap: &mut fn_cap };
                self.walk(g, &mut fn_vars, ctx, WalkScope { fn_name: gfn, sub, depth: depth + 1 })?;
                // Under a condition the function may stand in for a tool that is not installed.
                if !self.is_idle(g, &ctx.idle_fns) {
                    ctx.forget_idle(gfn);
                } else if depth == 0 && !sub {
                    ctx.idle_fns.insert(gfn.clone(), (g.line, fmt_node(&Node::Grp(Rc::clone(g)), 200)));
                }
                continue;
            }
            let simple_cmd = match simple { Some(Node::Cmd(sc)) => Some(sc), _ => None };
            let uw = simple_cmd.map_or(&[][..], |sc| unwrap_cmd_words(&sc.words));
            let w: Vec<&str> = uw.iter().map(|x| x.val.as_str()).collect();
            if !vars.cap.is_empty() && let Some(sc) = simple_cmd {
                self.check_cap_clobber(sc, vars.cap, ctx, fn_name, sub);
            }
            if let Some(ref pg) = pend {
                let mut cleared = false;
                'chk: for item in ao {
                    for c in &item.pipe {
                        match c {
                            Node::Grp(cg) => if Self::reads_status_first(cg) { cleared = true; break 'chk; },
                            Node::Cmd(sc) if sc.words.iter().chain(&sc.assigns).any(|x| x.status) => {
                                if matches!(cmd_head(sc), ":" | "true" | "false") || Self::logs(sc, !fn_name.is_empty(), sub, false) {
                                    continue;
                                }
                                if sc.words.is_empty() {
                                    let vnm = split_var_name(&sc.assigns.last().expect("a").raw);
                                    if !self.is_guarded(vnm, fn_name) { continue; }
                                    vars.cap.insert(vnm.to_string(), (pg.gate.clone(), pg.line));
                                }
                                cleared = true;
                                break 'chk;
                            }
                            Node::Cmd(_) => {}
                        }
                    }
                }
                if cleared { pend = None; }
            }
            if let Some(pg) = pend.take() {
                let s_ = if bg {
                    "Z".to_string()
                } else if ao.len() == 1 {
                    self.pipe_status_plain(ao[0].neg, &ao[0].pipe, vars.env, &last_status)
                } else { "U".to_string() };
                if s_ == "Z!" {
                    let sn = simple.expect("simple");
                    ctx.push("exit-0", Some(pg.gate), sn.line(), fn_name, fmt_node(sn, 200), RULE_BYPASS);
                } else if s_ == "N" {
                } else if matches!(w.first().copied(), Some("set" | "shopt" | "trap")) || s_ == "Z" || s_.starts_with("C:") {
                    if s_ == "Z" && matches!(w.first().copied(), Some("true" | ":")) && idx == last_idx {
                        let sn = simple.expect("simple");
                        ctx.push("exit-0", Some(pg.gate), sn.line(), fn_name, fmt_node(sn, 200), RULE_BYPASS);
                    } else {
                        pend = Some(PendingGate { followed: true, ..pg });
                    }
                } else if let Some((oln, ostmt)) = pg.off {
                    ctx.push("set+e", Some(pg.gate), oln, fn_name, ostmt, RULE_BYPASS);
                }
            }
            if !bg && let Some(sc) = simple_cmd {
                if !uw.is_empty() && !uw[0].dyn_part && matches!(w[0], "set" | "shopt") {
                    let (e2, p2) = if w[0] == "set" { set_flags(&w[1..]) } else { shopt_flags(&w[1..]) };
                    Self::apply_flags(vars.st, e2, p2, sc.line, fmt_node(&Node::Cmd(sc.clone()), 200));
                    last_status = "Z".to_string();
                    continue;
                }
                if let Some(&w0) = w.first() && !w0.contains('/') && let Some(&(e2, p2)) = self.fn_flags.get(w0) {
                    Self::apply_flags(vars.st, e2, p2, sc.line, fmt_node(&Node::Cmd(sc.clone()), 200));
                }
                if w.len() >= 3 && w[0] == "trap" && !uw[0].dyn_part {
                    self.handle_trap(sc, vars.st, vars.env, ctx, fn_name);
                }
            }
            let mut left: Vec<(String, u32)> = Vec::new();
            let mut ao_stmt: Option<String> = None;
            let mut stage_envs: Vec<Env> = Vec::new();
            for (s_idx, item) in ao.iter().enumerate() {
                let mut cloned_env = if s_idx == 0 && !bg { None } else { Some(vars.env.clone()) };
                let s_env: &mut Env = if let Some(ref mut ce) = cloned_env { ce } else { vars.env };
                if item.op == "||" && !left.is_empty() {
                    let s = self.pipe_status_plain(item.neg, &item.pipe, s_env, "F");
                    let dead = s.strip_prefix("C:").is_some_and(|v| !self.is_guarded(v, fn_name));
                    if s == "Z" || s == "Z!" || dead {
                        let stmt_s = ao_stmt.get_or_insert_with(|| fmt_ao(ao, 200)).clone();
                        let hkind = if dead { "or-unread" } else { "or-noop" };
                        let ln = item.pipe[0].line();
                        for (gn, _) in left.drain(..) {
                            ctx.push(hkind, Some(gn), ln, fn_name, stmt_s.clone(), RULE_BYPASS);
                        }
                    } else if s == "N" || s.starts_with("C:") {
                        if let Some(v) = s.strip_prefix("C:") && let Some(last_l) = left.last() {
                            vars.cap.insert(v.to_string(), last_l.clone());
                        }
                        left.clear();
                    }
                }
                let mut here = Vec::new();
                for c in &item.pipe {
                    let gates = self.gates(c)?;
                    // `command pytest` and a path go past the function.
                    if let (Node::Cmd(sc), Some((gate, _))) = (c, gates.first())
                        && let Some(word) = sc.words.first().filter(|word| self.hides_tool(&word.val))
                        && let Some((line, stmt)) = ctx.idle_fns.remove(&word.val)
                    {
                        ctx.push("fn-noop", Some(gate.clone()), line, fn_name, stmt, RULE_BYPASS);
                    }
                    if let Node::Cmd(sc) = c {
                        match cmd_head(sc) {
                            "unset" if sc.words.iter().all(|word| !word.dyn_part) => {
                                sc.words.iter().for_each(|word| ctx.forget_idle(&word.val));
                            }
                            // Nobody knows what these define or take back.
                            "unset" | "." | "source" | "eval" => ctx.idle_fns.clear(),
                            _ => {}
                        }
                    }
                    here.extend(gates);
                    here.extend(self.subgates(c, fn_name)?);
                }
                for (gn, _) in &here { ctx.seen.push(gn.clone()); }
                left.extend(here.iter().cloned());
                if !here.is_empty() && !vars.st.e_set && let Some((cln, cstmt)) = vars.st.clr.take() {
                    ctx.push("trap", Some(here[0].0.clone()), cln, fn_name, cstmt, RULE_BYPASS);
                }
                if let Some((pln, ref pstmt)) = vars.st.poff && item.pipe.len() > 1 {
                    let mut inner = Vec::new();
                    for c in &item.pipe[..item.pipe.len() - 1] { inner.extend(self.gates(c)?); }
                    if let Some((gn, _)) = inner.first() {
                        ctx.push("set+pipefail", Some(gn.clone()), pln, fn_name, pstmt.clone(), RULE_BYPASS);
                    }
                }
                for c in &item.pipe {
                    match c {
                        Node::Grp(cg) => {
                            let child_scope = WalkScope { fn_name, sub: sub || bg, depth: depth + 1 };
                            if !bg && item.pipe.len() == 1 && cg.open_tok != "(" {
                                let mut sub_vars = WalkVars { st: vars.st, env: s_env, cap: vars.cap };
                                let t = self.walk(cg, &mut sub_vars, ctx, child_scope)?;
                                terminated |= t && ao.len() == 1;
                            } else {
                                let (mut st_c, mut env_c, mut cap_c) = (vars.st.clone(), s_env.clone(), vars.cap.clone());
                                let mut sub_vars = WalkVars { st: &mut st_c, env: &mut env_c, cap: &mut cap_c };
                                self.walk(cg, &mut sub_vars, ctx, child_scope)?;
                            }
                        }
                        Node::Cmd(sc) => {
                            if !vars.cap.is_empty() && s_idx > 0 {
                                Self::consume_cap_reads(sc, vars.cap, fn_name, sub, item.pipe.len() > 1);
                            }
                            if !bg && item.pipe.len() == 1 {
                                self.update_env_cmd(sc, s_env);
                            }
                        }
                    }
                }
                if let Some(ce) = cloned_env { stage_envs.push(ce); }
            }
            if !stage_envs.is_empty() && !bg {
                let mut all = Vec::with_capacity(1 + stage_envs.len());
                all.push(vars.env.clone());
                all.extend(stage_envs);
                *vars.env = join_envs(&all);
            }
            if idx < last_idx {
                last_status = if bg {
                    "Z".to_string()
                } else if ao.len() == 1 {
                    self.pipe_status_plain(ao[0].neg, &ao[0].pipe, vars.env, &last_status)
                } else {
                    match Self::eval_ao(ao, vars.env).0 {
                        Some(true) => "Z".to_string(),
                        Some(false) => "F".to_string(),
                        None => "U".to_string(),
                    }
                };
            }
            if (bg || !vars.st.e_set) && !cond && !ao.last().expect("ao").neg && !ao[1..].iter().any(|x| x.op == "||") {
                let mut esc = Vec::new();
                for item in ao {
                    if !item.neg && let Some(lp) = item.pipe.last() {
                        esc.extend(self.escapes(lp, 0, false)?);
                    }
                }
                if let Some((gn, gln)) = esc.last() {
                    pend = Some(PendingGate { gate: gn.clone(), line: *gln, off: vars.st.off.clone(), followed: false });
                    if !bg {
                        last_status = "U".to_string();
                    }
                }
            }
            if Self::is_uncond_term(ao) || terminated {
                // A script can have a function with the name of what ends it.
                let is_end = last_status == "Z!" && !["exit", "return", "exec"].iter().any(|name| self.fnbody.contains_key(*name));
                if is_end && let Some(gate) = self.first_gate(&seg[idx + 1..])? {
                    let end = &ao[0].pipe[0];
                    ctx.push("exit-0", Some(gate), end.line(), fn_name, fmt_node(end, 200), RULE_BYPASS);
                }
                terminated = true;
                break;
            }
        }
        if let Some(PendingGate { gate: pgate, off: Some((oln, ostmt)), followed: true, .. }) = pend {
            ctx.push("set+e", Some(pgate), oln, fn_name, ostmt, RULE_BYPASS);
        }
        Ok(terminated)
    }

    fn walk(
        &mut self,
        node: &Group,
        vars: &mut WalkVars<'_>,
        ctx: &mut WalkCtx,
        scope: WalkScope<'_>,
    ) -> Result<bool, ShellLimit> {
        if scope.depth > 64 {
            return Err(ShellLimit { cause: "shell-nesting", line: node.line });
        }
        if node.open_tok == "if" {
            let (mut b_envs, mut cur_env, mut prior_true, mut i) = (Vec::new(), vars.env.clone(), false, 0);
            while i < node.kinds.len() {
                let (k, seg) = (node.kinds[i].as_str(), &node.segs[i]);
                if k == "if" || k == "elif" {
                    let has_then = node.kinds.get(i + 1).map(String::as_str) == Some("then");
                    if !prior_true {
                        let mut cond_vars = WalkVars { st: vars.st, env: &mut cur_env, cap: vars.cap };
                        self.walk_seg(seg, true, &mut cond_vars, ctx, scope)?;
                        let ct = seg.last().and_then(|ao| Self::eval_ao(ao, &cur_env).0);
                        if has_then && ct != Some(false) {
                            let (mut st_c, mut t_env, mut cap_c) = (vars.st.clone(), cur_env.clone(), vars.cap.clone());
                            let mut then_vars = WalkVars { st: &mut st_c, env: &mut t_env, cap: &mut cap_c };
                            if !self.walk_seg(&node.segs[i + 1], false, &mut then_vars, ctx, scope)? {
                                b_envs.push(t_env);
                            }
                        }
                        prior_true = ct == Some(true);
                    }
                    i += if has_then { 2 } else { 1 };
                } else {
                    if k != "else" || !prior_true {
                        let (mut st_c, mut e_env, mut cap_c) = (vars.st.clone(), cur_env.clone(), vars.cap.clone());
                        let mut else_vars = WalkVars { st: &mut st_c, env: &mut e_env, cap: &mut cap_c };
                        if !self.walk_seg(seg, false, &mut else_vars, ctx, scope)? {
                            b_envs.push(e_env);
                        }
                        prior_true = true;
                    }
                    i += 1;
                }
            }
            if !prior_true { b_envs.push(cur_env); }
            if b_envs.is_empty() { return Ok(true); }
            *vars.env = join_envs(&b_envs);
            return Ok(false);
        }
        if node.open_tok == "case" {
            for nm in &node.hdr_parts { vars.cap.remove(nm); }
            let mut b_envs = Vec::new();
            let rsegs: Vec<Vec<Vec<AoItem>>> = Self::reachable_segs(node, vars.env).into_iter().cloned().collect();
            for seg in &rsegs {
                let (mut st_c, mut c_env, mut cap_c) = (vars.st.clone(), vars.env.clone(), vars.cap.clone());
                let mut case_vars = WalkVars { st: &mut st_c, env: &mut c_env, cap: &mut cap_c };
                if !self.walk_seg(seg, false, &mut case_vars, ctx, scope)? {
                    b_envs.push(c_env);
                }
            }
            let has_star = node.arm_pats.iter().any(|ps| ps.iter().any(|p| p.0 == "*" && !p.1 && !p.2));
            if !has_star { b_envs.push(vars.env.clone()); }
            if !b_envs.is_empty() { *vars.env = join_envs(&b_envs); }
            return Ok(false);
        }
        if matches!(node.open_tok.as_str(), "while" | "until" | "for" | "select") {
            let rsegs: Vec<Vec<Vec<AoItem>>> = Self::reachable_segs(node, vars.env).into_iter().cloned().collect();
            if rsegs.is_empty() || (matches!(node.open_tok.as_str(), "while" | "until") && rsegs.len() == 1 && node.segs.len() >= 2) {
                for seg in &rsegs {
                    self.walk_seg(seg, true, vars, ctx, scope)?;
                }
                return Ok(false);
            }
            let (ws, taint) = self.written_vars(node);
            if taint { for v in vars.env.values_mut() { *v = None; } }
            else { for nm in &ws { vars.env.insert(nm.clone(), None); } }
            for (kind, seg) in node.kinds.iter().zip(&node.segs) {
                let (mut e_c, mut cap_c) = (vars.env.clone(), vars.cap.clone());
                let mut loop_vars = WalkVars { st: vars.st, env: &mut e_c, cap: &mut cap_c };
                self.walk_seg(seg, matches!(kind.as_str(), "while" | "until"), &mut loop_vars, ctx, scope)?;
            }
            if taint { for v in vars.env.values_mut() { *v = None; } }
            else { for nm in &ws { vars.env.insert(nm.clone(), None); } }
            return Ok(false);
        }
        let mut any_term = false;
        for (kind, seg) in node.kinds.iter().zip(&node.segs) {
            if self.walk_seg(seg, matches!(kind.as_str(), "if" | "while" | "until" | "elif"), vars, ctx, scope)? {
                any_term = true;
            }
        }
        Ok(any_term)
    }

    fn apply_flags(st: &mut ShellState, e: Option<bool>, p: Option<bool>, line: u32, stmt: String) {
        if let Some(ev) = e {
            st.e = ev;
            st.e_set = ev;
            st.off = if ev { None } else { Some((line, stmt.clone())) };
        }
        if let Some(pv) = p {
            st.poff = if pv { None } else { Some((line, stmt)) };
        }
    }

    fn handle_trap(&self, cmd: &SimpleCmd, st: &mut ShellState, env: &Env, ctx: &mut WalkCtx, fn_name: &str) {
        let line = cmd.line;
        let stmt = fmt_node(&Node::Cmd(cmd.clone()), 200);
        let words = unwrap_cmd_words(&cmd.words);
        let k = if words.len() > 1 && !words[1].dyn_part && words[1].val == "--" { 2 } else { 1 };
        if k + 1 >= words.len() || (!words[k].dyn_part && matches!(words[k].val.as_str(), "-p" | "-l")) {
            return;
        }
        let sigs: HashSet<String> = words[k + 1..].iter().filter(|x| !x.dyn_part).map(|x| {
            let u = x.val.to_ascii_uppercase();
            u.strip_prefix("SIG").unwrap_or(&u).to_string()
        }).collect();
        let resolved = if words[k].dyn_part { resolve_trap_word(&words[k], env) } else { Some(words[k].val.clone()) };
        let Some(resolved) = resolved else {
            if sigs.contains("ERR") { st.err = false; st.clr = None; }
            return;
        };
        let act = resolved.trim_matches(ASCII_SH_WS);
        let kind = if matches!(act, "" | "-") { "" } else { self.trapped(act, &self.file_scalars) };
        if (sigs.contains("EXIT") || sigs.contains("0") || sigs.contains("ERR")) && kind == "zero" {
            ctx.push("trap", None, line, fn_name, stmt, RULE_BYPASS);
        } else if sigs.contains("ERR") {
            if matches!(act, "" | ":" | "true" | "-") {
                if st.err && !st.e_set { st.clr = Some((line, stmt)); }
                else if act != "-" { ctx.push("trap", None, line, fn_name, stmt, RULE_TRAP_WARN); }
                st.err = false;
            } else if kind == "abort" {
                st.err = true;
                st.clr = None;
            } else {
                if st.err && !st.e_set { st.clr = Some((line, stmt)); }
                st.err = false;
            }
        }
    }

    fn exec_commands(&mut self) -> Vec<(u32, Vec<String>, bool)> {
        let mut out = Vec::new();
        let mut stack = HashSet::new();
        let top = self.lex_res.top_count.min(self.trees.len());
        for idx in 0..top {
            let root = Rc::clone(&self.trees[idx]);
            self.walk_exec_group(&root, true, 0, &mut stack, &mut out);
        }
        out
    }

    fn walk_exec_group(
        &mut self,
        node: &Group,
        uncond: bool,
        depth: usize,
        call_stack: &mut HashSet<String>,
        out: &mut Vec<(u32, Vec<String>, bool)>,
    ) -> bool {
        if depth > 64 {
            return false;
        }
        let empty_env = Env::new();
        if node.open_tok == "if" {
            let mut prior_true = false;
            let mut all_false = true;
            let mut i = 0;
            while i < node.kinds.len() {
                let k = node.kinds[i].as_str();
                if k == "if" || k == "elif" {
                    let has_then = i + 1 < node.kinds.len() && node.kinds[i + 1] == "then";
                    if !prior_true {
                        let seg = &node.segs[i];
                        self.walk_exec_seg(seg, false, depth + 1, call_stack, out);
                        let ct = seg.last().and_then(|last| Self::eval_ao(last, &empty_env).0);
                        if has_then && ct != Some(false) {
                            let br_uncond = uncond && ct == Some(true);
                            self.walk_exec_seg(&node.segs[i + 1], br_uncond, depth + 1, call_stack, out);
                        }
                        if ct != Some(false) {
                            all_false = false;
                        }
                        prior_true = ct == Some(true);
                    }
                    i += if has_then { 2 } else { 1 };
                } else {
                    if k != "else" || !prior_true {
                        let br_uncond = uncond && k == "else" && all_false;
                        self.walk_exec_seg(&node.segs[i], br_uncond, depth + 1, call_stack, out);
                        prior_true = true;
                    }
                    i += 1;
                }
            }
            return false;
        }
        if node.open_tok == "case" {
            for seg in Self::reachable_segs(node, &empty_env) {
                self.walk_exec_seg(seg, false, depth + 1, call_stack, out);
            }
            return false;
        }
        if matches!(node.open_tok.as_str(), "while" | "until" | "for" | "select") {
            let rsegs = Self::reachable_segs(node, &empty_env);
            if rsegs.is_empty()
                || (matches!(node.open_tok.as_str(), "while" | "until") && rsegs.len() == 1 && node.segs.len() >= 2)
            {
                return false;
            }
            for seg in &node.segs {
                self.walk_exec_seg(seg, false, depth + 1, call_stack, out);
            }
            return false;
        }
        let mut term = false;
        for seg in &node.segs {
            if self.walk_exec_seg(seg, uncond, depth + 1, call_stack, out) {
                term = true;
                break;
            }
        }
        term
    }

    fn walk_exec_seg(
        &mut self,
        seg: &[Vec<AoItem>],
        uncond: bool,
        depth: usize,
        call_stack: &mut HashSet<String>,
        out: &mut Vec<(u32, Vec<String>, bool)>,
    ) -> bool {
        let empty_env = Env::new();
        for ao in seg {
            if ao.len() == 1
                && ao[0].pipe.len() == 1
                && let Node::Grp(g) = &ao[0].pipe[0]
                && g.fn_info.is_some()
            {
                continue;
            }
            let bg = ao[0].op == "&";
            let mut prev_const: Option<bool> = None;
            let mut terminated = false;
            for (s_idx, stage) in ao.iter().enumerate() {
                if s_idx > 0 {
                    if stage.op == "&&" && prev_const == Some(false) {
                        break;
                    }
                    if stage.op == "||" && prev_const == Some(true) {
                        break;
                    }
                }
                let stage_uncond = uncond
                    && !bg
                    && (s_idx == 0 || stage.op == "&&" || (stage.op == "||" && prev_const == Some(false)));
                for c in &stage.pipe {
                    match c {
                        Node::Grp(g) => {
                            if !bg && stage.pipe.len() == 1 && g.open_tok != "(" {
                                terminated |= self.walk_exec_group(g, stage_uncond, depth + 1, call_stack, out)
                                    && ao.len() == 1;
                            } else {
                                self.walk_exec_group(g, stage_uncond, depth + 1, call_stack, out);
                            }
                        }
                        Node::Cmd(cmd) => {
                            if !cmd.words.is_empty() {
                                let words: Vec<String> = cmd
                                    .words
                                    .iter()
                                    .map(|w| if w.dyn_part { w.val.replace('\0', "$") } else { w.val.clone() })
                                    .collect();
                                out.push((cmd.line, words, stage_uncond));
                            }
                            for &sub_idx in &cmd.inline_subs {
                                if sub_idx < self.trees.len() {
                                    let sub_tree = Rc::clone(&self.trees[sub_idx]);
                                    self.walk_exec_group(&sub_tree, stage_uncond, depth + 1, call_stack, out);
                                }
                            }
                            let h = cmd_head(cmd);
                            if !h.is_empty()
                                && !call_stack.contains(h)
                                && let Some(body) = self.fnbody.get(h).cloned()
                            {
                                call_stack.insert(h.to_owned());
                                self.walk_exec_group(&body, stage_uncond, depth + 1, call_stack, out);
                                call_stack.remove(h);
                            }
                        }
                    }
                }
                prev_const = Self::eval_ao(std::slice::from_ref(stage), &empty_env).0;
            }
            if terminated || Self::is_uncond_term(ao) {
                return true;
            }
        }
        false
    }
}

pub fn analyze_bypasses(
    lex_res: &LexResult,
    items_by_list: &[Vec<Item>],
    src: &str,
    config: &ScriptConfig,
    lex_fn: LexFn,
) -> Result<Vec<BypassHit>, ShellLimit> {
    ShellAnalyzer::new(lex_res, items_by_list, src, config, lex_fn)?.hits()
}

pub(crate) fn extract_exec_commands_from(
    lex_res: &LexResult,
    items_by_list: &[Vec<Item>],
    src: &str,
    config: &ScriptConfig,
    lex_fn: LexFn,
) -> Result<Vec<(u32, Vec<String>, bool)>, ShellLimit> {
    Ok(ShellAnalyzer::new(lex_res, items_by_list, src, config, lex_fn)?.exec_commands())
}
