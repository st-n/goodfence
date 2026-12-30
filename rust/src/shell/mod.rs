#![forbid(unsafe_code)]
//! Native Bash/POSIX shell scanner for v0.13.0 Shard A.

pub mod arith;
pub mod ast;
pub mod edges;
pub mod gate;
pub mod lex;
pub mod lex_tables;
pub mod status;

use std::collections::{HashMap, HashSet};

pub use crate::authority::script::{
    BypassHit, EdgeStatus, FunctionSpan, ImportEdge, Match, ParseLimit, ScriptConfig, ScriptFacts,
    SuppressionHit,
};
use crate::cfamily::{lang_rules::blake2s_8, reach::TO_THE_END};
use crate::facts_types::Statement;
use crate::shell::edges::{
    Item, Mark, SimpleCmd, edge_status_rank, expected_closer, extract_edges, is_closer, is_opener,
    is_redir, is_segment, is_shell_name, parse_shell_cmd, split_ascii_ws, strip_wrappers,
};
use crate::shell::gate::analyze_bypasses;
use crate::shell::lex::{BT_TAG, Job, JobMode, LexResult, MAX_DEPTH, MAX_JOBS, ShellLimit, Token, Word, run_pass};
pub use crate::shell::lex_tables::unescape_ansi;
use crate::shell::lex_tables::{is_sep, match_assign_prefix, next_pos};

const RULE_PARSE_LIMIT: &str = "goodfence-parse-limit";

fn parse_4digits(s: &str) -> Option<&str> {
    let digits = s.strip_prefix("SC").unwrap_or(s);
    (digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

fn parse_shellcheck_disable(item: &str) -> Option<String> {
    if item == "all" { return Some("all".to_string()); }
    if let Some(d) = parse_4digits(item) { return Some(format!("SC{d}")); }
    if let Some((lo, hi)) = item.split_once('-')
        && let (Some(d1), Some(d2)) = (parse_4digits(lo), parse_4digits(hi))
    {
        return Some(format!("SC{d1}-SC{d2}"));
    }
    None
}

fn parse_shellcheck_comment(text: &str) -> Vec<String> {
    if !text.starts_with('#') || text.starts_with("##") { return Vec::new(); }
    let (b, n) = (text.as_bytes(), text.len());
    let mut i = 1;
    while i < n && matches!(b[i], b' ' | b'\t') { i += 1; }
    if !text[i..].starts_with("shellcheck") { return Vec::new(); }
    i += "shellcheck".len();
    if i >= n || !matches!(b[i], b' ' | b'\t') { return Vec::new(); }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    while i < n {
        while i < n && matches!(b[i], b' ' | b'\t') { i += 1; }
        if i >= n || b[i] == b'#' { break; }
        if !b[i].is_ascii_alphabetic() { return Vec::new(); }
        let ks = i;
        i += 1;
        while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'-') { i += 1; }
        let key = &text[ks..i];
        if i >= n || b[i] != b'=' { return Vec::new(); }
        i += 1;
        if i >= n { return Vec::new(); }
        let val = if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            i += 1;
            let vs = i;
            while i < n && b[i] != q { i += 1; }
            if i >= n { return Vec::new(); }
            let slice = &text[vs..i];
            i += 1;
            if i < n && !matches!(b[i], b' ' | b'\t') { return Vec::new(); }
            slice
        } else {
            let vs = i;
            while i < n && !matches!(b[i], b' ' | b'\t') { i += 1; }
            &text[vs..i]
        };
        pairs.push((key, val));
    }
    if pairs.is_empty() { return Vec::new(); }
    let mut codes = Vec::new();
    for (key, val) in pairs {
        if key != "disable" { continue; }
        if val.is_empty() { return Vec::new(); }
        for raw_item in val.split(',') {
            let Some(parsed) = parse_shellcheck_disable(raw_item) else { return Vec::new() };
            codes.push(parsed);
        }
    }
    codes
}

/// The first line behind the command that follows a comment. One that begins a block goes on to its end.
fn behind(items_by_list: &[Vec<Item>], comment: u32) -> u32 {
    let line = |item: &Item| match item { Item::Mark(mark) => mark.line, Item::Cmd(cmd) => cmd.line };
    let rest = |items: &'_ [Item]| items.iter().position(|item| line(item) > comment);
    let next = items_by_list.iter().filter_map(|items| Some(&items[rest(items)?..])).min_by_key(|items| line(&items[0]));
    let Some(items) = next else { return TO_THE_END };
    let (mut depth, mut last) = (0u32, line(&items[0]));
    for item in items {
        if depth == 0 && line(item) > last {
            return line(item);
        }
        last = last.max(line(item));
        if let Item::Mark(mark) = item {
            if is_opener(&mark.mark) { depth += 1 } else if is_closer(&mark.mark) { depth = depth.saturating_sub(1) }
        }
    }
    TO_THE_END
}

fn extract_suppressions(lex_res: &LexResult, items_by_list: &[Vec<Item>]) -> Vec<SuppressionHit> {
    let mut first_cmd_line: Option<u32> = None;
    for toks in lex_res.lists.iter().take(lex_res.top_count) {
        for tok in toks {
            if matches!(tok, Token::Op(o) if o.raw == "\n") { continue; }
            let ln = tok.line();
            first_cmd_line = Some(first_cmd_line.map_or(ln, |cur| cur.min(ln)));
        }
    }
    let mut hits = Vec::new();
    for (line, text, own_line) in &lex_res.comments {
        if !own_line { continue; }
        let codes = parse_shellcheck_comment(text);
        if codes.is_empty() { continue; }
        let kind = if first_cmd_line.is_none_or(|fc| *line < fc) { "shellcheck-file" } else { "shellcheck" };
        let end = behind(items_by_list, *line);
        for code in codes {
            hits.push(SuppressionHit { line: *line, kind: kind.to_string(), lint: code, target: String::new(), end });
        }
    }
    hits.sort_by(|a, b| (a.line, &a.kind, &a.lint, &a.target).cmp(&(b.line, &b.kind, &b.lint, &b.target)));
    hits
}

fn norm_clone_stmt(cmd: &SimpleCmd) -> Vec<String> {
    if cmd.words.is_empty() { return vec!["=".to_string(); cmd.assigns.len()]; }
    let mut out = Vec::with_capacity(cmd.words.len());
    for (idx, x) in cmd.words.iter().enumerate() {
        if idx == 0 { out.push(if x.dyn_part { "$".to_string() } else { x.val.clone() }); }
        else if x.val.starts_with('-') && !x.dyn_part { out.push(x.val.split('=').next().unwrap_or(&x.val).to_string()); }
        else if x.dyn_part { out.push("$".to_string()); }
        else { out.push("S".to_string()); }
    }
    out
}

struct FnFrame { fn_info: Option<(String, u32)>, stmts: Vec<Statement> }

fn extract_functions(items_by_list: &[Vec<Item>]) -> Vec<FunctionSpan> {
    let mut spans = Vec::new();
    for items in items_by_list {
        let mut st: Vec<FnFrame> = Vec::new();
        for it in items {
            match it {
                Item::Mark(mk) => {
                    if is_opener(&mk.mark) {
                        st.push(FnFrame { fn_info: mk.fn_info.clone(), stmts: Vec::new() });
                    } else if is_closer(&mk.mark) && let Some(frame) = st.pop() {
                        if let Some((name, line)) = frame.fn_info {
                            let body_tokens: u32 = frame.stmts.iter().map(|s| s.weight).sum();
                            spans.push(FunctionSpan { name, line, end_line: mk.line, body_tokens, statements: frame.stmts });
                        } else if let Some(parent) = st.last_mut() {
                            parent.stmts.extend(frame.stmts);
                        }
                    }
                }
                Item::Cmd(cmd) => {
                    if let Some(top) = st.last_mut() {
                        let norm = norm_clone_stmt(cmd);
                        if norm.len() >= 2 {
                            let joined = norm.join(" ");
                            let key = u64::from_be_bytes(blake2s_8(joined.as_bytes()));
                            top.stmts.push(Statement { key, weight: norm.len() as u32, tokens: norm.iter().collect() });
                        }
                    }
                }
            }
        }
    }
    spans.sort_by(|a, b| (a.line, a.end_line, &a.name).cmp(&(b.line, b.end_line, &b.name)));
    spans
}

fn count_tokens(lex_res: &LexResult) -> u32 {
    let mut total = 0u32;
    for toks in &lex_res.lists {
        for tok in toks {
            if matches!(tok, Token::Op(o) if matches!(o.raw.as_str(), "\n" | "pat(" | "pat)")) { continue; }
            total += 1;
        }
    }
    total
}

pub fn dialect(src: &str) -> &'static str {
    let first = src.split('\n').next().unwrap_or("");
    let Some(rest) = first.strip_prefix("#!") else { return "either" };
    let toks: Vec<(String, bool)> = split_ascii_ws(rest).into_iter().map(|t| (t, false)).collect();
    if toks.is_empty() { return "either"; }
    let (rem, clean) = strip_wrappers(&toks, true);
    if !clean || rem.is_empty() { return "either"; }
    let base = rem[0].0.rsplit('/').next().unwrap_or(&rem[0].0);
    if base == "bash" { "bash" } else if matches!(base, "sh" | "dash" | "ash") { "sh" } else { "either" }
}

fn shell_stdin(cmd: &SimpleCmd) -> bool {
    let words: Vec<(String, bool)> = cmd.words.iter().map(|x| (x.val.clone(), x.dyn_part)).collect();
    let (rem, _) = strip_wrappers(&words, false);
    if rem.is_empty() || rem[0].1 || !is_shell_name(rem[0].0.rsplit('/').next().unwrap_or(&rem[0].0)) {
        return false;
    }
    let (has_c, has_s, first_pos) = parse_shell_cmd(&rem[1..]);
    !has_c && (has_s || first_pos.is_none())
}

type CmdFrame = (String, &'static str, Option<(String, u32)>, bool);

pub fn commands(toks: &[Token]) -> Result<Vec<Item>, ShellLimit> {
    let mut out: Vec<Item> = Vec::new();
    let mut cur: Option<SimpleCmd> = None;
    let (mut i, n) = (0, toks.len());
    let mut stack: Vec<CmdFrame> = Vec::new();
    let mut pend: Option<(String, u32)> = None;

    let flush = |cur: &mut Option<SimpleCmd>, out: &mut Vec<Item>| {
        if let Some(c) = cur.take()
            && (!c.words.is_empty() || !c.assigns.is_empty())
        {
            out.push(Item::Cmd(c));
        }
    };

    while i < n {
        let t = &toks[i];
        if let Token::Op(o) = t {
            if is_sep(&o.raw) || o.raw == "pat(" || o.raw == "pat)" {
                if o.raw == "("
                    && let Some(c) = cur.as_ref()
                    && c.words.len() == 1
                    && c.assigns.is_empty()
                    && i + 1 < n
                    && matches!(&toks[i + 1], Token::Op(no) if no.raw == ")")
                {
                    pend = Some((c.words[0].raw.clone(), c.line));
                    cur = None;
                    i += 2;
                    continue;
                }
                if o.raw == "\n" && pend.is_some() && cur.is_none() {
                    i += 1;
                    continue;
                }
                flush(&mut cur, &mut out);
                if o.raw == "(" {
                    let fn_info = pend.take();
                    out.push(Item::Mark(Mark { mark: "(".to_string(), line: o.line, fn_info: fn_info.clone(), ..Mark::default() }));
                    stack.push(("(".to_string(), ")", fn_info, false));
                    if stack.len() > MAX_DEPTH {
                        return Err(ShellLimit { cause: "shell-nesting", line: o.line });
                    }
                } else if o.raw == ")" {
                    if stack.last().is_none_or(|s| s.1 != ")") {
                        return Err(ShellLimit { cause: "shell-unbalanced", line: o.line });
                    }
                    let fn_info = stack.pop().and_then(|s| s.2);
                    out.push(Item::Mark(Mark { mark: ")".to_string(), line: o.line, fn_info, ..Mark::default() }));
                } else if o.raw == "pat(" {
                    let mut pats = Vec::new();
                    i += 1;
                    while i < n
                        && toks[i].raw() != "pat)"
                        && !matches!(&toks[i], Token::Word(w) if w.res && w.raw == "esac")
                    {
                        if let Token::Word(pw) = &toks[i] {
                            pats.push((pw.val.clone(), pw.dyn_part || (pw.raw.contains('(') && !pw.quoted), pw.quoted));
                        }
                        i += 1;
                    }
                    if i < n && toks[i].raw() == "pat)" {
                        out.push(Item::Mark(Mark { mark: "pat)".to_string(), line: toks[i].line(), pats, ..Mark::default() }));
                        i += 1;
                    }
                    continue;
                } else {
                    out.push(Item::Mark(Mark { mark: o.raw.clone(), line: o.line, ..Mark::default() }));
                }
                i += 1;
                continue;
            }
            if is_redir(&o.raw) {
                let fns = stack.iter().filter_map(|s| s.2.as_ref().map(|x| x.0.clone())).collect();
                let c = cur.get_or_insert_with(|| SimpleCmd { line: o.line, fns, ..SimpleCmd::default() });
                if let Some(Token::Word(x)) = toks.get(i + 1) {
                    if o.raw == "<<" || o.raw == "<<-" {
                        c.here.push(x.clone());
                    } else {
                        c.redir.push((o.raw.clone(), x.val.clone()));
                        if o.raw == "<<<" && !x.dyn_part && !x.val.is_empty() {
                            let mut hw = Word { line: x.line, raw: x.raw.clone(), val: x.val.clone(), ..Word::default() };
                            hw.here = Some((format!("{}\n", x.val), x.line, true, None));
                            c.here.push(hw);
                        }
                    }
                }
                i += 2;
                continue;
            }
        }
        if let Token::Word(w) = t {
            if cur.as_ref().is_some_and(|c| c.words.is_empty() && c.assigns.is_empty()) && w.res {
                cur = None;
            }
            if cur.is_none() && w.res {
                if w.raw == "function" {
                    if i + 1 < n {
                        pend = Some((toks[i + 1].raw().to_string(), w.line));
                        i += 2;
                        if i + 1 < n && matches!(&toks[i], Token::Op(a) if a.raw == "(") && matches!(&toks[i + 1], Token::Op(b) if b.raw == ")") {
                            i += 2;
                        }
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if w.raw == "{"
                    && let Some(top) = stack.last_mut()
                    && matches!(top.0.as_str(), "for" | "select")
                    && !top.3
                {
                    top.1 = "}";
                    top.3 = true;
                    out.push(Item::Mark(Mark { mark: "do".to_string(), line: w.line, ..Mark::default() }));
                    i += 1;
                    continue;
                }
                if is_opener(&w.raw) {
                    let fn_info = pend.take();
                    let expect = expected_closer(&w.raw).expect("opener");
                    let mut hdr_parts = Vec::new();
                    let mut hdr_subs = Vec::new();
                    let mut hdr_words = Vec::new();
                    stack.push((w.raw.clone(), expect, fn_info.clone(), false));
                    if stack.len() > MAX_DEPTH {
                        return Err(ShellLimit { cause: "shell-nesting", line: w.line });
                    }
                    i += 1;
                    if matches!(w.raw.as_str(), "for" | "select" | "case") {
                        while i < n
                            && let Token::Word(x) = &toks[i]
                            && !(x.res && (x.raw == "do" || x.raw == "{"))
                        {
                            hdr_parts.extend(x.parts.iter().cloned());
                            hdr_parts.extend(x.aparts.iter().cloned());
                            hdr_subs.extend(x.subs.iter().copied());
                            hdr_words.push((x.val.clone(), x.dyn_part));
                            i += 1;
                        }
                    }
                    out.push(Item::Mark(Mark { mark: w.raw.clone(), line: w.line, fn_info, hdr_parts, hdr_subs, hdr_words, pats: Vec::new() }));
                    continue;
                }
                if is_closer(&w.raw) {
                    if stack.last().is_none_or(|s| s.1 != w.raw) {
                        return Err(ShellLimit { cause: "shell-unbalanced", line: w.line });
                    }
                    let fn_info = stack.pop().and_then(|s| s.2);
                    out.push(Item::Mark(Mark { mark: w.raw.clone(), line: w.line, fn_info, ..Mark::default() }));
                    i += 1;
                    while i < n && matches!(&toks[i], Token::Op(o) if is_redir(&o.raw)) { i += 2; }
                    continue;
                }
                if is_segment(&w.raw) || matches!(w.raw.as_str(), "!" | "time" | "coproc") {
                    if w.raw == "do"
                        && let Some(top) = stack.last_mut()
                        && matches!(top.0.as_str(), "for" | "select")
                    {
                        top.3 = true;
                    }
                    out.push(Item::Mark(Mark { mark: w.raw.clone(), line: w.line, ..Mark::default() }));
                    i += 1;
                    if w.raw == "time" {
                        while i < n
                            && let Token::Word(tw) = &toks[i]
                            && !tw.dyn_part
                            && !tw.quoted
                            && matches!(tw.raw.as_str(), "-p" | "--")
                        {
                            let done_opt = tw.raw == "--";
                            i += 1;
                            if done_opt { break; }
                        }
                    } else if w.raw == "coproc"
                        && i + 1 < n
                        && matches!(&toks[i], Token::Word(x) if !x.res)
                        && (matches!(&toks[i + 1], Token::Word(y) if y.res && is_opener(&y.raw))
                            || matches!(&toks[i + 1], Token::Op(o) if o.raw == "("))
                    {
                        i += 1;
                    }
                    continue;
                }
            }
            if cur.is_none() {
                let fns = stack.iter().filter_map(|s| s.2.as_ref().map(|x| x.0.clone())).collect();
                cur = Some(SimpleCmd { line: w.line, fns, ..SimpleCmd::default() });
                if pend.is_some() && w.raw != "((" && w.raw != "[[" { pend = None; }
            }
            let c = cur.as_mut().expect("cur");
            if c.words.is_empty() && match_assign_prefix(&w.raw).is_some() {
                c.assigns.push(w.clone());
            } else {
                c.words.push(w.clone());
            }
        }
        i += 1;
    }
    flush(&mut cur, &mut out);
    Ok(out)
}

fn unescape_heredoc_shell(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let b = body.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() && matches!(b[i + 1], b'$' | b'`' | b'\\') {
            out.push(b[i + 1] as char);
            i += 2;
        } else {
            let nxt = next_pos(body, i);
            out.push_str(&body[i..nxt]);
            i = nxt;
        }
    }
    out
}

fn resolve_bt_subs(subs: &mut [usize], bt_map: &HashMap<usize, usize>) {
    for s in subs.iter_mut() {
        if (*s & BT_TAG) != 0
            && let Some(&mapped) = bt_map.get(&(*s & !BT_TAG))
        {
            *s = mapped;
        }
    }
}

fn resolve_bt_word(w: &mut Word, bt_map: &HashMap<usize, usize>) {
    resolve_bt_subs(&mut w.subs, bt_map);
    if let Some(arr) = w.arr.as_mut() {
        for y in arr { resolve_bt_word(y, bt_map); }
    }
}

pub fn lex(src: &str, posix: bool) -> Result<(LexResult, Vec<Vec<Item>>), ShellLimit> {
    let (mut names, mut subs, mut amb) = (HashSet::new(), HashSet::new(), false);
    let (mut lists, mut items_all, mut comments) = (Vec::new(), Vec::new(), Vec::new());
    let (mut steps, mut maxd, mut here_next, mut bt_next, mut in_next, mut top_count) = (0, 0, 0, 0, 0, 0);
    let mut shell_here_ids: HashSet<usize> = HashSet::new();
    let mut bt_map: HashMap<usize, usize> = HashMap::new();
    let mut in_map: HashMap<usize, usize> = HashMap::new();
    let mut jobs = vec![Job {
        text: src.to_string(), line: 1, mode: JobMode::Cmd, depth: 0, here_id: None, bt_id: None, inline_id: None,
    }];
    let mut k = 0;
    while k < jobs.len() {
        if k > MAX_JOBS {
            return Err(ShellLimit { cause: "shell-job-limit", line: jobs[k].line });
        }
        let (text, line, mode, depth, hid, bid, iid) = (
            jobs[k].text.clone(), jobs[k].line, jobs[k].mode, jobs[k].depth, jobs[k].here_id, jobs[k].bt_id, jobs[k].inline_id,
        );
        k += 1;
        if mode == JobMode::Hd && hid.is_some_and(|id| shell_here_ids.contains(&id)) {
            continue;
        }
        let list_offset = lists.len();
        let pass = run_pass(&text, line, mode, depth, posix, (list_offset, here_next, bt_next))?;
        here_next = pass.here_next;
        bt_next = pass.bt_next;
        if k == 1 { top_count = pass.lists.len(); }
        subs.extend(pass.sublists);
        if !pass.lists.is_empty() {
            let top_id = list_offset + pass.lists.len() - 1;
            if let Some(id) = bid {
                bt_map.insert(id, top_id);
                subs.insert(top_id);
            }
            if let Some(id) = iid {
                in_map.insert(id, top_id);
            }
        }
        amb |= pass.ambiguous;
        names.extend(pass.anames);
        // A string that a command gets as a script is no part of the file for ShellCheck.
        if iid.is_none() { comments.extend(pass.comments); }
        steps += pass.steps;
        maxd = maxd.max(pass.maxd);
        for toks in &pass.lists {
            let mut items = commands(toks)?;
            for item in &mut items {
                let Item::Cmd(it) = item else { continue };
                let is_sh_stdin = shell_stdin(it);
                for h in &it.here {
                    if let Some((htext, hline, hquoted, h_id)) = &h.here && is_sh_stdin {
                        if let Some(id) = h_id { shell_here_ids.insert(*id); }
                        let body = if *hquoted { htext.clone() } else { unescape_heredoc_shell(htext) };
                        let in_id = in_next;
                        in_next += 1;
                        it.inline_subs.push(in_id);
                        jobs.push(Job { text: body, line: *hline, mode: JobMode::Cmd, depth: depth + 1, here_id: None, bt_id: None, inline_id: Some(in_id) });
                    }
                }
                let words: Vec<(String, bool)> = it.words.iter().map(|x| (x.val.clone(), x.dyn_part)).collect();
                let (rem, _) = strip_wrappers(&words, false);
                if let Some((head, false)) = rem.first() {
                    let base = head.rsplit('/').next().unwrap_or(head);
                    let mut code_s: Option<String> = None;
                    if is_shell_name(base) {
                        let (has_c, _, first_pos) = parse_shell_cmd(&rem[1..]);
                        if has_c && let Some((code, false)) = first_pos && !code.is_empty() {
                            code_s = Some(code.clone());
                        }
                    } else if head == "eval" && rem.len() > 1 {
                        let ev = if rem[1].0 == "--" && !rem[1].1 { &rem[2..] } else { &rem[1..] };
                        if !ev.is_empty() && ev.iter().all(|(_, d)| !d) {
                            code_s = Some(ev.iter().map(|(v, _)| v.as_str()).collect::<Vec<_>>().join(" "));
                        }
                    }
                    if let Some(body) = code_s {
                        let in_id = in_next;
                        in_next += 1;
                        it.inline_subs.push(in_id);
                        jobs.push(Job { text: body, line: it.line, mode: JobMode::Cmd, depth: depth + 1, here_id: None, bt_id: None, inline_id: Some(in_id) });
                    }
                }
            }
            items_all.push(items);
        }
        lists.extend(pass.lists);
        jobs.extend(pass.jobs);
    }
    if !bt_map.is_empty() || !in_map.is_empty() {
        for toks in &mut lists {
            for tok in toks {
                if let Token::Word(w) = tok { resolve_bt_word(w, &bt_map); }
            }
        }
        for items in &mut items_all {
            for item in items {
                match item {
                    Item::Cmd(c) => {
                        for w in &mut c.words { resolve_bt_word(w, &bt_map); }
                        for a in &mut c.assigns { resolve_bt_word(a, &bt_map); }
                        if !c.inline_subs.is_empty() {
                            c.inline_subs = c.inline_subs.iter().filter_map(|id| in_map.get(id).copied()).collect();
                        }
                    }
                    Item::Mark(mk) => resolve_bt_subs(&mut mk.hdr_subs, &bt_map),
                }
            }
        }
    }
    Ok((
        LexResult {
            lists, comments, steps, jobs: jobs.len(), depth: maxd,
            arith: names, subs, ambiguous: amb, top_count,
        },
        items_all,
    ))
}

fn normalize_crlf_preserve_odd_bs(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut start = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\r' && bytes[i + 1] == b'\n' {
            let mut bs = 0usize;
            let mut j = i;
            while j > 0 && bytes[j - 1] == b'\\' {
                bs += 1;
                j -= 1;
            }
            if bs.is_multiple_of(2) {
                out.push_str(&s[start..i]);
                out.push('\n');
                i += 2;
                start = i;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&s[start..]);
    out
}

fn decode_source(source: &[u8]) -> Result<(String, u32), u32> {
    if source.starts_with(&[0xff, 0xfe]) || source.starts_with(&[0xfe, 0xff]) {
        return Err(1);
    }
    let body = source.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(source);
    if let Some(nul) = memchr::memchr(0, body) {
        let line = memchr::memchr_iter(b'\n', &body[..nul]).count() as u32 + 1;
        return Err(line);
    }
    let decoded = String::from_utf8_lossy(body);
    let text = normalize_crlf_preserve_odd_bs(&decoded);
    Ok((text, crate::facts_types::count_lines(body)))
}

fn limit_facts(err: ShellLimit, line_count: u32) -> ScriptFacts {
    ScriptFacts {
        limit: Some(ParseLimit {
            cause: err.cause.to_string(),
            line: err.line,
            rule: RULE_PARSE_LIMIT.to_string(),
        }),
        line_count,
        ..ScriptFacts::default()
    }
}

fn scan_single<F>(
    text: &str,
    path: &str,
    config: &ScriptConfig,
    lookup: &mut F,
    posix: bool,
    line_count: u32,
) -> Result<(bool, ScriptFacts), ShellLimit>
where
    F: FnMut(&str) -> Match,
{
    let (lex_res, items_by_list) = lex(text, posix)?;
    lex_tables::work(lex_res.steps);
    let bypasses = analyze_bypasses(&lex_res, &items_by_list, text, config, lex)?;
    let suppressions = extract_suppressions(&lex_res, &items_by_list);
    let edges = extract_edges(&items_by_list, path, config, lookup);
    let functions = extract_functions(&items_by_list);
    let token_count = count_tokens(&lex_res);
    Ok((
        lex_res.ambiguous,
        ScriptFacts {
            functions,
            suppressions,
            bypasses,
            edges,
            limit: None,
            line_count,
            token_count,
        },
    ))
}

fn merge_facts(mut primary: ScriptFacts, secondary: ScriptFacts) -> ScriptFacts {
    primary.bypasses.extend(secondary.bypasses);
    primary.bypasses.sort_by(|a, b| {
        (a.line, &a.rule, &a.kind, &a.gate, &a.enclosing_function, &a.statement)
            .cmp(&(b.line, &b.rule, &b.kind, &b.gate, &b.enclosing_function, &b.statement))
    });
    primary.bypasses.dedup();

    primary.suppressions.extend(secondary.suppressions);
    primary.suppressions.sort_by(|a, b| {
        (a.line, &a.kind, &a.lint, &a.target).cmp(&(b.line, &b.kind, &b.lint, &b.target))
    });
    // The two readings may see another end of the same command. The later one counts.
    primary.suppressions.dedup_by(|b, a| {
        let is_same = (a.line, &a.kind, &a.lint, &a.target) == (b.line, &b.kind, &b.lint, &b.target);
        a.end = if is_same { a.end.max(b.end) } else { a.end };
        is_same
    });

    primary.edges.extend(secondary.edges);
    primary.edges.sort_by(|a, b| {
        (
            a.line, &a.raw, &a.kind, edge_status_rank(a.status), a.target.as_deref().unwrap_or(""),
        )
            .cmp(&(
                b.line, &b.raw, &b.kind, edge_status_rank(b.status), b.target.as_deref().unwrap_or(""),
            ))
    });
    primary.edges.dedup();
    primary
}

fn scan_prefix<F>(
    text: &str,
    upto_line: u32,
    path: &str,
    config: &ScriptConfig,
    lookup: &mut F,
    posix: bool,
    line_count: u32,
) -> Option<ScriptFacts>
where
    F: FnMut(&str) -> Match,
{
    if upto_line <= 1 {
        return None;
    }
    let mut prefix = text.split('\n').take((upto_line - 1) as usize).collect::<Vec<_>>().join("\n");
    prefix.push('\n');
    scan_single(&prefix, path, config, lookup, posix, line_count).ok().map(|(_, f)| f)
}

pub fn scan<F>(
    source: &[u8],
    path: &str,
    config: &ScriptConfig,
    mut lookup: F,
) -> ScriptFacts
where
    F: FnMut(&str) -> Match,
{
    let (text, line_count) = match decode_source(source) {
        Ok(ok) => ok,
        Err(line) => {
            return ScriptFacts {
                limit: Some(ParseLimit {
                    cause: "shell-encoding".to_string(),
                    line,
                    rule: RULE_PARSE_LIMIT.to_string(),
                }),
                ..ScriptFacts::default()
            };
        }
    };
    let d = dialect(&text);
    if d == "bash" {
        return match scan_single(&text, path, config, &mut lookup, false, line_count) {
            Ok((_, facts)) => facts,
            Err(err) => limit_facts(err, line_count),
        };
    }
    let first_posix = d == "sh";
    let (ambiguous, primary) = match scan_single(&text, path, config, &mut lookup, first_posix, line_count) {
        Ok(res) => res,
        Err(err1) => {
            return match scan_single(&text, path, config, &mut lookup, !first_posix, line_count) {
                Ok((_, fallback)) => match scan_prefix(&text, err1.line, path, config, &mut lookup, first_posix, line_count) {
                    Some(pref) => merge_facts(fallback, pref),
                    None => fallback,
                },
                Err(err2) => limit_facts(if first_posix { err1 } else { err2 }, line_count),
            };
        }
    };
    if !ambiguous {
        return primary;
    }
    match scan_single(&text, path, config, &mut lookup, !first_posix, line_count) {
        Ok((_, secondary)) => merge_facts(primary, secondary),
        Err(err2) => match scan_prefix(&text, err2.line, path, config, &mut lookup, !first_posix, line_count) {
            Some(pref) => merge_facts(primary, pref),
            None => primary,
        },
    }
}

pub(crate) fn extract_exec_commands(text: &str, config: &ScriptConfig) -> Vec<(u32, Vec<String>, bool)> {
    let Ok((lex_res, items)) = lex(text, false) else {
        return Vec::new();
    };
    crate::shell::gate::extract_exec_commands_from(&lex_res, &items, text, config, lex).unwrap_or_default()
}

#[cfg(test)]
#[path = "../../../tests/ng/S/native_shell.rs"]
mod native_shell;
