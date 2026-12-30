#![forbid(unsafe_code)]
//! Non-recursive Bash/POSIX shell lexer core for v0.13.0 Shard A.

use std::collections::{HashMap, HashSet};

use crate::shell::lex_tables::{
    OPS, find_byte, is_break, is_cmdpos_word, is_res_word, is_sep, match_assign_prefix, match_name,
    match_param_head, next_pos, unescape_ansi,
};

pub const MAX_DEPTH: usize = 64;
pub const MAX_JOBS: usize = 4096;
pub const BT_TAG: usize = 1 << (usize::BITS - 1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellLimit {
    pub cause: &'static str,
    pub line: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Word {
    pub line: u32,
    pub raw: String,
    pub val: String,
    pub quoted: bool,
    pub dyn_part: bool,
    pub parts: Vec<String>,
    pub status: bool,
    pub arr: Option<Vec<Word>>,
    pub res: bool,
    pub subs: Vec<usize>,
    pub arith: Vec<String>,
    pub aparts: Vec<String>,
    pub here: Option<(String, u32, bool, Option<usize>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    pub line: u32,
    pub raw: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    Word(Word),
    Op(Op),
}

impl Token {
    pub fn line(&self) -> u32 { match self { Token::Word(w) => w.line, Token::Op(o) => o.line } }
    pub fn raw(&self) -> &str { match self { Token::Word(w) => &w.raw, Token::Op(o) => &o.raw } }
}

/// Whether a new command begins behind the tokens, so that ShellCheck obeys a comment there. Behind `&&`, `||` and `|`
/// it refuses the file.
fn opens_a_command(tokens: &[Token]) -> bool {
    let is_op = |token: &Token| matches!(token, Token::Op(op) if matches!(&*op.raw, "\n" | ";" | "&" | "(" | "{" | "pat)"));
    let is_opener = |token: &Token| {
        matches!(token, Token::Word(word) if !word.quoted
            && matches!(&*word.raw, "{" | "then" | "do" | "else" | "if" | "elif" | "while" | "until"))
    };
    match tokens {
        [] => true,
        [last] => is_op(last) || is_opener(last),
        // `echo then` is an argument. The parenthesis is the one of `f() {`.
        [.., before, last] => is_op(last) || is_opener(last) && (is_op(before) || is_opener(before) || before.raw() == ")"),
    }
}

#[derive(Clone, Debug, Default)]
pub struct LexResult {
    pub lists: Vec<Vec<Token>>,
    pub comments: Vec<(u32, String, bool)>,
    pub steps: usize,
    pub jobs: usize,
    pub depth: usize,
    pub arith: HashSet<String>,
    pub subs: HashSet<usize>,
    pub ambiguous: bool,
    pub top_count: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JobMode { Cmd, Hd }

pub struct Job {
    pub text: String, pub line: u32, pub mode: JobMode, pub depth: usize,
    pub here_id: Option<usize>, pub bt_id: Option<usize>, pub inline_id: Option<usize>,
}

pub struct PassOutput {
    pub lists: Vec<Vec<Token>>, pub comments: Vec<(u32, String, bool)>, pub jobs: Vec<Job>,
    pub steps: usize, pub maxd: usize, pub anames: HashSet<String>,
    pub sublists: HashSet<usize>, pub ambiguous: bool, pub here_next: usize, pub bt_next: usize,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode { #[default] Cmd, Dq, Param, Arith, Glob, Hd }

struct PendHere { strip: bool, wd: Option<Word>, list_id: Option<usize>, tok_idx: usize }

#[derive(Default)]
struct Frame {
    mode: Mode,
    term: &'static str,
    toks: Vec<Token>,
    ctx: Vec<&'static str>,
    pend: Vec<PendHere>,
    word: Option<Word>,
    arr_tok_idx: Option<usize>,
    casew_tok_idx: Option<usize>,
    depth: i32,
    op: char,
    indq: bool,
    open_at: u32,
    arith_start: Option<usize>,
    arith_word: bool,
    anames: Vec<String>,
}

impl Frame {
    fn new(mode: Mode, term: &'static str, open_at: u32) -> Self {
        Self { mode, term, open_at, ..Self::default() }
    }
}

struct Lexer<'a> {
    s: &'a str,
    n: usize,
    i: usize,
    line: u32,
    posix: bool,
    ambiguous: bool,
    memo: HashMap<usize, bool>,
    sublists: HashSet<usize>,
    lists: Vec<Vec<Token>>,
    comments: Vec<(u32, String, bool)>,
    jobs: Vec<Job>,
    base: usize,
    steps: usize,
    maxd: usize,
    anames: HashSet<String>,
    list_offset: usize,
    here_next: usize,
    bt_next: usize,
    ctx_depth: usize,
    stack: Vec<Frame>,
}

pub fn run_pass(
    src: &str, line: u32, mode: JobMode, depth: usize, posix: bool, offsets: (usize, usize, usize),
) -> Result<PassOutput, ShellLimit> {
    let (list_offset, here_offset, bt_offset) = offsets;
    let first = match mode {
        JobMode::Cmd => Frame::new(Mode::Cmd, "", line),
        JobMode::Hd => { let mut f = Frame::new(Mode::Hd, "", line); f.word = Some(Word { line, ..Word::default() }); f }
    };
    let mut lx = Lexer {
        s: src, n: src.len(), i: 0, line, posix, ambiguous: false,
        memo: HashMap::new(), sublists: HashSet::new(), lists: Vec::new(),
        comments: Vec::new(), jobs: Vec::new(), base: depth, steps: 0, maxd: 0,
        anames: HashSet::new(), list_offset, here_next: here_offset, bt_next: bt_offset, ctx_depth: 0, stack: vec![first],
    };
    lx.check()?;
    lx.run()?;
    Ok(PassOutput {
        lists: lx.lists, comments: lx.comments, jobs: lx.jobs, steps: lx.steps, maxd: lx.maxd,
        anames: lx.anames, sublists: lx.sublists, ambiguous: lx.ambiguous, here_next: lx.here_next, bt_next: lx.bt_next,
    })
}

impl<'a> Lexer<'a> {
    fn check(&mut self) -> Result<(), ShellLimit> {
        let d = self.base + self.stack.len() + self.ctx_depth;
        self.maxd = self.maxd.max(d);
        if d > MAX_DEPTH { Err(ShellLimit { cause: "shell-nesting", line: self.line }) } else { Ok(()) }
    }
    fn push(&mut self, mut f: Frame) -> Result<(), ShellLimit> { f.open_at = self.line; self.stack.push(f); self.check() }
    fn ctx_push(&mut self, tag: &'static str) -> Result<(), ShellLimit> {
        self.stack.last_mut().expect("frame").ctx.push(tag);
        self.ctx_depth += 1;
        self.check()
    }
    fn ctx_pop(&mut self) { self.stack.last_mut().expect("frame").ctx.pop(); self.ctx_depth -= 1; }
    fn skip(&mut self, mut i: usize) -> usize {
        let b = self.s.as_bytes();
        while i + 1 < self.n && b[i] == b'\\' && b[i + 1] == b'\n' { i += 2; self.steps += 1; }
        i
    }
    fn at(&mut self, k: usize) -> (Option<char>, usize) {
        let mut i = self.i;
        for _ in 0..k { i = next_pos(self.s, self.skip(i)); }
        i = self.skip(i);
        if i < self.n { let ch = self.s[i..].chars().next(); (ch, i + ch.map_or(0, char::len_utf8)) } else { (None, self.n) }
    }
    fn adv(&mut self, j: usize) {
        let j = j.min(self.n);
        if j > self.i {
            self.line += memchr::memchr_iter(b'\n', &self.s.as_bytes()[self.i..j]).count() as u32;
            self.steps += j - self.i;
            self.i = j;
        }
    }
    fn cur_word(&mut self) -> &mut Word {
        let line = self.line;
        self.stack.last_mut().expect("frame").word.get_or_insert_with(|| Word { line, ..Word::default() })
    }
    fn add_text(&mut self, text: &str, is_static: bool) {
        let wd = self.cur_word();
        wd.raw.push_str(text);
        if is_static { wd.val.push_str(text); }
    }
    fn mark_dynamic(&mut self) { let wd = self.cur_word(); wd.dyn_part = true; wd.val.push('\0'); }

    fn cmdpos(toks: &[Token]) -> bool {
        let Some(t) = toks.last() else { return true };
        match t {
            Token::Op(o) => is_sep(&o.raw) || o.raw == "pat)",
            Token::Word(w) => {
                if w.res && (is_cmdpos_word(&w.raw) || matches!(w.raw.as_str(), "fi" | "done" | "esac" | "}")) {
                    return true;
                }
                toks.len() > 1 && matches!(&toks[toks.len() - 2], Token::Word(p) if p.res && matches!(p.raw.as_str(), "function" | "coproc"))
            }
        }
    }

    fn end_word(&mut self) -> Result<(), ShellLimit> {
        let Some(mut wd) = self.stack.last_mut().expect("frame").word.take() else { return Ok(()) };
        let top_ctx = self.stack.last().expect("frame").ctx.last().copied().unwrap_or("");
        if top_ctx == "A" {
            let f = self.stack.last_mut().expect("frame");
            if let Some(Token::Word(aw)) = f.arr_tok_idx.and_then(|i| f.toks.get_mut(i))
                && let Some(v) = aw.arr.as_mut()
            {
                v.push(wd);
            }
            return Ok(());
        }
        {
            let f = self.stack.last_mut().expect("frame");
            if let Some(lp) = f.pend.last_mut().filter(|p| p.wd.is_none()) {
                lp.tok_idx = f.toks.len();
                lp.wd = Some(wd.clone());
                f.toks.push(Token::Word(wd));
                return Ok(());
            }
        }
        let plain = !wd.quoted && !wd.dyn_part;
        if top_ctx == "D" {
            if plain && wd.raw == "]]" { self.ctx_pop(); }
            self.stack.last_mut().expect("frame").toks.push(Token::Word(wd));
            return Ok(());
        }
        let f_ref = self.stack.last().expect("frame");
        let pos = Self::cmdpos(&f_ref.toks);
        let last_non_nl = f_ref.toks.iter().rposition(|t| t.raw() != "\n");
        let casew_idx = f_ref.casew_tok_idx;
        if plain && top_ctx == "cw" && wd.raw == "in" && last_non_nl != casew_idx {
            let f = self.stack.last_mut().expect("frame");
            if let Some(last) = f.ctx.last_mut() { *last = "cp"; }
            let ln = wd.line;
            f.toks.push(Token::Word(wd));
            f.toks.push(Token::Op(Op { line: ln, raw: "pat(".to_string() }));
            return Ok(());
        }
        if plain && top_ctx == "cp" && wd.raw == "esac" {
            wd.res = true;
            if self.stack.last().expect("frame").toks.last().is_some_and(|t| matches!(t, Token::Op(o) if o.raw == "pat(" || o.raw == "\n")) {
                self.ctx_pop();
                self.stack.last_mut().expect("frame").toks.push(Token::Word(wd));
                return Ok(());
            }
        }
        if plain && pos && top_ctx != "cp" {
            if wd.raw == "[[" {
                self.ambiguous = true;
            }
            wd.res = is_res_word(&wd.raw) && !(self.posix && wd.raw == "[[");
            match wd.raw.as_str() {
                "case" => {
                    self.ctx_push("cw")?;
                    let f = self.stack.last_mut().expect("frame");
                    f.casew_tok_idx = Some(f.toks.len());
                }
                "esac" if top_ctx == "cb" => self.ctx_pop(),
                "[[" if !self.posix => self.ctx_push("D")?,
                "{" => self.ctx_push("{")?,
                "}" if top_ctx == "{" => self.ctx_pop(),
                "}" => {
                    let f = self.stack.last().expect("frame");
                    if f.term == "}" && f.ctx.is_empty() {
                        let ln = wd.line;
                        self.stack.last_mut().expect("frame").toks.push(Token::Op(Op { line: ln, raw: "\n".to_string() }));
                        return self.close_cmd();
                    }
                    return Err(ShellLimit { cause: "shell-unbalanced", line: wd.line });
                }
                _ => {}
            }
        }
        self.stack.last_mut().expect("frame").toks.push(Token::Word(wd));
        Ok(())
    }

    fn close_cmd(&mut self) -> Result<(), ShellLimit> {
        let mut f = self.stack.pop().expect("frame");
        if !f.ctx.is_empty() {
            return Err(ShellLimit { cause: "shell-unbalanced", line: self.line });
        }
        let local_idx = self.lists.len();
        let list_id = self.list_offset + local_idx;
        self.lists.push(f.toks);
        if !f.term.is_empty() {
            self.sublists.insert(list_id);
            if !self.stack.is_empty() && matches!(f.term, ")" | "}") {
                self.cur_word().subs.push(list_id);
            }
        }
        if !f.pend.is_empty() {
            for p in &mut f.pend {
                if p.list_id.is_none() { p.list_id = Some(local_idx); }
            }
            if let Some(parent) = self.stack.iter_mut().rev().find(|g| g.mode == Mode::Cmd) {
                parent.pend.extend(f.pend);
            }
        }
        Ok(())
    }

    fn scan_ansi_end(s: &str, mut j: usize) -> usize {
        let bytes = s.as_bytes();
        while j < bytes.len() && bytes[j] != b'\'' {
            j = if bytes[j] == b'\\' { next_pos(s, j + 1) } else { next_pos(s, j) };
        }
        j
    }

    fn merge_exp(o: &mut Word, wd: Word, to_aparts: bool) {
        o.status |= wd.status;
        o.subs.extend(wd.subs);
        o.aparts.extend(wd.aparts);
        if to_aparts { o.aparts.extend(wd.parts); } else { o.parts.extend(wd.parts); }
    }

    fn arith_ok(&mut self, j: usize) -> bool {
        let key = j - 1;
        if let Some(&v) = self.memo.get(&key) { return v; }
        let (bytes, n) = (self.s.as_bytes(), self.n);
        let (mut open, mut i) = (vec![key], j);
        while i < n && !open.is_empty() {
            match bytes[i] {
                b'\\' => i += 1,
                b'$' => {
                    let p = self.skip(i + 1);
                    if p < n && bytes[p] == b'\'' {
                        let end = Self::scan_ansi_end(self.s, p + 1);
                        if end >= n { i = n; break; }
                        i = end;
                    }
                }
                b'\'' => match find_byte(self.s, b'\'', i + 1) {
                    Some(k) => i = k,
                    None => { i = n; break; }
                },
                b'"' => {
                    i += 1;
                    while i < n && bytes[i] != b'"' { i += if bytes[i] == b'\\' { 2 } else { 1 }; }
                }
                b'(' => open.push(i),
                b')' => {
                    let pos = open.pop().expect("open");
                    let after = self.skip(i + 1);
                    self.memo.insert(pos, after < n && bytes[after] == b')');
                }
                _ => {}
            }
            i += 1;
        }
        self.steps += i.min(n).saturating_sub(j);
        for p in open { self.memo.insert(p, false); }
        *self.memo.get(&key).unwrap_or(&false)
    }

    fn dollar(&mut self) -> Result<(), ShellLimit> {
        let ((c1, j1), (c2, j2)) = (self.at(1), self.at(2));
        let (f_mode, f_indq) = { let f = self.stack.last().expect("frame"); (f.mode, f.indq) };
        match c1 {
            Some('(') => {
                let is_arith = c2 == Some('(') && self.arith_ok(j2);
                self.cur_word().raw.push_str(if is_arith { "$((" } else { "$(" });
                self.mark_dynamic();
                self.adv(if is_arith { j2 } else { j1 });
                let mut nf = if is_arith { Frame::new(Mode::Arith, "))", self.line) } else { Frame::new(Mode::Cmd, ")", self.line) };
                if is_arith { nf.arith_start = Some(self.i); nf.arith_word = true; }
                self.push(nf)
            }
            Some('[') => {
                self.ambiguous = true;
                if self.posix {
                    self.add_text("$", f_mode != Mode::Param);
                    self.adv(self.i + 1);
                    return Ok(());
                }
                self.mark_dynamic(); self.adv(j1);
                let mut nf = Frame::new(Mode::Arith, "]", self.line);
                nf.arith_start = Some(self.i); nf.arith_word = true; self.push(nf)
            }
            Some('{') => {
                self.mark_dynamic();
                if matches!(c2, Some(' ' | '\t' | '\n' | '|')) {
                    self.adv(if c2 == Some('|') { j2 } else { j1 });
                    return self.push(Frame::new(Mode::Cmd, "}", self.line));
                }
                let (name, end) = match_param_head(self.s, j1);
                let slice = &self.s[j1..end];
                let st = name == "?" || name == "PIPESTATUS";
                let wd = self.cur_word();
                wd.raw.push_str("${");
                wd.raw.push_str(slice);
                wd.parts.push(name);
                wd.status |= st;
                self.adv(end);
                let mut pf = Frame::new(Mode::Param, "}", self.line);
                pf.op = self.at(0).0.unwrap_or('\0');
                pf.indq = matches!(f_mode, Mode::Dq | Mode::Hd) || f_indq;
                self.push(pf)
            }
            Some('\'') if !matches!(f_mode, Mode::Dq | Mode::Hd) => {
                self.ambiguous = true;
                if self.posix {
                    self.add_text("$", f_mode != Mode::Param);
                    self.adv(self.i + 1);
                    return Ok(());
                }
                let (start_line, j) = (self.line, Self::scan_ansi_end(self.s, j1));
                if j >= self.n { return Err(ShellLimit { cause: "shell-unterminated-quote", line: start_line }); }
                let (body, bad) = unescape_ansi(&self.s[j1..j]);
                { let wd = self.cur_word(); wd.quoted = true; wd.dyn_part |= bad; }
                self.add_text(&body, f_mode != Mode::Param);
                self.adv(j + 1);
                Ok(())
            }
            Some('"') if f_mode == Mode::Cmd => { self.adv(j1.saturating_sub(1)); Ok(()) }
            Some(ch) if ch.is_ascii() && (ch.is_ascii_alphanumeric() || "_@*#?$!-".contains(ch)) => {
                let start = j1 - 1;
                let name = match_name(self.s, start).map_or_else(|| ch.to_string(), str::to_string);
                let (nlen, st) = (name.len(), name == "?" || name == "PIPESTATUS");
                { let wd = self.cur_word(); wd.raw.push('$'); wd.raw.push_str(&name); }
                self.mark_dynamic();
                { let wd = self.cur_word(); wd.parts.push(name); wd.status |= st; }
                self.adv(start + nlen);
                Ok(())
            }
            _ => { self.add_text("$", true); self.adv(self.i + 1); Ok(()) }
        }
    }

    fn backtick(&mut self) -> Result<(), ShellLimit> {
        let dq = { let f = self.stack.last().expect("frame"); f.mode == Mode::Dq || f.indq };
        let (start, bytes, mut i, mut out) = (self.line, self.s.as_bytes(), self.i + 1, String::new());
        while i < self.n && bytes[i] != b'`' {
            if bytes[i] == b'\\' && i + 1 < self.n {
                let c = bytes[i + 1];
                if matches!(c, b'`' | b'\\' | b'$') || (dq && c == b'"') {
                    out.push(c as char);
                    i += 2;
                } else {
                    let nxt = next_pos(self.s, i + 1);
                    out.push('\\');
                    out.push_str(&self.s[i + 1..nxt]);
                    i = nxt;
                }
            } else {
                let nxt = next_pos(self.s, i);
                out.push_str(&self.s[i..nxt]);
                i = nxt;
            }
        }
        if i >= self.n {
            return Err(ShellLimit { cause: "shell-unterminated-quote", line: start });
        }
        let depth = self.base + self.stack.len();
        let bid = self.bt_next;
        self.bt_next += 1;
        self.jobs.push(Job { text: out, line: start, mode: JobMode::Cmd, depth, here_id: None, bt_id: Some(bid), inline_id: None });
        { let wd = self.cur_word(); wd.raw.push('`'); wd.subs.push(BT_TAG | bid); }
        self.mark_dynamic();
        self.adv(i + 1);
        Ok(())
    }

    fn heredocs(&mut self) {
        let pend = std::mem::take(&mut self.stack.last_mut().expect("frame").pend);
        let depth = self.base + self.stack.len();
        for p in pend {
            let Some(wd) = p.wd else { continue };
            let (delim, start, mut body, mut cont) = (wd.val.clone(), self.line, Vec::new(), false);
            while self.i < self.n {
                let e = find_byte(self.s, b'\n', self.i).unwrap_or(self.n);
                let ln = &self.s[self.i..e];
                let probe = if p.strip { ln.trim_start_matches('\t') } else { ln };
                self.adv((e + 1).min(self.n));
                if !cont && probe == delim { break; }
                body.push(ln);
                cont = !wd.quoted && (ln.len() - ln.trim_end_matches('\\').len()) % 2 == 1;
            }
            let mut text = body.join("\n");
            text.push('\n');
            let mut hid = None;
            if !wd.quoted && body.iter().any(|b| b.contains('$') || b.contains('`')) {
                let id = self.here_next;
                self.here_next += 1;
                hid = Some(id);
                self.jobs.push(Job { text: text.clone(), line: start, mode: JobMode::Hd, depth, here_id: hid, bt_id: None, inline_id: None });
            }
            let info = (text, start, wd.quoted, hid);
            if let Some(lid) = p.list_id {
                if let Some(Token::Word(w)) = self.lists.get_mut(lid).and_then(|l| l.get_mut(p.tok_idx)) {
                    w.here = Some(info);
                }
            } else if let Some(Token::Word(w)) = self.stack.last_mut().expect("frame").toks.get_mut(p.tok_idx) {
                w.here = Some(info);
            }
        }
    }

    fn common_exp(&mut self, b: u8, allow_dq: bool) -> Result<bool, ShellLimit> {
        match b {
            b'\\' => { let p1 = next_pos(self.s, self.i); self.adv(next_pos(self.s, p1)); Ok(true) }
            b'$' => { self.dollar()?; Ok(true) }
            b'`' => { self.backtick()?; Ok(true) }
            b'"' if allow_dq => { self.adv(self.i + 1); self.push(Frame::new(Mode::Dq, "\"", self.line))?; Ok(true) }
            _ => Ok(false),
        }
    }

    fn run(&mut self) -> Result<(), ShellLimit> {
        while !self.stack.is_empty() {
            let old = self.i;
            self.i = self.skip(self.i);
            self.line += ((self.i - old) / 2) as u32;
            let mode = self.stack.last().expect("frame").mode;
            if self.i >= self.n {
                if mode == Mode::Hd { self.stack.pop(); continue; }
                let (term, open_at) = { let f = self.stack.last().expect("frame"); (f.term, f.open_at) };
                if mode != Mode::Cmd || !term.is_empty() {
                    let cause = match mode {
                        Mode::Dq => "shell-unterminated-quote",
                        Mode::Cmd => "shell-unterminated-substitution",
                        _ => "shell-unterminated-expansion",
                    };
                    return Err(ShellLimit { cause, line: open_at });
                }
                self.end_word()?;
                self.close_cmd()?;
                continue;
            }
            let b = self.s.as_bytes()[self.i];
            match mode {
                Mode::Cmd => self.step_cmd(b)?,
                Mode::Dq => self.step_dq(b)?,
                Mode::Param => self.step_param(b)?,
                Mode::Arith => self.step_arith(b)?,
                Mode::Glob => self.step_glob(b)?,
                Mode::Hd => {
                    if !self.common_exp(b, false)? { self.adv(next_pos(self.s, self.i)); }
                    self.stack.last_mut().expect("frame").word = None;
                }
            }
        }
        Ok(())
    }

    fn step_dq(&mut self, b: u8) -> Result<(), ShellLimit> {
        if b == b'"' {
            let f = self.stack.pop().expect("frame");
            let o = self.cur_word();
            o.quoted = true;
        if let Some(wd) = f.word {
            o.raw.push('"'); o.raw.push_str(&wd.raw); o.raw.push('"');
            o.val.push_str(&wd.val); o.dyn_part |= wd.dyn_part;
            o.arith.extend(wd.arith.iter().cloned()); Self::merge_exp(o, wd, false);
        } else { o.raw.push_str("\"\""); }
            self.adv(self.i + 1);
            return Ok(());
        }
        if b == b'\\' && self.i + 1 < self.n {
            let d = self.s.as_bytes()[self.i + 1];
            let (slice, nxt) = if matches!(d, b'"' | b'\\' | b'$' | b'`') {
                (&self.s[self.i + 1..self.i + 2], self.i + 2)
            } else {
                let end = next_pos(self.s, self.i + 1);
                (&self.s[self.i..end], end)
            };
            self.add_text(slice, true);
            self.adv(nxt);
            return Ok(());
        }
        if b == b'$' { return self.dollar(); }
        if b == b'`' { return self.backtick(); }
        let nxt = next_pos(self.s, self.i);
        self.add_text(&self.s[self.i..nxt], true);
        self.adv(nxt);
        Ok(())
    }

    fn step_param(&mut self, b: u8) -> Result<(), ShellLimit> {
        if b == b'}' {
            let f = self.stack.pop().expect("frame");
            let o = self.cur_word();
            if let Some(wd) = f.word { o.raw.push_str(&wd.raw); Self::merge_exp(o, wd, false); }
            o.raw.push('}');
            self.adv(self.i + 1);
            return Ok(());
        }
        if b == b'\'' {
            let (indq, op) = { let f = self.stack.last().expect("frame"); (f.indq, f.op) };
            let mut quotes = !indq || matches!(op, '#' | '%' | '/' | '^' | ',');
            if !quotes { self.ambiguous = true; quotes = !self.posix; }
            if quotes {
                let k = find_byte(self.s, b'\'', self.i + 1)
                    .ok_or(ShellLimit { cause: "shell-unterminated-quote", line: self.line })?;
                self.adv(k + 1);
            } else {
                self.add_text("'", false);
                self.adv(self.i + 1);
            }
            return Ok(());
        }
        if !self.common_exp(b, true)? {
            let nxt = next_pos(self.s, self.i);
            self.add_text(&self.s[self.i..nxt], false);
            self.adv(nxt);
        }
        Ok(())
    }

    fn step_arith(&mut self, b: u8) -> Result<(), ShellLimit> {
        let (depth, term) = { let f = self.stack.last().expect("frame"); (f.depth, f.term) };
        if depth == 0 && ((term == "]" && b == b']') || (term == "))" && b == b')')) {
            let j = if term == "))" { next_pos(self.s, self.skip(self.i + 1)) } else { self.i + 1 };
            let f = self.stack.pop().expect("frame");
            let expr = f.arith_start.map(|st| self.s[st..self.i].to_string());
            if !self.stack.is_empty() {
                let tgt = if f.arith_word { Some(self.cur_word()) } else if let Some(Token::Word(w)) = self.stack.last_mut().expect("frame").toks.last_mut() { Some(w) } else { None };
                if let Some(w) = tgt {
                    if let Some(e) = expr && (f.arith_word || w.raw == "((") { w.arith.push(e); }
                    w.aparts.extend(f.anames);
                    if let Some(fw) = f.word { Self::merge_exp(w, fw, true); }
                }
            }
            self.adv(j);
            return Ok(());
        }
        if (b == b'(' && term == "))") || (b == b'[' && term == "]") {
            self.stack.last_mut().expect("frame").depth += 1;
        } else if (b == b')' && term == "))") || (b == b']' && term == "]") {
            self.stack.last_mut().expect("frame").depth -= 1;
        }
        if let Some(name) = match_name(self.s, self.i) {
            let len = name.len();
            let owned = name.to_string();
            self.anames.insert(owned.clone());
            self.stack.last_mut().expect("frame").anames.push(owned);
            self.adv(self.i + len);
            return Ok(());
        }
        if b == b'\'' {
            self.adv(find_byte(self.s, b'\'', self.i + 1).map_or(self.i + 1, |k| k + 1));
            return Ok(());
        }
        if !self.common_exp(b, true)? { self.adv(next_pos(self.s, self.i)); }
        Ok(())
    }

    fn step_glob(&mut self, b: u8) -> Result<(), ShellLimit> {
        if b == b')' {
            let f = self.stack.pop().expect("frame");
            let o = self.cur_word();
            if let Some(wd) = f.word { o.raw.push_str(&wd.raw); Self::merge_exp(o, wd, false); }
            o.raw.push(')');
            self.adv(self.i + 1);
            return Ok(());
        }
        if b == b'(' {
            self.adv(self.i + 1);
            return self.push(Frame::new(Mode::Glob, ")", self.line));
        }
        if b == b'\'' {
            let k = find_byte(self.s, b'\'', self.i + 1)
                .ok_or(ShellLimit { cause: "shell-unterminated-quote", line: self.line })?;
            self.adv(k + 1);
            return Ok(());
        }
        if !self.common_exp(b, true)? {
            let nxt = next_pos(self.s, self.i);
            self.add_text(&self.s[self.i..nxt], true);
            self.adv(nxt);
        }
        Ok(())
    }

    fn step_cmd(&mut self, b: u8) -> Result<(), ShellLimit> {
        let slen = self.stack.len();
        let top = self.stack.last().expect("frame").ctx.last().copied().unwrap_or("");
        match b {
            b' ' | b'\t' => {
                self.end_word()?;
                if self.stack.len() == slen { self.adv(self.i + 1); }
            }
            b'\n' => {
                self.end_word()?;
                if self.stack.len() != slen { return Ok(()); }
                let (ln, top_now) = (self.line, self.stack.last().expect("frame").ctx.last().copied().unwrap_or(""));
                self.adv(self.i + 1);
                if top_now != "A" && top_now != "D" {
                    self.stack.last_mut().expect("frame").toks.push(Token::Op(Op { line: ln, raw: "\n".to_string() }));
                }
                if !self.stack.last().expect("frame").pend.is_empty() { self.heredocs(); }
            }
            b'#' if self.stack.last().expect("frame").word.is_none() => {
                let e = find_byte(self.s, b'\n', self.i).unwrap_or(self.n);
                let own = opens_a_command(&self.stack.last().expect("frame").toks);
                self.comments.push((self.line, self.s[self.i..e].to_string(), own));
                self.adv(e);
            }
            b'\\' => {
                self.cur_word().quoted = true;
                if self.i + 1 < self.n {
                    let nxt = next_pos(self.s, self.i + 1);
                    self.add_text(&self.s[self.i + 1..nxt], true);
                    self.adv(nxt);
                } else { self.adv(self.n); }
            }
            b'\'' => {
                let k = find_byte(self.s, b'\'', self.i + 1)
                    .ok_or(ShellLimit { cause: "shell-unterminated-quote", line: self.line })?;
                let (raw_s, val_s) = (&self.s[self.i..=k], &self.s[self.i + 1..k]);
                let wd = self.cur_word();
                wd.quoted = true; wd.raw.push_str(raw_s); wd.val.push_str(val_s);
                self.adv(k + 1);
            }
            b'"' => { self.cur_word().quoted = true; self.adv(self.i + 1); self.push(Frame::new(Mode::Dq, "\"", self.line))?; }
            b'$' => self.dollar()?,
            b'`' => self.backtick()?,
            b'(' | b')' => self.paren(b, top)?,
            _ if is_break(b) => self.operator(top)?,
            _ => { let nxt = next_pos(self.s, self.i); self.add_text(&self.s[self.i..nxt], true); self.adv(nxt); }
        }
        Ok(())
    }

    fn paren(&mut self, b: u8, top: &str) -> Result<(), ShellLimit> {
        if b == b'(' {
            let is_arr = self.stack.last().expect("frame").word.as_ref().is_some_and(|wd| {
                !wd.dyn_part && !wd.quoted && match_assign_prefix(&wd.raw) == Some(wd.raw.len()) && top != "D"
            });
            if is_arr {
                let f = self.stack.last_mut().expect("frame");
                let mut wd = f.word.take().expect("word");
                wd.arr = Some(Vec::new());
                f.arr_tok_idx = Some(f.toks.len());
                f.toks.push(Token::Word(wd));
                self.ctx_push("A")?;
                self.adv(self.i + 1);
                return Ok(());
            }
            let is_extglob = {
                let f = self.stack.last().expect("frame");
                let pos = Self::cmdpos(&f.toks);
                top == "D" || f.word.as_ref().is_some_and(|wd| {
                    wd.raw.as_bytes().last().is_some_and(|c| matches!(c, b'?' | b'*' | b'+' | b'@' | b'!'))
                        && !(wd.raw == "!" && top != "cp" && pos)
                })
            };
            if is_extglob {
                self.cur_word().raw.push('(');
                self.adv(self.i + 1);
                return self.push(Frame::new(Mode::Glob, ")", self.line));
            }
            self.end_word()?;
            let (c2, j2) = self.at(1);
            let (pos, fl) = {
                let f = self.stack.last().expect("frame");
                (Self::cmdpos(&f.toks), matches!(f.toks.last(), Some(Token::Word(w)) if w.raw == "for"))
            };
            if c2 == Some('(') && (pos || fl) && top != "cp" {
                if self.posix {
                    self.ambiguous = true;
                } else if self.arith_ok(j2) {
                    self.ambiguous = true;
                    let ln = self.line;
                    self.stack.last_mut().expect("frame").toks.push(Token::Word(Word {
                        line: ln, raw: "((".to_string(), val: "((".to_string(), dyn_part: true, ..Word::default()
                    }));
                    self.adv(j2);
                    let mut af = Frame::new(Mode::Arith, "))", self.line);
                    af.arith_start = Some(self.i);
                    return self.push(af);
                }
            }
            if top == "cp" { self.adv(self.i + 1); return Ok(()); }
            self.ctx_push("(")?;
            let ln = self.line;
            self.stack.last_mut().expect("frame").toks.push(Token::Op(Op { line: ln, raw: "(".to_string() }));
            self.adv(self.i + 1);
            return Ok(());
        }
        self.end_word()?;
        let (top_now, term, ln) = {
            let f = self.stack.last().expect("frame");
            (f.ctx.last().copied().unwrap_or(""), f.term, self.line)
        };
        self.adv(self.i + 1);
        match top_now {
            "A" => self.ctx_pop(),
            "(" => { self.ctx_pop(); self.stack.last_mut().expect("frame").toks.push(Token::Op(Op { line: ln, raw: ")".to_string() })); }
            "cp" => {
                let f = self.stack.last_mut().expect("frame");
                if let Some(last) = f.ctx.last_mut() { *last = "cb"; }
                f.toks.push(Token::Op(Op { line: ln, raw: "pat)".to_string() }));
            }
            "" if term == ")" => {
                self.stack.last_mut().expect("frame").toks.push(Token::Op(Op { line: ln, raw: "\n".to_string() }));
                self.close_cmd()?;
            }
            _ => return Err(ShellLimit { cause: "shell-unbalanced", line: ln }),
        }
        Ok(())
    }

    fn operator(&mut self, top: &str) -> Result<(), ShellLimit> {
        let slen = self.stack.len();
        let ((c0, j0), (c1, j1), (c2, j2)) = (self.at(0), self.at(1), self.at(2));
        let mut trio = String::with_capacity(3);
        if let Some(c) = c0 { trio.push(c); }
        if let Some(c) = c1 { trio.push(c); }
        if let Some(c) = c2 { trio.push(c); }
        let op = OPS.iter().copied().find(|o| trio.starts_with(o)).expect("op");
        let j = match op.len() { 1 => j0, 2 => j1, _ => j2 };
        if (op == "<" || op == ">") && c1 == Some('(') && top != "D" {
            self.mark_dynamic();
            { let wd = self.cur_word(); wd.raw.push_str(op); wd.raw.push('('); }
            self.adv(j1);
            return self.push(Frame::new(Mode::Cmd, ")", self.line));
        }
        if matches!(op.as_bytes()[0], b'<' | b'>') {
            let f = self.stack.last_mut().expect("frame");
            if f.word.as_ref().is_some_and(|w| !w.quoted && !w.raw.is_empty() && w.raw.bytes().all(|x| x.is_ascii_digit())) {
                f.word = None;
            }
        }
        self.end_word()?;
        if self.stack.len() != slen { return Ok(()); }
        let (top_now, ln) = (self.stack.last().expect("frame").ctx.last().copied().unwrap_or(""), self.line);
        if top_now == "D" {
            self.stack.last_mut().expect("frame").toks.push(Token::Word(Word {
                line: ln, raw: op.to_string(), val: op.to_string(), ..Word::default()
            }));
        } else if (op == "<" || op == ">") && c1 == Some('#') && c2 == Some('(') {
            let (c3, j3) = self.at(3);
            if c3 == Some('(') && self.arith_ok(j3) {
                let f = self.stack.last_mut().expect("frame");
                f.toks.push(Token::Op(Op { line: ln, raw: op.to_string() }));
                f.toks.push(Token::Word(Word { line: ln, raw: "#((".to_string(), val: "\0".to_string(), dyn_part: true, ..Word::default() }));
                self.adv(j3);
                let mut af = Frame::new(Mode::Arith, "))", self.line);
                af.arith_start = Some(self.i);
                return self.push(af);
            }
            self.stack.last_mut().expect("frame").toks.push(Token::Op(Op { line: ln, raw: op.to_string() }));
        } else if !(top_now == "cp" && op == "|") {
            let f = self.stack.last_mut().expect("frame");
            if op == "<<" || op == "<<-" {
                f.pend.push(PendHere { strip: op == "<<-", wd: None, list_id: None, tok_idx: 0 });
            }
            if matches!(op, ";;" | ";&" | ";;&") && top_now == "cb" {
                if let Some(last) = f.ctx.last_mut() { *last = "cp"; }
                f.toks.push(Token::Op(Op { line: ln, raw: op.to_string() }));
                f.toks.push(Token::Op(Op { line: ln, raw: "pat(".to_string() }));
            } else {
                f.toks.push(Token::Op(Op { line: ln, raw: op.to_string() }));
            }
        }
        self.adv(j);
        Ok(())
    }
}
