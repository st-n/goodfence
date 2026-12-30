#![forbid(unsafe_code)]
//! PowerShell lexer (v0.13.0 Shard B).

pub use crate::pwsh::lex_match::{count_lines, is_dash, unescape_var_name};
pub(crate) use crate::pwsh::lex_match::is_ws;
use crate::pwsh::lex_match::{
    decode_backtick, is_alpha_char, is_cmd_head_kw, is_dq, is_kw, is_sq, is_term, is_val_kw,
    is_word_char, match_assign, match_num, match_redir, match_var, py_lower, unescape_backticks,
};

pub const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PwshLimit {
    pub cause: &'static str,
    pub line: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokKind {
    Nl, Op, Inv, Word, Kw, Str, Par, Var, Id, Redir, Grp, Sub,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub k: TokKind,
    pub s: usize,
    pub s_char: usize,
    pub line: u32,
    pub v: String,
    pub e: usize,
    pub kids: Option<Vec<Token>>,
    pub op: String,
    pub dyn_val: bool,
    pub eline: u32,
    pub names: Vec<String>,
    pub status: bool,
    pub subs: Vec<Token>,
}

impl Token {
    fn new(k: TokKind, s: usize, s_char: usize, line: u32) -> Self {
        Self {
            k, s, s_char, line, v: String::new(), e: 0, kids: None, op: String::new(),
            dyn_val: false, eline: 0, names: Vec::new(), status: false, subs: Vec::new(),
        }
    }

    fn with_val(k: TokKind, s: usize, s_char: usize, line: u32, v: String, e: usize) -> Self {
        let mut t = Self::new(k, s, s_char, line);
        t.v = v;
        t.e = e;
        t
    }
}

#[derive(Clone, Debug)]
pub struct LexResult {
    pub tokens: Vec<Token>,
    pub extents: Vec<(usize, usize)>,
    pub comments: Vec<(u32, String)>,
    pub max_depth: usize,
    pub line_count: u32,
    pub token_count: u32,
    pub steps: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameKind { Code, Dq, Here }

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode { S, C, E, K, W }

struct Frame {
    kind: FrameKind,
    term: char,
    toks: Vec<Token>,
    mode: Mode,
    tok: Option<Token>,
    is_hash: bool,
    gen_tok: Option<Token>,
    member: bool,
    nb: i32,
}

impl Frame {
    fn code(term: char, mode: Mode, tok: Option<Token>, is_hash: bool) -> Self {
        Self {
            kind: FrameKind::Code, term, toks: Vec::new(), mode, tok,
            is_hash, gen_tok: None, member: false, nb: 0,
        }
    }

    fn string(kind: FrameKind, tok: Token) -> Self {
        Self {
            kind, term: '\0', toks: Vec::new(), mode: Mode::S, tok: Some(tok),
            is_hash: false, gen_tok: None, member: false, nb: 0,
        }
    }
}

struct Lexer<'a> {
    s: &'a str,
    n: usize,
    i: usize,
    char_i: usize,
    line: u32,
    ext: Vec<(usize, usize)>,
    comments: Vec<(u32, String)>,
    maxd: usize,
    steps: usize,
    no_close_brace: usize,
    st: Vec<Frame>,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            s: src, n: src.len(), i: 0, char_i: 0, line: 1,
            ext: Vec::new(), comments: Vec::new(), maxd: 1, steps: 0,
            no_close_brace: src.len() + 1,
            st: vec![Frame::code('\0', Mode::S, None, false)],
        }
    }

    fn adv(&mut self, j: usize) {
        self.steps += j.saturating_sub(self.i);
        for ch in self.s[self.i..j].chars() {
            if ch == '\n' { self.line += 1; }
            self.char_i += 1;
        }
        self.i = j;
    }

    fn push(&mut self, frame: Frame) -> Result<(), PwshLimit> {
        self.st.push(frame);
        let depth = self.st.len();
        if depth > self.maxd { self.maxd = depth; }
        if depth > MAX_DEPTH { return Err(PwshLimit { cause: "powershell-nesting", line: self.line }); }
        Ok(())
    }

    fn peek(&self, pos: usize) -> Option<char> {
        if pos < self.n { self.s[pos..].chars().next() } else { None }
    }

    fn record_var(tok: &mut Token, raw_name: &str) {
        let name = unescape_var_name(raw_name);
        let mut base = name.as_str();
        while let Some((pfx, rest)) = base.split_once(':') {
            if pfx == "variable" {
                base = rest.trim_start_matches(['\\', '/']);
            } else if matches!(pfx, "global" | "script" | "local" | "private") {
                base = rest;
            } else {
                break;
            }
        }
        if base == "lastexitcode" || base == "?" { tok.status = true; }
        tok.names.push(name);
    }

    fn run(&mut self) -> Result<Vec<Token>, PwshLimit> {
        loop {
            if self.i >= self.n {
                if self.st.len() > 1 {
                    let top = self.st.last().expect("stack");
                    let err_line = top.tok.as_ref().map_or(self.line, |t| t.line);
                    let cause = match top.kind {
                        FrameKind::Dq => "powershell-unterminated-string",
                        FrameKind::Here => "powershell-unterminated-here-string",
                        FrameKind::Code => "powershell-unbalanced",
                    };
                    return Err(PwshLimit { cause, line: err_line });
                }
                if self.st[0].gen_tok.is_some() { self.endgen(); }
                return Ok(std::mem::take(&mut self.st[0].toks));
            }
            self.steps += 1;
            match self.st.last().expect("stack").kind {
                FrameKind::Code => self.step_code()?,
                FrameKind::Dq => self.step_dq()?,
                FrameKind::Here => self.step_here()?,
            }
        }
    }

    fn step_dq(&mut self) -> Result<(), PwshLimit> {
        let c = self.peek(self.i).expect("in bounds");
        let nxt_pos = self.i + c.len_utf8();
        if c == '`' {
            if nxt_pos >= self.n {
                let line = self.st.last().and_then(|f| f.tok.as_ref()).map_or(self.line, |t| t.line);
                return Err(PwshLimit { cause: "powershell-unterminated-string", line });
            }
            let (dec, j) = decode_backtick(self.s, self.i);
            if let Some(ch) = dec && let Some(tok) = self.st.last_mut().and_then(|f| f.tok.as_mut()) { tok.v.push(ch); }
            self.adv(j);
            return Ok(());
        }
        if is_dq(c) {
            if let Some(nxt) = self.peek(nxt_pos) && is_dq(nxt) {
                if let Some(tok) = self.st.last_mut().and_then(|f| f.tok.as_mut()) { tok.v.push('"'); }
                self.adv(nxt_pos + nxt.len_utf8());
                return Ok(());
            }
            self.adv(nxt_pos);
            self.closestr();
            return Ok(());
        }
        self.strchar(c)
    }

    fn strchar(&mut self, c: char) -> Result<(), PwshLimit> {
        if c == '$' {
            if self.s[self.i..].starts_with("$(") {
                let (start, start_char) = (self.i, self.char_i);
                self.adv(self.i + 2);
                if let Some(tok) = self.st.last_mut().and_then(|f| f.tok.as_mut()) {
                    tok.dyn_val = true;
                    tok.v.push('\0');
                }
                let mut sub = Token::new(TokKind::Sub, start, start_char, self.line);
                sub.op.push_str("$(");
                return self.push(Frame::code(')', Mode::S, Some(sub), false));
            }
            if let Some((mend, raw)) = match_var(self.s, self.i, &mut self.no_close_brace) {
                if let Some(tok) = self.st.last_mut().and_then(|f| f.tok.as_mut()) {
                    tok.dyn_val = true;
                    tok.v.push('\0');
                    Self::record_var(tok, raw);
                }
                self.adv(mend);
                return Ok(());
            }
        }
        if let Some(tok) = self.st.last_mut().and_then(|f| f.tok.as_mut()) { tok.v.push(c); }
        self.adv(self.i + c.len_utf8());
        Ok(())
    }

    fn step_here(&mut self) -> Result<(), PwshLimit> {
        let c = self.peek(self.i).expect("in bounds");
        if c == '\n'
            && let Some(q) = self.peek(self.i + 1)
            && is_dq(q)
            && self.s.as_bytes().get(self.i + 1 + q.len_utf8()) == Some(&b'@')
        {
            self.adv(self.i + 1 + q.len_utf8() + 1);
            self.closestr();
            return Ok(());
        }
        if c == '`' {
            if self.peek(self.i + 1) == Some('\n') {
                if let Some(tok) = self.st.last_mut().and_then(|f| f.tok.as_mut()) { tok.v.push('\n'); }
                self.adv(self.i + 1);
            } else {
                let (dec, j) = decode_backtick(self.s, self.i);
                if let Some(ch) = dec && let Some(tok) = self.st.last_mut().and_then(|f| f.tok.as_mut()) { tok.v.push(ch); }
                self.adv(j);
            }
            return Ok(());
        }
        self.strchar(c)
    }

    fn closestr(&mut self) {
        let frame = self.st.pop().expect("frame");
        let mut tok = frame.tok.expect("str tok");
        let outer = self.st.last_mut().expect("outer");
        if let Some(gen_tok) = outer.gen_tok.as_mut() {
            gen_tok.v.push_str(&tok.v);
            gen_tok.dyn_val |= tok.dyn_val;
            gen_tok.names.extend(tok.names);
            gen_tok.subs.extend(tok.subs);
            gen_tok.status |= tok.status;
        } else {
            tok.e = self.i;
            self.ext.push((tok.s_char, self.char_i));
            outer.toks.push(tok);
            if matches!(outer.mode, Mode::S | Mode::K) { outer.mode = Mode::E; }
        }
    }

    fn step_code(&mut self) -> Result<(), PwshLimit> {
        let i = self.i;
        let c = self.peek(i).expect("in bounds");
        let clen = c.len_utf8();
        let d = self.peek(i + clen);
        if self.st.last().expect("stack").gen_tok.is_some() { return self.step_generic(c); }
        if c == '\n'
            && let Some(last) = self.st.last().expect("stack").toks.last()
            && last.k == TokKind::Op
            && matches!(last.v.as_str(), "," | "|" | "||" | "&&" | "=")
        {
            self.adv(i + 1);
            return Ok(());
        }
        if c == '\n' || c == ';' {
            let kind = if c == '\n' { TokKind::Nl } else { TokKind::Op };
            let tok = Token::with_val(kind, i, self.char_i, self.line, c.to_string(), i + 1);
            let top = self.st.last_mut().expect("stack");
            top.toks.push(tok);
            top.mode = if top.is_hash { Mode::K } else { Mode::S };
            self.adv(i + 1);
            return Ok(());
        }
        if is_ws(c) { self.adv(i + clen); return Ok(()); }
        if c == '`' && let Some(dc) = d && (dc == '\n' || is_ws(dc)) {
            self.adv(i + 1 + dc.len_utf8());
            return Ok(());
        }
        if c == '#' {
            let end = self.s[i..].find('\n').map_or(self.n, |off| i + off);
            let (start_char, start_line, text) = (self.char_i, self.line, self.s[i..end].to_owned());
            self.adv(end);
            self.ext.push((start_char, self.char_i));
            self.comments.push((start_line, text));
            return Ok(());
        }
        if c == '<' && d == Some('#') {
            let Some(off) = self.s[i + 2..].find("#>") else {
                return Err(PwshLimit { cause: "powershell-unterminated-comment", line: self.line });
            };
            let start_char = self.char_i;
            self.adv(i + 2 + off + 2);
            self.ext.push((start_char, self.char_i));
            return Ok(());
        }
        if c == '@' && let Some(dc) = d && (is_sq(dc) || is_dq(dc)) { return self.here_start(i, dc); }
        if is_sq(c) { return self.sq_string(i, clen); }
        if is_dq(c) {
            let tok = Token::new(TokKind::Str, i, self.char_i, self.line);
            self.adv(i + clen);
            return self.push(Frame::string(FrameKind::Dq, tok));
        }
        if matches!(c, '(' | '{') || (matches!(c, '$' | '@') && d == Some('(')) || (c == '@' && d == Some('{')) {
            return self.open_group(i, c, d);
        }
        let close_br = {
            let top = self.st.last().expect("stack");
            c == ']' && top.term == ']' && top.mode != Mode::C && top.nb == 0
        };
        if matches!(c, ')' | '}') || close_br { return self.close_group(i, c); }
        if c == '|' || (c == '&' && d == Some('&')) {
            let op_str = if d == Some(c) { if c == '|' { "||" } else { "&&" } } else { "|" };
            let end = i + op_str.len();
            let tok = Token::with_val(TokKind::Op, i, self.char_i, self.line, op_str.to_owned(), end);
            let top = self.st.last_mut().expect("stack");
            top.toks.push(tok);
            top.mode = Mode::S;
            self.adv(end);
            return Ok(());
        }
        if c == ',' {
            let tok = Token::with_val(TokKind::Op, i, self.char_i, self.line, ",".to_owned(), i + 1);
            self.st.last_mut().expect("stack").toks.push(tok);
            self.adv(i + 1);
            return Ok(());
        }
        if c == '&' {
            let top = self.st.last_mut().expect("stack");
            let is_start = top.mode == Mode::S;
            let tok = Token::with_val(if is_start { TokKind::Inv } else { TokKind::Op }, i, self.char_i, self.line, "&".to_owned(), i + 1);
            top.toks.push(tok);
            top.mode = if is_start { Mode::C } else { Mode::S };
            self.adv(i + 1);
            return Ok(());
        }
        match self.st.last().expect("stack").mode {
            Mode::S => self.step_start(c, d),
            Mode::C => self.step_arg(c, d),
            _ => self.step_expr(c),
        }
    }

    fn here_start(&mut self, i: usize, quote: char) -> Result<(), PwshLimit> {
        let mut e = i + 1 + quote.len_utf8();
        while let Some(ch) = self.peek(e) {
            if ch != '\n' && is_ws(ch) { e += ch.len_utf8(); } else { break; }
        }
        if self.peek(e) != Some('\n') {
            return Err(PwshLimit { cause: "powershell-here-string-header", line: self.line });
        }
        let (start_char, start_line) = (self.char_i, self.line);
        let mut tok = Token::new(TokKind::Str, i, start_char, start_line);
        if is_dq(quote) {
            self.adv(e);
            return self.push(Frame::string(FrameKind::Here, tok));
        }
        let mut j = e;
        let term_end = loop {
            if j >= self.n { return Err(PwshLimit { cause: "powershell-unterminated-here-string", line: start_line }); }
            if let Some(q) = self.peek(j + 1) && is_sq(q) && self.s.as_bytes().get(j + 1 + q.len_utf8()) == Some(&b'@') {
                break j + 1 + q.len_utf8() + 1;
            }
            match self.s[j + 1..].find('\n') {
                Some(off) => j = j + 1 + off,
                None => return Err(PwshLimit { cause: "powershell-unterminated-here-string", line: start_line }),
            }
        };
        if j > e { tok.v.push_str(&self.s[e + 1..j]); }
        tok.e = term_end;
        self.adv(term_end);
        self.ext.push((start_char, self.char_i));
        let top = self.st.last_mut().expect("stack");
        top.toks.push(tok);
        if matches!(top.mode, Mode::S | Mode::K) { top.mode = Mode::E; }
        Ok(())
    }

    fn sq_string(&mut self, i: usize, clen: usize) -> Result<(), PwshLimit> {
        let (start_line, start_char) = (self.line, self.char_i);
        let (mut j, mut out) = (i + clen, String::new());
        let end = loop {
            while let Some(ch) = self.peek(j) {
                if is_sq(ch) { break; }
                out.push(ch);
                j += ch.len_utf8();
            }
            let Some(q) = self.peek(j) else {
                return Err(PwshLimit { cause: "powershell-unterminated-string", line: start_line });
            };
            let after_q = j + q.len_utf8();
            if let Some(q2) = self.peek(after_q) && is_sq(q2) {
                out.push('\'');
                j = after_q + q2.len_utf8();
                continue;
            }
            break after_q;
        };
        let tok = Token::with_val(TokKind::Str, i, start_char, start_line, out, end);
        self.adv(end);
        self.ext.push((start_char, self.char_i));
        let top = self.st.last_mut().expect("stack");
        top.toks.push(tok);
        if matches!(top.mode, Mode::S | Mode::K) { top.mode = Mode::E; }
        Ok(())
    }

    fn open_group(&mut self, i: usize, c: char, d: Option<char>) -> Result<(), PwshLimit> {
        let op = match (c, d) {
            ('(', _) => "(", ('{', _) => "{", ('$', Some('(')) => "$(",
            ('@', Some('(')) => "@(", ('@', Some('{')) => "@{", _ => "(",
        };
        let mut tok = Token::new(TokKind::Grp, i, self.char_i, self.line);
        tok.op.push_str(op);
        let top = self.st.last_mut().expect("stack");
        let len = top.toks.len();
        let mut lookback = 0usize;
        let attr_open = op == "(" && {
            let mut k = len;
            while k > 0 && top.toks[k - 1].k == TokKind::Nl { k -= 1; lookback += 1; }
            k > 0 && top.toks[k - 1].k == TokKind::Id && {
                let mut m = k - 1;
                while m > 0 && (matches!(top.toks[m - 1].k, TokKind::Id | TokKind::Nl) || (top.toks[m - 1].k == TokKind::Op && top.toks[m - 1].v == ".")) { m -= 1; lookback += 1; }
                m > 0 && top.toks[m - 1].k == TokKind::Op && top.toks[m - 1].v == "["
            }
        };
        let glued = attr_open || (op == "(" && matches!(top.mode, Mode::E | Mode::K) && len >= 1
            && top.toks[len - 1].k == TokKind::Id && !(len >= 2 && matches!(top.toks[len - 2].v.as_str(), "-" | "!"))
            && (top.toks[len - 1].e == i || (!self.s[top.toks[len - 1].e..i].is_empty()
                && self.s[top.toks[len - 1].e..i].chars().all(is_ws) && len >= 2 && top.toks[len - 2].v == "[")));
        self.steps += lookback;
        if op != "{" && matches!(top.mode, Mode::S | Mode::K) { top.mode = Mode::E; }
        self.adv(i + op.len());
        let term = if op.ends_with('(') { ')' } else { '}' };
        let is_key = op == "@{" || glued;
        self.push(Frame::code(term, if is_key { Mode::K } else { Mode::S }, Some(tok), is_key))
    }

    fn close_group(&mut self, i: usize, c: char) -> Result<(), PwshLimit> {
        if self.st.last().expect("stack").term != c {
            return Err(PwshLimit { cause: "powershell-unbalanced", line: self.line });
        }
        let frame = self.st.pop().expect("frame");
        let mut tok = frame.tok.expect("group tok");
        tok.kids = Some(frame.toks);
        tok.e = i + 1;
        tok.eline = self.line;
        self.adv(i + 1);
        let outer = self.st.last_mut().expect("outer");
        if tok.k == TokKind::Sub {
            if outer.kind == FrameKind::Code {
                if let Some(gen_tok) = outer.gen_tok.as_mut() { gen_tok.subs.push(tok); }
            } else if let Some(str_tok) = outer.tok.as_mut() {
                str_tok.subs.push(tok);
            }
            return Ok(());
        }
        let closed_op = tok.op.clone();
        outer.toks.push(tok);
        if outer.kind == FrameKind::Code && outer.gen_tok.is_none() {
            let len = outer.toks.len();
            let mut kw: Option<&str> = None;
            if len >= 2 {
                let mut k = len - 2;
                while len - k < 12 {
                    let tk = &outer.toks[k];
                    if tk.k == TokKind::Nl || matches!(tk.v.as_str(), ";" | "|" | "||" | "&&") { break; }
                    if tk.k == TokKind::Kw { kw = Some(tk.v.as_str()); break; }
                    if k == 0 { break; }
                    k -= 1;
                }
            }
            if kw.is_some() && closed_op == "{" {
                outer.mode = Mode::S;
            } else if kw == Some("param") && closed_op == "(" {
                outer.mode = Mode::S;
                outer.toks.push(Token::with_val(TokKind::Nl, self.i, self.char_i, self.line, "\n".to_owned(), self.i));
            }
        }
        Ok(())
    }

    fn step_start(&mut self, c: char, d: Option<char>) -> Result<(), PwshLimit> {
        let i = self.i;
        if (c == '$' && match_var(self.s, i, &mut self.no_close_brace).is_some()) || matches!(c, '[' | '!' | '+') || is_dash(c) {
            self.st.last_mut().expect("stack").mode = Mode::E;
            return self.step_expr(c);
        }
        if c == '.' && d.is_none_or(|dc| is_ws(dc) || matches!(dc, '$' | '(' | '&' | '{') || is_sq(dc) || is_dq(dc)) {
            let tok = Token::with_val(TokKind::Inv, i, self.char_i, self.line, ".".to_owned(), i + 1);
            let top = self.st.last_mut().expect("stack");
            top.toks.push(tok);
            top.mode = Mode::C;
            self.adv(i + 1);
            return Ok(());
        }
        if let Some(mend) = match_num(self.s, i)
            && self.peek(mend).is_none_or(|nc| is_term(nc) || matches!(nc, '+' | '-' | '*' | '/' | '%' | '.' | '=' | ']' | '#'))
        {
            self.st.last_mut().expect("stack").mode = Mode::E;
            return self.step_expr(c);
        }
        let tok = Token::new(TokKind::Word, i, self.char_i, self.line);
        let top = self.st.last_mut().expect("stack");
        top.gen_tok = Some(tok);
        top.mode = Mode::W;
        self.step_generic(c)
    }

    fn step_arg(&mut self, c: char, d: Option<char>) -> Result<(), PwshLimit> {
        let i = self.i;
        let prev_grp = self.st.last().expect("stack").toks.last()
            .filter(|t| t.k == TokKind::Grp && t.e == i).map(|t| t.op.as_str());
        if c == '.' && prev_grp.is_some() && d.is_some_and(|dc| is_sq(dc) || is_dq(dc) || matches!(dc, '$' | '(')) {
            self.adv(i + 1);
            return Ok(());
        }
        if c == '[' && prev_grp.is_some_and(|op| op != "[") {
            let mut grp = Token::new(TokKind::Grp, i, self.char_i, self.line);
            grp.op.push('[');
            self.adv(i + 1);
            return self.push(Frame::code(']', Mode::E, Some(grp), true));
        }
        if let Some(mend) = match_redir(self.s, i) {
            let tok = Token::with_val(TokKind::Redir, i, self.char_i, self.line, self.s[i..mend].to_owned(), mend);
            self.st.last_mut().expect("stack").toks.push(tok);
            self.adv(mend);
            return Ok(());
        }
        if self.s[i..].starts_with("--%") && self.peek(i + 3).is_none_or(is_term) {
            let (mut e, mut in_q) = (i + 3, false);
            while let Some(ch) = self.peek(e) {
                if ch == '\n' || (!in_q && matches!(ch, '|' | '&')) { break; }
                if ch == '"' { in_q = !in_q; }
                e += ch.len_utf8();
            }
            let tok = Token::with_val(TokKind::Word, i, self.char_i, self.line, "--%".to_owned(), e);
            self.st.last_mut().expect("stack").toks.push(tok);
            self.adv(e);
            return Ok(());
        }
        if is_dash(c) && d.is_some_and(|dc| is_alpha_char(dc) || matches!(dc, '_' | '?')) {
            let mut e = i + c.len_utf8();
            while let Some(ch) = self.peek(e) {
                if ch == '`' {
                    if self.peek(e + 1) == Some('\n') { break; }
                    e = decode_backtick(self.s, e).1;
                    continue;
                }
                if is_term(ch) || matches!(ch, ':' | '.' | '[') || is_sq(ch) || is_dq(ch) { break; }
                e += ch.len_utf8();
            }
            let tail = self.peek(e);
            if !matches!(tail, Some('.' | '[')) && !tail.is_some_and(|tc| is_sq(tc) || is_dq(tc)) {
                let val = py_lower(&unescape_backticks(&self.s[i + c.len_utf8()..e]));
                let has_colon = tail == Some(':');
                let mut tok = Token::with_val(TokKind::Par, i, self.char_i, self.line, val, e);
                if has_colon { tok.op.push(':'); }
                self.st.last_mut().expect("stack").toks.push(tok);
                self.adv(e + usize::from(has_colon));
                return Ok(());
            }
        }
        if c == '$'
            && let Some((mend, raw)) = match_var(self.s, i, &mut self.no_close_brace)
            && self.peek(mend).is_none_or(|tc| is_term(tc) || matches!(tc, '.' | '[' | ':' | '=' | '>') || is_sq(tc) || is_dq(tc))
        {
            let vname = unescape_var_name(raw);
            let mut tok = Token::with_val(TokKind::Var, i, self.char_i, self.line, vname, mend);
            tok.dyn_val = true;
            Self::record_var(&mut tok, raw);
            self.adv(mend);
            loop {
                let step = match self.peek(self.i) {
                    Some('.') if self.peek(self.i + 1).is_some_and(is_word_char) => 1,
                    Some(':') if self.s[self.i..].starts_with("::") => 2,
                    _ => break,
                };
                let mut e = self.i + step;
                while let Some(w) = self.peek(e) {
                    if is_word_char(w) { e += w.len_utf8(); } else { break; }
                }
                tok.op.push_str(&self.s[self.i..e]);
                self.adv(e);
            }
            self.st.last_mut().expect("stack").toks.push(tok);
            let nxt = self.peek(self.i);
            let nxt2 = nxt.and_then(|nc| self.peek(self.i + nc.len_utf8()));
            if nxt == Some('.') && nxt2.is_some_and(|c2| is_sq(c2) || is_dq(c2) || matches!(c2, '$' | '(')) {
                self.adv(self.i + 1);
                self.st.last_mut().expect("stack").member = true;
                return Ok(());
            }
            if nxt == Some('[') {
                let mut grp = Token::new(TokKind::Grp, self.i, self.char_i, self.line);
                grp.op.push('[');
                self.adv(self.i + 1);
                return self.push(Frame::code(']', Mode::E, Some(grp), true));
            }
            return Ok(());
        }
        let tok = Token::new(TokKind::Word, i, self.char_i, self.line);
        self.st.last_mut().expect("stack").gen_tok = Some(tok);
        self.step_generic(c)
    }

    fn step_generic(&mut self, c: char) -> Result<(), PwshLimit> {
        let i = self.i;
        let should_end = {
            let top = self.st.last().expect("stack");
            let tok = top.gen_tok.as_ref().expect("gen");
            is_term(c)
                || c == '>'
                || (top.mode == Mode::W
                    && c == '='
                    && self.peek(i + 1).is_none_or(|nc| matches!(nc, ' ' | '\t' | '\n' | '='))
                    && !tok.v.is_empty()
                    && tok.v.chars().all(|vc| is_word_char(vc) || vc == '.')
                    && top.is_hash)
        };
        if should_end { self.endgen(); return Ok(()); }
        if c == '`' {
            if self.peek(i + 1) == Some('\n') {
                let should_split = self.st.last().expect("stack").mode == Mode::W
                    || self.peek(i + 2).is_some_and(is_dash);
                if should_split {
                    self.endgen();
                }
                self.adv(i + 2);
                return Ok(());
            }
            let (dec, j) = decode_backtick(self.s, i);
            if let Some(ch) = dec && let Some(g) = self.st.last_mut().expect("stack").gen_tok.as_mut() {
                g.v.push(ch);
            }
            self.adv(j);
            return Ok(());
        }
        if is_sq(c) {
            let mut j = i + c.len_utf8();
            while let Some(ch) = self.peek(j) {
                if is_sq(ch) { break; }
                j += ch.len_utf8();
            }
            let Some(end_q) = self.peek(j) else {
                return Err(PwshLimit { cause: "powershell-unterminated-string", line: self.line });
            };
            if let Some(g) = self.st.last_mut().expect("stack").gen_tok.as_mut() {
                g.v.push_str(&self.s[i + c.len_utf8()..j]);
            }
            self.adv(j + end_q.len_utf8());
            return Ok(());
        }
        if is_dq(c) {
            let q = Token::new(TokKind::Str, i, self.char_i, self.line);
            self.adv(i + c.len_utf8());
            return self.push(Frame::string(FrameKind::Dq, q));
        }
        if c == '$' {
            if self.peek(i + 1) == Some('(') {
                let start_char = self.char_i;
                if let Some(g) = self.st.last_mut().expect("stack").gen_tok.as_mut() {
                    g.dyn_val = true;
                    g.v.push('\0');
                }
                let mut sub = Token::new(TokKind::Sub, i, start_char, self.line);
                sub.op.push_str("$(");
                self.adv(i + 2);
                return self.push(Frame::code(')', Mode::S, Some(sub), false));
            }
            if let Some((mend, raw)) = match_var(self.s, i, &mut self.no_close_brace) {
                if let Some(g) = self.st.last_mut().expect("stack").gen_tok.as_mut() {
                    g.dyn_val = true;
                    g.v.push('\0');
                    Self::record_var(g, raw);
                }
                self.adv(mend);
                return Ok(());
            }
        }
        if let Some(g) = self.st.last_mut().expect("stack").gen_tok.as_mut() { g.v.push(c); }
        self.adv(i + c.len_utf8());
        Ok(())
    }

    fn endgen(&mut self) {
        let top = self.st.last_mut().expect("stack");
        let mut tok = top.gen_tok.take().expect("gen");
        tok.e = self.i;
        let w = py_lower(&tok.v);
        if top.mode == Mode::W {
            if is_kw(&w) && py_lower(&self.s[tok.s..tok.e]) == w {
                tok.k = TokKind::Kw;
                tok.v = w.clone();
                top.mode = if is_val_kw(&w) || !is_cmd_head_kw(&w) { Mode::S } else { Mode::C };
            } else {
                top.mode = Mode::C;
            }
        }
        top.toks.push(tok);
    }

    fn step_expr(&mut self, c: char) -> Result<(), PwshLimit> {
        let i = self.i;
        if c == '$' && let Some((mend, raw)) = match_var(self.s, i, &mut self.no_close_brace) {
            let vname = unescape_var_name(raw);
            let mut tok = Token::with_val(TokKind::Var, i, self.char_i, self.line, vname, mend);
            tok.dyn_val = true;
            Self::record_var(&mut tok, raw);
            let top = self.st.last_mut().expect("stack");
            top.toks.push(tok);
            if matches!(top.mode, Mode::S | Mode::K) { top.mode = Mode::E; }
            self.adv(mend);
            return Ok(());
        }
        if let Some(mend) = match_assign(self.s, i) {
            let tok = Token::with_val(TokKind::Op, i, self.char_i, self.line, "=".to_owned(), mend);
            let top = self.st.last_mut().expect("stack");
            top.toks.push(tok);
            top.mode = Mode::S;
            self.adv(mend);
            return Ok(());
        }
        if is_word_char(c) {
            let mode = self.st.last().expect("stack").mode;
            let mut e = i;
            while let Some(ch) = self.peek(e) {
                if is_word_char(ch) || (mode == Mode::K && matches!(ch, '-' | '.')) { e += ch.len_utf8(); } else { break; }
            }
            let w = &self.s[i..e];
            let wl = py_lower(w);
            let top = self.st.last_mut().expect("stack");
            if wl == "param" && top.mode == Mode::E && top.toks.last().is_some_and(|t| t.v == "]") {
                top.toks.push(Token::with_val(TokKind::Kw, i, self.char_i, self.line, "param".to_owned(), e));
                self.adv(e);
                return Ok(());
            }
            if wl == "in" && top.mode == Mode::E {
                top.toks.push(Token::with_val(TokKind::Kw, i, self.char_i, self.line, "in".to_owned(), e));
                top.mode = Mode::S;
                self.adv(e);
                return Ok(());
            }
            top.toks.push(Token::with_val(TokKind::Id, i, self.char_i, self.line, w.to_owned(), e));
            if matches!(top.mode, Mode::S | Mode::K) { top.mode = Mode::E; }
            self.adv(e);
            return Ok(());
        }
        let top = self.st.last_mut().expect("stack");
        if top.term == ']' {
            if c == '[' { top.nb += 1; } else if c == ']' { top.nb -= 1; }
        }
        let end = i + c.len_utf8();
        top.toks.push(Token::with_val(TokKind::Op, i, self.char_i, self.line, c.to_string(), end));
        if matches!(top.mode, Mode::S | Mode::K) { top.mode = Mode::E; }
        self.adv(end);
        Ok(())
    }
}

pub fn lex_pwsh(src: &str) -> Result<LexResult, PwshLimit> {
    let mut lexer = Lexer::new(src);
    let tokens = lexer.run()?;
    let (mut token_count, mut stack): (u32, Vec<&[Token]>) = (0, vec![&tokens]);
    while let Some(seq) = stack.pop() {
        for tok in seq {
            if tok.k != TokKind::Nl { token_count += 1; }
            if let Some(kids) = tok.kids.as_deref() && !kids.is_empty() { stack.push(kids); }
            for sub in &tok.subs {
                if let Some(kids) = sub.kids.as_deref() && !kids.is_empty() { stack.push(kids); }
            }
        }
    }
    Ok(LexResult {
        tokens, extents: lexer.ext, comments: lexer.comments, max_depth: lexer.maxd,
        line_count: count_lines(src), token_count, steps: lexer.steps,
    })
}
