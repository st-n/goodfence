#![forbid(unsafe_code)]

//! Statement segmentation and normalization shared by Rust and brace extractors.

use crate::cfamily::lang_rules::{
    FamilyKind, StmtFact, blake2s_8, is_ctrl_kw, is_decl_kw, is_kept_kw, is_member_op,
};
use crate::cfamily::lex::{Tok, TokKind};
pub(crate) use super::callee::{
    JS_CALLS, JS_ROOTS, JsCalleeCache, canon_ident, jsts_first_arg_digest, jsts_header_end,
    parse_jsts_callee,
};
use crate::cfamily::tokens::{after_generic_params, delim_ends};
use crate::facts_types::LangDialect;
use std::borrow::Cow;

pub(crate) struct RawFunc {
    pub(crate) symbol: String,
    pub(crate) line: u32,
    pub(crate) body_tokens: u32,
    pub(crate) stmts: Vec<StmtFact>,
}

pub(crate) fn split_brace_stmts(body: &[Tok], lang: FamilyKind, split_on_newline: bool, src: &str) -> Vec<Vec<Tok>> {
    let mut segs: Vec<Vec<Tok>> = Vec::new();
    let mut cur: Vec<Tok> = Vec::new();
    let mut paren_depth: usize = 0;
    let mut brace_stack: Vec<usize> = Vec::new();
    let mut prev_line: u32 = body.first().map_or(0, |t| t.line);

    for &tok in body {
        let raw = tok.raw(src);
        if split_on_newline
            && !cur.is_empty()
            && paren_depth == 0
            && tok.line > prev_line
            && !matches!(
                cur.last().unwrap().raw(src),
                "," | "(" | "[" | "{" | "+" | "-" | "*" | "/" | "=" | "==" | "!=" | "&&" | "||" | "." | "->" | "=>" | "?" | ":"
            )
            && !matches!(raw, "." | "->" | "?" | ":" | "{" | "}" | ")" | "]")
        {
            segs.push(std::mem::take(&mut cur));
        }
        cur.push(tok);
        prev_line = tok.line;
        match raw {
            "(" | "[" => paren_depth += 1,
            ")" | "]" => paren_depth = paren_depth.saturating_sub(1),
            "{" => {
                brace_stack.push(paren_depth);
                paren_depth = 0;
                segs.push(std::mem::take(&mut cur));
            }
            "}" => {
                if cur.len() > 1 {
                    let last = cur.pop().unwrap();
                    segs.push(std::mem::take(&mut cur));
                    segs.push(vec![last]);
                } else {
                    segs.push(std::mem::take(&mut cur));
                }
                paren_depth = brace_stack.pop().unwrap_or(0);
            }
            ";" if paren_depth == 0 => {
                segs.push(std::mem::take(&mut cur));
            }
            _ => {}
        }
    }
    if !cur.is_empty() {
        segs.push(cur);
    }
    segs.into_iter()
        .filter(|seg| {
            if seg.len() < 5 || is_decl_kw(lang, seg[0].raw(src)) || seg.last().unwrap().raw(src) == "}" {
                return false;
            }
            if seg.last().unwrap().raw(src) == "{" && !is_ctrl_kw(lang, seg[0].raw(src)) {
                return false;
            }
            true
        })
        .collect()
}

pub(crate) fn split_rust_stmts(body: &[Tok], src: &str) -> Vec<Vec<Tok>> {
    let mut segs: Vec<Vec<Tok>> = Vec::new();
    let mut cur: Vec<Tok> = Vec::new();
    let mut pd: usize = 0;
    let mut bstack: Vec<usize> = Vec::new();
    for &tok in body {
        let r = tok.raw(src);
        cur.push(tok);
        match r {
            "(" | "[" => pd += 1,
            ")" | "]" => pd = pd.saturating_sub(1),
            "{" => {
                bstack.push(pd);
                pd = 0;
                segs.push(std::mem::take(&mut cur));
            }
            "}" => {
                pd = bstack.pop().unwrap_or(0);
                segs.push(std::mem::take(&mut cur));
            }
            ";" if pd == 0 => {
                segs.push(std::mem::take(&mut cur));
            }
            _ => {}
        }
    }
    if !cur.is_empty() {
        segs.push(cur);
    }
    segs.into_iter()
        .filter(|seg| {
            seg.len() >= 6
                && !is_decl_kw(FamilyKind::Rust, seg[0].raw(src))
                && seg.last().unwrap().raw(src) != "}"
                && !(seg.last().unwrap().raw(src) == "{"
                    && (!is_ctrl_kw(FamilyKind::Rust, seg[0].raw(src))
                        || seg.iter().any(|t| t.raw(src) == "fn")))
        })
        .collect()
}

#[inline]
pub(crate) fn rust_ident(tok: Tok, src: &str) -> &str {
    let raw = tok.raw(src);
    if tok.kind == TokKind::RawIdent { raw.strip_prefix("r#").unwrap_or(raw) } else { raw }
}

pub(crate) fn statement_fact(seg: &[Tok], lang: FamilyKind, src: &str) -> StmtFact {
    let mut shape: Vec<&str> = Vec::with_capacity(seg.len());
    let mut members: Vec<&str> = Vec::new();
    let mut norm: Vec<String> = Vec::with_capacity(seg.len());
    let mut prev_member_op = false;
    for &tok in seg {
        let raw = tok.raw(src);
        match tok.kind {
            TokKind::Ident | TokKind::RawIdent => {
                let name = if lang == FamilyKind::Rust { rust_ident(tok, src) } else { raw };
                if prev_member_op {
                    members.push(name);
                    shape.push("I");
                    let mut m = String::with_capacity(name.len() + 1);
                    m.push('.');
                    m.push_str(name);
                    norm.push(m);
                } else if is_kept_kw(lang, name) {
                    shape.push(name);
                    norm.push(name.to_string());
                } else {
                    shape.push("I");
                    norm.push("I".to_string());
                }
            }
            TokKind::Num => {
                shape.push("0");
                norm.push("0".to_string());
            }
            TokKind::Str | TokKind::Char | TokKind::Regex => {
                shape.push("S");
                norm.push("S".to_string());
            }
            _ => {
                shape.push(raw);
                norm.push(raw.to_string());
            }
        }
        prev_member_op = tok.kind == TokKind::Op && is_member_op(lang, raw);
    }
    let mut key_buf = String::with_capacity(seg.len() * 3 + 8);
    for (i, s) in shape.iter().enumerate() {
        if i > 0 {
            key_buf.push(' ');
        }
        key_buf.push_str(s);
    }
    key_buf.push('|');
    for (i, m) in members.iter().enumerate() {
        if i > 0 {
            key_buf.push(',');
        }
        key_buf.push_str(m);
    }
    let key8 = blake2s_8(key_buf.as_bytes());
    StmtFact { key8, token_count: seg.len() as u32, norm_tokens: norm }
}

fn looks_like_csharp_return_type(code: &[Tok], i: usize, src: &str) -> bool {
    if i == 0 {
        return false;
    }
    let prev = code[i - 1];
    let pr = prev.raw(src);
    if matches!(prev.kind, TokKind::Ident | TokKind::RawIdent) {
        let cname = canon_ident(pr, LangDialect::CSharp);
        return !matches!(
            cname.as_ref(),
            "return" | "throw" | "new" | "await" | "yield" | "case" | "else" | "in" | "is" | "as"
                | "goto" | "delete" | "typeof" | "sizeof" | "nameof" | "where"
        );
    }
    matches!(pr, ">" | ">>" | ">>>" | "]")
        || (pr == "?" && i >= 2 && (matches!(code[i - 2].kind, TokKind::Ident | TokKind::RawIdent) || matches!(code[i - 2].raw(src), ">" | "]")))
}

/// Keep header matching independent of brace-body edits and line offsets.
pub(super) struct Targets<'a> {
    code: &'a [Tok],
    holes: &'a [Vec<Tok>],
    src: &'a str,
    lang: LangDialect,
    index: std::cell::OnceCell<crate::facts_types::snapshot::Bindings>,
}

impl<'a> Targets<'a> {
    pub fn new(code: &'a [Tok], holes: &'a [Vec<Tok>], src: &'a str, lang: LangDialect) -> Self {
        Self { code, holes, src, lang, index: Default::default() }
    }

    fn canon_span<'s>(&self, span: &[Tok], src: &'s str) -> Vec<Cow<'s, str>> {
        span.iter()
            .map(|t| {
                if matches!(t.kind, TokKind::Ident | TokKind::RawIdent) {
                    canon_ident(t.raw(src), self.lang)
                } else {
                    Cow::Borrowed(t.raw(src))
                }
            })
            .collect()
    }

    pub fn identity(
        &self,
        start: usize,
        mode: crate::facts_types::snapshot::BindMode,
        span: &[Tok],
    ) -> Vec<String> {
        let words = self.canon_span(span, self.src);
        self.index
            .get_or_init(|| self.build())
            .identity(start, mode, words.iter().map(Cow::as_ref))
    }

    pub fn exempt_group_identity(
        &self,
        start: usize,
        mode: crate::facts_types::snapshot::BindMode,
        span: &[Tok],
    ) -> Option<Vec<String>> {
        let words = self.canon_span(span, self.src);
        self.index.get_or_init(|| self.build()).exempt_group_identity(
            start,
            mode,
            words.iter().map(Cow::as_ref),
        )
    }

    pub fn active_signatures(&self, directives: &[(usize, crate::facts_types::snapshot::BindMode)]) -> Vec<String> {
        self.index.get_or_init(|| self.build()).active_signatures(directives)
    }

    fn build(&self) -> crate::facts_types::snapshot::Bindings {
        use crate::facts_types::{LangDialect::*, snapshot::Declarations};
        let mut decls = Declarations::default();
        let n = self.code.len();
        let raw_w = |i: usize| self.code.get(i).map_or("", |t: &Tok| t.raw(self.src));
        let canon_w = |i: usize| -> Cow<'_, str> {
            match self.code.get(i) {
                Some(t) if matches!(t.kind, TokKind::Ident | TokKind::RawIdent) => {
                    canon_ident(t.raw(self.src), self.lang)
                }
                Some(t) => Cow::Borrowed(t.raw(self.src)),
                None => Cow::Borrowed(""),
            }
        };
        let ends = delim_ends(self.code, self.src);
        let mut js_cache = JsCalleeCache::new();
        let close = |i: usize| ends.get(i).copied().and_then(|j| usize::try_from(j).ok()).filter(|&j| j > i);
        for i in 0..n.saturating_sub(1) {
            if matches!(self.lang, JavaScript | TypeScript | Jsx | Tsx) {
                let Some(callee) = parse_jsts_callee(self.code, i, &ends, self.holes, self.src, self.lang, &mut js_cache) else {
                    continue;
                };
                if callee.this || (callee.calls.is_empty() && callee.tagged_tok.is_none()) {
                    continue;
                }
                let arg_digest = if let Some(&(lo, hi)) = callee.calls.last() {
                    jsts_first_arg_digest(self.code, lo + 1, hi, self.src)
                } else {
                    let t = callee.tagged_tok.unwrap();
                    jsts_first_arg_digest(self.code, t, t + 1, self.src)
                };
                let is_group = callee.root.ends_with("describe") || callee.members.describe;
                let norm_root = match callee.root.as_str() {
                    "it" => "test",
                    "xit" => "xtest",
                    "fit" => "ftest",
                    other => other,
                };
                decls.entries.insert(i, (callee.end, format!("{norm_root}:{arg_digest}"), is_group));
                continue;
            }
            let w = canon_w(i);
            let group = matches!(
                w.as_ref(),
                "class" | "struct" | "enum" | "namespace" | "mod" | "object" | "extension"
            ) || (self.lang == Swift && matches!(w.as_ref(), "actor" | "protocol"))
                || (matches!(self.lang, Kotlin | CSharp) && w.as_ref() == "interface");
            if group || matches!(w.as_ref(), "fn" | "func" | "fun") {
                let mut k = i + 1;
                if k < n && raw_w(k) == "<" {
                    let after = after_generic_params(self.code, k, n, true, None, self.src);
                    if after < n {
                        k = after;
                    }
                }
                if k >= n {
                    continue;
                }
                let mut name_end = k + 1;
                if self.lang == Kotlin {
                    let mut m = name_end;
                    while m < n {
                        let mut probe = m;
                        if raw_w(probe) == "<" {
                            let after = after_generic_params(self.code, probe, n, true, None, self.src);
                            if after < n { probe = after; } else { break; }
                        }
                        if probe < n && raw_w(probe) == "?" { probe += 1; }
                        if probe + 1 < n
                            && raw_w(probe) == "."
                            && matches!(self.code[probe + 1].kind, TokKind::Ident | TokKind::RawIdent)
                        {
                            name_end = probe + 2;
                            m = name_end;
                        } else {
                            break;
                        }
                    }
                }
                let name: String = (k..name_end).map(&canon_w).collect();
                let mut j = name_end;
                while j < n {
                    let rw = raw_w(j);
                    if matches!(rw, "{" | ";" | "=" | "}") { break; }
                    let cw = canon_w(j);
                    if matches!(cw.as_ref(), "fun" | "func" | "fn" | "class" | "actor" | "protocol" | "interface") {
                        break;
                    }
                    j = close(j).unwrap_or(j) + 1;
                }
                let decl_end = if j < n && raw_w(j) == "{" {
                    close(j).unwrap_or(j) + 1
                } else if j < n && matches!(raw_w(j), ";" | "=") {
                    j + 1
                } else {
                    j
                };
                decls.entries.insert(i, (decl_end.max(i + 1), name, group));
            } else if matches!(self.lang, C | Cpp | CSharp)
                && matches!(self.code[i].kind, TokKind::Ident | TokKind::RawIdent)
                && !matches!(
                    w.as_ref(),
                    "if" | "for" | "while" | "switch" | "catch" | "using" | "lock" | "when" | "new"
                        | "return" | "throw" | "typeof" | "sizeof" | "nameof" | "checked" | "unchecked"
                        | "default" | "where" | "case" | "else" | "await" | "yield"
                )
            {
                let mut p = i + 1;
                if self.lang == CSharp && p < n && raw_w(p) == "<" {
                    let after = after_generic_params(self.code, p, n, true, None, self.src);
                    if after < n { p = after; }
                }
                if p < n && raw_w(p) == "(" && let Some(end) = close(p) {
                    let mut j = end + 1;
                    let mut saw_where = false;
                    while j < n {
                        let cw = canon_w(j);
                        if matches!(cw.as_ref(), "const" | "override" | "noexcept" | "final") {
                            j += 1;
                        } else if self.lang == CSharp && cw.as_ref() == "where" {
                            saw_where = true;
                            j += 1;
                            while j < n && !matches!(raw_w(j), "{" | "=>" | ";" | "}") {
                                j = if matches!(raw_w(j), "(" | "[") { close(j).unwrap_or(j) + 1 } else { j + 1 };
                            }
                        } else {
                            break;
                        }
                    }
                    let decl_end = if j < n && raw_w(j) == "{" {
                        Some(close(j).unwrap_or(j) + 1)
                    } else if j < n && raw_w(j) == "=>" {
                        let mut bend = j + 1;
                        while bend < n && !matches!(raw_w(bend), ";" | "}") {
                            bend = close(bend).unwrap_or(bend) + 1;
                        }
                        Some(if bend < n && raw_w(bend) == ";" { bend + 1 } else { bend })
                    } else if self.lang == CSharp
                        && j < n
                        && raw_w(j) == ";"
                        && (saw_where || looks_like_csharp_return_type(self.code, i, self.src))
                    {
                        Some(j + 1)
                    } else {
                        None
                    };
                    if let Some(dend) = decl_end {
                        let name = (i..j).map(&canon_w).collect::<Vec<_>>().join(" ");
                        decls.entries.insert(i, (dend, name, false));
                    }
                }
            }
        }
        decls.bind(n)
    }
}
