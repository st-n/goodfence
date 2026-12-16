#![forbid(unsafe_code)]

//! Statement segmentation and normalization shared by Rust and brace extractors.

use crate::cfamily::lang_rules::{
    FamilyKind, StmtFact, blake2s_8, is_ctrl_kw, is_decl_kw, is_kept_kw, is_member_op,
};
use crate::cfamily::lex::{Tok, TokKind};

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
