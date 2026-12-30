#![forbid(unsafe_code)]
//! Shell arithmetic evaluation (A2), exit-status checks, and scalar word resolution.

use std::collections::{HashMap, HashSet};

use crate::shell::edges::split_var_name;
use crate::shell::lex::Word;

pub(crate) const ASCII_WS: &[char] = &[' ', '\t', '\n', '\r', '\x0b', '\x0c'];
pub(crate) const ASCII_SH_WS: &[char] = &[' ', '\t', '\n', '\r'];

const MAX_I64_POS: &str = "9223372036854775807";
const MAX_I64_NEG: &str = "9223372036854775808";

pub(crate) fn parse_signed_dec_i64(raw: &str) -> Option<i64> {
    let mut s = raw.trim_matches(ASCII_WS);
    let mut neg = false;
    if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    } else if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest;
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sig = s.trim_start_matches('0');
    if sig.is_empty() {
        return Some(0);
    }
    let lim = if neg { MAX_I64_NEG } else { MAX_I64_POS };
    if sig.len() > 19 || (sig.len() == 19 && sig > lim) {
        return None;
    }
    let mut mag: u64 = 0;
    for &b in sig.as_bytes() {
        mag = mag * 10 + u64::from(b - b'0');
    }
    Some(if neg { (0u64.wrapping_sub(mag)) as i64 } else { mag as i64 })
}

pub(crate) fn exit_is_zero_str(raw: &str) -> bool {
    parse_signed_dec_i64(raw).is_some_and(|v| v.rem_euclid(256) == 0)
}

fn parse_radix_wrapping(digits: &str, radix: u32) -> Option<i64> {
    if digits.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for b in digits.bytes() {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a') + 10,
            b'A'..=b'F' => u32::from(b - b'A') + 10,
            _ => return None,
        };
        if d >= radix {
            return None;
        }
        acc = acc.wrapping_mul(u64::from(radix)).wrapping_add(u64::from(d));
    }
    Some(acc as i64)
}

pub(crate) fn parse_arith_int(tok: &str) -> Option<i64> {
    if tok.is_empty() || tok.contains('#') || tok.contains('_') {
        return None;
    }
    if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
        return parse_radix_wrapping(hex, 16);
    }
    if tok.len() > 1 && tok.starts_with('0') {
        return parse_radix_wrapping(tok, 8);
    }
    parse_radix_wrapping(tok, 10)
}

pub(crate) fn parse_signed_arith_int(raw: &str) -> Option<i64> {
    let s = raw.trim_matches(ASCII_WS);
    if let Some(rest) = s.strip_prefix('+') {
        parse_arith_int(rest)
    } else if let Some(rest) = s.strip_prefix('-') {
        parse_arith_int(rest).map(i64::wrapping_neg)
    } else {
        parse_arith_int(s)
    }
}

fn pow_i64(base: i64, exp: i64) -> Option<i64> {
    if exp < 0 {
        return None;
    }
    let mut res: u64 = 1;
    let mut b: u64 = base as u64;
    let mut e: u64 = exp as u64;
    while e > 0 {
        if (e & 1) != 0 {
            res = res.wrapping_mul(b);
        }
        b = b.wrapping_mul(b);
        e >>= 1;
    }
    Some(res as i64)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ATok<'a> {
    Num(i64),
    Id(&'a str),
    Op(&'static str),
}

fn tokenize_arith(expr: &str) -> Option<Vec<ATok<'_>>> {
    let b = expr.as_bytes();
    let n = b.len();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < n {
        let ch = b[i];
        if matches!(ch, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
            continue;
        }
        if toks.len() >= 512 {
            return None;
        }
        if ch.is_ascii_digit() {
            let mut j = i + 1;
            while j < n && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'#' | b'_')) {
                j += 1;
            }
            toks.push(ATok::Num(parse_arith_int(&expr[i..j])?));
            i = j;
        } else if (ch == b'$' && i + 1 < n && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_'))
            || ch.is_ascii_alphabetic()
            || ch == b'_'
        {
            let s0 = if ch == b'$' { i + 1 } else { i };
            let mut j = s0 + 1;
            while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            toks.push(ATok::Id(&expr[s0..j]));
            i = j;
        } else if let Some(op3) = expr.get(i..i + 3).and_then(|s| match s {
            "<<=" => Some("<<="),
            ">>=" => Some(">>="),
            _ => None,
        }) {
            toks.push(ATok::Op(op3));
            i += 3;
        } else if let Some(op2) = expr.get(i..i + 2).and_then(|s| match s {
            "**" => Some("**"),
            "<<" => Some("<<"),
            ">>" => Some(">>"),
            "<=" => Some("<="),
            ">=" => Some(">="),
            "==" => Some("=="),
            "!=" => Some("!="),
            "&&" => Some("&&"),
            "||" => Some("||"),
            "++" => Some("++"),
            "--" => Some("--"),
            "+=" => Some("+="),
            "-=" => Some("-="),
            "*=" => Some("*="),
            "/=" => Some("/="),
            "%=" => Some("%="),
            "&=" => Some("&="),
            "^=" => Some("^="),
            "|=" => Some("|="),
            _ => None,
        }) {
            toks.push(ATok::Op(op2));
            i += 2;
        } else {
            let op1 = match ch {
                b'(' => Some("("),
                b')' => Some(")"),
                b'?' => Some("?"),
                b':' => Some(":"),
                b',' => Some(","),
                b'+' => Some("+"),
                b'-' => Some("-"),
                b'*' => Some("*"),
                b'/' => Some("/"),
                b'%' => Some("%"),
                b'!' => Some("!"),
                b'~' => Some("~"),
                b'&' => Some("&"),
                b'|' => Some("|"),
                b'^' => Some("^"),
                b'<' => Some("<"),
                b'>' => Some(">"),
                b'=' => Some("="),
                _ => None,
            }?;
            toks.push(ATok::Op(op1));
            i += 1;
        }
    }
    Some(toks)
}

fn arith_prec(op: &str) -> Option<u8> {
    Some(match op {
        "," => 1,
        "||" => 3,
        "&&" => 4,
        "|" => 5,
        "^" => 6,
        "&" => 7,
        "==" | "!=" => 8,
        "<=" | ">=" | "<" | ">" => 9,
        "<<" | ">>" => 10,
        "+" | "-" => 11,
        "*" | "/" | "%" => 12,
        "**" => 13,
        _ => return None,
    })
}

fn apply_arith_op(op: &str, lv: i64, rv: i64) -> Option<i64> {
    match op {
        "," => Some(rv),
        "**" => pow_i64(lv, rv),
        "<<" => Some(lv.wrapping_shl((rv & 63) as u32)),
        ">>" => Some(lv.wrapping_shr((rv & 63) as u32)),
        "/" => (rv != 0).then(|| lv.wrapping_div(rv)),
        "%" => (rv != 0).then(|| lv.wrapping_rem(rv)),
        "==" => Some(i64::from(lv == rv)),
        "!=" => Some(i64::from(lv != rv)),
        "<=" => Some(i64::from(lv <= rv)),
        ">=" => Some(i64::from(lv >= rv)),
        "<" => Some(i64::from(lv < rv)),
        ">" => Some(i64::from(lv > rv)),
        "|" => Some(lv | rv),
        "^" => Some(lv ^ rv),
        "&" => Some(lv & rv),
        "+" => Some(lv.wrapping_add(rv)),
        "-" => Some(lv.wrapping_sub(rv)),
        "*" => Some(lv.wrapping_mul(rv)),
        _ => None,
    }
}

struct ArithParser<'a> {
    toks: Vec<ATok<'a>>,
    pos: usize,
    scalars: Option<&'a HashMap<String, Option<String>>>,
}

impl<'a> ArithParser<'a> {
    fn unary(&mut self, d: usize, live: bool) -> (bool, Option<i64>) {
        if d > 64 || self.pos >= self.toks.len() {
            return (false, None);
        }
        match self.toks[self.pos] {
            ATok::Op(op) if matches!(op, "+" | "-" | "!" | "~") => {
                self.pos += 1;
                let (ok, r) = self.unary(d + 1, live);
                if !ok {
                    return (false, None);
                }
                let out = r.map(|v| match op {
                    "+" => v,
                    "-" => v.wrapping_neg(),
                    "~" => !v,
                    _ => i64::from(v == 0),
                });
                (true, out)
            }
            ATok::Op("(") => {
                self.pos += 1;
                let (ok, r) = self.expr(1, d + 1, live);
                if !ok || self.toks.get(self.pos) != Some(&ATok::Op(")")) {
                    return (false, None);
                }
                self.pos += 1;
                (true, r)
            }
            ATok::Num(v) => {
                self.pos += 1;
                (true, live.then_some(v))
            }
            ATok::Id(name) => {
                self.pos += 1;
                if !live {
                    return (true, None);
                }
                let val = self
                    .scalars
                    .and_then(|m| m.get(name))
                    .and_then(|opt| opt.as_deref())
                    .and_then(parse_signed_arith_int);
                (true, val)
            }
            _ => (false, None),
        }
    }

    fn expr(&mut self, min_p: u8, d: usize, live: bool) -> (bool, Option<i64>) {
        let (mut ok, mut lv) = self.unary(d, live);
        while ok && self.pos < self.toks.len() {
            let ATok::Op(op) = self.toks[self.pos] else { break };
            if op == "?" {
                if 2 < min_p {
                    break;
                }
                self.pos += 1;
                let (ok1, tv) = self.expr(1, d + 1, live && lv.is_some_and(|v| v != 0));
                if !ok1 || self.toks.get(self.pos) != Some(&ATok::Op(":")) {
                    return (false, None);
                }
                self.pos += 1;
                let (ok2, ev) = self.expr(2, d + 1, live && lv == Some(0));
                if !ok2 {
                    return (false, None);
                }
                lv = if live { lv.and_then(|c| if c != 0 { tv } else { ev }) } else { None };
                continue;
            }
            let Some(prec) = arith_prec(op) else { break };
            if prec < min_p {
                break;
            }
            self.pos += 1;
            if op == "&&" || op == "||" {
                let short = live && lv.is_some_and(|v| (op == "&&" && v == 0) || (op == "||" && v != 0));
                let (ok2, rv) = self.expr(prec + 1, d + 1, live && lv.is_some() && !short);
                if !ok2 {
                    ok = false;
                    break;
                }
                lv = if short {
                    lv.map(|v| i64::from(v != 0))
                } else if live && lv.is_some() {
                    rv.map(|v| i64::from(v != 0))
                } else {
                    None
                };
            } else {
                let next_p = if op == "**" { prec } else { prec + 1 };
                let (ok2, rv) = self.expr(next_p, d + 1, live);
                if !ok2 {
                    ok = false;
                    break;
                }
                lv = if live {
                    lv.zip(rv).and_then(|(l, r)| apply_arith_op(op, l, r))
                } else {
                    None
                };
            }
        }
        (ok, lv)
    }
}

pub(crate) fn eval_arith_i64(expr: &str, scalars: Option<&HashMap<String, Option<String>>>) -> Option<i64> {
    let toks = tokenize_arith(expr)?;
    if toks.is_empty() {
        return None;
    }
    let mut p = ArithParser { toks, pos: 0, scalars };
    let (ok, res) = p.expr(1, 0, true);
    (ok && p.pos == p.toks.len()).then_some(res).flatten()
}

pub(crate) fn simple_var_ref(word: &Word) -> Option<&str> {
    if !word.dyn_part || word.val != "\0" || word.parts.len() != 1 || !word.subs.is_empty() || !word.arith.is_empty() {
        return None;
    }
    let name = word.parts[0].as_str();
    let raw = if word.raw.len() >= 2 && word.raw.starts_with('"') && word.raw.ends_with('"') {
        &word.raw[1..word.raw.len() - 1]
    } else {
        word.raw.as_str()
    };
    let is_plain = raw.strip_prefix('$').is_some_and(|r| r == name)
        || raw.strip_prefix("${").and_then(|r| r.strip_suffix('}')).is_some_and(|r| r == name);
    is_plain.then_some(name)
}

fn parse_param_default(raw: &str) -> Option<(&str, &str, &str)> {
    let inner = raw.strip_prefix("${")?.strip_suffix('}')?;
    let b = inner.as_bytes();
    if b.is_empty() || !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return None;
    }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
        i += 1;
    }
    let name = &inner[..i];
    let rest = &inner[i..];
    let (op, dflt) = if let Some(d) = rest.strip_prefix(":-") {
        (":-", d)
    } else if let Some(d) = rest.strip_prefix(":=") {
        (":=", d)
    } else if let Some(d) = rest.strip_prefix('-') {
        ("-", d)
    } else {
        ("=", rest.strip_prefix('=')?)
    };
    if dflt.bytes().any(|c| matches!(c, b'}' | b'$' | b'`' | b'"' | b'\'' | b'\\')) {
        return None;
    }
    Some((name, op, dflt))
}

pub(crate) fn resolve_static_word(word: &Word, scalars: &HashMap<String, Option<String>>) -> Option<String> {
    if !word.dyn_part {
        return Some(word.val.clone());
    }
    if let Some(name) = simple_var_ref(word) {
        return scalars.get(name).and_then(Clone::clone);
    }
    if word.val == "\0" && word.arith.len() == 1 && word.subs.is_empty() && word.parts.is_empty() {
        return eval_arith_i64(&word.arith[0], Some(scalars)).map(|v| v.to_string());
    }
    if word.val == "\0" && word.parts.len() == 1 && word.subs.is_empty() && word.arith.is_empty() {
        let raw = if word.raw.len() >= 2 && word.raw.starts_with('"') && word.raw.ends_with('"') {
            &word.raw[1..word.raw.len() - 1]
        } else {
            word.raw.as_str()
        };
        if let Some((vname, op, dflt)) = parse_param_default(raw) {
            return match scalars.get(vname) {
                Some(None) => None,
                Some(Some(cur)) => {
                    if cur.is_empty() && op.starts_with(':') {
                        Some(dflt.to_string())
                    } else {
                        Some(cur.clone())
                    }
                }
                None => Some(dflt.to_string()),
            };
        }
    }
    None
}

pub(crate) fn exit_class(word: &Word, env: &HashMap<String, Option<String>>) -> &'static str {
    let Some(v) = resolve_static_word(word, env) else {
        return "unknown";
    };
    if exit_is_zero_str(&v) { "zero" } else { "nonzero" }
}

pub(crate) fn eval_assign_word(a: &Word, env: &HashMap<String, Option<String>>) -> (String, Option<String>) {
    let (lhs, rhs_raw) = a.raw.split_once('=').unwrap_or((a.raw.as_str(), ""));
    let name = split_var_name(&a.raw).to_string();
    if name.is_empty() || lhs.contains('[') || lhs.ends_with('+') || a.arr.is_some() {
        return (name, None);
    }
    if !a.dyn_part {
        return (name, Some(a.val.split_once('=').map_or("", |(_, r)| r).to_string()));
    }
    if a.val.strip_prefix(name.as_str()) == Some("=\0") && a.arith.len() == 1 && a.subs.is_empty() && a.parts.is_empty() {
        return (name, eval_arith_i64(&a.arith[0], Some(env)).map(|v| v.to_string()));
    }
    if a.val.strip_prefix(name.as_str()) == Some("=\0") && a.parts.len() == 1 && a.subs.is_empty() && a.arith.is_empty() {
        let probe = Word {
            line: a.line, raw: rhs_raw.to_string(), val: "\0".to_string(),
            quoted: a.quoted, dyn_part: true, parts: a.parts.clone(), ..Word::default()
        };
        return (name, resolve_static_word(&probe, env));
    }
    (name, None)
}

pub(crate) fn find_idents(s: &str) -> Vec<String> {
    let b = s.as_bytes();
    let (mut i, n, mut out) = (0, b.len(), Vec::new());
    while i < n {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let st = i;
            i += 1;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
            out.push(s[st..i].to_string());
        } else {
            i += 1;
        }
    }
    out
}

pub(crate) fn find_assign_params(raw: &str) -> Vec<String> {
    let b = raw.as_bytes();
    let (mut i, n, mut out) = (0, b.len(), Vec::new());
    while i + 2 < n {
        if b[i] == b'$' && b[i + 1] == b'{' {
            let mut j = i + 2;
            if j < n && (b[j].is_ascii_alphabetic() || b[j] == b'_') {
                let st = j;
                j += 1;
                while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'_') { j += 1; }
                if (j + 1 < n && b[j] == b':' && b[j + 1] == b'=') || (j < n && b[j] == b'=') {
                    out.push(raw[st..j].to_string());
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

fn is_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn parse_arith_inc(cl: &str) -> Option<(&str, &str)> {
    if let Some(rest) = cl.strip_prefix("++").or_else(|| cl.strip_prefix("--")) {
        let nm = rest.trim_matches(ASCII_WS);
        if is_ident(nm) { return Some((nm, &cl[..2])); }
    }
    if let Some(rest) = cl.strip_suffix("++").or_else(|| cl.strip_suffix("--")) {
        let nm = rest.trim_matches(ASCII_WS);
        if is_ident(nm) { return Some((nm, &cl[cl.len() - 2..])); }
    }
    None
}

fn parse_arith_assign(cl: &str) -> Option<(&str, &str, &str)> {
    let b = cl.as_bytes();
    if b.is_empty() || !(b[0].is_ascii_alphabetic() || b[0] == b'_') { return None; }
    let mut i = 1;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') { i += 1; }
    let nm = &cl[..i];
    let rest = cl[i..].trim_start_matches(ASCII_WS);
    for op in ["<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=", "="] {
        if let Some(after) = rest.strip_prefix(op) {
            if op == "=" && after.starts_with('=') { return None; }
            let rhs = after.trim_start_matches(ASCII_WS);
            if !rhs.is_empty() { return Some((nm, op, rhs)); }
        }
    }
    None
}

pub(crate) fn apply_arith_mut(expr: &str, env: &mut HashMap<String, Option<String>>) {
    let mut clauses = Vec::new();
    let (mut dep, mut st) = (0usize, 0usize);
    for (idx, ch) in expr.char_indices() {
        if ch == '(' { dep += 1; }
        else if ch == ')' && dep > 0 { dep -= 1; }
        else if ch == ',' && dep == 0 {
            clauses.push(&expr[st..idx]);
            st = idx + 1;
        }
    }
    clauses.push(&expr[st..]);
    for raw_cl in clauses {
        let cl = raw_cl.trim_matches(ASCII_WS);
        if cl.is_empty() { continue; }
        if let Some((nm, op)) = parse_arith_inc(cl) {
            let v = env.get(nm).and_then(|o| o.as_deref()).and_then(parse_signed_arith_int);
            let next = v.map(|x| x.wrapping_add(if op == "++" { 1 } else { -1 }).to_string());
            env.insert(nm.to_string(), next);
        } else if let Some((nm, op, rhs)) = parse_arith_assign(cl) {
            let rv = eval_arith_i64(rhs, Some(env));
            let res = if op == "=" {
                rv
            } else {
                let lv = env.get(nm).and_then(|o| o.as_deref()).and_then(parse_signed_arith_int);
                lv.zip(rv).and_then(|(l, r)| apply_arith_op(&op[..op.len() - 1], l, r))
            };
            env.insert(nm.to_string(), res.map(|x| x.to_string()));
        } else {
            let b = cl.as_bytes();
            let has_eq = (0..b.len()).any(|i| {
                b[i] == b'='
                    && (i == 0 || !matches!(b[i - 1], b'=' | b'!' | b'<' | b'>'))
                    && (i + 1 >= b.len() || b[i + 1] != b'=')
            });
            if cl.contains("++") || cl.contains("--") || has_eq {
                for nm in find_idents(cl) { env.insert(nm, None); }
            }
        }
    }
}

pub(crate) fn resolve_trap_word(word: &Word, env: &HashMap<String, Option<String>>) -> Option<String> {
    if let Some(direct) = resolve_static_word(word, env) {
        return Some(direct);
    }
    if !word.subs.is_empty() || word.raw.len() < 2 || !word.raw.starts_with('"') || !word.raw.ends_with('"') {
        return None;
    }
    let inner = &word.raw[1..word.raw.len() - 1];
    let b = inner.as_bytes();
    let (mut i, n, mut out) = (0, b.len(), String::new());
    while i < n {
        if b[i] == b'\\' && i + 1 < n {
            let ch = b[i + 1];
            if matches!(ch, b'"' | b'\\' | b'$' | b'`') {
                out.push(ch as char);
            } else {
                let nxt = crate::shell::lex_tables::next_pos(inner, i + 1);
                out.push('\\');
                out.push_str(&inner[i + 1..nxt]);
                i = nxt;
                continue;
            }
            i += 2;
        } else if b[i] == b'`' {
            return None;
        } else if b[i] == b'$' {
            if inner[i..].starts_with("$((") {
                let rel = inner[i + 3..].find("))")?;
                let ar = &inner[i + 3..i + 3 + rel];
                if ar.contains(')') { return None; }
                let ev = eval_arith_i64(ar, Some(env))?;
                out.push_str(&ev.to_string());
                i = i + 3 + rel + 2;
            } else if inner[i..].starts_with("${") {
                let rel = inner[i + 2..].find('}')?;
                let br = &inner[i + 2..i + 2 + rel];
                let val = if is_ident(br) {
                    env.get(br).and_then(Clone::clone)?
                } else {
                    let full = &inner[i..i + 2 + rel + 1];
                    let (pvn, op, df) = parse_param_default(full)?;
                    match env.get(pvn) {
                        None => df.to_string(),
                        Some(None) => return None,
                        Some(Some(cur)) => if cur.is_empty() && op.starts_with(':') { df.to_string() } else { cur.clone() },
                    }
                };
                out.push_str(&val);
                i = i + 2 + rel + 1;
            } else if i + 1 < n && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_') {
                let mut j = i + 2;
                while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'_') { j += 1; }
                let vn = &inner[i + 1..j];
                let val = env.get(vn).and_then(Clone::clone)?;
                out.push_str(&val);
                i = j;
            } else {
                return None;
            }
        } else {
            let nxt = crate::shell::lex_tables::next_pos(inner, i);
            out.push_str(&inner[i..nxt]);
            i = nxt;
        }
    }
    Some(out)
}

pub(crate) fn join_envs(envs: &[HashMap<String, Option<String>>]) -> HashMap<String, Option<String>> {
    if envs.is_empty() { return HashMap::new(); }
    let mut keys: HashSet<&String> = HashSet::new();
    for e in envs { keys.extend(e.keys()); }
    let mut out = HashMap::with_capacity(keys.len());
    for k in keys {
        let first = envs[0].get(k).and_then(Clone::clone);
        let agreed = first.filter(|f| envs[1..].iter().all(|e| e.get(k).and_then(Option::as_ref) == Some(f)));
        out.insert(k.clone(), agreed);
    }
    out
}
