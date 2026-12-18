#![forbid(unsafe_code)]
//! PowerShell literal evaluation, number parsing, ErrorAction, and Set-Variable helpers.

use crate::pwsh::lex::{TokKind, Token, is_dash, is_ws};
use crate::pwsh::lex_match::py_lower;
use crate::pwsh::util::{flat_token_refs, split_if_branches, split_tokens, strip_leading_cast};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lit {
    Num(i32, Option<i32>),
    Str(String),
    Enum(String),
    Bool(bool),
    Null,
    Unk,
}

pub fn var_scope_qual(vname: &str) -> (&'static str, String, &'static str) {
    let lower = py_lower(vname);
    let (mut scope, mut qual, mut rest) = ("local", "", lower.as_str());
    while let Some((pfx, tail)) = rest.split_once(':') {
        if pfx == "variable" {
            rest = tail.trim_start_matches(['\\', '/']);
        } else if matches!(pfx, "global" | "script" | "local" | "private") {
            scope = match pfx {
                "global" => "global",
                "script" => "script",
                _ => "local",
            };
            qual = match pfx {
                "global" => "global",
                "script" => "script",
                "local" => "local",
                _ => "private",
            };
            rest = tail;
        } else {
            break;
        }
    }
    (scope, rest.to_owned(), qual)
}

pub fn var_scope(vname: &str) -> (&'static str, String) {
    let (sc, base, _) = var_scope_qual(vname);
    (sc, base)
}

fn consume_num_suffix(b: &[u8], mut i: usize, allow_d: bool) -> Option<u32> {
    let n = b.len();
    if i < n && matches!(b[i], b'u' | b'U') {
        i += 1;
        if i < n && matches!(b[i], b'l' | b's' | b'y' | b'n' | b'L' | b'S' | b'Y' | b'N') {
            i += 1;
        }
    } else if i < n
        && (matches!(b[i], b'l' | b's' | b'y' | b'n' | b'L' | b'S' | b'Y' | b'N')
            || (allow_d && matches!(b[i], b'd' | b'D')))
    {
        i += 1;
    }
    let mut mp = 0u32;
    if i + 2 == n && matches!(b[i + 1], b'b' | b'B') {
        mp = match b[i].to_ascii_lowercase() {
            b'k' => 1,
            b'm' => 2,
            b'g' => 3,
            b't' => 4,
            b'p' => 5,
            _ => 0,
        };
        if mp > 0 {
            i += 2;
        }
    }
    (i == n).then_some(mp)
}

pub fn parse_pwsh_num_parts(raw: &str) -> Option<(i32, Option<i32>)> {
    let s = raw.trim_matches(is_ws);
    let first = s.chars().next()?;
    let neg = is_dash(first);
    let s = if neg || first == '+' { &s[first.len_utf8()..] } else { s };
    if s.is_empty() {
        return None;
    }
    let b = s.as_bytes();
    let n = b.len();
    if b.len() >= 2 && b[0] == b'0' && matches!(b[1], b'x' | b'X' | b'b' | b'B') {
        let is_hex = matches!(b[1], b'x' | b'X');
        let mut i = 2;
        while i < n
            && if is_hex { b[i].is_ascii_hexdigit() } else { matches!(b[i], b'0' | b'1') }
        {
            i += 1;
        }
        if i == 2 {
            return None;
        }
        let mp = consume_num_suffix(b, i, !is_hex)?;
        let trimmed = s[2..i].trim_start_matches('0');
        if trimmed.is_empty() {
            return Some((0, Some(0)));
        }
        let ea = if neg || mp > 0 || trimmed.len() > if is_hex { 1 } else { 3 } {
            999
        } else {
            let v = i32::from_str_radix(trimmed, if is_hex { 16 } else { 2 }).ok()?;
            if (1..=5).contains(&v) { v } else { 999 }
        };
        if trimmed.len() > if is_hex { 9 } else { 33 } {
            return Some((ea, None));
        }
        let mag = i128::from_str_radix(trimmed, if is_hex { 16 } else { 2 }).ok()?;
        let ex = mag.checked_mul(1024i128.pow(mp))?;
        let signed = if neg { -ex } else { ex };
        let ex32 = i32::try_from(signed).ok();
        return Some((ea, ex32));
    }
    let mut i = 0;
    while i < n && b[i].is_ascii_digit() {
        i += 1;
    }
    let int_part = &s[..i];
    let mut frac_part = "";
    if i < n && b[i] == b'.' {
        i += 1;
        let f0 = i;
        while i < n && b[i].is_ascii_digit() {
            i += 1;
        }
        frac_part = &s[f0..i];
    }
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    let mut exp_val: i64 = 0;
    if i < n && matches!(b[i], b'e' | b'E') {
        i += 1;
        let exp_neg = i < n && b[i] == b'-';
        if i < n && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        let e0 = i;
        while i < n && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == e0 {
            return None;
        }
        let ed = s[e0..i].trim_start_matches('0');
        let mag: i64 = if ed.is_empty() {
            0
        } else if ed.len() > 6 {
            1_000_000
        } else {
            ed.parse().ok()?
        };
        exp_val = if exp_neg { -mag } else { mag };
    }
    let mp = consume_num_suffix(b, i, true)?;
    let combined = format!("{int_part}{frac_part}");
    let raw_m = combined.trim_start_matches('0');
    if raw_m.is_empty() {
        return Some((0, Some(0)));
    }
    let sig = raw_m.trim_end_matches('0');
    let eff_ea_exp = exp_val - frac_part.len() as i64 + (raw_m.len() - sig.len()) as i64;
    let ea = if neg || mp > 0 {
        999
    } else if sig.len() == 1 && eff_ea_exp == 0 {
        let v: i32 = sig.parse().ok()?;
        if (1..=5).contains(&v) { v } else { 999 }
    } else {
        999
    };
    let exp = exp_val - frac_part.len() as i64;
    let mag_ord = raw_m.len() as i64 + exp;
    if mag_ord > 11 {
        return Some((ea, None));
    }
    if mag_ord < -17 {
        return Some((ea, Some(0)));
    }
    let cut = raw_m.len().min(18);
    let head = &raw_m[..cut];
    let extra = raw_m[cut..].bytes().any(|c| c != b'0');
    let eff_exp = exp + (raw_m.len() - cut) as i64;
    let num: u128 = head.parse::<u128>().ok()?.checked_mul(1024u128.pow(mp))?;
    let q: u128 = if eff_exp >= 0 {
        if eff_exp > 12 {
            return Some((ea, None));
        }
        num.checked_mul(10u128.pow(eff_exp as u32))?
    } else if -eff_exp > 38 {
        0
    } else {
        let denom = 10u128.pow((-eff_exp) as u32);
        let mut q0 = num / denom;
        let rem = num % denom;
        let twice = rem.saturating_mul(2);
        if twice > denom || (twice == denom && (extra || (q0 & 1) == 1)) {
            q0 += 1;
        }
        q0
    };
    let signed: i128 = if q > i128::MAX as u128 {
        return Some((ea, None));
    } else if neg {
        -(q as i128)
    } else {
        q as i128
    };
    Some((ea, i32::try_from(signed).ok()))
}

pub fn parse_pwsh_number(raw: &str) -> Option<i32> {
    parse_pwsh_num_parts(raw).map(|(ea, _)| ea)
}

pub fn eval_literal(toks: &[&Token], depth: usize) -> Lit {
    if depth > 64 {
        return Lit::Unk;
    }
    let non_nl: Vec<&Token> = toks.iter().copied().filter(|t| t.k != TokKind::Nl).collect();
    let (ts, is_void) = strip_leading_cast(&non_nl);
    if is_void {
        return Lit::Null;
    }
    if ts.len() == 1
        && ts[0].k == TokKind::Grp
        && matches!(ts[0].op.as_str(), "(" | "$(" | "@(")
    {
        let kids: Vec<&Token> =
            ts[0].kids.as_deref().unwrap_or(&[]).iter().filter(|t| t.k != TokKind::Nl).collect();
        if kids.iter().any(|t| t.k == TokKind::Op && t.v == ";") {
            return Lit::Unk;
        }
        return eval_literal(&kids, depth + 1);
    }
    if ts.is_empty() {
        return Lit::Unk;
    }
    if ts.len() >= 6 && ts[0].k == TokKind::Op && ts[0].v == "[" {
        let (mut j, mut db) = (1, 1i32);
        while j < ts.len() && db > 0 {
            if ts[j].k == TokKind::Op && ts[j].v == "[" {
                db += 1;
            } else if ts[j].k == TokKind::Op && ts[j].v == "]" {
                db -= 1;
            }
            j += 1;
        }
        if db == 0
            && j + 3 == ts.len()
            && ts[j].v == ":"
            && ts[j + 1].v == ":"
            && matches!(ts[j + 2].k, TokKind::Id | TokKind::Word)
            && !ts[j + 2].dyn_val
        {
            return Lit::Enum(ts[j + 2].v.clone());
        }
    }
    if ts.len() == 1 {
        let t = ts[0];
        if t.k == TokKind::Var && t.op.is_empty() {
            let b = var_scope(&t.v).1;
            return match b.as_str() {
                "true" => Lit::Bool(true),
                "false" => Lit::Bool(false),
                "null" => Lit::Null,
                _ => Lit::Unk,
            };
        }
        if t.k == TokKind::Str && !t.dyn_val {
            return Lit::Str(t.v.clone());
        }
        if matches!(t.k, TokKind::Id | TokKind::Word) && !t.dyn_val {
            if let Some((ea, ex)) = parse_pwsh_num_parts(&t.v) {
                return Lit::Num(ea, ex);
            }
            if t.k == TokKind::Word {
                return Lit::Str(t.v.clone());
            }
        }
        return Lit::Unk;
    }
    let first_dash = ts[0].k == TokKind::Op
        && ts[0].v.chars().count() == 1
        && ts[0].v.chars().next().is_some_and(is_dash);
    let first_sign = (ts[0].k == TokKind::Op && ts[0].v == "+") || first_dash;
    if first_sign
        && ts.len() == 2
        && ts[1].k == TokKind::Grp
        && matches!(ts[1].op.as_str(), "(" | "$(" | "@(")
    {
        return match eval_literal(&[ts[1]], depth + 1) {
            Lit::Num(ea, ex) => {
                if !first_dash {
                    Lit::Num(ea, ex)
                } else {
                    Lit::Num(if ea == 0 { 0 } else { 999 }, ex.and_then(i32::checked_neg))
                }
            }
            _ => Lit::Unk,
        };
    }
    let start = usize::from(first_sign);
    if start < ts.len()
        && ts[start..].iter().all(|t| {
            !t.dyn_val
                && (matches!(t.k, TokKind::Id | TokKind::Word)
                    || (t.k == TokKind::Op && matches!(t.v.as_str(), "." | "+" | "-")))
        })
        && ts[start..].windows(2).all(|w| w[0].e == w[1].s)
    {
        let mut joined = if start == 1 {
            if first_dash { "-".to_owned() } else { "+".to_owned() }
        } else {
            String::new()
        };
        for t in &ts[start..] {
            joined.push_str(&t.v);
        }
        if let Some((ea, ex)) = parse_pwsh_num_parts(&joined) {
            return Lit::Num(ea, ex);
        }
    }
    let (parts, seps) = split_tokens(&ts, &["+"]);
    if !seps.is_empty() && parts.iter().all(|p| !p.is_empty()) {
        let mut acc = String::new();
        let mut all_str = true;
        for p in &parts {
            match eval_literal(p, depth + 1) {
                Lit::Str(sv) => acc.push_str(&sv),
                _ => {
                    all_str = false;
                    break;
                }
            }
        }
        if all_str {
            return Lit::Str(acc);
        }
    }
    Lit::Unk
}

pub fn exit_is_zero(toks: &[&Token]) -> bool {
    let ts: Vec<&Token> = toks.iter().copied().filter(|t| t.k != TokKind::Nl).collect();
    if ts.is_empty() {
        return true;
    }
    match eval_literal(&ts, 0) {
        Lit::Null | Lit::Bool(false) => true,
        Lit::Num(_, ex) => ex.is_none_or(|v| (v & 0xFF) == 0),
        Lit::Str(s) => {
            if s.trim_matches(is_ws).is_empty() {
                return true;
            }
            match parse_pwsh_num_parts(&s) {
                None => true,
                Some((_, ex)) => ex.is_none_or(|v| (v & 0xFF) == 0),
            }
        }
        _ => false,
    }
}

pub fn nat_pref_is_true(toks: &[&Token]) -> bool {
    match eval_literal(toks, 0) {
        Lit::Bool(true) => true,
        Lit::Num(ea, _) => ea != 0,
        _ => false,
    }
}

pub fn ea_silent_name(text: &str) -> bool {
    let v = py_lower(text.trim_matches(is_ws));
    !v.is_empty()
        && ("silentlycontinue".starts_with(&v) || "ignore".starts_with(&v))
        && !"stop".starts_with(&v)
        && !"inquire".starts_with(&v)
}

pub fn ea_str_class(text: &str) -> &'static str {
    let v = text.trim_matches(is_ws).rsplit("::").next().unwrap_or("");
    if let Some(n) = parse_pwsh_number(v) {
        return match n {
            0 | 4 => "silent",
            1 => "stop",
            2 | 3 | 5 => "default",
            _ => "unknown",
        };
    }
    let vl = py_lower(v);
    if ea_silent_name(&vl) {
        "silent"
    } else if vl == "stop" {
        "stop"
    } else if matches!(vl.as_str(), "continue" | "inquire" | "break") {
        "default"
    } else {
        "unknown"
    }
}

pub fn ea_value(toks: &[&Token]) -> &'static str {
    match eval_literal(toks, 0) {
        Lit::Num(0 | 4, _) => "silent",
        Lit::Num(1, _) => "stop",
        Lit::Num(2 | 3 | 5, _) => "default",
        Lit::Str(s) | Lit::Enum(s) => ea_str_class(&s),
        Lit::Unk => {
            for tok in flat_token_refs(toks) {
                if !tok.dyn_val
                    && ((matches!(tok.k, TokKind::Str | TokKind::Word)
                        && ea_str_class(&tok.v) == "silent")
                        || (tok.k == TokKind::Id
                            && (matches!(parse_pwsh_number(&tok.v), Some(0 | 4))
                                || ea_silent_name(&tok.v))))
                {
                    return "silent";
                }
            }
            "unknown"
        }
        _ => "unknown",
    }
}

pub fn consume_comma_list(args: &[&Token], mut k: usize) -> usize {
    let n = args.len();
    while k < n && args[k].k == TokKind::Op && args[k].v == "," {
        k += 1;
    }
    if k < n && args[k].k != TokKind::Par {
        k += 1;
        while k < n && args[k].k == TokKind::Op && args[k].v == "," {
            while k < n && args[k].k == TokKind::Op && args[k].v == "," {
                k += 1;
            }
            if k < n && args[k].k != TokKind::Par {
                k += 1;
            } else {
                break;
            }
        }
    }
    k
}

pub fn parse_set_var<'a>(
    cmd: &str,
    args: &[&'a Token],
) -> Option<(String, String, Vec<&'a Token>)> {
    let (mut name_tok, mut val_tok, mut scope_tok, mut pos) = (None, None, None, Vec::new());
    let is_item = matches!(cmd, "set-item" | "si" | "new-item" | "ni");
    let is_clear = matches!(cmd, "clear-variable" | "clv");
    let (mut k, n) = (0, args.len());
    while k < n {
        let a = args[k];
        if a.k == TokKind::Redir {
            k += 1;
            continue;
        }
        if a.k == TokKind::Par {
            let p = a.v.as_str();
            if (is_item
                && (p == "lp"
                    || (!p.is_empty()
                        && ("path".starts_with(p) || "literalpath".starts_with(p)))))
                || (!is_item && !p.is_empty() && "name".starts_with(p))
            {
                name_tok = args.get(k + 1).copied();
                k += 2;
            } else if !is_clear && p.len() >= 2 && "value".starts_with(p) {
                val_tok = args.get(k + 1).copied();
                k += 2;
            } else if !is_item && !p.is_empty() && "scope".starts_with(p) {
                scope_tok = args.get(k + 1).copied();
                k += 2;
            } else {
                let is_sw = matches!(
                    p,
                    "passthru"
                        | "force"
                        | "confirm"
                        | "whatif"
                        | "verbose"
                        | "debug"
                        | "vb"
                        | "db"
                        | "wi"
                        | "cf"
                        | "readonly"
                        | "constant"
                        | "allscope"
                ) && a.op != ":";
                k = if is_sw { k + 1 } else { consume_comma_list(args, k + 1) };
            }
            continue;
        }
        pos.push(a);
        k += 1;
    }
    let mut pi = 0;
    if name_tok.is_none() && pi < pos.len() {
        name_tok = Some(pos[pi]);
        pi += 1;
    }
    if !is_clear && val_tok.is_none() && pi < pos.len() {
        val_tok = Some(pos[pi]);
    }
    let Lit::Str(nv) = eval_literal(&[name_tok?], 0) else { return None };
    let mut raw_name = py_lower(nv.trim_matches(is_ws));
    if is_item {
        let rest = raw_name.strip_prefix("variable:")?;
        raw_name = rest.trim_start_matches(['\\', '/']).to_owned();
    }
    let (sc_init, base_owned) = var_scope(&raw_name);
    let mut scope = sc_init.to_owned();
    if let Some(st) = scope_tok {
        match eval_literal(&[st], 0) {
            Lit::Str(sv) => {
                let sl = py_lower(sv.trim_matches(is_ws));
                if matches!(sl.as_str(), "global" | "script" | "local" | "private") {
                    scope = if sl == "private" { "local".to_owned() } else { sl };
                }
            }
            Lit::Num(num, _) => {
                scope = if num == 0 { "local".to_owned() } else { format!("up:{num}") }
            }
            _ => {}
        }
    }
    let vals = if is_clear { Vec::new() } else { val_tok.into_iter().collect() };
    Some((base_owned, scope, vals))
}

pub fn cond_truth(cond_tok: Option<&Token>) -> &'static str {
    let Some(c) = cond_tok else { return "unknown" };
    if c.k != TokKind::Grp || c.op != "(" {
        return "unknown";
    }
    let kids: Vec<&Token> = c.kids.as_deref().unwrap_or(&[]).iter().collect();
    match eval_literal(&kids, 0) {
        Lit::Bool(true) => "true",
        Lit::Num(n, _) if n != 0 => "true",
        Lit::Bool(false) | Lit::Num(0, _) | Lit::Null => "false",
        _ => "unknown",
    }
}

pub fn live_if_branches<'a>(z: &[&'a Token]) -> Vec<(Option<&'a Token>, &'a Token)> {
    let mut out = Vec::new();
    for (cond, body) in split_if_branches(z) {
        let truth = if cond.is_none() { "unknown" } else { cond_truth(cond) };
        if truth == "false" {
            continue;
        }
        out.push((cond, body));
        if truth == "true" {
            break;
        }
    }
    out
}

pub fn extract_assign_chain<'a>(
    toks: &[&'a Token],
) -> (Vec<(&'static str, String)>, Vec<&'a Token>) {
    let mut targets = Vec::new();
    let mut cur = toks.to_vec();
    loop {
        let (c, _) = strip_leading_cast(&cur);
        if c.len() >= 3 && c[0].k == TokKind::Var && c[1].k == TokKind::Op && c[1].v == "=" {
            targets.push(var_scope(&c[0].v));
            cur = c[2..].to_vec();
        } else {
            return (targets, cur);
        }
    }
}
