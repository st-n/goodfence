#![forbid(unsafe_code)]

//! TypeScript type-position, case-label, ternary, and generic angle-list analysis (`_cfamily_expr.py`).

use crate::cfamily::lex::{JsRole, Tok, TokKind};
use crate::cfamily::lex_literals::{py_is_alnum, py_is_space};
use rustc_hash::FxHashMap;

pub(crate) struct JsGroups<'a> {
    pub(crate) ends: &'a [isize],
    pub(crate) angles: &'a FxHashMap<usize, usize>,
    pub(crate) opens: &'a FxHashMap<usize, usize>,
    pub(crate) angle_opens: &'a FxHashMap<usize, usize>,
}

pub(crate) fn is_js_type_word(s: &str) -> bool {
    matches!(s, "typeof" | "keyof" | "readonly" | "unique" | "infer")
}

fn is_js_not_operand(s: &str) -> bool {
    is_js_type_word(s)
        || matches!(
            s,
            "as" | "satisfies" | "extends" | "implements" | "in" | "instanceof" | "is" | "return"
                | "case" | "default" | "new" | "await" | "yield" | "delete" | "throw" | "else"
                | "do" | "type" | "interface" | "class" | "let" | "const" | "var" | "export"
        )
}

fn is_js_expr_prefix(s: &str) -> bool {
    matches!(
        s,
        "as" | "await" | "delete" | "extends" | "in" | "instanceof" | "new" | "satisfies" | "typeof" | "void" | "yield"
    )
}

pub(crate) fn is_js_as_type_stop(s: &str) -> bool {
    matches!(
        s,
        "," | "=" | ";" | "&&" | "||" | "??" | "?" | ":" | "+" | "-" | "*" | "/" | "%" | "**"
            | "==" | "!=" | "===" | "!==" | "<" | "<=" | ">" | ">=" | "in" | "instanceof"
    )
}

fn is_js_after_expr_close(s: &str) -> bool {
    matches!(
        s,
        "&&" | "||" | "??" | "?" | ":" | "," | ")" | "]" | "." | "?." | "*" | "%" | "**" | "=="
            | "!=" | "===" | "!==" | "instanceof" | "=>" | "extends"
    )
}

fn is_js_stmt_prefix(s: &str) -> bool {
    matches!(s, "return" | "throw" | "else" | "do" | "case" | "default" | "of" | "export")
}

fn is_js_expr_start(s: &str) -> bool {
    matches!(s, "[" | "{" | "!" | "~" | "+" | "-" | "++" | "--" | "<" | ">" | "/" | "/=" | "..." | "#" | "@")
}

fn is_js_modifier(s: &str) -> bool {
    matches!(
        s,
        "readonly" | "declare" | "public" | "private" | "protected" | "static" | "abstract" | "override" | "accessor"
    )
}

fn is_js_annotation_lead(s: &str) -> bool {
    is_js_modifier(s) || matches!(s, "let" | "const" | "var" | "(" | "," | "{" | ";")
}

fn is_js_type_list_stop(s: &str) -> bool {
    matches!(
        s,
        "+" | "-" | "*" | "/" | "%" | "**" | "??" | "!" | "~" | "++" | "--" | "<=" | ">=" | "<<"
            | "^" | "?." | "..." | "@" | "#" | "in" | "instanceof" | "as" | "satisfies" | "class"
            | "function" | "await" | "yield" | "delete" | "new" | "+=" | "-=" | "*=" | "/=" | "%="
            | "**=" | "|=" | "&=" | "^=" | "<<=" | ">>=" | ">>>=" | "&&=" | "||=" | "??="
    )
}

fn is_js_type_inner_stop(s: &str) -> bool {
    if matches!(s, "+" | "-" | "..." | "in" | "as") {
        return false;
    }
    is_js_type_list_stop(s) || matches!(s, "&&" | "||" | "==" | "!=" | "===" | "!==")
}

fn is_js_type_prefix_word(s: &str) -> bool {
    is_js_type_word(s) || matches!(s, "extends" | "is" | "asserts" | "in" | "as" | "import")
}

fn is_js_void_type_next(s: &str) -> bool {
    matches!(s, "," | ">" | ">>" | ">>>" | "|" | "&" | ")" | "]" | "}" | "=" | "?" | ":" | ";" | "=>" | "extends")
}

fn is_js_stmt_word(s: &str) -> bool {
    matches!(
        s,
        "return" | "if" | "for" | "while" | "do" | "switch" | "throw" | "try" | "const" | "let"
            | "var" | "break" | "continue" | "debugger"
    )
}

#[inline]
fn is_member_prev(toks: &[Tok], idx: usize, src: &str) -> bool {
    idx > 0 && matches!(toks[idx - 1].raw(src), "." | "?." | "#")
}

pub(crate) fn js_value_end(toks: &[Tok], scope: usize, idx: usize, src: &str) -> bool {
    if idx < scope || idx >= toks.len() {
        return false;
    }
    let tok = toks[idx];
    let raw = tok.raw(src);
    if matches!(raw, ")" | "]" | "}")
        || matches!(tok.kind, TokKind::Str | TokKind::Num | TokKind::Regex)
        || matches!(tok.js_role, JsRole::TypeClose | JsRole::JsxClose | JsRole::NonNull)
    {
        return true;
    }
    if tok.kind == TokKind::Ident {
        return !is_js_expr_prefix(raw) || (idx > scope && matches!(toks[idx - 1].raw(src), "." | "?." | "#"));
    }
    false
}

pub(crate) fn js_field_ended(toks: &[Tok], scope: usize, first: usize, src: &str) -> bool {
    if first == 0 || first > toks.len() {
        return false;
    }
    let before = toks[first - 1];
    if before.line == toks[first].line || toks[first].raw(src) == "*" {
        return false;
    }
    if js_value_end(toks, scope, first - 1, src) {
        return true;
    }
    let braw = before.raw(src);
    if braw == "!" {
        let mut k = first as isize - 1;
        while k >= scope as isize && toks[k as usize].raw(src) == "!" && toks[k as usize].line == before.line {
            k -= 1;
        }
        return k >= scope as isize
            && toks[k as usize].line == before.line
            && js_value_end(toks, scope, k as usize, src);
    }
    if matches!(braw, "++" | "--") {
        if first >= 2 && first - 2 >= scope {
            let prev = toks[first - 2];
            return prev.line == before.line
                && (matches!(prev.raw(src), ")" | "]")
                    || (prev.kind == TokKind::Ident && js_value_end(toks, scope, first - 2, src)));
        }
        return false;
    }
    false
}

pub(crate) fn js_annotation_operator(toks: &[Tok], k: usize, src: &str) -> bool {
    let rk = toks[k].raw(src);
    if rk == "extends" {
        return k > 0 && !matches!(toks[k - 1].raw(src), "." | "typeof" | "infer");
    }
    if k >= 3
        && rk == "is"
        && toks[k - 1].raw(src) == "is"
        && toks[k - 2].raw(src) == "asserts"
        && toks[k - 3].raw(src) == "asserts"
        && toks[k - 3].line == toks[k - 2].line
        && toks[k - 2].line == toks[k - 1].line
    {
        return false;
    }
    rk == "is"
        && k >= 2
        && matches!(toks[k - 2].raw(src), ":" | "=>" | "asserts")
        && toks[k - 1].kind == TokKind::Ident
        && toks[k].line == toks[k - 1].line
        && k + 1 < toks.len()
        && !matches!(toks[k + 1].raw(src), "=>" | ")" | "," | ";" | "?" | ":" | "}" | "]")
        && (!is_js_type_word(toks[k - 1].raw(src))
            || (toks[k - 2].raw(src) == "asserts" && toks[k - 1].raw(src) != "typeof"))
        && (toks[k - 1].raw(src) != "asserts" || toks[k - 2].raw(src) == "asserts")
        && (toks[k - 2].raw(src) != "asserts" || toks[k - 1].line == toks[k - 2].line)
}

fn js_assertion_head(toks: &[Tok], k: usize, src: &str) -> bool {
    k >= 4
        && toks[k - 4].raw(src) == ")"
        && toks[k - 4].js_role != JsRole::ControlClose
        && matches!(toks[k - 3].raw(src), ":" | "=>")
        && toks[k - 2].raw(src) == "asserts"
        && toks[k].raw(src) == "is"
        && js_annotation_operator(toks, k, src)
}

pub(crate) fn js_assertion_body(toks: &[Tok], opening: usize, close: isize, src: &str) -> bool {
    if close <= opening as isize {
        return false;
    }
    let cu = close as usize;
    if cu + 1 >= toks.len() || toks[opening].raw(src) != "{" || opening < 4 {
        return false;
    }
    let after = toks[cu + 1].raw(src);
    !matches!(after, "=>" | "extends" | ";")
        && (is_js_after_expr_close(after) || is_js_as_type_stop(after))
        && js_assertion_head(toks, opening - 1, src)
        && toks[opening - 4].raw(src) == ":"
}

fn js_function_type_start(
    toks: &[Tok],
    opens: &FxHashMap<usize, usize>,
    angle_opens: &FxHashMap<usize, usize>,
    close: usize,
    src: &str,
) -> usize {
    let mut start = opens[&close];
    if start > 0
        && let Some(&ao) = angle_opens.get(&(start - 1))
    {
        start = ao;
    }
    if start > 0 && toks[start - 1].raw(src) == "new" {
        start -= 1;
        if start > 0 && toks[start - 1].raw(src) == "abstract" {
            start -= 1;
        }
    }
    start
}

fn js_type_operand(
    toks: &[Tok],
    opens: &FxHashMap<usize, usize>,
    angle_opens: &FxHashMap<usize, usize>,
    mut k: isize,
    annotation: bool,
    src: &str,
) -> isize {
    while k >= 0 {
        let ku = k as usize;
        if opens.contains_key(&ku) && matches!(toks[ku].raw(src), ")" | "]" | "}") {
            k = opens[&ku] as isize - 1;
        } else if let Some(&ao) = angle_opens.get(&ku) {
            k = ao as isize - 1;
        } else if matches!(toks[ku].kind, TokKind::Ident | TokKind::Str | TokKind::Num) {
            let stop = if annotation { js_annotation_operator(toks, ku, src) } else { is_js_not_operand(toks[ku].raw(src)) };
            if stop {
                break;
            }
            k -= 1;
            if !(k >= 1 && toks[k as usize].raw(src) == ".") {
                break;
            }
            k -= 1;
        } else {
            break;
        }
    }
    while k >= 0 && is_js_type_word(toks[k as usize].raw(src)) {
        k -= 1;
    }
    k
}

fn js_return_type_operand(
    toks: &[Tok],
    opens: &FxHashMap<usize, usize>,
    angle_opens: &FxHashMap<usize, usize>,
    end: usize,
    src: &str,
) -> isize {
    let mut k = end as isize - isize::from(toks[end].raw(src) == "...");
    k = js_type_operand(toks, opens, angle_opens, k, true, src);
    if k == end as isize {
        return -1;
    }
    if k >= 0 && toks[k as usize].raw(src) == "-" && (k as usize) + 1 < toks.len() && toks[k as usize + 1].kind == TokKind::Num {
        k -= 1;
    }
    while k >= 1 {
        let ku = k as usize;
        let raw = toks[ku].raw(src);
        if matches!(raw, "|" | "&")
            && (matches!(toks[ku - 1].raw(src), ":" | "?" | "=>") || js_annotation_operator(toks, ku - 1, src))
        {
            k -= 1;
        } else if raw == "=>" && toks[ku - 1].raw(src) == ")" && opens.contains_key(&(ku - 1)) {
            k = js_function_type_start(toks, opens, angle_opens, ku - 1, src) as isize - 1;
        } else if raw == "extends" && ku >= 2 && toks[ku - 2].raw(src) == "infer" {
            k -= 3;
        } else if raw == "is" && toks[ku - 1].kind == TokKind::Ident {
            k -= 2;
        } else if raw == "..."
            || (raw == "asserts"
                && matches!(toks[ku - 1].raw(src), ":" | "=>")
                && ku + 1 < toks.len()
                && toks[ku].line == toks[ku + 1].line)
        {
            k -= 1;
        } else {
            break;
        }
    }
    k
}

fn js_return_type_close(
    toks: &[Tok],
    opens: &FxHashMap<usize, usize>,
    angle_opens: &FxHashMap<usize, usize>,
    mut k: isize,
    src: &str,
) -> Option<usize> {
    let mut candidate: Option<usize> = None;
    let mut pending: Vec<&'static str> = Vec::new();
    while k >= 0 {
        k = js_return_type_operand(toks, opens, angle_opens, k as usize, src);
        if k < 1 {
            break;
        }
        let ku = k as usize;
        let raw = toks[ku].raw(src);
        if raw == ":" {
            if pending.is_empty()
                && opens.contains_key(&(ku - 1))
                && toks[ku - 1].raw(src) == ")"
                && toks[ku - 1].js_role != JsRole::ControlClose
            {
                candidate = Some(ku - 1);
            }
            pending.push("?");
        } else if raw == "?" && pending.last().copied() == Some("?") {
            *pending.last_mut().unwrap() = "extends";
        } else if raw == "extends" && pending.last().copied() == Some("extends") {
            pending.pop();
        } else if !matches!(raw, "|" | "&") {
            break;
        }
        k -= 1;
    }
    candidate
}

pub(crate) fn js_function_header(
    toks: &[Tok],
    angle_opens: &FxHashMap<usize, usize>,
    opening: usize,
    in_class: bool,
    src: &str,
) -> bool {
    let mut j = opening as isize - 1;
    if j >= 0
        && let Some(&ao) = angle_opens.get(&(j as usize))
    {
        j = ao as isize - 1;
    }
    if in_class && j >= 0 && toks[j as usize].kind == TokKind::Ident && toks[j as usize].raw(src) != "async" {
        return true;
    }
    if j > 0 && toks[j as usize].kind == TokKind::Ident && toks[j as usize].raw(src) != "function" {
        j -= 1;
    }
    if j > 0 && toks[j as usize].raw(src) == "*" {
        j -= 1;
    }
    j >= 0 && toks[j as usize].raw(src) == "function" && !is_member_prev(toks, j as usize, src)
}

pub(crate) fn js_expr_body_close(
    toks: &[Tok],
    opens: &FxHashMap<usize, usize>,
    angle_opens: &FxHashMap<usize, usize>,
    k: usize,
    src: &str,
) -> Option<isize> {
    let arrow = toks[k].raw(src) == "=>";
    let before = if arrow {
        k as isize - 1
    } else {
        opens.get(&k).copied().unwrap_or(0) as isize - 1
    };
    if before < 0 {
        return None;
    }
    let bu = before as usize;
    if !arrow && toks[bu].raw(src) == "=>" {
        return Some(before);
    }
    if !arrow && js_assertion_body(toks, bu + 1, k as isize, src) && bu >= 4 && opens.contains_key(&(bu - 4)) {
        return Some(before - 4);
    }
    if let Some(close) = js_return_type_close(toks, opens, angle_opens, before, src) {
        return Some(close as isize);
    }
    if arrow || toks[k].js_role == JsRole::ExprClose { Some(before) } else { None }
}

pub(crate) fn js_in_case_label(
    toks: &[Tok],
    idx: usize,
    close_to_open: &FxHashMap<usize, usize>,
    angle_opens: &FxHashMap<usize, usize>,
    src: &str,
) -> bool {
    let opening = close_to_open.get(&idx).copied().unwrap_or(idx);
    if toks[opening].raw(src) == "(" && js_function_header(toks, angle_opens, opening, false, src) {
        return false;
    }
    let mut k = opening as isize - 1;
    let mut colons = 0usize;
    while k >= 0 {
        let ku = k as usize;
        let raw = toks[ku].raw(src);
        if matches!(raw, ";" | "{") {
            break;
        }
        if matches!(raw, "}" | "=>") {
            if let Some(close) = js_expr_body_close(toks, close_to_open, angle_opens, ku, src) {
                k = close;
                continue;
            }
            if raw == "}" && !(ku + 1 < toks.len() && is_js_after_expr_close(toks[ku + 1].raw(src))) {
                return false;
            }
        }
        if raw == "case" && !is_member_prev(toks, ku, src) {
            return colons == 0;
        }
        if raw == ":" {
            colons += 1;
        } else if raw == "?" && colons > 0 {
            colons -= 1;
        }
        k = close_to_open.get(&ku).copied().unwrap_or(ku) as isize - 1;
    }
    false
}

pub(crate) fn js_after_ternary(toks: &[Tok], groups: &JsGroups<'_>, k: usize, src: &str) -> bool {
    let mut j = k as isize - 1;
    while j >= 0 {
        let ju = j as usize;
        let raw = toks[ju].raw(src);
        if matches!(raw, ";" | "," | "{" | "(" | "[") {
            break;
        }
        if raw == "?" && !(ju + 1 < toks.len() && matches!(toks[ju + 1].raw(src), ":" | ")" | ",")) {
            return true;
        }
        if matches!(raw, "}" | "=>") {
            let Some(close) = js_expr_body_close(toks, groups.opens, groups.angle_opens, ju, src) else {
                return false;
            };
            j = close;
            continue;
        }
        j = groups.angle_opens.get(&ju).or_else(|| groups.opens.get(&ju)).copied().unwrap_or(ju) as isize - 1;
    }
    false
}

fn js_assertion_operand(toks: &[Tok], k: usize, src: &str) -> bool {
    let tok = toks[k];
    if tok.js_role == JsRole::ControlClose || (tok.raw(src) == "}" && tok.js_role != JsRole::ExprClose) {
        return false;
    }
    if is_js_stmt_prefix(tok.raw(src)) && !is_member_prev(toks, k, src) {
        return false;
    }
    js_value_end(toks, 0, k, src)
}

fn js_enclosing(toks: &[Tok], opens: &FxHashMap<usize, usize>, k: usize, src: &str) -> isize {
    let mut j = k as isize - 1;
    while j >= 0 && !matches!(toks[j as usize].raw(src), "{" | "(" | "[") {
        j = opens.get(&(j as usize)).copied().unwrap_or(j as usize) as isize - 1;
    }
    j
}

fn js_alias_eq(toks: &[Tok], angles: &FxHashMap<usize, usize>, eq: isize, src: &str) -> bool {
    if eq < 0 || toks[eq as usize].raw(src) != "=" {
        return false;
    }
    let eq_u = eq as usize;
    let base = angles.iter().find(|&(_, &hi)| hi == eq_u).map_or(eq_u, |(&lo, _)| lo);
    if base < 2 {
        return false;
    }
    let name = base - 1;
    if toks[name].kind != TokKind::Ident || toks[name - 1].raw(src) != "type" || toks[name].line != toks[name - 1].line {
        return false;
    }
    let head = name - 1;
    if head == 0 || matches!(toks[head - 1].raw(src), ";" | "{" | "}" | "export" | "declare") {
        return true;
    }
    let prev = toks[head - 1];
    prev.line < toks[head].line && !is_js_stmt_prefix(prev.raw(src)) && js_value_end(toks, 0, head - 1, src)
}

fn js_ctor_params(toks: &[Tok], opens: &FxHashMap<usize, usize>, k: usize, src: &str) -> bool {
    let j = js_enclosing(toks, opens, k, src);
    if j <= 0 {
        return false;
    }
    let ju = j as usize;
    toks[ju].raw(src) == "(" && toks[ju - 1].raw(src) == "constructor" && !is_member_prev(toks, ju - 1, src)
}

fn js_class_body(toks: &[Tok], groups: &JsGroups<'_>, k: usize, src: &str) -> bool {
    let mut j = js_enclosing(toks, groups.opens, k, src);
    if j < 0 || toks[j as usize].raw(src) != "{" {
        return false;
    }
    j -= 1;
    while j >= 0 {
        let ju = j as usize;
        let raw = toks[ju].raw(src);
        if matches!(raw, ";" | "{" | "}" | "=" | "=>" | ":" | "(" | "[" | "function") {
            break;
        }
        if matches!(raw, "class" | "interface") && !is_member_prev(toks, ju, src) {
            return raw == "class"
                || (ju + 1 < toks.len() && toks[ju + 1].kind == TokKind::Ident && toks[ju + 1].line == toks[ju].line);
        }
        j = groups.angle_opens.get(&ju).or_else(|| groups.opens.get(&ju)).copied().unwrap_or(ju) as isize - 1;
    }
    false
}

fn js_comma_lead(toks: &[Tok], groups: &JsGroups<'_>, k: usize, comma: usize, src: &str) -> bool {
    let mut j = comma as isize - 1;
    while j >= 0 {
        let ju = j as usize;
        let raw = toks[ju].raw(src);
        if raw == "(" {
            return true;
        }
        if raw == "{" {
            return js_class_body(toks, groups, k, src);
        }
        if matches!(raw, "[" | ";" | "case" | "default") || (raw == "}" && !groups.opens.contains_key(&ju)) {
            return false;
        }
        if matches!(raw, "let" | "const" | "var") && !is_member_prev(toks, ju, src) {
            return true;
        }
        j = groups.angle_opens.get(&ju).or_else(|| groups.opens.get(&ju)).copied().unwrap_or(ju) as isize - 1;
    }
    false
}

fn js_value_tok(tok: Tok, src: &str) -> bool {
    let raw = tok.raw(src);
    matches!(raw, ")" | "]" | "}")
        || matches!(tok.kind, TokKind::Num | TokKind::Str)
        || (tok.kind == TokKind::Ident && !is_js_type_prefix_word(raw) && !is_js_not_operand(raw))
}

fn js_mapped_key(toks: &[Tok], bracket: usize, src: &str) -> bool {
    let mut j = bracket as isize - 1;
    while j >= 0 && matches!(toks[j as usize].raw(src), "readonly" | "+" | "-") {
        j -= 1;
    }
    toks[bracket].raw(src) == "[" && j >= 0 && toks[j as usize].raw(src) == "{"
}

fn js_method_sig(toks: &[Tok], ends: &[isize], stack: &[usize], name: usize, paren: usize, src: &str) -> bool {
    let Some(&top) = stack.last() else {
        return false;
    };
    if toks[top].raw(src) != "{" || ends[paren] < 0 {
        return false;
    }
    if name == 0 {
        return false;
    }
    let mut lead = toks[name - 1];
    if matches!(lead.raw(src), "get" | "set") && name >= 2 {
        lead = toks[name - 2];
    }
    let after = ends[paren] as usize + 1;
    after < toks.len()
        && (matches!(lead.raw(src), "{" | ";" | ",") || lead.line < toks[name].line)
        && toks[after].raw(src) != "{"
}

fn js_hole_type(hole: &str) -> bool {
    let trimmed = hole.trim_end_matches(py_is_space);
    let b = trimmed.as_bytes();
    let n = b.len();
    let mut pos = 0usize;
    let mut stack: Vec<u8> = Vec::new();
    let mut last: u8 = 0; // 0=start, 1=name, 2=literal, 3=close, 4=prefix, 5=open, 6=comma, 7=dot, 8=op
    while pos < n {
        while pos < n {
            let ch = trimmed[pos..].chars().next().unwrap();
            if py_is_space(ch) {
                pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if pos >= n {
            break;
        }
        let value = matches!(last, 1..=3);
        let cur = b[pos];
        if cur == b'"' || cur == b'\'' {
            let q = cur;
            let start = pos;
            pos += 1;
            let mut closed = false;
            while pos < n {
                if b[pos] == b'\\' {
                    if pos + 1 >= n || b[pos + 1] == b'\n' {
                        return false;
                    }
                    let ch = trimmed[pos + 1..].chars().next().unwrap();
                    pos += 1 + ch.len_utf8();
                    continue;
                }
                if b[pos] == q {
                    pos += 1;
                    closed = true;
                    break;
                }
                let ch = trimmed[pos..].chars().next().unwrap();
                pos += ch.len_utf8();
            }
            if !closed || pos == start || value {
                return false;
            }
            last = 2;
            continue;
        }
        let first_ch = trimmed[pos..].chars().next().unwrap();
        if first_ch == '_' || first_ch == '$' || py_is_alnum(first_ch) {
            let start = pos;
            pos += first_ch.len_utf8();
            while pos < n {
                let ch = trimmed[pos..].chars().next().unwrap();
                if ch == '_' || ch == '$' || py_is_alnum(ch) {
                    pos += ch.len_utf8();
                } else {
                    break;
                }
            }
            if value {
                return false;
            }
            let tok = &trimmed[start..pos];
            last = if is_js_type_word(tok) { 4 } else { 1 };
            continue;
        }
        if matches!(cur, b'|' | b'&' | b'.' | b',' | b'<' | b'>' | b'[' | b']' | b'(' | b')') {
            pos += 1;
            if (matches!(cur, b'(' | b'[') && last != 7 && (cur == b'[' || !value)) || (cur == b'<' && last == 1) {
                stack.push(cur);
                last = 5;
            } else if matches!(cur, b')' | b'>' | b']') {
                let expected = match cur {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'<',
                };
                if stack.last().copied() == Some(expected) && (value || (cur == b']' && last == 5)) {
                    stack.pop();
                    last = 3;
                } else {
                    return false;
                }
            } else if (cur == b',' && value && stack.last().is_some_and(|&top| top != b'('))
                || (cur == b'.' && last == 1)
            {
                last = if cur == b',' { 6 } else { 7 };
            } else if matches!(cur, b'|' | b'&') && !matches!(last, 7 | 4 | 8) {
                last = 8;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    stack.is_empty() && matches!(last, 1..=3)
}

fn js_template_type(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if !raw.starts_with('`') {
        return true;
    }
    let b = raw.as_bytes();
    let n = b.len();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut holes: Vec<&str> = Vec::new();
    let mut p = 1usize;
    while p < n {
        let c = b[p];
        if c == b'\\' && depth == 0 {
            p += 2;
            continue;
        }
        if depth == 0 && c == b'$' && p + 1 < n && b[p + 1] == b'{' {
            depth = 1;
            start = p + 2;
            p += 2;
            continue;
        }
        if depth > 0 && c == b'{' {
            depth += 1;
        } else if depth > 0 && c == b'}' {
            depth -= 1;
            if depth == 0 {
                holes.push(&raw[start..p]);
            }
        }
        p += 1;
    }
    depth == 0 && holes.into_iter().all(js_hole_type)
}

fn js_nested_type_tok(toks: &[Tok], groups: &JsGroups<'_>, stack: &[usize], p: usize, src: &str) -> bool {
    let tok = toks[p];
    let group = *stack.last().unwrap();
    let raw = tok.raw(src);
    let opener = toks[group].raw(src);
    let nxt = toks[p + 1].raw(src);
    if raw == ","
        && opener == "("
        && !groups.angles.iter().any(|(&a, &b)| group < a && a < p && p + 1 < b)
    {
        if group == 0 {
            return false;
        }
        let head = toks[group - 1];
        let hraw = head.raw(src);
        let after_g = groups.ends[group];
        let after_is_sig = after_g >= 0
            && (after_g as usize) + 1 < toks.len()
            && matches!(toks[after_g as usize + 1].raw(src), "=>" | ":");
        return after_is_sig
            || matches!(hraw, "?" | ">")
            || (head.kind == TokKind::Ident && !(is_js_type_prefix_word(hraw) && hraw != "import"));
    }
    if raw == "..." {
        return opener != "{";
    }
    if raw == "?" && !matches!(nxt, ":" | ")" | "," | "]" | "(" | ";" | "}" | "<") {
        let mut j = p as isize - 1;
        while j > group as isize && toks[j as usize].raw(src) != "," {
            let ju = j as usize;
            if toks[ju].raw(src) == "extends" {
                return true;
            }
            j = groups.angle_opens.get(&ju).or_else(|| groups.opens.get(&ju)).copied().unwrap_or(ju) as isize - 1;
        }
        return false;
    }
    if is_js_stmt_word(raw) && opener == "{" && !is_member_prev(toks, p, src) {
        let prev = toks[p - 1];
        if !matches!(prev.raw(src), "{" | ";" | "," | "get" | "set" | "readonly") && prev.line == tok.line {
            return false;
        }
        if nxt == "(" && groups.ends[p + 1] > p as isize {
            let after_p = groups.ends[p + 1] as usize + 1;
            return after_p < toks.len() && matches!(toks[after_p].raw(src), ":" | ";" | "," | "}");
        }
        return matches!(nxt, ":" | "?" | "<" | ";" | "," | "}");
    }
    true
}

fn js_type_tokens(toks: &[Tok], groups: &JsGroups<'_>, lo: usize, hi: usize, src: &str) -> bool {
    let mut stack: Vec<usize> = Vec::new();
    for p in lo + 1..hi.saturating_sub(1) {
        while let Some(&top) = stack.last() {
            if groups.ends[top] < p as isize {
                stack.pop();
            } else {
                break;
            }
        }
        let tok = toks[p];
        let prev = toks[p - 1];
        let nxt = toks[p + 1];
        let raw = tok.raw(src);
        let nraw = nxt.raw(src);
        if is_js_type_inner_stop(raw) || tok.kind == TokKind::Regex {
            return false;
        }
        if raw == "void" && !is_js_void_type_next(nraw) {
            return false;
        }
        if raw == "=>" && prev.raw(src) != ")" {
            return false;
        }
        if matches!(raw, "+" | "-")
            && !matches!(nraw, "?" | "readonly")
            && (raw == "+" || nxt.kind != TokKind::Num || js_value_tok(prev, src))
        {
            return false;
        }
        if matches!(raw, "in" | "as") && !stack.is_empty() && !js_mapped_key(toks, *stack.last().unwrap(), src) {
            return false;
        }
        if raw == "="
            && let Some(&top) = stack.last()
            && !groups.angles.iter().any(|(&a, &b)| top < a && a < p && p + 1 < b)
        {
            return false;
        }
        if !stack.is_empty() && !js_nested_type_tok(toks, groups, &stack, p, src) {
            return false;
        }
        if (raw == "<" && !groups.angles.contains_key(&p))
            || (matches!(raw, ">" | ">>" | ">>>") && !groups.angle_opens.contains_key(&p))
        {
            return false;
        }
        if tok.kind == TokKind::Str && !js_template_type(raw) {
            return false;
        }
        if raw == "(" || (tok.kind == TokKind::Str && p > lo + 1) {
            let callee_i = if let Some(&ao) = groups.angle_opens.get(&(p - 1)) {
                ao as isize - 1
            } else {
                p as isize - 1
            };
            if callee_i > lo as isize {
                let callee = callee_i as usize;
                if js_value_tok(toks[callee], src)
                    && !(raw == "("
                        && toks[callee].kind == TokKind::Ident
                        && js_method_sig(toks, groups.ends, &stack, callee, p, src))
                {
                    return false;
                }
            }
        }
        if groups.ends[p] > p as isize {
            stack.push(p);
        }
    }
    true
}

fn js_type_params(toks: &[Tok], groups: &JsGroups<'_>, lo: usize, hi: usize, src: &str) -> bool {
    let host = toks[lo - 1];
    if matches!(host.raw(src), "=" | ":" | "=>") {
        return true;
    }
    if host.kind != TokKind::Ident || lo < 2 || (lo >= 3 && matches!(toks[lo - 3].raw(src), "." | "?." | "#")) {
        return false;
    }
    let head = toks[lo - 2].raw(src);
    if head == "type" {
        return hi < toks.len() && toks[hi].raw(src) == "=" && js_alias_eq(toks, groups.angles, hi as isize, src);
    }
    if head == "*" {
        return lo >= 3 && toks[lo - 3].raw(src) == "function";
    }
    matches!(head, "class" | "interface" | "function")
}

fn js_type_span(toks: &[Tok], groups: &JsGroups<'_>, lo: usize, hi: usize, src: &str) -> bool {
    if !js_type_tokens(toks, groups, lo, hi, src) {
        return false;
    }
    let mut p = lo + 1;
    let mut extends = false;
    let mut cond = 0usize;
    let mut has_eq = false;
    while p < hi.saturating_sub(1) {
        let tok = toks[p];
        let raw = tok.raw(src);
        if let Some(&end_a) = groups.angles.get(&p) {
            p = end_a;
            continue;
        }
        if groups.ends[p] > p as isize {
            p = groups.ends[p] as usize + 1;
            continue;
        }
        if raw == "-"
            && toks[p + 1].kind == TokKind::Num
            && matches!(toks[p - 1].raw(src), "<" | "," | "|" | "&" | "=" | "?" | ":" | "=>" | "extends")
        {
            p += 1;
            continue;
        }
        if is_js_type_list_stop(raw) || tok.kind == TokKind::Regex {
            return false;
        }
        match raw {
            "extends" => extends = true,
            "?" => {
                if !extends {
                    return false;
                }
                extends = false;
                cond += 1;
            }
            ":" => {
                if cond == 0 {
                    return false;
                }
                cond -= 1;
            }
            "," => extends = false,
            "=" => has_eq = true,
            _ => {}
        }
        p += 1;
    }
    cond == 0 && (!has_eq || js_type_params(toks, groups, lo, hi, src))
}

fn js_type_list(toks: &[Tok], groups: &JsGroups<'_>, k: usize, src: &str) -> bool {
    let Some(lo) = groups
        .angles
        .iter()
        .filter(|&(&lo, &hi)| lo <= k && k + 1 < hi)
        .map(|(&lo, _)| lo)
        .max()
    else {
        return false;
    };
    if lo < 1 || (lo + 1..k).any(|p| groups.ends[p] > k as isize) {
        return false;
    }
    let host = toks[lo - 1];
    let hi = groups.angles[&lo];
    if !js_type_span(toks, groups, lo, hi, src) {
        return false;
    }
    let hraw = host.raw(src);
    if matches!(hraw, "=" | ":" | "=>") {
        return hi < toks.len()
            && toks[hi].raw(src) == "("
            && groups.ends[hi] >= 0
            && (groups.ends[hi] as usize) + 1 < toks.len()
            && toks[groups.ends[hi] as usize + 1].raw(src) == "=>";
    }
    if (host.kind != TokKind::Ident && !matches!(hraw, ")" | "]")) || is_js_not_operand(hraw) {
        return false;
    }
    if hi >= toks.len() || toks[hi].raw(src) == "(" {
        return true;
    }
    if toks[hi].raw(src) == "{" {
        let mut j = lo - 1;
        while j >= 2 && toks[j - 1].raw(src) == "." {
            j -= 2;
        }
        return j >= 1 && matches!(toks[j - 1].raw(src), "class" | "interface" | "extends" | "implements");
    }
    let nxt = toks[hi];
    let nraw = nxt.raw(src);
    if nraw == "." && hi + 1 < toks.len() && toks[hi + 1].kind == TokKind::Num {
        return false;
    }
    !is_js_expr_start(nraw)
        && (!matches!(nxt.kind, TokKind::Ident | TokKind::Str | TokKind::Num | TokKind::Regex)
            || matches!(nraw, "as" | "satisfies" | "in" | "instanceof"))
}

pub(crate) fn js_type_position(toks: &[Tok], groups: &JsGroups<'_>, i: usize, literal: bool, src: &str) -> bool {
    let mut k = i as isize - 1;
    let mut arrow = false;
    let mut via = "";
    while k >= 0 {
        let ku = k as usize;
        if is_member_prev(toks, ku, src) {
            break;
        }
        let raw = toks[ku].raw(src);
        if matches!(raw, "(" | "[") || is_js_type_word(raw) {
            k -= 1;
        } else if raw == "is" && js_assertion_head(toks, ku, src) {
            k -= 3;
        } else if matches!(raw, "|" | "&" | "extends") {
            k = js_type_operand(toks, groups.opens, groups.angle_opens, k - 1, false, src);
            via = raw;
        } else if raw == "=>" && ku > 0 && groups.opens.contains_key(&(ku - 1)) && toks[ku - 1].raw(src) == ")" {
            k = js_function_type_start(toks, groups.opens, groups.angle_opens, ku - 1, src) as isize - 1;
            arrow = true;
        } else {
            break;
        }
    }
    if k < 0 {
        return false;
    }
    let ku = k as usize;
    if is_member_prev(toks, ku, src) {
        return false;
    }
    let raw = toks[ku].raw(src);
    if matches!(raw, "as" | "satisfies") {
        return ku > 0 && toks[ku - 1].line == toks[ku].line && js_assertion_operand(toks, ku - 1, src);
    }
    if raw == "interface" {
        return via == "extends" && ku + 1 < i && toks[ku + 1].kind == TokKind::Ident && toks[ku + 1].line == toks[ku].line;
    }
    if matches!(raw, "<" | ",") {
        return literal && js_type_list(toks, groups, ku, src);
    }
    if raw == "=" {
        if literal && js_type_list(toks, groups, ku, src) {
            return true;
        }
        return js_alias_eq(toks, groups.angles, k, src);
    }
    if raw != ":" || ku == 0 {
        return false;
    }
    let before = toks[ku - 1];
    if before.raw(src) == "?" {
        return true;
    }
    let body = js_enclosing(toks, groups.opens, ku, src);
    if body > 0 && toks[body as usize].raw(src) == "{" && js_alias_eq(toks, groups.angles, body - 1, src) {
        return true;
    }
    if toks[ku].js_role == JsRole::ExprColon || js_in_case_label(toks, ku - 1, groups.opens, groups.angle_opens, src) {
        return false;
    }
    if before.raw(src) == ")" {
        return !arrow && before.js_role != JsRole::ControlClose && !js_after_ternary(toks, groups, ku, src);
    }
    if matches!(before.raw(src), "}" | "]") && groups.opens.contains_key(&(ku - 1)) {
        let start = groups.opens[&(ku - 1)] as isize - 1;
        let lead = if start >= 0 { toks[start as usize].raw(src) } else { "" };
        return matches!(lead, "let" | "const" | "var" | "(")
            || (lead == "," && js_comma_lead(toks, groups, ku, start as usize, src))
            || (before.raw(src) == "]" && matches!(lead, "{" | ";") && js_class_body(toks, groups, ku, src));
    }
    let lead = if ku >= 2 { toks[ku - 2].raw(src) } else { "" };
    if before.kind != TokKind::Ident || matches!(before.raw(src), "case" | "default") || !is_js_annotation_lead(lead) {
        return false;
    }
    if is_js_modifier(lead) {
        return toks[ku - 2].line == before.line
            && (js_class_body(toks, groups, ku, src) || js_ctor_params(toks, groups.opens, ku, src));
    }
    if lead == "," {
        return js_comma_lead(toks, groups, ku, ku - 2, src);
    }
    !matches!(lead, "{" | ";") || js_class_body(toks, groups, ku, src)
}
