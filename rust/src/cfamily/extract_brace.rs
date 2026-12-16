#![forbid(unsafe_code)]

//! Brace-delimited function extractor (`_cfamily.py`, `_kotlin_expr.py`, `_cfamily_expr.py`).

use crate::cfamily::jsts_types::js_annotation_operator;
use crate::cfamily::statements::{RawFunc, split_brace_stmts, statement_fact};
use crate::cfamily::tokens::{after_generic_params, delim_close, delim_ends, slice_safe};
use crate::cfamily::lang_rules::{
    FamilyKind, StmtFact, is_cs_not_fn_name, is_cs_not_type, is_fn_kw, is_jsts_decl_start,
    is_jsts_type_cont, is_jsts_type_prefix, is_jsts_type_suffix, is_kept_kw,
    is_non_fn_header_kw, is_operator_symbol, is_swift_decl_start, is_type_kw,
};
use crate::cfamily::lex::{Tok, TokKind};
use rustc_hash::{FxHashMap, FxHashSet};

// ---------------------------------------------------------------------------
// Kotlin header & expression body helpers (_kotlin_expr.py)
// ---------------------------------------------------------------------------

fn is_kt_decl_kw(s: &str) -> bool {
    matches!(s, "fun" | "val" | "var" | "class" | "interface" | "object" | "typealias" | "package" | "import")
}

fn is_kt_vis(s: &str) -> bool {
    matches!(s, "public" | "private" | "protected" | "internal")
}

fn is_kt_decl(s: &str) -> bool {
    is_kt_decl_kw(s)
        || is_kt_vis(s)
        || matches!(
            s,
            "override" | "open" | "abstract" | "final" | "sealed" | "data" | "suspend" | "inline"
                | "operator" | "infix" | "companion" | "tailrec" | "external" | "expect" | "actual"
                | "const" | "lateinit" | "inner" | "enum" | "annotation" | "value" | "constructor"
                | "init" | "@"
        )
}

fn is_kt_expr_cont(s: &str) -> bool {
    matches!(
        s,
        "." | "?." | "::" | "," | "+" | "-" | "*" | "/" | "%" | "&&" | "||" | "==" | "!=" | "===" | "!=="
            | "<" | ">" | "<=" | ">=" | "=" | ":" | ".." | "->" | "as" | "is" | "in" | "else" | "catch"
            | "finally" | "to" | "until" | "downTo" | "step" | "or" | "and" | "xor" | "shl" | "shr" | "ushr"
    )
}

#[inline]
fn kt_after_group(toks: &[Tok], ends: &[isize], j: usize) -> usize {
    if ends[j] >= 0 { ends[j] as usize + 1 } else { toks.len() }
}

fn kt_annotation_end(toks: &[Tok], ends: &[isize], mut j: usize, hi: usize, src: &str) -> usize {
    j += 1;
    while j + 1 < hi && toks[j].kind == TokKind::Ident && toks[j + 1].raw(src) == "." {
        j += 2;
    }
    if j < hi && toks[j].kind == TokKind::Ident {
        j += 1;
    }
    if j < hi && toks[j].raw(src) == "(" {
        j = kt_after_group(toks, ends, j);
    }
    j
}

fn kt_constructor_start(toks: &[Tok], ends: &[isize], mut j: usize, hi: usize, src: &str) -> usize {
    while j < hi && toks[j].raw(src) == "@" {
        j = kt_annotation_end(toks, ends, j, hi, src);
    }
    if j < hi && is_kt_vis(toks[j].raw(src)) {
        j += 1;
    }
    if j < hi && toks[j].raw(src) == "constructor" { j } else { hi }
}

fn kt_header_end(toks: &[Tok], ends: &[isize], mut j: usize, hi: usize, type_decl: bool, src: &str) -> usize {
    while j < hi {
        let raw = toks[j].raw(src);
        let prev = toks[j - 1].raw(src);
        if matches!(raw, "{" | "=" | ";" | "}") || is_kt_decl_kw(raw) {
            break;
        }
        if raw == "@" && !type_decl {
            if !matches!(prev, ":" | "->" | "suspend") {
                break;
            }
            while j < hi && toks[j].raw(src) == "@" {
                j = kt_annotation_end(toks, ends, j, hi, src);
            }
            continue;
        }
        if toks[j].line > toks[j - 1].line
            && !matches!(prev, ":" | "," | "by" | "." | "?." | "->")
            && !matches!(raw, ":" | "," | "where" | "by" | ".")
        {
            if type_decl {
                let ctor = kt_constructor_start(toks, ends, j, hi, src);
                if ctor < hi {
                    j = ctor + 1;
                    continue;
                }
            }
            break;
        }
        if raw == "<" {
            j = after_generic_params(toks, j, hi, false, None, src);
        } else if matches!(raw, "(" | "[") {
            j = kt_after_group(toks, ends, j);
        } else {
            j += 1;
        }
    }
    j
}

fn kt_fun_header<'a>(toks: &[Tok], ends: &[isize], mut j: usize, hi: usize, src: &'a str) -> (&'a str, usize) {
    let mut name = "";
    while j < hi {
        let raw = toks[j].raw(src);
        if raw == "<" {
            j = after_generic_params(toks, j, hi, false, None, src);
        } else if raw == "@" {
            j = kt_annotation_end(toks, ends, j, hi, src);
        } else if raw == "(" {
            j = kt_after_group(toks, ends, j);
            if j >= hi || !matches!(toks[j].raw(src), "." | "?" | "?.") {
                let end = if !name.is_empty() { kt_header_end(toks, ends, j, hi, false, src) } else { j };
                return (name, end);
            }
        } else if is_kt_decl_kw(raw) || matches!(raw, "{" | "}" | ";" | "=") {
            break;
        } else {
            if toks[j].kind == TokKind::Ident {
                name = raw;
            }
            j += 1;
        }
    }
    (name, j)
}

fn kt_expr_body(toks: &[Tok], ends: &[isize], start: usize, hi: usize, src: &str) -> usize {
    let mut j = start;
    let mut pending_operand = false;
    let mut object_header = false;
    while j < hi {
        let raw = toks[j].raw(src);
        if matches!(raw, ";" | "}") {
            break;
        }
        let prev = toks[j - 1].raw(src);
        let nxt = if j + 1 < hi { toks[j + 1].raw(src) } else { "" };
        let object_value = raw == "object" && matches!(nxt, ":" | "{");
        let anon_fun = raw == "fun" && nxt == "(";
        if toks[j].line > toks[j - 1].line {
            let modified_decl = is_kt_decl(raw)
                && is_kt_decl(nxt)
                && (j > start || (j + 1 < hi && toks[j].line == toks[j + 1].line) || is_kt_vis(raw));
            if (is_kt_decl_kw(raw) || matches!(raw, "@" | "constructor" | "init") || modified_decl)
                && !(object_value || anon_fun)
            {
                break;
            }
            let elvis = raw == "?" && nxt == ":";
            if j > start
                && !pending_operand
                && !object_header
                && !elvis
                && !is_kt_expr_cont(prev)
                && !is_kt_expr_cont(raw)
                && raw != "{"
            {
                break;
            }
        }
        pending_operand = matches!(raw, "try" | "else" | "finally" | "when")
            || (raw == "(" && matches!(prev, "if" | "while" | "for" | "when" | "catch"))
            || (raw == "?" && prev == "as");
        object_header = raw != "{" && (object_header || object_value);
        j = if matches!(raw, "(" | "[" | "{") { kt_after_group(toks, ends, j) } else { j + 1 };
    }
    j.min(hi)
}

// ---------------------------------------------------------------------------
// C#/C++/JS/TS brace function extractor (_cfamily.py:233-728)
// ---------------------------------------------------------------------------

fn cs_rhs_end(
    toks: &[Tok],
    ends: &[isize],
    start: usize,
    hi: usize,
    no_semi_starts: &mut FxHashSet<usize>,
    src: &str,
) -> (isize, usize) {
    if no_semi_starts.contains(&start) {
        return (-1, start);
    }
    let mut rhs_starts = vec![start];
    let start_line = toks[start - 1].line;
    let mut j = start;
    let mut value_start = start;
    while j < hi {
        let tok = toks[j];
        let raw = tok.raw(src);
        if raw == ";" {
            return if j > start { (j as isize, j + 1) } else { (-1, start) };
        }
        if matches!(raw, ")" | "]" | "}") {
            break;
        }
        if matches!(raw, "(" | "[" | "{") {
            let ej = ends[j];
            if !(ej > j as isize && (ej as usize) < hi) {
                break;
            }
            let next_j = ej as usize + 1;
            if j == value_start && raw == "[" {
                value_start = next_j;
            }
            j = next_j;
            continue;
        }
        if matches!(raw, "=" | "=>") {
            rhs_starts.push(j + 1);
        }
        if j > value_start && tok.line > start_line && tok.kind == TokKind::Ident && !is_cs_not_type(raw) && !is_cs_not_fn_name(raw) {
            let prev = toks[j - 1];
            let pr = prev.raw(src);
            if matches!(pr, ">" | ">>" | "]" | ")" | "*") || (prev.kind == TokKind::Ident && !is_cs_not_type(pr)) {
                let mut paren = j + 1;
                if paren < hi && toks[paren].raw(src) == "<" {
                    paren = after_generic_params(toks, paren, hi, true, None, src);
                }
                if paren < hi && toks[paren].raw(src) == "(" && ends[paren] > paren as isize && (ends[paren] as usize) + 1 < hi
                    && matches!(toks[ends[paren] as usize + 1].raw(src), "=>" | "{" | "where") {
                        return (-1, j);
                    }
            }
        }
        j += 1;
    }
    no_semi_starts.extend(rhs_starts);
    (-1, start)
}

fn cpp_attribute_end(toks: &[Tok], i: usize, hi: usize, ends: &[isize], src: &str) -> usize {
    if i + 1 < hi {
        let raw = toks[i].raw(src);
        let nxt = toks[i + 1].raw(src);
        if raw == "[" && nxt == "[" {
            return delim_close(toks, i, ends, src) + 1;
        }
        if matches!(raw, "__attribute__" | "__declspec" | "alignas") && nxt == "(" {
            return delim_close(toks, i + 1, ends, src) + 1;
        }
    }
    i
}

fn parse_type_decl_header<'a>(
    toks: &[Tok],
    i: usize,
    hi: usize,
    lang: FamilyKind,
    ends: &[isize],
    src: &'a str,
) -> Option<(&'a str, usize)> {
    let mut j = i + 1;
    let name: &'a str;
    if lang == FamilyKind::Cpp && matches!(toks[i].raw(src), "class" | "struct" | "enum") {
        if toks[i].raw(src) == "enum" && j < hi && matches!(toks[j].raw(src), "class" | "struct") {
            j += 1;
        }
        let mut nm = "";
        while j < hi {
            let aa = cpp_attribute_end(toks, j, hi, ends, src);
            if aa != j {
                j = aa;
                continue;
            }
            let raw = toks[j].raw(src);
            if !nm.is_empty() && raw == "<" {
                j = after_generic_params(toks, j, hi, false, None, src);
                continue;
            }
            if raw == "::" {
                j += 1;
                continue;
            }
            if toks[j].kind != TokKind::Ident || (!nm.is_empty() && raw == "final") {
                break;
            }
            if j + 1 < hi && toks[j + 1].raw(src) == "(" {
                if !nm.is_empty() {
                    return None;
                }
                j = delim_close(toks, j + 1, ends, src) + 1;
            } else {
                nm = raw;
                j += 1;
            }
        }
        if nm.is_empty() || j >= hi || !matches!(toks[j].raw(src), "{" | ":" | "final") {
            return None;
        }
        name = nm;
    } else {
        if lang == FamilyKind::CSharp && toks[i].raw(src) == "record" && j < hi && matches!(toks[j].raw(src), "class" | "struct") {
            j += 1;
        }
        if j >= hi || toks[j].kind != TokKind::Ident {
            return None;
        }
        name = toks[j].raw(src);
        j += 1;
    }
    if lang == FamilyKind::Kotlin {
        j = kt_header_end(toks, ends, j, hi, true, src);
        return if j < hi && toks[j].raw(src) == "{" { Some((name, j)) } else { None };
    }
    while j < hi && !matches!(toks[j].raw(src), "{" | ";") {
        if matches!(toks[j].raw(src), "(" | "[") {
            j = delim_close(toks, j, ends, src) + 1;
        } else {
            j += 1;
        }
    }
    if j < hi && toks[j].raw(src) == "{" { Some((name, j)) } else { None }
}

pub(crate) fn jsts_type_brace(toks: &[Tok], k: usize, src: &str) -> bool {
    if k < 1 {
        return false;
    }
    let raw = toks[k - 1].raw(src);
    if !is_jsts_type_prefix(raw) {
        return false;
    }
    if raw == "is" {
        return js_annotation_operator(toks, k - 1, src);
    }
    !(matches!(raw, "keyof" | "extends") && k >= 2 && matches!(toks[k - 2].raw(src), "." | "typeof" | "asserts" | "infer"))
}

fn is_all_upper(s: &str) -> bool {
    let mut has_cased = false;
    for ch in s.chars() {
        if ch.is_lowercase() {
            return false;
        }
        if ch.is_uppercase() {
            has_cased = true;
        }
    }
    has_cased
}

#[derive(Clone, Copy)]
pub(crate) struct BodyContext<'a> {
    pub toks: &'a [Tok],
    pub ends: &'a [isize],
    pub hi: usize,
    pub lang: FamilyKind,
    pub src: &'a str,
}

pub(crate) fn find_function_body(
    ctx: BodyContext<'_>,
    mut k: usize,
    is_bare_macro: bool,
    no_semi_starts: &mut FxHashSet<usize>,
) -> Option<(usize, usize)> {
    let BodyContext { toks, ends, hi, lang, src } = ctx;
    let mut mode: u8 = 0; // 0=qual, 1=ret, 2=requires, 3=ctor
    let mut angle_depth: isize = 0;
    if lang == FamilyKind::JsTs && (k >= hi || !matches!(toks[k].raw(src), "{" | ":")) {
        return None;
    }
    let k0 = k;
    let limit = if lang == FamilyKind::Cpp { (hi - k).min(512) } else { 128 };
    for _ in 0..limit {
        if k >= hi {
            break;
        }
        let raw = toks[k].raw(src);
        if raw == "=>"
            && lang == FamilyKind::CSharp
            && (k == k0
                || toks[k0].raw(src) == "where"
                || (toks[k0].raw(src) == ":" && k0 + 1 < hi && matches!(toks[k0 + 1].raw(src), "base" | "this")))
        {
            let (semi, _) = cs_rhs_end(toks, ends, k + 1, hi, no_semi_starts, src);
            return if semi >= 0 { Some((k, semi as usize)) } else { None };
        }
        if matches!(raw, ";" | "=" | "}" | ")" | "]") || (raw == "=>" && lang != FamilyKind::JsTs) {
            return None;
        }
        if raw == "{" {
            let end = delim_close(toks, k, ends, src).min(hi);
            if lang == FamilyKind::JsTs && jsts_type_brace(toks, k, src) {
                k = end + 1;
                continue;
            }
            if end + 1 < hi {
                let nxt = toks[end + 1].raw(src);
                if (mode == 3 && matches!(nxt, "{" | "," | "..."))
                    || (mode == 2 && matches!(nxt, "{" | "&&" | "||" | "and" | "or"))
                {
                    k = end + 1;
                    continue;
                }
            }
            return if angle_depth == 0 { Some((k, end)) } else { None };
        }
        if lang == FamilyKind::Cpp && mode == 0 {
            let aa = cpp_attribute_end(toks, k, hi, ends, src);
            if aa != k {
                k = aa;
                continue;
            }
            if matches!(raw, "const" | "volatile" | "&" | "&&" | "override" | "final" | "try") {
                k += 1;
                continue;
            }
            match raw {
                "->" => mode = 1,
                "requires" => mode = 2,
                ":" => mode = 3,
                _ if matches!(raw, "noexcept" | "throw")
                    || (toks[k].kind == TokKind::Ident && is_all_upper(raw) && !is_bare_macro) =>
                {
                    if k + 1 < hi && toks[k + 1].raw(src) == "(" {
                        k = delim_close(toks, k + 1, ends, src);
                    } else if raw == "throw" {
                        return None;
                    }
                }
                _ => return None,
            }
        } else if lang == FamilyKind::JsTs
            && k > 0
            && toks[k].line > toks[k - 1].line
            && (is_jsts_decl_start(raw, toks[k - 1].raw(src))
                || (!is_jsts_type_suffix(raw) && !is_jsts_type_cont(toks[k - 1].raw(src))))
        {
            return None;
        } else if matches!(raw, "(" | "[") {
            k = delim_close(toks, k, ends, src);
        } else if lang == FamilyKind::Cpp {
            if matches!(raw, "class" | "struct" | "enum") && k > 0 && toks[k - 1].raw(src) == "->" {
                k += 1;
                continue;
            }
            if matches!(
                raw,
                "namespace" | "class" | "struct" | "enum" | "template" | "static" | "extern" | "using"
                    | "typedef" | "inline" | "virtual" | "constexpr" | "consteval" | "friend" | "explicit"
            ) {
                return None;
            }
            if mode == 1 {
                if raw == "<" {
                    angle_depth += 1;
                } else if matches!(raw, ">" | ">>" | ">>>") {
                    angle_depth -= raw.len() as isize;
                    if angle_depth < 0 {
                        return None;
                    }
                } else if raw == "requires" && angle_depth == 0 {
                    mode = 2;
                }
            } else if mode == 2 && raw == ":" {
                mode = 3;
            }
        }
        k += 1;
    }
    None
}

fn csharp_type_end(toks: &[Tok], j: isize, lo: isize, src: &str) -> bool {
    if j < lo {
        return false;
    }
    let t = toks[j as usize];
    let r = t.raw(src);
    matches!(r, ">" | ">>" | ">>>" | "]" | ")" | "*") || (t.kind == TokKind::Ident && !is_non_fn_header_kw(r))
}

fn explicit_interface_prefix(toks: &[Tok], dot: usize, lo: usize, src: &str) -> bool {
    let mut j = dot as isize;
    let loi = lo as isize;
    while j >= loi && matches!(toks[j as usize].raw(src), "." | "::") {
        j -= 1;
        let mut depth: isize = 0;
        while j >= loi {
            let raw = toks[j as usize].raw(src);
            if matches!(raw, ">" | ">>" | ">>>") {
                depth += raw.len() as isize;
            } else if depth == 0 {
                break;
            } else if raw == "<" {
                depth -= 1;
            } else if matches!(raw, ";" | "{" | "}" | "=") {
                return false;
            }
            j -= 1;
        }
        if depth != 0 || j < loi || toks[j as usize].kind != TokKind::Ident {
            return false;
        }
        j -= 1;
    }
    if j >= loi && toks[j as usize].raw(src) == "?" {
        j -= 1;
    }
    csharp_type_end(toks, j, loi, src)
}

fn op_end(toks: &[Tok], mut j: usize, hi: usize, lang: FamilyKind, src: &str) -> usize {
    if lang == FamilyKind::Cpp {
        if j + 1 < hi {
            let a = toks[j].raw(src);
            let b = toks[j + 1].raw(src);
            if matches!((a, b), ("[", "]") | ("(", ")"))
                || (matches!((a, b), ("<=", ">") | ("->", "*")) && toks[j].end == toks[j + 1].start)
            {
                return j + 2;
            }
        }
        return j + usize::from(j < hi && is_operator_symbol(toks[j].raw(src), false));
    }
    while j < hi && is_operator_symbol(toks[j].raw(src), true) {
        j += 1;
    }
    j
}

fn operator_head(toks: &[Tok], ends: &[isize], mut j: usize, hi: usize, lang: FamilyKind, src: &str) -> (String, usize) {
    let start = j;
    if j < hi && lang == FamilyKind::CSharp && toks[j].raw(src) == "checked" {
        j += 1;
    }
    if j < hi {
        let r = toks[j].raw(src);
        let special = if lang == FamilyKind::Cpp {
            matches!(r, "new" | "delete" | "co_await")
        } else {
            matches!(r, "true" | "false")
        };
        if special {
            let mut name = format!("operator {r}");
            j += 1;
            if lang == FamilyKind::Cpp && j + 1 < hi && toks[j].raw(src) == "[" && toks[j + 1].raw(src) == "]" {
                name.push_str("[]");
                j += 2;
            }
            return (name, j);
        }
    }
    let end = op_end(toks, j, hi, lang, src);
    if end > j {
        let prefix = if j > start { "operator checked" } else { "operator" };
        if toks[j].raw(src) == "(" {
            return (prefix.to_string(), end);
        }
        let mut name = String::from(prefix);
        for t in &toks[j..end] {
            name.push_str(t.raw(src));
        }
        return (name, end);
    }
    if lang == FamilyKind::CSharp && (start < 2 || !matches!(toks[start - 2].raw(src), "implicit" | "explicit")) {
        return ("operator".to_string(), start);
    }
    let mut name = String::from("operator");
    if lang == FamilyKind::CSharp && j < hi && toks[j].raw(src) == "(" && ends[j] > j as isize && (ends[j] as usize) < hi {
        let next_tok = ends[j] as usize + 1;
        if next_tok < hi && toks[next_tok].raw(src) == "(" {
            let s: String = toks[j..next_tok].iter().map(|t| t.raw(src)).collect();
            return (s, next_tok);
        }
    }
    while j < hi {
        let tok = toks[j];
        let raw = tok.raw(src);
        if tok.kind == TokKind::Ident {
            if !matches!(raw, "const" | "volatile" | "typename" | "unsigned" | "signed") {
                name = raw.to_string();
            }
        } else if raw == "<" {
            j = after_generic_params(toks, j, hi, true, None, src);
            continue;
        } else if lang == FamilyKind::CSharp && raw == "[" && ends[j] > j as isize && (ends[j] as usize) < hi {
            j = ends[j] as usize + 1;
            continue;
        } else if !matches!(raw, "::" | "." | "*" | "&" | "&&" | "?") {
            break;
        }
        j += 1;
    }
    (name, j)
}

fn c_style_body(
    ctx: BodyContext<'_>,
    i: usize,
    lo: usize,
    scope_name: &str,
    prev: &str,
    no_semi_starts: &mut FxHashSet<usize>,
    failed_generics: &mut FxHashSet<usize>,
) -> Option<(String, usize, usize)> {
    let BodyContext { toks, ends, hi, lang, src } = ctx;
    let mut name = toks[i].raw(src).to_string();
    if lang == FamilyKind::CSharp && is_cs_not_fn_name(&name)
        && (prev != "operator" || i < lo + 2 || !matches!(toks[i - 2].raw(src), "implicit" | "explicit")) {
            return None;
        }
    if matches!(prev, "." | "?") && lang == FamilyKind::CSharp {
        if prev == "." && !explicit_interface_prefix(toks, i - 1, lo, src) {
            return None;
        }
        if prev == "?" && !csharp_type_end(toks, i as isize - 2, lo as isize, src) {
            return None;
        }
    } else if prev == ":" {
        if lang != FamilyKind::Cpp || i < lo + 2 || !matches!(toks[i - 2].raw(src), "public" | "private" | "protected") {
            return None;
        }
    } else if matches!(prev, "." | "?." | "->" | "=>" | "=" | "," | "(" | "[" | "return" | "new" | "throw" | "&&" | "||" | "?") {
        return None;
    }
    let mut paren = i + 1;
    if name == "operator" && matches!(lang, FamilyKind::Cpp | FamilyKind::CSharp) {
        let (nm, np) = operator_head(toks, ends, paren, hi, lang, src);
        name = nm;
        paren = np;
    }
    if paren < hi && toks[paren].raw(src) == "<" && matches!(lang, FamilyKind::CSharp | FamilyKind::Cpp) {
        paren = after_generic_params(toks, paren, hi, true, Some(failed_generics), src);
    }
    if paren >= hi || toks[paren].raw(src) != "(" {
        return None;
    }
    let k = delim_close(toks, paren, ends, src) + 1;
    if lang == FamilyKind::CSharp && matches!(prev, "." | "?") && (k >= hi || !matches!(toks[k].raw(src), "{" | "where" | "=>")) {
        return None;
    }
    let is_ctor_name = name == scope_name;
    let is_bare_macro = is_all_upper(&name)
        && !is_ctor_name
        && (matches!(prev, "" | ";" | "}" | ")" | "]") || is_all_upper(prev));
    let (open_c, close_c) = find_function_body(ctx, k, is_bare_macro, no_semi_starts)?;
    Some((name, open_c, close_c))
}

fn keyword_header_end(
    toks: &[Tok],
    ends: &[isize],
    mut j: usize,
    hi: usize,
    lang: FamilyKind,
    arrow_type: bool,
    src: &str,
) -> usize {
    while j < hi {
        let tok = toks[j];
        let prev = toks[j - 1];
        let raw = tok.raw(src);
        let praw = prev.raw(src);
        if arrow_type
            && (matches!(raw, "=>" | ")" | "]")
                || (tok.line > prev.line && !is_jsts_type_suffix(raw) && !is_jsts_type_cont(praw)))
        {
            break;
        }
        if matches!(raw, ";" | "}")
            || (lang != FamilyKind::Wgsl
                && tok.line > prev.line
                && (if lang == FamilyKind::JsTs { is_jsts_decl_start(raw, praw) } else { is_swift_decl_start(raw) }))
        {
            break;
        }
        if raw == "{" && !(lang == FamilyKind::JsTs && jsts_type_brace(toks, j, src)) {
            break;
        }
        j = if matches!(raw, "(" | "[" | "{") { delim_close(toks, j, ends, src) + 1 } else { j + 1 };
    }
    j
}

fn csharp_property_end(toks: &[Tok], ends: &[isize], i: usize, hi: usize, src: &str) -> usize {
    let close = ends[i];
    if close < 0 || (close as usize) >= hi {
        return i;
    }
    let cu = close as usize;
    let mut j = i + 1;
    while j < cu {
        let raw = toks[j].raw(src);
        if matches!(raw, "get" | "set" | "init") {
            return cu + 1;
        }
        if raw == "[" && ends[j] > j as isize && (ends[j] as usize) < cu {
            j = ends[j] as usize + 1;
        } else if matches!(raw, "public" | "private" | "protected" | "internal" | "readonly") {
            j += 1;
        } else {
            break;
        }
    }
    i
}

pub(crate) fn extract_brace_functions(lang: FamilyKind, code: &[Tok], src: &str) -> Vec<RawFunc> {
    let allow_arrow = lang == FamilyKind::JsTs;
    let allow_c_style_defs = matches!(lang, FamilyKind::Cpp | FamilyKind::CSharp | FamilyKind::JsTs);
    let split_on_newline = matches!(lang, FamilyKind::JsTs | FamilyKind::Swift | FamilyKind::Kotlin);

    let n = code.len();
    let ends = delim_ends(code, src);
    let mut out: Vec<RawFunc> = Vec::new();
    let mut seen: FxHashMap<String, u32> = FxHashMap::default();
    let mut deferred: Vec<(String, String, &[Tok], u32)> = Vec::new();

    let mut record = |scope_str: &str, name: &str, body: &[Tok], line: u32| {
        let base = if scope_str.is_empty() { format!("::{name}") } else { format!("::{scope_str}::{name}") };
        let cnt = seen.entry(base.clone()).or_insert(0);
        *cnt += 1;
        let sym = if *cnt > 1 { format!("{base}#{cnt}") } else { base };
        let stmts: Vec<StmtFact> = split_brace_stmts(body, lang, split_on_newline, src)
            .into_iter()
            .map(|seg| statement_fact(&seg, lang, src))
            .collect();
        out.push(RawFunc { symbol: sym, line, body_tokens: body.len() as u32, stmts });
    };

    type ScopeFrame = (usize, usize, usize, bool, usize, FxHashSet<usize>, FxHashSet<usize>);
    let mut scope: Vec<String> = Vec::new();
    let mut stack: Vec<ScopeFrame> =
        vec![(0, 0, n, false, 0, FxHashSet::default(), FxHashSet::default())];

    while let Some((mut i, lo, hi, in_type, depth, mut no_semi_starts, mut failed_generics)) = stack.pop() {
        let ctx = BodyContext { toks: code, ends: &ends, hi, lang, src };
        scope.truncate(depth);
        while i < hi {
            let tok = code[i];
            let raw = tok.raw(src);
            let prev_raw = if i > lo { code[i - 1].raw(src) } else { "" };

            if lang == FamilyKind::Cpp {
                let aa = cpp_attribute_end(code, i, hi, &ends, src);
                if aa != i {
                    i = aa;
                    continue;
                }
            }
            if lang == FamilyKind::CSharp && in_type {
                if raw == "{" {
                    let pe = csharp_property_end(code, &ends, i, hi, src);
                    if pe != i {
                        i = pe;
                        continue;
                    }
                }
                if matches!(raw, "(" | "[") && ends[i] > i as isize && (ends[i] as usize) < hi {
                    i = ends[i] as usize + 1;
                    continue;
                }
                if matches!(raw, "=" | "=>") {
                    let (semi, resume) = cs_rhs_end(code, &ends, i + 1, hi, &mut no_semi_starts, src);
                    if semi >= 0 || resume > i + 1 {
                        i = if semi >= 0 { semi as usize + 1 } else { resume };
                        continue;
                    }
                }
            }

            if is_type_kw(lang, raw)
                && !matches!(prev_raw, "::" | "." | "?.")
                && !(i + 1 < hi && is_fn_kw(lang, code[i + 1].raw(src)))
            {
                if let Some((cname, j)) = parse_type_decl_header(code, i, hi, lang, &ends, src) {
                    let close_c = if ends[j] >= 0 { (ends[j] as usize).min(hi) } else { hi };
                    stack.push((close_c + 1, lo, hi, in_type, depth, no_semi_starts, failed_generics));
                    stack.push((
                        j + 1,
                        j + 1,
                        close_c,
                        !matches!(raw, "namespace" | "enum"),
                        depth + 1,
                        FxHashSet::default(),
                        FxHashSet::default(),
                    ));
                    scope.push(cname.to_string());
                    break;
                }
                if raw != "record" || lang != FamilyKind::CSharp {
                    i += 1;
                    continue;
                }
            }

            if is_fn_kw(lang, raw) && !matches!(prev_raw, "::" | "." | "?.") {
                let mut j = i + 1;
                if lang == FamilyKind::Wgsl && (j + 1 >= hi || code[j].kind != TokKind::Ident || code[j + 1].raw(src) != "(") {
                    i += 1;
                    continue;
                }
                let fname: &str;
                if lang == FamilyKind::Kotlin {
                    if j < hi && code[j].raw(src) == "interface" {
                        i = j;
                        continue;
                    }
                    let (nm, nj) = kt_fun_header(code, &ends, j, hi, src);
                    if nm.is_empty() {
                        i += 1;
                        continue;
                    }
                    fname = nm;
                    j = nj;
                    if j < hi && code[j].raw(src) == "=" {
                        let end = kt_expr_body(code, &ends, j + 1, hi, src);
                        if end > j + 1 {
                            let sc = scope.join("::");
                            record(&sc, fname, &code[j + 1..end], tok.line);
                        }
                        i = end;
                        continue;
                    }
                } else {
                    if j < hi && code[j].raw(src) == "<" {
                        j = after_generic_params(code, j, hi, false, None, src);
                    }
                    if j < hi && code[j].kind == TokKind::Ident {
                        fname = code[j].raw(src);
                        j += 1;
                    } else {
                        fname = "anon";
                    }
                    j = keyword_header_end(code, &ends, j, hi, lang, false, src);
                }
                if j < hi && code[j].raw(src) == "{" {
                    let close_c = delim_close(code, j, &ends, src);
                    let sc = scope.join("::");
                    record(&sc, fname, slice_safe(code, j + 1, close_c.min(hi)), tok.line);
                    i = close_c + 1;
                    continue;
                }
                i = j;
                continue;
            }

            if allow_arrow && raw == "=" && i > lo && code[i - 1].kind == TokKind::Ident {
                let fname = code[i - 1].raw(src);
                let mut j = i + 1;
                if j < hi && code[j].raw(src) == "async" {
                    j += 1;
                }
                if j < hi && code[j].raw(src) == "<" {
                    j = after_generic_params(code, j, hi, true, Some(&mut failed_generics), src);
                }
                if j < hi && code[j].raw(src) == "(" {
                    let close_p = delim_close(code, j, &ends, src);
                    let mut k = close_p + 1;
                    if k < hi && code[k].raw(src) == ":" {
                        k = keyword_header_end(code, &ends, k + 1, hi, lang, true, src);
                    }
                    if k + 1 < hi && code[k].raw(src) == "=>" && code[k + 1].raw(src) == "{" {
                        let close_c = delim_close(code, k + 1, &ends, src);
                        let sc = scope.join("::");
                        record(&sc, fname, slice_safe(code, k + 2, close_c.min(hi)), code[i - 1].line);
                        i = close_c + 1;
                        continue;
                    }
                }
            }

            if allow_c_style_defs
                && tok.kind == TokKind::Ident
                && !is_non_fn_header_kw(raw)
                && !is_kept_kw(lang, raw)
                && !(lang == FamilyKind::Cpp && matches!(raw, "requires" | "noexcept"))
            {
                let scope_last = scope.last().map(String::as_str).unwrap_or("");
                if let Some((name, open_c, close_c)) = c_style_body(
                    ctx, i, lo, scope_last, prev_raw, &mut no_semi_starts, &mut failed_generics,
                ) {
                    let body_toks = slice_safe(code, open_c + 1, close_c);
                    let sc = scope.join("::");
                    if code[open_c].raw(src) == "=>" {
                        deferred.push((sc, name, body_toks, tok.line));
                    } else {
                        record(&sc, &name, body_toks, tok.line);
                    }
                    i = close_c + 1;
                    continue;
                }
            }

            i += 1;
        }
    }

    for (sc, name, body, line) in deferred {
        record(&sc, &name, body, line);
    }
    out
}

// ---------------------------------------------------------------------------
// Rust #[cfg(test)] stripping, functions, allows, and imports (rust.py)
// ---------------------------------------------------------------------------

