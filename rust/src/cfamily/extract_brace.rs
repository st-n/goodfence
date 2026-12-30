#![forbid(unsafe_code)]

//! Brace-delimited function extractor (`_cfamily.py`, `_kotlin_expr.py`, `_cfamily_expr.py`).

use crate::cfamily::jsts_types::js_annotation_operator;
use crate::cfamily::statements::{RawFunc, split_brace_stmts, statement_fact};
use crate::cfamily::tokens::{Step, Walks, after_generic_params, delim_close, delim_ends, slice_safe};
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

fn kt_header_end(
    toks: &[Tok],
    ends: &[isize],
    mut j: usize,
    hi: usize,
    type_decl: bool,
    open_angles: &mut FxHashSet<usize>,
    src: &str,
) -> usize {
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
            j = after_generic_params(toks, j, hi, false, Some(open_angles), src);
        } else if matches!(raw, "(" | "[") {
            j = kt_after_group(toks, ends, j);
        } else {
            j += 1;
        }
    }
    j
}

fn kt_fun_header<'a>(
    toks: &[Tok],
    ends: &[isize],
    mut j: usize,
    hi: usize,
    open_angles: &mut FxHashSet<usize>,
    src: &'a str,
) -> (&'a str, usize) {
    let mut name = "";
    while j < hi {
        let raw = toks[j].raw(src);
        if raw == "<" {
            j = after_generic_params(toks, j, hi, false, Some(open_angles), src);
        } else if raw == "@" {
            j = kt_annotation_end(toks, ends, j, hi, src);
        } else if raw == "(" {
            j = kt_after_group(toks, ends, j);
            if j >= hi || !matches!(toks[j].raw(src), "." | "?" | "?.") {
                let end = if !name.is_empty() { kt_header_end(toks, ends, j, hi, false, open_angles, src) } else { j };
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
            return delim_close(toks, i, ends) + 1;
        }
        if matches!(raw, "__attribute__" | "__declspec" | "alignas") && nxt == "(" {
            return delim_close(toks, i + 1, ends) + 1;
        }
    }
    i
}

fn parse_type_decl_header<'a>(
    ctx: BodyContext<'a>,
    i: usize,
    heads: &mut Walks,
    open_angles: &mut FxHashSet<usize>,
    loose_angles: &mut FxHashSet<usize>,
) -> Option<(&'a str, usize)> {
    let BodyContext { toks, ends, hi, lang, src } = ctx;
    let mut j = i + 1;
    let name: &'a str;
    if lang == FamilyKind::Cpp && matches!(toks[i].raw(src), "class" | "struct" | "enum") {
        if toks[i].raw(src) == "enum" && j < hi && matches!(toks[j].raw(src), "class" | "struct") {
            j += 1;
        }
        let mut nm = "";
        while j < hi && j - i <= 512 {
            let aa = cpp_attribute_end(toks, j, hi, ends, src);
            if aa != j {
                j = aa;
                continue;
            }
            let raw = toks[j].raw(src);
            if !nm.is_empty() && raw == "<" {
                j = after_generic_params(toks, j, hi, false, Some(&mut *loose_angles), src);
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
                j = delim_close(toks, j + 1, ends) + 1;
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
        if lang == FamilyKind::Hlsl && j < hi && toks[j].raw(src) == "<" {
            j = after_generic_params(toks, j, hi, true, Some(&mut *open_angles), src);
        }
        // A named struct can also introduce the return type of a function.
        if is_c_shader(lang) && j < hi && !matches!(toks[j].raw(src), "{" | ":" | "final") {
            return None;
        }
    }
    if lang == FamilyKind::Kotlin {
        j = kt_header_end(toks, ends, j, hi, true, loose_angles, src);
        return if j < hi && toks[j].raw(src) == "{" { Some((name, j)) } else { None };
    }
    // The walk does not stop at the end of the scope, so that all scopes share its results.
    let (j, _) = heads.end(j, toks.len(), |j| match toks[j].raw(src) {
        "{" | ";" => Step::Stop,
        "(" | "[" => Step::Next(delim_close(toks, j, ends) + 1),
        _ => Step::Next(j + 1),
    });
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
    let limit = if lang == FamilyKind::Cpp { hi.saturating_sub(k).min(512) } else { 128 };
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
            let end = delim_close(toks, k, ends).min(hi);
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
                        k = delim_close(toks, k + 1, ends);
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
            k = delim_close(toks, k, ends);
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
    // No interface has a longer name.
    let farthest = j - 512;
    while j >= loi && matches!(toks[j as usize].raw(src), "." | "::") {
        j -= 1;
        let mut depth: isize = 0;
        while j >= loi {
            if j < farthest {
                return false;
            }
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

fn operator_head(toks: &[Tok], ends: &[isize], mut j: usize, hi: usize, lang: FamilyKind, open_angles: &mut FxHashSet<usize>, src: &str) -> (String, usize) {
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
            j = after_generic_params(toks, j, hi, true, Some(open_angles), src);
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

fn is_c_shader(lang: FamilyKind) -> bool {
    matches!(lang, FamilyKind::Hlsl | FamilyKind::Gdshader)
}

/// The braces of the shader function whose parameters end before `k`. It needs a return type and a body: a resource
/// binding and an attribute have neither.
fn shader_body(ctx: BodyContext<'_>, i: usize, lo: usize, prev: &str, mut k: usize) -> Option<(usize, usize)> {
    let BodyContext { toks, ends, hi, lang, src } = ctx;
    let typed = i > lo
        && (toks[i - 1].kind == TokKind::Ident
            || matches!(prev, ">" | ">>" | ">>>" | "::")
            // Godot writes `float[2] f()`. In HLSL an attribute ends like that.
            || prev == "]" && lang == FamilyKind::Gdshader);
    if !typed || matches!(toks[i].raw(src), "register" | "packoffset") || matches!(prev, "cbuffer" | "tbuffer") {
        return None;
    }
    if lang == FamilyKind::Hlsl {
        while k < hi && matches!(toks[k].raw(src), "const" | "override" | "final") {
            k += 1;
        }
        if k + 1 < hi && toks[k].raw(src) == ":" && toks[k + 1].kind == TokKind::Ident {
            k += 2;
        }
    }
    let close = usize::try_from(*ends.get(k)?).ok()?;
    (k < hi && toks[k].raw(src) == "{" && close < hi).then_some((k, close))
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
    if name == "operator" && matches!(lang, FamilyKind::Cpp | FamilyKind::CSharp | FamilyKind::Hlsl) {
        let rules = if lang == FamilyKind::Hlsl { FamilyKind::Cpp } else { lang };
        let (nm, np) = operator_head(toks, ends, paren, hi, rules, failed_generics, src);
        name = nm;
        paren = np;
    }
    if paren < hi && toks[paren].raw(src) == "<" && matches!(lang, FamilyKind::CSharp | FamilyKind::Cpp | FamilyKind::Hlsl) {
        paren = after_generic_params(toks, paren, hi, true, Some(failed_generics), src);
    }
    if paren >= hi || toks[paren].raw(src) != "(" {
        return None;
    }
    let k = delim_close(toks, paren, ends) + 1;
    if is_c_shader(lang) {
        return shader_body(ctx, i, lo, prev, k).map(|(open, close)| (name, open, close));
    }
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

fn keyword_header_end(ctx: BodyContext<'_>, heads: &mut Walks, start: usize, arrow_type: bool) -> usize {
    let BodyContext { toks, ends, hi, lang, src } = ctx;
    let step = |j: usize| {
        let tok = toks[j];
        let prev = toks[j - 1];
        let raw = tok.raw(src);
        let praw = prev.raw(src);
        if arrow_type
            && (matches!(raw, "=>" | ")" | "]")
                || (tok.line > prev.line && !is_jsts_type_suffix(raw) && !is_jsts_type_cont(praw)))
        {
            return Step::Stop;
        }
        if matches!(raw, ";" | "}")
            || (lang != FamilyKind::Wgsl
                && tok.line > prev.line
                && (if lang == FamilyKind::JsTs { is_jsts_decl_start(raw, praw) } else { is_swift_decl_start(raw) }))
        {
            return Step::Stop;
        }
        if raw == "{" && !(lang == FamilyKind::JsTs && jsts_type_brace(toks, j, src)) {
            return Step::Stop;
        }
        Step::Next(if matches!(raw, "(" | "[" | "{") { delim_close(toks, j, ends) + 1 } else { j + 1 })
    };
    if start < hi { heads.end(start, toks.len(), step).0 } else { start }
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

/// The functions of a text, each with the line of its last token, and in shaders the places that may hold more of them.
pub(crate) struct Found {
    pub functions: Vec<(RawFunc, u32)>,
    pub unread: Vec<Tok>,
}

/// One statement of a shader outside of function bodies. It tells the declarations that hold no function from what the
/// reader does not know, such as the macros of another file.
struct Statement {
    start: usize,
    /// The name before the first round brackets.
    call: Option<usize>,
    assigned: bool,
}

/// Macros of the Unity libraries that declare buffers, textures and members, and never a function. Files use them without
/// a definition.
pub(crate) fn declares_data(name: &str) -> bool {
    const STARTS: [&str; 12] = [
        "CBUFFER_", "TEXTURE2D", "TEXTURE3D", "TEXTURECUBE", "SAMPLER", "RW_TEXTURE", "UNITY_DECLARE_", "UNITY_DEFINE_INSTANCED_PROP",
        "UNITY_INSTANCING_", "UNITY_FOG_COORDS", "UNITY_SHADOW_COORDS", "UNITY_LIGHTING_COORDS",
    ];
    STARTS.iter().any(|start| name.starts_with(start)) || matches!(name, "SHADOW_COORDS" | "LIGHTING_COORDS" | "DECLARE_LIGHTMAP_OR_SH")
}

/// Whether tokens have what only functions have: a body behind a parameter list, or a statement that runs.
pub(crate) fn may_hold_function(toks: &[Tok], src: &str) -> bool {
    toks.iter().enumerate().any(|(i, tok)| match tok.raw(src) {
        "{" => {
            let before = toks[..i].iter().rev().map(|t| t.raw(src));
            let mut before = before.skip_while(|raw| matches!(*raw, "const" | "override" | "final"));
            let last = before.next();
            last == Some(")") || before.next() == Some(":") && before.next() == Some(")")
        }
        raw => matches!(raw, "return" | "discard" | "if" | "for" | "while" | "do" | "switch"),
    })
}

impl Statement {
    fn at(start: usize) -> Self {
        Self { start, call: None, assigned: false }
    }

    /// Takes the next token. Returns the place that cannot be read, if this token shows one.
    fn take(&mut self, toks: &[Tok], i: usize, close: Option<usize>, lang: FamilyKind, src: &str) -> Option<usize> {
        let raw = toks[i].raw(src);
        let call = self.call.filter(|_| !self.assigned);
        let after_call = call.is_some() && toks[i - 1].raw(src) == ")";
        match raw {
            "}" => Some(i),
            "{" | "(" if close.is_none() => Some(i),
            // Nobody looks into these braces again.
            "{" => call.or_else(|| {
                let word = toks[self.start].raw(src).to_ascii_lowercase();
                let is_data = matches!(word.as_str(), "struct" | "class" | "enum" | "pass") || word.starts_with("technique");
                // Behind a call the word belongs to a place that is counted already.
                let is_counted = self.start > 0 && toks[self.start - 1].raw(src) == ")";
                let is_head = !is_counted && self.start + 1 == i && toks[self.start].kind == TokKind::Ident && !is_data;
                (is_head || may_hold_function(&toks[i + 1..close?], src)).then_some(self.start)
            }),
            ";" => call.filter(|&call| call == self.start),
            "=" => {
                // Behind `template` it is the default of a parameter.
                self.assigned = toks[self.start].raw(src) != "template";
                None
            }
            "(" => {
                let name = i.checked_sub(1).filter(|&at| at >= self.start && (toks[at].kind == TokKind::Ident || toks[at].raw(src) == ">"));
                let is_macro = |at: &usize| {
                    let raw = toks[*at].raw(src);
                    !matches!(raw, "register" | "packoffset") && !is_kept_kw(lang, raw) && !declares_data(raw)
                };
                self.call = self.call.or(name.filter(is_macro));
                None
            }
            "const" | "override" | "final" => None,
            _ if after_call && toks[i].kind == TokKind::Ident => {
                *self = Self::at(i);
                call
            }
            _ => None,
        }
    }
}

pub(crate) fn extract_brace_functions(lang: FamilyKind, code: &[Tok], src: &str) -> Vec<RawFunc> {
    find_functions(lang, code, src).functions.into_iter().map(|(function, _)| function).collect()
}

pub(crate) fn find_functions(lang: FamilyKind, code: &[Tok], src: &str) -> Found {
    let allow_arrow = lang == FamilyKind::JsTs;
    let allow_c_style_defs = matches!(lang, FamilyKind::Cpp | FamilyKind::CSharp | FamilyKind::JsTs) || is_c_shader(lang);
    let split_on_newline = matches!(lang, FamilyKind::JsTs | FamilyKind::Swift | FamilyKind::Kotlin);

    let n = code.len();
    let ends = delim_ends(code, src);
    let mut functions: Vec<(RawFunc, u32)> = Vec::new();
    let mut unread = Vec::new();
    let mut seen: FxHashMap<String, u32> = FxHashMap::default();
    let mut deferred: Vec<(String, String, &[Tok], u32, usize)> = Vec::new();

    let mut record = |scope_str: &str, name: &str, body: &[Tok], line: u32, last: usize| {
        let base = if scope_str.is_empty() { format!("::{name}") } else { format!("::{scope_str}::{name}") };
        let cnt = seen.entry(base.clone()).or_insert(0);
        *cnt += 1;
        let sym = if *cnt > 1 { format!("{base}#{cnt}") } else { base };
        let stmts: Vec<StmtFact> = split_brace_stmts(body, lang, split_on_newline, src)
            .into_iter()
            .map(|seg| statement_fact(&seg, lang, src))
            .collect();
        let function = RawFunc { symbol: sym, line, body_tokens: body.len() as u32, stmts };
        functions.push((function, code[last.min(n - 1)].line));
    };

    type ScopeFrame = (usize, usize, usize, bool, usize);
    let mut scope: Vec<String> = Vec::new();
    let mut stack: Vec<ScopeFrame> = vec![(0, 0, n, false, 0)];
    let mut type_heads = Walks::default();
    let (mut keyword_heads, mut arrow_heads) = (Walks::default(), Walks::default());
    // Shared across scopes so nested unclosed types never rescan failed generics or RHS statements.
    let (mut no_semi_starts, mut failed_generics, mut loose_angles) =
        (FxHashSet::default(), FxHashSet::default(), FxHashSet::default());

    while let Some((mut i, lo, hi, in_type, depth)) = stack.pop() {
        let ctx = BodyContext { toks: code, ends: &ends, hi, lang, src };
        scope.truncate(depth);
        let mut statement = Statement::at(i);
        while i < hi {
            let tok = code[i];
            let raw = tok.raw(src);
            let prev_raw = if i > lo { code[i - 1].raw(src) } else { "" };

            if is_c_shader(lang) {
                let close = usize::try_from(ends[i]).ok().filter(|&close| close < hi);
                unread.extend(statement.take(code, i, close, lang, src));
                // Only the scopes of types and the bodies of functions hold functions.
                let next = close.map_or(i + 1, |close| close + 1);
                if matches!(raw, ";" | "{" | "}") || raw == "[" && statement.start == i {
                    statement = Statement::at(next);
                }
                if close.is_some() {
                    i = next;
                    continue;
                }
            }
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
                if let Some((cname, j)) = parse_type_decl_header(ctx, i, &mut type_heads, &mut failed_generics, &mut loose_angles) {
                    let close_c = if ends[j] >= 0 { (ends[j] as usize).min(hi) } else { hi };
                    stack.push((close_c + 1, lo, hi, in_type, depth));
                    stack.push((j + 1, j + 1, close_c, !matches!(raw, "namespace" | "enum"), depth + 1));
                    scope.push(cname.to_string());
                    statement = Statement::at(j);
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
                    let (nm, nj) = kt_fun_header(code, &ends, j, hi, &mut loose_angles, src);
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
                            record(&sc, fname, &code[j + 1..end], tok.line, end - 1);
                        }
                        i = end;
                        continue;
                    }
                } else {
                    if j < hi && code[j].raw(src) == "<" {
                        j = after_generic_params(code, j, hi, false, Some(&mut loose_angles), src);
                    }
                    if j < hi && code[j].kind == TokKind::Ident {
                        fname = code[j].raw(src);
                        j += 1;
                    } else {
                        fname = "anon";
                    }
                    j = keyword_header_end(ctx, &mut keyword_heads, j, false);
                }
                if j < hi && code[j].raw(src) == "{" {
                    let close_c = delim_close(code, j, &ends);
                    let sc = scope.join("::");
                    record(&sc, fname, slice_safe(code, j + 1, close_c.min(hi)), tok.line, close_c);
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
                    let close_p = delim_close(code, j, &ends);
                    let mut k = close_p + 1;
                    if k < hi && code[k].raw(src) == ":" {
                        k = keyword_header_end(ctx, &mut arrow_heads, k + 1, true);
                    }
                    if k + 1 < hi && code[k].raw(src) == "=>" && code[k + 1].raw(src) == "{" {
                        let close_c = delim_close(code, k + 1, &ends);
                        let sc = scope.join("::");
                        record(&sc, fname, slice_safe(code, k + 2, close_c.min(hi)), code[i - 1].line, close_c);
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
                        deferred.push((sc, name, body_toks, tok.line, close_c));
                    } else {
                        record(&sc, &name, body_toks, tok.line, close_c);
                    }
                    i = close_c + 1;
                    statement = Statement::at(i);
                    continue;
                }
            }

            i += 1;
        }
        unread.extend(statement.call.filter(|_| !statement.assigned));
    }

    for (sc, name, body, line, last) in deferred {
        record(&sc, &name, body, line, last);
    }
    Found { functions, unread: unread.into_iter().map(|i: usize| code[i]).collect() }
}

// ---------------------------------------------------------------------------
// Rust #[cfg(test)] stripping, functions, allows, and imports (rust.py)
// ---------------------------------------------------------------------------

