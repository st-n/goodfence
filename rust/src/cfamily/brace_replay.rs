#![forbid(unsafe_code)]

//! JS/TS `BraceReplay`, dialect-aware site extraction (`.ts` vs `.tsx` `QA-M1-3`), and TS expression/type helpers.

use crate::cfamily::jsts_bindings::js_declarations;
use crate::cfamily::jsts_types::{JsGroups, is_js_as_type_stop, js_type_position, js_value_end};
use crate::cfamily::lex::{JsRole, Tok, TokKind};
use crate::facts_types::{BodyFact, DirectiveFact, ImportFact, LangDialect, ParseErrorFact};
use rustc_hash::FxHashMap;
use crate::cfamily::lex_literals::hex_val;
pub use crate::cfamily::lex_literals::js_identifier;
pub use crate::cfamily::tokens::delim_ends;

/// Mirrors `goodfence.langs._cfamily.BraceReplay`: collects per-file extraction results in frontend order.
#[derive(Clone, Debug, Default)]
pub struct BraceReplay {
    pub bodies: Vec<(String, BodyFact)>,
    pub token_counts: FxHashMap<String, u32>,
    pub macro_counts: FxHashMap<String, u32>,
    pub directives: Vec<(String, DirectiveFact)>,
}

impl BraceReplay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(
        &mut self,
        rel_path: &str,
        token_count: u32,
        macro_count: u32,
        bodies: &[BodyFact],
        directives: &[DirectiveFact],
    ) {
        for b in bodies {
            self.bodies.push((rel_path.to_string(), b.clone()));
        }
        self.token_counts.insert(rel_path.to_string(), token_count);
        self.macro_counts.insert(rel_path.to_string(), macro_count);
        for d in directives {
            self.directives.push((rel_path.to_string(), d.clone()));
        }
    }
}

pub fn js_literal(tok: Tok, src: &str) -> Option<String> {
    if tok.kind != TokKind::Str {
        return None;
    }
    let raw = tok.slice(src);
    if raw.len() < 2 {
        return None;
    }
    let b = raw.as_bytes();
    let q = b[0];
    if q != b[raw.len() - 1] || !matches!(q, b'"' | b'\'' | b'`') {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    if q == b'`' && has_unescaped_template_hole(inner) {
        return None;
    }
    let mut out = String::with_capacity(inner.len());
    let ib = inner.as_bytes();
    let mut i = 0;
    while i < ib.len() {
        if ib[i] == b'\\' {
            let nxt = *ib.get(i + 1)?;
            match nxt {
                b'\n' => {
                    i += 2;
                    continue;
                }
                b'b' => {
                    out.push('\x08');
                    i += 2;
                    continue;
                }
                b'f' => {
                    out.push('\x0c');
                    i += 2;
                    continue;
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                b'v' => {
                    out.push('\x0b');
                    i += 2;
                    continue;
                }
                b'\r' => {
                    i += 2 + usize::from(ib.get(i + 2) == Some(&b'\n'));
                    continue;
                }
                b'0'..=b'7' => {
                    let mut end = i + 2;
                    let max = i + if nxt < b'4' { 4 } else { 3 };
                    while end < max && matches!(ib.get(end), Some(b'0'..=b'7')) {
                        end += 1;
                    }
                    if q == b'`' && &inner[i + 1..end] != "0" {
                        return None;
                    }
                    out.push(u8::from_str_radix(&inner[i + 1..end], 8).ok()? as char);
                    i = end;
                    continue;
                }
                b'x' if i + 4 <= ib.len() && ib[i + 2].is_ascii_hexdigit() && ib[i + 3].is_ascii_hexdigit() => {
                    let v = (hex_val(ib[i + 2]) << 4) | hex_val(ib[i + 3]);
                    out.push(char::from_u32(v)?);
                    i += 4;
                    continue;
                }
                b'u' if i + 2 < ib.len() && ib[i + 2] == b'{' => {
                    let mut j = i + 3;
                    let mut v: u32 = 0;
                    let mut cnt = 0;
                    while j < ib.len() && ib[j].is_ascii_hexdigit() {
                        v = v.checked_mul(16)?.checked_add(hex_val(ib[j]))?;
                        cnt += 1;
                        j += 1;
                    }
                    if cnt > 0 && j < ib.len() && ib[j] == b'}' {
                        out.push(char::from_u32(v)?);
                        i = j + 1;
                        continue;
                    }
                    return None;
                }
                b'u' if i + 6 <= ib.len() && ib[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit) => {
                    let v = (hex_val(ib[i + 2]) << 12)
                        | (hex_val(ib[i + 3]) << 8)
                        | (hex_val(ib[i + 4]) << 4)
                        | hex_val(ib[i + 5]);
                    // Handle surrogate pair if followed by another \uXXXX
                    if (0xD800..=0xDBFF).contains(&v)
                        && i + 12 <= ib.len()
                        && ib[i + 6] == b'\\'
                        && ib[i + 7] == b'u'
                        && ib[i + 8..i + 12].iter().all(u8::is_ascii_hexdigit)
                    {
                        let lo = (hex_val(ib[i + 8]) << 12)
                            | (hex_val(ib[i + 9]) << 8)
                            | (hex_val(ib[i + 10]) << 4)
                            | hex_val(ib[i + 11]);
                        if (0xDC00..=0xDFFF).contains(&lo) {
                            let cp = 0x10000 + (((v - 0xD800) << 10) | (lo - 0xDC00));
                            out.push(char::from_u32(cp)?);
                            i += 12;
                            continue;
                        }
                    }
                    out.push(char::from_u32(v)?);
                    i += 6;
                    continue;
                }
                b'u' | b'x' => return None,
                _ => {
                    let ch = inner[i + 1..].chars().next()?;
                    if !matches!(ch, '\u{2028}' | '\u{2029}') {
                        out.push(ch);
                    }
                    i += 1 + ch.len_utf8();
                    continue;
                }
            }
        }
        let ch = inner[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

pub(super) fn has_unescaped_template_hole(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'$' && i + 1 < b.len() && b[i + 1] == b'{' {
            return true;
        }
        i += 1;
    }
    false
}

pub fn js_angle_ends(toks: &[Tok], ends: &[isize], src: &str) -> FxHashMap<usize, usize> {
    let mut groups: Vec<(usize, Vec<usize>)> = vec![(toks.len(), Vec::new())];
    let mut angles = FxHashMap::default();
    for (i, tok) in toks.iter().enumerate() {
        if i == groups.last().unwrap().0 {
            groups.pop();
            continue;
        }
        if ends[i] >= 0 {
            groups.push((ends[i] as usize, Vec::new()));
        } else {
            let openings = &mut groups.last_mut().unwrap().1;
            let raw = tok.raw(src);
            if raw == "<" {
                openings.push(i);
            } else if matches!(raw, ">" | ">>" | ">>>") && openings.len() >= raw.len() {
                for _ in 0..raw.len() {
                    if let Some(o) = openings.pop() {
                        angles.insert(o, i + 1);
                    }
                }
            } else if matches!(raw, ";" | "&&" | "||" | "==" | "!=" | "===" | "!==") {
                openings.clear();
            }
        }
    }
    angles
}

pub fn js_angle_opens(angles: &FxHashMap<usize, usize>) -> FxHashMap<usize, usize> {
    let mut opens: FxHashMap<usize, usize> = FxHashMap::default();
    for (&lo, &hi) in angles {
        let e = opens.entry(hi - 1).or_insert(lo);
        if lo < *e {
            *e = lo;
        }
    }
    opens
}

fn is_js_as_prev_stop(s: &str) -> bool {
    matches!(
        s,
        "+" | "-" | "*" | "/" | "%" | "**" | "&&" | "||" | "??" | "==" | "!=" | "===" | "!=="
            | "?" | ":" | "in" | "instanceof"
    )
}

fn js_prev_stmt_ended(
    toks: &[Tok],
    angles: &FxHashMap<usize, usize>,
    opening: usize,
    typescript: bool,
    src: &str,
) -> bool {
    let before = toks[opening - 1];
    if before.line == toks[opening].line {
        return false;
    }
    let prev_member = opening >= 2 && matches!(toks[opening - 2].raw(src), "." | "?." | "#");
    let braw = before.raw(src);
    if matches!(braw, "break" | "continue" | "debugger") && !prev_member {
        return true;
    }
    if opening >= 2
        && before.kind == TokKind::Str
        && matches!(toks[opening - 2].raw(src), "import" | "from")
        && !(opening >= 3 && matches!(toks[opening - 3].raw(src), "." | "?." | "#"))
    {
        return true;
    }
    if opening >= 2
        && toks[opening - 2].line == before.line
        && matches!(toks[opening - 2].raw(src), "break" | "continue")
        && !(opening >= 3 && matches!(toks[opening - 3].raw(src), "." | "?." | "#"))
    {
        return true;
    }
    let mut angle_open: FxHashMap<usize, usize> = FxHashMap::default();
    if typescript && !angles.is_empty() {
        for (&open_a, &after_a) in angles {
            if after_a - 1 < opening {
                let e = angle_open.entry(after_a - 1).or_insert(open_a);
                if open_a < *e {
                    *e = open_a;
                }
            }
        }
    }
    let mut k = opening as isize - 1;
    let mut depth = 0usize;
    let mut saw_comma = false;
    let mut has_eq = false;
    let mut can_as = true;
    let mut head: &str = "";
    let mut head_idx: isize = -1;
    while k >= 0 {
        let ku = k as usize;
        if ku < opening - 1 && depth == 0 && toks[ku].line < toks[ku + 1].line {
            let prev_cont = matches!(
                toks[ku].raw(src),
                "," | "=" | ":" | "|" | "&" | "as" | "satisfies" | "extends" | "?" | "+" | "-"
                    | "*" | "/" | "%" | "**" | "&&" | "||" | "??" | "=>" | "." | "?."
            );
            let curr_cont = matches!(toks[ku + 1].raw(src), "|" | "&" | "as" | "satisfies" | "extends" | "?" | ":" | "." | "?.");
            if !prev_cont && !curr_cont {
                break;
            }
        }
        if depth == 0
            && let Some(&ao) = angle_open.get(&ku) {
                k = ao as isize - 1;
                continue;
            }
        let raw = toks[ku].raw(src);
        if matches!(raw, ")" | "]" | "}") {
            depth += 1;
        } else if matches!(raw, "(" | "[" | "{") {
            if depth == 0 {
                break;
            }
            depth -= 1;
        } else if depth == 0 {
            if raw == ";" || (raw == ":" && matches!(head, "let" | "var" | "const" | "import" | "type" | "declare")) {
                break;
            }
            if raw == "," {
                saw_comma = true;
                can_as = false;
            } else if raw == "=" && !saw_comma {
                has_eq = true;
                can_as = false;
            } else if is_js_as_prev_stop(raw) {
                can_as = false;
            } else if typescript
                && can_as
                && matches!(raw, "as" | "satisfies")
                && !(ku > 0 && matches!(toks[ku - 1].raw(src), "." | "?." | "#"))
            {
                return true;
            }
            if raw != "export" {
                head = raw;
                head_idx = k;
            }
        }
        k -= 1;
    }
    if head == "import" && (head_idx as usize) + 1 < opening && !matches!(toks[head_idx as usize + 1].raw(src), "(" | ".") {
        return true;
    }
    if typescript
        && matches!(head, "type" | "declare")
        && (head_idx as usize) + 1 < opening
        && toks[head_idx as usize + 1].kind == TokKind::Ident
    {
        return true;
    }
    matches!(head, "let" | "var" | "const") && !has_eq
}

struct JsCalls<'a> {
    toks: &'a [Tok],
    groups: &'a JsGroups<'a>,
    typescript: bool,
    assertions: bool,
    src: &'a str,
}

fn js_callee_span(calls: &JsCalls<'_>, mut start: usize, mut after: usize) -> (usize, usize) {
    let JsCalls { toks, groups, typescript, assertions, src } = *calls;
    let (ends, angles) = (groups.ends, groups.angles);
    while after < toks.len() {
        if typescript && toks[after].js_role == JsRole::NonNull {
            after += 1;
            continue;
        }
        if assertions && start > 0 && matches!(toks[start - 1].raw(src), ">" | ">>" | ">>>") {
            let prefix = angles
                .iter()
                .filter(|&(_, &hi)| hi == start)
                .map(|(&lo, _)| lo)
                .min();
            if let Some(p) = prefix
                && p > 0
                    && (matches!(toks[p - 1].raw(src), "(" | ">" | ">>" | ">>>")
                        || (p >= 2 && toks[p - 1].raw(src) == "," && toks[p - 2].raw(src) == "0"))
                {
                    start = p;
                    continue;
                }
        }
        let mut opening = start as isize - 1;
        if opening >= 2 && toks[opening as usize].raw(src) == "," && toks[(opening - 1) as usize].raw(src) == "0" {
            opening -= 2;
        }
        if opening < 0 {
            break;
        }
        let ou = opening as usize;
        if toks[ou].raw(src) != "(" || ends[ou] < after as isize {
            break;
        }
        let close = ends[ou] as usize;
        if typescript && matches!(toks[after].raw(src), "as" | "satisfies") {
            after += 1;
            let mut saw_extends = false;
            let mut cond = 0usize;
            while after < close {
                let raw = toks[after].raw(src);
                if raw == "extends" {
                    saw_extends = true;
                } else if raw == "?" && saw_extends {
                    saw_extends = false;
                    cond += 1;
                } else if raw == ":" && cond > 0 {
                    cond -= 1;
                } else if !angles.contains_key(&after) && is_js_as_type_stop(raw) {
                    break;
                }
                after = angles.get(&after).copied().unwrap_or_else(|| (after as isize).max(ends[after]) as usize + 1);
            }
            if cond > 0 {
                break;
            }
        }
        if after != close {
            break;
        }
        if ou > 0 {
            let before = toks[ou - 1];
            let braw = before.raw(src);
            if braw == "?."
                || (!matches!(braw, "else" | "do" | "return" | "throw" | "case")
                    && before.js_role != JsRole::ControlClose
                    && (braw != "}" || before.js_role == JsRole::ExprClose)
                    && !js_prev_stmt_ended(toks, angles, ou, typescript, src)
                    && js_value_end(toks, 0, ou - 1, src))
            {
                break;
            }
        }
        start = ou;
        after = close + 1;
    }
    (start, after)
}

fn js_import_type_literal(toks: &[Tok], ends: &[isize], i: usize, src: &str) -> Option<String> {
    if i + 3 >= toks.len() || toks[i + 1].raw(src) != "(" {
        return None;
    }
    let lit = js_literal(toks[i + 2], src)?;
    let mut j = i + 3;
    if j < toks.len() && toks[j].raw(src) == "," && j + 1 < toks.len() && toks[j + 1].raw(src) == "{" && ends[j + 1] > j as isize {
        j = ends[j + 1] as usize + 1;
        if j < toks.len() && toks[j].raw(src) == "," {
            j += 1;
        }
    }
    if ends[i + 1] == j as isize { Some(lit) } else { None }
}

fn all_brace_specifiers_type_only(inner: &[Tok], src: &str) -> bool {
    let mut items: Vec<&[Tok]> = Vec::new();
    let mut start = 0;
    for (idx, tok) in inner.iter().enumerate() {
        if tok.raw(src) == "," {
            if idx > start {
                items.push(&inner[start..idx]);
            }
            start = idx + 1;
        }
    }
    if start < inner.len() {
        items.push(&inner[start..]);
    }
    if items.is_empty() {
        return false;
    }
    items.iter().all(|it| {
        it.len() >= 2
            && it[0].kind == TokKind::Ident
            && it[0].raw(src) == "type"
            && (it[1].raw(src) != "as" || it.len() != 3)
    })
}

fn js_static(toks: &[Tok], ends: &[isize], i: usize, importing: bool, src: &str) -> Option<(Tok, bool)> {
    let n = toks.len();
    let mut j = i + 1;
    if j >= n {
        return None;
    }
    if importing && toks[j].kind == TokKind::Str {
        return Some((toks[j], false));
    }
    let mut type_only = toks[j].raw(src) == "type" && j + 1 < n && !matches!(toks[j + 1].raw(src), "from" | ",");
    if type_only {
        j += 1;
    }
    let has_default = importing && j < n && toks[j].kind == TokKind::Ident;
    if has_default {
        j += 1;
        if j < n && toks[j].raw(src) == "," {
            j += 1;
        }
    }
    if j < n && toks[j].raw(src) == "{" && ends[j] >= 0 {
        let end = ends[j] as usize;
        if !has_default && all_brace_specifiers_type_only(&toks[j + 1..end], src) {
            type_only = true;
        }
        j = end + 1;
    } else if j < n && toks[j].raw(src) == "*" {
        j += if j + 2 < n && toks[j + 1].raw(src) == "as" { 3 } else { 1 };
    } else if !importing {
        return None;
    }
    if j + 1 < n && toks[j].raw(src) == "from" && toks[j + 1].kind == TokKind::Str {
        return Some((toks[j + 1], type_only));
    }
    None
}

fn js_loader_call(calls: &JsCalls<'_>, i: usize, name: &str) -> Option<(&'static str, usize)> {
    let (toks, angles, src) = (calls.toks, calls.groups.angles, calls.src);
    let mut start = i;
    let mut opening = i + 1;
    let mut loader = match name {
        "import" => {
            return if opening < toks.len() && toks[opening].raw(src) == "(" {
                Some(("dynamic-import", opening))
            } else {
                None
            };
        }
        "export" => return None,
        "require" => "require",
        "module" => "module",
        _ => return None,
    };
    if loader == "module" {
        let (ns, no) = js_callee_span(calls, start, opening);
        start = ns;
        opening = no;
        if opening + 1 >= toks.len()
            || !matches!(toks[opening].raw(src), "." | "?.")
            || js_identifier(toks[opening + 1].raw(src)) != "require"
        {
            return None;
        }
        loader = "module.require";
        opening += 2;
    }
    let (_, mut op) = js_callee_span(calls, start, opening);
    if op < toks.len() && toks[op].raw(src) == "?." {
        op += 1;
    }
    if let Some(&after_a) = angles.get(&op) {
        op = after_a;
    }
    if op < toks.len() && toks[op].raw(src) == "(" { Some((loader, op)) } else { None }
}

/// Extract JS/JSX/TS/TSX imports and loader calls with strict `.ts` vs `.tsx` dialect parity (`QA-M1-3`).
pub fn extract_jsts_imports(
    src: &str,
    code: &[Tok],
    holes: &[Vec<Tok>],
    dialect: LangDialect,
) -> (Vec<ImportFact>, Vec<ParseErrorFact>) {
    let typescript = matches!(dialect, LangDialect::TypeScript | LangDialect::Tsx);
    let assertions = dialect == LangDialect::TypeScript; // `<T>expr` is JSX in .tsx, assertion in .ts!
    let mut imports = Vec::new();
    let mut errors = Vec::new();

    let streams = std::iter::once(code).chain(holes.iter().filter(|h| !h.is_empty()).map(Vec::as_slice));
    for stream in streams {
        let ends = delim_ends(stream, src);
        let angles = if typescript { js_angle_ends(stream, &ends, src) } else { FxHashMap::default() };
        let opens: FxHashMap<usize, usize> = ends
            .iter()
            .enumerate()
            .filter_map(|(idx, &end)| if end >= 0 { Some((end as usize, idx)) } else { None })
            .collect();
        let angle_opens = js_angle_opens(&angles);
        let groups = JsGroups { ends: &ends, angles: &angles, opens: &opens, angle_opens: &angle_opens };
        let calls = JsCalls { toks: stream, groups: &groups, typescript, assertions, src };
        let declarations = js_declarations(stream, &groups, typescript, src);

        for (i, &tok) in stream.iter().enumerate() {
            if tok.kind != TokKind::Ident {
                continue;
            }
            let ident = js_identifier(tok.raw(src));
            if !matches!(ident.as_ref(), "import" | "export" | "require" | "module") {
                continue;
            }
            if declarations.contains(&i) || (i > 0 && matches!(stream[i - 1].raw(src), "." | "?." | "#")) {
                continue;
            }
            if ident == "import" && typescript
                && let Some(lit) = js_import_type_literal(stream, &ends, i, src)
                && js_type_position(stream, &groups, i, true, src)
            {
                imports.push(ImportFact {
                    raw_spec: lit,
                    kind: "import".into(),
                    line: tok.line,
                    is_type_only: true,
                });
                continue;
            }
            if let Some((loader, opening)) = js_loader_call(&calls, i, &ident) {
                let close = ends[opening];
                if close < 0 {
                    errors.push(ParseErrorFact {
                        cause: "jsts-loader-syntax".to_string(),
                        line: tok.line,
                        rule: String::new(),
                        detail: String::new(),
                    });
                    continue;
                }
                let close_u = close as usize;
                let mut j = opening + 1;
                let mut stop = close_u;
                while j < close_u {
                    if stream[j].raw(src) == "," {
                        stop = j;
                        break;
                    }
                    j = (j as isize).max(ends[j]) as usize + 1;
                }
                let args = &stream[opening + 1..stop];
                let spec = if args.len() == 1 {
                    js_literal(args[0], src).unwrap_or_else(|| args[0].slice(src).to_string())
                } else {
                    args.iter().map(|t| t.slice(src)).collect::<Vec<_>>().join(" ")
                };
                imports.push(ImportFact {
                    raw_spec: spec,
                    kind: loader.into(),
                    line: tok.line,
                    is_type_only: false,
                });
            } else if matches!(ident.as_ref(), "import" | "export")
                && let Some((arg, type_only)) = js_static(stream, &ends, i, ident == "import", src) {
                    let spec = js_literal(arg, src).unwrap_or_else(|| arg.raw(src).to_string());
                    imports.push(ImportFact {
                        raw_spec: spec,
                        kind: ident.as_ref().into(),
                        line: tok.line,
                        is_type_only: type_only,
                    });
                }
        }
    }
    (imports, errors)
}
