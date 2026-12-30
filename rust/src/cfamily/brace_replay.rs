#![forbid(unsafe_code)]

//! JS/TS `BraceReplay`, dialect-aware site extraction (`.ts` vs `.tsx` `QA-M1-3`), and TS expression/type helpers.

use crate::cfamily::jsts_bindings::{js_bindings, js_static};
use crate::cfamily::jsts_shadow::{
    compact_json_pairs, js_computed, js_indirect_call, js_loader_names, js_streams, tok_kind_name,
};
use crate::cfamily::jsts_types::{JsGroups, js_type_position, js_value_end};
use crate::cfamily::lang_rules::is_js_as_type_stop;
use crate::cfamily::lex::{JsRole, Tok, TokKind};
use crate::facts_types::{
    BodyFact, DirectiveFact, ImportFact, ImportKind, ImportScope, LangDialect, ParseErrorFact,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::RefCell;
pub use crate::cfamily::lex_literals::js_identifier;
pub use crate::cfamily::tokens::{delim_ends, js_literal};
pub(crate) use super::directives::{cfamily_active_signatures, scan_skips};
pub(crate) use super::statements::canon_ident;
pub(crate) use super::tokens::contains_reproducer_ci;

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

#[derive(Clone, Copy)]
struct PrevStmt {
    hit_as: bool,
    has_eq: bool,
    head_idx: isize,
}

impl PrevStmt {
    const EMPTY: Self = Self { hit_as: false, has_eq: false, head_idx: -1 };
}

enum PrevStep {
    Skip,
    Token { idx: usize, is_as: bool, is_stop_as: bool, is_comma: bool, is_eq: bool, is_export: bool },
}

struct PrevStmtCache {
    match_open: Vec<isize>,
    memo: Vec<[Option<PrevStmt>; 2]>,
}

impl PrevStmtCache {
    fn new(toks: &[Tok], src: &str) -> Self {
        let mut match_open = vec![-1isize; toks.len()];
        let mut stack = Vec::new();
        for (idx, tok) in toks.iter().enumerate() {
            match tok.raw(src) {
                "(" | "[" | "{" => stack.push(idx),
                ")" | "]" | "}" => {
                    if let Some(open) = stack.pop() {
                        match_open[idx] = open as isize;
                    }
                }
                _ => {}
            }
        }
        Self { match_open, memo: vec![[None; 2]; toks.len()] }
    }
}

fn js_prev_stmt_ended(calls: &JsCalls<'_>, opening: usize) -> bool {
    let JsCalls { toks, groups, typescript, src, .. } = *calls;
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
    let mut cache_ref = calls.prev_stmt.borrow_mut();
    let cache = cache_ref.get_or_insert_with(|| PrevStmtCache::new(toks, src));
    let mut k = opening as isize - 1;
    let mut head_decl = false;
    let mut tail = PrevStmt::EMPTY;
    let mut path: Vec<(Option<(usize, usize)>, PrevStep)> = Vec::new();
    while k >= 0 {
        let ku = k as usize;
        let slot = (ku < opening - 1).then_some((ku, usize::from(head_decl)));
        if let Some((sk, sd)) = slot
            && let Some(hit) = cache.memo[sk][sd]
        {
            tail = hit;
            break;
        }
        if ku < opening - 1 && toks[ku].line < toks[ku + 1].line {
            let prev_cont = matches!(
                toks[ku].raw(src),
                "," | "=" | ":" | "|" | "&" | "as" | "satisfies" | "extends" | "?" | "+" | "-"
                    | "*" | "/" | "%" | "**" | "&&" | "||" | "??" | "=>" | "." | "?."
            );
            let curr_cont = matches!(toks[ku + 1].raw(src), "|" | "&" | "as" | "satisfies" | "extends" | "?" | ":" | "." | "?.");
            if !prev_cont && !curr_cont {
                if let Some((sk, sd)) = slot {
                    cache.memo[sk][sd] = Some(PrevStmt::EMPTY);
                }
                break;
            }
        }
        if typescript && let Some(&ao) = groups.angle_opens.get(&ku) {
            path.push((slot, PrevStep::Skip));
            k = ao as isize - 1;
            continue;
        }
        let raw = toks[ku].raw(src);
        if matches!(raw, ")" | "]" | "}") {
            let open = cache.match_open[ku];
            if open < 0 {
                if let Some((sk, sd)) = slot {
                    cache.memo[sk][sd] = Some(PrevStmt::EMPTY);
                }
                break;
            }
            path.push((slot, PrevStep::Skip));
            k = open - 1;
            continue;
        }
        if matches!(raw, "(" | "[" | "{" | ";") || (raw == ":" && head_decl) {
            if let Some((sk, sd)) = slot {
                cache.memo[sk][sd] = Some(PrevStmt::EMPTY);
            }
            break;
        }
        let is_comma = raw == ",";
        let is_eq = raw == "=";
        let is_stop_as = is_comma || is_eq || is_js_as_prev_stop(raw);
        let is_as = !is_stop_as
            && typescript
            && matches!(raw, "as" | "satisfies")
            && !(ku > 0 && matches!(toks[ku - 1].raw(src), "." | "?." | "#"));
        let is_export = raw == "export";
        if !is_export {
            head_decl = matches!(raw, "let" | "var" | "const" | "import" | "type" | "declare");
        }
        path.push((slot, PrevStep::Token { idx: ku, is_as, is_stop_as, is_comma, is_eq, is_export }));
        k -= 1;
    }
    let mut res = tail;
    for (slot, step) in path.into_iter().rev() {
        if let PrevStep::Token { idx, is_as, is_stop_as, is_comma, is_eq, is_export } = step {
            res = PrevStmt {
                hit_as: is_as || (!is_stop_as && res.hit_as),
                has_eq: if is_comma { false } else if is_eq { true } else { res.has_eq },
                head_idx: if res.head_idx >= 0 { res.head_idx } else if !is_export { idx as isize } else { -1 },
            };
        }
        if let Some((sk, sd)) = slot {
            cache.memo[sk][sd] = Some(res);
        }
    }
    if res.hit_as {
        return true;
    }
    let head = if res.head_idx >= 0 { toks[res.head_idx as usize].raw(src) } else { "" };
    if head == "import" && (res.head_idx as usize) + 1 < opening && !matches!(toks[res.head_idx as usize + 1].raw(src), "(" | ".") {
        return true;
    }
    if typescript
        && matches!(head, "type" | "declare")
        && (res.head_idx as usize) + 1 < opening
        && toks[res.head_idx as usize + 1].kind == TokKind::Ident
    {
        return true;
    }
    matches!(head, "let" | "var" | "const") && !res.has_eq
}

struct JsCalls<'a> {
    toks: &'a [Tok],
    groups: &'a JsGroups<'a>,
    typescript: bool,
    assertions: bool,
    src: &'a str,
    prev_stmt: RefCell<Option<PrevStmtCache>>,
}

fn js_callee_span(calls: &JsCalls<'_>, mut start: usize, mut after: usize) -> (usize, usize) {
    let JsCalls { toks, groups, typescript, assertions, src, .. } = *calls;
    let (ends, angles) = (groups.ends, groups.angles);
    while after < toks.len() {
        if typescript && toks[after].js_role == JsRole::NonNull {
            after += 1;
            continue;
        }
        if assertions && start > 0 && matches!(toks[start - 1].raw(src), ">" | ">>" | ">>>") {
            let prefix = groups.angle_opens.get(&(start - 1)).copied();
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
                    && !js_prev_stmt_ended(calls, ou)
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

/// What one import or loader call asks for.
#[derive(Default)]
struct JsRequest {
    spec: String,
    /// The tokens of a request that is no literal.
    argument: String,
    type_only: bool,
    /// The loader has another meaning in this scope.
    uncertain: bool,
    /// Layers see every import. The dependency graph leaves out type-only imports, which the compiler erases, and
    /// `import()`, which resolves after the module has loaded.
    graph: bool,
}

fn js_import(at: Tok, kind: &str, request: JsRequest) -> ImportFact {
    let mut kind = ImportKind::from(kind);
    if !request.graph {
        kind.scope = ImportScope::LayerOnly;
    }
    kind.argument = request.argument;
    kind.uncertain = request.uncertain;
    kind.position = Some(at.start as u32);
    ImportFact { raw_spec: request.spec, kind, line: at.line, is_type_only: request.type_only }
}

/// The module that the compiler loads for the markup of a file, although no statement asks for it. A comment can name
/// the package. Without one the settings of the compiler decide, so the request has no text.
pub(crate) fn jsx_import(toks: &[Tok], code: &[Tok], src: &str) -> Option<ImportFact> {
    let markup = code.iter().find(|tok| tok.js_role == JsRole::JsxClose)?;
    let named = |tok: &Tok| {
        let comment = tok.slice(src).strip_prefix("/*")?.strip_suffix("*/")?;
        comment.split_once("@jsxImportSource ")?.1.split_whitespace().next().map(str::to_owned)
    };
    let spec = toks.iter().filter(|tok| tok.kind == TokKind::Comment).find_map(named).unwrap_or_default();
    let mut import = js_import(*markup, "jsx", JsRequest { spec, ..JsRequest::default() });
    // The settings of the compiler complete its name.
    import.kind.scope = ImportScope::Computed;
    Some(import)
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
    let mut sorted_holes: Vec<&[Tok]> = holes
        .iter()
        .filter(|h| !h.is_empty())
        .map(Vec::as_slice)
        .collect();
    sorted_holes.sort_by_key(|h| h[0].start);
    let mut inherited: FxHashMap<usize, u8> = FxHashMap::default();
    let mut names = FxHashSet::default();

    for js_stream in js_streams(code, holes, src) {
        let hole = js_stream.template.is_some();
        let stream = js_stream.toks;
        let ends = delim_ends(stream, src);
        let angles = if typescript { js_angle_ends(stream, &ends, src) } else { FxHashMap::default() };
        let opens: FxHashMap<usize, usize> = ends
            .iter()
            .enumerate()
            .filter_map(|(idx, &end)| if end >= 0 { Some((end as usize, idx)) } else { None })
            .collect();
        let angle_opens = js_angle_opens(&angles);
        let groups = JsGroups::new(&ends, &angles, &opens, &angle_opens);
        let calls = JsCalls { toks: stream, groups: &groups, typescript, assertions, src, prev_stmt: RefCell::new(None) };
        let outer = js_stream
            .template
            .and_then(|start| inherited.get(&start).copied())
            .unwrap_or(0);
        let bindings = js_bindings(stream, &groups, outer, typescript, src);
        inherited.extend(bindings.captures);
        names.extend(js_loader_names(stream, &ends, &bindings.shadowed, src));

        for (i, &tok) in stream.iter().enumerate() {
            if tok.kind != TokKind::Ident {
                continue;
            }
            let ident = js_identifier(tok.raw(src));
            if !matches!(ident.as_ref(), "import" | "export" | "require" | "module") && !names.contains(ident.as_ref()) {
                continue;
            }
            if bindings.declarations.contains(&i)
                || (i > 0 && matches!(stream[i - 1].raw(src), "." | "?." | "#"))
            {
                continue;
            }
            if ident == "import" && typescript
                && let Some(lit) = js_import_type_literal(stream, &ends, i, src)
                && js_type_position(stream, &groups, i, true, src)
            {
                imports.push(js_import(tok, "import", JsRequest { spec: lit, type_only: true, ..JsRequest::default() }));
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
                let raw_args = &stream[opening + 1..stop];
                let layer_lit = if raw_args.len() == 1 {
                    js_literal(raw_args[0], src)
                } else {
                    None
                };
                let argument = if layer_lit.is_some() {
                    String::new()
                } else {
                    js_computed(raw_args, &sorted_holes, src)
                };
                let (mut lo, mut hi) = (opening + 1, stop);
                while hi - lo > 2 && stream[lo].raw(src) == "(" && ends[lo] == hi as isize - 1 {
                    (lo, hi) = (lo + 1, hi - 1);
                }
                let graph_args = &stream[lo..hi];
                let only = stop == close_u || stop + 1 == close_u;
                let graph_lit = if only && graph_args.len() == 1 {
                    js_literal(graph_args[0], src)
                } else {
                    None
                };
                // `import type B = require("./b")` binds a type. The compiler erases it.
                let type_only = typescript && i >= 4
                    && stream[i - 1].raw(src) == "="
                    && stream[i - 3].raw(src) == "type"
                    && stream[i - 4].raw(src) == "import";
                let graph = loader != "dynamic-import" && graph_lit.is_some() && !type_only;
                let spec = layer_lit.or(graph_lit).unwrap_or_else(|| {
                    if graph_args.len() == 1 {
                        graph_args[0].slice(src).to_string()
                    } else {
                        graph_args.iter().map(|t| t.slice(src)).collect::<Vec<_>>().join(" ")
                    }
                });
                let uncertain = bindings.shadowed.contains(&i);
                imports.push(js_import(tok, loader, JsRequest { spec, argument, type_only, uncertain, graph }));
            } else if matches!(ident.as_ref(), "import" | "export")
                && let Some((arg, type_only)) = js_static(stream, &ends, i, ident == "import", src)
            {
                let literal = js_literal(arg, src);
                let argument = if literal.is_some() {
                    String::new()
                } else {
                    compact_json_pairs(&[(tok_kind_name(arg.kind), arg.raw(src))])
                };
                let spec = literal.unwrap_or_else(|| arg.raw(src).to_string());
                let graph = !hole && !type_only;
                imports.push(js_import(tok, &ident, JsRequest { spec, argument, type_only, uncertain: false, graph }));
            } else if !bindings.shadowed.contains(&i)
                && let Some(opening) = js_indirect_call(stream, &opens, &names, i, src)
                && ends[opening] >= 0
            {
                // The name may get another value while the program runs, so even a literal stays unresolved.
                let argument = js_computed(&stream[opening + 1..ends[opening] as usize], &sorted_holes, src);
                let spec = ident.into_owned();
                imports.push(js_import(tok, "require", JsRequest { spec, argument, ..JsRequest::default() }));
            }
        }
    }
    (imports, errors)
}
