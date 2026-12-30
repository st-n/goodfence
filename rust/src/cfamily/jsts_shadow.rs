#![forbid(unsafe_code)]

//! JS/TS CommonJS binding-shadow tracking, template stream pairing, and computed loader operands.

use crate::cfamily::lex::{Tok, TokKind};
use crate::cfamily::lex_literals::js_identifier;
use crate::graph::ascii;
use rustc_hash::{FxHashMap, FxHashSet};

pub(crate) const BIND_REQUIRE: u8 = 1;
pub(crate) const BIND_MODULE: u8 = 2;

#[inline]
pub(crate) fn binding_bit(name: &str) -> u8 {
    match name {
        "require" => BIND_REQUIRE,
        "module" => BIND_MODULE,
        _ => 0,
    }
}

pub(crate) struct JsBindings {
    pub(crate) shadowed: FxHashSet<usize>,
    pub(crate) declarations: FxHashSet<usize>,
    pub(crate) captures: FxHashMap<usize, u8>,
}

pub(crate) struct JsStream<'a> {
    pub(crate) toks: &'a [Tok],
    pub(crate) template: Option<usize>,
}

/// Pair each non-empty template interpolation hole with its enclosing template token start.
pub(crate) fn js_streams<'a>(code: &'a [Tok], holes: &'a [Vec<Tok>], src: &str) -> Vec<JsStream<'a>> {
    let mut non_empty: Vec<&'a [Tok]> = holes
        .iter()
        .filter(|h| !h.is_empty())
        .map(Vec::as_slice)
        .collect();
    non_empty.sort_by_key(|h| h[0].start);

    let mut templates: Vec<(usize, usize)> = Vec::new();
    for stream in std::iter::once(code).chain(non_empty.iter().copied()) {
        for tok in stream {
            if tok.kind == TokKind::Str && src.as_bytes().get(tok.start) == Some(&b'`') {
                templates.push((tok.start, tok.end));
            }
        }
    }
    templates.sort_unstable();

    let mut out = Vec::with_capacity(1 + non_empty.len());
    out.push(JsStream { toks: code, template: None });

    let mut pending = templates.into_iter();
    let mut region = pending.next();
    let mut nested: Vec<(usize, usize)> = Vec::new();
    for hole in non_empty {
        let start = hole[0].start;
        while let Some(r) = region {
            if r.0 >= start {
                break;
            }
            while nested.last().is_some_and(|top| top.1 <= r.0) {
                nested.pop();
            }
            nested.push(r);
            region = pending.next();
        }
        while nested.last().is_some_and(|top| top.1 <= start) {
            nested.pop();
        }
        out.push(JsStream { toks: hole, template: nested.last().map(|r| r.0) });
    }
    out
}

/// Read `require`/`module` bitmask from parameter starts and destructuring patterns.
pub(crate) fn js_binding_names(toks: &[Tok], ends: &[isize], lo: usize, hi: usize, src: &str) -> u8 {
    let mut names = 0u8;
    let hi = hi.min(toks.len());
    if lo >= hi {
        return 0;
    }
    let mut pending = vec![(lo, hi)];
    while let Some((mut i, end_hi)) = pending.pop() {
        while i < end_hi {
            let raw = js_identifier(toks[i].raw(src));
            if raw == "..." {
                i += 1;
                continue;
            }
            if matches!(raw.as_ref(), "{" | "[") && ends[i] >= 0 {
                let end = (ends[i] as usize).min(toks.len());
                if raw == "{" {
                    // Object pattern keys preceding ':' rename instead of binding their own name.
                    for j in (i + 1)..end {
                        if j + 1 < toks.len()
                            && matches!(toks[j + 1].raw(src), "," | "}" | "=")
                        {
                            names |= binding_bit(js_identifier(toks[j].raw(src)).as_ref());
                        }
                    }
                } else {
                    pending.push((i + 1, end));
                }
                i = end + 1;
            } else {
                names |= binding_bit(raw.as_ref());
                i += 1;
            }
            while i < end_hi && toks[i].raw(src) != "," {
                i = (i as isize).max(ends[i]) as usize + 1;
            }
            i += 1;
        }
    }
    names
}

pub(crate) struct ScopeTable {
    parents: FxHashMap<usize, usize>,
    functions: FxHashSet<usize>,
    bindings: FxHashMap<usize, u8>,
    parameter_ranges: Vec<(usize, usize, u8)>,
}

impl ScopeTable {
    pub(crate) fn new() -> Self {
        let mut functions = FxHashSet::default();
        functions.insert(0);
        Self {
            parents: FxHashMap::default(),
            functions,
            bindings: FxHashMap::default(),
            parameter_ranges: Vec::new(),
        }
    }

    pub(crate) fn enter_block(&mut self, child: usize, parent: usize) {
        self.parents.insert(child, parent);
    }

    pub(crate) fn mark_function(&mut self, child: usize) {
        self.functions.insert(child);
    }

    pub(crate) fn is_function(&self, child: usize) -> bool {
        self.functions.contains(&child)
    }

    pub(crate) fn bind(&mut self, scope: usize, mask: u8) {
        if mask != 0 {
            *self.bindings.entry(scope).or_insert(0) |= mask;
        }
    }

    /// Hoist `var` bindings to the nearest enclosing function or module scope.
    pub(crate) fn bind_hoisted(&mut self, mut scope: usize, mask: u8) {
        if mask == 0 {
            return;
        }
        while !self.functions.contains(&scope) {
            match self.parents.get(&scope) {
                Some(&parent) => scope = parent,
                None => break,
            }
        }
        self.bind(scope, mask);
    }

    pub(crate) fn add_param_range(&mut self, lo: usize, hi: usize, mask: u8) {
        if mask != 0 && lo < hi {
            self.parameter_ranges.push((lo, hi, mask));
        }
    }

    pub(crate) fn finish(
        mut self,
        toks: &[Tok],
        scopes: &[usize],
        inherited: u8,
        declarations: FxHashSet<usize>,
        src: &str,
    ) -> JsBindings {
        let mut resolved: FxHashMap<usize, u8> = FxHashMap::default();
        let mut walk: Vec<usize> = Vec::new();
        let mut resolve_scope = |start: usize| -> u8 {
            if let Some(&mask) = resolved.get(&start) {
                return mask;
            }
            walk.clear();
            let mut cur = start;
            let mut acc = inherited;
            loop {
                if let Some(&mask) = resolved.get(&cur) {
                    acc |= mask;
                    break;
                }
                walk.push(cur);
                if cur == 0 {
                    acc |= self.bindings.get(&0).copied().unwrap_or(0);
                    break;
                }
                match self.parents.get(&cur) {
                    Some(&parent) => cur = parent,
                    None => break,
                }
            }
            for &node in walk.iter().rev() {
                acc |= self.bindings.get(&node).copied().unwrap_or(0);
                resolved.insert(node, acc);
            }
            acc
        };

        self.parameter_ranges.sort_unstable_by_key(|r| r.0);
        let mut range_idx = 0usize;
        let mut max_end = [0usize; 2];
        let mut shadowed = FxHashSet::default();
        let mut captures = FxHashMap::default();

        for (i, tok) in toks.iter().enumerate() {
            while range_idx < self.parameter_ranges.len() && self.parameter_ranges[range_idx].0 <= i {
                let (_, hi, mask) = self.parameter_ranges[range_idx];
                if mask & BIND_REQUIRE != 0 {
                    max_end[0] = max_end[0].max(hi);
                }
                if mask & BIND_MODULE != 0 {
                    max_end[1] = max_end[1].max(hi);
                }
                range_idx += 1;
            }
            let param_mask = (if i < max_end[0] { BIND_REQUIRE } else { 0 })
                | (if i < max_end[1] { BIND_MODULE } else { 0 });
            let bound = resolve_scope(scopes[i]) | param_mask;

            if bound != 0 && tok.kind == TokKind::Ident {
                let bit = binding_bit(js_identifier(tok.raw(src)).as_ref());
                if bit != 0 && bound & bit != 0 {
                    shadowed.insert(i);
                }
            }
            if bound != 0 && tok.kind == TokKind::Str {
                let raw = tok.raw(src);
                if raw.is_empty() || raw.starts_with('`') {
                    captures.insert(tok.start, bound);
                }
            }
        }

        JsBindings { shadowed, declarations, captures }
    }
}

/// The token behind `require`, `module.require` or `createRequire(..)`, if one of them starts at `i`.
fn loader_end(toks: &[Tok], ends: &[isize], makers: &FxHashSet<&str>, i: usize, src: &str) -> Option<usize> {
    let raw = |k: usize| toks.get(k).map_or("", |tok| tok.raw(src));
    let loaded = raw(i) == "require" && raw(i + 1) == "(" && ends[i + 1] >= 0;
    match raw(i) {
        "require" if !loaded => Some(i + 1),
        "module" if raw(i + 1) == "." && raw(i + 2) == "require" => Some(i + 3),
        _ => {
            // `createRequire(..)`, `module.createRequire(..)` or `require("module").createRequire(..)`.
            let owner = if loaded { ends[i + 1] as usize } else { i };
            let call = if raw(owner + 1) == "." { owner + 2 } else { i };
            let closed = makers.contains(raw(call)) && raw(call + 1) == "(" && ends[call + 1] >= 0;
            closed.then(|| ends[call + 1] as usize + 1)
        }
    }
}

/// Names that hold a loader for certain: the file gives them this one value and uses them only to call something.
/// Any other use could be a parameter or a pattern that binds the name again.
pub(crate) fn js_loader_names<'a>(
    toks: &[Tok],
    ends: &[isize],
    shadowed: &FxHashSet<usize>,
    src: &'a str,
) -> FxHashSet<&'a str> {
    let raw = |k: usize| toks.get(k).map_or("", |tok| tok.raw(src));
    let mut makers = FxHashSet::from_iter(["createRequire"]);
    for i in 0..toks.len() {
        if raw(i) == "createRequire" && matches!(raw(i + 1), "as" | ":") && matches!(raw(i + 3), "," | "}") {
            makers.insert(raw(i + 2));
        }
    }
    let mut assigned = FxHashSet::default();
    let mut names = FxHashSet::default();
    for i in 2..toks.len() {
        let name = toks[i - 2];
        if raw(i - 1) != "=" || name.kind != TokKind::Ident || shadowed.contains(&i) || i > 2 && raw(i - 3) == "." {
            continue;
        }
        if let Some(end) = loader_end(toks, ends, &makers, i, src)
            && (matches!(raw(end), "" | ";" | "," | "}") || toks[end].line > toks[end - 1].line && raw(end) != "(")
            && binding_bit(name.raw(src)) == 0
        {
            assigned.insert(i - 2);
            names.insert(name.raw(src));
        }
    }
    if !names.is_empty() {
        for i in (0..toks.len()).filter(|i| !assigned.contains(i)) {
            let read = matches!(raw(i + 1), "(" | "." | "?.") && !(i > 0 && raw(i - 1) == "function");
            if !read && !(i > 0 && matches!(raw(i - 1), "." | "?.")) {
                names.remove(raw(i));
            }
        }
    }
    names
}

/// The `(` of a call that reaches the loader at `i` through another name, a member or a choice.
pub(crate) fn js_indirect_call(
    toks: &[Tok],
    opens: &FxHashMap<usize, usize>,
    names: &FxHashSet<&str>,
    i: usize,
    src: &str,
) -> Option<usize> {
    let raw = |k: usize| toks.get(k).map_or("", |tok| tok.raw(src));
    let mut after = match raw(i) {
        "module" if raw(i + 1) == "[" && matches!(raw(i + 2), "'require'" | "\"require\"") && raw(i + 3) == "]" => i + 4,
        "module" if raw(i + 1) == "." && raw(i + 2) == "require" => i + 3,
        "require" if [1, 2, 3, 4].map(|k| raw(i + k)) == [".", "main", ".", "require"] => i + 5,
        "require" => i + 1,
        name if names.contains(name) => i + 1,
        _ => return None,
    };
    if raw(after) == "." && matches!(raw(after + 1), "call" | "apply") {
        after += 2;
    } else if raw(after) == ")" && i > 0 && matches!(raw(i - 1), "||" | "&&" | "??" | ":" | ",") {
        // `(a || require)(x)`, but not `wrap(a, require)(x)`.
        let open = *opens.get(&after)?;
        let called = open > 0 && (toks[open - 1].kind != TokKind::Op || matches!(raw(open - 1), ")" | "]" | "?."));
        if called && !matches!(raw(open - 1), "return" | "await" | "void" | "typeof" | "new") {
            return None;
        }
        after += 1;
    }
    (raw(after) == "(").then_some(after)
}

pub(crate) fn tok_kind_name(kind: TokKind) -> &'static str {
    match kind {
        TokKind::Ident => "IDENT",
        TokKind::RawIdent => "RAW_IDENT",
        TokKind::Num => "NUM",
        TokKind::Str => "STR",
        TokKind::Char => "CHAR",
        TokKind::Regex => "REGEX",
        TokKind::Op => "OP",
        TokKind::Comment => "COMMENT",
        TokKind::Preproc => "PREPROC",
        TokKind::Eof => "EOF",
    }
}

/// Compact ASCII JSON matching Python's `json.dumps(value, ensure_ascii=True, separators=(",", ":"))`.
pub(crate) fn compact_json_pairs(pairs: &[(&str, &str)]) -> String {
    let raw = serde_json::to_string(pairs).unwrap_or_else(|_| "[]".to_string());
    ascii(&raw)
}

enum ComputedFrame<'a> {
    Slice { toks: &'a [Tok], idx: usize },
    Template { tok_end: usize, cursor: usize, next_hole: usize },
}

/// Encode computed loader arguments as compact JSON `[kind, raw]` pairs, preserving template pieces.
pub(crate) fn js_computed(args: &[Tok], sorted_holes: &[&[Tok]], src: &str) -> String {
    let mut pieces: Vec<(&str, &str)> = Vec::new();
    let mut stack = vec![ComputedFrame::Slice { toks: args, idx: 0 }];
    let bytes = src.as_bytes();

    while let Some(top) = stack.last_mut() {
        match top {
            ComputedFrame::Slice { toks, idx } => {
                if *idx >= toks.len() {
                    stack.pop();
                    continue;
                }
                let tok = toks[*idx];
                *idx += 1;
                if tok.kind == TokKind::Str && bytes.get(tok.start) == Some(&b'`') {
                    let next_hole = sorted_holes.partition_point(|h| h[0].start <= tok.start);
                    stack.push(ComputedFrame::Template {
                        tok_end: tok.end,
                        cursor: tok.start,
                        next_hole,
                    });
                } else {
                    pieces.push((tok_kind_name(tok.kind), tok.raw(src)));
                }
            }
            ComputedFrame::Template { tok_end, cursor, next_hole } => {
                let mut found = None;
                while *next_hole < sorted_holes.len() {
                    let hole = sorted_holes[*next_hole];
                    *next_hole += 1;
                    let h_start = hole[0].start;
                    if h_start >= *tok_end {
                        break;
                    }
                    let h_end = hole.last().unwrap().end;
                    if h_end > *tok_end || h_start < *cursor {
                        continue;
                    }
                    let boundary = src[*cursor..h_start].rfind("${").map(|r| *cursor + r);
                    let close = src[h_end..*tok_end].find('}').map(|r| h_end + r);
                    if let (Some(b), Some(c)) = (boundary, close) {
                        found = Some((b, c, hole));
                        break;
                    }
                }
                if let Some((boundary, close, hole)) = found {
                    pieces.push(("TEMPLATE", &src[*cursor..boundary + 2]));
                    *cursor = close;
                    stack.push(ComputedFrame::Slice { toks: hole, idx: 0 });
                } else {
                    pieces.push(("TEMPLATE", &src[*cursor..*tok_end]));
                    stack.pop();
                }
            }
        }
    }

    compact_json_pairs(&pieces)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfamily::lang_rules::LexOpts;
    use crate::cfamily::lex::{PaddedText, lex_cfamily};
    use crate::cfamily::tokens::delim_ends;
    use crate::facts_types::{FileRole, LangDialect, PaddedSource};

    fn lex_js(src: &str, dialect: LangDialect) -> (PaddedText, Vec<Tok>, Vec<Vec<Tok>>) {
        let padded = PaddedText::from_string(src.to_string());
        let opts = LexOpts::for_dialect(dialect).unwrap();
        let (toks, holes) = lex_cfamily(&padded, &opts, true);
        let code = toks.into_iter().filter(|t| t.kind != TokKind::Comment).collect();
        (padded, code, holes)
    }

    #[test]
    fn binding_names_distinguish_rename_rest_array_and_escape() {
        for (src, expected) in [
            ("(require)", BIND_REQUIRE),
            ("(module)", BIND_MODULE),
            ("(r\\u0065quire)", BIND_REQUIRE),
            ("({ require })", BIND_REQUIRE),
            ("({ require = fallback })", BIND_REQUIRE),
            ("({ require: renamed })", 0),
            ("({ renamed: require })", BIND_REQUIRE),
            ("({ nested: { require } })", BIND_REQUIRE),
            ("([a, [module], ...require])", BIND_REQUIRE | BIND_MODULE),
            ("(a: string, b = 1)", 0),
        ] {
            let (padded, code, _) = lex_js(src, LangDialect::TypeScript);
            let ends = delim_ends(&code, padded.as_str());
            let close = ends[0] as usize;
            assert_eq!(js_binding_names(&code, &ends, 1, close, padded.as_str()), expected, "{src}");
        }
    }

    #[test]
    fn scope_table_hoists_var_past_blocks_and_tracks_param_ranges() {
        let (padded, code, _) = lex_js("if (x) { var require = 1; } require('a');", LangDialect::JavaScript);
        let src = padded.as_str();
        let mut table = ScopeTable::new();
        table.enter_block(5, 0);
        table.bind_hoisted(5, BIND_REQUIRE);
        let scopes = vec![0, 0, 0, 0, 0, 5, 5, 5, 5, 5, 5, 0, 0, 0, 0, 0];
        let res = table.finish(&code, &scopes[..code.len()], 0, FxHashSet::default(), src);
        let last_req = code.iter().rposition(|t| t.raw(src) == "require").unwrap();
        assert!(res.shadowed.contains(&last_req));

        let (padded, code, _) = lex_js("a; b; c; require('x');", LangDialect::JavaScript);
        let src = padded.as_str();
        let req_idx = code.iter().position(|t| t.raw(src) == "require").unwrap();
        let mut table = ScopeTable::new();
        table.add_param_range(0, req_idx, BIND_REQUIRE);
        table.add_param_range(req_idx + 1, req_idx + 1, BIND_REQUIRE);
        let scopes = vec![0; code.len()];
        let res = table.finish(&code, &scopes, 0, FxHashSet::default(), src);
        assert!(!res.shadowed.contains(&req_idx));

        let mut table = ScopeTable::new();
        table.add_param_range(0, req_idx + 1, BIND_REQUIRE);
        table.add_param_range(1, 2, BIND_REQUIRE);
        let res = table.finish(&code, &scopes, 0, FxHashSet::default(), src);
        assert!(res.shadowed.contains(&req_idx));
    }

    #[test]
    fn streams_pair_nested_templates_with_enclosing_token() {
        let src = "const f = `${`${require('a')}`}`;";
        let (padded, code, holes) = lex_js(src, LangDialect::JavaScript);
        let streams = js_streams(&code, &holes, padded.as_str());
        assert_eq!(streams.len(), 3);
        let outer_tmpl = code.iter().find(|t| t.kind == TokKind::Str).unwrap().start;
        assert_eq!(streams[0].template, None);
        assert_eq!(streams[1].template, Some(outer_tmpl));
        let inner_tmpl = streams[1].toks.iter().find(|t| t.kind == TokKind::Str).unwrap().start;
        assert_eq!(streams[2].template, Some(inner_tmpl));
    }

    #[test]
    fn computed_encodes_templates_comments_ascii_and_deep_nesting() {
        let src = "import(`computed/${ /* c */ name }`)";
        let (padded, code, holes) = lex_js(src, LangDialect::TypeScript);
        let sorted: Vec<&[Tok]> = holes.iter().filter(|h| !h.is_empty()).map(Vec::as_slice).collect();
        let arg = &code[2..3];
        assert_eq!(
            js_computed(arg, &sorted, padded.as_str()),
            r#"[["TEMPLATE","`computed/${"],["IDENT","name"],["TEMPLATE","}`"]]"#
        );

        let src = "import(`a/${`b/${x}`}`)";
        let (padded, code, holes) = lex_js(src, LangDialect::TypeScript);
        let mut sorted: Vec<&[Tok]> = holes.iter().filter(|h| !h.is_empty()).map(Vec::as_slice).collect();
        sorted.sort_by_key(|h| h[0].start);
        assert_eq!(
            js_computed(&code[2..3], &sorted, padded.as_str()),
            r#"[["TEMPLATE","`a/${"],["TEMPLATE","`b/${"],["IDENT","x"],["TEMPLATE","}`"],["TEMPLATE","}`"]]"#
        );

        assert_eq!(compact_json_pairs(&[("STR", "\x7f\u{00e9}\u{1f600}")]), r#"[["STR","\u007f\u00e9\ud83d\ude00"]]"#);
        assert_eq!(js_computed(&[], &[], ""), "[]");

        let deep = format!("{}x{}", "`${".repeat(128), "}`".repeat(128));
        let (padded, code, holes) = lex_js(&deep, LangDialect::JavaScript);
        let mut sorted: Vec<&[Tok]> = holes.iter().filter(|h| !h.is_empty()).map(Vec::as_slice).collect();
        sorted.sort_by_key(|h| h[0].start);
        let encoded = js_computed(&code, &sorted, padded.as_str());
        assert!(encoded.contains(r#"["IDENT","x"]"#));
        assert_eq!(encoded.matches(r#"["TEMPLATE","`${"]"#).count(), 128);
    }

    /// Line and spelling of each request, with `?` where layers cannot tell the target.
    fn requests(src: &str) -> Vec<(u32, String)> {
        let mut raw = src.as_bytes().to_vec();
        let file = PaddedSource::from_vec("src/a.js", LangDialect::JavaScript, FileRole::Production, &mut raw);
        let facts = crate::cfamily::extract::extract_cfamily(&file).unwrap();
        let mark = |i: &crate::facts_types::ImportFact| if i.kind.argument.is_empty() && !i.kind.uncertain { "" } else { "?" };
        facts.imports.iter().map(|i| (i.line, format!("{}{}", i.raw_spec, mark(i)))).collect()
    }

    #[test]
    fn a_loader_under_another_name_is_a_computed_request() {
        for call in [
            "const r = require; r('./b');",
            "r = require;\nr('./b');",
            "const r = module.require; r('./b');",
            "require.call(null, './b');",
            "module.require.apply(module, ['./b']);",
            "module['require']('./b');",
            "require.main.require('./b');",
            "(a || require)('./b');",
            "import { createRequire as make } from 'node:module'; const r = make(import.meta.url); r('./b');",
            "const r = require('module').createRequire(__filename); r('./b');",
            "const r = require; const s = `${r('./b')}`;",
        ] {
            assert!(requests(call).iter().any(|(_, spec)| spec.ends_with('?')), "{call}");
        }
        for other in [
            "const r = require; function f(r) { r('./b'); }",
            "const r = require; let s = ({ r }) => r('./b');",
            "const r = require.resolve; r('./b');",
            "const r = require('a'); r('./b');",
            "wrap(a, require)('./b');",
            "function f(require) { const r = require; r('./b'); require.call(null, './b'); }",
            "x.require.call(null, './b');",
            "x.r = require; r('./b');",
        ] {
            assert!(requests(other).iter().all(|(_, spec)| !spec.ends_with('?')), "{other}: {:?}", requests(other));
        }
    }

    #[test]
    fn a_comment_of_html_hides_no_import_from_a_script() {
        for open in ["<!-- /*", "--> /*", "/* a */ --> `", "<!-- `"] {
            let src = format!("{open}\nrequire('./b');\n// */ `");
            assert_eq!(requests(&src), [(2, "./b".into())], "{open}");
        }
        // The same characters are operators in a module.
        assert_eq!(requests("import './a'; x<!--y; import('./b');").len(), 2);
        assert_eq!(requests("const a = '<!-- /*'; require('./b');"), [(1, "./b".into())]);
    }
}
