#![forbid(unsafe_code)]

//! JS/TS declaration & member-block tracking (`jsts.py:484-839`) for skipping non-loader declarations.

use crate::cfamily::extract_brace::{BodyContext, find_function_body, jsts_type_brace};
use crate::cfamily::jsts_shadow::{
    BIND_MODULE, JsBindings, ScopeTable, binding_bit, js_binding_names,
};
use crate::cfamily::jsts_types::{
    JsGroups, js_after_ternary, js_assertion_body, js_field_ended, js_function_header, js_in_case_label,
};
use crate::cfamily::lang_rules::{FamilyKind, is_jsts_decl_start};
use crate::cfamily::lex::{JsRole, Tok, TokKind};
use crate::cfamily::lex_literals::js_identifier;
use crate::cfamily::tokens::{Step, Walks};
use rustc_hash::{FxHashMap, FxHashSet};

fn is_member_modifier(s: &str) -> bool {
    matches!(
        s,
        "abstract" | "async" | "declare" | "get" | "override" | "private" | "protected" | "public"
            | "readonly" | "set" | "static" | "*"
    )
}

fn is_param_modifier(s: &str) -> bool {
    matches!(s, "public" | "private" | "protected" | "readonly" | "override")
}

fn is_js_reserved(s: &str) -> bool {
    matches!(
        s,
        "break" | "case" | "catch" | "class" | "const" | "continue" | "debugger" | "default"
            | "delete" | "do" | "else" | "enum" | "export" | "extends" | "false" | "finally"
            | "for" | "function" | "if" | "import" | "in" | "instanceof" | "new" | "null"
            | "return" | "super" | "switch" | "this" | "throw" | "true" | "try" | "typeof"
            | "var" | "void" | "while" | "with"
    )
}

fn js_param_tail(
    toks: &[Tok],
    ends: &[isize],
    angles: &FxHashMap<usize, usize>,
    mut i: usize,
    close: usize,
    annotation: bool,
    src: &str,
) -> isize {
    let start = i;
    while i < close && toks[i].raw(src) != "," && !(annotation && toks[i].raw(src) == "=") {
        let raw = toks[i].raw(src);
        if matches!(raw, ";" | ")" | "]" | "}") || (matches!(raw, "(" | "[" | "{") && ends[i] < 0) {
            return -1;
        }
        if let Some(&end) = angles.get(&i)
            && (annotation || (end < close && toks[end].raw(src) == "("))
        {
            i = end;
        } else {
            i = (i as isize).max(ends[i]) as usize + 1;
        }
    }
    if start < i && i <= close { i as isize } else { -1 }
}

fn js_param_list(
    toks: &[Tok],
    ends: &[isize],
    angles: &FxHashMap<usize, usize>,
    opening: usize,
    mut typed: bool,
    src: &str,
) -> bool {
    if opening >= toks.len() || ends[opening] <= opening as isize {
        return false;
    }
    let mut groups = vec![opening];
    while let Some(group) = groups.pop() {
        let outer = group == opening;
        let obj = toks[group].raw(src) == "{";
        let mut i = group + 1;
        let close = ends[group] as usize;
        while i < close {
            if !outer && !obj && toks[i].raw(src) == "," {
                i += 1;
                continue;
            }
            while outer
                && i + 1 < toks.len()
                && is_param_modifier(toks[i].raw(src))
                && toks[i + 1].kind == TokKind::Ident
            {
                i += 1;
            }
            let rest = i < close && toks[i].raw(src) == "...";
            if rest {
                i += 1;
            }
            if i >= close {
                return false;
            }
            if obj && !rest {
                let mut key = i;
                if toks[i].raw(src) == "[" {
                    if !(ends[i] > (i + 1) as isize && (ends[i] as usize) < close) {
                        return false;
                    }
                    key = ends[i] as usize;
                } else if !matches!(toks[i].kind, TokKind::Ident | TokKind::Num | TokKind::Str) {
                    return false;
                }
                if key + 1 < toks.len() && toks[key + 1].raw(src) == ":" {
                    i = key + 2;
                } else if key != i {
                    return false;
                }
            }
            if i >= close {
                return false;
            }
            if matches!(toks[i].raw(src), "{" | "[") && !(obj && rest) {
                if !(ends[i] > i as isize && (ends[i] as usize) < close) {
                    return false;
                }
                groups.push(i);
                i = ends[i] as usize + 1;
            } else if toks[i].kind == TokKind::Ident {
                let name = js_identifier(toks[i].raw(src));
                if is_js_reserved(name.as_ref())
                    && !(outer
                        && i == opening + 1
                        && name == "this"
                        && i + 1 < toks.len()
                        && toks[i + 1].raw(src) == ":")
                {
                    return false;
                }
                i += 1;
            } else {
                return false;
            }
            if outer && !rest && i < toks.len() && toks[i].raw(src) == "?" {
                i += 1;
            }
            if outer && i < toks.len() && toks[i].raw(src) == ":" {
                typed = false;
                let ni = js_param_tail(toks, ends, angles, i + 1, close, true, src);
                if ni < 0 {
                    return false;
                }
                i = ni as usize;
            }
            if !rest && i < toks.len() && toks[i].raw(src) == "=" {
                let ni = js_param_tail(toks, ends, angles, i + 1, close, false, src);
                if ni < 0 {
                    return false;
                }
                i = ni as usize;
            }
            if i != close && (rest || i >= toks.len() || toks[i].raw(src) != ",") {
                return false;
            }
            i += 1;
        }
    }
    !typed
}

fn js_function_body(toks: &[Tok], ends: &[isize], start: usize, src: &str) -> Option<(usize, usize)> {
    let opening = start + 4;
    if opening < toks.len() && js_assertion_body(toks, opening, ends[opening], src) {
        return Some((opening, ends[opening] as usize));
    }
    let mut no_semi = FxHashSet::default();
    let ctx = BodyContext { toks, ends, hi: toks.len(), lang: FamilyKind::JsTs, src };
    find_function_body(ctx, start, false, &mut no_semi)
}

fn js_type_braces(
    toks: &[Tok],
    groups: &JsGroups<'_>,
    start: usize,
    types: &mut FxHashSet<usize>,
    stop: Option<usize>,
    arrow: bool,
    src: &str,
) {
    let (ends, angles) = (groups.ends, groups.angles);
    let mut i = start;
    let mut paren: isize = -1;
    let to_the_end = stop.is_none();
    let stop = stop.unwrap_or(toks.len());
    let mut passed = groups.typed[usize::from(arrow)].borrow_mut();
    let mut pending: FxHashSet<usize> = FxHashSet::default();
    let mut dest_is_pending = false;
    while i < stop {
        let raw = toks[i].raw(src);
        if raw != "=>" && i > start && !dest_is_pending {
            // From here on an earlier walk has already found all braces.
            if passed.contains(&i) {
                break;
            }
            if to_the_end {
                passed.insert(i);
            }
        }
        if raw == "=>" {
            types.extend(pending.drain());
            if paren < 0
                || ends[paren as usize] != i as isize - 1
                || !js_param_list(toks, ends, angles, paren as usize, false, src)
            {
                break;
            }
            if arrow {
                dest_is_pending = true;
            }
        } else if raw == "{" && (i == start || jsts_type_brace(toks, i, src)) {
            if dest_is_pending {
                pending.insert(i);
            } else {
                types.insert(i);
            }
        } else if (!matches!(raw, "&" | "|" | "." | "?" | ":" | "(" | "[" | "<")
            && !matches!(toks[i].kind, TokKind::Ident | TokKind::Str | TokKind::Num))
            || (arrow
                && i > start
                && toks[i].line > toks[i - 1].line
                && (is_jsts_decl_start(raw, toks[i - 1].raw(src))
                    || (matches!(toks[i - 1].raw(src), "}" | "]") && !matches!(raw, "|" | "&" | "["))))
        {
            break;
        }
        if raw == "(" {
            paren = i as isize;
        }
        i = angles.get(&i).copied().unwrap_or_else(|| (i as isize).max(ends[i]) as usize + 1);
    }
}

fn js_member_blocks(
    toks: &[Tok],
    groups_ref: &JsGroups<'_>,
    typescript: bool,
    src: &str,
) -> (FxHashSet<usize>, FxHashSet<usize>, FxHashSet<usize>) {
    let ends = groups_ref.ends;
    let angles = groups_ref.angles;
    let mut blocks: FxHashSet<usize> = FxHashSet::default();
    let mut classes: FxHashSet<usize> = FxHashSet::default();
    let mut types: FxHashSet<usize> = FxHashSet::default();
    let mut open_stack: Vec<usize> = Vec::new();
    let close_to_open: FxHashMap<usize, usize> = ends
        .iter()
        .enumerate()
        .filter_map(|(idx, &end)| {
            if end >= 0 && matches!(toks[idx].raw(src), "(" | "[" | "{") {
                Some((end as usize, idx))
            } else {
                None
            }
        })
        .collect();
    let (mut class_heads, mut interface_heads) = (Walks::default(), Walks::default());
    let ternary = JsGroups::new(ends, angles, &close_to_open, groups_ref.angle_opens);

    for i in 0..toks.len().saturating_sub(1) {
        let tok = toks[i];
        let raw = tok.raw(src);
        while let Some(&top) = open_stack.last() {
            if ends[top] <= i as isize {
                open_stack.pop();
            } else {
                break;
            }
        }
        if typescript && raw == ":" && i > 0 {
            let optional = i > 1 && toks[i - 1].raw(src) == "?";
            let before = toks[i - 1 - usize::from(optional)];
            let group_opt = open_stack.last().copied();
            let in_blocks = group_opt.is_some_and(|g| blocks.contains(&g));
            let in_types = group_opt.is_some_and(|g| types.contains(&g));
            let in_classes = group_opt.is_some_and(|g| classes.contains(&g));
            let role_ok = tok.js_role != JsRole::ExprColon || optional;
            let head_ok = (before.raw(src) == ")"
                && before.js_role != JsRole::ControlClose
                && (in_blocks || in_types || !js_in_case_label(toks, &ternary, i - 1, src)))
                || (before.kind == TokKind::Ident
                    && (in_classes
                        || in_types
                        || group_opt.is_some_and(|g| toks[g].raw(src) == "(")
                        || (i > 1 && matches!(toks[i - 2].raw(src), "let" | "const" | "var"))));
            if role_ok && head_ok && (in_types || !js_after_ternary(toks, &ternary, i, src)) {
                let region = if before.raw(src) == ")" {
                    js_function_body(toks, ends, i, src)
                } else {
                    None
                };
                let arrow = before.raw(src) == ")"
                    && !in_types
                    && region.is_none()
                    && !js_function_header(
                        toks,
                        ternary.angle_opens,
                        close_to_open.get(&(i - 1)).copied().unwrap_or(0),
                        in_classes,
                        src,
                    );
                js_type_braces(toks, groups_ref, i + 1, &mut types, region.map(|r| r.0), arrow, src);
            }
        }
        if ends[i] >= 0 {
            open_stack.push(i);
        }
        if raw == "{" && tok.js_role == JsRole::Object {
            blocks.insert(i);
        }
        if (raw != "class" && (!typescript || !matches!(raw, "interface" | "type")))
            || (i > 0 && matches!(toks[i - 1].raw(src), "." | "?." | "#"))
        {
            continue;
        }
        let mut j = i + 1;
        if toks[j].kind != TokKind::Ident && !(raw == "class" && toks[j].raw(src) == "{") {
            continue;
        }
        if raw == "type" {
            let after = angles.get(&(j + 1)).copied().unwrap_or(j + 1);
            if toks[j].line == tok.line && after < toks.len() && toks[after].raw(src) == "=" {
                js_type_braces(toks, groups_ref, after + 1, &mut types, None, false, src);
            }
            continue;
        }
        if raw == "interface"
            && (j + 1 == toks.len() || !matches!(toks[j + 1].raw(src), "{" | "extends" | "<"))
        {
            continue;
        }
        let heads = if raw == "class" { &mut class_heads } else { &mut interface_heads };
        (j, _) = heads.end(j, toks.len(), |j| match toks[j].raw(src) {
            "{" | ";" | "=" | ":" | ")" | "}" | "]" => Step::Stop,
            "," if raw == "class" => Step::Stop,
            _ => Step::Next(angles.get(&j).copied().unwrap_or_else(|| (j as isize).max(ends[j]) as usize + 1)),
        });
        if j < toks.len() && toks[j].raw(src) == "{" {
            if raw == "interface" {
                types.insert(j);
            } else {
                blocks.insert(j);
                classes.insert(j);
            }
        }
    }
    (blocks, classes, types)
}

fn js_member_start(toks: &[Tok], scope: usize, mut i: usize, src: &str) -> usize {
    while i > scope
        && is_member_modifier(toks[i - 1].raw(src))
        && toks[i - 1].line == toks[i].line
        && !(i >= scope + 2 && matches!(toks[i - 2].raw(src), "." | "?." | "#"))
    {
        i -= 1;
    }
    i
}

fn js_decorator_start(
    toks: &[Tok],
    scope: usize,
    mut first: usize,
    close_to_open: &FxHashMap<usize, usize>,
    src: &str,
) -> usize {
    let line = toks[first].line;
    while first > scope && toks[first - 1].line == line {
        let base = close_to_open.get(&(first - 1)).copied().unwrap_or(first);
        if base <= scope {
            break;
        }
        let mut name = base - 1;
        if toks[name].kind != TokKind::Ident {
            break;
        }
        while name >= scope + 2 && toks[name - 1].raw(src) == "." {
            name -= 2;
        }
        if name == scope || toks[name - 1].raw(src) != "@" {
            break;
        }
        first = name - 1;
    }
    first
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

/// The module of a static `import` or `export` at `i`, and whether it asks only for types.
pub(crate) fn js_static(toks: &[Tok], ends: &[isize], i: usize, importing: bool, src: &str) -> Option<(Tok, bool)> {
    let n = toks.len();
    let mut j = i + 1;
    if j >= n {
        return None;
    }
    if importing && toks[j].kind == TokKind::Str {
        return Some((toks[j], false));
    }
    // `import type from "x"` binds a value named `type`, `import type from from "x"` a type named `from`.
    let raw = |k: usize| toks.get(k).map_or("", |t| t.raw(src));
    let mut type_only = raw(j) == "type" && j + 1 < n && match raw(j + 1) {
        "from" => raw(j + 2) == "from",
        next => next != ",",
    };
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

/// Port of `_js_bindings` (`jsts.py:720-839`): tracks declaration positions, lexical/parameter
/// shadows of `require`/`module`, and bindings captured by template literals.
pub(crate) fn js_bindings(
    toks: &[Tok],
    groups: &JsGroups<'_>,
    inherited: u8,
    typescript: bool,
    src: &str,
) -> JsBindings {
    let ends = groups.ends;
    let angles = groups.angles;
    let mut scopes = vec![0usize; toks.len()];
    let mut stack: Vec<usize> = vec![0];
    let mut scope_table = ScopeTable::new();
    let mut declarations: FxHashSet<usize> = FxHashSet::default();
    let (member_blocks, class_blocks, mut type_blocks) = js_member_blocks(toks, groups, typescript, src);
    let mut initializers: FxHashSet<usize> = FxHashSet::default();
    let mut member_group_ends: FxHashMap<usize, usize> = FxHashMap::default();
    let close_to_open: FxHashMap<usize, usize> = ends
        .iter()
        .enumerate()
        .filter_map(|(idx, &end)| {
            if end >= 0 && toks[idx].raw(src) == "(" { Some((end as usize, idx)) } else { None }
        })
        .collect();
    // For each place the end of an expression that has begun there. In a chain of arrows all of them end together.
    let mut body_ends = vec![toks.len(); toks.len() + 1];
    for (at, tok) in toks.iter().enumerate().rev() {
        body_ends[at] = match tok.raw(src) {
            "," | ";" | "}" | ")" | "]" => at,
            _ => body_ends[(at as isize).max(ends[at]) as usize + 1],
        };
    }
    let mut annotations: FxHashMap<usize, usize> = FxHashMap::default();
    let (mut import_end, mut import_scope) = (0usize, 0usize);

    for (i, &tok) in toks.iter().enumerate() {
        while stack.len() > 1 && ends[*stack.last().unwrap() - 1] <= i as isize {
            stack.pop();
        }
        let scope = *stack.last().unwrap();
        scopes[i] = scope;
        let prev = if i > 0 { toks[i - 1].raw(src) } else { "" };
        let raw = tok.raw(src);
        let scope_brace = scope.checked_sub(1);
        let in_member_block = scope_brace.is_some_and(|b| member_blocks.contains(&b));
        let in_class_block = scope_brace.is_some_and(|b| class_blocks.contains(&b));
        let in_type_block = scope_brace.is_some_and(|b| type_blocks.contains(&b));
        let member = in_member_block && i >= member_group_ends.get(&scope).copied().unwrap_or(scope);

        if typescript && raw == "(" && ends[i] >= 0 {
            let end = ends[i] as usize;
            let after = end + 1;
            if after < toks.len()
                && toks[after].raw(src) == ":"
                && toks[end].js_role != JsRole::ControlClose
                && (member || in_type_block || !js_in_case_label(toks, groups, i, src))
                && (member || toks[after].js_role != JsRole::ExprColon)
                && (in_type_block || !js_after_ternary(toks, groups, after, src))
                && let Some(region) = js_function_body(toks, ends, after, src)
            {
                annotations.insert(region.0, end);
                js_type_braces(toks, groups, after + 1, &mut type_blocks, Some(region.0), false, src);
            }
        }

        if member {
            if let Some(&after_a) = angles.get(&i) {
                member_group_ends.insert(scope, after_a);
            } else if matches!(raw, "(" | "[") && ends[i] >= 0 {
                member_group_ends.insert(scope, ends[i] as usize + 1);
            } else if raw == "=" {
                initializers.insert(scope);
            } else if raw == ";" || (raw == "," && !in_class_block) {
                initializers.remove(&scope);
            }
        }

        if raw == "{" && ends[i] >= 0 {
            let child = i + 1;
            scope_table.enter_block(child, scope);
            stack.push(child);
            if in_type_block {
                type_blocks.insert(i);
            }
            if !scope_table.is_function(child)
                && (prev == "=>"
                    || (i > 0 && close_to_open.contains_key(&(i - 1)))
                    || annotations.contains_key(&i))
            {
                let end_opt = annotations.get(&i).copied().or_else(|| {
                    let back = if prev == "=>" { 2 } else { 1 };
                    i.checked_sub(back)
                });
                if let Some(end) = end_opt {
                    let start = close_to_open.get(&end).copied().map_or(end, |op| op + 1);
                    let callee = if start > 1 { toks[start - 2].raw(src) } else { "" };
                    if prev == "=>" || toks[end].js_role != JsRole::ControlClose || callee == "catch" {
                        if callee != "catch" {
                            scope_table.mark_function(child);
                        }
                        let names = js_binding_names(
                            toks,
                            ends,
                            start,
                            (start + 1).max(end).min(toks.len()),
                            src,
                        );
                        scope_table.bind(child, names);
                        scope_table.add_param_range(start, i, names);
                    }
                }
            }
        }

        if raw == "=>" && i + 1 < toks.len() && toks[i + 1].raw(src) != "{" {
            let has_close = i > 0 && close_to_open.contains_key(&(i - 1));
            let start = if has_close {
                close_to_open[&(i - 1)] + 1
            } else {
                i.saturating_sub(1)
            };
            let hi = i - usize::from(has_close);
            if start < hi {
                let names = js_binding_names(toks, ends, start, hi, src);
                if names != 0 {
                    scope_table.add_param_range(start, body_ends[i + 1], names);
                }
            }
        }

        if matches!(raw, "const" | "let" | "var")
            && i + 1 < toks.len()
            && matches!(toks[i + 1].raw(src), "{" | "[")
            && ends[i + 1] >= 0
        {
            let names = js_binding_names(toks, ends, i + 1, ends[i + 1] as usize + 1, src);
            if raw == "var" {
                scope_table.bind_hoisted(scope, names);
            } else {
                scope_table.bind(scope, names);
            }
        }

        if tok.kind != TokKind::Ident {
            continue;
        }
        let name = js_identifier(raw);
        if !matches!(name.as_ref(), "module" | "require" | "import") {
            continue;
        }
        if name == "import" && !matches!(prev, "." | "?." | "#")
            && let Some((arg, false)) = js_static(toks, ends, i, true, src)
        {
            import_end = arg.start;
            import_scope = scope;
        }
        let nxt = if i + 1 < toks.len() { toks[i + 1].raw(src) } else { "" };
        let kw_offset = if prev == "*" { 2 } else { 1 };
        let opening = angles.get(&(i + 1)).copied().unwrap_or(i + 1);
        let is_type_alias_import = typescript
            && prev == "as"
            && i >= 3
            && toks[i - 3].raw(src) == "type"
            && toks[i - 2].kind == TokKind::Ident;

        if i >= kw_offset
            && matches!(toks[i - kw_offset].raw(src), "function" | "class")
            && !(i > kw_offset && matches!(toks[i - kw_offset - 1].raw(src), "." | "?." | "#"))
        {
            let keyword = i - kw_offset;
            declarations.insert(i);
            let start = keyword - usize::from(keyword > 0 && toks[keyword - 1].raw(src) == "async");
            let body = if nxt == "(" && ends[i + 1] >= 0 { ends[i + 1] as usize + 1 } else { i + 1 };
            let expression = start > 0
                && matches!(toks[start - 1].raw(src), "=" | "(" | "[" | "," | ":" | "return" | "=>");
            let bit = binding_bit(name.as_ref());
            if expression && toks[keyword].raw(src) == "function" {
                let region = js_function_body(toks, ends, body, src);
                if let Some((fn_open, _)) = region {
                    scope_table.mark_function(fn_open + 1);
                    let params = if body > 0 {
                        js_binding_names(toks, ends, i + 2, body - 1, src)
                    } else {
                        0
                    };
                    scope_table.bind(fn_open + 1, bit | params);
                    for (j, t) in toks.iter().enumerate().take(fn_open).skip(body) {
                        if t.raw(src) == "{" {
                            type_blocks.insert(j);
                        }
                    }
                }
                scope_table.add_param_range(i + 1, region.map_or(body, |r| r.0), bit);
            } else if expression && body < toks.len() && toks[body].raw(src) == "{" {
                scope_table.bind(body + 1, bit);
            } else {
                scope_table.bind(scope, bit);
            }
        } else if opening < toks.len()
            && toks[opening].raw(src) == "("
            && (member || in_type_block)
            && ends[opening] >= 0
        {
            let mut first = js_member_start(toks, scope, i, src);
            let after = ends[opening] as usize + 1;
            if !js_param_list(toks, ends, angles, opening, false, src)
                || (name == "import"
                    && (after >= toks.len() || !matches!(toks[after].raw(src), "{" | ":"))
                    && !js_param_list(toks, ends, angles, opening, true, src))
            {
                continue;
            }
            if in_class_block {
                first = js_decorator_start(toks, scope, first, &close_to_open, src);
            }
            if initializers.contains(&scope) {
                if !js_field_ended(toks, scope, first, src) {
                    continue;
                }
                initializers.remove(&scope);
            }
            let is_object_literal = in_member_block && !in_class_block && !in_type_block;
            let lead_ok = first == scope
                || toks[first - 1].raw(src) == ","
                || (!is_object_literal
                    && (matches!(toks[first - 1].raw(src), ";" | "}")
                        || toks[first - 1].line < toks[first].line));
            if lead_ok && after < toks.len() {
                let araw = toks[after].raw(src);
                if matches!(araw, "{" | ":")
                    || (!is_object_literal
                        && (matches!(araw, ";" | "," | "}") || toks[after].line > toks[after - 1].line))
                {
                    declarations.insert(i);
                }
            }
        } else if (matches!(prev, "import" | "as") || (matches!(prev, "{" | ",") && nxt != "as"))
            && tok.start < import_end
            && !is_type_alias_import
        {
            scope_table.bind(import_scope, binding_bit(name.as_ref()));
        } else if matches!(prev, "let" | "const" | "var")
            || (nxt == "="
                && !matches!(prev, "." | "?." | "#")
                && !(typescript && prev == "type")
                && !(member
                    && in_class_block
                    && (!initializers.contains(&scope)
                        || js_field_ended(toks, scope, js_member_start(toks, scope, i, src), src))))
        {
            let bit = binding_bit(name.as_ref());
            if prev == "var" {
                scope_table.bind_hoisted(scope, bit);
            } else {
                scope_table.bind(scope, bit);
            }
        } else if name == "module"
            && i + 3 < toks.len()
            && js_identifier(toks[i + 1].raw(src)) == "."
            && js_identifier(toks[i + 2].raw(src)) == "require"
            && js_identifier(toks[i + 3].raw(src)) == "="
        {
            scope_table.bind(scope, BIND_MODULE);
        }
    }
    scope_table.finish(toks, &scopes, inherited, declarations, src)
}
