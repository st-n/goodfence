#![forbid(unsafe_code)]

//! JS/TS declaration & member-block tracking (`jsts.py:484-839`) for skipping non-loader declarations.

use crate::cfamily::lex_literals::js_identifier;
use crate::cfamily::extract_brace::{BodyContext, find_function_body, jsts_type_brace};
use crate::cfamily::jsts_types::{
    JsGroups, js_after_ternary, js_assertion_body, js_field_ended, js_function_header, js_in_case_label,
};
use crate::cfamily::lang_rules::{FamilyKind, is_jsts_decl_start};
use crate::cfamily::lex::{JsRole, Tok, TokKind};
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
    let stop = stop.unwrap_or(toks.len());
    let mut pending: FxHashSet<usize> = FxHashSet::default();
    let mut dest_is_pending = false;
    while i < stop {
        let raw = toks[i].raw(src);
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
    let ternary = JsGroups { ends, angles, opens: &close_to_open, angle_opens: groups_ref.angle_opens };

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
                && (in_blocks || in_types || !js_in_case_label(toks, i - 1, &close_to_open, ternary.angle_opens, src)))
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
        while j < toks.len() {
            let jr = toks[j].raw(src);
            if matches!(jr, "{" | ";" | "=" | ":" | ")" | "}" | "]") || (raw == "class" && jr == ",") {
                break;
            }
            j = angles.get(&j).copied().unwrap_or_else(|| (j as isize).max(ends[j]) as usize + 1);
        }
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

/// Port of `_js_bindings` declaration tracking (`jsts.py:664-786`): returns token indices of
/// `function`/`class` declarations (including generator `function* <name>`) and class/interface/object
/// method declarations named `import`, `require`, or `module` so they are never emitted as loaders.
pub(crate) fn js_declarations(
    toks: &[Tok],
    groups: &JsGroups<'_>,
    typescript: bool,
    src: &str,
) -> FxHashSet<usize> {
    let ends = groups.ends;
    let angles = groups.angles;
    let mut stack: Vec<usize> = vec![0];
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

    for (i, &tok) in toks.iter().enumerate() {
        while stack.len() > 1 && ends[*stack.last().unwrap() - 1] <= i as isize {
            stack.pop();
        }
        let scope = *stack.last().unwrap();
        let prev = if i > 0 { toks[i - 1].raw(src) } else { "" };
        let scope_brace = scope.checked_sub(1);
        let in_member_block = scope_brace.is_some_and(|b| member_blocks.contains(&b));
        let in_class_block = scope_brace.is_some_and(|b| class_blocks.contains(&b));
        let in_type_block = scope_brace.is_some_and(|b| type_blocks.contains(&b));
        let member = in_member_block && i >= member_group_ends.get(&scope).copied().unwrap_or(scope);

        if typescript && tok.raw(src) == "(" && ends[i] >= 0 {
            let end = ends[i] as usize;
            let after = end + 1;
            if after < toks.len()
                && toks[after].raw(src) == ":"
                && toks[end].js_role != JsRole::ControlClose
                && (member || in_type_block || !js_in_case_label(toks, i, groups.opens, groups.angle_opens, src))
                && (member || toks[after].js_role != JsRole::ExprColon)
                && (in_type_block || !js_after_ternary(toks, groups, after, src))
                && let Some(region) = js_function_body(toks, ends, after, src)
            {
                js_type_braces(toks, groups, after + 1, &mut type_blocks, Some(region.0), false, src);
            }
        }

        if member {
            if let Some(&after_a) = angles.get(&i) {
                member_group_ends.insert(scope, after_a);
            } else if matches!(tok.raw(src), "(" | "[") && ends[i] >= 0 {
                member_group_ends.insert(scope, ends[i] as usize + 1);
            } else if tok.raw(src) == "=" {
                initializers.insert(scope);
            } else if tok.raw(src) == ";" || (tok.raw(src) == "," && !in_class_block) {
                initializers.remove(&scope);
            }
        }

        if tok.raw(src) == "{" && ends[i] >= 0 {
            stack.push(i + 1);
            if in_type_block {
                type_blocks.insert(i);
            }
        }

        if tok.kind != TokKind::Ident {
            continue;
        }
        let name = js_identifier(tok.raw(src));
        if !matches!(name.as_ref(), "module" | "require" | "import") {
            continue;
        }
        let nxt = if i + 1 < toks.len() { toks[i + 1].raw(src) } else { "" };
        let kw_offset = if prev == "*" { 2 } else { 1 };
        if i >= kw_offset {
            let keyword = i - kw_offset;
            if matches!(toks[keyword].raw(src), "function" | "class")
                && !(keyword > 0 && matches!(toks[keyword - 1].raw(src), "." | "?." | "#"))
            {
                declarations.insert(i);
                let start = keyword - usize::from(keyword > 0 && toks[keyword - 1].raw(src) == "async");
                let body = if nxt == "(" && ends[i + 1] >= 0 { ends[i + 1] as usize + 1 } else { i + 1 };
                let expression = start > 0
                    && matches!(toks[start - 1].raw(src), "=" | "(" | "[" | "," | ":" | "return" | "=>");
                if expression
                    && toks[keyword].raw(src) == "function"
                    && let Some((opening, _)) = js_function_body(toks, ends, body, src)
                {
                    for (j, t) in toks.iter().enumerate().take(opening).skip(body) {
                        if t.raw(src) == "{" {
                            type_blocks.insert(j);
                        }
                    }
                }
                continue;
            }
        }
        let opening = angles.get(&(i + 1)).copied().unwrap_or(i + 1);
        if opening < toks.len()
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
        }
    }
    declarations
}
