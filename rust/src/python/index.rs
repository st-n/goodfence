#![forbid(unsafe_code)]
//! Python scope indexing and skip-call location helpers for skip binding and active signatures.

use crate::cfamily::brace_replay::canon_ident;
use crate::facts_types::{
    DirectiveFact,
    LangDialect::Python2,
    snapshot::{BindMode, Bindings, Declarations},
};
use std::borrow::Cow;
use std::collections::BTreeMap;

pub(crate) struct Piece<'a> {
    pub raw: &'a str,
    pub line: u32,
    pub end: u32,
    pub column: usize,
    pub logical_start: bool,
    pub is_ident: bool,
    pub is_str: bool,
}

/// By place: where the name ends, the name, and whether it is a class.
type Bound = BTreeMap<usize, (usize, String, bool)>;

fn collect_py_targets(
    tokens: &[Piece<'_>],
    lo: usize,
    hi: usize,
    out: &mut Bound,
    wanted: &dyn Fn(&str) -> bool,
) {
    let mut i = lo;
    let mut skip_depth = 0usize;
    while i < hi {
        let r = tokens[i].raw;
        if skip_depth > 0 {
            match r {
                "(" | "[" | "{" => skip_depth += 1,
                ")" | "]" | "}" => skip_depth -= 1,
                _ => {}
            }
            i += 1;
            continue;
        }
        if matches!(r, "(" | "[") {
            let is_postfix = i > lo
                && (tokens[i - 1].is_ident || matches!(tokens[i - 1].raw, ")" | "]"));
            if is_postfix {
                skip_depth = 1;
            }
            i += 1;
            continue;
        }
        if r == "{" {
            skip_depth = 1;
            i += 1;
            continue;
        }
        if tokens[i].is_ident && (i == lo || tokens[i - 1].raw != ".") {
            let cw = canon_ident(r, Python2);
            if wanted(&cw) && (i + 1 >= hi || tokens[i + 1].raw != ".") {
                out.insert(i, (i + 1, cw.into_owned(), false));
            }
        }
        i += 1;
    }
}

fn scan_stmt(
    tokens: &[Piece<'_>],
    lo: usize,
    hi: usize,
    out: &mut Bound,
    wanted: &dyn Fn(&str) -> bool,
) {
    if lo >= hi {
        return;
    }
    let head = tokens[lo].raw;
    if matches!(head, "def" | "class" | "@")
        || (head == "async" && lo + 1 < hi && tokens[lo + 1].raw == "def")
    {
        return;
    }
    for k in lo + 1..hi {
        if tokens[k].raw == ":="
            && tokens[k - 1].is_ident
            && (k - 1 == lo || tokens[k - 2].raw != ".")
        {
            let cw = canon_ident(tokens[k - 1].raw, Python2);
            if wanted(&cw) {
                out.insert(k - 1, (k, cw.into_owned(), false));
            }
        }
    }
    if head == "for" || (head == "async" && lo + 1 < hi && tokens[lo + 1].raw == "for") {
        let start = lo + 1 + usize::from(head == "async");
        let mut d = 0usize;
        for k in start..hi {
            match tokens[k].raw {
                "(" | "[" | "{" => d += 1,
                ")" | "]" | "}" => d = d.saturating_sub(1),
                "in" if d == 0 => {
                    collect_py_targets(tokens, start, k, out, wanted);
                    return;
                }
                _ => {}
            }
        }
        return;
    }
    if matches!(head, "with" | "except")
        || (head == "async" && lo + 1 < hi && tokens[lo + 1].raw == "with")
    {
        let mut d = 0usize;
        let mut k = lo + 1 + usize::from(head == "async");
        while k < hi {
            match tokens[k].raw {
                "(" | "[" | "{" => d += 1,
                ")" | "]" | "}" => d = d.saturating_sub(1),
                "as" if d == 0 => {
                    let mut end = k + 1;
                    let mut td = 0usize;
                    while end < hi {
                        match tokens[end].raw {
                            "(" | "[" | "{" => td += 1,
                            ")" | "]" | "}" => td = td.saturating_sub(1),
                            "," | ":" if td == 0 => break,
                            _ => {}
                        }
                        end += 1;
                    }
                    collect_py_targets(tokens, k + 1, end, out, wanted);
                    k = end;
                    continue;
                }
                _ => {}
            }
            k += 1;
        }
        return;
    }
    if matches!(head, "import" | "from") {
        if let Some(imp) = (lo..hi).find(|&k| tokens[k].raw == "import") {
            let mut k = imp + 1;
            while k < hi {
                if tokens[k].is_ident {
                    if k + 2 < hi && tokens[k + 1].raw == "as" && tokens[k + 2].is_ident {
                        let cw = canon_ident(tokens[k + 2].raw, Python2);
                        if wanted(&cw) {
                            out.insert(k + 2, (k + 3, cw.into_owned(), false));
                        }
                        k += 3;
                        continue;
                    }
                    let cw = canon_ident(tokens[k].raw, Python2);
                    // Asked last, and once for each path, because it reads the path to its end.
                    let is_renamed = || tokens[k..hi].iter().map(|t| t.raw).find(|raw| matches!(*raw, "," | "as")) == Some("as");
                    if wanted(&cw) && (k == imp + 1 || tokens[k - 1].raw != ".") && !is_renamed() {
                        out.insert(k, (k + 1, cw.into_owned(), false));
                    }
                }
                k += 1;
            }
        }
        return;
    }
    let mut d = 0usize;
    let mut eqs = vec![];
    let mut colon = None;
    for (k, tok) in tokens.iter().enumerate().take(hi).skip(lo) {
        match tok.raw {
            "(" | "[" | "{" => d += 1,
            ")" | "]" | "}" => d = d.saturating_sub(1),
            "=" if d == 0 => eqs.push(k),
            ":" if d == 0 && colon.is_none() && eqs.is_empty() => colon = Some(k),
            _ => {}
        }
    }
    if let Some(c) = colon {
        let (mut a, mut b) = (lo, c);
        while a + 2 <= b && tokens[a].raw == "(" && tokens[b - 1].raw == ")" {
            a += 1;
            b -= 1;
        }
        if b == a + 1 && tokens[a].is_ident {
            let cw = canon_ident(tokens[a].raw, Python2);
            if wanted(&cw) {
                out.insert(a, (a + 1, cw.into_owned(), false));
            }
        }
        return;
    }
    let mut prev = lo;
    for eq in eqs {
        collect_py_targets(tokens, prev, eq, out, wanted);
        prev = eq + 1;
    }
}

fn parse_class_bases(tokens: &[Piece<'_>], open: usize, close: usize) -> Vec<String> {
    let mut bases = vec![];
    let mut part_start = open + 1;
    let mut d = 0usize;
    for k in open + 1..=close {
        if k < close {
            match tokens[k].raw {
                "(" | "[" | "{" => {
                    d += 1;
                    continue;
                }
                ")" | "]" | "}" => {
                    d = d.saturating_sub(1);
                    continue;
                }
                "," if d == 0 => {}
                _ => continue,
            }
        }
        let seg = &tokens[part_start..k];
        if !seg.is_empty()
            && seg[0].is_ident
            && !seg.iter().any(|t| t.raw == "=")
            && (seg.len() == 1 || seg[1].raw == "[")
        {
            bases.push(canon_ident(seg[0].raw, Python2).into_owned());
        }
        part_start = k + 1;
    }
    bases
}

const PY_COMPOUND: &[&str] = &[
    "if", "elif", "else", "for", "while", "with", "try", "except", "finally", "match", "case",
];

/// The parameters of a function or of a `lambda` that begin at `lo`.
fn collect_params(tokens: &[Piece<'_>], (lo, hi): (usize, usize), is_lambda: bool, out: &mut Bound, wanted: &dyn Fn(&str) -> bool) {
    let mut depth = 0usize;
    for k in lo..hi {
        match tokens[k].raw {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" if depth == 0 => return,
            ")" | "]" | "}" => depth -= 1,
            ":" if depth == 0 && is_lambda => return,
            raw if depth == 0 && tokens[k].is_ident && (k == lo || matches!(tokens[k - 1].raw, "," | "*" | "**")) => {
                let name = canon_ident(raw, Python2);
                if wanted(&name) {
                    out.insert(k, (k + 1, name.into_owned(), false));
                }
            }
            _ => {}
        }
    }
}

/// The places between `lo` and `hi` that bind one of the wanted names. What a function or a class in there binds for itself
/// is left out, because that is another scope. With `own` that holds for a `def` at `lo` too, and for each `lambda` and list.
pub(crate) fn bound_places(tokens: &[Piece<'_>], (lo, hi): (usize, usize), own: bool, wanted: &dyn Fn(&str) -> bool) -> Vec<(usize, String)> {
    let word = |i: usize| tokens.get(i).map_or("", |t| t.raw);
    let head = |start: usize| start + usize::from(word(start) == "async");
    let opens = |start: usize| matches!(word(start), "def" | "class");
    let mut out = Bound::new();
    let (mut start, mut depth, mut inside) = (lo, 0usize, None);
    for i in lo..=hi {
        let is_new = i == hi || tokens[i].logical_start;
        if let Some(column) = inside {
            if i < hi && !(is_new && tokens[i].column <= column) {
                continue;
            }
            (inside, start) = (None, i);
        }
        let first = head(start);
        if start < i && (is_new || depth == 0 && (word(i) == ";" || word(i) == ":" && (opens(first) || PY_COMPOUND.contains(&word(first))))) {
            match word(first) {
                "def" | "class" => {
                    let name = canon_ident(word(first + 1), Python2);
                    if first + 1 < i && wanted(&name) {
                        out.insert(first + 1, (first + 2, name.into_owned(), false));
                    }
                    let is_asked = !own && first == lo;
                    if let Some(open) = (first..i).find(|&k| is_asked && word(k) == "(") {
                        collect_params(tokens, (open + 1, i), false, &mut out, wanted);
                    }
                    inside = (!is_asked).then(|| tokens[start].column);
                }
                "del" | "case" => collect_py_targets(tokens, first + 1, (first..i).find(|&k| word(k) == "if").unwrap_or(i), &mut out, wanted),
                _ => scan_stmt(tokens, start, i, &mut out, wanted),
            }
            // These names end with the statement, so they matter only if it asks one of them for something.
            let is_used = |name: &str| (start..i).any(|k| matches!(word(k + 1), "(" | ".") && canon_ident(word(k), Python2) == name);
            let wanted = &|name: &str| wanted(name) && is_used(name);
            for k in (start..i).filter(|_| !own) {
                if word(k) == "lambda" {
                    collect_params(tokens, (k + 1, i), true, &mut out, wanted);
                } else if word(k) == "for" && k > first && let Some(end) = (k..i).find(|&end| word(end) == "in") {
                    collect_py_targets(tokens, k + 1, end, &mut out, wanted);
                }
            }
            start = i + usize::from(!is_new);
            depth = if is_new { 0 } else { depth };
        }
        match word(i) {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    out.into_iter().map(|(at, (_, name, _))| (at, name)).collect()
}

pub(super) fn index_python(tokens: &[Piece<'_>]) -> (Bindings, BTreeMap<usize, usize>) {
    let mut decls = Declarations::default();
    let word = |i: usize| tokens.get(i).map_or("", |v| v.raw);
    let mut ends = BTreeMap::new();
    let mut parens = vec![];
    for (i, t) in tokens.iter().enumerate() {
        if t.raw == "(" {
            parens.push(i);
        } else if t.raw == ")"
            && let Some(open) = parens.pop()
        {
            ends.insert(open, i);
        }
    }
    struct Scope {
        indent: usize,
        start: usize,
        is_class: bool,
        name: String,
        parent_class: Option<usize>,
        body_indent: Option<usize>,
        header_done: bool,
        saw_control: bool,
    }
    let mut stack: Vec<Scope> = vec![];
    let mut mark = false;
    let mut depth = 0usize;
    let mut stmt_start: Option<usize> = None;
    let mut stmt_in_class = false;
    let mut stmt_compound = false;
    let mut line_uncond_mod = false;
    let mut line_uncond_setup: Option<usize> = None;
    let flush = |lo: Option<usize>,
                 hi: usize,
                 in_cls: bool,
                 entries: &mut Bound| {
        if in_cls && let Some(a) = lo && a < hi {
            scan_stmt(tokens, a, hi, entries, &|name| name.starts_with("test"));
        }
    };
    for (i, t) in tokens.iter().enumerate() {
        let cw = if t.is_ident {
            canon_ident(t.raw, Python2)
        } else {
            Cow::Borrowed(t.raw)
        };
        if depth == 0 && t.logical_start {
            flush(stmt_start, i, stmt_in_class, &mut decls.entries);
            mark = false;
            while stack.last().is_some_and(|s| t.column <= s.indent) {
                let s = stack.pop().unwrap();
                decls.entries.get_mut(&s.start).unwrap().0 = i;
            }
            stmt_start = Some(i);
            stmt_in_class = stack.last().is_some_and(|s| s.is_class);
            stmt_compound = PY_COMPOUND.contains(&t.raw)
                || (t.raw == "async" && matches!(word(i + 1), "for" | "with"));
            line_uncond_mod = stack.is_empty() && t.column == 0 && !stmt_compound;
            line_uncond_setup = None;
            if let Some(top) = stack.last_mut()
                && !top.is_class
                && matches!(top.name.as_str(), "setUp" | "setUpClass" | "setup_method")
                && let Some(pcls) = top.parent_class
            {
                let bi = *top.body_indent.get_or_insert(t.column);
                if t.column == bi {
                    if stmt_compound {
                        top.saw_control = true;
                    } else if !top.saw_control {
                        line_uncond_setup = Some(pcls);
                    }
                }
            }
        }
        if depth == 0 && stmt_start == Some(i) {
            if line_uncond_mod {
                decls.module_uncond.insert(i);
            }
            if let Some(pcls) = line_uncond_setup {
                decls.setup_class.insert(i, pcls);
            }
        }
        if t.is_ident && cw == "pytestmark" && word(i + 1) == "=" {
            mark = true;
        }
        if mark {
            decls.marks.insert(i);
        }
        if matches!(t.raw, "def" | "class") && i + 1 < tokens.len() {
            let indent = if i > 0 && word(i - 1) == "async" {
                tokens[i - 1].column
            } else {
                t.column
            };
            let is_class = t.raw == "class";
            let name = if tokens[i + 1].is_ident {
                canon_ident(tokens[i + 1].raw, Python2).into_owned()
            } else {
                tokens[i + 1].raw.into()
            };
            let parent_class = stack.last().and_then(|s| s.is_class.then_some(s.start));
            decls.entries.insert(i, (tokens.len(), name.clone(), is_class));
            if is_class
                && i + 2 < tokens.len()
                && tokens[i + 2].raw == "("
                && let Some(&close) = ends.get(&(i + 2))
            {
                let bases = parse_class_bases(tokens, i + 2, close);
                if !bases.is_empty() {
                    decls.class_bases.insert(i, bases);
                }
            }
            stack.push(Scope {
                indent,
                start: i,
                is_class,
                name,
                parent_class,
                body_indent: None,
                header_done: false,
                saw_control: false,
            });
            (stmt_start, stmt_in_class, stmt_compound, line_uncond_mod, line_uncond_setup) =
                (None, false, false, false, None);
        }
        match t.raw {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            ";" if depth == 0 => {
                flush(stmt_start, i, stmt_in_class, &mut decls.entries);
                stmt_start = Some(i + 1);
                stmt_in_class = stack.last().is_some_and(|s| s.is_class);
                stmt_compound = false;
            }
            ":" if depth == 0 => {
                if stmt_compound {
                    flush(stmt_start, i, stmt_in_class, &mut decls.entries);
                    stmt_start = Some(i + 1);
                    stmt_in_class = stack.last().is_some_and(|s| s.is_class);
                    stmt_compound = false;
                } else if let Some(top) = stack.last_mut()
                    && !top.header_done
                {
                    top.header_done = true;
                    if !top.is_class
                        && matches!(top.name.as_str(), "setUp" | "setUpClass" | "setup_method")
                        && let Some(pcls) = top.parent_class
                        && i + 1 < tokens.len()
                        && !tokens[i + 1].logical_start
                    {
                        if PY_COMPOUND.contains(&tokens[i + 1].raw) {
                            top.saw_control = true;
                        } else {
                            stmt_start = Some(i + 1);
                            line_uncond_setup = Some(pcls);
                        }
                    } else if top.is_class && i + 1 < tokens.len() && !tokens[i + 1].logical_start {
                        stmt_start = Some(i + 1);
                        stmt_in_class = true;
                    }
                }
            }
            _ => {}
        }
    }
    flush(stmt_start, tokens.len(), stmt_in_class, &mut decls.entries);
    (decls.bind(tokens.len()), ends)
}

fn read_piece_callee(
    tokens: &[Piece<'_>],
    start: usize,
    limit: usize,
    ends: &BTreeMap<usize, usize>,
) -> Option<usize> {
    let mut frames: Vec<(usize, usize)> = Vec::new();
    let (mut cur, mut hi) = (start, limit);
    while cur < hi && tokens[cur].raw == "(" {
        let &cp = ends.get(&cur)?;
        if cp >= hi {
            return None;
        }
        frames.push((cp, hi));
        cur += 1;
        hi = cp;
    }
    if cur >= hi || !tokens[cur].is_ident {
        return None;
    }
    let mut pos = cur + 1;
    if tokens[cur].raw == "super"
        && pos < hi
        && tokens[pos].raw == "("
        && let Some(&cp) = ends.get(&pos)
        && cp < hi
    {
        pos = cp + 1;
    }
    loop {
        while pos + 1 < hi && tokens[pos].raw == "." && tokens[pos + 1].is_ident {
            pos += 2;
        }
        let Some((cp, outer_hi)) = frames.pop() else {
            return Some(pos);
        };
        if pos != cp {
            return None;
        }
        pos = cp + 1;
        hi = outer_hi;
    }
}

fn has_allow_module_level_true(span: &[Piece<'_>], call_open: usize) -> bool {
    if call_open >= span.len() || span[call_open].raw != "(" {
        return false;
    }
    let end = span.len().saturating_sub(1);
    let (mut d, mut part_start) = (0usize, call_open + 1);
    for k in call_open + 1..=end {
        if k < end {
            match span[k].raw {
                "(" | "[" | "{" => {
                    d += 1;
                    continue;
                }
                ")" | "]" | "}" => {
                    d = d.saturating_sub(1);
                    continue;
                }
                "," if d == 0 => {}
                _ => continue,
            }
        }
        let arg = &span[part_start..k];
        if arg.len() == 3
            && arg[0].is_ident
            && canon_ident(arg[0].raw, Python2) == "allow_module_level"
            && arg[1].raw == "="
            && arg[2].is_ident
            && canon_ident(arg[2].raw, Python2) == "True"
        {
            return true;
        }
        part_start = k + 1;
    }
    false
}

pub(super) fn locate_python_skip<'a>(
    tokens: &'a [Piece<'a>],
    ends: &BTreeMap<usize, usize>,
    cursor: &mut usize,
    d: &DirectiveFact,
) -> Option<(usize, &'a [Piece<'a>], usize)> {
    let word = |i: usize| tokens.get(i).map_or("", |v| v.raw);
    let (_, _, snippet) = crate::graph::skip("", d);
    while *cursor < tokens.len() && tokens[*cursor].line < d.line {
        *cursor += 1;
    }
    while *cursor < tokens.len() && tokens[*cursor].line == d.line {
        let i = *cursor;
        *cursor += 1;
        let head = word(i);
        if head.is_empty() || !snippet.starts_with(head) {
            continue;
        }
        let prefix = usize::from(matches!(head, "@" | "raise"));
        let Some(call_pos) = read_piece_callee(tokens, i + prefix, tokens.len(), ends) else {
            continue;
        };
        let Some(prefix_toks) = tokens.get(i..call_pos) else {
            continue;
        };
        let name = prefix_toks.iter().map(|t| t.raw).collect::<Vec<_>>().join(" ");
        let j = if word(call_pos) == "(" {
            ends.get(&call_pos).map_or(tokens.len(), |k| k + 1)
        } else {
            call_pos
        };
        let span = &tokens[i..j];
        if span.last().is_none_or(|v| v.end != d.end_line) {
            continue;
        }
        if snippet.strip_prefix(&name).is_some_and(|s| s.is_empty() || s.starts_with(" ("))
            || name.starts_with(snippet) && snippet.chars().count() == 80
        {
            *cursor = j;
            return Some((i, span, call_pos - i));
        }
    }
    None
}

pub(super) fn python_skip_mode(
    targets: &Bindings,
    i: usize,
    span: &[Piece<'_>],
    call_rel: usize,
) -> BindMode {
    if span[0].raw == "@" {
        BindMode::NextDecl
    } else if targets.is_setup_class(i) {
        BindMode::EnclosingClass
    } else if targets.is_module_uncond(i)
        && (span[0].raw == "raise" || has_allow_module_level_true(span, call_rel))
    {
        BindMode::EnclosingAttr
    } else {
        BindMode::Enclosing
    }
}
