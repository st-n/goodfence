#![forbid(unsafe_code)]

//! JS/TS callee parsing, argument digesting, and header boundary helpers.

use crate::cfamily::lex::{JsRole, Tok, TokKind};
use crate::cfamily::lex_literals::{cs_identifier, js_identifier};
use crate::cfamily::tokens::{
    has_unescaped_template_hole, js_literal, match_delim, splice_cpp_raw,
};
use crate::facts_types::LangDialect;
use std::borrow::Cow;
use unicode_normalization::UnicodeNormalization;

/// I2-46: Single canonical identifier normalizer shared by skip scanners and scope indexes.
pub(crate) fn canon_ident<'a>(raw: &'a str, lang: LangDialect) -> Cow<'a, str> {
    match lang {
        LangDialect::JavaScript | LangDialect::TypeScript | LangDialect::Jsx | LangDialect::Tsx => {
            js_identifier(raw)
        }
        LangDialect::Python2 => {
            if raw.is_ascii() {
                Cow::Borrowed(raw)
            } else {
                Cow::Owned(raw.nfkc().collect())
            }
        }
        LangDialect::C | LangDialect::Cpp => splice_cpp_raw(raw),
        LangDialect::CSharp => cs_identifier(raw),
        LangDialect::Swift | LangDialect::Kotlin => Cow::Borrowed(raw.trim_matches('`')),
        LangDialect::Rust => Cow::Borrowed(raw.strip_prefix("r#").unwrap_or(raw)),
        LangDialect::Wgsl => Cow::Borrowed(raw),
    }
}

// ---------------------------------------------------------------------------
// JS/TS callee canonicalization, computed member folding & arg digest (I2-49, I2-50)
// ---------------------------------------------------------------------------

pub(crate) const JS_CALLS: [&str; 5] = ["xit", "xtest", "xdescribe", "fit", "fdescribe"];
pub(crate) const JS_ROOTS: [&str; 4] = ["test", "it", "describe", "this"];
pub(super) const JS_GLOBALS: [&str; 4] = ["globalThis", "window", "self", "global"];

fn key_literal(t: Tok, src: &str) -> Result<Option<String>, ()> {
    if t.kind != TokKind::Str {
        return Ok(None);
    }
    let raw = t.slice(src);
    if raw.starts_with('`')
        && raw.ends_with('`')
        && raw.len() >= 2
        && has_unescaped_template_hole(&raw[1..raw.len() - 1])
    {
        return Ok(None);
    }
    js_literal(t, src).map(Some).ok_or(())
}

pub(crate) fn fold_key(mut toks: &[Tok], src: &str, limit: u8) -> Result<Option<String>, ()> {
    if limit == 0 {
        return Err(());
    }
    while toks.len() >= 2
        && toks[0].raw(src) == "("
        && toks.last().unwrap().raw(src) == ")"
        && match_delim(toks, 0, src) == toks.len() - 1
    {
        toks = &toks[1..toks.len() - 1];
    }
    if let [literal] = toks {
        return key_literal(*literal, src);
    }
    let mut value = Some(String::new());
    let mut start = 0;
    let mut depth = 0usize;
    for i in 0..=toks.len() {
        match toks.get(i).map(|t| t.raw(src)) {
            Some("(" | "[" | "{") => depth += 1,
            Some(")" | "]" | "}") => depth = depth.saturating_sub(1),
            Some("+") | None if depth == 0 => {
                if start == 0 && i == toks.len() {
                    return Ok(None);
                }
                match (&mut value, fold_key(&toks[start..i], src, limit - 1)?) {
                    (Some(s), Some(part)) => s.push_str(&part),
                    _ => value = None,
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    Ok(value)
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct Members {
    pub skip: bool,
    pub only: bool,
    pub todo: bool,
    pub describe: bool,
    pub any: bool,
    pub each_only: bool,
}

impl Members {
    fn merge(&mut self, other: Self) {
        self.skip |= other.skip;
        self.only |= other.only;
        self.todo |= other.todo;
        self.describe |= other.describe;
        self.any |= other.any;
        self.each_only &= other.each_only;
    }
    pub(super) fn add(&mut self, name: &str, this: bool) {
        self.any = true;
        if name != "each" {
            self.each_only = false;
        }
        match name {
            "skip" => self.skip = true,
            "skipIf" if !this => self.skip = true,
            "only" if !this => self.only = true,
            "todo" if !this => self.todo = true,
            "describe" if !this => self.describe = true,
            _ => {}
        }
    }

    pub(super) fn computed(&mut self, key: &[Tok], holes: &[Vec<Tok>], src: &str, this: bool) {
        self.any = true;
        self.each_only = false;
        let mut visit = |seq: &[Tok], fold: bool| {
            if fold {
                match fold_key(seq, src, 64) {
                    Ok(Some(value)) => return self.add(&value, this),
                    Err(()) => return self.skip = true,
                    Ok(None) => {}
                }
            }
            for tok in seq {
                match key_literal(*tok, src) {
                    Ok(Some(value)) => self.add(&value, this),
                    Err(()) => self.skip = true,
                    _ => {}
                }
            }
        };
        let Some((open, rest)) = key.split_first() else { return };
        let Some((close, inner)) = rest.split_last() else {
            return;
        };
        match fold_key(inner, src, 64) {
            Ok(Some(value)) => return self.add(&value, this),
            Err(()) => return self.skip = true,
            Ok(None) => visit(inner, false),
        }
        for hole in holes {
            if let [first, ..] = hole.as_slice()
                && first.start > open.start
                && hole.last().unwrap().end <= close.end
            {
                visit(hole, true);
            }
        }
    }
}

#[derive(Clone)]
enum Step {
    Ident(String),
    Bracket(usize, usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum RootKind {
    Xit,
    Xtest,
    Xdescribe,
    Fit,
    Fdescribe,
    Test,
    It,
    Describe,
    This,
}

impl RootKind {
    fn parse(s: &str, stripped_global: bool) -> Option<Self> {
        match s {
            "xit" => Some(Self::Xit),
            "xtest" => Some(Self::Xtest),
            "xdescribe" => Some(Self::Xdescribe),
            "fit" => Some(Self::Fit),
            "fdescribe" => Some(Self::Fdescribe),
            "test" => Some(Self::Test),
            "it" => Some(Self::It),
            "describe" => Some(Self::Describe),
            "this" if !stripped_global => Some(Self::This),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Xit => "xit",
            Self::Xtest => "xtest",
            Self::Xdescribe => "xdescribe",
            Self::Fit => "fit",
            Self::Fdescribe => "fdescribe",
            Self::Test => "test",
            Self::It => "it",
            Self::Describe => "describe",
            Self::This => "this",
        }
    }

    fn is_simple(self) -> bool {
        matches!(self, Self::Xit | Self::Xtest | Self::Xdescribe | Self::Fit | Self::Fdescribe)
    }

    fn is_this(self) -> bool {
        self == Self::This
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum BranchState {
    PureGlobal,
    Resolved {
        root: RootKind,
        tlen: u8,
        members: Members,
    },
}

#[derive(Clone, Default)]
struct ExprSummary(Vec<BranchState>);

impl ExprSummary {
    fn push_unique(&mut self, bs: BranchState) {
        if !self.0.contains(&bs) {
            self.0.push(bs);
        }
    }
}

#[derive(Default)]
pub(crate) struct JsCalleeCache {
    parens: std::collections::HashMap<usize, ExprSummary>,
}

impl JsCalleeCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

fn close_of(ends: &[isize], i: usize) -> Option<usize> {
    ends.get(i).copied().and_then(|j| usize::try_from(j).ok()).filter(|&j| j > i)
}

fn can_start_paren_callee(code: &[Tok], start: usize, src: &str) -> bool {
    if start == 0 {
        return true;
    }
    let prev = code[start - 1];
    let pr = prev.raw(src);
    if pr == "?." || matches!(prev.kind, TokKind::Num | TokKind::Str | TokKind::Regex) {
        return false;
    }
    if matches!(prev.kind, TokKind::Ident | TokKind::RawIdent) {
        return matches!(
            pr,
            "return" | "throw" | "yield" | "await" | "typeof" | "void" | "delete" | "new"
                | "in" | "of" | "instanceof" | "case" | "else" | "do" | "export" | "default"
        );
    }
    match pr {
        ")" => prev.js_role == JsRole::ControlClose,
        "]" => false,
        "}" => prev.js_role != JsRole::ExprClose,
        _ => true,
    }
}

fn skip_ts_angle(code: &[Tok], mut j: usize, hi: usize, ends: &[isize], src: &str) -> Option<usize> {
    if j >= hi || code[j].raw(src) != "<" {
        return None;
    }
    let mut depth: isize = 0;
    while j < hi {
        let r = code[j].raw(src);
        match r {
            "(" | "[" | "{" => {
                let c = close_of(ends, j).filter(|&c| c < hi)?;
                j = c + 1;
            }
            ";" | "&&" | "||" | "=" => return None,
            "<" => {
                depth += 1;
                j += 1;
            }
            ">" | ">>" | ">>>" => {
                depth -= r.len() as isize;
                j += 1;
                if depth == 0 {
                    return Some(j);
                }
                if depth < 0 {
                    return None;
                }
            }
            _ => j += 1,
        }
    }
    None
}

#[derive(Clone, Copy)]
struct JsCtx<'a> {
    code: &'a [Tok],
    ends: &'a [isize],
    src: &'a str,
    typescript: bool,
    assertions: bool,
}

fn scan_postfix(ctx: JsCtx<'_>, mut pos: usize, hi: usize) -> (Vec<Step>, usize) {
    let JsCtx { code, ends, src, typescript, .. } = ctx;
    let mut steps = Vec::new();
    while pos < hi {
        let r = code[pos].raw(src);
        if typescript && r == "!" && code[pos].line == code[pos - 1].line {
            pos += 1;
            continue;
        }
        if matches!(r, "." | "?.") && pos + 1 < hi && code[pos + 1].kind == TokKind::Ident {
            let name = canon_ident(code[pos + 1].raw(src), LangDialect::JavaScript).into_owned();
            steps.push(Step::Ident(name));
            pos += 2;
            continue;
        }
        let op = pos + usize::from(r == "?.");
        if op < hi
            && code[op].raw(src) == "["
            && let Some(close) = close_of(ends, op).filter(|&c| c < hi)
        {
            steps.push(Step::Bracket(op, close));
            pos = close + 1;
            continue;
        }
        if typescript
            && r == "<"
            && let Some(after) = skip_ts_angle(code, pos, hi, ends, src)
            && (after == hi
                || matches!(code[after].raw(src), "(" | ")" | "!" | "as" | "satisfies")
                || (code[after].kind == TokKind::Str && code[after].raw(src).starts_with('`')))
        {
            pos = after;
            continue;
        }
        break;
    }
    (steps, pos)
}

fn skip_ts_tail(ctx: JsCtx<'_>, mut pos: usize, lo: usize, hi: usize) -> bool {
    let JsCtx { code, ends, src, typescript, .. } = ctx;
    while pos < hi {
        let r = code[pos].raw(src);
        if typescript && r == "!" && pos > lo && code[pos].line == code[pos - 1].line {
            pos += 1;
            continue;
        }
        if typescript && code[pos].kind == TokKind::Ident && matches!(r, "as" | "satisfies") {
            pos += 1;
            if pos >= hi {
                return false;
            }
            let mut angles: usize = 0;
            while pos < hi {
                let tr = code[pos].raw(src);
                if angles == 0
                    && (matches!(tr, "as" | "satisfies")
                        || (tr == "!" && code[pos].line == code[pos - 1].line))
                {
                    break;
                }
                match tr {
                    "(" | "[" | "{" => {
                        let Some(c) = close_of(ends, pos).filter(|&c| c < hi) else {
                            return false;
                        };
                        pos = c + 1;
                    }
                    "<" => {
                        angles += 1;
                        pos += 1;
                    }
                    ">" | ">>" | ">>>" => {
                        angles = angles.saturating_sub(tr.len());
                        pos += 1;
                    }
                    "," | ";" if angles == 0 => return false,
                    _ => pos += 1,
                }
            }
            continue;
        }
        return false;
    }
    true
}

fn acc_steps(steps: &[Step], code: &[Tok], holes: &[Vec<Tok>], src: &str, this: bool) -> (usize, Members) {
    let mut members = Members { each_only: true, ..Members::default() };
    for step in steps {
        match *step {
            Step::Ident(ref name) => members.add(name, this),
            Step::Bracket(lo, hi) => members.computed(&code[lo..=hi], holes, src, this),
        }
    }
    (steps.len(), members)
}

type BranchEval = (u8, String, bool, bool, Members);

fn is_global_step(step: &Step, code: &[Tok], src: &str) -> bool {
    match step {
        Step::Ident(s) => JS_GLOBALS.contains(&s.as_str()),
        Step::Bracket(lo, hi) => {
            matches!(fold_key(&code[lo + 1..*hi], src, 64), Ok(Some(ref s)) if JS_GLOBALS.contains(&s.as_str()))
        }
    }
}

fn eval_steps_from_start(
    steps: &[Step],
    mut stripped: bool,
    code: &[Tok],
    holes: &[Vec<Tok>],
    src: &str,
) -> Option<BranchState> {
    let mut idx = 0usize;
    while idx < steps.len() && is_global_step(&steps[idx], code, src) {
        stripped = true;
        idx += 1;
    }
    if idx >= steps.len() {
        return stripped.then_some(BranchState::PureGlobal);
    }
    let root_name: Cow<'_, str> = match &steps[idx] {
        Step::Ident(s) => Cow::Borrowed(s.as_str()),
        Step::Bracket(lo, hi) if stripped => match fold_key(&code[lo + 1..*hi], src, 64) {
            Ok(Some(s)) => Cow::Owned(s),
            _ => return None,
        },
        _ => return None,
    };
    let root = RootKind::parse(root_name.as_ref(), stripped)?;
    let this = root.is_this();
    let (tlen, members) = acc_steps(&steps[idx + 1..], code, holes, src, this);
    if (this && tlen > 1) || (root.is_simple() && members.any && !members.each_only) {
        return None;
    }
    Some(BranchState::Resolved { root, tlen: tlen.min(2) as u8, members })
}

fn apply_steps(
    child: &ExprSummary,
    steps: &[Step],
    code: &[Tok],
    holes: &[Vec<Tok>],
    src: &str,
    out: &mut ExprSummary,
) {
    if child.0.is_empty() {
        return;
    }
    if steps.is_empty() {
        for &bs in &child.0 {
            out.push_unique(bs);
        }
        return;
    }
    let mut pg_res: Option<Option<BranchState>> = None;
    let mut non_this_acc: Option<(usize, Members)> = None;
    let mut this_acc: Option<(usize, Members)> = None;
    for &bs in &child.0 {
        match bs {
            BranchState::PureGlobal => {
                let res = *pg_res.get_or_insert_with(|| {
                    eval_steps_from_start(steps, true, code, holes, src)
                });
                if let Some(next) = res {
                    out.push_unique(next);
                }
            }
            BranchState::Resolved { root, tlen, mut members } => {
                let (slen, sm) = if root.is_this() {
                    *this_acc.get_or_insert_with(|| acc_steps(steps, code, holes, src, true))
                } else {
                    *non_this_acc.get_or_insert_with(|| acc_steps(steps, code, holes, src, false))
                };
                let new_tlen = (tlen as usize + slen).min(2) as u8;
                members.merge(sm);
                if (root.is_this() && new_tlen > 1)
                    || (root.is_simple() && members.any && !members.each_only)
                {
                    continue;
                }
                out.push_unique(BranchState::Resolved { root, tlen: new_tlen, members });
            }
        }
    }
}

fn finalize_best(summary: &ExprSummary) -> Option<BranchEval> {
    let mut best: Option<BranchEval> = None;
    for &bs in &summary.0 {
        let BranchState::Resolved { root, tlen, members } = bs else {
            continue;
        };
        let this = root.is_this();
        let simple = root.is_simple();
        if (this && tlen != 1) || (simple && members.any && !members.each_only) {
            continue;
        }
        let root_s = root.as_str();
        let focused = members.only || (simple && !root_s.starts_with('x'));
        let rank = if focused {
            3
        } else if simple || members.skip {
            2
        } else if members.todo {
            1
        } else {
            0
        };
        if best.as_ref().is_none_or(|b| rank > b.0) {
            best = Some((rank, root_s.to_owned(), this, simple, members));
        }
    }
    best
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OpKind {
    Q,
    Colon,
    Logic,
}

enum Part {
    Leaf(BranchState),
    Paren(usize, Vec<Step>),
}

struct Frame {
    open: usize,
    parts: Vec<Part>,
    next_part: usize,
    summary: ExprSummary,
}

fn build_frame(ctx: JsCtx<'_>, open: usize, holes: &[Vec<Tok>]) -> Frame {
    let JsCtx { code, ends, src, assertions, .. } = ctx;
    let Some(close) = close_of(ends, open).filter(|&c| c < code.len()) else {
        return Frame { open, parts: Vec::new(), next_part: 0, summary: ExprSummary::default() };
    };
    let lo0 = open + 1;
    let hi0 = close;
    let mut eff_lo = lo0;
    let mut ops: Vec<(usize, OpKind)> = Vec::new();
    let mut k = lo0;
    while k < hi0 {
        match code[k].raw(src) {
            "(" | "[" | "{" => {
                let Some(c) = close_of(ends, k).filter(|&c| c < hi0) else {
                    return Frame { open, parts: Vec::new(), next_part: 0, summary: ExprSummary::default() };
                };
                k = c + 1;
                continue;
            }
            "," => {
                ops.clear();
                eff_lo = k + 1;
            }
            "?" => ops.push((k, OpKind::Q)),
            ":" => ops.push((k, OpKind::Colon)),
            "||" | "&&" | "??" => ops.push((k, OpKind::Logic)),
            _ => {}
        }
        k += 1;
    }
    let m = ops.len();
    let mut match_colon = vec![usize::MAX; m];
    let mut q_stack: Vec<usize> = Vec::new();
    for (idx, &(_, kind)) in ops.iter().enumerate() {
        match kind {
            OpKind::Q => q_stack.push(idx),
            OpKind::Colon => {
                if let Some(qi) = q_stack.pop() {
                    match_colon[qi] = idx;
                }
            }
            OpKind::Logic => {}
        }
    }
    let mut next_q = vec![usize::MAX; m + 1];
    for idx in (0..m).rev() {
        next_q[idx] = if ops[idx].1 == OpKind::Q { idx } else { next_q[idx + 1] };
    }
    let mut parts: Vec<Part> = Vec::new();
    let mut work: Vec<(usize, usize, usize, usize)> = vec![(eff_lo, hi0, 0, m)];
    while let Some((lo, hi, olo, ohi)) = work.pop() {
        if lo >= hi {
            continue;
        }
        let q_idx = next_q[olo];
        if q_idx < ohi && match_colon[q_idx] < ohi {
            let c_idx = match_colon[q_idx];
            work.push((ops[c_idx].0 + 1, hi, c_idx + 1, ohi));
            work.push((ops[q_idx].0 + 1, ops[c_idx].0, q_idx + 1, c_idx));
            continue;
        }
        let mut prev = lo;
        let mut prev_o = olo;
        let mut segs: Vec<(usize, usize, usize, usize)> = Vec::new();
        for (oi, &(tok_idx, kind)) in ops.iter().enumerate().take(ohi).skip(olo) {
            if kind == OpKind::Logic {
                segs.push((prev, tok_idx, prev_o, oi));
                prev = tok_idx + 1;
                prev_o = oi + 1;
            }
        }
        if !segs.is_empty() {
            segs.push((prev, hi, prev_o, ohi));
            for seg in segs.into_iter().rev() {
                work.push(seg);
            }
            continue;
        }
        let mut pos = lo;
        if assertions
            && code[pos].raw(src) == "<"
            && let Some(after) = skip_ts_angle(code, pos, hi, ends, src).filter(|&a| a < hi)
        {
            pos = after;
        }
        if code[pos].raw(src) == "(" {
            let Some(cl) = close_of(ends, pos).filter(|&c| c < hi) else {
                continue;
            };
            let (psteps, end_p) = scan_postfix(ctx, cl + 1, hi);
            if !skip_ts_tail(ctx, end_p, lo, hi) {
                continue;
            }
            parts.push(Part::Paren(pos, psteps));
        } else if code[pos].kind == TokKind::Ident {
            let name = canon_ident(code[pos].raw(src), LangDialect::JavaScript).into_owned();
            let (psteps, end_p) = scan_postfix(ctx, pos + 1, hi);
            if !skip_ts_tail(ctx, end_p, lo, hi) {
                continue;
            }
            let mut lsteps = Vec::with_capacity(1 + psteps.len());
            lsteps.push(Step::Ident(name));
            lsteps.extend(psteps);
            if let Some(bs) = eval_steps_from_start(&lsteps, false, code, holes, src) {
                parts.push(Part::Leaf(bs));
            }
        }
    }
    Frame { open, parts, next_part: 0, summary: ExprSummary::default() }
}

fn eval_paren<'a>(
    ctx: JsCtx<'_>,
    root_open: usize,
    holes: &[Vec<Tok>],
    cache: &'a mut JsCalleeCache,
) -> &'a ExprSummary {
    if !cache.parens.contains_key(&root_open) {
        let mut stack = vec![build_frame(ctx, root_open, holes)];
        while let Some(top) = stack.last_mut() {
            if top.next_part >= top.parts.len() {
                let done = stack.pop().expect("frame");
                cache.parens.insert(done.open, done.summary);
                continue;
            }
            match &top.parts[top.next_part] {
                Part::Leaf(bs) => {
                    top.summary.push_unique(*bs);
                    top.next_part += 1;
                }
                Part::Paren(child_open, _) => {
                    let child_open = *child_open;
                    if let Some(child_sum) = cache.parens.get(&child_open) {
                        if let Part::Paren(_, steps) = &top.parts[top.next_part] {
                            apply_steps(child_sum, steps, ctx.code, holes, ctx.src, &mut top.summary);
                        }
                        top.next_part += 1;
                    } else {
                        stack.push(build_frame(ctx, child_open, holes));
                    }
                }
            }
        }
    }
    &cache.parens[&root_open]
}

pub(crate) struct JsCallee {
    pub root: String,
    pub this: bool,
    pub simple: bool,
    pub members: Members,
    pub calls: Vec<(usize, usize)>,
    pub tagged_tok: Option<usize>,
    pub end: usize,
}

pub(crate) fn parse_jsts_callee(
    code: &[Tok],
    start: usize,
    ends: &[isize],
    holes: &[Vec<Tok>],
    src: &str,
    dialect: LangDialect,
    cache: &mut JsCalleeCache,
) -> Option<JsCallee> {
    let typescript = matches!(dialect, LangDialect::TypeScript | LangDialect::Tsx);
    let assertions = dialect == LangDialect::TypeScript;
    let ctx = JsCtx { code, ends, src, typescript, assertions };
    let (best, mut j) = if code[start].raw(src) == "(" {
        if !can_start_paren_callee(code, start, src) {
            return None;
        }
        let close0 = close_of(ends, start).filter(|&c| c < code.len())?;
        let (outer_steps, end_j) = scan_postfix(ctx, close0 + 1, code.len());
        let inner = eval_paren(ctx, start, holes, cache);
        let best = if outer_steps.is_empty() {
            finalize_best(inner)
        } else {
            let mut combined = ExprSummary::default();
            apply_steps(inner, &outer_steps, code, holes, src, &mut combined);
            finalize_best(&combined)
        };
        (best?, end_j)
    } else if code[start].kind == TokKind::Ident {
        if start > 0 && matches!(code[start - 1].raw(src), "." | "?." | "#") {
            return None;
        }
        let head = canon_ident(code[start].raw(src), LangDialect::JavaScript);
        if !JS_CALLS.contains(&head.as_ref())
            && !JS_ROOTS.contains(&head.as_ref())
            && !JS_GLOBALS.contains(&head.as_ref())
        {
            return None;
        }
        let (psteps, end_j) = scan_postfix(ctx, start + 1, code.len());
        let mut lsteps = Vec::with_capacity(1 + psteps.len());
        lsteps.push(Step::Ident(head.into_owned()));
        lsteps.extend(psteps);
        let bs = eval_steps_from_start(&lsteps, false, code, holes, src)?;
        let mut sum = ExprSummary::default();
        sum.push_unique(bs);
        (finalize_best(&sum)?, end_j)
    } else {
        return None;
    };
    let (_, root, this, simple, members) = best;
    let mut calls = Vec::new();
    let mut tagged_tok = None;
    while j < code.len() {
        let r = code[j].raw(src);
        if typescript && r == "!" && code[j].line == code[j - 1].line {
            j += 1;
            continue;
        }
        let op = j + usize::from(r == "?.");
        if typescript
            && op < code.len()
            && code[op].raw(src) == "<"
            && let Some(after) = skip_ts_angle(code, op, code.len(), ends, src)
            && after < code.len()
            && (code[after].raw(src) == "("
                || (code[after].kind == TokKind::Str && code[after].raw(src).starts_with('`')))
        {
            j = after;
            continue;
        }
        if op < code.len() && code[op].raw(src) == "(" {
            let end = close_of(ends, op).unwrap_or_else(|| match_delim(code, op, src));
            calls.push((op, end));
            j = end + 1;
            if this || (simple && !members.any) {
                break;
            }
            continue;
        }
        if code[j].kind == TokKind::Str && r.starts_with('`') {
            tagged_tok = Some(j);
            j += 1;
            if this {
                break;
            }
            continue;
        }
        break;
    }
    Some(JsCallee { root, this, simple, members, calls, tagged_tok, end: j })
}

/// I2-49: Digest all tokens of the first argument of a JS/TS call up to the top-level comma.
pub(crate) fn jsts_first_arg_digest(code: &[Tok], lo: usize, hi: usize, src: &str) -> String {
    let mut h = blake3::Hasher::new();
    let mut depth = 0usize;
    for tok in &code[lo..hi] {
        let r = tok.raw(src);
        if r == "," && depth == 0 {
            break;
        }
        match r {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            _ => {}
        }
        if tok.kind == TokKind::Str
            && let Some(val) = js_literal(*tok, src)
        {
            h.update(b"\x01");
            h.update(&(val.len() as u64).to_be_bytes());
            h.update(val.as_bytes());
        } else {
            h.update(b"\x00");
            let word = if tok.kind == TokKind::Ident {
                canon_ident(r, LangDialect::JavaScript)
            } else {
                std::borrow::Cow::Borrowed(r)
            };
            h.update(&(word.len() as u64).to_be_bytes());
            h.update(word.as_bytes());
        }
    }
    h.finalize().to_hex().to_string()
}

/// Stop at the callback opener of the final call, retaining nested arguments such as .each data.
/// I2-49: expression-bodied arrows (`=>` without `{`) belong to the header.
pub(crate) fn jsts_header_end(code: &[Tok], calls: &[(usize, usize)], end: usize, src: &str) -> usize {
    let Some(&(open, close)) = calls.last() else { return end };
    let mut i = open + 1;
    while i < close {
        match code[i].raw(src) {
            "=>" if i + 1 < close && code[i + 1].raw(src) == "{" => return i + 2,
            "{" if code[i - 1].raw(src) == ")" => return i + 1,
            "(" | "[" | "{" => i = match_delim(code, i, src) + 1,
            _ => i += 1,
        }
    }
    end
}
