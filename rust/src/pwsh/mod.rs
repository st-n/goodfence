#![forbid(unsafe_code)]
//! Native PowerShell scanner (v0.13.0 Shard B).

pub mod edges;
pub(crate) mod effects;
pub(crate) mod flow;
pub mod gate;
pub mod lex;
pub(crate) mod lex_match;
pub(crate) mod literal;

pub use crate::authority::script::{
    BypassHit, EdgeStatus, FunctionSpan, ImportEdge, Match, ParseLimit, ScriptConfig, ScriptFacts,
    SuppressionHit,
};

pub(crate) mod util {
    use crate::authority::script::ScriptConfig;
    use crate::pwsh::lex::{TokKind, Token, is_ws};
    pub use crate::pwsh::lex_match::py_lower;

    pub const PIPE_OPS: &[&str] = &["|", "||", "&&"];
    pub const BOOL_OPS: &[&str] = &["||", "&&"];
    pub const SINGLE_PIPE: &[&str] = &["|"];

    pub fn head_kw<'a>(z: &[&'a Token]) -> &'a str {
        if z.first().is_some_and(|t| t.k == TokKind::Kw) { z[0].v.as_str() } else { "" }
    }

    pub fn single_group_kids<'a>(z: &[&'a Token]) -> Option<&'a [Token]> {
        (z.len() == 1
            && z[0].k == TokKind::Grp
            && matches!(z[0].op.as_str(), "(" | "$(" | "@("))
        .then(|| z[0].kids.as_deref().unwrap_or(&[]))
    }

    pub fn unwrap_expr_toks<'a>(toks: &[&'a Token]) -> Vec<&'a Token> {
        let non_nl: Vec<&Token> = toks.iter().copied().filter(|t| t.k != TokKind::Nl).collect();
        let mut ts = strip_leading_cast(&non_nl).0;
        while let Some(kids) = single_group_kids(&ts) {
            let inner: Vec<&Token> = kids.iter().filter(|t| t.k != TokKind::Nl).collect();
            ts = strip_leading_cast(&inner).0;
        }
        ts
    }

    pub fn flat_tokens<'a>(toks: &'a [Token]) -> Vec<&'a Token> {
        let mut out = Vec::new();
        let mut stack: Vec<(&'a [Token], usize)> = vec![(toks, 0)];
        while let Some((seq, idx)) = stack.last_mut() {
            crate::pwsh::lex_match::work(1);
            if *idx >= seq.len() {
                stack.pop();
                continue;
            }
            let tok = &seq[*idx];
            *idx += 1;
            out.push(tok);
            for sub in tok.subs.iter().rev() {
                if let Some(kids) = sub.kids.as_deref()
                    && !kids.is_empty()
                {
                    stack.push((kids, 0));
                }
            }
            if let Some(kids) = tok.kids.as_deref()
                && !kids.is_empty()
            {
                stack.push((kids, 0));
            }
        }
        out
    }

    pub fn flat_token_refs<'a>(toks: &[&'a Token]) -> Vec<&'a Token> {
        crate::pwsh::lex_match::work(toks.len());
        let mut out = Vec::new();
        for &t in toks {
            out.push(t);
            if let Some(kids) = t.kids.as_deref() {
                out.extend(flat_tokens(kids));
            }
            for sub in &t.subs {
                if let Some(kids) = sub.kids.as_deref() {
                    out.extend(flat_tokens(kids));
                }
            }
        }
        out
    }

    pub fn token_lists<'a>(toks: &'a [Token]) -> Vec<&'a [Token]> {
        let mut out = Vec::new();
        let mut stack: Vec<&'a [Token]> = vec![toks];
        while let Some(seq) = stack.pop() {
            out.push(seq);
            for tok in seq {
                if let Some(kids) = tok.kids.as_deref() {
                    stack.push(kids);
                }
                for sub in &tok.subs {
                    if let Some(kids) = sub.kids.as_deref() {
                        stack.push(kids);
                    }
                }
            }
        }
        out
    }

    pub fn iter_stmts(toks: &[Token]) -> Vec<Vec<&Token>> {
        let mut out = Vec::new();
        let mut cur = Vec::new();
        for tok in toks {
            if tok.k == TokKind::Nl || (tok.k == TokKind::Op && tok.v == ";") {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(tok);
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
        out
    }

    fn is_header_kw(w: &str) -> bool {
        matches!(
            w,
            "if" | "elseif"
                | "else"
                | "try"
                | "catch"
                | "finally"
                | "trap"
                | "foreach"
                | "for"
                | "while"
                | "until"
                | "do"
                | "switch"
                | "begin"
                | "process"
                | "end"
                | "clean"
                | "dynamicparam"
        )
    }

    fn is_cond_kw(w: &str) -> bool {
        matches!(w, "if" | "elseif" | "while" | "until" | "foreach" | "for" | "switch")
    }

    fn needs_brace(z: &[&Token]) -> (bool, bool) {
        if z[0].k == TokKind::Kw && matches!(z[0].v.as_str(), "function" | "filter" | "workflow") {
            if z.iter().any(|t| t.k == TokKind::Grp && t.op == "{") {
                return (false, false);
            }
            return (!z.iter().any(|t| t.k == TokKind::Grp && t.op == "("), true);
        }
        for i in (0..z.len()).rev() {
            if z[i].k == TokKind::Grp && z[i].op == "{" {
                return (false, false);
            }
            if z[i].k == TokKind::Kw && is_header_kw(&z[i].v) {
                let has_par = z[i + 1..].iter().any(|t| t.k == TokKind::Grp && t.op == "(");
                return (is_cond_kw(&z[i].v) && !has_par, true);
            }
        }
        (false, false)
    }

    pub fn group_stmts(seq: &[Token]) -> Vec<Vec<&Token>> {
        let mut raw: Vec<(Vec<&Token>, bool)> = Vec::new();
        let mut cur: Vec<&Token> = Vec::new();
        let mut after_semi = false;
        for tok in seq {
            if tok.k == TokKind::Nl || (tok.k == TokKind::Op && tok.v == ";") {
                if !cur.is_empty() {
                    raw.push((std::mem::take(&mut cur), after_semi));
                }
                after_semi = tok.k == TokKind::Op && tok.v == ";";
            } else {
                cur.push(tok);
            }
        }
        if !cur.is_empty() {
            raw.push((cur, after_semi));
        }
        let mut out = Vec::new();
        let mut idx = 0;
        while idx < raw.len() {
            let mut z = raw[idx].0.clone();
            idx += 1;
            while idx < raw.len() {
                let (nxt, semi) = (&raw[idx].0, raw[idx].1);
                if nxt[0].k == TokKind::Kw
                    && (matches!(nxt[0].v.as_str(), "catch" | "finally" | "else" | "elseif")
                        || (z[0].k == TokKind::Kw
                            && z[0].v == "do"
                            && matches!(nxt[0].v.as_str(), "while" | "until")))
                {
                    z.extend_from_slice(nxt);
                    idx += 1;
                    continue;
                }
                if !semi {
                    let (want_p, want_b) = needs_brace(&z);
                    if (want_p && nxt[0].k == TokKind::Grp && nxt[0].op == "(")
                        || (want_b && nxt[0].k == TokKind::Grp && nxt[0].op == "{")
                    {
                        z.extend_from_slice(nxt);
                        idx += 1;
                        continue;
                    }
                }
                break;
            }
            out.push(z);
        }
        out
    }

    #[cfg(test)]
    thread_local! {
        /// Tokens that were split into parts on this thread: work, free of the clock.
        pub(crate) static SPLIT_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub fn split_tokens<'a>(
        stmt: &[&'a Token],
        ops: &[&str],
    ) -> (Vec<Vec<&'a Token>>, Vec<&'a str>) {
        #[cfg(test)]
        SPLIT_WORK.with(|n| n.set(n.get() + stmt.len()));
        let mut out: Vec<Vec<&'a Token>> = vec![Vec::new()];
        let mut seps: Vec<&'a str> = Vec::new();
        for &tok in stmt {
            if tok.k == TokKind::Op && ops.contains(&tok.v.as_str()) {
                out.push(Vec::new());
                seps.push(tok.v.as_str());
            } else if let Some(last) = out.last_mut() {
                last.push(tok);
            }
        }
        (out, seps)
    }

    pub fn strip_leading_cast<'a>(toks: &[&'a Token]) -> (Vec<&'a Token>, bool) {
        let mut cur = toks;
        let mut is_void = false;
        while cur.len() >= 4 && cur[0].k == TokKind::Op && cur[0].v == "[" {
            let (mut j, mut depth, mut ok) = (1, 1i32, true);
            while j < cur.len() && depth > 0 {
                let t = cur[j];
                if t.k == TokKind::Op && t.v == "[" {
                    depth += 1;
                } else if t.k == TokKind::Op && t.v == "]" {
                    depth -= 1;
                } else if !(t.k == TokKind::Id
                    || (t.k == TokKind::Op && matches!(t.v.as_str(), "." | "+" | ",")))
                {
                    ok = false;
                    break;
                }
                j += 1;
            }
            if !ok || depth != 0 || j >= cur.len() {
                break;
            }
            if j + 1 < cur.len()
                && cur[j].k == TokKind::Op
                && cur[j].v == ":"
                && cur[j + 1].k == TokKind::Op
                && cur[j + 1].v == ":"
            {
                break;
            }
            let tname: String = cur[1..j - 1]
                .iter()
                .map(|t| t.v.as_str())
                .collect::<String>()
                .to_lowercase();
            if tname == "void" || tname == "system.void" {
                is_void = true;
            }
            cur = &cur[j..];
        }
        (cur.to_vec(), is_void)
    }

    pub fn unwrap_single_cmd_group<'a>(part: &[&'a Token]) -> Option<Vec<&'a Token>> {
        if part.len() != 1
            || part[0].k != TokKind::Grp
            || !matches!(part[0].op.as_str(), "(" | "$(" | "@(")
        {
            return None;
        }
        let stmts = group_stmts(part[0].kids.as_deref().unwrap_or(&[]));
        if stmts.len() != 1
            || stmts[0]
                .iter()
                .any(|t| t.k == TokKind::Op && PIPE_OPS.contains(&t.v.as_str()))
        {
            return None;
        }
        let (s0, _) = strip_leading_cast(&stmts[0]);
        if s0.is_empty() || s0[0].k == TokKind::Kw || find_assign_eq(&s0).is_some() {
            return None;
        }
        let idx = usize::from(s0[0].k == TokKind::Inv);
        let h = *s0.get(idx)?;
        if h.k == TokKind::Word || (idx == 1 && matches!(h.k, TokKind::Str | TokKind::Var)) {
            return Some(stmts.into_iter().next().unwrap_or_default());
        }
        None
    }

    pub fn find_assign_eq(toks: &[&Token]) -> Option<usize> {
        if toks.len() < 3
            || !matches!(
                toks[0].k,
                TokKind::Var | TokKind::Op | TokKind::Id | TokKind::Str
            )
        {
            return None;
        }
        for (idx, t) in toks.iter().enumerate() {
            if t.k == TokKind::Op && t.v == "=" {
                return Some(idx);
            }
            if matches!(t.k, TokKind::Kw | TokKind::Grp)
                || (t.k == TokKind::Op && PIPE_OPS.contains(&t.v.as_str()))
            {
                return None;
            }
        }
        None
    }

    pub fn is_qualified_cmd(head: Option<&Token>) -> bool {
        let Some(h) = head else { return false };
        if h.dyn_val || matches!(h.k, TokKind::Var | TokKind::Grp) {
            return false;
        }
        h.v.contains('/') || h.v.contains('\\')
    }

    pub fn cmd_head<'a>(part: &[&'a Token]) -> (Option<&'a Token>, Vec<&'a Token>, &'a str) {
        let (mut p, _) = strip_leading_cast(part);
        for _ in 0..64 {
            if p.is_empty() {
                return (None, Vec::new(), "");
            }
            if let Some(unwrapped) = unwrap_single_cmd_group(&p) {
                p = strip_leading_cast(&unwrapped).0;
                continue;
            }
            if p[0].k == TokKind::Kw {
                p = strip_leading_cast(&p[1..]).0;
                continue;
            }
            if let Some(eq_idx) = find_assign_eq(&p) {
                p = strip_leading_cast(&p[eq_idx + 1..]).0;
                continue;
            }
            break;
        }
        let (inv, start) = if p.first().is_some_and(|t| t.k == TokKind::Inv) {
            (p[0].v.as_str(), 1)
        } else {
            ("", 0)
        };
        if start >= p.len() {
            return (None, Vec::new(), inv);
        }
        let head = p[start];
        if head.k == TokKind::Word
            || (!inv.is_empty() && matches!(head.k, TokKind::Str | TokKind::Var | TokKind::Grp))
        {
            return (Some(head), p[start + 1..].to_vec(), inv);
        }
        (None, Vec::new(), inv)
    }

    pub fn cmd_name(head: Option<&Token>) -> String {
        let Some(h) = head else {
            return "\0".to_owned();
        };
        if h.dyn_val || matches!(h.k, TokKind::Var | TokKind::Grp) {
            return "\0".to_owned();
        }
        py_lower(h.v.replace('\\', "/").rsplit('/').next().unwrap_or(""))
    }

    pub fn split_if_branches<'a>(z: &[&'a Token]) -> Vec<(Option<&'a Token>, &'a Token)> {
        let (mut out, mut k, n) = (Vec::new(), 0, z.len());
        while k < n {
            let t = z[k];
            if t.k == TokKind::Kw && matches!(t.v.as_str(), "if" | "elseif") {
                let cond = z
                    .get(k + 1)
                    .copied()
                    .filter(|x| x.k == TokKind::Grp && x.op == "(");
                let j = k + if cond.is_some() { 2 } else { 1 };
                if let Some(&body) = z.get(j)
                    && body.k == TokKind::Grp
                    && body.op == "{"
                {
                    out.push((cond, body));
                    k = j + 1;
                    continue;
                }
            } else if t.k == TokKind::Kw
                && t.v == "else"
                && let Some(&body) = z.get(k + 1)
                && body.k == TokKind::Grp
                && body.op == "{"
            {
                out.push((None, body));
                k += 2;
                continue;
            }
            k += 1;
        }
        out
    }

    pub fn split_try_parts<'a>(
        z: &[&'a Token],
    ) -> (Option<&'a Token>, Vec<(&'static str, &'a Token)>) {
        let (mut try_body, mut handlers, mut k, n) = (None, Vec::new(), 0, z.len());
        while k < n {
            let t = z[k];
            if t.k == TokKind::Kw && t.v == "try" && try_body.is_none() {
                if let Some(rel) = z[k + 1..]
                    .iter()
                    .position(|x| x.k == TokKind::Grp && x.op == "{")
                {
                    try_body = Some(z[k + 1 + rel]);
                    k += 1 + rel + 1;
                    continue;
                }
            } else if t.k == TokKind::Kw
                && matches!(t.v.as_str(), "catch" | "finally")
                && let Some(rel) = z[k + 1..]
                    .iter()
                    .position(|x| x.k == TokKind::Grp && x.op == "{")
            {
                let hk = if t.v == "catch" { "catch" } else { "finally" };
                handlers.push((hk, z[k + 1 + rel]));
                k += 1 + rel + 1;
                continue;
            }
            k += 1;
        }
        (try_body, handlers)
    }

    pub fn is_gate_cmdlet(n: &str) -> bool {
        matches!(
            n,
            "invoke-pester"
                | "invoke-scriptanalyzer"
                | "invoke-formatter"
                | "assert-build"
                | "invoke-build"
                | "invoke-psake"
        )
    }

    pub fn is_tool(base: &str) -> bool {
        matches!(
            base,
            "pytest"
                | "tox"
                | "nox"
                | "ctest"
                | "goodfence"
                | "ruff"
                | "mypy"
                | "pyright"
                | "eslint"
                | "tsc"
                | "shellcheck"
                | "clang-tidy"
                | "jest"
                | "vitest"
                | "golangci-lint"
                | "actionlint"
                | "pre-commit"
                | "semgrep"
        )
    }

    pub fn is_sub_root(base: &str) -> bool {
        matches!(
            base,
            "cargo"
                | "go"
                | "npm"
                | "pnpm"
                | "yarn"
                | "dotnet"
                | "make"
                | "git"
                | "python"
                | "python3"
                | "py"
        )
    }

    pub fn is_sub_gate(base: &str, sub: &str) -> bool {
        match base {
            "cargo" => {
                matches!(
                    sub,
                    "test" | "clippy" | "check" | "nextest" | "deny" | "audit" | "fmt"
                )
            }
            "go" => matches!(sub, "test" | "vet"),
            "npm" => matches!(sub, "test" | "audit"),
            "pnpm" | "yarn" => matches!(sub, "test" | "lint"),
            "dotnet" => matches!(sub, "test" | "format"),
            "make" => matches!(sub, "test" | "check" | "lint"),
            _ => false,
        }
    }

    pub fn is_log_cmd(n: &str) -> bool {
        matches!(
            n,
            "write-host"
                | "write-warning"
                | "write-verbose"
                | "write-information"
                | "write-debug"
                | "out-host"
                | "oh"
                | "out-null"
                | "out-default"
                | "out-string"
                | "out-file"
                | "tee-object"
                | "tee"
                | "write-output"
                | "echo"
                | "write"
        )
    }

    pub fn is_noop_cmd(n: &str) -> bool {
        is_log_cmd(n) || n == "true"
    }

    pub fn has_gate_stem(text: &str) -> bool {
        text.to_lowercase().split(['-', '_', '.']).any(|seg| {
            matches!(
                seg,
                "test"
                    | "tests"
                    | "check"
                    | "checks"
                    | "gate"
                    | "gates"
                    | "verify"
                    | "lint"
                    | "ci"
                    | "selftest"
            )
        })
    }

    pub fn strip_known_ext(n: &str) -> &str {
        for ext in [".exe", ".cmd", ".bat", ".ps1", ".sh", ".py"] {
            if let Some(stem) = n.strip_suffix(ext) {
                return stem;
            }
        }
        n
    }

    pub fn is_set_var_cmd(n: &str) -> bool {
        matches!(
            n,
            "set-variable"
                | "sv"
                | "set"
                | "new-variable"
                | "nv"
                | "set-item"
                | "si"
                | "new-item"
                | "ni"
                | "clear-variable"
                | "clv"
        )
    }

    pub fn is_inline_sb_cmd(n: &str) -> bool {
        matches!(
            n,
            "foreach-object"
                | "%"
                | "foreach"
                | "where-object"
                | "?"
                | "where"
                | "invoke-command"
                | "icm"
                | "measure-command"
        )
    }

    pub fn is_deferred_sb_cmd(n: &str) -> bool {
        matches!(
            n,
            "start-job"
                | "sajb"
                | "start-threadjob"
                | "register-objectevent"
                | "register-engineevent"
                | "register-wmievent"
                | "new-module"
                | "nmo"
        )
    }

    pub fn is_block_kw(w: &str) -> bool {
        matches!(w, "begin" | "process" | "end" | "clean" | "dynamicparam")
    }

    pub fn strip_scope_prefix(mut s: &str) -> &str {
        loop {
            let mut stripped = false;
            for pfx in ["global:", "script:", "local:", "private:", "variable:"] {
                if let Some(rest) = s.strip_prefix(pfx) {
                    s = rest;
                    stripped = true;
                    break;
                }
            }
            if !stripped {
                return s;
            }
        }
    }

    pub fn is_sys_bin_test(v: &str) -> bool {
        v.ends_with("/bin/test")
            || v.ends_with("/sbin/test")
            || v.ends_with("/bin/check")
            || v.ends_with("/sbin/check")
    }

    pub fn is_ea(par: &str) -> bool {
        par == "ea" || (par.starts_with("errora") && "erroraction".starts_with(par))
    }

    pub fn parse_extra_gates(config: &ScriptConfig) -> Vec<Vec<String>> {
        config
            .gate_commands
            .iter()
            .map(|raw| {
                raw.split(is_ws)
                    .filter(|p| !p.is_empty())
                    .map(str::to_lowercase)
                    .collect::<Vec<_>>()
            })
            .filter(|parts| !parts.is_empty())
            .collect()
    }

    pub fn match_extra_gate(
        head_tok: &Token,
        n: &str,
        base: &str,
        words: &[String],
        extra_gates: &[Vec<String>],
    ) -> Option<(&'static str, String)> {
        let full_norm = head_tok.v.replace('\\', "/").to_lowercase();
        for parts in extra_gates {
            let head_pat = parts[0].replace('\\', "/");
            if !(n == head_pat
                || base == head_pat
                || (head_pat.contains('/') && full_norm == head_pat))
            {
                continue;
            }
            if parts.len() == 1 {
                let kind = if head_pat.ends_with(".ps1") {
                    "script"
                } else {
                    "custom"
                };
                let gid = if head_pat.contains('/') {
                    head_pat
                } else {
                    base.to_owned()
                };
                return Some((kind, gid));
            }
            let rest = &parts[1..];
            if words.len() >= rest.len() && words[..rest.len()] == *rest {
                return Some(("native", parts.join(" ")));
            }
        }
        None
    }
}

fn decode_utf16(bytes: &[u8], le: bool) -> Result<String, lex::PwshLimit> {
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return Err(lex::PwshLimit {
            cause: "powershell-encoding",
            line: 1,
        });
    }
    let units = pairs.iter().map(|pair| {
        if le {
            u16::from_le_bytes(*pair)
        } else {
            u16::from_be_bytes(*pair)
        }
    });
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(units) {
        match ch {
            Ok(c) => out.push(c),
            Err(_) => {
                return Err(lex::PwshLimit {
                    cause: "powershell-encoding",
                    line: 1,
                });
            }
        }
    }
    Ok(out)
}

pub fn decode_pwsh(source: &[u8]) -> Result<String, lex::PwshLimit> {
    if source.starts_with(&[0xff, 0xfe, 0x00, 0x00])
        || source.starts_with(&[0x00, 0x00, 0xfe, 0xff])
    {
        return Err(lex::PwshLimit {
            cause: "powershell-encoding",
            line: 1,
        });
    }
    let text = if let Some(rest) = source.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        std::str::from_utf8(rest)
            .map_err(|_| lex::PwshLimit {
                cause: "powershell-encoding",
                line: 1,
            })?
            .to_owned()
    } else if let Some(rest) = source.strip_prefix(&[0xff, 0xfe]) {
        decode_utf16(rest, true)?
    } else if let Some(rest) = source.strip_prefix(&[0xfe, 0xff]) {
        decode_utf16(rest, false)?
    } else {
        std::str::from_utf8(source)
            .map_err(|_| lex::PwshLimit {
                cause: "powershell-encoding",
                line: 1,
            })?
            .to_owned()
    };
    Ok(text.replace("\r\n", "\n").replace('\r', "\n"))
}

fn limit_facts(lim: lex::PwshLimit, line_count: u32) -> ScriptFacts {
    ScriptFacts {
        limit: Some(ParseLimit {
            cause: lim.cause.to_owned(),
            line: lim.line,
            rule: "goodfence-parse-limit".to_owned(),
        }),
        line_count,
        token_count: 0,
        ..ScriptFacts::default()
    }
}

pub fn scan<F>(source: &[u8], path: &str, config: &ScriptConfig, mut lookup: F) -> ScriptFacts
where
    F: FnMut(&str) -> Match,
{
    let text = match decode_pwsh(source) {
        Ok(t) => t,
        Err(lim) => return limit_facts(lim, 0),
    };
    let lines = lex::count_lines(&text);
    let lex_res = match lex::lex_pwsh(&text) {
        Ok(res) => res,
        Err(lim) => return limit_facts(lim, lines),
    };
    lex_match::work(lex_res.steps);
    if path
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("psd1"))
    {
        let resolved_edges = edges::extract_and_resolve_manifest_edges(
            &lex_res.tokens,
            path,
            &config.source_roots,
            &mut lookup,
        );
        return ScriptFacts {
            edges: resolved_edges,
            line_count: lex_res.line_count,
            token_count: lex_res.token_count,
            ..ScriptFacts::default()
        };
    }
    let (functions, bypasses) = match flow::analyze_gates_and_functions(&lex_res.tokens, config) {
        Ok(res) => res,
        Err(lim) => return limit_facts(lim, lines),
    };
    let suppressions = edges::extract_suppressions(&lex_res.tokens);
    let resolved_edges = edges::extract_and_resolve_edges(
        &lex_res.tokens,
        &lex_res.comments,
        path,
        &config.source_roots,
        &mut lookup,
    );
    ScriptFacts {
        functions,
        suppressions,
        bypasses,
        edges: resolved_edges,
        limit: None,
        line_count: lex_res.line_count,
        token_count: lex_res.token_count,
    }
}

pub(crate) fn extract_exec_commands(text: &str) -> Vec<(u32, Vec<String>, bool)> {
    use lex::{TokKind, Token};
    use std::collections::{HashMap, HashSet};
    let Ok(lex_res) = lex::lex_pwsh(text) else {
        return Vec::new();
    };
    let mut fns: HashMap<String, Vec<Token>> = HashMap::new();
    for z in util::group_stmts(&lex_res.tokens) {
        let kw = util::head_kw(&z);
        if matches!(kw, "function" | "filter" | "workflow")
            && z.len() > 1
            && let Some(body) = z.iter().find(|t| t.k == TokKind::Grp && t.op == "{")
        {
            let name = util::strip_scope_prefix(&z[1].v.to_ascii_lowercase()).to_owned();
            fns.insert(name, body.kids.clone().unwrap_or_default());
        }
    }
    fn walk(
        seq: &[Token],
        uncond: bool,
        depth: usize,
        fns: &HashMap<String, Vec<Token>>,
        call_stack: &mut HashSet<String>,
        out: &mut Vec<(u32, Vec<String>, bool)>,
    ) {
        if depth > lex::MAX_DEPTH {
            return;
        }
        for orig_z in util::group_stmts(seq) {
            let (z, _) = util::strip_leading_cast(&orig_z);
            if z.is_empty() {
                continue;
            }
            if let Some(kids) = util::single_group_kids(&z) {
                walk(kids, uncond, depth + 1, fns, call_stack, out);
                continue;
            }
            let kw = util::head_kw(&z);
            if matches!(kw, "function" | "filter" | "workflow" | "trap" | "param") {
                continue;
            }
            if util::is_block_kw(kw) {
                if let Some(blk) = z.iter().find(|t| t.k == TokKind::Grp && t.op == "{")
                    && let Some(kids) = blk.kids.as_deref()
                {
                    walk(kids, uncond, depth + 1, fns, call_stack, out);
                }
                continue;
            }
            if kw == "if" {
                let (mut always, mut all_false) = (false, true);
                for (cond, body) in util::split_if_branches(&z) {
                    if always {
                        break;
                    }
                    let truth = if cond.is_none() { "unknown" } else { literal::cond_truth(cond) };
                    if truth == "false" {
                        continue;
                    }
                    let br_uncond = uncond && ((cond.is_none() && all_false) || truth == "true");
                    if let Some(kids) = body.kids.as_deref() {
                        walk(kids, br_uncond, depth + 1, fns, call_stack, out);
                    }
                    if truth == "true" {
                        always = true;
                    }
                    if cond.is_some() {
                        all_false = false;
                    }
                }
                continue;
            }
            if kw == "try" {
                let (tb, handlers) = util::split_try_parts(&z);
                if let Some(blk) = tb
                    && let Some(kids) = blk.kids.as_deref()
                {
                    walk(kids, uncond, depth + 1, fns, call_stack, out);
                }
                for (hk, blk) in handlers {
                    if let Some(kids) = blk.kids.as_deref() {
                        walk(kids, if hk == "finally" { uncond } else { false }, depth + 1, fns, call_stack, out);
                    }
                }
                continue;
            }
            if matches!(kw, "switch" | "foreach" | "for" | "while" | "until" | "do") {
                for tok in &z {
                    if tok.k == TokKind::Grp
                        && tok.op == "{"
                        && let Some(kids) = tok.kids.as_deref()
                    {
                        walk(kids, if kw == "do" { uncond } else { false }, depth + 1, fns, call_stack, out);
                    }
                }
                continue;
            }
            if matches!(kw, "exit" | "throw" | "return") {
                return;
            }
            let (parts, seps) = util::split_tokens(&z, util::BOOL_OPS);
            for (pi, pp) in parts.iter().enumerate() {
                let part_uncond = uncond && (pi == 0 || seps[pi - 1] == "&&");
                let (pipes, _) = util::split_tokens(pp, util::SINGLE_PIPE);
                for p in pipes {
                    let (head_tok, args, inv) = util::cmd_head(&p);
                    let Some(ht) = head_tok else { continue };
                    if ht.k == TokKind::Grp && ht.op == "{" && matches!(inv, "&" | ".") {
                        if let Some(kids) = ht.kids.as_deref() {
                            walk(kids, part_uncond, depth + 1, fns, call_stack, out);
                        }
                        continue;
                    }
                    if matches!(ht.k, TokKind::Var | TokKind::Grp | TokKind::Op) {
                        continue;
                    }
                    let head_s = if ht.dyn_val { ht.v.replace('\0', "$") } else { ht.v.clone() };
                    let mut words = Vec::with_capacity(args.len() + 1);
                    words.push(head_s.clone());
                    for a in args {
                        match a.k {
                            TokKind::Par => words.push(format!("-{}", a.v)),
                            TokKind::Word | TokKind::Id | TokKind::Str => {
                                words.push(if a.dyn_val { a.v.replace('\0', "$") } else { a.v.clone() });
                            }
                            TokKind::Var => words.push(format!("${}", a.v)),
                            _ => {}
                        }
                    }
                    out.push((ht.line, words, part_uncond));
                    let low = head_s.to_ascii_lowercase();
                    if !call_stack.contains(&low)
                        && let Some(body) = fns.get(&low)
                    {
                        call_stack.insert(low.clone());
                        walk(body, part_uncond, depth + 1, fns, call_stack, out);
                        call_stack.remove(&low);
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut call_stack = HashSet::new();
    walk(&lex_res.tokens, true, 0, &fns, &mut call_stack, &mut out);
    out
}

#[cfg(test)]
#[path = "../../../tests/ng/S/native_pwsh.rs"]
mod native_pwsh;
