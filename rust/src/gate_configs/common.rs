#![forbid(unsafe_code)]
//! Shared types and command-classification helpers for CI-gate analysis (leaf module; no `super::` edges).

use std::collections::BTreeMap;

use crate::borders::PyText;
use crate::shell::{
    BypassHit, ScriptConfig,
    edges::{
        is_gate_sub, is_mod, is_multi_sub, is_run2, is_test_script, is_tool, split_ascii_ws, stem_gate, strip_wrappers, sub_cmds, sub_name, test_runner, tool_name,
    },
};

pub const RULE_BYPASS: &str = "goodfence-gate-bypass-added";
/// The word in a script that stands for an expression.
pub(super) const EXPRESSION: &str = "__GF_EXPR__";
/// Why an unreadable workflow is only a warning.
pub(crate) const SAME_WORKFLOW: &str = "the workflow did not change";
pub const RULE_PARSE: &str = "goodfence-parse-limit";
pub const RULE_REMOVED: &str = "goodfence-ci-gate-removed";
pub const RULE_REQUIRED: &str = "goodfence-ci-required-missing";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateFinding {
    pub rule: String,
    pub file: String,
    pub line: u32,
    pub symbol: String,
    pub expected: String,
    pub actual: String,
    pub detail: String,
    pub anchor: String,
}

/// What the gate files of a change lead to.
#[derive(Default)]
pub struct GateReport {
    pub findings: Vec<GateFinding>,
    /// Files that could not be read and did not change: a warning, never a block.
    pub unchecked: Vec<GateFinding>,
    pub notices: Vec<String>,
}

pub struct GateEvalConfig<'a> {
    pub workflows: bool,
    pub scripts_json: bool,
    pub makefiles: bool,
    pub config_slices: bool,
    pub required_commands: &'a [String],
    pub shell: &'a ScriptConfig,
    pub powershell: &'a ScriptConfig,
    pub includes: &'a dyn Fn(&str) -> bool,
    pub base_paths: &'a [String],
    pub cand_paths: &'a [String],
    /// The names that the protected branch may have. Only a policy without a baseline has them, and only it asks whether a
    /// check still starts by itself, and what a script did that nobody can read to its end.
    pub branches: Option<&'a [String]>,
}

const PWSH_GATE_CMDS: &[&str] = &["invoke-pester", "invoke-scriptanalyzer", "pester"];
pub(crate) const PKG_GATE_SCRIPTS: &[&str] = &["test", "tests", "lint", "typecheck", "check", "checks", "ci", "verify"];
pub(crate) const MAKE_GATE_TARGETS: &[&str] = &["test", "check", "lint", "verify", "ci"];
/// Alone it is a finding too: a weaker setting that is merged first lets the code after it through.
pub(crate) const SETTINGS: &str = "nothing here proves that the changed settings are as strict as before, so an owner looks at them";
const NOOP_CMDS: &[&str] = &["true", ":", "echo", "printf", "exit", "write-output", "write-host"];
const DRY_RUN_FLAGS: &[&str] = &[
    "--version",
    "--help",
    "-h",
    "-?",
    "--collect-only",
    "--co",
    "--no-run",
    "--list",
    "--list-tests",
    "--dry-run",
    "--just-print",
    "--recon",
    "--show-config",
    "--dump-config",
    "--summary",
];
const PASS_NO_TESTS_FLAGS: &[&str] = &[
    "--passwithnotests",
    "--pass-with-no-tests",
    "--passwithnotests=true",
    "--pass-with-no-tests=true",
    "--passwithnotests=1",
    "--pass-with-no-tests=1",
];
const RUN2_OPT_ARGS: &[&str] = &[
    "-p", "-w", "--with", "--python", "--group", "--extra", "--directory", "--project",
    "--env-file", "--with-editable", "--with-requirements", "--only-group",
];

fn tool_opt_args(tool: &str) -> &'static [&'static str] {
    match tool {
        "cargo" => &["-Z", "-C", "--config", "--manifest-path", "--target-dir", "--color", "-p", "--package"],
        "go" => &["-C"],
        "uv" => &["-p", "--python", "--directory", "--project", "--config-file", "--env-file"],
        "npx" => &["-p", "--package", "-c"],
        "bunx" => &["-p", "--package"],
        "uvx" => &["-p", "--python", "--from", "--with", "--directory"],
        "npm" | "pnpm" | "yarn" | "bun" => &["-C", "--prefix", "--dir", "--cwd"],
        _ => &[],
    }
}

pub fn is_workflow_path(path: &str) -> bool {
    let Some(tail) = path.strip_prefix(".github/workflows/") else {
        return false;
    };
    if tail.contains('/') {
        return false;
    }
    let low = tail.to_ascii_lowercase();
    low.ends_with(".yml") || low.ends_with(".yaml")
}

pub fn is_package_json_path(path: &str) -> bool {
    path.rsplit('/').next().unwrap_or(path) == "package.json"
}

pub(crate) fn is_assign_prefix(s: &str) -> bool {
    let Some((lhs, _)) = s.split_once('=') else {
        return false;
    };
    let b = lhs.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn is_python_interp(base: &str) -> bool {
    let Some(rest) = base.strip_prefix("python") else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let b = rest.as_bytes();
    b[0].is_ascii_digit() && b.iter().all(|c| c.is_ascii_digit() || *c == b'.') && !rest.ends_with('.')
}

pub(crate) fn extract_exec_commands(
    text: &str,
    cfg_shell: &ScriptConfig,
    is_pwsh: bool,
) -> Vec<(u32, Vec<String>, bool)> {
    if is_pwsh {
        crate::pwsh::extract_exec_commands(text)
    } else {
        crate::shell::extract_exec_commands(text, cfg_shell)
    }
}

pub(crate) fn is_dry_run_or_meta(raw_words: &[String], norm: &[String]) -> bool {
    let head = norm
        .first()
        .map(|s| {
            let n = s.replace('\\', "/");
            n.rsplit('/').next().unwrap_or(&n).to_ascii_lowercase()
        })
        .unwrap_or_default();
    let check_args = |args: &[String]| -> bool {
        for tok in args {
            if tok == "--" {
                break;
            }
            let low = tok.to_ascii_lowercase();
            if DRY_RUN_FLAGS.contains(&low.as_str()) || tok == "-V" {
                return true;
            }
            if matches!(head.as_str(), "make" | "gmake" | "just") && (tok == "-n" || (head == "just" && tok == "-l")) {
                return true;
            }
        }
        false
    };
    (raw_words.len() > 1 && check_args(&raw_words[1..])) || (norm.len() > 1 && check_args(&norm[1..]))
}

fn skip_tool_opts<'a>(args: &'a [String], opt_args: &[&str]) -> &'a [String] {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            return &args[i + 1..];
        }
        if !a.starts_with('-') || a == "-" {
            return &args[i..];
        }
        i += if !a.contains('=') && opt_args.contains(&a) && i + 1 < args.len() { 2 } else { 1 };
    }
    &[]
}

fn parse_python_mod(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" || !a.starts_with('-') || a == "-" {
            return (None, args[i + usize::from(a == "--")..].to_vec());
        }
        if a.starts_with("--") {
            i += if !a.contains('=') && a == "--check-hash-based-pycs" && i + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        let mut step = 1;
        let cluster = &a[1..];
        for (pos, ch) in cluster.char_indices() {
            if matches!(ch, 'W' | 'X') {
                if pos + ch.len_utf8() == cluster.len() && i + 1 < args.len() {
                    step = 2;
                }
                break;
            }
            if ch == 'c' {
                return (None, Vec::new());
            }
            if ch == 'm' {
                let tail = &cluster[pos + 1..];
                if !tail.is_empty() {
                    return (Some(tail.to_owned()), args[i + 1..].to_vec());
                }
                return if i + 1 < args.len() {
                    (Some(args[i + 1].clone()), args[i + 2..].to_vec())
                } else {
                    (None, Vec::new())
                };
            }
        }
        i += step;
    }
    (None, Vec::new())
}

fn unwrap_command(words: &[String]) -> Vec<String> {
    let mut i = 0;
    while i < words.len() && is_assign_prefix(&words[i]) {
        i += 1;
    }
    let pairs: Vec<(String, bool)> = words[i..].iter().map(|w| (w.clone(), false)).collect();
    let (rem, _) = strip_wrappers(&pairs, false);
    let mut cur: Vec<String> = rem.into_iter().map(|(w, _)| w).collect();
    for _ in 0..8 {
        if cur.is_empty() {
            return Vec::new();
        }
        let norm0 = cur[0].replace('\\', "/");
        let base = norm0.rsplit('/').next().unwrap_or(&norm0).to_owned();
        if cur.len() >= 2 && is_run2(&base, &cur[1]) {
            let tail = skip_tool_opts(&cur[2..], RUN2_OPT_ARGS);
            if matches!(base.as_str(), "npm" | "pnpm" | "yarn" | "bun") && cur[1] == "run" {
                let mut out = vec![base, "run".into()];
                out.extend(tail.iter().cloned());
                return out;
            }
            cur = tail.to_vec();
            continue;
        }
        if matches!(base.as_str(), "npx" | "bunx" | "uvx") && cur.len() >= 2 {
            cur = skip_tool_opts(&cur[1..], tool_opt_args(&base)).to_vec();
            continue;
        }
        if is_python_interp(&base) {
            let (mod_name, rest) = parse_python_mod(&cur[1..]);
            if let Some(m) = mod_name {
                let mut out = vec![m.split('.').next().unwrap_or(&m).to_owned()];
                out.extend(rest);
                return out;
            }
            if !rest.is_empty() && stem_gate(&rest[0]) {
                return rest;
            }
        }
        break;
    }
    cur
}

pub(crate) fn classify_gate_cmd(
    raw_words: &[String],
    extra_gates: &[Vec<String>],
    is_pwsh: bool,
) -> (Option<String>, Vec<String>) {
    let norm = unwrap_command(raw_words);
    if norm.is_empty() || is_dry_run_or_meta(raw_words, &norm) {
        return (None, Vec::new());
    }
    let head_owned = norm[0].replace('\\', "/");
    let head = head_owned.rsplit('/').next().unwrap_or(&head_owned);
    if let Some(gate) = test_runner(&norm) {
        return (Some(gate), norm);
    }
    for extra in extra_gates {
        if extra.len() == 1 && head == extra[0] {
            return (Some(extra[0].clone()), norm);
        }
        if extra.len() >= 2 && head == extra[0] && norm.len() >= extra.len() && norm[1..extra.len()] == extra[1..] {
            return (Some(extra.join(" ")), norm);
        }
    }
    let head = tool_name(head);
    let head_l = head.to_ascii_lowercase();
    if is_pwsh && PWSH_GATE_CMDS.contains(&head_l.as_str()) {
        return (Some(head_l), norm);
    }
    if is_tool(head) || is_mod(head) {
        return (Some(head.to_owned()), norm);
    }
    if sub_cmds(head).is_some() {
        let rest = skip_tool_opts(&norm[1..], tool_opt_args(head));
        if is_multi_sub(head) {
            for tok in rest {
                if !tok.starts_with('-') && is_gate_sub(head, tok, &norm) {
                    return (Some(format!("{head} {tok}")), norm);
                }
            }
        } else if let Some(first) = rest.first().map(|first| sub_name(head, first))
            && is_gate_sub(head, first, &norm)
        {
            return (Some(format!("{head} {first}")), norm);
        }
    }
    if matches!(head, "npm" | "pnpm" | "yarn" | "bun")
        && norm.len() >= 3
        && norm[1] == "run"
        && (PKG_GATE_SCRIPTS.contains(&norm[2].as_str()) || is_tool(&norm[2]) || is_test_script(head, &norm[2]))
    {
        return (Some(format!("{head} run {}", norm[2])), norm);
    }
    if stem_gate(&norm[0]) {
        return (Some(head.to_owned()), norm);
    }
    (None, norm)
}

pub(crate) fn has_pass_with_no_tests(words: &[String], gate_id: Option<&str>) -> bool {
    let Some(gid) = gate_id else { return false };
    let low_gate = gid.to_ascii_lowercase();
    if !["jest", "vitest", "test", "npm", "pnpm", "yarn", "bun"].iter().any(|t| low_gate.contains(t)) {
        return false;
    }
    words[1..].iter().any(|tok| PASS_NO_TESTS_FLAGS.contains(&tok.to_ascii_lowercase().as_str()))
}

pub(crate) fn cmd_matches_required(norm: &[String], req_tokens: &[String], is_pwsh: bool) -> bool {
    let req_norm = unwrap_command(req_tokens);
    if norm.is_empty() || req_norm.is_empty() {
        return false;
    }
    let head_owned = norm[0].replace('\\', "/");
    let head = head_owned.rsplit('/').next().unwrap_or(&head_owned);
    let req_owned = req_norm[0].replace('\\', "/");
    let req_head = req_owned.rsplit('/').next().unwrap_or(&req_owned);
    let head_eq = if is_pwsh || PWSH_GATE_CMDS.contains(&req_head.to_ascii_lowercase().as_str()) {
        head.eq_ignore_ascii_case(req_head)
    } else {
        head == req_head
    };
    if !head_eq {
        return false;
    }
    if req_norm.len() == 1 {
        return true;
    }
    let wanted = &req_norm[1..];
    let split_at = wanted.iter().position(|w| w.starts_with('-')).unwrap_or(wanted.len());
    let (sub_wanted, flag_wanted) = (&wanted[..split_at], &wanted[split_at..]);
    if !sub_wanted.is_empty() {
        let rest = skip_tool_opts(&norm[1..], tool_opt_args(head));
        let sub_ok = (rest.len() >= sub_wanted.len() && rest[..sub_wanted.len()] == *sub_wanted)
            || (is_multi_sub(head)
                && sub_wanted
                    .iter()
                    .all(|w| rest.iter().any(|r| !r.starts_with('-') && r == w)));
        if !sub_ok {
            return false;
        }
    }
    flag_wanted.iter().all(|f| norm[1..].iter().any(|a| a == f))
}

pub(crate) fn extra_gate_tuples(cfg: &GateEvalConfig<'_>) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    for entry in cfg.shell.gate_commands.iter().chain(&cfg.powershell.gate_commands) {
        let parts = split_ascii_ws(entry);
        if !parts.is_empty() && !out.contains(&parts) {
            out.push(parts);
        }
    }
    out
}

pub(crate) fn is_noop_command(cmd_text: &str, cfg_shell: &ScriptConfig, is_pwsh: bool) -> bool {
    let cmds = extract_exec_commands(cmd_text, cfg_shell, is_pwsh);
    cmds.is_empty()
        || cmds.iter().all(|(_, words, _)| {
            let norm = unwrap_command(words);
            norm.first().is_none_or(|w| {
                let n = w.replace('\\', "/");
                let b = n.rsplit('/').next().unwrap_or(&n).to_ascii_lowercase();
                NOOP_CMDS.contains(&b.as_str())
            })
        })
}

pub(crate) fn trunc_200(s: &str) -> String {
    s.chars().take(200).collect()
}

pub(crate) fn diff_bypass_hits<'a>(
    before: &[(&'a str, &'a BypassHit)],
    after: &[(&'a str, &'a BypassHit)],
) -> Vec<(&'a str, &'a BypassHit)> {
    let mut old: BTreeMap<(&str, &str, &str, &str), BTreeMap<&str, usize>> = BTreeMap::new();
    for &(path, h) in before {
        *old.entry((path, &h.enclosing_function, &h.kind, &h.gate))
            .or_default()
            .entry(&h.statement)
            .or_default() += 1;
    }
    let mut pending = Vec::new();
    for &(path, h) in after {
        let key = (path, h.enclosing_function.as_str(), h.kind.as_str(), h.gate.as_str());
        let bucket = old.entry(key).or_default();
        if let Some(cnt) = bucket.get_mut(h.statement.as_str()) {
            *cnt -= 1;
            if *cnt == 0 {
                bucket.remove(h.statement.as_str());
            }
        } else {
            pending.push((key, h));
        }
    }
    let mut additions = Vec::new();
    for (key, h) in pending {
        let bucket = old.get_mut(&key).unwrap();
        if let Some(mut e) = bucket.last_entry() {
            *e.get_mut() -= 1;
            if *e.get() == 0 {
                e.remove();
            }
        } else {
            additions.push((key, h));
        }
    }
    let mut moved: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    for ((_, _, kind, gate), bucket) in old {
        for (stmt, cnt) in bucket {
            if !stmt.is_empty() && cnt > 0 {
                *moved.entry((kind, gate, stmt)).or_default() += cnt;
            }
        }
    }
    let mut out = Vec::new();
    for ((path, _, kind, gate), h) in additions {
        let cnt = moved.entry((kind, gate, h.statement.as_str())).or_default();
        if *cnt > 0 {
            *cnt -= 1;
        } else {
            out.push((path, h));
        }
    }
    out
}

pub(crate) const KNOWN_BASH_SHELLS: &[&str] = &["bash", "sh", "dash", "ash", "ksh", "zsh"];
pub(crate) const KNOWN_PWSH_SHELLS: &[&str] = &["pwsh", "powershell"];

pub(crate) fn find_gha_expr_end(text: &str, start: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut i = start;
    let mut in_sq = false;
    while i < b.len() {
        if in_sq {
            if b[i] == b'\'' {
                if i + 1 < b.len() && b[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if b[i] == b'\'' {
            in_sq = true;
            i += 1;
            continue;
        }
        if b[i] == b'}' && i + 1 < b.len() && b[i + 1] == b'}' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunnerKind {
    Unix,
    Win,
    Dynamic,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WfShell {
    Shell,
    Pwsh,
    Both,
}

fn validate_bash_template(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "{0}" {
            return i + 1 == args.len();
        }
        if a == "--" {
            return i + 2 == args.len() && args[i + 1] == "{0}";
        }
        if matches!(a, "--noprofile" | "--norc" | "--posix" | "--login" | "--restricted") {
            i += 1;
            continue;
        }
        if (a.starts_with('-') || a.starts_with('+')) && a.len() >= 2 && !a.starts_with("--") {
            let flags = &a[1..];
            if !flags.bytes().all(|b| matches!(b, b'e' | b'u' | b'x' | b'v' | b'l' | b'i' | b'a' | b'b' | b'f' | b'h' | b'm' | b'p' | b'o' | b'E' | b'T' | b'H' | b'B' | b'P')) {
                return false;
            }
            if flags.ends_with('o') {
                let Some(opt) = args.get(i + 1) else { return false };
                if opt.eq_ignore_ascii_case("noexec") || opt == "{0}" {
                    return false;
                }
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        return false;
    }
    false
}

fn validate_pwsh_template(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let low = a.to_ascii_lowercase();
        if a == "{0}" {
            return i + 1 == args.len();
        }
        if matches!(low.as_str(), "-noprofile" | "-nologo" | "-noninteractive" | "-nop" | "-nol" | "-noni") {
            i += 1;
            continue;
        }
        if matches!(low.as_str(), "-executionpolicy" | "-ep" | "-inputformat" | "-outputformat") {
            if i + 1 >= args.len() || args[i + 1] == "{0}" {
                return false;
            }
            i += 2;
            continue;
        }
        if matches!(low.as_str(), "-file" | "-f") {
            return i + 2 == args.len() && args[i + 1] == "{0}";
        }
        if matches!(low.as_str(), "-command" | "-c") {
            let rest = args[i + 1..].join(" ");
            let trimmed = rest.py_trim().trim_matches('"');
            return matches!(trimmed, "{0}" | ". '{0}'" | "& '{0}'" | ". {0}" | "& {0}");
        }
        return false;
    }
    false
}

pub(crate) fn resolve_workflow_shell(raw_shell: Option<&str>, runner: RunnerKind) -> Option<WfShell> {
    let Some(s) = raw_shell else {
        return Some(match runner {
            RunnerKind::Win => WfShell::Pwsh,
            RunnerKind::Unix => WfShell::Shell,
            RunnerKind::Dynamic => WfShell::Both,
        });
    };
    let s = s.py_trim();
    if s.is_empty() || s.contains("${{") {
        return None;
    }
    let low = s.to_ascii_lowercase();
    // The command that `msys2/setup-msys2` installs hands the file to `bash -leo pipefail`.
    if s == "msys2 {0}" {
        return Some(WfShell::Shell);
    }
    if KNOWN_BASH_SHELLS.contains(&low.as_str()) {
        return Some(WfShell::Shell);
    }
    if KNOWN_PWSH_SHELLS.contains(&low.as_str()) {
        return Some(WfShell::Pwsh);
    }
    let toks = split_ascii_ws(s);
    if toks.is_empty() {
        return None;
    }
    let pairs: Vec<(String, bool)> = toks.into_iter().map(|t| (t, false)).collect();
    let (rem, _) = strip_wrappers(&pairs, false);
    let first = rem.first()?;
    let norm = first.0.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm).to_ascii_lowercase();
    let args: Vec<String> = rem[1..].iter().map(|(t, _)| t.clone()).collect();
    if KNOWN_BASH_SHELLS.contains(&base.as_str()) && validate_bash_template(&args) {
        Some(WfShell::Shell)
    } else if KNOWN_PWSH_SHELLS.contains(&base.as_str()) && validate_pwsh_template(&args) {
        Some(WfShell::Pwsh)
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq)]
enum GhaVal {
    Bool(bool),
    Num(f64),
    Str(String),
    Null,
    /// Not known, but for whether it counts as true.
    Counts(bool),
    Unknown,
}

/// What starts a job, as far as its condition can ask for it.
#[derive(Clone, Copy)]
pub(crate) struct GhaStart {
    /// The event, never one by hand.
    pub event: &'static str,
    /// Whether another workflow calls this one. Then the inputs may have values.
    pub called: bool,
    /// Whether a job that this one needs was left out.
    pub without_need: bool,
}

impl GhaVal {
    fn truthy(&self) -> Option<bool> {
        match self {
            GhaVal::Bool(b) | GhaVal::Counts(b) => Some(*b),
            GhaVal::Num(n) => Some(*n != 0.0 && !n.is_nan()),
            GhaVal::Str(s) => Some(!s.is_empty()),
            GhaVal::Null => Some(false),
            GhaVal::Unknown => None,
        }
    }

    /// As GitHub compares values of two kinds: as numbers, and a text that is none equals nothing.
    fn number(&self) -> f64 {
        match self {
            GhaVal::Bool(b) => f64::from(u8::from(*b)),
            GhaVal::Num(n) => *n,
            GhaVal::Str(s) if s.trim().is_empty() => 0.0,
            GhaVal::Str(s) => s.trim().parse().unwrap_or(f64::NAN),
            GhaVal::Null => 0.0,
            GhaVal::Counts(_) | GhaVal::Unknown => f64::NAN,
        }
    }
}

struct GhaExprParser<'a> {
    s: &'a str,
    b: &'a [u8],
    pos: usize,
    /// None if only constants count.
    start: Option<GhaStart>,
}

impl<'a> GhaExprParser<'a> {
    /// `||` ends with the first value that counts as true, `&&` with the first that counts as false.
    fn joined(&self, lhs: GhaVal, rhs: GhaVal, ends: bool) -> GhaVal {
        match (lhs.truthy(), rhs.truthy()) {
            (Some(first), _) if self.start.is_some() => if first == ends { lhs } else { rhs },
            (None, Some(second)) if self.start.is_some() && second == ends => GhaVal::Counts(ends),
            (Some(value), _) | (_, Some(value)) if value == ends => GhaVal::Bool(ends),
            (Some(_), Some(_)) => GhaVal::Bool(!ends),
            _ => GhaVal::Unknown,
        }
    }

    /// The value of a name, if the start settles it.
    fn context(&self, name: &str) -> GhaVal {
        let Some(start) = self.start else { return GhaVal::Unknown };
        let name = name.replace(char::is_whitespace, "").to_ascii_lowercase().replace("['", ".").replace("']", "");
        match name.as_str() {
            "github.event_name" => GhaVal::Str(start.event.into()),
            // Only a start by hand and a call bring inputs.
            _ if name.starts_with("github.event.inputs.") || !start.called && name.starts_with("inputs.") => GhaVal::Null,
            _ => GhaVal::Unknown,
        }
    }

    fn call(&self, name: &str) -> GhaVal {
        match (self.start, name.to_ascii_lowercase().as_str()) {
            (Some(_), "always") => GhaVal::Bool(true),
            (Some(start), "success") if start.without_need => GhaVal::Bool(false),
            _ => GhaVal::Unknown,
        }
    }

    fn skip_ws(&mut self) {
        self.pos = self.s.len() - self.s[self.pos..].py_trim_start().len();
    }

    fn parse_or(&mut self, depth: usize) -> GhaVal {
        let mut lhs = self.parse_and(depth);
        loop {
            self.skip_ws();
            if self.s[self.pos..].starts_with("||") {
                self.pos += 2;
                let rhs = self.parse_and(depth);
                lhs = self.joined(lhs, rhs, true);
            } else {
                break;
            }
        }
        lhs
    }

    fn parse_and(&mut self, depth: usize) -> GhaVal {
        let mut lhs = self.parse_cmp(depth);
        loop {
            self.skip_ws();
            if self.s[self.pos..].starts_with("&&") {
                self.pos += 2;
                let rhs = self.parse_cmp(depth);
                lhs = self.joined(lhs, rhs, false);
            } else {
                break;
            }
        }
        lhs
    }

    fn parse_cmp(&mut self, depth: usize) -> GhaVal {
        let lhs = self.parse_unary(depth);
        self.skip_ws();
        let op = if self.s[self.pos..].starts_with("==") {
            self.pos += 2;
            Some(true)
        } else if self.s[self.pos..].starts_with("!=") {
            self.pos += 2;
            Some(false)
        } else {
            if self.start.is_some() && self.s[self.pos..].starts_with(['<', '>']) {
                self.pos += if self.s[self.pos + 1..].starts_with('=') { 2 } else { 1 };
                self.parse_unary(depth);
                return GhaVal::Unknown;
            }
            None
        };
        let Some(is_eq) = op else { return lhs };
        let rhs = self.parse_unary(depth);
        let eq = match (&lhs, &rhs) {
            (GhaVal::Unknown | GhaVal::Counts(_), _) | (_, GhaVal::Unknown | GhaVal::Counts(_)) => return GhaVal::Unknown,
            (GhaVal::Str(a), GhaVal::Str(b)) => a.to_lowercase() == b.to_lowercase(),
            (GhaVal::Bool(a), GhaVal::Bool(b)) => a == b,
            (GhaVal::Num(a), GhaVal::Num(b)) => a == b,
            (GhaVal::Null, GhaVal::Null) => true,
            _ if self.start.is_some() => lhs.number() == rhs.number(),
            _ => return GhaVal::Unknown,
        };
        GhaVal::Bool(if is_eq { eq } else { !eq })
    }

    fn parse_unary(&mut self, depth: usize) -> GhaVal {
        if depth > 32 {
            return GhaVal::Unknown;
        }
        self.skip_ws();
        if self.pos < self.b.len() && self.b[self.pos] == b'!' && !self.s[self.pos..].starts_with("!=") {
            self.pos += 1;
            return match self.parse_unary(depth + 1).truthy() {
                Some(b) => GhaVal::Bool(!b),
                None => GhaVal::Unknown,
            };
        }
        self.parse_atom(depth)
    }

    fn parse_atom(&mut self, depth: usize) -> GhaVal {
        self.skip_ws();
        if self.pos >= self.b.len() {
            return GhaVal::Unknown;
        }
        match self.b[self.pos] {
            b'(' => {
                self.pos += 1;
                let v = self.parse_or(depth + 1);
                self.skip_ws();
                if self.pos < self.b.len() && self.b[self.pos] == b')' {
                    self.pos += 1;
                    v
                } else {
                    GhaVal::Unknown
                }
            }
            b'\'' | b'"' => {
                let q = self.b[self.pos];
                self.pos += 1;
                let mut buf = String::new();
                while self.pos < self.b.len() {
                    if self.b[self.pos] == q {
                        if q == b'\'' && self.pos + 1 < self.b.len() && self.b[self.pos + 1] == b'\'' {
                            buf.push('\'');
                            self.pos += 2;
                            continue;
                        }
                        self.pos += 1;
                        return GhaVal::Str(buf);
                    }
                    let ch = self.s[self.pos..].chars().next().unwrap();
                    buf.push(ch);
                    self.pos += ch.len_utf8();
                }
                GhaVal::Unknown
            }
            _ => {
                let start = self.pos;
                // `github[ 'event_name' ]` is one name.
                let goes_on = |at: usize| {
                    self.start.is_some() && (self.s[start..at].trim_end().ends_with(['[', '.']) || self.s[at..].trim_start().starts_with(['[', ']', '.']))
                };
                while self.pos < self.b.len()
                    && (!self.b[self.pos].is_ascii_whitespace() || goes_on(self.pos))
                    && !matches!(self.b[self.pos], b'(' | b')' | b'&' | b'|' | b'=' | b'!' | b'<' | b'>')
                {
                    self.pos += 1;
                }
                let tok = &self.s[start..self.pos];
                if self.pos < self.b.len() && self.b[self.pos] == b'(' {
                    let mut p = 0usize;
                    let mut quoted = false;
                    while self.pos < self.b.len() {
                        quoted ^= self.start.is_some() && self.b[self.pos] == b'\'';
                        if quoted {
                            // A parenthesis in a text closes nothing.
                        } else if self.b[self.pos] == b'(' {
                            p += 1;
                        } else if self.b[self.pos] == b')' {
                            p -= 1;
                            self.pos += 1;
                            if p == 0 {
                                break;
                            }
                            continue;
                        }
                        self.pos += 1;
                    }
                    return self.call(tok);
                }
                if tok.is_empty() {
                    return GhaVal::Unknown;
                }
                match tok.to_ascii_lowercase().as_str() {
                    "true" => GhaVal::Bool(true),
                    "false" => GhaVal::Bool(false),
                    "null" | "~" => GhaVal::Null,
                    _ => {
                        if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))
                            && let Ok(n) = u64::from_str_radix(hex, 16)
                        {
                            return GhaVal::Num(n as f64);
                        }
                        if let Ok(n) = tok.parse::<f64>() {
                            GhaVal::Num(n)
                        } else {
                            self.context(tok)
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn eval_gha_const_bool(expr: &str) -> Option<bool> {
    eval_gha_bool(expr, None)
}

/// Whether an expression counts as true, with what is known of the start. `None` if nobody can tell.
pub(crate) fn eval_gha_bool(expr: &str, start: Option<GhaStart>) -> Option<bool> {
    let s = expr.py_trim();
    if s.is_empty() {
        return Some(false);
    }
    let mut p = GhaExprParser { s, b: s.as_bytes(), pos: 0, start };
    let val = p.parse_or(0);
    p.skip_ws();
    if p.pos != p.b.len() {
        return None;
    }
    val.truthy()
}

pub(crate) fn strip_gha_braces(raw: &str) -> Option<&str> {
    let s = raw.py_trim();
    if let Some(rest) = s.strip_prefix("${{")
        && let Some(end) = find_gha_expr_end(s, 3)
        && end + 2 == s.len()
    {
        return Some(&rest[..end - 3]);
    }
    None
}
