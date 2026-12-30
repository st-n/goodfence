#![forbid(unsafe_code)]
//! GitHub Actions workflow extractor and evaluator (parity with `gate_configs.py`).

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

use crate::{
    borders::PyText,
    graph::sha256,
    resolvers::Sources,
    shell::{BypassHit, Match, ParseLimit, edges::split_ascii_ws},
};

use super::{
    common::{
        EXPRESSION,
        GateEvalConfig, GateFinding, GateReport, KNOWN_BASH_SHELLS, KNOWN_PWSH_SHELLS, RULE_BYPASS, RULE_PARSE,
        RULE_REMOVED, RULE_REQUIRED, RunnerKind, SAME_WORKFLOW, WfShell, classify_gate_cmd, cmd_matches_required,
        diff_bypass_hits, eval_gha_const_bool, extract_exec_commands, find_gha_expr_end,
        has_pass_with_no_tests, is_assign_prefix, is_workflow_path, resolve_workflow_shell,
        strip_gha_braces, trunc_200,
    },
    events::{conjuncts, content, content_except},
    starts::{self, Check, Flow, Runs},
    step::{compares_itself, followed, matrix_values, set_in},
    yaml::{YamlKind, YamlNode, parse_yaml_subset},
};

const CMD_POS_WRAPPERS: &[&str] = &[
    "env", "sudo", "doas", "command", "builtin", "exec", "time", "nohup", "setsid", "nice",
    "ionice", "stdbuf", "timeout",
];
const SHELL_KW_NEXT_CMD: &[&str] = &["then", "do", "else", "elif", "!"];
const MANUAL_ONLY_TRIGGERS: &[&str] = &["workflow_dispatch", "schedule", "repository_dispatch"];

fn wrapper_opt_takes_arg(wrapper: &str, opt: &str) -> bool {
    if opt.contains('=') {
        return false;
    }
    match wrapper {
        "env" => matches!(opt, "-u" | "-C" | "-S" | "-a" | "--unset" | "--chdir" | "--argv0"),
        "sudo" | "doas" => matches!(opt, "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t"),
        "nice" => matches!(opt, "-n" | "--adjustment"),
        "ionice" => matches!(opt, "-c" | "-n" | "-p"),
        "stdbuf" => matches!(opt, "-i" | "-o" | "-e"),
        "timeout" => matches!(opt, "-k" | "-s" | "--kill-after" | "--signal"),
        "exec" => opt == "-a",
        "time" => matches!(opt, "-f" | "-o" | "--format" | "--output"),
        _ => false,
    }
}

fn is_shell_dash_c(w: &str, is_pwsh_shell: bool) -> bool {
    if is_pwsh_shell {
        let low = w.to_ascii_lowercase();
        return matches!(low.as_str(), "-c" | "-command" | "-encodedcommand" | "-e" | "-ec");
    }
    w.starts_with('-') && !w.starts_with("--") && w[1..].bytes().any(|b| b == b'c')
}

/// Whether the lines for `cmd` are one command, which then decides how the step ends. Another line hides a failure as `&`
/// does, a variable can bring an `&` with it, and `^` hides the sign behind it. Neither a call, another shell nor `pytest.exe`
/// shows which check it runs. No other reader knows this language.
fn is_plain_cmd(text: &str) -> bool {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let (Some(line), None) = (lines.next(), lines.next()) else { return false };
    let words = || line.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-')).filter(|word| !word.is_empty()).map(str::to_ascii_lowercase);
    let hides = |word: String| ["exit", "call", "exe", "bat", "wsl", "powershell", "pwsh"].contains(&word.as_str());
    let is_told = words().next().is_none_or(|first| ["rem", "echo", "cmd"].contains(&first.as_str()));
    let is_named = line.to_ascii_lowercase().contains(".cmd") && names_a_check(&line.to_ascii_lowercase().replace(".cmd", ""), &[]);
    !line.contains(['&', '|', '%', '^', '$', '(', ')', '\'', ';']) && !words().any(hides) && !is_told && !is_named
}

/// The script with a word in the place of each expression, and the first line where an expression is the command itself.
fn preprocess_gha_run(text: &str, run_node: &YamlNode, is_pwsh: bool) -> (String, Option<u32>) {
    let mut unknown = None;
    // PowerShell ends a line, and so a comment, also at a lone carriage return. The shells of Unix do not.
    let text = &*if is_pwsh && text.contains('\r') { Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n")) } else { Cow::Borrowed(text) };
    let mut out = String::with_capacity(text.len());
    let (mut cmd_pos, mut in_sq, mut in_dq, mut in_assign) = (true, false, false, false);
    let mut cur_wrapper: Option<String> = None;
    let mut wrapper_skip_arg = false;
    let mut timeout_got_dur = false;
    let mut shell_c_mode: u8 = 0; // 0=none, 1=saw bash/sh, 2=saw pwsh, 3=next word is code
    let mut word_buf = String::new();
    let mut line: u32 = 1;
    let mut chars = text.char_indices().peekable();

    let finish_word = |w: &str,
                       cmd_pos: &mut bool,
                       in_assign: &mut bool,
                       cur_wrapper: &mut Option<String>,
                       wrapper_skip_arg: &mut bool,
                       timeout_got_dur: &mut bool,
                       shell_c_mode: &mut u8| {
        if *in_assign {
            *in_assign = false;
            return;
        }
        if *shell_c_mode == 3 {
            *shell_c_mode = 0;
            return;
        }
        if *shell_c_mode == 1 || *shell_c_mode == 2 {
            let pw = *shell_c_mode == 2;
            if is_shell_dash_c(w, pw) {
                *shell_c_mode = 3;
            } else if !w.starts_with('-') {
                *shell_c_mode = 0;
            }
            return;
        }
        if !*cmd_pos {
            return;
        }
        if *wrapper_skip_arg {
            *wrapper_skip_arg = false;
            return;
        }
        if let Some(wr) = cur_wrapper.clone() {
            if w == "--" {
                *cur_wrapper = None;
                return;
            }
            if w.starts_with('-') {
                if wrapper_opt_takes_arg(&wr, w) {
                    *wrapper_skip_arg = true;
                }
                return;
            }
            if wr == "timeout" && !*timeout_got_dur {
                *timeout_got_dur = true;
                return;
            }
            if wr == "env" && is_assign_prefix(w) {
                return;
            }
            *cur_wrapper = None;
        }
        if SHELL_KW_NEXT_CMD.contains(&w) {
            return;
        }
        let norm = w.replace('\\', "/");
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        let low = base.to_ascii_lowercase();
        if CMD_POS_WRAPPERS.contains(&low.as_str()) {
            *cur_wrapper = Some(low);
            *timeout_got_dur = false;
            return;
        }
        if low == "eval" {
            *shell_c_mode = 3;
            *cmd_pos = false;
            return;
        }
        if KNOWN_BASH_SHELLS.contains(&low.as_str()) {
            *shell_c_mode = 1;
            *cmd_pos = false;
            return;
        }
        if KNOWN_PWSH_SHELLS.contains(&low.as_str()) {
            *shell_c_mode = 2;
            *cmd_pos = false;
            return;
        }
        *cmd_pos = false;
    };

    while let Some((i, ch)) = chars.next() {
        if !in_sq && !in_dq && ch == '#' && word_buf.is_empty() {
            out.push('#');
            while let Some(&(_, nc)) = chars.peek() {
                if nc == '\n' {
                    break;
                }
                out.push(nc);
                chars.next();
            }
            continue;
        }
        if text[i..].starts_with("${{") {
            let Some(end) = find_gha_expr_end(text, i + 3) else {
                return (out, unknown.or_else(|| Some(run_node.map_line(line))));
            };
            // GitHub writes these two as they are.
            let constant = Some(text[i + 3..end].trim()).filter(|inner| matches!(*inner, "true" | "false"));
            if constant.is_none() && (cmd_pos && !in_assign && !wrapper_skip_arg && !(cur_wrapper.as_deref() == Some("timeout") && !timeout_got_dur))
                || constant.is_none() && shell_c_mode == 3
            {
                unknown.get_or_insert_with(|| run_node.map_line(line));
            }
            let nl_count = text[i + 3..end].bytes().filter(|&b| b == b'\n').count() as u32;
            out.push_str(constant.unwrap_or(EXPRESSION));
            for _ in 0..nl_count {
                out.push('\n');
            }
            line += nl_count;
            word_buf.push_str(constant.unwrap_or(EXPRESSION));
            let resume = end + 2;
            while chars.peek().is_some_and(|&(idx, _)| idx < resume) {
                chars.next();
            }
            continue;
        }
        if in_sq {
            if ch == '\'' {
                if is_pwsh && chars.peek().is_some_and(|&(_, nc)| nc == '\'') {
                    out.push('\'');
                    out.push('\'');
                    word_buf.push('\'');
                    chars.next();
                    continue;
                }
                in_sq = false;
            }
            line += u32::from(ch == '\n');
            out.push(ch);
            word_buf.push(ch);
            continue;
        }
        if in_dq {
            if is_pwsh {
                if ch == '`'
                    && let Some((_, esc)) = chars.next()
                {
                    out.push('`');
                    out.push(esc);
                    line += u32::from(esc == '\n');
                    continue;
                }
                if ch == '"' && chars.peek().is_some_and(|&(_, nc)| nc == '"') {
                    out.push('"');
                    out.push('"');
                    word_buf.push('"');
                    chars.next();
                    continue;
                }
            } else if ch == '\\'
                && let Some((_, esc)) = chars.next()
            {
                out.push('\\');
                out.push(esc);
                line += u32::from(esc == '\n');
                continue;
            }
            in_dq = ch != '"';
            line += u32::from(ch == '\n');
            out.push(ch);
            word_buf.push(ch);
            continue;
        }
        if (is_pwsh && ch == '`') || (!is_pwsh && ch == '\\') {
            if let Some((_, esc)) = chars.next() {
                out.push(ch);
                out.push(esc);
                line += u32::from(esc == '\n');
                word_buf.push(esc);
            } else {
                out.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => {
                in_sq = true;
                out.push(ch);
            }
            '"' => {
                in_dq = true;
                out.push(ch);
            }
            '\n' => {
                word_buf.clear();
                cmd_pos = true;
                in_assign = false;
                cur_wrapper = None;
                wrapper_skip_arg = false;
                timeout_got_dur = false;
                shell_c_mode = 0;
                line += 1;
                out.push('\n');
            }
            ' ' | '\t' | '\r' => {
                if !word_buf.is_empty() {
                    let w = std::mem::take(&mut word_buf);
                    finish_word(
                        &w,
                        &mut cmd_pos,
                        &mut in_assign,
                        &mut cur_wrapper,
                        &mut wrapper_skip_arg,
                        &mut timeout_got_dur,
                        &mut shell_c_mode,
                    );
                }
                out.push(ch);
            }
            ';' | '|' | '&' | '(' | '{' => {
                word_buf.clear();
                in_assign = false;
                cmd_pos = true;
                cur_wrapper = None;
                wrapper_skip_arg = false;
                timeout_got_dur = false;
                shell_c_mode = 0;
                out.push(ch);
            }
            ')' | '}' => {
                word_buf.clear();
                in_assign = false;
                cmd_pos = false;
                cur_wrapper = None;
                wrapper_skip_arg = false;
                shell_c_mode = 0;
                out.push(ch);
            }
            _ => {
                if ch == '=' && cmd_pos && cur_wrapper.is_none() && !word_buf.is_empty() && is_assign_prefix(&format!("{word_buf}=")) {
                    in_assign = true;
                }
                word_buf.push(ch);
                out.push(ch);
            }
        }
    }
    (out, unknown)
}

fn classify_runner(node: Option<&YamlNode>) -> RunnerKind {
    let Some(n) = node else { return RunnerKind::Unix };
    match &n.kind {
        YamlKind::Scalar { value, .. } => {
            if value.contains("${{") {
                RunnerKind::Dynamic
            } else if value.to_ascii_lowercase().contains("windows") {
                RunnerKind::Win
            } else {
                RunnerKind::Unix
            }
        }
        YamlKind::Seq(items) => {
            let mut has_win = false;
            for it in items {
                if let Some(s) = it.as_str() {
                    if s.contains("${{") {
                        return RunnerKind::Dynamic;
                    }
                    if s.to_ascii_lowercase().contains("windows") {
                        has_win = true;
                    }
                }
            }
            if has_win { RunnerKind::Win } else { RunnerKind::Unix }
        }
        _ => RunnerKind::Unix,
    }
}

/// The words of each check of goodfence in a script, with the values that the workflow gives to its names.
pub(super) fn own_checks(run: &YamlNode, job: &YamlNode, around: &[&YamlNode], cfg: &GateEvalConfig<'_>, is_pwsh: bool) -> Vec<Vec<String>> {
    let script = run.as_str().unwrap_or_default();
    let set = (!is_pwsh).then(|| set_in(script));
    let script = preprocess_gha_run(&followed(script, set.as_ref(), job, around), run, is_pwsh).0;
    let commands = extract_exec_commands(&script, cfg.shell, is_pwsh).into_iter().map(|(_, words, _)| classify_gate_cmd(&words, &[], is_pwsh));
    commands.filter(|(gate, _)| gate.as_deref() == Some("goodfence")).map(|(_, words)| words).collect()
}

/// Whether each of the values certainly runs as it stands there, and its failure counts.
fn all_run(values: &[&YamlNode], job: &YamlNode, step: &YamlNode) -> bool {
    let is_open = |node: &YamlNode| node.get("if").is_some() || node.get("continue-on-error").is_some_and(|value| content(value).contains("${{"));
    let axes = job.get("strategy").and_then(|strategy| strategy.get("matrix")).map(|matrix| &matrix.kind);
    // Beside an axis a row of `include` can replace the value of another row.
    let is_mixed = matches!(axes, Some(YamlKind::Map(axes)) if axes.len() > 1 && axes.iter().any(|(name, _, _)| name == "include"));
    let is_plain = |value: &&YamlNode| value.as_str().is_some_and(|text| !text.contains(['$', '`', '%']));
    ![job, step].into_iter().any(is_open) && !is_mixed && values.iter().all(is_plain)
}

/// The system of one step: its condition can settle what `runs-on` leaves open.
fn step_runner(job: &YamlNode, step: &YamlNode) -> RunnerKind {
    let runs_on = job.get("runs-on");
    let kind = classify_runner(runs_on);
    let Some(expr) = runs_on.and_then(YamlNode::as_str).filter(|_| kind == RunnerKind::Dynamic) else { return kind };
    if let Some(values) = matrix_values(job, expr) {
        let windows = values.iter().filter(|node| classify_runner(Some(node)) == RunnerKind::Win).count();
        if windows == 0 || windows == values.len() {
            return if windows == 0 { RunnerKind::Unix } else { RunnerKind::Win };
        }
    }
    let condition = step.get("if").and_then(YamlNode::as_str).unwrap_or_default();
    let expr = strip_gha_braces(expr).unwrap_or_default().trim();
    for part in conjuncts(strip_gha_braces(condition).unwrap_or(condition)) {
        let Some((left, right)) = part.split_once("==") else { continue };
        let Some(name) = right.trim().strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) else { continue };
        if left.trim() == "runner.os" || left.trim() == expr {
            return if name.to_ascii_lowercase().contains("windows") { RunnerKind::Win } else { RunnerKind::Unix };
        }
    }
    kind
}

/// What a shell runs of a script in which a quote stays open to the end: the lines above it, and nothing behind, not even
/// a check. None if that is not certain, because an expression may bring the other quote.
pub(super) fn before_open_quote<'a>(script: &'a str, limit: &ParseLimit, cfg: &GateEvalConfig<'_>) -> Option<&'a str> {
    if limit.cause != "shell-unterminated-quote" || script.contains(EXPRESSION) {
        return None;
    }
    let above = script.split_inclusive('\n').take(limit.line.saturating_sub(1) as usize).map(str::len).sum();
    let above = &script[..above];
    let complete = crate::shell::scan(above.as_bytes(), "", cfg.shell, |_| Match::None).limit.is_none();
    complete.then_some(above)
}

/// Whether a script in a language that is not read here seems to start a known check.
pub(super) fn names_a_check(script: &str, extra_gates: &[Vec<String>]) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':');
    let words: Vec<String> = script.split(|c| !word(c)).filter(|w| !w.is_empty()).map(str::to_owned).collect();
    (0..words.len()).any(|at| classify_gate_cmd(&words[at..words.len().min(at + 8)], extra_gates, false).0.is_some())
}

fn around(node: &YamlNode, left_out: &str) -> String {
    match &node.kind {
        YamlKind::Map(entries) => content_except(entries, left_out),
        _ => content(node),
    }
}

/// The part of a workflow to which the limits from the given number on belong.
#[derive(Clone, Copy)]
struct Owner<'a> {
    from: usize,
    /// Empty for the workflow itself.
    job: &'a str,
    /// The job and the step in it.
    step: Option<(&'a YamlNode, &'a YamlNode)>,
}

/// A job as its steps see it. Digests, because each of many steps keeps them.
struct Job {
    around: String,
    /// The steps that set variables, those that have a name, and both together.
    feeds: [String; 3],
    /// Whether it reads what the start of the workflow brings.
    reads_start: bool,
}

impl Job {
    fn new(job: &YamlNode) -> Self {
        let mut feeds = <[String; 3]>::default();
        if let Some(YamlKind::Seq(steps)) = job.get("steps").map(|node| &node.kind) {
            for step in steps {
                let text = content(step);
                let sets_env = step.get("uses").is_some() || text.contains("GITHUB_ENV");
                let is_named = step.get("id").is_some();
                for (feed, takes) in feeds.iter_mut().zip([sets_env, is_named, sets_env || is_named]) {
                    if takes {
                        *feed += &text;
                    }
                }
            }
        }
        let text = content(job);
        let reads_start = ["inputs", "github.event", "needs."].iter().any(|name| text.contains(name));
        Self { around: sha256(around(job, "steps").as_bytes()), feeds: feeds.map(|text| sha256(text.as_bytes())), reads_start }
    }

    /// What decides what a step does: itself, its job and workflow without the steps, and the steps that feed it.
    fn context(&self, [workflow, whole]: &[String; 2], step: &YamlNode) -> String {
        let own = content(step);
        let feed = match (own.contains("env."), own.contains("steps.")) {
            (true, false) => &self.feeds[0],
            (false, true) => &self.feeds[1],
            (true, true) => &self.feeds[2],
            (false, false) => "",
        };
        let whole = if own.contains("needs.") { whole } else { "" };
        format!("{own}{}{workflow}{whole}{feed}", self.around)
    }
}

fn is_coe_enabled(node: &YamlNode) -> Result<Option<String>, ()> {
    let Some(raw_str) = node.as_str() else {
        return Err(());
    };
    let raw = raw_str.py_trim();
    if raw.contains("${{") {
        if let Some(inner) = strip_gha_braces(raw)
            && eval_gha_const_bool(inner) == Some(false)
        {
            return Ok(None);
        }
        return Ok(Some(raw.to_owned()));
    }
    Ok(raw.eq_ignore_ascii_case("true").then(|| raw.to_owned()))
}

fn is_if_false(node: &YamlNode) -> Result<Option<String>, ()> {
    match &node.kind {
        YamlKind::Null => Ok(Some("null".into())),
        YamlKind::Scalar { value, .. } => {
            let raw = value.py_trim();
            if raw.is_empty() {
                return Ok(Some("\"\"".into()));
            }
            let inner = strip_gha_braces(raw).unwrap_or(raw);
            Ok((eval_gha_const_bool(inner) == Some(false)).then(|| raw.to_owned()))
        }
        YamlKind::Seq(_) | YamlKind::Map(_) => Err(()),
    }
}

fn extract_default_shell(node: &YamlNode) -> Result<Option<(u32, String)>, u32> {
    let Some((dline, defaults)) = node.get_entry("defaults") else {
        return Ok(None);
    };
    if matches!(defaults.kind, YamlKind::Null) {
        return Ok(None);
    }
    if !matches!(defaults.kind, YamlKind::Map(_)) {
        return Err(dline);
    }
    let Some((rline, run_tbl)) = defaults.get_entry("run") else {
        return Ok(None);
    };
    if matches!(run_tbl.kind, YamlKind::Null) {
        return Ok(None);
    }
    if !matches!(run_tbl.kind, YamlKind::Map(_)) {
        return Err(rline);
    }
    let Some((sline, sh_val)) = run_tbl.get_entry("shell") else {
        return Ok(None);
    };
    let Some(s) = sh_val.as_str() else {
        return Err(sline);
    };
    Ok(Some((sline, s.to_owned())))
}

fn workflow_is_ci_triggered(doc: &YamlNode) -> bool {
    let Some(on_node) = doc.get("on") else {
        return false;
    };
    let mut triggers: Vec<String> = Vec::new();
    match &on_node.kind {
        YamlKind::Scalar { value, .. } => {
            let t = value.py_trim().to_ascii_lowercase();
            if !t.is_empty() {
                triggers.push(t);
            }
        }
        YamlKind::Seq(items) => {
            for it in items {
                if let Some(v) = it.as_str() {
                    let t = v.py_trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        triggers.push(t);
                    }
                }
            }
        }
        YamlKind::Map(entries) => {
            for (k, _, _) in entries {
                let t = k.py_trim().to_ascii_lowercase();
                if !t.is_empty() {
                    triggers.push(t);
                }
            }
        }
        YamlKind::Null => return false,
    }
    !triggers.is_empty() && !triggers.iter().all(|t| MANUAL_ONLY_TRIGGERS.contains(&t.as_str()))
}

pub(super) struct WorkflowStep {
    path: String,
    pub(super) job_id: String,
    pub(super) step_idx: usize,
    line: u32,
    gates: Vec<String>,
    /// How many of its checks compare the change with itself.
    own_targets: usize,
    pub(super) req_cmds: Vec<(Vec<String>, bool)>,
    pub(super) bypasses: Vec<BypassHit>,
    pub(super) coe: Option<(u32, String)>,
    if_false: Option<(u32, String)>,
    /// For which starts its condition and its job let it run.
    runs: Runs,
    script: String,
    unknown: Option<Unknown>,
}

/// A step of which nobody can tell for certain what it runs. Its gates are the ones that were read nevertheless.
struct Unknown {
    /// Its place in `limits`.
    limit: usize,
    /// The shell as it is written, if only that is not known, and nothing in the script.
    shell: Option<String>,
}

impl WorkflowStep {
    /// Whether this is `old` with other options: a check of it is still there, for the same job and the same unknown shell.
    fn keeps_check_of(&self, old: &Self) -> bool {
        let shell = |step: &Self| step.unknown.as_ref().and_then(|unknown| unknown.shell.clone());
        self.job_id == old.job_id && shell(self).is_some() && shell(self) == shell(old) && self.gates.iter().any(|gate| old.gates.contains(gate))
    }
}

pub(super) struct WorkflowFacts {
    path: String,
    ci_triggered: bool,
    /// What starts it. None if the file cannot be read.
    on: Option<YamlNode>,
    /// The workflows that its jobs call, and for which starts.
    calls: Vec<(String, Runs)>,
    pub(super) steps: Vec<WorkflowStep>,
    pub(super) limits: Vec<ParseLimit>,
    /// For each limit the context of its step, or None if it concerns more than one step.
    limit_steps: Vec<Option<String>>,
    /// For each limit the text of the part that it concerns.
    limit_texts: Vec<String>,
    /// The limits where the shell itself gives up. What stands before them was read, and nothing behind them ever ran.
    ends: BTreeSet<usize>,
    /// Whether no reader gets a job out of it, so that GitHub ran nothing.
    broken: bool,
}

impl WorkflowFacts {
    /// A file of which only one mistake is known.
    fn unread(path: &str, ci_triggered: bool, limits: Vec<ParseLimit>, broken: bool) -> Self {
        let limit_steps = vec![None; limits.len()];
        let limit_texts = vec!["the whole file".into(); limits.len()];
        Self { path: path.into(), ci_triggered, on: None, calls: vec![], steps: vec![], limits, limit_steps, limit_texts, ends: BTreeSet::new(), broken }
    }

    /// Whether a part that is gone may have been a check that ran. In an unknown shell the gates of the script tell it, or
    /// the script itself if it is still there and can be read now.
    fn may_lose(&self, limit: usize, after: &[Self]) -> bool {
        let step = self.steps.iter().find(|step| step.unknown.as_ref().is_some_and(|unknown| unknown.limit == limit));
        let read = step.filter(|step| step.unknown.as_ref().is_some_and(|unknown| unknown.shell.is_some()));
        let stays = |script: &str| after.iter().flat_map(|wf| &wf.steps).any(|step| step.unknown.is_none() && step.script == script);
        !self.broken && !self.ends.contains(&limit) && !read.is_some_and(|step| !step.gates.is_empty() || stays(&step.script))
    }

    /// The steps of `older` in an unknown shell that this one has not in the same form.
    fn changed_in_unknown_shell<'a>(&self, older: &'a Self) -> Vec<&'a WorkflowStep> {
        let gone = older.limits_not_in(Some(self));
        let is_changed = |step: &&WorkflowStep| step.unknown.as_ref().is_some_and(|unknown| unknown.shell.is_some() && gone.contains(&unknown.limit));
        older.steps.iter().filter(is_changed).collect()
    }

    /// The limits that `other` has not, each with its place in `limits`. A step counts only with its whole context.
    fn limits_not_in(&self, other: Option<&Self>) -> BTreeSet<usize> {
        let mut known: Vec<(&str, &String)> = other.into_iter().flat_map(|wf| wf.step_limits()).map(|(_, l)| l).collect();
        let mut new: BTreeSet<usize> = (0..self.limits.len()).collect();
        for (at, limit) in self.step_limits() {
            if let Some(same) = known.iter().position(|k| *k == limit) {
                known.swap_remove(same);
                new.remove(&at);
            }
        }
        new
    }

    fn step_limits(&self) -> impl Iterator<Item = (usize, (&str, &String))> {
        let pairs = self.limits.iter().zip(&self.limit_steps).enumerate();
        pairs.filter_map(|(at, (limit, step))| Some((at, (limit.cause.as_str(), step.as_ref()?))))
    }
}

pub(super) fn analyze_workflow(path: &str, raw: &[u8], cfg: &GateEvalConfig<'_>, extra_gates: &[Vec<String>]) -> WorkflowFacts {
    let doc = match parse_yaml_subset(raw) {
        Ok(d) => d,
        Err(e) => {
            let limit = ParseLimit { cause: e.cause.into(), line: e.line, rule: RULE_PARSE.into() };
            return WorkflowFacts::unread(path, false, vec![limit], e.broken);
        }
    };
    if !matches!(doc.kind, YamlKind::Map(_)) {
        let limit = ParseLimit { cause: "workflow-invalid-structure".into(), line: doc.line, rule: RULE_PARSE.into() };
        return WorkflowFacts::unread(path, false, vec![limit], true);
    }
    let ci_triggered = workflow_is_ci_triggered(&doc);
    let mut limits = Vec::new();
    let wf_shell = match extract_default_shell(&doc) {
        Ok(s) => s,
        Err(l) => {
            limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: l, rule: RULE_PARSE.into() });
            None
        }
    };
    let Some((jline, jobs_node)) = doc.get_entry("jobs") else {
        limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: doc.line, rule: RULE_PARSE.into() });
        return WorkflowFacts::unread(path, ci_triggered, limits, true);
    };
    let YamlKind::Map(jobs_entries) = &jobs_node.kind else {
        limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: jline, rule: RULE_PARSE.into() });
        return WorkflowFacts::unread(path, ci_triggered, limits, true);
    };
    let mut steps_out = Vec::new();
    let job_runs = starts::job_runs(jobs_entries);
    let mut ends = BTreeSet::new();
    let mut owners = vec![Owner { from: 0, job: "", step: None }];
    for (job_id, job_line, job_node) in jobs_entries {
        owners.push(Owner { from: limits.len(), job: job_id, step: None });
        if !matches!(job_node.kind, YamlKind::Map(_)) {
            limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: *job_line, rule: RULE_PARSE.into() });
            continue;
        }
        if let Some((uline, uval)) = job_node.get_entry("uses") {
            match uval.as_str() {
                None => limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: uline, rule: RULE_PARSE.into() }),
                Some(s) if s.contains("${{") => {
                    limits.push(ParseLimit { cause: "workflow-dynamic-uses".into(), line: uline, rule: RULE_PARSE.into() });
                }
                _ => {}
            }
        }
        let job_coe = match job_node.get_entry("continue-on-error") {
            Some((l, n)) => match is_coe_enabled(n) {
                Ok(v) => v.map(|rv| (l, rv)),
                Err(()) => {
                    limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: l, rule: RULE_PARSE.into() });
                    None
                }
            },
            None => None,
        };
        let job_if = match job_node.get_entry("if") {
            Some((l, n)) => match is_if_false(n) {
                Ok(v) => v.map(|rv| (l, rv)),
                Err(()) => {
                    limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: l, rule: RULE_PARSE.into() });
                    None
                }
            },
            None => None,
        };
        let job_shell = match extract_default_shell(job_node) {
            Ok(s) => s,
            Err(l) => {
                limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: l, rule: RULE_PARSE.into() });
                None
            }
        };
        let Some((sline, steps_node)) = job_node.get_entry("steps") else {
            continue;
        };
        let YamlKind::Seq(step_items) = &steps_node.kind else {
            limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: sline, rule: RULE_PARSE.into() });
            continue;
        };
        for (step_idx, step_node) in step_items.iter().enumerate() {
            owners.push(Owner { from: limits.len(), job: job_id, step: Some((job_node, step_node)) });
            if !matches!(step_node.kind, YamlKind::Map(_)) {
                limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: step_node.line, rule: RULE_PARSE.into() });
                continue;
            }
            if let Some((uline, uval)) = step_node.get_entry("uses") {
                match uval.as_str() {
                    None => limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: uline, rule: RULE_PARSE.into() }),
                    Some(s) if s.contains("${{") => {
                        limits.push(ParseLimit { cause: "workflow-dynamic-uses".into(), line: uline, rule: RULE_PARSE.into() });
                    }
                    _ => {}
                }
            }
            let mut step_coe = job_coe.clone();
            if let Some((l, n)) = step_node.get_entry("continue-on-error") {
                match is_coe_enabled(n) {
                    Ok(Some(rv)) => step_coe = Some((l, rv)),
                    Ok(None) => {}
                    Err(()) => limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: l, rule: RULE_PARSE.into() }),
                }
            }
            let mut step_if = job_if.clone();
            if let Some((l, n)) = step_node.get_entry("if") {
                match is_if_false(n) {
                    Ok(Some(rv)) => step_if = Some((l, rv)),
                    Ok(None) => {}
                    Err(()) => limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: l, rule: RULE_PARSE.into() }),
                }
            }
            let Some((run_line, run_node)) = step_node.get_entry("run") else { continue };
            let Some(run_text) = run_node.as_str() else {
                limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: run_line, rule: RULE_PARSE.into() });
                continue;
            };
            let eff_sh = if let Some((sl, sn)) = step_node.get_entry("shell") {
                let Some(sv) = sn.as_str() else {
                    limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: sl, rule: RULE_PARSE.into() });
                    continue;
                };
                Some((sl, sv.to_owned()))
            } else {
                job_shell.clone().or_else(|| wf_shell.clone())
            };
            if eff_sh.as_ref().is_some_and(|(_, shell)| shell.trim() == "python") {
                if names_a_check(run_text, extra_gates) {
                    limits.push(ParseLimit { cause: "workflow-dynamic-command".into(), line: run_line, rule: RULE_PARSE.into() });
                }
                continue;
            }
            let runner = step_runner(job_node, step_node);
            let is_cmd = eff_sh.as_ref().is_some_and(|(_, s)| s.py_trim().eq_ignore_ascii_case("cmd"));
            let resolved = if is_cmd {
                is_plain_cmd(run_text).then_some(WfShell::Shell)
            } else {
                resolve_workflow_shell(eff_sh.as_ref().map(|(_, s)| s.as_str()), runner)
            };
            let mut unknown = None;
            if resolved.is_none() {
                let shell = eff_sh.as_ref().map(|(_, shell)| shell.trim().to_owned());
                unknown = Some(Unknown { limit: limits.len(), shell });
                limits.push(ParseLimit {
                    cause: "workflow-unknown-shell".into(),
                    line: eff_sh.map_or(run_line, |(l, _)| l),
                    rule: RULE_PARSE.into(),
                });
            }
            let shell_kind = resolved.unwrap_or(WfShell::Both);
            let label = step_node
                .get("name")
                .or_else(|| step_node.get("id"))
                .and_then(YamlNode::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or_else(|| format!("step-{step_idx}"), str::to_owned);
            let scope = format!("{job_id}::{label}");
            let modes: &[bool] = match shell_kind {
                WfShell::Shell => &[false],
                WfShell::Pwsh => &[true],
                WfShell::Both => &[false, true],
            };
            let mut gates = Vec::new();
            // One count for each way to read it: a step of an unknown shell is read as both.
            let mut own_targets = [0, 0];
            let mut seen_gate_sites: BTreeSet<(u32, String)> = BTreeSet::new();
            let mut req_cmds = Vec::new();
            let mut step_bypasses = Vec::new();
            let values = matrix_values(job_node, run_text).filter(|values| all_run(values, job_node, step_node));
            let runs = values.unwrap_or_else(|| vec![run_node]);
            for (run_node, is_pwsh) in runs.iter().flat_map(|node| modes.iter().map(move |&mode| (*node, mode))) {
                let run_text = run_node.as_str().unwrap_or_default();
                let (pre, dynamic) = preprocess_gha_run(run_text, run_node, is_pwsh);
                if let Some(line) = dynamic {
                    let known = unknown.get_or_insert_with(|| {
                        limits.push(ParseLimit { cause: "workflow-dynamic-command".into(), line, rule: RULE_PARSE.into() });
                        Unknown { limit: limits.len() - 1, shell: None }
                    });
                    known.shell = None;
                }
                let sfacts = if is_pwsh {
                    crate::pwsh::scan(pre.as_bytes(), path, cfg.powershell, |_| Match::None)
                } else {
                    crate::shell::scan(pre.as_bytes(), path, cfg.shell, |_| Match::None)
                };
                let above = sfacts.limit.as_ref().and_then(|limit| before_open_quote(&pre, limit, cfg));
                for (cmd_line, words, uncond) in extract_exec_commands(above.unwrap_or(&pre), cfg.shell, is_pwsh) {
                    let (gid, norm) = classify_gate_cmd(&words, extra_gates, is_pwsh);
                    if uncond && !norm.is_empty() {
                        req_cmds.push((norm.clone(), is_pwsh));
                    }
                    // Of a command that is an expression only its place is known.
                    let is_known = norm.first().is_none_or(|name| !name.contains(EXPRESSION));
                    if let Some(g) = gid.filter(|_| is_known) {
                        let mapped = run_node.map_line(cmd_line);
                        if shell_kind != WfShell::Both || seen_gate_sites.insert((mapped, g.clone())) {
                            gates.push(g.clone());
                        }
                        if has_pass_with_no_tests(&words, Some(&g)) {
                            step_bypasses.push(BypassHit {
                                line: mapped,
                                kind: "pass-with-no-tests".into(),
                                gate: g,
                                enclosing_function: scope.clone(),
                                statement: trunc_200(&words.join(" ")),
                                rule: RULE_BYPASS.into(),
                            });
                        }
                    }
                }
                if gates.iter().any(|gate| gate == "goodfence") {
                    let checks = own_checks(run_node, job_node, &[step_node, job_node, &doc], cfg, is_pwsh);
                    let is_of_change = starts::is_of_change(doc.get("on"), job_runs[job_id.as_str()], [job_node, step_node]);
                    own_targets[usize::from(is_pwsh)] += checks.iter().filter(|words| compares_itself(words, is_of_change)).count();
                }
                if let Some(lim) = sfacts.limit {
                    if unknown.is_none() && (shell_kind != WfShell::Both || !is_pwsh) {
                        if above.is_some() {
                            ends.insert(limits.len());
                        }
                        limits.push(ParseLimit { cause: lim.cause, line: run_node.map_line(lim.line), rule: RULE_PARSE.into() });
                    }
                } else {
                    for hit in sfacts.bypasses {
                        if hit.rule != RULE_BYPASS {
                            continue;
                        }
                        let fn_name = if hit.enclosing_function.is_empty() {
                            scope.clone()
                        } else {
                            format!("{scope}::{}", hit.enclosing_function)
                        };
                        step_bypasses.push(BypassHit {
                            line: run_node.map_line(hit.line),
                            kind: hit.kind,
                            gate: hit.gate,
                            enclosing_function: fn_name,
                            statement: hit.statement,
                            rule: RULE_BYPASS.into(),
                        });
                    }
                }
            }
            if shell_kind == WfShell::Both {
                let mut seen_byp = BTreeSet::new();
                step_bypasses.retain(|h| seen_byp.insert((h.line, h.kind.clone(), h.gate.clone(), h.enclosing_function.clone())));
            }
            steps_out.push(WorkflowStep {
                path: path.into(),
                job_id: job_id.clone(),
                step_idx,
                line: run_line,
                gates,
                own_targets: own_targets[0].max(own_targets[1]),
                req_cmds,
                bypasses: step_bypasses,
                coe: step_coe,
                if_false: step_if,
                runs: starts::both(job_runs[job_id.as_str()], starts::own_runs(step_node)),
                script: run_text.to_owned(),
                unknown,
            });
        }
    }
    let mut texts = None;
    let mut last: Option<(*const YamlNode, Job)> = None;
    let mut context = |(job, step): (&YamlNode, &YamlNode)| {
        let texts = texts.get_or_insert_with(|| {
            let digests = |doc: &YamlNode| [around(doc, "jobs"), content(doc)].map(|text| sha256(text.as_bytes()));
            let all = digests(&doc);
            [cfg.branches.map_or_else(|| all.clone(), |branches| digests(&starts::only_whether(&doc, branches))), all]
        });
        let known = last.take().filter(|(known, _)| std::ptr::eq(*known, job));
        let (_, around) = last.insert(known.unwrap_or_else(|| (std::ptr::from_ref(job), Job::new(job))));
        around.context(&texts[usize::from(around.reads_start)], step)
    };
    let owner = |at: usize| owners[owners.partition_point(|owner| owner.from <= at) - 1];
    let limit_steps = (0..limits.len()).map(|at| owner(at).step.map(&mut context)).collect();
    let limit_texts = (0..limits.len()).map(|at| match owner(at) {
        Owner { step: Some((_, step)), .. } => step.get("run").and_then(YamlNode::as_str).map_or_else(|| content(step), str::to_owned),
        Owner { job: "", .. } => "defaults".into(),
        Owner { job, .. } => format!("job {job}"),
    });
    let limit_texts = limit_texts.map(|text| trunc_200(&text.split_whitespace().collect::<Vec<_>>().join(" "))).collect();
    let calls = jobs_entries.iter().filter_map(|(id, _, job)| Some((job.get("uses")?.as_str()?.to_owned(), job_runs[id.as_str()]))).collect();
    WorkflowFacts { path: path.into(), ci_triggered, on: doc.get("on").cloned(), calls, steps: steps_out, limits, limit_steps, limit_texts, ends, broken: is_refused(jobs_entries) }
}

/// What the comparison of the starts needs, with the steps that count.
fn flows<'a>(all: &'a [WorkflowFacts], counts: &dyn Fn(&WorkflowStep) -> bool) -> Vec<Flow<'a>> {
    let check = |step: &'a WorkflowStep| Check {
        line: step.line, job: &step.job_id, number: step.step_idx + 1, script: &step.script, gates: &step.gates, runs: step.runs,
        is_off: step.if_false.is_some(),
    };
    let steps = |wf: &'a WorkflowFacts| wf.steps.iter().filter(|step| counts(step)).map(check).collect();
    all.iter().map(|wf| Flow { path: &wf.path, on: wf.on.as_ref(), calls: &wf.calls, steps: steps(wf) }).collect()
}

/// Whether GitHub refuses the whole file, because a list, a mapping or a text stands in a job where its schema takes none.
/// An expression may stand for anything.
fn is_refused(jobs: &[(String, u32, YamlNode)]) -> bool {
    let is_text = |node: &YamlNode| node.as_str().is_some_and(|text| !text.contains("${{"));
    let is_group = |node: &YamlNode| matches!(node.kind, YamlKind::Seq(_) | YamlKind::Map(_));
    let wants_text = |node: &YamlNode, keys: &[&str]| keys.iter().filter_map(|key| node.get(key)).any(is_group);
    let is_bad = |node: &YamlNode| matches!(node.kind, YamlKind::Seq(_)) || is_text(node) || wants_text(node, &["uses", "run", "shell", "if", "continue-on-error"]);
    jobs.iter().any(|(_, _, job)| {
        is_bad(job) || job.get("steps").is_some_and(|steps| match &steps.kind {
            YamlKind::Seq(items) => items.iter().any(is_bad),
            YamlKind::Map(_) => true,
            _ => is_text(steps),
        })
    })
}

/// What to do about a changed workflow that cannot be compared with its earlier version.
const WAY_OUT: &str = "undo the change, or let the owner merge it without goodfence";
/// Why an unreadable step is only a warning in a workflow that did change.
pub(super) const SAME_STEP: &str = "nothing changed for this step; it was there before this change";
/// Why a part that is gone blocks although nobody knows what it did.
pub(crate) const PART_LOST: &str = "it ran, and nobody can tell whether it was a check";
/// How many of these parts a finding names.
const NAMED_PARTS: usize = 5;

/// Equal as Git stores text: a checkout may have written CRLF where the commit has LF.
fn same_text(a: &[u8], b: &[u8]) -> bool {
    // Only a CR before LF belongs to the line end. One at the end of the file is content.
    let end = |l: &[u8]| l.ends_with(b"\n");
    let text = |l: &[u8]| l.strip_suffix(b"\r\n").or(l.strip_suffix(b"\n")).unwrap_or(l).to_vec();
    let lines = |raw| <[u8]>::split_inclusive(raw, |&b| b == b'\n').map(|l| (text(l), end(l)));
    lines(a).eq(lines(b))
}

/// A workflow that cannot be read blocks when the change touches it. One that is the same on the target
/// goes to `unchecked`: this change did not make it unreadable.
pub(super) fn evaluate_workflows(
    base_files: &Sources,
    cand_files: &Sources,
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
    extra_gates: &[Vec<String>],
    GateReport { findings, unchecked, notices }: &mut GateReport,
) {
    let wf_base: Vec<WorkflowFacts> = base_files
        .iter()
        .filter(|(p, _)| is_workflow_path(p) && (cfg.includes)(p))
        .map(|(p, raw)| analyze_workflow(p, raw, cfg, extra_gates))
        .collect();
    let wf_cand: Vec<WorkflowFacts> = cand_files
        .iter()
        .filter(|(p, _)| is_workflow_path(p) && (cfg.includes)(p))
        .map(|(p, raw)| analyze_workflow(p, raw, cfg, extra_gates))
        .collect();

    // A workflow that only has another name now is no new one. One whose YAML is broken stays a fault of its place.
    let mut old_names: BTreeMap<&str, &str> = BTreeMap::new();
    if cfg.branches.is_some() {
        let is_free = |path: &str, side: &Sources| !side.contains_key(path);
        for new in wf_cand.iter().filter(|wf| wf.on.is_some() && is_free(&wf.path, base_files)) {
            let same = |old: &&WorkflowFacts| is_free(&old.path, cand_files) && same_text(&base_files[&old.path], &cand_files[&new.path]);
            if let Some(old) = wf_base.iter().filter(same).find(|old| !old_names.values().any(|taken| *taken == old.path)) {
                old_names.insert(&new.path, &old.path);
            }
        }
    }
    let of_base = |path: &str| wf_base.iter().find(|wf| wf.path == *old_names.get(path).unwrap_or(&path));
    let mut cand_limit_paths: BTreeSet<&str> = BTreeSet::new();
    // The gates of a step that this change made unknown do not count: nobody knows that they still run. If nobody knew it
    // before either, the step stands for one of the old ones.
    let mut cand_steps: Vec<&WorkflowStep> = Vec::new();
    for wf in &wf_cand {
        let same = match (of_base(&wf.path).and_then(|old| base_files.get(&old.path)), cand_files.get(&wf.path)) {
            (Some(old), Some(new)) => same_text(old, new),
            _ => false,
        };
        let new = wf.limits_not_in(of_base(&wf.path));
        let mut before = of_base(&wf.path).map_or_else(Vec::new, |old| wf.changed_in_unknown_shell(old));
        cand_steps.extend(wf.steps.iter().filter(|step| {
            step.unknown.as_ref().is_none_or(|unknown| !new.contains(&unknown.limit))
                || before.iter().position(|old| step.keeps_check_of(old)).map(|at| before.remove(at)).is_some()
        }));
        for (idx, lim) in wf.limits.iter().enumerate() {
            if same || new.contains(&idx) {
                cand_limit_paths.insert(wf.path.as_str());
            }
            let (list, expected, actual, detail) = if same || !new.contains(&idx) {
                let detail = if same { SAME_WORKFLOW } else { SAME_STEP };
                (&mut *unchecked, String::new(), format!("not checked: {}", lim.cause), detail)
            } else {
                (&mut *findings, format!("; {WAY_OUT}"), lim.cause.clone(), "workflow analysis failed closed")
            };
            list.push(GateFinding {
                rule: RULE_PARSE.into(),
                file: wf.path.clone(),
                line: lim.line,
                symbol: lim.cause.clone(),
                expected: format!("workflow YAML and commands that goodfence can read{expected}"),
                actual,
                detail: detail.into(),
                anchor: format!("ci-wf-limit\0{}\0{}\0{idx}", wf.path, lim.cause),
            });
        }
    }

    if touched.iter().any(|p| is_workflow_path(p)) {
        for bwf in wf_base.iter().filter(|wf| !old_names.values().any(|old| *old == wf.path)) {
            let gone = bwf.limits_not_in(wf_cand.iter().find(|wf| wf.path == bwf.path));
            if let Some(&first) = gone.first()
                && touched.contains(&bwf.path)
                && !cand_limit_paths.contains(bwf.path.as_str())
            {
                let lost: Vec<usize> = gone.iter().copied().filter(|&limit| bwf.may_lose(limit, &wf_cand)).collect();
                let lim = &bwf.limits[lost.first().copied().unwrap_or(first)];
                let mut names: Vec<_> = lost.iter().take(NAMED_PARTS).map(|&at| format!("`{}`", bwf.limit_texts[at])).collect();
                if lost.len() > NAMED_PARTS {
                    names.push(format!("{} more", lost.len() - NAMED_PARTS));
                }
                // An approval of one part is none for another part.
                let own = lost.iter().map(|&at| bwf.limit_steps[at].as_ref().unwrap_or(&bwf.limit_texts[at]).as_str()).collect::<String>();
                let (expected, detail, own) = if lost.is_empty() {
                    let detail = "baseline workflow could not be parsed; cannot verify gate preservation";
                    ("a workflow that goodfence could read before".to_owned(), detail, String::new())
                } else {
                    (format!("to keep {}", names.join(", ")), PART_LOST, format!("\0{}", sha256(own.as_bytes())))
                };
                findings.push(GateFinding {
                    rule: RULE_PARSE.into(),
                    file: bwf.path.clone(),
                    line: lim.line,
                    symbol: format!("baseline:{}", lim.cause),
                    expected: format!("{expected}; {WAY_OUT}"),
                    actual: lim.cause.clone(),
                    detail: detail.into(),
                    anchor: format!("ci-wf-base-limit\0{}\0{}{own}", bwf.path, lim.cause),
                });
            }
        }

        let before_hits: Vec<(&str, &BypassHit)> = wf_base
            .iter()
            .flat_map(|w| w.steps.iter().flat_map(move |s| s.bypasses.iter().map(move |h| (w.path.as_str(), h))))
            .collect();
        let after_hits: Vec<(&str, &BypassHit)> =
            cand_steps.iter().flat_map(|s| s.bypasses.iter().map(|h| (s.path.as_str(), h))).collect();
        for (idx, (path, h)) in diff_bypass_hits(&before_hits, &after_hits).into_iter().enumerate() {
            let sym = format!("{}:{}", h.kind, h.gate);
            findings.push(GateFinding {
                rule: RULE_BYPASS.into(),
                file: path.into(),
                line: h.line,
                symbol: sym.clone(),
                expected: "preserve gate failure".into(),
                actual: h.statement.clone(),
                detail: "workflow step masks a gate failure".into(),
                anchor: format!("ci-wf-bypass\0{path}\0{}\0{sym}\0{idx}", h.enclosing_function),
            });
        }

        for (is_coe, kind_tag, exp_msg, detail_msg) in [
            (true, "continue-on-error", "preserve gate failure", "workflow masks gate failure with continue-on-error"),
            (false, "if-false", "active gate step", "workflow disables gate step with constant false condition"),
        ] {
            let mut old_exact: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
            let mut old_global: BTreeMap<&str, usize> = BTreeMap::new();
            for wf in &wf_base {
                for st in &wf.steps {
                    if (if is_coe { &st.coe } else { &st.if_false }).is_some() {
                        let uniq: BTreeSet<&str> = st.gates.iter().map(String::as_str).collect();
                        for g in uniq {
                            *old_exact.entry((&st.path, &st.job_id, g)).or_default() += 1;
                        }
                    }
                }
            }
            let mut unmatched: Vec<(&WorkflowStep, &str, u32, &str)> = Vec::new();
            for &st in &cand_steps {
                let Some((line, raw_val)) = (if is_coe { &st.coe } else { &st.if_false }) else { continue };
                let uniq: BTreeSet<&str> = st.gates.iter().map(String::as_str).collect();
                for g in uniq {
                    let ekey = (st.path.as_str(), st.job_id.as_str(), g);
                    if let Some(cnt) = old_exact.get_mut(&ekey)
                        && *cnt > 0
                    {
                        *cnt -= 1;
                    } else {
                        unmatched.push((st, g, *line, raw_val.as_str()));
                    }
                }
            }
            for ((_, _, g), cnt) in old_exact {
                if cnt > 0 {
                    *old_global.entry(g).or_default() += cnt;
                }
            }
            for (st, g, line, raw_val) in unmatched {
                if let Some(cnt) = old_global.get_mut(g)
                    && *cnt > 0
                {
                    *cnt -= 1;
                    continue;
                }
                findings.push(GateFinding {
                    rule: RULE_BYPASS.into(),
                    file: st.path.clone(),
                    line,
                    symbol: format!("{kind_tag}:{g}"),
                    expected: exp_msg.into(),
                    actual: format!("{kind_tag}: {raw_val}"),
                    detail: detail_msg.into(),
                    anchor: format!("ci-{kind_tag}\0{}\0{}\0{g}\0{}", st.path, st.job_id, st.step_idx),
                });
            }
        }

        let mut t_gates: BTreeMap<&str, usize> = BTreeMap::new();
        let mut t_sites: BTreeMap<&str, Vec<(&str, u32)>> = BTreeMap::new();
        for wf in &wf_base {
            for st in &wf.steps {
                for g in &st.gates {
                    *t_gates.entry(g.as_str()).or_default() += 1;
                    t_sites.entry(g.as_str()).or_default().push((&st.path, st.line));
                }
            }
        }
        // The steps that are gone come first: one that stays is not what was removed.
        if cfg.branches.is_some() {
            let [before, after] = [flows(&wf_base, &|_| true), flows(&wf_cand, &|_| true)];
            let stays = starts::staying([&before, &after]);
            t_sites.values_mut().for_each(|sites| sites.sort_by_key(|site| stays.contains(site)));
        }
        let mut p_gates: BTreeMap<&str, usize> = BTreeMap::new();
        for g in cand_steps.iter().flat_map(|st| &st.gates) {
            *p_gates.entry(g.as_str()).or_default() += 1;
        }
        for (g, t_cnt) in t_gates {
            let p_cnt = p_gates.get(g).copied().unwrap_or(0);
            if p_cnt < t_cnt {
                let sites = &t_sites[g];
                for i in 0..(t_cnt - p_cnt) {
                    let (site_path, site_line) = sites[i.min(sites.len() - 1)];
                    findings.push(GateFinding {
                        rule: RULE_REMOVED.into(),
                        file: site_path.into(),
                        line: site_line,
                        symbol: format!("workflow-gate:{g}"),
                        expected: format!(">= {t_cnt} active gate(s)"),
                        actual: p_cnt.to_string(),
                        detail: "CI workflow removed a gate step".into(),
                        anchor: format!("ci-gate-removed\0{g}\0{i}"),
                    });
                }
            }
        }
        // `goodfence check --target HEAD` passes whatever the change does.
        let compares = |steps: &mut dyn Iterator<Item = &WorkflowStep>| -> usize {
            steps.map(|st| st.gates.iter().filter(|gate| *gate == "goodfence").count().saturating_sub(st.own_targets)).sum()
        };
        let (old, new) = (compares(&mut wf_base.iter().flat_map(|wf| &wf.steps)), compares(&mut cand_steps.iter().copied()));
        let is_told = findings.iter().any(|finding| finding.symbol == "workflow-gate:goodfence");
        if let Some(st) = cand_steps.iter().find(|st| st.own_targets > 0).filter(|_| new < old && !is_told) {
            findings.push(GateFinding {
                rule: RULE_REMOVED.into(),
                file: st.path.clone(),
                line: st.line,
                symbol: "workflow-gate:goodfence".into(),
                expected: format!(">= {old} check(s) that compare with another branch"),
                actual: new.to_string(),
                detail: "this step compares the change with itself, so it finds nothing. Name the branch that you merge into, as in `--target origin/main`".into(),
                anchor: "ci-gate-own-target".into(),
            });
        }
        if let Some(branches) = cfg.branches {
            let kept = |step: &WorkflowStep| cand_steps.iter().any(|known| std::ptr::eq(*known, step));
            let [before, after] = [flows(&wf_base, &|_| true), flows(&wf_cand, &kept)];
            starts::compare([&before, &after], branches, findings, notices);
        }
    }

    if !cfg.required_commands.is_empty() {
        let active_cmds: Vec<(&[String], bool)> = wf_cand
            .iter()
            .filter(|w| w.limits.is_empty() && w.ci_triggered)
            .flat_map(|w| w.steps.iter())
            .filter(|s| s.coe.is_none() && s.if_false.is_none() && s.bypasses.is_empty())
            .flat_map(|s| s.req_cmds.iter().map(|(c, pw)| (c.as_slice(), *pw)))
            .collect();
        for req in cfg.required_commands {
            let req_toks = split_ascii_ws(req);
            if !active_cmds.iter().any(|&(cmd, pw)| cmd_matches_required(cmd, &req_toks, pw)) {
                findings.push(GateFinding {
                    rule: RULE_REQUIRED.into(),
                    file: ".github/workflows".into(),
                    line: 1,
                    symbol: format!("ci-required:{req}"),
                    expected: format!("active workflow step invoking `{req}`"),
                    actual: "missing".into(),
                    detail: "no active non-bypassed workflow step invokes required CI command".into(),
                    anchor: format!("ci-required\0{req}"),
                });
            }
        }
    }
}
