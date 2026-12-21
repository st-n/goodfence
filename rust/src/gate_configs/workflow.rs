#![forbid(unsafe_code)]
//! GitHub Actions workflow extractor and evaluator (parity with `gate_configs.py`).

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    resolvers::Sources,
    shell::{BypassHit, Match, ParseLimit, edges::split_ascii_ws},
};

use super::{
    common::{
        GateEvalConfig, GateFinding, KNOWN_BASH_SHELLS, KNOWN_PWSH_SHELLS, RULE_BYPASS, RULE_PARSE,
        RULE_REMOVED, RULE_REQUIRED, RunnerKind, WfShell, classify_gate_cmd, cmd_matches_required,
        diff_bypass_hits, eval_gha_const_bool, extract_exec_commands, find_gha_expr_end,
        has_pass_with_no_tests, is_assign_prefix, is_workflow_path, resolve_workflow_shell,
        strip_gha_braces, trunc_200,
    },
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

fn preprocess_gha_run(text: &str, run_node: &YamlNode, is_pwsh: bool) -> Result<String, u32> {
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
                return Err(run_node.map_line(line));
            };
            if (cmd_pos && !in_assign && !wrapper_skip_arg && !(cur_wrapper.as_deref() == Some("timeout") && !timeout_got_dur))
                || shell_c_mode == 3
            {
                return Err(run_node.map_line(line));
            }
            let nl_count = text[i + 3..end].bytes().filter(|&b| b == b'\n').count() as u32;
            out.push_str("__GF_EXPR__");
            for _ in 0..nl_count {
                out.push('\n');
            }
            line += nl_count;
            word_buf.push_str("__GF_EXPR__");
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
    Ok(out)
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

fn is_coe_enabled(node: &YamlNode) -> Result<Option<String>, ()> {
    let Some(raw_str) = node.as_str() else {
        return Err(());
    };
    let raw = raw_str.trim();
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
            let raw = value.trim();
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
            let t = value.trim().to_ascii_lowercase();
            if !t.is_empty() {
                triggers.push(t);
            }
        }
        YamlKind::Seq(items) => {
            for it in items {
                if let Some(v) = it.as_str() {
                    let t = v.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        triggers.push(t);
                    }
                }
            }
        }
        YamlKind::Map(entries) => {
            for (k, _, _) in entries {
                let t = k.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    triggers.push(t);
                }
            }
        }
        YamlKind::Null => return false,
    }
    !triggers.is_empty() && !triggers.iter().all(|t| MANUAL_ONLY_TRIGGERS.contains(&t.as_str()))
}

struct WorkflowStep {
    path: String,
    job_id: String,
    step_idx: usize,
    line: u32,
    gates: Vec<String>,
    req_cmds: Vec<(Vec<String>, bool)>,
    bypasses: Vec<BypassHit>,
    coe: Option<(u32, String)>,
    if_false: Option<(u32, String)>,
}

struct WorkflowFacts {
    path: String,
    ci_triggered: bool,
    steps: Vec<WorkflowStep>,
    limits: Vec<ParseLimit>,
}

fn analyze_workflow(path: &str, raw: &[u8], cfg: &GateEvalConfig<'_>, extra_gates: &[Vec<String>]) -> WorkflowFacts {
    let doc = match parse_yaml_subset(raw) {
        Ok(d) => d,
        Err(e) => {
            return WorkflowFacts {
                path: path.into(),
                ci_triggered: false,
                steps: vec![],
                limits: vec![ParseLimit { cause: e.cause.into(), line: e.line, rule: RULE_PARSE.into() }],
            };
        }
    };
    if !matches!(doc.kind, YamlKind::Map(_)) {
        return WorkflowFacts {
            path: path.into(),
            ci_triggered: false,
            steps: vec![],
            limits: vec![ParseLimit { cause: "workflow-invalid-structure".into(), line: doc.line, rule: RULE_PARSE.into() }],
        };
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
        return WorkflowFacts { path: path.into(), ci_triggered, steps: vec![], limits };
    };
    let YamlKind::Map(jobs_entries) = &jobs_node.kind else {
        limits.push(ParseLimit { cause: "workflow-invalid-structure".into(), line: jline, rule: RULE_PARSE.into() });
        return WorkflowFacts { path: path.into(), ci_triggered, steps: vec![], limits };
    };
    let mut steps_out = Vec::new();
    for (job_id, job_line, job_node) in jobs_entries {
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
        let runner = classify_runner(job_node.get("runs-on"));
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
            let Some(shell_kind) = resolve_workflow_shell(eff_sh.as_ref().map(|(_, s)| s.as_str()), runner) else {
                limits.push(ParseLimit {
                    cause: "workflow-unknown-shell".into(),
                    line: eff_sh.map_or(run_line, |(l, _)| l),
                    rule: RULE_PARSE.into(),
                });
                continue;
            };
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
            let mut seen_gate_sites: BTreeSet<(u32, String)> = BTreeSet::new();
            let mut req_cmds = Vec::new();
            let mut step_bypasses = Vec::new();
            let mut dyn_failed = false;
            for &is_pwsh in modes {
                let pre = match preprocess_gha_run(run_text, run_node, is_pwsh) {
                    Ok(s) => s,
                    Err(l) => {
                        limits.push(ParseLimit { cause: "workflow-dynamic-command".into(), line: l, rule: RULE_PARSE.into() });
                        dyn_failed = true;
                        break;
                    }
                };
                for (cmd_line, words, uncond) in extract_exec_commands(&pre, cfg.shell, is_pwsh) {
                    let (gid, norm) = classify_gate_cmd(&words, extra_gates, is_pwsh);
                    if uncond && !norm.is_empty() {
                        req_cmds.push((norm, is_pwsh));
                    }
                    if let Some(g) = gid {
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
                let sfacts = if is_pwsh {
                    crate::pwsh::scan(pre.as_bytes(), path, cfg.powershell, |_| Match::None)
                } else {
                    crate::shell::scan(pre.as_bytes(), path, cfg.shell, |_| Match::None)
                };
                if let Some(lim) = sfacts.limit {
                    if shell_kind != WfShell::Both || !is_pwsh {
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
            if dyn_failed {
                continue;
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
                req_cmds,
                bypasses: step_bypasses,
                coe: step_coe,
                if_false: step_if,
            });
        }
    }
    WorkflowFacts { path: path.into(), ci_triggered, steps: steps_out, limits }
}

pub(super) fn evaluate_workflows(
    base_files: &Sources,
    cand_files: &Sources,
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
    extra_gates: &[Vec<String>],
    findings: &mut Vec<GateFinding>,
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

    let mut cand_limit_paths: BTreeSet<&str> = BTreeSet::new();
    for wf in &wf_cand {
        for (idx, lim) in wf.limits.iter().enumerate() {
            cand_limit_paths.insert(wf.path.as_str());
            findings.push(GateFinding {
                rule: RULE_PARSE.into(),
                file: wf.path.clone(),
                line: lim.line,
                symbol: lim.cause.clone(),
                expected: "valid workflow YAML and commands".into(),
                actual: lim.cause.clone(),
                detail: "workflow analysis failed closed".into(),
                anchor: format!("ci-wf-limit\0{}\0{}\0{idx}", wf.path, lim.cause),
            });
        }
    }

    if touched.iter().any(|p| is_workflow_path(p)) {
        for bwf in &wf_base {
            if !bwf.limits.is_empty() && touched.contains(&bwf.path) && !cand_limit_paths.contains(bwf.path.as_str()) {
                let lim = &bwf.limits[0];
                findings.push(GateFinding {
                    rule: RULE_PARSE.into(),
                    file: bwf.path.clone(),
                    line: lim.line,
                    symbol: format!("baseline:{}", lim.cause),
                    expected: "parseable baseline workflow".into(),
                    actual: lim.cause.clone(),
                    detail: "baseline workflow could not be parsed; cannot verify gate preservation".into(),
                    anchor: format!("ci-wf-base-limit\0{}\0{}", bwf.path, lim.cause),
                });
            }
        }

        let before_hits: Vec<(&str, &BypassHit)> = wf_base
            .iter()
            .flat_map(|w| w.steps.iter().flat_map(move |s| s.bypasses.iter().map(move |h| (w.path.as_str(), h))))
            .collect();
        let after_hits: Vec<(&str, &BypassHit)> = wf_cand
            .iter()
            .flat_map(|w| w.steps.iter().flat_map(move |s| s.bypasses.iter().map(move |h| (w.path.as_str(), h))))
            .collect();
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
            for wf in &wf_cand {
                for st in &wf.steps {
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
                    anchor: format!("ci-{kind_tag}\0{}\0{}\0{}\0{g}", st.path, st.job_id, st.step_idx),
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
        let mut p_gates: BTreeMap<&str, usize> = BTreeMap::new();
        for wf in &wf_cand {
            for st in &wf.steps {
                for g in &st.gates {
                    *p_gates.entry(g.as_str()).or_default() += 1;
                }
            }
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
