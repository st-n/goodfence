#![forbid(unsafe_code)]
//! CI-gate analysis (GitHub Actions, package.json, Makefile/justfile) and canonical linter slices.

mod common;
mod events;
mod exact;
pub(crate) mod makefile;
pub(crate) mod requests;
pub(crate) mod slices;
mod spelling;
mod starts;
mod step;
pub(crate) mod takeover;
#[cfg(test)]
mod blame_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod weakening_tests;
mod workflow;
pub(crate) mod yaml;

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    resolvers::Sources,
    shell::{BypassHit, Match, ParseLimit},
};

#[cfg(test)]
pub use common::RULE_REQUIRED;
pub(crate) use common::{SAME_WORKFLOW, SETTINGS};
pub use common::{GateEvalConfig, GateFinding, RULE_BYPASS, RULE_PARSE, RULE_REMOVED, is_package_json_path, is_workflow_path};
use common::{
    MAKE_GATE_TARGETS, PKG_GATE_SCRIPTS, classify_gate_cmd, diff_bypass_hits,
    extract_exec_commands, extra_gate_tuples, has_pass_with_no_tests, is_noop_command, trunc_200,
};
use makefile::{DEFINED, MakeTarget, is_justfile_path, is_makefile_path, obeyed_scripts, parse_makefile, parse_pkg_scripts};
use slices::{evaluate_config_slices, slice_kind};
use spelling::{evaluate_spellings, stands_for};
pub use common::GateReport;
pub(crate) use starts::START_LOST;
use workflow::{PART_LOST, SAME_STEP, before_open_quote, evaluate_workflows, names_a_check};

const CLEANUP_CMDS: &[&str] = &["rm", "rmdir", "mkdir", "true", ":", "echo", "printf", "touch", "chmod"];

pub fn is_gate_config_path(path: &str) -> bool {
    is_workflow_path(path)
        || is_package_json_path(path)
        || is_makefile_path(path)
        || slice_kind(path).is_some()
        || stands_for(path).is_some()
}

/// Whether a finding only says that the file on the target could not be read, so that nothing was compared with it.
/// A part of a workflow that ran and is gone is more than that.
pub(crate) fn is_not_compared(rule: &str, symbol: &str, detail: &str) -> bool {
    rule == RULE_PARSE && symbol.starts_with("baseline:") && detail != PART_LOST
}

/// What a gate target does, from the least that can be said for it to the most.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Work {
    Nothing,
    /// A script in a language that is not read here.
    Script,
    Commands,
}

/// Whether a link cannot stand in for this file. The settings of a Python tool are read through a link.
pub(crate) fn must_be_file(path: &str) -> bool {
    let meant = stands_for(path);
    let path = meant.as_deref().unwrap_or(path);
    is_gate_config_path(path) && !takeover::is_tool_file(path)
}

struct SurfaceAnalysis {
    bypasses: Vec<BypassHit>,
    gates: BTreeMap<String, (u32, Work)>,
    /// Each with the name and the text of its command.
    limits: Vec<(ParseLimit, String)>,
}

/// The part of a script that ran, and the least that the script did. Of one that cannot be read to its end nobody knows
/// more than what stands before an open quote.
fn what_ran<'a>(script: &'a str, limit: Option<&ParseLimit>, cfg: &GateEvalConfig<'_>) -> (&'a str, Work) {
    match limit.filter(|_| cfg.branches.is_some()) {
        Some(limit) => before_open_quote(script, limit, cfg).map_or((script, Work::Commands), |above| (above, Work::Nothing)),
        None => (script, Work::Nothing),
    }
}

fn analyze_pkg_scripts(
    path: &str,
    scripts: &BTreeMap<String, (u32, String)>,
    cfg: &GateEvalConfig<'_>,
    extra_gates: &[Vec<String>],
) -> SurfaceAnalysis {
    let mut bypasses = Vec::new();
    let mut gates = BTreeMap::new();
    let mut limits = Vec::new();
    for (name, (line, cmd_str)) in scripts {
        let mut has_gate = false;
        let sfacts = crate::shell::scan(cmd_str.as_bytes(), path, cfg.shell, |_| Match::None);
        let (ran, least) = what_ran(cmd_str, sfacts.limit.as_ref(), cfg);
        for (_, words, _) in extract_exec_commands(ran, cfg.shell, false) {
            let (gid, _) = classify_gate_cmd(&words, extra_gates, false);
            if let Some(g) = gid {
                has_gate = true;
                if has_pass_with_no_tests(&words, Some(&g)) {
                    bypasses.push(BypassHit {
                        line: *line,
                        kind: "pass-with-no-tests".into(),
                        gate: g,
                        enclosing_function: format!("scripts.{name}"),
                        statement: trunc_200(cmd_str),
                        rule: RULE_BYPASS.into(),
                    });
                }
            }
        }
        if PKG_GATE_SCRIPTS.contains(&name.as_str()) || has_gate {
            gates.insert(name.clone(), (*line, if is_noop_command(ran, cfg.shell, false) { least } else { Work::Commands }));
        }
        if let Some(lim) = sfacts.limit {
            limits.push((ParseLimit { cause: lim.cause, line: *line, rule: RULE_PARSE.into() }, format!("{name}\0{cmd_str}")));
        } else {
            bypasses.extend(sfacts.bypasses.into_iter().filter(|h| h.rule == RULE_BYPASS).map(|h| BypassHit {
                line: *line,
                kind: h.kind,
                gate: h.gate,
                enclosing_function: format!("scripts.{name}"),
                statement: h.statement,
                rule: RULE_BYPASS.into(),
            }));
        }
    }
    SurfaceAnalysis { bypasses, gates, limits }
}

fn replace_just_braces(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find("{{") {
        out.push_str(&rest[..pos]);
        if let Some(end) = rest[pos + 2..].find("}}") {
            out.push_str("__GF_EXPR__");
            rest = &rest[pos + 2 + end + 2..];
        } else {
            out.push_str(&rest[pos..]);
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn is_cleanup_only(cmds: &[(u32, Vec<String>, bool)]) -> bool {
    !cmds.is_empty()
        && cmds.iter().all(|(_, words, _)| {
            words.first().is_some_and(|w| {
                let n = w.replace('\\', "/");
                let b = n.rsplit('/').next().unwrap_or(&n).to_ascii_lowercase();
                CLEANUP_CMDS.contains(&b.as_str())
            })
        })
}

fn analyze_makefile(
    path: &str,
    targets: &BTreeMap<String, MakeTarget>,
    cfg: &GateEvalConfig<'_>,
    extra_gates: &[Vec<String>],
) -> SurfaceAnalysis {
    let is_just = is_justfile_path(path);
    let mut bypasses = Vec::new();
    let mut gates = BTreeMap::new();
    let mut limits = Vec::new();
    for (name, tgt) in targets {
        let is_pwsh = tgt.is_pwsh;
        let is_gate_target = MAKE_GATE_TARGETS.contains(&name.as_str());
        if is_gate_target {
            let of_recipe = |(_, _, cmd): &(u32, bool, String)| match cmd {
                script if is_just && script.starts_with("#!") => Work::Script,
                cmd if is_pwsh && is_noop_command(cmd, cfg.shell, true) => Work::Nothing,
                cmd if !is_pwsh => {
                    let limit = crate::shell::scan(cmd.as_bytes(), path, cfg.shell, |_| Match::None).limit;
                    let (ran, least) = what_ran(cmd, limit.as_ref(), cfg);
                    // A variable may bring the other quote.
                    let is_clear = is_just || limit.is_none() || cfg.branches.is_none() || !cmd.contains("$(") && !cmd.contains("${");
                    if is_clear && is_noop_command(ran, cfg.shell, false) { least } else { Work::Commands }
                }
                _ => Work::Commands,
            };
            let least = if tgt.prereqs.is_empty() { Work::Nothing } else { Work::Commands };
            let work = tgt.recipes.iter().map(of_recipe).fold(least, |a, b| if b > a { b } else { a });
            gates.insert(name.clone(), (tgt.line, work));
        }
        for (line, ignore_dash, raw_cmd) in &tgt.recipes {
            let command = format!("{name}\0{raw_cmd}");
            if is_just && raw_cmd.starts_with("#!") {
                if names_a_check(raw_cmd, extra_gates) {
                    let cause = "workflow-dynamic-command".into();
                    limits.push((ParseLimit { cause, line: *line, rule: RULE_PARSE.into() }, command));
                }
                continue;
            }
            let pre_cmd = if is_just { replace_just_braces(raw_cmd) } else { raw_cmd.replace("$$", "$") };
            let exec_cmds = extract_exec_commands(&pre_cmd, cfg.shell, is_pwsh);
            let mut matched_gate = false;
            for (at, words, _) in &exec_cmds {
                let line = &(line + at - 1);
                let (gid, _) = classify_gate_cmd(words, extra_gates, is_pwsh);
                if let Some(g) = gid {
                    matched_gate = true;
                    if *ignore_dash {
                        bypasses.push(BypassHit {
                            line: *line,
                            kind: "make-ignore-error".into(),
                            gate: g.clone(),
                            enclosing_function: name.clone(),
                            statement: trunc_200(&format!("-{raw_cmd}")),
                            rule: RULE_BYPASS.into(),
                        });
                    }
                    if has_pass_with_no_tests(words, Some(&g)) {
                        bypasses.push(BypassHit {
                            line: *line,
                            kind: "pass-with-no-tests".into(),
                            gate: g,
                            enclosing_function: name.clone(),
                            statement: trunc_200(raw_cmd),
                            rule: RULE_BYPASS.into(),
                        });
                    }
                }
            }
            if *ignore_dash && is_gate_target && !matched_gate && !exec_cmds.is_empty() && !is_cleanup_only(&exec_cmds) {
                bypasses.push(BypassHit {
                    line: *line,
                    kind: "make-ignore-error".into(),
                    gate: name.clone(),
                    enclosing_function: name.clone(),
                    statement: trunc_200(&format!("-{raw_cmd}")),
                    rule: RULE_BYPASS.into(),
                });
            }
            let sfacts = if is_pwsh {
                crate::pwsh::scan(pre_cmd.as_bytes(), path, cfg.powershell, |_| Match::None)
            } else {
                crate::shell::scan(pre_cmd.as_bytes(), path, cfg.shell, |_| Match::None)
            };
            if let Some(lim) = sfacts.limit {
                // The text of a `define` is often only a part of a command.
                if !name.starts_with(DEFINED) || names_a_check(raw_cmd, extra_gates) {
                    limits.push((ParseLimit { cause: lim.cause, line: line + lim.line - 1, rule: RULE_PARSE.into() }, command));
                }
            } else {
                bypasses.extend(sfacts.bypasses.into_iter().filter(|h| h.rule == RULE_BYPASS).map(|h| BypassHit {
                    line: line + h.line - 1,
                    kind: h.kind,
                    gate: h.gate,
                    enclosing_function: name.clone(),
                    statement: h.statement,
                    rule: RULE_BYPASS.into(),
                }));
            }
        }
    }
    SurfaceAnalysis { bypasses, gates, limits }
}

/// The new place of a file that moved together with its folder. Its checks go on there, and are compared with the old ones.
/// If a part of the folder goes elsewhere, or no code came along, the checks have left it.
fn moved_to<'a>(old: &str, base_files: &Sources, cand_files: &'a Sources, cfg: &GateEvalConfig<'_>) -> Option<&'a str> {
    cfg.branches.filter(|_| base_files.contains_key(old) && !cand_files.contains_key(old))?;
    let (folder, name) = old.rsplit_once('/')?;
    let is_same = |path: &str| path.rsplit('/').take(2).eq(old.rsplit('/').take(2));
    let mut new = cand_files.keys().filter(|path| is_same(path) && !base_files.contains_key(*path));
    let mut gone = base_files.keys().filter(|path| is_same(path) && !cand_files.contains_key(*path));
    let (Some(new), None, Some(_), None) = (new.next(), new.next(), gone.next(), gone.next()) else { return None };
    let (target, _) = new.rsplit_once('/')?;
    let inside = |path: &'_ str| path.strip_prefix(folder).and_then(|rest| rest.strip_prefix('/')).map(str::to_owned);
    let now: BTreeSet<&str> = cfg.cand_paths.iter().map(String::as_str).collect();
    let parts: Vec<_> = cfg.base_paths.iter().filter_map(|path| inside(path)).filter(|rest| rest != name).collect();
    let all_came = parts.iter().all(|rest| now.contains(format!("{target}/{rest}").as_str()));
    let has_code = parts.iter().any(|rest| crate::resolvers::classify(rest).is_some());
    let is_left = now.iter().any(|path| inside(path).is_some() && !path.starts_with(&format!("{target}/")));
    (!is_left && all_came && has_code).then_some(new.as_str())
}

fn evaluate_command_surface(
    is_pkg: bool,
    base_files: &Sources,
    cand_files: &Sources,
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
    extra_gates: &[Vec<String>],
    report: &mut GateReport,
) {
    let is_own = |path: &str| (if is_pkg { is_package_json_path(path) } else { is_makefile_path(path) }) && (cfg.includes)(path);
    let mut moved = base_files.clone();
    for path in touched.iter().filter(|path| is_own(path)) {
        if let Some(new) = moved_to(path, base_files, cand_files, cfg).filter(|new| is_own(new) && touched.contains(*new)) {
            let text = moved.remove(path);
            moved.extend(text.map(|text| (new.to_owned(), text)));
        }
    }
    let base_files = &moved;
    let GateReport { findings, unchecked, .. } = report;
    let (kind, sym_prefix, file_noun, cmd_noun, target_noun, del_word) = if is_pkg {
        ("pkg", "package-script", "package.json", "package.json script", "gate script", "removed")
    } else {
        ("make", "make-target", "Makefile/justfile", "Makefile/justfile recipe", "gate target", "deleted")
    };
    for path in touched.iter().filter(|path| is_own(path)) {
        let base_err: Option<String>;
        let base_pkg_map: Option<BTreeMap<String, (u32, String)>>;
        let base_analysis: SurfaceAnalysis;
        if is_pkg {
            match base_files.get(path.as_str()).map(|r| parse_pkg_scripts(r)) {
                None => {
                    base_err = None;
                    base_pkg_map = Some(BTreeMap::new());
                    base_analysis = analyze_pkg_scripts(path, &BTreeMap::new(), cfg, extra_gates);
                }
                Some(Ok(b)) => {
                    base_err = None;
                    base_analysis = analyze_pkg_scripts(path, &b, cfg, extra_gates);
                    base_pkg_map = Some(b);
                }
                Some(Err(err)) => {
                    base_err = Some(err);
                    base_pkg_map = None;
                    let scripts = obeyed_scripts(&base_files[path]);
                    base_analysis = analyze_pkg_scripts(path, &scripts, cfg, extra_gates);
                }
            }
        } else {
            base_pkg_map = None;
            match base_files.get(path.as_str()).map(|r| parse_makefile(path, r)) {
                None => {
                    base_err = None;
                    base_analysis = analyze_makefile(path, &BTreeMap::new(), cfg, extra_gates);
                }
                Some(Ok(b)) => {
                    base_err = None;
                    base_analysis = analyze_makefile(path, &b, cfg, extra_gates);
                }
                Some(Err(err)) => {
                    base_err = Some(err);
                    // Single characters are broken, never the structure: none of them ends a line, or a comment with it.
                    let text = String::from_utf8_lossy(&base_files[path]).replace("\r\n", "\n").replace(['\r', '\0'], " ");
                    base_analysis = analyze_makefile(path, &parse_makefile(path, text.as_bytes()).unwrap_or_default(), cfg, extra_gates);
                }
            }
        }

        let not_compared = base_err.map(|err| GateFinding {
            rule: RULE_PARSE.into(),
            file: path.clone(),
            line: 1,
            symbol: format!("baseline:{err}"),
            expected: format!("parseable baseline {file_noun}"),
            actual: err,
            detail: format!("baseline {file_noun} could not be parsed; cannot verify gate preservation"),
            anchor: format!("ci-{kind}-base-limit\0{path}"),
        });
        let Some(c_raw) = cand_files.get(path.as_str()) else {
            findings.extend(not_compared);
            for (name, (line, work)) in base_analysis.gates {
                if work > Work::Nothing && (!is_pkg || PKG_GATE_SCRIPTS.contains(&name.as_str())) {
                    findings.push(GateFinding {
                        rule: RULE_REMOVED.into(),
                        file: path.clone(),
                        line,
                        symbol: format!("{sym_prefix}:{name}"),
                        expected: format!("preserve {target_noun}"),
                        actual: del_word.into(),
                        detail: format!("{file_noun} removed a {target_noun}"),
                        anchor: format!("ci-{kind}-removed\0{path}\0{name}"),
                    });
                }
            }
            continue;
        };

        let cand_analysis = if is_pkg {
            match parse_pkg_scripts(c_raw) {
                Ok(c) => {
                    findings.extend(not_compared);
                    if let Some(ref b) = base_pkg_map
                        && !b.is_empty()
                        && b.len() == c.len()
                        && b.iter().all(|(k, (_, v))| c.get(k).is_some_and(|(_, cv)| cv == v))
                    {
                        continue;
                    }
                    analyze_pkg_scripts(path, &c, cfg, extra_gates)
                }
                Err(err) => {
                    findings.push(GateFinding {
                        rule: RULE_PARSE.into(),
                        file: path.clone(),
                        line: 1,
                        symbol: err.clone(),
                        expected: format!("valid {file_noun}"),
                        actual: err,
                        detail: format!("{file_noun} could not be parsed"),
                        anchor: format!("ci-{kind}-limit\0{path}"),
                    });
                    continue;
                }
            }
        } else {
            match parse_makefile(path, c_raw) {
                Ok(c) => {
                    findings.extend(not_compared);
                    analyze_makefile(path, &c, cfg, extra_gates)
                }
                Err(err) => {
                    findings.push(GateFinding {
                        rule: RULE_PARSE.into(),
                        file: path.clone(),
                        line: 1,
                        symbol: err.clone(),
                        expected: format!("valid {file_noun}"),
                        actual: err,
                        detail: format!("{file_noun} could not be parsed"),
                        anchor: format!("ci-{kind}-limit\0{path}"),
                    });
                    continue;
                }
            }
        };
        let mut known = base_analysis.limits;
        for (idx, (lim, command)) in cand_analysis.limits.into_iter().enumerate() {
            let same = known.iter().position(|(old, text)| old.cause == lim.cause && *text == command);
            let (list, detail) = match same {
                Some(at) => {
                    known.swap_remove(at);
                    (&mut *unchecked, SAME_STEP.to_owned())
                }
                None => (&mut *findings, format!("{cmd_noun} hit parse limit")),
            };
            list.push(GateFinding {
                rule: RULE_PARSE.into(),
                file: path.clone(),
                line: lim.line,
                symbol: lim.cause.clone(),
                expected: format!("parseable {cmd_noun}"),
                actual: lim.cause,
                detail,
                anchor: format!("ci-{kind}-limit\0{path}\0{idx}"),
            });
        }
        let b_refs: Vec<(&str, &BypassHit)> = base_analysis.bypasses.iter().map(|h| (path.as_str(), h)).collect();
        let c_refs: Vec<(&str, &BypassHit)> = cand_analysis.bypasses.iter().map(|h| (path.as_str(), h)).collect();
        for (idx, (_, hit)) in diff_bypass_hits(&b_refs, &c_refs).into_iter().enumerate() {
            let sym = format!("{}:{}", hit.kind, hit.gate);
            findings.push(GateFinding {
                rule: RULE_BYPASS.into(),
                file: path.clone(),
                line: hit.line,
                symbol: sym.clone(),
                expected: "preserve gate failure".into(),
                actual: hit.statement.clone(),
                detail: format!("{cmd_noun} masks a gate failure"),
                anchor: format!("ci-{kind}-bypass\0{path}\0{}\0{sym}\0{idx}", hit.enclosing_function),
            });
        }
        for (name, (bline, b_work)) in base_analysis.gates {
            if b_work == Work::Nothing || (is_pkg && !PKG_GATE_SCRIPTS.contains(&name.as_str())) {
                continue;
            }
            let c_info = cand_analysis.gates.get(&name);
            if c_info.is_none_or(|(_, work)| *work < b_work) {
                findings.push(GateFinding {
                    rule: RULE_REMOVED.into(),
                    file: path.clone(),
                    line: c_info.map_or(bline, |(l, _)| *l),
                    symbol: format!("{sym_prefix}:{name}"),
                    expected: format!("preserve {target_noun}"),
                    actual: format!("{del_word} or emptied"),
                    detail: format!("{file_noun} removed or emptied a {target_noun}"),
                    anchor: format!("ci-{kind}-removed\0{path}\0{name}"),
                });
            }
        }
    }
}

pub fn evaluate_gate_configs(
    base_files: &Sources,
    cand_files: &Sources,
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
) -> GateReport {
    let mut report = evaluate_as_named(base_files, cand_files, touched, cfg);
    let judge = |[base, cand]: [&Sources; 2], touched: &BTreeSet<String>, cfg: &GateEvalConfig<'_>| evaluate_as_named(base, cand, touched, cfg).findings;
    evaluate_spellings([base_files, cand_files], touched, cfg, judge, &mut report.findings);
    report
}

fn evaluate_as_named(base_files: &Sources, cand_files: &Sources, touched: &BTreeSet<String>, cfg: &GateEvalConfig<'_>) -> GateReport {
    let mut report = GateReport::default();
    let extra_gates = extra_gate_tuples(cfg);
    if cfg.workflows {
        evaluate_workflows(base_files, cand_files, touched, cfg, &extra_gates, &mut report);
    }
    if cfg.scripts_json {
        evaluate_command_surface(true, base_files, cand_files, touched, cfg, &extra_gates, &mut report);
    }
    if cfg.makefiles {
        evaluate_command_surface(false, base_files, cand_files, touched, cfg, &extra_gates, &mut report);
    }
    if cfg.config_slices {
        let findings = &mut report.findings;
        // A table that moved to another file of its tool did not change the settings.
        let keeps_settings = |path: &str| takeover::keeps_settings(base_files, cand_files, touched, path);
        evaluate_config_slices(base_files, cand_files, touched, cfg, keeps_settings, findings);
        takeover::evaluate_takeovers(base_files, cand_files, touched, cfg, findings, &mut report.notices);
    }
    report
}
