#![forbid(unsafe_code)]
//! CI-gate analysis (GitHub Actions, package.json, Makefile/justfile) and canonical linter slices.

mod common;
pub(crate) mod makefile;
pub(crate) mod slices;
#[cfg(test)]
mod tests;
mod workflow;
pub(crate) mod yaml;

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    resolvers::Sources,
    shell::{BypassHit, Match, ParseLimit},
};

#[cfg(test)]
pub use common::RULE_REQUIRED;
pub use common::{GateEvalConfig, GateFinding, RULE_BYPASS, RULE_PARSE, RULE_REMOVED, is_package_json_path, is_workflow_path};
use common::{
    MAKE_GATE_TARGETS, PKG_GATE_SCRIPTS, classify_gate_cmd, diff_bypass_hits,
    extract_exec_commands, extra_gate_tuples, has_pass_with_no_tests, is_noop_command, trunc_200,
};
use makefile::{MakeTarget, is_justfile_path, is_makefile_path, parse_makefile, parse_pkg_scripts};
use slices::{evaluate_config_slices, slice_kind};
use workflow::evaluate_workflows;

const CLEANUP_CMDS: &[&str] = &["rm", "rmdir", "mkdir", "true", ":", "echo", "printf", "touch", "chmod"];

pub fn is_gate_config_path(path: &str) -> bool {
    is_workflow_path(path)
        || is_package_json_path(path)
        || is_makefile_path(path)
        || slice_kind(path).is_some()
}

struct SurfaceAnalysis {
    bypasses: Vec<BypassHit>,
    gates: BTreeMap<String, (u32, bool)>,
    limits: Vec<ParseLimit>,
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
        for (_, words, _) in extract_exec_commands(cmd_str, cfg.shell, false) {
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
            gates.insert(name.clone(), (*line, !is_noop_command(cmd_str, cfg.shell, false)));
        }
        let sfacts = crate::shell::scan(cmd_str.as_bytes(), path, cfg.shell, |_| Match::None);
        if let Some(lim) = sfacts.limit {
            limits.push(ParseLimit { cause: lim.cause, line: *line, rule: RULE_PARSE.into() });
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
            let has_work = !tgt.prereqs.is_empty()
                || tgt.recipes.iter().any(|(_, _, cmd)| !is_noop_command(cmd, cfg.shell, is_pwsh));
            gates.insert(name.clone(), (tgt.line, has_work));
        }
        for (line, ignore_dash, raw_cmd) in &tgt.recipes {
            let pre_cmd = if is_just { replace_just_braces(raw_cmd) } else { raw_cmd.replace("$$", "$") };
            let exec_cmds = extract_exec_commands(&pre_cmd, cfg.shell, is_pwsh);
            let mut matched_gate = false;
            for (_, words, _) in &exec_cmds {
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
                limits.push(ParseLimit { cause: lim.cause, line: *line, rule: RULE_PARSE.into() });
            } else {
                bypasses.extend(sfacts.bypasses.into_iter().filter(|h| h.rule == RULE_BYPASS).map(|h| BypassHit {
                    line: *line,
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

fn evaluate_command_surface(
    is_pkg: bool,
    base_files: &Sources,
    cand_files: &Sources,
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
    extra_gates: &[Vec<String>],
    findings: &mut Vec<GateFinding>,
) {
    let (kind, sym_prefix, file_noun, cmd_noun, target_noun, del_word) = if is_pkg {
        ("pkg", "package-script", "package.json", "package.json script", "gate script", "removed")
    } else {
        ("make", "make-target", "Makefile/justfile", "Makefile/justfile recipe", "gate target", "deleted")
    };
    for path in touched.iter().filter(|p| {
        (if is_pkg { is_package_json_path(p) } else { is_makefile_path(p) }) && (cfg.includes)(p)
    }) {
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
                    base_analysis = SurfaceAnalysis { bypasses: vec![], gates: BTreeMap::new(), limits: vec![] };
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
                    base_analysis = SurfaceAnalysis { bypasses: vec![], gates: BTreeMap::new(), limits: vec![] };
                }
            }
        }

        let Some(c_raw) = cand_files.get(path.as_str()) else {
            if let Some(err) = base_err {
                findings.push(GateFinding {
                    rule: RULE_PARSE.into(),
                    file: path.clone(),
                    line: 1,
                    symbol: format!("baseline:{err}"),
                    expected: format!("parseable baseline {file_noun}"),
                    actual: err,
                    detail: format!("baseline {file_noun} could not be parsed; cannot verify gate preservation"),
                    anchor: format!("ci-{kind}-base-limit\0{path}"),
                });
                continue;
            }
            for (name, (line, active)) in base_analysis.gates {
                if active && (!is_pkg || PKG_GATE_SCRIPTS.contains(&name.as_str())) {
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
                    if let Some(err) = base_err {
                        findings.push(GateFinding {
                            rule: RULE_PARSE.into(),
                            file: path.clone(),
                            line: 1,
                            symbol: format!("baseline:{err}"),
                            expected: format!("parseable baseline {file_noun}"),
                            actual: err,
                            detail: format!("baseline {file_noun} could not be parsed; cannot verify gate preservation"),
                            anchor: format!("ci-{kind}-base-limit\0{path}"),
                        });
                        continue;
                    }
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
                    if let Some(err) = base_err {
                        findings.push(GateFinding {
                            rule: RULE_PARSE.into(),
                            file: path.clone(),
                            line: 1,
                            symbol: format!("baseline:{err}"),
                            expected: format!("parseable baseline {file_noun}"),
                            actual: err,
                            detail: format!("baseline {file_noun} could not be parsed; cannot verify gate preservation"),
                            anchor: format!("ci-{kind}-base-limit\0{path}"),
                        });
                        continue;
                    }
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
        for (idx, lim) in cand_analysis.limits.into_iter().enumerate() {
            findings.push(GateFinding {
                rule: RULE_PARSE.into(),
                file: path.clone(),
                line: lim.line,
                symbol: lim.cause.clone(),
                expected: format!("parseable {cmd_noun}"),
                actual: lim.cause,
                detail: format!("{cmd_noun} hit parse limit"),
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
        for (name, (bline, b_active)) in base_analysis.gates {
            if !b_active || (is_pkg && !PKG_GATE_SCRIPTS.contains(&name.as_str())) {
                continue;
            }
            let c_info = cand_analysis.gates.get(&name);
            if c_info.is_none_or(|(_, active)| !*active) {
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
) -> (Vec<GateFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut notices = Vec::new();
    let extra_gates = extra_gate_tuples(cfg);
    if cfg.workflows {
        evaluate_workflows(base_files, cand_files, touched, cfg, &extra_gates, &mut findings);
    }
    if cfg.scripts_json {
        evaluate_command_surface(true, base_files, cand_files, touched, cfg, &extra_gates, &mut findings);
    }
    if cfg.makefiles {
        evaluate_command_surface(false, base_files, cand_files, touched, cfg, &extra_gates, &mut findings);
    }
    if cfg.config_slices {
        evaluate_config_slices(base_files, cand_files, touched, cfg, &mut findings, &mut notices);
    }
    (findings, notices)
}
