//! Match the Python oracle's sorted keys, ASCII escaping and tuple ordering.
use crate::facts_types::FileRole;
use crate::graph::{Package, ascii};
use crate::{
    authority::{Finding, Outcome},
    facts_types::FileFacts,
    graph::invalid,
    resolvers::{self, LayerError, language, tells_errors},
    types::FenceResult,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn emit(out: &mut String, value: Value) {
    out.push_str(&ascii(&value.to_string()));
    out.push('\n');
}

pub(crate) fn encode_snapshot(
    files: &[FileFacts],
    scripts: &[crate::authority::script::ScriptFile],
    r: &resolvers::Resolution,
    mode: &str,
    check: Option<&Outcome>,
) -> FenceResult<String> {
    // A check gives such a fault as a finding. Here nobody would see that something is missing.
    if let Some(error) = r.layer_errors.iter().find(|error| error.rule.is_empty()) {
        let detail = if error.detail.is_empty() { String::new() } else { format!(" ({})", error.detail) };
        return Err(invalid(format!("'{}': {}{detail}", error.path, error.cause)));
    }
    let mut header = json!({
        "record":"header", "schema":"facts/1", "detector_version":"goodfence/2",
        "python_version":"3.14.4", "repo_mode":mode, "file_count":files.len() + scripts.len(),
    });
    if let Some(out) = check {
        header["exit_code"] = json!(i32::from(!out.ok));
        header["findings"] = Value::Array(out.findings.iter().map(|f| f.fact()).collect());
        // The other notices are for the owner of a policy change. This one says that `findings` means nothing.
        let notices: Vec<_> = out.notices.iter().filter(|n| crate::authority::NOT_COMPARED.contains(&n.as_str())).collect();
        if !notices.is_empty() {
            header["notices"] = json!(notices);
        }
    }
    let mut raw = String::new();
    emit(&mut raw, header);
    let mut imports = BTreeMap::<String, BTreeSet<_>>::new();
    let mut collect = |kind: &str, pkg: Option<&str>, g: &Package| {
        for ((a, b), (path, line)) in &g.edges {
            imports.entry(path.clone()).or_default().insert((
                kind.to_string(),
                pkg.unwrap_or(a).to_string(),
                a.clone(),
                b.clone(),
                *line,
            ));
        }
    };
    for (pkg, g) in &r.packages {
        collect("graph", Some(pkg), g);
    }
    for g in r.cross.values() {
        collect("cross_shard", None, g);
    }
    let mut layers = BTreeMap::<_, Vec<_>>::new();
    for (k, sites) in &r.layers {
        layers
            .entry(&k.source)
            .or_default()
            .push(json!({"rule":k.rule,"kind":k.kind,"target":k.target,"sites":sites}));
    }
    let mut layer_errors = BTreeMap::<&str, Vec<_>>::new();
    for error in &r.layer_errors {
        layer_errors.entry(&error.path).or_default().push(error);
    }
    let mut ordered: Vec<_> = files
        .iter()
        .map(|f| {
            (
                &f.raw_path,
                f.role,
                language(f.dialect),
                &f.content_sha256,
                f.line_count,
                f.token_count,
                &f.bodies,
                Some(f),
                None,
            )
        })
        .collect();
    ordered.extend(scripts.iter().map(|s| {
        (
            &s.path,
            s.role,
            s.lang,
            &s.digest,
            s.facts.line_count,
            s.facts.token_count,
            &s.bodies,
            None,
            Some(&s.facts),
        )
    }));
    ordered.sort_by_key(|f| f.0);
    if ordered.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(invalid("duplicate fact path"));
    }
    for (p, role, lang, digest, lines, tokens, bodies, source, script) in ordered {
        let role = match role {
            FileRole::Production => "production",
            FileRole::Test => "test",
            FileRole::Manifest => "manifest",
            _ => return Err(invalid("non-source fact")),
        };
        let pkg = r.suppression_packages.get(p).map_or("", String::as_str);
        let mut bodies: Vec<_> = bodies.iter().collect();
        bodies.sort_by_key(|b| (&b.symbol, b.start_line, b.end_line, &b.body_digest));
        let functions = bodies
            .iter()
            .map(|b| {
                json!({
                    "symbol":b.symbol, "start_line":b.start_line, "end_line":b.end_line.max(b.start_line),
                    "statement_count":b.statement_count, "body_tokens":b.body_tokens,
                    "clone_weight":b.clone_weight, "body_digest":b.body_digest,
                })
            })
            .collect::<Vec<_>>();
        let mut skips = vec![];
        let mut suppressions = vec![];
        for d in source.into_iter().flat_map(|f| &f.directives) {
            match d.kind.as_str() {
                "skip" if matches!(d.rule.as_str(), "goodfence-test-skip-exempt" | "goodfence-base-active") => {}
                "skip" => {
                    let (rule, symbol, actual) = crate::graph::skip(p, d);
                    skips.push((rule, d.line, symbol.to_owned(), actual));
                }
                "suppression" => suppressions.push((d.line, &d.rule, &d.detail)),
                crate::cfamily::shader::UNREADABLE => {}
                _ => return Err(invalid("unknown directive kind")),
            }
        }
        if let Some(facts) = script {
            for hit in &facts.bypasses {
                skips.push((
                    hit.rule.as_str(),
                    hit.line,
                    format!("{}:{}", hit.kind, hit.gate),
                    hit.statement.as_str(),
                ));
            }
            for hit in &facts.suppressions {
                suppressions.push((hit.line, &hit.kind, &hit.lint));
            }
        }
        skips.sort();
        suppressions.sort();
        let skips = skips
            .iter()
            .map(|(rule, line, symbol, actual)| {
                json!({
                    "rule":rule, "line":line, "symbol":symbol, "actual":actual,
                })
            })
            .collect::<Vec<_>>();
        let suppressions = suppressions
            .iter()
            .map(|(line, kind, lint)| json!({"line":line,"kind":kind,"lint":lint,"package":pkg}))
            .collect::<Vec<_>>();
        let mut errors: Vec<_> = source
            .into_iter()
            .filter(|f| !tells_errors(f.dialect))
            .flat_map(|f| &f.errors)
            .filter(|e| !resolvers::hides_imports(&e.cause))
            .map(|e| {
                (
                    e.cause.as_str(),
                    e.line,
                    e.rule.as_str(),
                    if e.cause == "parse-skipped" {
                        pkg
                    } else {
                        e.detail.as_str()
                    },
                )
            })
            .collect();
        let found = layer_errors.remove(p.as_str()).unwrap_or_default();
        errors.extend(found.iter().map(|e| (e.cause.as_str(), e.line.unwrap_or(0), e.rule.as_str(), e.detail.as_str())));
        if let Some(limit) = script.and_then(|f| f.limit.as_ref()) {
            errors.push(("parse-limit", limit.line, limit.rule.as_str(), limit.cause.as_str()));
        }
        errors.sort();
        let errors = errors
            .iter()
            .map(|(cause, line, rule, detail)| {
                json!({
                    "cause":cause, "line":(*line>0).then_some(line), "rule":rule, "detail":detail,
                })
            })
            .collect::<Vec<_>>();
        emit(
            &mut raw,
            json!({
                "record":"file", "path":p, "role":role, "language":lang,
                "content_sha256":digest, "line_count":lines, "token_count":tokens,
                "imports":imports.remove(p).unwrap_or_default(), "edges":layers.remove(p).unwrap_or_default(),
                "skips":skips, "suppressions":suppressions, "functions":functions, "errors":errors,
            }),
        );
    }
    // There is no record for a file that the policy leaves out, and silence would say that all is well.
    // An unsafe path is no file, and the record of its includer has it as unresolved.
    let is_listed = |error: &&&LayerError| error.cause == "unsafe-path" && matches!(error.lang.as_str(), "hlsl" | "gdshader");
    // The settings of TypeScript have no record either. A check names them in `findings`.
    let is_found = |error: &&&LayerError| {
        let is_same = |found: &Finding| found.file == error.path && found.rule == "goodfence-layer-input-integrity";
        error.lang == "jsts" && check.is_some_and(|out| out.findings.iter().any(is_same))
    };
    if let Some(error) = layer_errors.into_values().flatten().find(|error| !is_listed(&error) && !is_found(&error)) {
        return Err(invalid(format!("{}: {}", error.path, error.cause)));
    }
    Ok(raw)
}
