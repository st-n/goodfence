//! What `goodfence lease-check` prints: the same JSON and the same table as version 0.18.0.
use super::LeaseCheckOutput;
use crate::{authority::Finding, graph::ascii, stop::safe_display_text};
use serde::Serialize;

#[derive(Serialize)]
struct Answer<'a> {
    ok: bool,
    mode: &'static str,
    base: Option<&'a str>,
    touched_files: Option<usize>,
    hard_fail: usize,
    warn: usize,
    findings: Vec<Finding>,
}

impl<'a> Answer<'a> {
    fn of(out: &'a LeaseCheckOutput) -> Self {
        let base = Some(out.base.as_str()).filter(|base| !base.is_empty());
        let findings: Vec<_> = out.problems.iter().cloned().map(Finding::of).collect();
        Self { ok: out.ok, mode: "lease", base, touched_files: base.map(|_| out.touched.len()), hard_fail: findings.len(), warn: 0, findings }
    }
}

pub(super) fn json(out: &LeaseCheckOutput) -> serde_json::Result<String> {
    Ok(ascii(&serde_json::to_string_pretty(&Answer::of(out))?) + "\n")
}

pub(super) fn text(out: &LeaseCheckOutput) -> String {
    let answer = Answer::of(out);
    let status = if answer.ok { "OK" } else { "FAIL" };
    let touched = answer.touched_files.map_or_else(|| "none".into(), |count| count.to_string());
    let mut lines = vec![format!(
        "goodfence lease-check: {status} (base={}, touched_files={touched}, hard_fail={}, warn=0)",
        answer.base.unwrap_or("none"), answer.hard_fail,
    )];
    if !answer.ok {
        lines.push(format!("  {:<10} {:<34} {:<34} {:<14} EXPECTED -> ACTUAL", "SEVERITY", "RULE", "LOCATION", "SYMBOL"));
    }
    for f in &answer.findings {
        let place = safe_display_text(&f.file) + ":1";
        let why = [&f.expected, &f.actual, &f.detail].map(|words| safe_display_text(words));
        lines.push(format!("  {:<10} {:<34} {place:<34} {:<14} {} -> {} [{}]", f.severity, f.rule, f.symbol, why[0], why[1], why[2]));
    }
    lines.join("\n") + "\n"
}
