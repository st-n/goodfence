use crate::{
    authority::{Finding, OLDER_SETTINGS, Outcome, words},
    gate_configs::takeover,
    stop::safe_display_text,
};
use std::collections::BTreeSet;

/// So many places of a rule say what is wrong. More of them would push the other rules out of sight.
const SHOWN: usize = 3;

pub(super) fn report(out: &Outcome) -> String {
    let status = if out.ok { "OK" } else { "FAIL" };
    let mut lines = out.notices.clone();
    lines.extend(out.is_older.then(|| OLDER_SETTINGS.to_owned()));
    lines.push(format!(
        "goodfence check: {status} ({} blocking, {} warning{}, {} waived)",
        out.hard_fail,
        out.warn,
        if out.warn == 1 { "" } else { "s" },
        out.waived.len()
    ));
    lines.extend(out.waived.iter().cloned());
    let mut said = BTreeSet::new();
    // The blocking ones come first, and those of one rule stand together.
    for places in out.findings.chunk_by(|a, b| (&a.severity, &a.rule) == (&b.severity, &b.rule)) {
        let shown = if out.is_short && places[0].rule != "goodfence-cycle-reexport" { SHOWN.min(places.len()) } else { places.len() };
        places[..shown].iter().for_each(|f| add(f, &mut said, &mut lines));
        if shown < places.len() {
            let (first, all) = (&places[0], places.len());
            lines.push(format!("    these are {shown} of {all} places with {} {}; `goodfence check --format json` names all", first.severity, first.rule));
        }
    }
    if !out.ok {
        lines.push("Next: repair what HARD FAIL names, then run `goodfence check` again.".into());
    }
    // A name from the repository must not look like a line of its own, or hide one.
    lines.iter().map(|line| safe_display_text(line) + "\n").collect()
}

fn add(f: &Finding, said: &mut BTreeSet<String>, lines: &mut Vec<String>) {
    if f.rule == "goodfence-cycle-reexport" {
        lines.push(format!("{} {} {}. {}", f.severity, f.rule, f.actual, f.detail));
        return;
    }
    let what = if f.rule == "goodfence-baseline-invalid" {
        f.actual.clone()
    } else if f.symbol == takeover::SYMBOL {
        format!("{}: {}; expected {}", f.symbol, f.actual, f.expected)
    } else {
        words::what(&f.file, &f.symbol, &f.expected, &f.actual)
    };
    lines.push(format!("{} {} {}:{} {what}", f.severity, f.rule, f.file, f.line));
    let why = words::why(&f.rule, &f.detail).into_owned();
    if !why.is_empty() && why != f.actual && said.insert(why.clone()) {
        lines.push(format!("    {why}"));
    }
}
