//! SARIF 2.1.0 as version 0.18.0 wrote it, but with a row for every finding and a text for every rule. Code scanning
//! knows a finding again by its fingerprint.
use super::{
    json::document,
    rules::{self, Level},
};
use crate::{
    authority::{Finding, Outcome},
    check::report::Report,
    graph::sha256,
    stop::safe_display_text,
    supervisor::contract::anchor_without_ord,
    types::{FenceError, FenceResult},
};
use serde::Serialize;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

const ERROR: &str = "error";
const WARNING: &str = "warning";

#[derive(Serialize)]
struct Log<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [Run<'a>; 1],
}

#[derive(Serialize)]
struct Run<'a> {
    tool: Tool<'a>,
    invocations: [Invocation; 1],
    results: Vec<Row<'a>>,
}

#[derive(Serialize)]
struct Tool<'a> {
    driver: Driver<'a>,
}

#[derive(Serialize)]
struct Driver<'a> {
    name: &'static str,
    version: &'static str,
    rules: Vec<Rule<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Rule<'a> {
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    short_description: Option<Text>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_configuration: Option<Configuration>,
}

#[derive(Serialize)]
struct Configuration {
    level: &'static str,
}

#[derive(Serialize)]
struct Text {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Invocation {
    execution_successful: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_execution_notifications: Vec<Notification>,
}

#[derive(Serialize)]
struct Notification {
    level: &'static str,
    message: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Row<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: Text,
    locations: [Location; 1],
    partial_fingerprints: Fingerprints,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    physical_location: Place,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Place {
    artifact_location: Artifact,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<Region>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Artifact {
    uri: String,
    uri_base_id: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Region {
    start_line: u32,
}

#[derive(Serialize)]
struct Fingerprints {
    #[serde(rename = "goodfence/v1")]
    first: String,
}

/// Everything that the text of `check` says beside the findings stands in the report as a note.
pub(super) fn report(report: &Report, outcome: &Outcome) -> FenceResult<String> {
    let approved = report.approved.iter().filter(|line| !outcome.waived.contains(line));
    let said = outcome.notices.iter().chain(&outcome.advisory).chain(&outcome.waived).chain(approved);
    let notes = said.map(|line| notification("note", line)).collect();
    let rules: BTreeSet<&str> = outcome.findings.iter().map(|f| f.rule.as_str()).collect();
    log(true, notes, rules.into_iter().map(rule).collect(), rows(&|file| is_empty(report, file), &outcome.findings))
}

pub(super) fn refusal(refusal: &FenceError) -> FenceResult<String> {
    log(false, vec![notification(ERROR, &refusal.message)], vec![], vec![])
}

fn log(execution_successful: bool, tool_execution_notifications: Vec<Notification>, rules: Vec<Rule<'_>>, results: Vec<Row<'_>>) -> FenceResult<String> {
    document(&Log {
        schema: "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        version: "2.1.0",
        runs: [Run {
            tool: Tool { driver: Driver { name: "goodfence", version: env!("CARGO_PKG_VERSION"), rules } },
            invocations: [Invocation { execution_successful, tool_execution_notifications }],
            results,
        }],
    })
}

fn notification(level: &'static str, line: &str) -> Notification {
    Notification { level, message: Text { text: safe_display_text(line) } }
}

fn rule(id: &str) -> Rule<'_> {
    let known = rules::find(id);
    let level = |rule: &rules::Rule| match rule.level {
        Level::Error => ERROR,
        Level::Warning => WARNING,
    };
    Rule {
        id,
        short_description: known.map(|rule| Text { text: rule.text.into() }),
        default_configuration: known.map(|rule| Configuration { level: level(rule) }),
    }
}

/// One row for each finding. What makes one itself is its rule and its anchor, without the running number that some rules
/// put behind it: that one counts over a whole file and changes when code is moved. Only equal ones are numbered, here.
fn rows<'a>(is_empty: &dyn Fn(&str) -> bool, findings: &'a [Finding]) -> Vec<Row<'a>> {
    let mut equal: BTreeMap<(&str, String), usize> = BTreeMap::new();
    let mut rows: Vec<_> = findings.iter().map(|f| {
        let whole = anchor(f);
        let base = if f.anchor.is_empty() { &*whole } else { anchor_without_ord(&whole) };
        let count = equal.entry((&f.rule, base.to_owned())).or_default();
        let mark = if *count == 0 && base == whole { base.to_owned() } else { format!("{base}\0{count}") };
        *count += 1;
        row(is_empty(&f.file), f, &mark)
    }).collect();
    rows.sort_by(|a, b| key(a).cmp(&key(b)));
    rows
}

fn key<'a>(row: &'a Row<'_>) -> (bool, &'a str, &'a str, Option<u32>, &'a str) {
    let [Location { physical_location: place }] = &row.locations;
    let line = place.region.as_ref().map(|region| region.start_line);
    (row.level != ERROR, row.rule_id, &place.artifact_location.uri, line, &row.partial_fingerprints.first)
}

fn anchor(f: &Finding) -> Cow<'_, str> {
    if f.anchor.is_empty() { format!("{}\0{}\0{}", f.file, f.symbol, f.expected).into() } else { (&*f.anchor).into() }
}

fn row<'a>(is_empty: bool, f: &'a Finding, mark: &str) -> Row<'a> {
    let rule = &f.rule;
    // An empty file has no first line to point to.
    let region = (f.line > 1 || !is_empty).then_some(Region { start_line: f.line.max(1) });
    Row {
        rule_id: rule,
        level: if f.hard() { ERROR } else { WARNING },
        message: Text { text: message(f) },
        locations: [Location {
            physical_location: Place {
                artifact_location: Artifact { uri: percent(relative(&f.file), b"/"), uri_base_id: "%SRCROOT%" },
                region,
            },
        }],
        partial_fingerprints: Fingerprints { first: sha256(format!("goodfence-fp/1\0{rule}\0{mark}").as_bytes()) },
    }
}

/// Whether the checked file has nothing in it. After a check of a commit, the work tree has no say.
fn is_empty(report: &Report, file: &str) -> bool {
    match &report.empty {
        Some(empty) => empty.contains(file),
        None => report.root.join(file).metadata().is_ok_and(|found| found.is_file() && found.len() == 0),
    }
}

fn message(f: &Finding) -> String {
    let [symbol, expected, actual, detail] = [&f.symbol, &f.expected, &f.actual, &f.detail].map(|text| safe_display_text(text));
    let measured = format!("{symbol}: expected {expected}, actual {actual}");
    if detail.is_empty() || detail == actual { measured } else { format!("{measured} ({detail})") }
}

fn relative(mut path: &str) -> &str {
    while let Some(rest) = path.strip_prefix("./") {
        path = rest;
    }
    match path.trim_start_matches('/') {
        "" => ".",
        path => path,
    }
}

/// Every byte that could mean something in an address becomes `%XX`, except those of `plain`. In a name that is not
/// UTF-8, `\xNN` stands for a byte.
pub(crate) fn percent(text: &str, plain: &[u8]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, behind)) = rest.split_first() {
        rest = behind;
        let is_code = |code: &&[u8]| byte == b'\\' && code[0] == b'x' && code[1..].iter().all(u8::is_ascii_hexdigit);
        if let Some(code) = behind.get(..3).filter(is_code) {
            out.push('%');
            out.extend(code[1..].iter().map(|digit| char::from(digit.to_ascii_uppercase())));
            rest = &behind[3..];
        } else if byte.is_ascii_alphanumeric() || b"_.-~".contains(&byte) || plain.contains(&byte) {
            out.push(byte.into());
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(file: &str, line: u32, actual: &str, anchor: &str) -> Finding {
        let mut found = Outcome::blocked("goodfence-policy-mixed", file, actual).findings.remove(0);
        (found.line, found.actual, found.anchor) = (line, actual.into(), anchor.into());
        found
    }

    #[test]
    fn every_finding_is_a_row_and_only_equal_ones_are_numbered() {
        let print = |mark: &str| sha256(format!("goodfence-fp/1\0goodfence-policy-mixed\0{mark}").as_bytes());
        let mut mild = finding("b.py", 1, "two", "same");
        mild.severity = "WARN".into();
        let found = [finding("a.py", 3, "one", "same"), mild, finding("a.py", 7, "one", "f\x005"), finding("a.py", 9, "one", "f\x002")];
        let rows = rows(&|_| false, &found);
        let shown: Vec<_> = rows.iter().map(|r| (key(r).0, key(r).2, key(r).3.unwrap(), key(r).4.to_owned())).collect();
        let row = |mild, file, line, mark| (mild, file, line, print(mark));
        assert_eq!(shown, [row(false, "a.py", 3, "same"), row(false, "a.py", 7, "f\x000"), row(false, "a.py", 9, "f\x001"), row(true, "b.py", 1, "same\x001")]);
    }

    #[test]
    fn a_missing_anchor_is_replaced_and_a_name_is_encoded_from_its_bytes() {
        let mut found = finding("./samples/caf\u{e9} #?.ts", 0, "x", "");
        (found.symbol, found.expected) = ("s".into(), "e".into());
        let row = &rows(&|_| false, std::slice::from_ref(&found))[0];
        assert_eq!((key(row).2, key(row).3), ("samples/caf%C3%A9%20%23%3F.ts", Some(1)));
        let print = sha256("goodfence-fp/1\0goodfence-policy-mixed\0./samples/caf\u{e9} #?.ts\0s\0e".as_bytes());
        assert_eq!(row.partial_fingerprints.first, print);
        assert_eq!(percent("a\\xffb\\x.py", b"/"), "a%FFb%5Cx.py");
        // A mistake in the policy has the same text in both fields.
        assert_eq!(message(&Outcome::blocked("goodfence-baseline-invalid", "p", "line 4").findings[0]), "p: expected valid policy, actual line 4");
        assert_eq!([relative("//"), relative("././a")], [".", "a"]);
    }
}
