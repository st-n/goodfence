//! Whether two streams of `goodfence facts --jsonl` say the same. Any difference counts, also one that another evens out.
use crate::{
    graph::{ascii, invalid},
    supervisor::parse_strict_json,
    types::FenceResult,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const SCHEMA: &str = "facts/1";
const HEADER: [&str; 6] = ["record", "schema", "python_version", "detector_version", "repo_mode", "file_count"];
/// What only a run with a check or a lease adds.
const EXTRA: [&str; 5] = ["touched_set", "findings", "exit_code", "review_dry_run", "notices"];
const FILE: [&str; 13] = [
    "content_sha256", "edges", "errors", "functions", "imports", "language", "line_count", "path", "record", "role", "skips",
    "suppressions", "token_count",
];

type Row = Map<String, Value>;

/// The places that differ, in the order in which they were found.
#[derive(Debug, PartialEq, Eq)]
pub struct Difference {
    places: Vec<String>,
    files: [usize; 2],
    /// The streams are of two formats, so their content says nothing about each other.
    pub other_schema: bool,
}

impl Difference {
    pub fn summary(&self) -> String {
        let first = self.places.first().map_or("unknown", String::as_str);
        format!("facts/1 MISMATCH ({} diffs; lhs={}, rhs={}; first={first})", self.places.len(), self.files[0], self.files[1])
    }
}

struct Stream {
    header: Row,
    files: BTreeMap<String, Row>,
}

fn row(line: &str, refusal: impl FnOnce() -> String) -> FenceResult<Row> {
    match parse_strict_json(line.as_bytes()) {
        Ok(Value::Object(row)) => Ok(row),
        _ => Err(invalid(refusal())),
    }
}

fn read(text: &str, side: &str, places: &mut Vec<String>) -> FenceResult<Stream> {
    let mut lines = text.lines();
    let refusal = || format!("{side} facts stream invalid header record");
    let header = row(lines.next().unwrap_or_default(), refusal)?;
    let known = |key: &String| HEADER.contains(&key.as_str()) || EXTRA.contains(&key.as_str());
    if header.get("record") != Some(&"header".into()) || !HEADER.iter().all(|key| header.contains_key(*key)) || !header.keys().all(known) {
        return Err(invalid(refusal()));
    }
    let mut files = BTreeMap::new();
    let mut before = String::new();
    for (at, line) in lines.enumerate() {
        let refusal = || format!("{side} facts stream invalid file record at line {}", at + 2);
        let file = row(line, refusal)?;
        let path = file.get("path").and_then(Value::as_str).map(str::to_owned);
        let complete = file.len() == FILE.len() && FILE.iter().all(|key| file.contains_key(*key)) && file["record"] == "file";
        let Some(path) = path.filter(|_| complete) else { return Err(invalid(refusal())) };
        if files.contains_key(&path) {
            places.push(format!("paths:{path}:duplicate_path_{side}"));
        } else if path < before {
            places.push(format!("paths:{path}:unsorted_path_{side}"));
        }
        before.clone_from(&path);
        files.insert(path, file);
    }
    if header["file_count"].as_u64() != Some(files.len() as u64) {
        places.push(format!("header:file_count_consistency_{side}"));
    }
    Ok(Stream { header, files })
}

/// `None` if both streams are the same. The version of Python in the header can be left out.
pub fn compare(left: &str, right: &str, ignore_version: bool) -> FenceResult<Option<Difference>> {
    let mut places = Vec::new();
    let (a, b) = (read(left, "lhs", &mut places)?, read(right, "rhs", &mut places)?);
    let other_schema = [&a, &b].iter().any(|side| side.header["schema"] != SCHEMA);
    if other_schema {
        places.push("header:schema".into());
    }
    for (scope, keys) in [("header", &HEADER[..]), ("bundle", &EXTRA[..])] {
        let read = keys.iter().filter(|key| **key != "schema" && !(ignore_version && **key == "python_version"));
        places.extend(read.filter(|key| a.header.get(**key) != b.header.get(**key)).map(|key| format!("{scope}:{key}")));
    }
    let mut paths: Vec<_> = a.files.keys().chain(b.files.keys()).collect();
    paths.sort_unstable();
    paths.dedup();
    for path in paths {
        match (a.files.get(path), b.files.get(path)) {
            (Some(old), Some(new)) => {
                places.extend(FILE.iter().filter(|key| old[**key] != new[**key]).map(|key| format!("file:{path}:{key}")));
            }
            (Some(_), None) => places.push(format!("paths:{path}:missing_in_rhs")),
            _ => places.push(format!("paths:{path}:extra_in_rhs")),
        }
    }
    if places.is_empty() && body(left, &a.header, ignore_version) != body(right, &b.header, ignore_version) {
        places.push("stream:encoding".into());
    }
    let files = [a.files.len(), b.files.len()];
    Ok((!places.is_empty()).then_some(Difference { places, files, other_schema }))
}

/// The bytes that must be equal too: all of them, or all behind the header.
fn body<'a>(text: &'a str, header: &Row, ignore_version: bool) -> &'a str {
    let canonical = ascii(&Value::Object(header.clone()).to_string());
    text.strip_prefix(canonical.as_str()).filter(|_| ignore_version).unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(version: &str, files: &[(&str, u32)]) -> String {
        let header = format!(
            r#"{{"detector_version":"goodfence/2","file_count":{},"python_version":"{version}","record":"header","repo_mode":"team","schema":"facts/1"}}"#,
            files.len()
        );
        let row = |(path, lines): &(&str, u32)| {
            format!(
                "\n{}",
                r#"{"content_sha256":"0","edges":[],"errors":[],"functions":[],"imports":[],"language":"python","line_count":LINES,"path":"PATH","record":"file","role":"production","skips":[],"suppressions":[],"token_count":1}"#
                    .replace("LINES", &lines.to_string())
                    .replace("PATH", path)
            )
        };
        header + &files.iter().map(row).collect::<String>() + "\n"
    }

    fn first(left: &str, right: &str, ignore_version: bool) -> Option<String> {
        compare(left, right, ignore_version).unwrap().map(|found| found.summary())
    }

    #[test]
    fn every_kind_of_difference_is_named() {
        let old = stream("3.14.4", &[("a.py", 1), ("b.py", 2)]);
        assert_eq!(first(&old, &old, false), None);
        for (new, place) in [
            (stream("3.14.4", &[("a.py", 1), ("b.py", 3)]), "1 diffs; lhs=2, rhs=2; first=file:b.py:line_count"),
            (stream("3.11.0", &[("a.py", 1), ("b.py", 2)]), "1 diffs; lhs=2, rhs=2; first=header:python_version"),
            (stream("3.14.4", &[("a.py", 1)]), "2 diffs; lhs=2, rhs=1; first=header:file_count"),
            (stream("3.14.4", &[("b.py", 2), ("a.py", 1)]), "1 diffs; lhs=2, rhs=2; first=paths:a.py:unsorted_path_rhs"),
            (old.replacen(":2,", ":7,", 1), "2 diffs; lhs=2, rhs=2; first=header:file_count_consistency_rhs"),
            (old.replace("\"edges\":[]", "\"edges\": []"), "1 diffs; lhs=2, rhs=2; first=stream:encoding"),
            (old.replace("\"repo_mode\"", "\"exit_code\":0,\"repo_mode\""), "1 diffs; lhs=2, rhs=2; first=bundle:exit_code"),
        ] {
            assert_eq!(first(&old, &new, false), Some(format!("facts/1 MISMATCH ({place})")));
        }
    }

    #[test]
    fn the_version_of_python_can_be_left_out_and_nothing_else() {
        let (old, new) = (stream("3.14.4", &[("a.py", 1)]), stream("3.11.0", &[("a.py", 1)]));
        assert_eq!(first(&old, &new, true), None);
        assert!(first(&old, &new.replace("team", "local"), true).unwrap().ends_with("first=header:repo_mode)"));
        assert!(first(&old, &new.replace("[],\"errors", "[ ],\"errors"), true).unwrap().ends_with("first=stream:encoding)"));
    }

    #[test]
    fn another_format_and_a_damaged_stream_are_told_apart() {
        let old = stream("3.14.4", &[("a.py", 1)]);
        assert!(compare(&old, &old.replace("facts/1", "facts/2"), false).unwrap().unwrap().other_schema);
        for damaged in ["", "[]", "{}", &old.replace("\"record\":\"header\",", ""), &old.replace("\"role\"", "\"rule\""), &old.replace("[],\"errors", "[],\"edges\":[],\"errors")] {
            assert!(compare(&old, damaged, false).is_err(), "{damaged}");
        }
    }
}
