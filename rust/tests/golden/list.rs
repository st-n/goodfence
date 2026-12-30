//! The list of what is recorded, `tests/golden/list.txt`, and the marks of the answers.
//!
//! The list makes it visible when a case disappears or loses its mark. Only the test writes it.

use crate::case::Mark;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

const HEAD: &str = "\
# What is recorded in each file. Written by `GOLDEN_UPDATE=1 cargo test golden`, never by hand (see README.md).
# `windows` and `macos` count the cases whose files these systems cannot store. `contents` is a digest of the file
# without its marks. `marks` has the mark of every answer in order: 12s3t are 12 `same` and then 3 `todo`.
";
const COLUMNS: [&str; 10] = ["cases", "same", "hole", "todo", "dropped", "decided", "windows", "macos", "contents", "marks"];

/// What one file holds.
#[derive(Clone, Default)]
pub struct Row {
    pub cases: usize,
    pub decided: usize,
    pub windows: usize,
    pub macos: usize,
    pub contents: String,
    pub marks: Vec<Mark>,
}

/// The rows by path below `tests/golden`.
pub type Rows = BTreeMap<String, Row>;

/// A digest of the file without its marks, so that only a change of what is recorded changes it.
pub fn contents(text: &str) -> String {
    let mut digest = Sha256::new();
    for line in text.lines().filter(|line| !line.starts_with("label ")) {
        digest.update(line.as_bytes());
        digest.update(b"\n");
    }
    digest.finalize().iter().take(6).fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("a text");
        out
    })
}

fn letters(marks: &[Mark]) -> String {
    let runs = marks.chunk_by(|a, b| a == b);
    let text: String = runs.map(|run| format!("{}{}", run.len(), run[0].letter())).collect();
    if text.is_empty() { "-".into() } else { text }
}

fn marks(text: &str) -> Option<Vec<Mark>> {
    let mut marks = Vec::new();
    let mut count = String::new();
    for c in text.chars().filter(|c| *c != '-') {
        if c.is_ascii_digit() {
            count.push(c);
        } else {
            let mark = Mark::ALL.into_iter().find(|mark| mark.letter() == c)?;
            marks.extend(std::iter::repeat_n(mark, count.parse().ok()?));
            count.clear();
        }
    }
    count.is_empty().then_some(marks)
}

pub fn text(rows: &Rows) -> String {
    let line = |name: &str, cells: &[String]| {
        let mut out = format!("{name:<34}");
        for (cell, column) in cells.iter().zip(COLUMNS) {
            let _ = match column {
                "contents" | "marks" => write!(out, "  {cell:<12}"),
                _ => write!(out, " {cell:>7}"),
            };
        }
        out.trim_end().to_owned() + "\n"
    };
    let mut out = HEAD.to_owned() + &line("file", &COLUMNS.map(str::to_owned));
    let mut total = Row::default();
    let cells = |row: &Row| {
        let of = |mark: Mark| row.marks.iter().filter(|m| **m == mark).count();
        let [same, hole, todo, dropped] = Mark::ALL.map(of);
        [row.cases, same, hole, todo, dropped, row.decided, row.windows, row.macos].map(|n| n.to_string()).to_vec()
    };
    for (name, row) in rows {
        let digests = [row.contents.clone(), letters(&row.marks)];
        out += &line(name, &[cells(row), digests.to_vec()].concat());
        total.cases += row.cases;
        total.decided += row.decided;
        total.windows += row.windows;
        total.macos += row.macos;
        total.marks.extend(&row.marks);
    }
    out + &line("total", &cells(&total))
}

/// The digest and the marks that the list holds for each file.
fn listed(text: &str) -> BTreeMap<&str, (&str, Vec<Mark>)> {
    let rows = text.lines().filter(|line| !line.starts_with('#'));
    let cells = rows.map(|line| line.split_whitespace().collect::<Vec<_>>());
    cells.filter_map(|row| Some((*row.first()?, (*row.get(9)?, marks(row.get(10)?)?)))).collect()
}

/// Why the files are more than the list with some answers solved. Empty if nothing else changed.
pub fn beyond_solved(list: &str, rows: &Rows) -> Vec<String> {
    let listed = listed(list);
    let mut why = Vec::new();
    for name in listed.keys().copied().chain(rows.keys().map(String::as_str)).collect::<BTreeSet<_>>() {
        let (Some((contents, before)), Some(row)) = (listed.get(name), rows.get(name)) else {
            why.push(format!("{name}: {}", if rows.contains_key(name) { "not in the list" } else { "the file is gone" }));
            continue;
        };
        if *contents != row.contents || before.len() != row.marks.len() {
            why.push(format!("{name}: the recorded cases changed"));
        }
        let changed = before.iter().zip(&row.marks).filter(|(old, new)| old != new && **new != Mark::Same).count();
        if changed > 0 {
            why.push(format!("{name}: {changed} answers have a weaker mark"));
        }
    }
    why
}

/// Compares the files with the list. `update` is the value of `GOLDEN_UPDATE`; then the list is written.
pub fn settle(path: &Path, rows: &Rows, update: Option<&str>) -> Result<(), String> {
    let old = std::fs::read_to_string(path).unwrap_or_default().replace("\r\n", "\n");
    let new = text(rows);
    if old == new {
        return Ok(());
    }
    let why = beyond_solved(&old, rows);
    let lines = |of: &str, other: &str, sign: char| -> String {
        of.lines().filter(|line| !other.lines().any(|o| o == *line)).map(|line| format!("{sign} {line}\n")).collect()
    };
    let difference = lines(&old, &new, '-') + &lines(&new, &old, '+') + &why.join("\n");
    match update {
        Some("edited") => {}
        Some(_) if why.is_empty() => {}
        Some(_) => return Err(format!(
            "somebody edited the recorded cases or their marks by hand; `GOLDEN_UPDATE=edited` accepts that:\n{difference}"
        )),
        None => return Err(format!("the recorded cases differ from list.txt (- listed, + found):\n{difference}")),
    }
    std::fs::write(path, new).map_err(|error| error.to_string())?;
    println!("golden: wrote {}\n{difference}", path.display());
    Ok(())
}

/// Gives the label `same` to the answers in these lines (counted from 1).
pub fn mark_same(path: &Path, solved: &BTreeSet<usize>) {
    let text = std::fs::read_to_string(path).expect("UTF-8");
    let lines = text.split_inclusive('\n').enumerate().map(|(i, line)| {
        let label = solved.contains(&(i + 1)) && line.starts_with("label ");
        if label { "label same\n" } else { line }
    });
    let new: String = lines.collect();
    std::fs::write(path, new).expect("write the labels");
}
