//! What a run says to a person beside the proposed text.
use crate::graph::ascii;
use std::collections::BTreeMap;

/// What a person has to see: open decisions with how often each was found, and rows about single files.
#[derive(Debug, Default)]
pub struct Notes {
    pub manual: BTreeMap<String, u32>,
    pub reports: Vec<Vec<String>>,
}

impl Notes {
    pub fn manual(&mut self, why: &str) {
        *self.manual.entry(why.into()).or_default() += 1;
    }

    pub fn report<const N: usize>(&mut self, row: [&str; N]) {
        self.reports.push(row.map(str::to_owned).into());
    }
}

/// A row for a person. The text of a source file is never quoted.
pub fn line(row: &[String]) -> String {
    let mut text = ascii(&serde_json::json!(row).to_string());
    text.truncate(2048);
    text
}
