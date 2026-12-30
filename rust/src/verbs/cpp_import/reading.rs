//! Whether an import has read all that it is about. Only then it may say complete.
use crate::{resolvers::LayerError, stop::safe_display_text};
use std::collections::BTreeSet;

const MOST_SHOWN: usize = 16;

/// What was to be read, and what was read.
#[derive(Debug, Default)]
pub struct Reading {
    pub opened: BTreeSet<String>,
    /// Files, with a line if there is one, that were not read to their end. What they include is unknown.
    missed: BTreeSet<(String, String)>,
    /// Faults that leave nothing of the project unread.
    harmless: BTreeSet<(String, String)>,
    faults: Vec<LayerError>,
}

impl Reading {
    pub fn fault(&mut self, error: LayerError) {
        self.faults.push(error);
    }

    /// Compares what was read with `wanted`, the files that the reading had to start from.
    pub fn settle<'a>(&mut self, wanted: impl Iterator<Item = &'a String>, includes: &dyn Fn(&str) -> bool) {
        for LayerError { path, cause, line, .. } in std::mem::take(&mut self.faults) {
            // Bytes that are no clean text are read as a compiler reads them.
            let is_harmless = !includes(&path) || matches!(cause.as_str(), "invalid-utf8" | "nul-byte");
            let place = line.map_or(path.clone(), |line| format!("{path}:{line}"));
            if is_harmless { &mut self.harmless } else { &mut self.missed }.insert((place, cause));
        }
        let unopened = wanted.filter(|path| includes(path) && !self.opened.contains(*path));
        self.missed.extend(unopened.map(|path| (path.clone(), "not-read".to_owned())));
    }

    pub fn is_complete(&self) -> bool {
        self.missed.is_empty()
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![];
        for (what, places) in [("unreadable", &self.missed), ("harmless", &self.harmless)] {
            lines.extend(places.iter().take(MOST_SHOWN).map(|(place, cause)| format!("{what} {}: {cause}", safe_display_text(place))));
            if !places.is_empty() {
                lines.push(format!("{what}={}", places.len()));
            }
        }
        lines
    }
}
