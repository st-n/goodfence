//! What the history of findings says about the use of the checks.
use super::{
    counts::{self, COUNTS_CAP},
    episodes::{self, End, Episode, Seen},
    ledger::LEFT_OUT_MAX,
    state::{self, COUNTS, Consent},
};
use crate::types::FenceResult;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const BLIND: &str = "Repaired means: the file was edited and the finding is gone. Whether the edit was good, for example `assert True`, is not checked here.";
const ENDS: &str = "Removed: gone with the file or with the whole change, moved, or gone without an edit. Approved: a person let it through.\n\
Expired: not seen for 14 days. Evicted: the store was full. Rate: Repaired of Repaired, Removed and Expired.";

#[derive(Debug, Default, PartialEq, Serialize)]
pub(super) struct Rule {
    pub rule: String,
    pub episodes: usize,
    pub repaired: usize,
    pub removed: usize,
    pub approved: usize,
    pub expired: usize,
    pub evicted: usize,
    pub open: usize,
    /// Percent.
    pub rate: Option<usize>,
    /// How many runs saw a finding that was repaired, and how long it took.
    pub median_runs: Option<i64>,
    pub median_seconds: Option<i64>,
}

fn median(mut values: Vec<i64>) -> Option<i64> {
    values.sort_unstable();
    values.get(values.len().checked_sub(1)? / 2).copied()
}

impl Rule {
    fn of(rule: &str, episodes: &[&Episode]) -> Self {
        let count = |end| episodes.iter().filter(|e| e.end == end).count();
        let of_repaired = |value: fn(&Episode) -> i64| median(episodes.iter().filter(|e| e.end == End::Repaired).map(|e| value(e)).collect());
        let (repaired, removed, expired) = (count(End::Repaired), count(End::Removed), count(End::Expired));
        Self {
            rule: rule.into(),
            episodes: episodes.len(),
            repaired,
            removed,
            approved: count(End::Approved),
            expired,
            evicted: count(End::Evicted),
            open: count(End::Open),
            rate: (100 * repaired).checked_div(repaired + removed + expired),
            median_runs: of_repaired(|e| e.runs.into()),
            // Somebody may have set the clock back.
            median_seconds: of_repaired(|e| (e.ended.unwrap_or(e.last) - e.first).max(0)),
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Summary {
    schema: u32,
    /// Why nothing new is recorded here.
    note: Option<&'static str>,
    repaired_before_main: usize,
    removed_before_main: usize,
    /// Findings that got no episode, because one run had too many.
    left_out: u64,
    /// Seen by a stop or a push.
    hooks: Vec<Rule>,
    /// Seen only by a check that somebody started.
    checks: Vec<Rule>,
    /// `blocked` and `fixed` of the monthly counts, which counted each failing run.
    before_0_19: Option<[u64; 2]>,
}

fn table<'a>(episodes: impl Iterator<Item = &'a Episode>) -> Vec<Rule> {
    let mut rules = BTreeMap::<&str, Vec<&Episode>>::new();
    for episode in episodes {
        rules.entry(&episode.rule).or_default().push(episode);
    }
    rules.into_iter().map(|(rule, episodes)| Rule::of(rule, &episodes)).collect()
}

impl Summary {
    pub(super) fn of(episodes: &[Episode], left_out: u64, old: Option<[u64; 2]>, note: Option<&'static str>) -> Self {
        let kept_out = |end| episodes.iter().filter(|e| e.end == end && !e.seen.contains(&Seen::Target)).count();
        let by_hand = |e: &&Episode| e.seen == BTreeSet::from([Seen::Check]);
        Self {
            schema: 2,
            note,
            repaired_before_main: kept_out(End::Repaired),
            removed_before_main: kept_out(End::Removed),
            left_out,
            hooks: table(episodes.iter().filter(|e| !by_hand(e))),
            checks: table(episodes.iter().filter(by_hand)),
            before_0_19: old,
        }
    }

    /// `all`: every repository of this machine and not only the one at `root`.
    pub(crate) fn read(base: &Path, root: &Path, all: bool, now: i64) -> FenceResult<Self> {
        if state::is_missing(base) {
            return Ok(Self::of(&[], 0, None, Some(OFF)));
        }
        let dir = state::open_state_in(base, None, false)?;
        let old = state::read_private(&dir, COUNTS, COUNTS_CAP)?;
        let old = counts::parse(old.as_deref()).map_err(|_| state::refuse("goodfence-impact-counts", "invalid local counts file"))?;
        let sum = |event| old.iter().filter(|(key, _)| key.3 == event).map(|(_, n)| n).sum();
        let note = match state::consent(&dir) {
            None => Some(OFF),
            Some(Consent::Counts) => Some(OLD),
            Some(Consent::Episodes) if state::env_veto() || state::repo_veto(root) => Some(VETO),
            Some(Consent::Episodes) => state::is_left_out(base, root).then_some(LEFT_OUT),
        };
        let (episodes, left_out) = episodes::history_in(base, (!all).then_some(root), now)?;
        Ok(Self::of(&episodes, left_out, (!old.is_empty()).then(|| [sum("blocked"), sum("fixed")]), note))
    }

    pub(crate) fn json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    pub(crate) fn text(&self) -> String {
        let (repaired, removed) = (self.repaired_before_main, self.removed_before_main);
        let mut parts = vec![match repaired + removed {
            _ if self.hooks.is_empty() && self.checks.is_empty() => "No finding is recorded yet.".into(),
            1 => format!("1 finding was gone before it reached the main branch: {repaired} repaired, {removed} removed."),
            n => format!("{n} findings were gone before they reached the main branch: {repaired} repaired, {removed} removed."),
        }];
        // Above the number that a repository can remember, the rest was not counted.
        let at_least = if self.left_out >= LEFT_OUT_MAX as u64 { "At least " } else { "" };
        parts.extend(match self.left_out {
            0 => None,
            1 => Some(format!("1 more finding was left out of these numbers: {WHY_LEFT_OUT}")),
            n => Some(format!("{at_least}{n} more findings were left out of these numbers: {WHY_LEFT_OUT}")),
        });
        parts.extend(self.note.map(str::to_owned));
        for (title, rules) in [("Stop and push", &self.hooks), ("Only seen by `goodfence check`, started by hand", &self.checks)] {
            if !rules.is_empty() {
                parts.push(format!("\n{title}\n{}", rows(rules)));
            }
        }
        if !self.hooks.is_empty() || !self.checks.is_empty() {
            parts.push(format!("\n{ENDS}\n{BLIND}"));
        }
        if let Some([blocked, fixed]) = self.before_0_19 {
            parts.push(format!("\nBefore 0.19, not comparable: {blocked} failing runs, {fixed} later clean. Each failing run counted again."));
        }
        parts.join("\n")
    }
}

const WHY_LEFT_OUT: &str = "one run adds at most 64 new ones.";
const OFF: &str = "Nothing is recorded. A person turns it on in a terminal: goodfence impact --enable-local";
const OLD: &str = "Only the monthly counts are allowed. For the history of findings a person runs this once more in a terminal: goodfence impact --enable-local";
const VETO: &str = "Nothing is recorded here: the environment or the repository forbids it.";
const LEFT_OUT: &str = "Nothing is recorded here: the folder is a temporary one or can be built again (CACHEDIR.TAG).";

fn duration(seconds: i64) -> String {
    match seconds {
        ..60 => format!("{seconds} s"),
        60..3_600 => format!("{} min", seconds / 60),
        3_600..86_400 => format!("{} h", seconds / 3_600),
        _ => format!("{} d", seconds / 86_400),
    }
}

fn rows(rules: &[Rule]) -> String {
    let head = ["Rule", "Found", "Repaired", "Removed", "Approved", "Expired", "Evicted", "Open", "Rate", "Runs", "Time"].map(str::to_owned);
    let or_dash = |value: Option<String>| value.unwrap_or_else(|| "-".into());
    let row = |r: &Rule| {
        let numbers = [r.episodes, r.repaired, r.removed, r.approved, r.expired, r.evicted, r.open].map(|n| n.to_string());
        let last = [r.rate.map(|n| format!("{n}%")), r.median_runs.map(|n| n.to_string()), r.median_seconds.map(duration)].map(or_dash);
        [r.rule.strip_prefix("goodfence-").unwrap_or(&r.rule).to_owned()].into_iter().chain(numbers).chain(last).collect::<Vec<_>>()
    };
    let lines: Vec<Vec<String>> = [head.to_vec()].into_iter().chain(rules.iter().map(row)).collect();
    let width = |column: usize| lines.iter().map(|line| line[column].len()).max().unwrap_or(0);
    let widths: Vec<usize> = (0..head.len()).map(width).collect();
    let print = |line: &Vec<String>| {
        let cells = line.iter().zip(&widths).enumerate().map(|(i, (cell, &w))| if i == 0 { format!("{cell:<w$}") } else { format!("{cell:>w$}") });
        cells.collect::<Vec<_>>().join("  ")
    };
    lines.iter().map(print).collect::<Vec<_>>().join("\n")
}
