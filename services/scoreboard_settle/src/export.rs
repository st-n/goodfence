//! The public board. One entry per owner: the owner score is the **maximum** over that owner's repositories,
//! so a hundred repositories score no more than one. Only bands are published, never raw credit; hidden rows
//! are absent; anonymous entries carry no SHA, scope digest or time finer than a month.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::receipt::Link;
use crate::scoring::band;
use crate::state::{Row, State};
use crate::timefmt::month_label;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub id: String,
    pub band: &'static str,
    pub since: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Board {
    pub schema: &'static str,
    pub entries: Vec<Entry>,
}

fn better<'a>(a: &'a Row, b: &'a Row) -> &'a Row {
    if (b.credit, std::cmp::Reverse(&b.anon)) > (a.credit, std::cmp::Reverse(&a.anon)) { b } else { a }
}

pub fn export(state: &State) -> Board {
    let mut best: BTreeMap<&str, &Row> = BTreeMap::new();
    for row in state.repos.values().filter(|r| !r.hidden) {
        best.entry(&row.owner_key).and_modify(|cur| *cur = better(cur, row)).or_insert(row);
    }
    let mut entries: Vec<Entry> = best
        .values()
        .map(|r| Entry {
            id: r.anon.clone(),
            band: band(r.credit),
            since: month_label(r.enrolled_at),
            owner: (r.link == Link::Owner).then(|| r.owner_name.clone()).flatten(),
        })
        .collect();
    entries.sort_by(|a, b| (std::cmp::Reverse(rank(a.band)), &a.id).cmp(&(std::cmp::Reverse(rank(b.band)), &b.id)));
    Board { schema: "goodfence-scoreboard/1", entries }
}

fn rank(band: &str) -> u8 {
    ["enrolled", "1-4", "5-14", "15-25"].iter().position(|b| *b == band).map_or(0, |p| p as u8)
}

/// The owner score (max credit over non-hidden repositories), for tests and reports.
pub fn owner_scores(state: &State) -> BTreeMap<String, u32> {
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
    for row in state.repos.values().filter(|r| !r.hidden) {
        let slot = out.entry(row.owner_key.clone()).or_default();
        *slot = (*slot).max(row.credit);
    }
    out
}
