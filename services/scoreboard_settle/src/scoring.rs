//! P4.4 scoring: credit only for a new low below debt that was enrolled at least 14 server-days earlier,
//! capped per repository. All times are server-recorded object creation times.

use crate::receipt::{Link, Receipt};
use crate::state::Row;
use crate::timefmt::DAY;

pub const CAP: u32 = 25;
pub const AGING: i64 = 14 * DAY;
pub const MAX_SHAS: usize = 4096;

/// The debt on record at least 14 days before `at`: the newest sample that old.
fn aged_reference(row: &Row, at: i64) -> Option<u64> {
    row.history.iter().rev().find(|(ts, _)| *ts <= at - AGING).map(|(_, debt)| *debt)
}

fn prune_history(row: &mut Row, at: i64) {
    if let Some(newest_old) = row.history.iter().rposition(|(ts, _)| *ts <= at - AGING) {
        row.history.drain(..newest_old);
    }
}

/// Records one scored submission.
///
/// A changed scope digest (a narrower scope would shrink the debt for free) freezes credit and restarts the
/// 14 days: the new debt becomes the baseline and nothing is earned until it has aged.
///
/// `link` is the **effective** mode, which can be narrower than the receipt's requested one.
pub fn record(row: &mut Row, at: i64, receipt: &Receipt, link: Link) {
    let debt = receipt.debt();
    if row.scope_digest != receipt.scope_digest {
        row.scope_digest.clone_from(&receipt.scope_digest);
        row.history = vec![(at, debt)];
        row.low = debt;
    } else {
        if debt < row.low {
            row.low = debt;
            if let Some(reference) = aged_reference(row, at).filter(|r| debt < *r) {
                let gained = u32::try_from((reference - debt).min(u64::from(CAP))).unwrap_or(CAP);
                row.credit = row.credit.max(gained);
            }
        }
        row.history.push((at, debt));
        prune_history(row, at);
    }
    row.last_scored = at;
    row.link = link;
    if link == Link::None {
        row.owner_name = None;
    }
    remember_sha(row, &receipt.sha);
}

fn remember_sha(row: &mut Row, sha: &str) {
    row.shas.push(sha.to_string());
    if row.shas.len() > MAX_SHAS {
        row.shas.remove(0);
    }
}

pub fn band(credit: u32) -> &'static str {
    match credit {
        0 => "enrolled",
        1..=4 => "1-4",
        5..=14 => "5-14",
        _ => "15-25",
    }
}
