#![forbid(unsafe_code)]
//! How long the oversized files of a change were on the target, so that old code may stay and only growth blocks.

use super::extra_skips::ExtraSource;
use crate::{authority::Scan, facts_types::count_lines, types::FenceResult};
use std::collections::{BTreeMap, BTreeSet};

/// Git calls a deleted and an added file a rename from this share of equal content on (`git merge`, `git diff -M90%`).
const RENAME_PERCENT: u64 = 90;
/// Git's own limit for the pairs it compares (`diff.renameLimit`). Above it, only the hard limit counts.
const RENAME_FILES: usize = 1000;

fn line_counts(scan: &Scan) -> impl Iterator<Item = (&str, u32)> {
    scan.files
        .iter()
        .map(|f| (f.raw_path.as_str(), f.line_count))
        .chain(scan.scripts.iter().map(|f| (f.path.as_str(), f.facts.line_count)))
}

fn oversized(scan: &Scan, limit: u32) -> impl Iterator<Item = (&str, u32)> {
    line_counts(scan).filter(move |&(_, lines)| lines > limit)
}

/// Bytes per distinct chunk. As in Git, a chunk ends at a line feed or after 64 bytes, and CR before LF does not count.
struct Chunks<'a> {
    bytes: BTreeMap<&'a [u8], u64>,
    size: u64,
}

impl<'a> Chunks<'a> {
    fn of(raw: &'a [u8]) -> Self {
        let mut out = Self { bytes: BTreeMap::new(), size: 0 };
        for line in raw.split_inclusive(|&b| b == b'\n') {
            for chunk in line.strip_suffix(b"\r\n").or(line.strip_suffix(b"\n")).unwrap_or(line).chunks(64) {
                *out.bytes.entry(chunk).or_default() += chunk.len() as u64;
                out.size += chunk.len() as u64;
            }
        }
        out
    }
    fn percent(&self, other: &Self) -> u64 {
        let same: u64 = self.bytes.iter().filter_map(|(chunk, &n)| Some(n.min(*other.bytes.get(chunk)?))).sum();
        same * 100 / self.size.max(other.size).max(1)
    }
}

/// The deleted file that each of `added` was, best match first; one old file gives its name to one new file.
/// Only files that the target judged (`known`) count: what comes out of a folder without rules is new to them.
fn renames<'a>(
    added: &[&'a str],
    known: &BTreeMap<&str, u32>,
    changed: &'a BTreeSet<String>,
    src: &dyn ExtraSource,
) -> FenceResult<BTreeMap<&'a str, &'a str>> {
    let deleted: Vec<&str> = changed
        .iter()
        .map(String::as_str)
        .filter(|p| known.contains_key(p) && src.old_is_reg(p) && !src.new_is_reg(p) && !src.new_is_link(p))
        .collect();
    if added.is_empty() || deleted.is_empty() || added.len().max(deleted.len()) > RENAME_FILES {
        return Ok(BTreeMap::new());
    }
    let mut new = Vec::new();
    for &path in added {
        if let Some(raw) = src.cand(path)? {
            new.push((path, raw));
        }
    }
    let new: Vec<_> = new.iter().map(|(path, raw)| (*path, Chunks::of(raw))).collect();
    let mut pairs = Vec::new();
    for old_path in deleted {
        let Some(raw) = src.base(old_path)? else { continue };
        let old = Chunks::of(&raw);
        for (path, chunks) in &new {
            if old.size.min(chunks.size) * 100 >= old.size.max(chunks.size) * RENAME_PERCENT {
                pairs.push((std::cmp::Reverse(old.percent(chunks)), *path, old_path));
            }
        }
    }
    pairs.sort_unstable();
    let (mut out, mut used) = (BTreeMap::new(), BTreeSet::new());
    for (std::cmp::Reverse(percent), path, old_path) in pairs {
        if percent >= RENAME_PERCENT && !out.contains_key(path) && used.insert(old_path) {
            out.insert(path, old_path);
        }
    }
    Ok(out)
}

/// The answer for code that did not change.
pub(super) fn unchanged(limit: u32, scan: &Scan) -> BTreeMap<String, u32> {
    oversized(scan, limit).map(|(path, lines)| (path.to_owned(), lines)).collect()
}

/// Lines that every file over `limit` in `scans` had on the target, whose scan is `before`.
/// A file that was not there is not in the answer.
pub(super) fn prior_lines(
    limit: u32,
    changed: &BTreeSet<String>,
    before: &Scan,
    scans: &[&Scan],
    src: &dyn ExtraSource,
) -> FenceResult<BTreeMap<String, u32>> {
    let large: BTreeMap<&str, u32> = scans.iter().flat_map(|scan| oversized(scan, limit)).collect();
    let added: Vec<&str> = large.keys().copied().filter(|p| changed.contains(*p) && !src.old_contains(p)).collect();
    let known: BTreeMap<&str, u32> = line_counts(before).collect();
    let renamed = renames(&added, &known, changed, src)?;
    let mut out = BTreeMap::new();
    for (path, lines) in large {
        if !changed.contains(path) {
            out.insert(path.to_owned(), lines);
            continue;
        }
        if let Some(&lines) = known.get(renamed.get(path).copied().unwrap_or(path)) {
            out.insert(path.to_owned(), lines);
        } else if let Some(raw) = src.base(path)? {
            // It was in this place, but the policy of the target did not judge its language or folder.
            out.insert(path.to_owned(), count_lines(&raw));
        }
    }
    Ok(out)
}
