//! Which file is the renamed form of another, by the score of Git: the part of the larger file that both share.
use rustc_hash::{FxHashMap, FxHashSet};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Git counts to 60,000. A rename needs 90 % of it.
const FULL: u64 = 60_000;
const RENAME: u64 = 54_000;
const BUCKETS: u32 = 107_927;
const MAX_SPAN: u32 = 64;
/// Git calls a file binary by its first bytes.
const LOOKED_AT: usize = 8000;
/// Above this many comparisons only equal files are a rename.
const MAX_PAIRS: usize = 4_000_000;

/// What is left of a file after reading it.
pub(super) struct Print {
    size: u64,
    pub digest: [u8; 32],
    /// Bytes of the lines with the same hash, sorted by the hash.
    spans: Vec<(u32, u64)>,
}

impl Print {
    /// As `hash_chars` in Git's `diffcore-delta.c`.
    pub fn of(raw: &[u8]) -> Self {
        let is_text = !raw[..raw.len().min(LOOKED_AT)].contains(&0);
        let mut counts = FxHashMap::<u32, u64>::default();
        let (mut low, mut high, mut length) = (0u32, 0u32, 0);
        let mut add = |low: u32, high: u32, length: u32| {
            *counts.entry(low.wrapping_add(high.wrapping_mul(0x61)) % BUCKETS).or_default() += u64::from(length);
        };
        for (i, &byte) in raw.iter().enumerate() {
            if is_text && byte == b'\r' && raw.get(i + 1) == Some(&b'\n') {
                continue;
            }
            let old = low;
            low = (low << 7) ^ (high >> 25);
            high = (high << 7) ^ (old >> 25);
            low = low.wrapping_add(byte.into());
            length += 1;
            if length == MAX_SPAN || byte == b'\n' {
                add(low, high, length);
                (low, high, length) = (0, 0, 0);
            }
        }
        if length > 0 {
            add(low, high, length);
        }
        let mut spans: Vec<_> = counts.into_iter().collect();
        spans.sort_unstable();
        Self { size: raw.len() as u64, digest: Sha256::digest(raw).into(), spans }
    }

    fn is_rename_of(&self, other: &Self) -> bool {
        if self.digest == other.digest {
            return true;
        }
        let (small, large) = (self.size.min(other.size), self.size.max(other.size));
        if large * (FULL - RENAME) < (large - small) * FULL {
            return false;
        }
        let (mut a, mut b, mut shared) = (0, 0, 0);
        while let (Some(x), Some(y)) = (self.spans.get(a), other.spans.get(b)) {
            if x.0 == y.0 {
                shared += x.1.min(y.1);
            }
            a += usize::from(x.0 <= y.0);
            b += usize::from(y.0 <= x.0);
        }
        shared * FULL / large >= RENAME
    }
}

pub(super) type Prints = BTreeMap<String, Print>;

/// The new path of each removed file, if both fit to nothing else. The second value tells whether every file was compared.
pub(super) fn pairs<'a>(old: &'a Prints, new: &'a Prints) -> (BTreeMap<&'a str, &'a str>, bool) {
    let mut by_size: Vec<(&'a str, &'a Print)> = new.iter().map(|(path, print)| (path.as_str(), print)).collect();
    by_size.sort_by_key(|(_, print)| print.size);
    // The sizes of two similar files are close, so only a part of the list can match.
    let near = |print: &Print| {
        let from = by_size.partition_point(|(_, other)| other.size * FULL < print.size * RENAME);
        let to = by_size.partition_point(|(_, other)| other.size * RENAME <= print.size * FULL);
        &by_size[from..to]
    };
    let is_whole = old.values().map(|print| near(print).len()).sum::<usize>() <= MAX_PAIRS;
    let mut same = FxHashMap::<_, Vec<_>>::default();
    for &(path, print) in &by_size {
        same.entry(print.digest).or_default().push(path);
    }
    let mut matches = Vec::new();
    for (path, print) in old {
        let found: Vec<&str> = if is_whole {
            near(print).iter().filter(|(_, other)| print.is_rename_of(other)).map(|&(path, _)| path).collect()
        } else {
            same.get(&print.digest).cloned().unwrap_or_default()
        };
        matches.push((path.as_str(), found));
    }
    let (mut taken, mut twice) = (FxHashSet::default(), FxHashSet::default());
    for &path in matches.iter().flat_map(|(_, found)| found) {
        if !taken.insert(path) {
            twice.insert(path);
        }
    }
    let unique = matches.into_iter().filter_map(|(path, found)| match found[..] {
        [one] if !twice.contains(one) => Some((path, one)),
        _ => None,
    });
    (unique.collect(), is_whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(range: std::ops::Range<u32>) -> Vec<u8> {
        range.map(|i| format!("line {i:04}\n")).collect::<String>().into_bytes()
    }
    fn prints(files: &[(&str, Vec<u8>)]) -> Prints {
        files.iter().map(|(path, raw)| (path.to_string(), Print::of(raw))).collect()
    }

    #[test]
    fn ninety_percent_is_a_rename_and_less_is_not() {
        let old = Print::of(&lines(0..100));
        for (from, is_rename) in [(0, true), (10, true), (11, false), (50, false)] {
            let new = Print::of(&lines(from..100 + from));
            assert_eq!(old.is_rename_of(&new), is_rename, "{from}");
            assert_eq!(new.is_rename_of(&old), is_rename, "{from}");
        }
        assert!(Print::of(b"a\r\nb\r\n").is_rename_of(&Print::of(b"a\r\nb\r\n")));
        assert!(!Print::of(b"").is_rename_of(&Print::of(b"a")));
    }

    #[test]
    fn a_file_with_two_candidates_has_no_pair() {
        let old = prints(&[("a", lines(0..100)), ("b", lines(200..300))]);
        let new = prints(&[("c", lines(0..100)), ("d", lines(1..101)), ("e", lines(201..301))]);
        assert_eq!(pairs(&old, &new), (BTreeMap::from([("b", "e")]), true));
        let old = prints(&[("a", lines(0..100)), ("b", lines(1..101))]);
        assert_eq!(pairs(&old, &prints(&[("c", lines(0..100))])).0.len(), 0);
    }
}
