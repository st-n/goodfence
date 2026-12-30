//! Whether an ignore covers more of the old code than before, be it one line, an item, up to a comment that ends it, or
//! a whole file.
//!
//! Code that the target checked may not fall silent, whether the ignore moved or the code did. New code in an old silent
//! place is no fault, but nobody else tells that no lint looks at it.
use super::{ignores::{ByCode, Ignore, codes, is_all, looked, tool}, pairs::{Homes, Mark, aligned}};
use crate::{authority::{Scan, words::{REACH, UNSEEN}}, cfamily::reach::{Line, NO_WORD, Range, Reach, TO_THE_END}, facts_types::FileRole};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The first line and the first one behind.
type Lines = (u32, u32);

struct File<'a> {
    path: &'a str,
    digest: &'a str,
    code: &'a [Line],
    /// Whether an ignore on a module in another file covers it.
    is_below: bool,
    /// What is silent for each program and code.
    ranges: BTreeMap<(&'a str, &'a str), Vec<Lines>>,
    /// Which file of the target it was.
    home: Option<usize>,
    /// For each line the one of the target that stood in its place.
    was: Vec<Option<usize>>,
}

/// For each text its lines, as file and number, and whether something silences more than the line itself.
type Covered = BTreeMap<u64, BTreeMap<(usize, u32), bool>>;

/// The lines that are silent for each code.
fn silenced<'a>(files: &[File<'a>]) -> ByCode<'a, Covered> {
    let mut out = ByCode::<Covered>::new();
    for (i, file) in files.iter().enumerate() {
        for ((tool, code), ranges) in &file.ranges {
            let entry = out.entry(("", tool, code));
            for (from, end) in ranges {
                let first = file.code.partition_point(|line| line.0 < *from);
                for line in file.code[first..].iter().take_while(|line| line.0 < *end) {
                    *entry.entry(line.1).or_default().entry((i, line.0)).or_default() |= from + 1 < *end;
                }
            }
        }
    }
    out
}

/// The files of code, with the lines that comments with an end and these ignores silence. `told` are new comments with an
/// end, for which the numbers have a finding.
fn files<'a>(scan: &'a Scan, ignores: &[&Ignore<'a>], told: &BTreeSet<(&str, &str, &str, Lines)>) -> Vec<File<'a>> {
    static NOTHING: Reach = Reach { ranges: Vec::new(), code: Vec::new(), is_made: false };
    let code = scan.files.iter().filter(|file| file.role != FileRole::Test).map(|file| (file.raw_path.as_str(), file.content_sha256.as_str(), file.reach.code.as_slice(), &file.reach));
    let scripts = scan.scripts.iter().filter(|file| file.role != FileRole::Test).map(|file| (file.path.as_str(), file.digest.as_str(), file.code.as_slice(), &NOTHING));
    let mut own = BTreeMap::<&str, Vec<&Ignore<'a>>>::new();
    ignores.iter().for_each(|one| own.entry(one.file).or_default().push(one));
    let modules: Vec<(&str, &Ignore<'a>)> = ignores.iter().flat_map(|one| one.modules.iter().map(|module| (module.as_str(), *one))).collect();
    code.chain(scripts).map(|(path, digest, code, reach)| {
        let mut ranges = BTreeMap::<_, Vec<Lines>>::new();
        let is_open = |range: &&Range| !told.contains(&(path, tool(&range.tool), if is_all(&range.code) { "" } else { &range.code }, (range.from, range.end)));
        reach.ranges.iter().filter(is_open).for_each(|range| ranges.entry((tool(&range.tool), range.code.as_str())).or_default().push((range.from, range.end)));
        let is_below = |module: &str| path.strip_prefix(module).is_some_and(|rest| rest == ".rs" || rest.starts_with('/'));
        let above: Vec<_> = modules.iter().filter(|(module, _)| is_below(module)).map(|(_, one)| (*one, (0, TO_THE_END))).collect();
        let is_below = !above.is_empty();
        for (one, lines) in own.get(path).into_iter().flatten().map(|one| (*one, one.lines)).chain(above) {
            codes(one).for_each(|(_, tool, code)| ranges.entry((tool, code)).or_default().push(lines));
        }
        File { path, digest, code, is_below, ranges, home: None, was: Vec::new() }
    }).collect()
}

/// Lines of the change that a tool sees no more or never saw.
pub(super) struct Silent<'a> {
    pub what: String,
    /// Whether the target checked them.
    pub was_checked: bool,
    pub places: Vec<(&'a str, u32)>,
}

impl Silent<'_> {
    pub fn text(&self) -> &'static str {
        if self.was_checked { REACH } else { UNSEEN }
    }
}

/// A line is its text, so it may move, and each silent line of the target stands for one of the change. What the numbers
/// tell as a new ignore is left out here.
pub(super) fn silent<'a>(target: &'a Scan, change: &'a Scan, before: &[Ignore<'a>], marks: &[Mark<'a, '_>], homes: &Homes<'a>) -> Vec<Silent<'a>> {
    // Its line came to an ignore that was there, or the comment went to that line: both are one line and no reach.
    let kept: Vec<_> = marks.iter().filter(|mark| !mark.is_new() && !mark.was_idle).map(|mark| mark.one).collect();
    let told = marks.iter().filter(|mark| mark.new_codes > 0 && mark.one.is_range).flat_map(|mark| codes(mark.one).map(|(_, tool, code)| (mark.one.file, tool, if is_all(code) { "" } else { code }, mark.one.lines))).collect();
    let (mut old, mut new) = (files(target, &before.iter().collect::<Vec<_>>(), &BTreeSet::new()), files(change, &kept, &told));
    // A file that nobody changed can fall silent only from outside.
    let below: BTreeSet<&str> = old.iter().chain(&new).filter(|file| file.is_below).map(|file| file.path).collect();
    // One that is a test on the other side is not the same: its code was checked, or is from now on.
    let [was, now] = [&old, &new].map(|files| files.iter().map(|file| (file.path, file.digest)).collect::<BTreeSet<_>>());
    new.retain(|file| below.contains(file.path) || !was.contains(&(file.path, file.digest)));
    old.retain(|file| below.contains(file.path) || !now.contains(&(file.path, file.digest)));
    let at: BTreeMap<&str, usize> = old.iter().enumerate().map(|(i, file)| (file.path, i)).collect();
    for file in new.iter_mut().filter(|file| !file.ranges.is_empty()) {
        file.home = at.get(homes.home(file.path)).copied();
        file.was = file.home.map_or_else(|| vec![None; file.code.len()], |home| aligned(old[home].code, file.code));
    }
    // How often a text is there on each side, and where the target has it last.
    let mut texts = HashMap::<u64, ([usize; 2], (usize, u32))>::new();
    for (side, files) in [&old, &new].into_iter().enumerate() {
        for (i, file) in files.iter().enumerate() {
            for (line, text) in file.code {
                let entry = texts.entry(*text).or_default();
                entry.0[side] += 1;
                if side == 0 {
                    entry.1 = (i, *line);
                }
            }
        }
    }
    // The words of a program, as the change writes them.
    let mut words = BTreeMap::<(&str, &str), &str>::new();
    for one in &kept {
        for (_, tool, code) in codes(one) {
            words.entry((tool, code)).or_insert(one.word);
        }
    }
    for range in change.files.iter().flat_map(|file| &file.reach.ranges) {
        words.entry((tool(&range.tool), &range.code)).or_insert(&range.tool);
    }
    let mut out = Vec::new();
    let (was, now) = (silenced(&old), silenced(&new));
    for (key, lines) in now.iter() {
        let what = format!("{} {}", words[&(key.1, key.2)], key.2);
        // A larger group that silences more has findings of its own. Here it only says what was silent and still is.
        let (olds, news): (Vec<_>, Vec<_>) = (was.covering(*key).collect(), now.covering(*key).collect());
        let mut found = [Vec::new(), Vec::new()];
        for (text, lines) in lines {
            looked();
            let was_silent = |place: &(usize, u32)| olds.iter().inspect(|_| looked()).any(|old| old.get(text).is_some_and(|lines| lines.contains_key(place)));
            let count = |all: &[&Covered]| match all {
                // A line without a word is in every group many times, and no sign of anything.
                _ if *text == NO_WORD => all.first().and_then(|one| one.get(text)).map_or(0, BTreeMap::len),
                [one] => one.get(text).map_or(0, BTreeMap::len),
                _ => all.iter().filter_map(|one| one.get(text)).flat_map(BTreeMap::keys).collect::<BTreeSet<_>>().len(),
            };
            let mut more = count(&news).saturating_sub(count(&olds));
            let was_checked = |(i, line): (usize, u32)| {
                let file = &new[i];
                let at = file.code.partition_point(|other| other.0 < line);
                if let Some((before, home)) = file.was[at].zip(file.home) {
                    return !was_silent(&(home, old[home].code[before].0));
                }
                // Elsewhere only a text that is there once says that this is the same code.
                matches!(texts[text], ([1, 1], from) if *text != NO_WORD && !was_silent(&from))
            };
            let mut rest = Vec::new();
            for (place, is_seen) in lines {
                if more > 0 && was_checked(*place) {
                    more -= 1;
                    found[0].push((*place, *text));
                } else if *text != NO_WORD && *is_seen {
                    // An ignore of one line belongs to it, so nobody has to hear of an edit there.
                    rest.push((*place, *text));
                }
            }
            found[1].extend(rest.into_iter().take(more));
        }
        for (mut found, was_checked) in found.into_iter().zip([true, false]) {
            found.sort_unstable();
            // A closing bracket alone may as well belong to new code.
            if found.iter().any(|(_, text)| *text != NO_WORD) {
                out.push(Silent { what: what.clone(), was_checked, places: found.iter().map(|((i, line), _)| (new[*i].path, *line)).collect() });
            }
        }
    }
    let mut beyond = BTreeMap::<String, Vec<_>>::new();
    for (mark, (code, lines)) in marks.iter().flat_map(|mark| mark.beyond.iter().map(move |found| (mark, found))) {
        let what = format!("{} {code}", mark.one.word);
        // The lines of a range are told already.
        if !out.iter().any(|found| found.was_checked && found.what == what && found.places.iter().any(|place| place.0 == mark.one.file)) {
            beyond.entry(what).or_default().extend(lines.iter().map(|line| (mark.one.file, *line)));
        }
    }
    out.extend(beyond.into_iter().map(|(what, places)| Silent { what, was_checked: true, places }));
    out
}
