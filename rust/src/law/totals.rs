//! Size, clones, cycles, suppressions and imports of the whole tree.
//!
//! A long file is judged by itself: it stands for the one that it was, and what goes away elsewhere makes no room for it.
//! All others are numbers for a whole language. An import stands for the one in the same file, against the same rule and
//! to the same place. A copy and an ignore stand for the one that `copies` and `pairs` find for them. Only code counts,
//! and what only tests have now is gone like deleted code. But imports of tests have a number of their own, so that a
//! repair in a test never pays for a fault in code.
use super::{
    copies::{Copy, copies, is_code},
    ignores::{follow_renames, ignores, relaxes},
    pairs::{Homes, Mark, marks},
    policy2::Rules,
    silent::{Silent, silent},
};
use crate::{
    authority::{Finding, Scan, renamed_files, words::{CAME, FOREIGN}},
    custody::paths::matches_posix_glob,
    graph::{Package, Role, Roles, Site},
    resolvers::{BEHIND, language, may_be_long},
    types::{FenceResult, Problem},
};
use std::{
    cell::LazyCell,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

const RESOLVE: &str = "use a dependency that the rules permit and that can be resolved";
const EXCEPT: &str = "use a dependency that the rules permit, or the owner names the tests in `except_from` of the rule";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Counted {
    WideIgnores,
    IgnoredCodes,
    Copies,
    /// `open` are those of which nobody knows where they lead. The others lead to a forbidden place.
    Imports { of_tests: bool, open: bool },
}

impl Counted {
    /// Whether an old one stands only for one in the same file.
    fn stays_in_its_file(self) -> bool {
        matches!(self, Self::Copies | Self::Imports { .. })
    }

    /// The rule, the name of the number and what to do.
    fn text(self) -> [&'static str; 3] {
        match self {
            Self::WideIgnores => ["suppression-grown", "wide ignores", "repair the cause, or name the one code on the one line"],
            Self::IgnoredCodes => ["suppression-grown", "ignored codes", "repair the cause instead of ignoring the message"],
            Self::Copies => ["clone-new", "copies", "more functions are copies of another one"],
            Self::Imports { of_tests: false, open: false } => ["layer-forbidden", "layer imports", RESOLVE],
            Self::Imports { of_tests: false, open: true } => ["layer-unresolved", "unresolved layer imports", RESOLVE],
            Self::Imports { of_tests: true, open: false } => ["layer-forbidden", "layer imports of tests", EXCEPT],
            Self::Imports { of_tests: true, open: true } => ["layer-unresolved", "unresolved layer imports of tests", EXCEPT],
        }
    }
}

/// What one file adds to a number. `lines` has the places, if the number has any.
#[derive(Default)]
struct Share {
    amount: u64,
    lines: Vec<u32>,
    /// The lines among them that set a type checker for the whole file.
    relaxing: Vec<u32>,
    /// Whether the change wrote one of them. If not, another file is to blame.
    is_fresh: bool,
    /// What there is to say about a line: where another copy of its family stands, or why nobody can resolve its import.
    notes: BTreeMap<u32, String>,
}

const BLOCKS_NOTHING: &str = crate::authority::words::ONCE;
const RELAXES: &str = crate::authority::words::RELAXES;
const MADE: &str = "looks like the work of a tool; an owner can add the folder of such files to `exclude_dirs` or `generated_globs` in the settings, which changes the rules";

/// How many names a text lists at most.
const SHOWN: usize = 5;

type Tally<'a> = BTreeMap<(Counted, &'a str), BTreeMap<&'a str, Share>>;

/// A file has a mark for each tenth of the limit that it has begun above it.
fn over(lines: u32, limit: u32) -> u64 {
    lines.saturating_sub(limit).div_ceil((limit / 10).max(1)).into()
}

/// Path, language and lines of all files whose length counts.
fn sized(scan: &Scan) -> impl Iterator<Item = (&str, &'static str, u32)> {
    let files = scan.files.iter().filter(|f| !may_be_long(f)).map(|f| (f.raw_path.as_str(), language(f.dialect), f.line_count));
    let scripts = scan.scripts.iter().filter(|f| is_code(f.role)).map(|f| (f.path.as_str(), f.lang, f.facts.line_count));
    files.chain(scripts)
}

/// Path, language and lines of all code.
pub(crate) fn code(scan: &Scan) -> impl Iterator<Item = (&str, &'static str, u32)> {
    let files = scan.files.iter().filter(|f| is_code(f.role)).map(|f| (f.raw_path.as_str(), language(f.dialect), f.line_count));
    let scripts = scan.scripts.iter().filter(|f| is_code(f.role)).map(|f| (f.path.as_str(), f.lang, f.facts.line_count));
    files.chain(scripts)
}

/// The text of an import that only a running program can resolve, as its author wrote it. `target` has it as JSON: the
/// form, and in that the function and what it gets, or one of both. What it gets is a text or a list of tokens.
fn computed(target: &str) -> Option<String> {
    let joined = |text: &str| Some(serde_json::from_str::<Vec<[String; 2]>>(text).ok()?.iter().map(|token| &*token[1]).collect::<Vec<_>>().join(" "));
    let [form, operand] = serde_json::from_str::<[String; 2]>(target).ok()?;
    let text = match (&*form, serde_json::from_str::<Vec<String>>(&operand)) {
        ("py-load" | "js-load", Ok(call)) => format!("{}({})", call.first()?, joined(call.get(1)?).unwrap_or_else(|| call[1].clone())),
        ("rust-include", _) => format!("include!({})", joined(&operand)?),
        _ => return None,
    };
    let text: String = text.chars().take(100).collect();
    Some(format!("nobody can tell where `{}` leads", text.escape_debug().to_string().replace("\\\"", "\"")))
}

/// The lines of each file, also of tests.
fn lengths(scan: &Scan) -> BTreeMap<&str, i64> {
    let files = scan.files.iter().map(|f| (f.raw_path.as_str(), f.line_count.into()));
    files.chain(scan.scripts.iter().map(|f| (f.path.as_str(), f.facts.line_count.into()))).collect()
}

/// The files of all tests.
fn tests_of(scan: &Scan) -> BTreeSet<&str> {
    let roles = scan.files.iter().map(|f| (f.raw_path.as_str(), f.role)).chain(scan.scripts.iter().map(|f| (f.path.as_str(), f.role)));
    roles.filter(|file| !is_code(file.1)).map(|file| file.0).collect()
}

/// Counts the imports of the change against a rule, and as those of the target only the ones that it had. One import may
/// break several rules and lead to several places. It stays one, and is new if one of them is new. The new ones come last.
/// Where a test becomes code, all of its imports are new. Of several with one text, the old ones are those that stand where
/// they stood, or lower by what the file grew.
fn count_imports<'a>(target: &Scan, change: &'a Scan, before: &mut Tally<'a>, after: &mut Tally<'a>) {
    let (were_tests, tests) = (tests_of(target), tests_of(change));
    let [had, has] = [target, change].map(lengths);
    let mut imports = BTreeMap::new();
    let (old, now) = (&target.resolution, &change.resolution);
    for (key, sites) in now.layers.iter().filter(|(key, _)| !now.is_told_by_link(old, key)) {
        let is_code_now = were_tests.contains(key.source.as_str()) && !tests.contains(key.source.as_str());
        // One that nobody can resolve is new if it can lead elsewhere now.
        let known = old.layers.get(key).filter(|_| !is_code_now && (key.kind != "unresolved" || now.leads_as(old, key)));
        let source = key.source.as_str();
        let grown = has.get(source).zip(had.get(source)).map_or(0, |(now, old)| now - old);
        let places: BTreeSet<i64> = known.into_iter().flatten().flat_map(|site| [site.0.into(), i64::from(site.0) + grown]).collect();
        let mut sites: Vec<_> = sites.iter().collect();
        sites.sort_by_key(|site| !places.contains(&site.0.into()));
        for (i, site) in sites.into_iter().enumerate() {
            // A new one comes before an old one, and a forbidden one before one that nobody can resolve.
            let open = key.kind == "unresolved";
            let kind = (i < known.map_or(0, BTreeSet::len), open, change.resolution.evidence.get(key).filter(|why| open || why.contains(BEHIND)).map(|why| (why, key.target.as_str())));
            imports.entry((key.lang.as_str(), key.source.as_str(), site.0, site.1)).and_modify(|first| *first = kind.min(*first)).or_insert(kind);
        }
    }
    for is_old in [true, false] {
        for (&(lang, path, line, _), &(_, open, evidence)) in imports.iter().filter(|(_, kind)| kind.0 == is_old) {
            let counted = Counted::Imports { of_tests: tests.contains(path), open };
            for tally in [Some(&mut *after), is_old.then_some(&mut *before)].into_iter().flatten() {
                let share = tally.entry((counted, lang)).or_default().entry(path).or_default();
                share.amount += 1;
                share.lines.push(line);
                // The new ones come last, so a line tells of its new one.
                share.notes.extend(evidence.map(|(why, target)| (line, computed(target).filter(|_| !why.contains(BEHIND)).unwrap_or_else(|| why.clone()))));
            }
        }
    }
}

/// Counts the copies of the change, and as those of the target only the ones that stand for them. The new ones come last,
/// first those that the change wrote. Those that `foreign_folders` tells do not count.
fn count_copies<'a>(copies: &[Copy<'a>], before: &mut Tally<'a>, after: &mut Tally<'a>) {
    for copy in copies.iter().filter(|copy| copy.is_old || copy.came_with.is_none()) {
        for tally in [Some(&mut *after), copy.is_old.then_some(&mut *before)].into_iter().flatten() {
            let share = tally.entry((Counted::Copies, copy.lang)).or_default().entry(copy.path).or_default();
            share.amount += 1;
            share.lines.push(copy.line);
            share.is_fresh |= copy.is_fresh;
            share.notes.entry(copy.line).or_insert_with(|| format!("this one is like {}:{}", copy.twin.0.escape_debug(), copy.twin.1));
        }
    }
}

/// Counts the ignores of the change, and as those of the target only the ones that stand for them. The new ones come last.
fn count_ignores<'a>(marks: &[Mark<'a, '_>], before: &mut Tally<'a>, after: &mut Tally<'a>) {
    let mut add = |is_old: bool, counted, mark: &Mark<'a, '_>, amount: u64| {
        let one = mark.one;
        for tally in [Some(&mut *after), is_old.then_some(&mut *before)].into_iter().flatten().filter(|_| amount > 0) {
            let share = tally.entry((counted, one.lang)).or_default().entry(one.file).or_default();
            share.amount += amount;
            share.lines.push(one.line);
            share.relaxing.extend(relaxes(one.word, one.reach).then_some(one.line));
        }
    };
    for is_old in [true, false] {
        for mark in marks {
            let [codes, reach] = if is_old { [mark.old_codes, mark.old_reach] } else { [mark.new_codes, mark.one.reach - mark.old_reach] };
            add(is_old, Counted::WideIgnores, mark, reach);
            add(is_old, Counted::IgnoredCodes, mark, codes);
        }
    }
}

fn finding(blocks: bool, rule: &str, (file, line): (&str, u32), symbol: String, [expected, actual]: [String; 2], detail: String, anchor: String) -> Finding {
    Finding::of(Problem { blocks, rule: format!("goodfence-{rule}"), file: file.into(), line, symbol, expected, actual, detail, anchor })
}

/// One finding for each number that rose. Its anchor has the difference and no total, because the target may move on
/// while somebody decides about this change. What a new file took over is told, if that raises no number. A file with a
/// new name alone is known.
fn numbers(target: &Tally<'_>, change: &Tally<'_>, is_known: impl Fn(&str) -> bool, reason: impl Fn(Counted, &str, &[&str]) -> String, out: &mut Vec<Finding>) {
    let none = BTreeMap::new();
    for (key @ (counted, lang), after) in change {
        let before = target.get(key).unwrap_or(&none);
        let sum = |shares: &BTreeMap<&str, Share>| shares.values().map(|share| share.amount).sum::<u64>();
        let (old, new) = (sum(before), sum(after));
        let [rule, name, repair] = counted.text();
        if new <= old {
            let came: Vec<_> = after.iter().filter(|(path, _)| !counted.stays_in_its_file() && !is_known(path)).collect();
            if let Some((path, share)) = came.first() {
                let line = share.lines.first().copied().unwrap_or(1);
                let list: Vec<_> = came.iter().take(SHOWN).map(|(path, _)| path.escape_debug().to_string()).collect();
                let texts = ["0".into(), came.iter().map(|(_, share)| share.amount).sum::<u64>().to_string()];
                let detail = format!("{repair}; {CAME}: {}", list.join(", "));
                out.push(finding(false, rule, (path, line), format!("{name} {lang}"), texts, detail, format!("{name} {lang} moved")));
            }
            continue;
        }
        let grown = |(&path, share): (&&str, &Share)| {
            let more = share.amount.saturating_sub(before.get(path).map_or(0, |old| old.amount));
            (more > 0).then_some((!share.is_fresh, Reverse(more), path.to_owned()))
        };
        // The number of the language rose, so a file of it did.
        let places: BTreeSet<_> = after.iter().filter_map(grown).collect();
        let Some((.., path)) = places.first() else { continue };
        let known = before.get(path.as_str()).map_or(0, |old| old.lines.len());
        let lines = &after[path.as_str()].lines;
        let line = lines.get(known).or(lines.last()).copied().unwrap_or(1);
        let note = after[path.as_str()].notes.get(&line).map_or_else(String::new, |note| format!("; {note}"));
        let relaxing = &after[path.as_str()].relaxing;
        let known = before.get(path.as_str()).map_or(0, |old| old.relaxing.len());
        let relaxed = relaxing.get(known).or(relaxing.last()).filter(|_| relaxing.len() > known);
        let line = relaxed.copied().unwrap_or(line);
        let reason = reason(*counted, lang, &places.iter().map(|(.., path)| path.as_str()).collect::<Vec<_>>());
        let repair = if relaxed.is_some() { format!("{RELAXES}; {repair}") } else { repair.to_owned() };
        let mut list: Vec<_> = places.iter().take(SHOWN).map(|(_, more, path)| format!("{} +{}", path.escape_debug(), more.0)).collect();
        if places.len() > list.len() {
            list.push(format!("{} more files", places.len() - list.len()));
        }
        out.push(finding(
            true,
            rule,
            (path, line),
            format!("{name} {lang}"),
            [format!("<= {old}"), new.to_string()],
            format!("{repair}; more than on the target: {}{reason}{note}", list.join(", ")),
            format!("{name} {lang} +{}", new - old),
        ));
    }
}

fn counted(lines: impl Into<u64>) -> String {
    let lines = lines.into();
    format!("{lines} line{}", if lines == 1 { "" } else { "s" })
}

/// A file of code, and the lines that it had on the target as the file that it was.
struct Size {
    lang: &'static str,
    was: u32,
    now: u32,
}

/// The lines of each file of the change. A file passes the limit only with a yes. One that was too long before may grow a
/// little, because nobody can take it apart for each small repair. What counts is all of them together, so many files with
/// a few lines each win nothing. What is cut elsewhere pays for no line.
struct Growth<'a> {
    limit: u32,
    files: BTreeMap<&'a str, Size>,
    /// By how many lines the old long files of each language grew.
    more: BTreeMap<&'static str, u64>,
}

impl<'a> Growth<'a> {
    fn of(target: &'a Scan, change: &'a Scan, homes: &Homes<'a>, limit: u32) -> Self {
        let [old, new] = [target, change].map(|scan| sized(scan).map(|(path, lang, lines)| ((path, lang), lines)).collect::<BTreeMap<_, _>>());
        let had = |home, lang| old.get(&(home, lang)).copied().unwrap_or(0);
        let left = |home, lang| new.get(&(home, lang)).copied().unwrap_or(0);
        // What stays under the old name has its length there, and the new name has the rest. Two long files are one more.
        let rest = |path, lang| Some(homes.home(path)).filter(|home| *home != path && left(home, lang) <= limit).map_or(0, |home| had(home, lang).saturating_sub(left(home, lang)));
        let was = |path, lang| homes.origin(path).map_or_else(|| rest(path, lang), |home| had(home, lang));
        let files: BTreeMap<_, _> = sized(change).map(|(path, lang, now)| (path, Size { lang, was: was(path, lang), now })).collect();
        let mut more = BTreeMap::new();
        for file in files.values().filter(|file| file.was > limit && file.now > file.was) {
            *more.entry(file.lang).or_default() += u64::from(file.now - file.was);
        }
        Self { limit, files, more }
    }

    /// Whether it passes the limit for the first time.
    fn is_first(&self, file: &Size) -> bool {
        file.now > self.limit && file.was <= self.limit
    }

    /// From so many more lines on the growth of old long files blocks.
    fn step(&self) -> u64 {
        (self.limit / 10).max(1).into()
    }

    /// The step is one for all languages.
    fn is_too_much(&self, lang: &str) -> bool {
        self.more.contains_key(lang) && self.more.values().sum::<u64>() >= self.step()
    }

    /// One finding for each language that has a file which blocks. Its anchor has the marks that came, so that
    /// a yes still holds after a small edit.
    fn long_files(&self, out: &mut Vec<Finding>) {
        let languages: BTreeSet<&str> = self.files.values().map(|file| file.lang).collect();
        for lang in languages {
            let is_too_much = self.is_too_much(lang);
            let mut blamed: Vec<_> = self.files.iter().filter(|(_, file)| file.lang == lang && (self.is_first(file) || is_too_much && file.was > self.limit && file.now > file.was)).collect();
            blamed.sort_by_key(|(path, file)| (!self.is_first(file), Reverse(file.now - file.was), **path));
            let Some((path, file)) = blamed.first() else { continue };
            let mut detail = "code belongs in files that a reader can hold".to_owned();
            if blamed.len() > 1 {
                let mut rows: Vec<_> = blamed.iter().take(SHOWN).map(|(path, file)| format!("{} ({} -> {} lines)", path.escape_debug(), file.was, file.now)).collect();
                if blamed.len() > rows.len() {
                    rows.push(format!("{} more files", blamed.len() - rows.len()));
                }
                let _ = write!(detail, "; grew: {}", rows.join(", "));
            }
            if self.is_first(file) {
                let _ = write!(detail, "; {} has {} and passes the limit of {} for the first time", path.escape_debug(), counted(file.now), counted(self.limit));
            }
            if is_too_much {
                let _ = write!(detail, "; {}", self.together());
            }
            let more: u64 = blamed.iter().map(|(_, file)| over(file.now, self.limit) - over(file.was, self.limit)).sum();
            let more = if more > 0 { more.to_string() } else { format!("{} lines", self.more[lang]) };
            let texts = [format!("<= {}", counted(self.limit)), format!("{} (was {})", counted(file.now), file.was)];
            out.push(finding(true, "file-size-limit", (path, 1), (**path).into(), texts, detail, format!("long files {lang} +{more}")));
        }
    }

    fn together(&self) -> String {
        let [all, step] = [self.more.values().sum(), self.step()].map(counted);
        format!("the long files of this change grew by {all} together, and from {step} on that blocks")
    }

    /// A file that grows is worth a word before it is too long, and also where it may.
    fn growing(&self, target: &Scan, change: &Scan, rules: &Rules, out: &mut Vec<Finding>) {
        let moved = LazyCell::new(|| moved_code(target, change));
        let limit = rules.warn_lines().min(self.limit);
        for (path, file) in self.files.iter().filter(|(path, file)| file.now > limit && file.now > file.was && !moved.contains(**path)) {
            let own = counted(file.now - file.was);
            let detail = if file.now <= self.limit {
                "this file grew and comes close to the limit".into()
            } else if self.is_first(file) || self.is_too_much(file.lang) {
                format!("this long file grew by {own}; {BLOCKS_NOTHING}")
            } else {
                format!("this file was too long before and grew by {own}; {}; {BLOCKS_NOTHING}", self.together())
            };
            let texts = [format!("<= {limit} lines"), format!("{} lines", file.now)];
            out.push(finding(false, "file-size-warn", (path, 1), (*path).into(), texts, detail, format!("{path}\0warn")));
        }
    }
}

/// The files whose whole content the target has too, maybe in another place, but not in fewer files: each old file stands
/// for one.
fn moved<'a, D: Ord>(target: impl Iterator<Item = D>, change: impl Iterator<Item = (&'a str, D)> + Clone) -> BTreeSet<&'a str> {
    let mut left: BTreeMap<D, i64> = BTreeMap::new();
    target.for_each(|digest| *left.entry(digest).or_default() += 1);
    change.clone().for_each(|(_, digest)| {
        left.entry(digest).and_modify(|left| *left -= 1);
    });
    change.filter(|(_, digest)| left.get(digest).is_some_and(|left| *left >= 0)).map(|(path, _)| path).collect()
}

fn moved_code<'a>(target: &Scan, change: &'a Scan) -> BTreeSet<&'a str> {
    moved(target.files.iter().map(|f| f.content_sha256.as_str()), change.files.iter().map(|f| (f.raw_path.as_str(), f.content_sha256.as_str())))
}

/// A folder of others that came with its copies is one question.
fn foreign_folders(copies: &[Copy<'_>], out: &mut Vec<Finding>) {
    let mut groups = BTreeMap::<_, Vec<&Copy<'_>>>::new();
    for (folder, copy) in copies.iter().filter(|copy| !copy.is_old).filter_map(|copy| Some((copy.came_with?, copy))) {
        groups.entry(folder).or_default().push(copy);
    }
    for (folder, group) in groups {
        let paths: BTreeSet<_> = group.iter().map(|copy| copy.path).collect();
        let shown: Vec<_> = paths.iter().take(SHOWN).map(|path| path.escape_debug().to_string()).collect();
        let more = if paths.len() > SHOWN { format!(", {} more files", paths.len() - SHOWN) } else { String::new() };
        let (name, first) = (format!("copies in {}", folder.escape_debug()), group[0]);
        let detail = format!("{FOREIGN} and came as a whole, so an owner decides once about all of it: {}{more}; this one is like {}:{}", shown.join(", "), first.twin.0.escape_debug(), first.twin.1);
        let anchor = format!("{name} +{}", group.len());
        out.push(finding(true, "clone-new", (first.path, first.line), name, ["0".into(), group.len().to_string()], detail, anchor));
    }
}

/// Copies that only get longer are no new copies, but whoever changes them has to change all of them.
fn growing_copies(copies: &[Copy<'_>], out: &mut Vec<Finding>) {
    let mut told = BTreeSet::new();
    for (copy, [before, now]) in copies.iter().filter_map(|copy| Some((copy, copy.grew?))) {
        if told.insert(copy.path) {
            let texts = [format!("<= {before} tokens"), format!("{now} tokens")];
            let detail = format!("copied code grew; {BLOCKS_NOTHING}; this one is like {}:{}", copy.twin.0.escape_debug(), copy.twin.1);
            out.push(finding(false, "clone-grown", (copy.path, copy.line), "copies".into(), texts, detail, format!("{}\0copies", copy.path)));
        }
    }
}

/// The imports of the target that a rule forbids or that lead to no known place. They stop nobody, but silence would say
/// that there are none.
fn old_imports(target: &Tally<'_>, change: &Tally<'_>, out: &mut Vec<Finding>) {
    for (key @ (counted, lang), after) in change.iter().filter(|(key, _)| matches!(key.0, Counted::Imports { .. })) {
        let Some(before) = target.get(key) else { continue };
        let kept = |(path, share): (&&str, &Share)| {
            let old = before.get(path)?.amount.min(share.amount);
            Some((path.to_string(), share.lines.first().copied().unwrap_or(1), old))
        };
        let places: Vec<_> = after.iter().filter_map(kept).collect();
        let Some((path, line, _)) = places.first() else { continue };
        let sum: u64 = places.iter().map(|place| place.2).sum();
        let mut list: Vec<_> = places.iter().take(SHOWN).map(|(path, line, _)| format!("{}:{line}", path.escape_debug())).collect();
        if places.len() > list.len() {
            list.push(format!("{} more files", places.len() - list.len()));
        }
        let [rule, name, repair] = counted.text();
        let detail = format!("{repair}; they were there before this change: {}", list.join(", "));
        out.push(finding(false, rule, (path, *line), format!("{name} {lang}"), ["0".into(), sum.to_string()], detail, format!("{name} {lang} before")));
    }
}

/// The code that no lint sees any more, and the new code that none will see.
fn silent_code(found: Vec<Silent<'_>>, out: &mut Vec<Finding>) {
    let mut unseen = BTreeMap::<Vec<(&str, u32)>, Vec<Silent<'_>>>::new();
    for one in found {
        if !one.was_checked {
            unseen.entry(one.places.clone()).or_default().push(one);
            continue;
        }
        let (what, lines, first) = (one.what.trim_end(), one.places.len(), one.places[0]);
        let texts = ["no more silent code".into(), format!("{lines} more line{}", if lines == 1 { "" } else { "s" })];
        out.push(finding(true, "suppression-grown", first, format!("reach of {what}"), texts, one.text().into(), format!("{}\0{} +{lines}", first.0, one.what)));
    }
    for (places, group) in unseen {
        let (lines, first) = (places.len(), places[0]);
        let texts = ["no more silent code".into(), format!("{lines} more line{}", if lines == 1 { "" } else { "s" })];
        let shown: Vec<_> = places.iter().take(SHOWN).map(|(path, line)| format!("{}:{line}", path.escape_debug())).collect();
        let detail = format!("{}: {}", group[0].text(), shown.join(", "));
        let (label, anchor_what) = if group.len() == 1 {
            (group[0].what.trim_end().to_owned(), group[0].what.clone())
        } else {
            let word = group[0].what.split_whitespace().next().unwrap_or("");
            let same_word = !word.is_empty() && group.iter().all(|one| one.what.split_whitespace().next() == Some(word));
            let label = if same_word { format!("{word} ({} codes)", group.len()) } else { format!("{} ignores", group.len()) };
            (label.clone(), label)
        };
        out.push(finding(false, "suppression-grown", first, format!("new code under {label}"), texts, detail, format!("{}\0{anchor_what} +{lines} new", first.0)));
    }
}

/// A module may not enter a circle. It is known by its name alone: under a new one it is new, also if its code is old.
fn cycles(target: &Scan, change: &Scan, rules: &Rules, out: &mut Vec<Finding>) {
    let gated = rules.cycle_languages();
    let test_scripts: BTreeSet<&str> = change.scripts.iter().filter(|f| !is_code(f.role)).map(|f| f.path.as_str()).collect();
    for (name, package) in &change.resolution.packages {
        let before = target.resolution.packages.get(name);
        let old: BTreeSet<String> = before.into_iter().flat_map(Package::components).flatten().collect();
        for mut circle in package.components() {
            circle.retain(|module| !test_scripts.contains(module.as_str()));
            let entered: Vec<_> = circle.iter().filter(|module| !old.contains(*module)).collect();
            if entered.is_empty() {
                continue;
            }
            let blocks = name.split(':').next().is_some_and(|lang| gated.contains(lang));
            let rule = if blocks { "cycle-new" } else { "cycle-report" };
            // Each module that entered repeats this text, and a circle can have thousands.
            let more = if circle.len() > SHOWN { ", ..." } else { "" };
            let label = format!("{{{}{more}}} ({} modules)", circle[..circle.len().min(SHOWN)].join(", ").escape_debug(), circle.len());
            let closing = closing(before, package, &circle);
            let mut add = |module: &str, detail: &str, anchor| {
                let (path, line) = closing.get(module).or(closing.values().next()).cloned().or_else(|| package.witness(module, &circle)).unwrap_or_else(|| (module.into(), 1));
                let texts = ["acyclic".into(), format!("in cycle ({label})")];
                out.push(finding(blocks, rule, (&path, line), format!("{name}::{module}"), texts, format!("{detail}: {label}"), anchor));
            };
            if entered.len() == circle.len() {
                add(&circle[0], "this circle was not there before", format!("{name}::{}", circle.join("\0")));
                continue;
            }
            for module in entered {
                let is_known = before.is_some_and(|package| package.nodes.contains(module));
                let detail = if is_known { "previously acyclic module entered cycle" } else { "a new module joined an old circle" };
                add(module, detail, format!("{name}::{module}"));
            }
        }
    }
}

/// For each module of a circle an import from it or to it that the target did not have.
fn closing<'a>(before: Option<&Package>, package: &'a Package, circle: &[String]) -> BTreeMap<&'a str, Site> {
    let has = |module: &String| circle.binary_search(module).is_ok();
    let mut out = BTreeMap::new();
    for ((from, to), site) in package.edges.iter().filter(|((from, to), _)| has(from) && has(to)) {
        if before.is_none_or(|package| !package.edges.contains_key(&(from.clone(), to.clone()))) {
            out.insert(from.as_str(), site.clone());
            out.entry(to.as_str()).or_insert_with(|| site.clone());
        }
    }
    out
}

fn wider_ignores(marks: &[Mark<'_, '_>], out: &mut Vec<Finding>) {
    let mut found = BTreeMap::<_, Vec<_>>::new();
    for (mark, (new, old)) in marks.iter().filter_map(|mark| Some((mark, mark.wider?))) {
        found.entry(mark.one.lang).or_default().push((mark.one, if new.is_empty() { "all codes" } else { new }, old));
    }
    for (lang, places) in found {
        let shown: Vec<_> = places.iter().take(SHOWN).map(|(one, new, old)| format!("{}:{} `{}` in place of `{}`", one.file.escape_debug(), one.line, new.escape_debug(), old.escape_debug())).collect();
        out.push(finding(
            true,
            "suppression-grown",
            (places[0].0.file, places[0].0.line),
            format!("wider ignores {lang}"),
            ["0".into(), places.len().to_string()],
            format!("name the codes that were silent before, or repair the cause: {}", shown.join(", ")),
            format!("wider ignores {lang} +{}", places.len()),
        ));
    }
}

/// Files that a rule for a role of Unity takes no more, because an assembly gives them another role. What the rule
/// forbids can pass in them from now on, as after a change of the rule itself. A rule that names no role takes them as
/// before, so no assembly can let anything through there, and nobody is asked. Neither is anybody who moves a script: it
/// leaves the place of a rule like code of any other language.
fn freed_files(target: &Scan, change: &Scan, rules: &Rules, out: &mut Vec<Finding>) {
    let new = &change.resolution.roles;
    let lost = |role: Option<Role>, was: &BTreeSet<Role>, now: &BTreeSet<Role>| role.is_some_and(|role| was.contains(&role) && !now.contains(&role));
    for rule in rules.config.rules().iter().filter(|rule| rule.langs.iter().any(|lang| lang == "csharp")) {
        let is_freed = |path: &str, was: &Roles| {
            let Some(now) = new.get(path) else { return false };
            let from = || matches_posix_glob(path, &rule.from) && !matches_posix_glob(path, &rule.except_from);
            lost(rule.from_role, &was.source, &now.source) && from()
                || lost(rule.to_role, &was.destination, &now.destination) && matches_posix_glob(path, &rule.to)
        };
        let places: Vec<&str> = target.resolution.roles.iter().filter(|(path, was)| is_freed(path, was)).map(|(path, _)| path.as_str()).collect();
        let Some(&first) = places.first() else { continue };
        let shown: Vec<_> = places.iter().take(SHOWN).map(|path| path.escape_debug().to_string()).collect();
        out.push(finding(
            true,
            "layer-forbidden",
            (first, 1),
            format!("files out of reach of {}", rule.id),
            ["0".into(), places.len().to_string()],
            format!("a changed assembly gives them another role, so this rule takes them no more and an owner has to look: {}", shown.join(", ")),
            format!("files out of reach of {} +{}", rule.id, places.len()),
        ));
    }
}

/// What the change has more of than the target. Both are scanned under `rules`.
pub fn rises(target: &Scan, change: &Scan, rules: &Rules) -> FenceResult<Vec<Finding>> {
    let mut out = Vec::new();
    let made = |paths: &[&str]| {
        let made = change.files.iter().find(|f| f.reach.is_made && paths.contains(&f.raw_path.as_str()));
        made.map_or_else(String::new, |f| format!("; {} {MADE}", f.raw_path.escape_debug()))
    };
    let homes = Homes::of(target, change);
    let reason = |counted, lang: &str, paths: &[&str]| match counted {
        Counted::Copies => made(paths),
        Counted::Imports { open: false, .. } => {
            let renamed: Vec<_> = paths.iter().take(SHOWN).filter_map(|path| Some((homes.imports_before(path, lang)?, *path))).collect();
            if renamed.is_empty() { String::new() } else { format!("; {}", renamed_files(&renamed)) }
        }
        _ => String::new(),
    };
    let growth = Growth::of(target, change, &homes, rules.config.size_fail_lines());
    let (old, mut new) = (ignores(target, rules), ignores(change, rules));
    follow_renames(&old, &mut new);
    let marks = marks(&old, &new, &homes);
    let (mut before, mut after) = (Tally::new(), Tally::new());
    count_imports(target, change, &mut before, &mut after);
    let copies = copies(target, change);
    count_copies(&copies, &mut before, &mut after);
    count_ignores(&marks, &mut before, &mut after);
    let [paths, stay] = [target, change].map(|scan| code(scan).map(|(path, ..)| path).collect::<BTreeSet<_>>());
    let is_known = |path: &str| paths.contains(path) || homes.origin(path).is_some_and(|old| !stay.contains(old));
    growth.long_files(&mut out);
    numbers(&before, &after, is_known, reason, &mut out);
    old_imports(&before, &after, &mut out);
    silent_code(silent(target, change, &old, &marks, &homes), &mut out);
    foreign_folders(&copies, &mut out);
    growing_copies(&copies, &mut out);
    freed_files(target, change, rules, &mut out);
    cycles(target, change, rules, &mut out);
    growth.growing(target, change, rules, &mut out);
    wider_ignores(&marks, &mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authority::FILES,
        cfamily::extract_cfamily,
        check::reduce,
        facts_types::{FileRole, LangDialect, PaddedSource},
        law::policy2::read,
        python::extract_python_v2,
        resolvers::{Sources, classify_source},
    };

    type Tree = Vec<(&'static str, String)>;

    fn policy(text: &str) -> Rules {
        let text = format!("schema = 2\nlanguages = [\"python\", \"rust\", \"cpp\"]\n{text}");
        read(&Sources::from([(FILES[0].into(), text.into_bytes())])).unwrap().unwrap()
    }

    /// The real readers on a tree in memory. `helpers` are test files that code imports: they are read as code.
    fn scan(tree: &Tree, rules: &Rules, helpers: &[&str]) -> Scan {
        let mut files = Vec::new();
        let mut sources = Sources::new();
        for (path, text) in tree.iter().filter(|(path, _)| rules.config.includes(path)) {
            if let Some((dialect, role)) = classify_source(path) {
                let role = if helpers.contains(path) { FileRole::Production } else { role };
                let mut data = text.clone().into_bytes();
                let source = PaddedSource::from_vec(path, dialect, role, &mut data);
                files.push(if dialect == LangDialect::Python2 { extract_python_v2(&source) } else { extract_cfamily(&source) }.unwrap());
            }
            sources.insert((*path).into(), text.clone().into_bytes());
        }
        reduce(files, &sources, &rules.config, None).unwrap()
    }

    fn judge(rules: &Rules, before: &Tree, after: &Tree, helpers: &[&str]) -> [Vec<String>; 2] {
        let found = rises(&scan(before, rules, helpers), &scan(after, rules, helpers), rules).unwrap();
        let texts = |blocks| found.iter().filter(|f| f.hard() == blocks).map(|f| f.anchor.replace('\0', " ")).collect();
        [texts(true), texts(false)]
    }

    fn lines(n: usize) -> String {
        "x = 1\n".repeat(n)
    }

    /// A file of `n` lines that imports `names`.
    fn imports(n: usize, names: &[&str]) -> String {
        names.iter().map(|name| format!("import {name}\n")).collect::<String>() + &lines(n - names.len())
    }

    /// The words that begin and end a range, in the language of the file.
    const RANGES: [(&str, &str, &str); 19] = [
        ("a.cpp", "#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored \"-Wunused\"\n", "#pragma GCC diagnostic pop\n"),
        ("b.cpp", "#pragma warning(push)\n#pragma warning(disable: 4996)\n", "#pragma warning(pop)\n"),
        ("c.cpp", "#pragma warning(disable: 4996)\n", "#pragma warning(default: 4996)\n"),
        ("operator.cpp", "_Pragma(\"GCC diagnostic push\") _Pragma(\"GCC diagnostic ignored \\\"-Wa\\\"\")\n", "_Pragma(\"GCC diagnostic pop\")\n"),
        ("operator.c", "__pragma(warning(push))\n__pragma(warning(disable: 4996))\n", "__pragma(warning(pop))\n"),
        ("argument.cpp", "DO(GCC diagnostic push)\nDO(GCC diagnostic ignored \"-Wa\")\n", "DO(GCC diagnostic pop)\n"),
        ("d.cpp", "// NOLINTBEGIN(a)\n", "// NOLINTEND(a)\n"),
        ("e.cpp", "// cppcheck-suppress-begin a\n", "// cppcheck-suppress-end a\n"),
        ("f.cs", "#pragma warning disable CS0168\n", "#pragma warning restore CS0168\n"),
        ("g.cs", "#pragma warning disable 168\n", "#pragma warning restore CS0168\n"),
        ("h.cs", "#nullable disable\n", "#nullable restore\n"),
        ("i.cs", "// ReSharper disable A\n", "// ReSharper restore A\n"),
        ("j.ts", "/* eslint-disable a */\n", "/* eslint-enable a */\n"),
        ("k.ts", "/* eslint-disable */\n", "/* eslint-enable */\n"),
        ("l.ts", "// biome-ignore-start lint/a: why\n", "// biome-ignore-end lint/a: why\n"),
        ("m.swift", "// swiftlint:disable a\n", "// swiftlint:enable a\n"),
        ("n.kt", "/* ktlint-disable a */\n", "/* ktlint-enable a */\n"),
        ("o.py", "# pylint: disable=a\n", "# pylint: enable=a\n"),
        ("p.py", "# ruff: disable[A1]\n", "# ruff: enable[A1]\n"),
    ];

    /// The comments that hold for their own line, behind its code or where that is a comment now.
    const OWN_LINE: [(&str, &str); 19] = [
        ("a.cpp", "// NOLINT(a)"),
        ("b.cpp", "// cppcheck-suppress a"),
        ("c.ts", "// eslint-disable-line a"),
        ("d.ts", "// oxlint-disable-line a"),
        ("e.ts", "// tslint:disable-line a"),
        ("f.swift", "// swiftlint:disable:this a"),
        ("g.kt", "// ktlint-disable a"),
        ("h.py", "# noqa: E501"),
        ("i.py", "# type: ignore[a]"),
        ("j.py", "# pyright: ignore[a]"),
        ("k.py", "# nosec B101"),
        ("l.py", "# NOSONAR"),
        ("m.py", "# nosemgrep: a"),
        ("n.py", "# pylint: disable=a"),
        ("o.py", "# ruff: ignore[E501]"),
        ("p.py", "# ty: ignore[a]"),
        ("q.py", "# pyrefly: ignore[a]"),
        ("r.py", "# pyre-ignore[1]"),
        ("s.py", "# noinspection A"),
    ];

    /// What it is, the file before and after, and another file of its package before and after. A row that stops says why
    /// a plain count of the comments is not enough, or that it is.
    type Row<'a> = (&'a str, [String; 4], &'a str);

    /// The number of ignores decides about those that silence no code, and the code decides about all others.
    fn idle(path: &str, word: &str, rows: &[Row<'_>]) {
        let rules = read(&Sources::from([(FILES[0].into(), b"schema = 2\nlanguages = \"auto\"\n".to_vec())])).unwrap().unwrap();
        let paths: [&'static str; 2] = [format!("app/{path}").leak(), format!("app/other_{path}").leak()];
        for (what, texts, why) in rows {
            let count = |sides: [usize; 2]| sides.map(|side| texts[side].matches(word).count()).iter().sum::<usize>();
            let tree = |sides: [usize; 2]| paths.into_iter().zip(sides).map(|(path, side)| (path, texts[side].clone())).collect::<Tree>();
            let found = &judge(&rules, &tree([0, 2]), &tree([1, 3]), &[])[0];
            assert_eq!(found.is_empty(), why.is_empty(), "{path}, {what}: {found:?}");
            assert_eq!(count([1, 3]) > count([0, 2]), *why == ONE_MORE, "{path}, {what}: the plain count");
        }
    }

    const ONE_MORE: &str = "one ignore more than before";
    const NEW_CODE: &str = "code that was checked is silent now, and the number is the same";

    #[test]
    fn a_range_over_no_code_is_only_counted() {
        for (path, on, off) in RANGES {
            let mark = if path.ends_with(".py") { "#" } else { "//" };
            let [a, b, c] = ["a", "b", "c"].map(|name| format!("{name} = call({name});\n"));
            let words = format!("{mark} words\n");
            let one = |old: &str, new: &str| [old.into(), new.into(), c.clone(), c.clone()];
            let gone = |text: &str| format!("{mark} {text}");
            let full = format!("{on}{a}{off}{b}");
            for inside in ["", &words, "\n"] {
                let empty = format!("{on}{inside}{off}");
                let old = format!("{empty}{a}{b}");
                idle(path, on, &[
                    ("a new line behind it", one(&old, &format!("{empty}{c}{a}{b}")), ""),
                    ("a new line at the end", one(&old, &format!("{old}{c}")), ""),
                    ("the line behind it is gone", one(&old, &format!("{empty}{b}")), ""),
                    ("another line behind it", one(&old, &format!("{empty}{c}{b}")), ""),
                    ("a comment put in", one(&old, &format!("{on}{inside}{words}{off}{a}{b}")), ""),
                    ("nothing left between", one(&old, &format!("{on}{off}{a}{b}")), ""),
                    ("behind the code", one(&old, &format!("{a}{b}{empty}")), ""),
                    ("in another file", [old.clone(), format!("{a}{b}"), c.clone(), format!("{empty}{c}")], ""),
                    ("the code inside is deleted", one(&full, &format!("{empty}{b}")), ""),
                    ("the code inside is deleted, at the end", one(&format!("{b}{on}{a}{off}"), &format!("{b}{empty}")), ""),
                    ("the code inside is a comment", one(&full, &format!("{on}{inside}{}{off}{b}", gone(&a))), ""),
                    ("emptied, in another file", [full.clone(), b.clone(), c.clone(), format!("{c}{empty}")], ""),
                    ("the end is gone", one(&old, &format!("{on}{inside}{a}{b}")), NEW_CODE),
                    ("the end moved down", one(&old, &format!("{on}{inside}{a}{off}{b}")), NEW_CODE),
                    ("the beginning moved up", one(&format!("{a}{empty}{b}"), &format!("{on}{a}{inside}{off}{b}")), NEW_CODE),
                    ("new code inside", one(&old, &format!("{on}{inside}{c}{off}{a}{b}")), NEW_CODE),
                    ("around other code", one(&old, &format!("{a}{on}{b}{off}")), NEW_CODE),
                    ("around code of another file", [old.clone(), format!("{a}{b}"), c.clone(), format!("{on}{c}{off}")], NEW_CODE),
                    ("a second one", one(&old, &format!("{old}{empty}")), ONE_MORE),
                    ("a second one in another file", [old.clone(), old.clone(), c.clone(), format!("{empty}{c}")], ONE_MORE),
                    ("emptied, and one around other code", one(&full, &format!("{empty}{on}{b}{off}")), ONE_MORE),
                    ("emptied, and an empty one more", one(&full, &format!("{empty}{b}{empty}")), ONE_MORE),
                ]);
            }
        }
        // On one line, where the end stands in front of the next line.
        let (pair, a, b) = ("/* eslint-disable a */ /* eslint-enable a */\n", "a = call(a);\n", "b = call(b);\n");
        let one = |old: String, new: String| [old, new, String::new(), String::new()];
        idle("a.ts", "eslint-disable", &[
            ("a line behind it", one(format!("{pair}{a}"), format!("{pair}{b}{a}")), ""),
            ("behind other code", one(format!("{} {pair}{b}", a.trim_end()), format!("{a}{} {pair}", b.trim_end())), ""),
            ("behind code, and around other code now", one(format!("{} {pair}{b}", a.trim_end()), format!("{a}/* eslint-disable a */ {} /* eslint-enable a */\n", b.trim_end())), NEW_CODE),
            ("a second one behind code", one(format!("{} {pair}{b}", a.trim_end()), format!("{} {pair}{} {pair}", a.trim_end(), b.trim_end())), ONE_MORE),
            ("around code", one(format!("{pair}{a}"), format!("/* eslint-disable a */ {} /* eslint-enable a */\n", a.trim_end())), NEW_CODE),
        ]);
        // Who includes a header gets what it leaves open.
        let open = "#pragma warning(disable: 1)\n";
        idle("a.h", "disable", &[
            ("open", one(format!("{a}{open}#pragma warning(default: 1)\n"), format!("{a}{open}")), NEW_CODE),
            ("a line in front of it", one(format!("{a}{open}"), format!("{a}{b}{open}")), ""),
        ]);
    }

    #[test]
    fn an_ignore_on_a_line_without_code_is_only_counted() {
        for (path, word) in OWN_LINE {
            let mark = if path.ends_with(".py") { "#" } else { "//" };
            let [a, b, c] = ["a", "b", "c"].map(|name| format!("{name} = call({name})"));
            let one = |old: String, new: String| [old, new, c.clone(), c.clone()];
            let (on, off) = (format!("{b}  {word}\n"), format!("{mark} {b}  {word}\n"));
            idle(path, word, &[
                ("commented out", one(format!("{a}\n{on}{c}\n"), format!("{a}\n{off}{c}\n")), ""),
                ("commented out, the last line", one(format!("{a}\n{on}"), format!("{a}\n{off}")), ""),
                ("another line behind it", one(format!("{a}\n{off}{c}\n"), format!("{a}\n{off}{b}\n")), ""),
                ("in another file", [format!("{a}\n{off}{c}\n"), format!("{a}\n{c}\n"), format!("{c}\n"), format!("{c}\n{off}{c}\n")], ""),
                ("commented out, the first line", one(format!("{on}{c}\n"), format!("{off}{c}\n")), ""),
                ("a new line behind it", one(format!("{a}\n{off}{c}\n"), format!("{a}\n{off}{b}\n{c}\n")), ""),
                ("the code is back", one(format!("{a}\n{off}{c}\n"), format!("{a}\n{on}{c}\n")), ""),
                ("on another line", one(format!("{a}\n{off}{c}\n"), format!("{a}\n{mark} {b}\n{c}  {word}\n")), ""),
                ("a second one", one(format!("{a}\n{off}{c}\n"), format!("{a}\n{off}{c}\n{off}")), ONE_MORE),
                ("and one on other code", one(format!("{a}\n{on}{c}\n"), format!("{a}\n{off}{c}  {word}\n")), ONE_MORE),
            ]);
            // A line that has nothing but a bracket.
            let old = format!("x = call(\n    a,\n)  {word}\n{c}\n");
            idle(path, word, &[
                ("an argument above it is gone", one(old.clone(), old.replace("    a,\n", "")), ""),
                ("an argument above it is new", one(old.clone(), old.replace("    a,", "    a,\n    b,")), ""),
                ("the last argument is a comment now", one(format!("x = call(\n    a,\n    b,  {word}\n)\n{c}\n"), format!("x = call(\n    a,\n    {mark} b,  {word}\n)\n{c}\n")), ""),
                ("on an argument", one(old.clone(), format!("x = call(\n    a,  {word}\n)\n{c}\n")), ""),
                ("joined", one(old.clone(), old.replace("\n    a,\n", "a")), ""),
                ("split", one(old.replace("\n    a,\n", "a"), old.clone()), ""),
                ("joined, and another one commented out", one(format!("{on}{old}"), format!("{off}{old}").replace("\n    a,\n", "a")), ""),
                ("joined, and one on other code", one(format!("{b}\n{old}"), format!("{b}  {word}\n{old}").replace("\n    a,\n", "a")), ONE_MORE),
                ("on two lines", one(format!("{b}\n{old}"), format!("{on}{a}  {word}\n{old}").replace(&format!("\n)  {word}"), "\n)")), ONE_MORE),
                ("it stays, and one jumps", one(format!("{on}{old}"), format!("{b}\n{old}{a}  {word}\n")), NEW_CODE),
                ("it stays, one jumps, and one is deleted", one(format!("{on}{a}  {word}\n{old}"), format!("{b}\n{old}").replace(&format!("\n{c}\n"), &format!("\n{c}  {word}\n"))), NEW_CODE),
                ("in another file", [old.clone(), old.replace(word, ""), format!("{c}\n"), format!("{c}  {word}\n")], NEW_CODE),
                ("on two brackets", one(old.clone(), format!("{old}x = call(\n    a,\n)  {word}\n")), ONE_MORE),
            ]);
            // Its code takes it along to another package, and that makes no room for one over nothing.
            let rules = read(&Sources::from([(FILES[0].into(), b"schema = 2\nlanguages = \"auto\"\n".to_vec())])).unwrap().unwrap();
            let paths = ["one", "two"].map(|folder| -> &'static str { format!("{folder}/{path}").leak() });
            let judged = |rest: &str| judge(&rules, &paths.into_iter().zip([format!("{on}{a}\n"), format!("{c}\n")]).collect(), &paths.into_iter().zip([format!("{a}\n{rest}"), format!("{c}\n{on}")]).collect(), &[])[0].is_empty();
            assert_eq!([judged(""), judged(&format!("{mark} z  {word}\n"))], [true, false], "{path}: to another package");
        }
        // The code of a line is what begins on it. The end of a string is none, and neither is the statement around.
        for (path, word, begin, end) in [("a.py", "# noqa: E501", "a = '''b", "'''"), ("a.ts", "// eslint-disable-line a", "a = `b", "`"), ("a.cpp", "// NOLINT(a)", "auto a = R\"(b", ")\"")] {
            let one = |old: String, new: String| [old, new, String::new(), String::new()];
            let old = format!("x = 1\n{begin}\n{end}  {word}\nb = 1\n");
            idle(path, word, &[
                ("the line above a string is gone", one(old.clone(), old.replace("x = 1\n", "")), ""),
                ("a new line behind it", one(old.clone(), old.replace("b = 1", "c = 1\nb = 1")), ""),
                ("on code now", one(old.clone(), format!("x = 1\n{begin}\n{end}\nb = 1  {word}\n")), ""),
                ("a second one", one(old.clone(), format!("{old}{begin}\n{end}  {word}\n")), ONE_MORE),
            ]);
        }
        let text = "a = '''b\n# noqa: E501\n'''\nb = 1\n";
        idle("a.py", "noqa", &[
            ("inside a string", [text.into(), text.replace("b = 1", "c = 1\nb = 1"), String::new(), String::new()], ""),
            ("from a string to code", [text.into(), text.replace("# noqa: E501\n", "").replace("b = 1", "b = 1  # noqa: E501"), String::new(), String::new()], ""),
        ]);
        // Alone, these hold for the code below. Behind words they stand on code that is a comment now.
        for (path, word) in [("a.kt", "// noinspection A"), ("a.ts", "// biome-ignore lint/a: why"), ("a.cs", "// ReSharper disable once A")] {
            let one = |old: String, new: String| [old, new, String::new(), String::new()];
            let (a, b) = ("a = call(a);\n", "b = call(b);\n");
            let off = format!("// b = 1; {word}\n");
            idle(path, word, &[
                ("a new line behind it", one(format!("{off}{a}"), format!("{off}{b}{a}")), ""),
                ("alone now", one(format!("{off}{a}"), format!("{word}\n{a}")), ""),
                ("a new line, alone", one(format!("{word}\n{a}"), format!("{word}\n{b}{a}")), NEW_CODE),
                ("a second one", one(format!("{off}{a}"), format!("{off}{off}{a}")), ONE_MORE),
            ]);
        }
        // This one is for the line below, and has code there or not.
        let (next, a, b) = ("// eslint-disable-next-line a\n", "a = call(a);\n", "b = call(b);\n");
        let one = |old: String, new: String| [old, new, String::new(), String::new()];
        idle("a.ts", "eslint", &[
            ("the last line is a comment now", one(format!("{b}{next}{a}"), format!("{b}{next}// {a}")), ""),
            ("a line is a comment now", one(format!("{next}{a}{b}"), format!("{next}// {a}{b}")), NEW_CODE),
            ("it has a line now", one(format!("{b}{next}"), format!("{b}{next}{a}")), ""),
        ]);
    }

    /// One over no code stands for no more codes and no more lines than its own.
    #[test]
    fn an_ignore_over_no_code_stands_for_one_line_and_its_codes() {
        let one = |old: String, new: String| [old, new, String::new(), String::new()];
        let old = |word: &str| format!("a = 1\nx = call(\n    a,\n)  {word}\nb = 1\n");
        for (path, word) in OWN_LINE.into_iter().filter(|(_, word)| !word.ends_with("NOSONAR")) {
            let (rest, end) = word.split_at(word.rfind(['a', 'A', '1']).unwrap());
            let other = format!("{rest}{}{}", if end.starts_with('1') { '2' } else { 'z' }, &end[1..]);
            idle(path, word, &[("another code", one(old(word), format!("a = 1\nx = call(a)  {other}\nb = 1\n")), NEW_CODE)]);
        }
        for (path, word, wide) in [
            ("a.cpp", "// NOLINT(a)", "// NOLINTBEGIN(a)"),
            ("a.ts", "// eslint-disable-line a", "/* eslint-disable a */"),
            ("a.swift", "// swiftlint:disable:this a", "// swiftlint:disable a"),
            ("a.kt", "// ktlint-disable a", "/* ktlint-disable a */"),
            ("a.py", "# noqa: E501", "# ruff: noqa: E501"),
            ("a.py", "# ruff: ignore[E501]", "# ruff: disable[E501]"),
        ] {
            let bare = old(word).replace(&format!("  {word}"), "");
            idle(path, word, &[
                ("for the file", one(old(word), format!("{wide}\n{bare}")), NEW_CODE),
                ("for the rest", one(old(word), format!("{bare}{wide}\nb = 2\nb = 3\n")), NEW_CODE),
            ]);
        }
    }

    /// Who comments out a line takes the comment for it along, and the way back is as good.
    #[test]
    fn an_ignore_behind_a_second_comment_mark_is_only_counted() {
        const NEXT: [(&str, &str); 12] = [
            ("a.ts", "// eslint-disable-next-line a"),
            ("a.ts", "// oxlint-disable-next-line a"),
            ("a.ts", "// tslint:disable-next-line a"),
            ("a.ts", "// deno-lint-ignore a"),
            ("a.ts", "// @ts-ignore"),
            ("a.ts", "// @ts-expect-error"),
            ("a.ts", "// biome-ignore lint/a: why"),
            ("a.cpp", "// NOLINTNEXTLINE(a)"),
            ("a.cpp", "// cppcheck-suppress a"),
            ("a.swift", "// swiftlint:disable:next a"),
            ("a.kt", "// noinspection A"),
            ("a.py", "# pylint: disable-next=a"),
        ];
        let one = |old: String, new: String| [old, new, String::new(), String::new()];
        let [a, b, c] = ["a", "b", "c"].map(|name| format!("{name} = call({name});\n"));
        for (path, next) in NEXT {
            let mark = &next[..next.find(' ').unwrap()];
            let on = format!("{a}{next}\n{b}{c}");
            let offs = [format!("{a}{mark} {next}\n{mark} {b}{c}"), format!("{a}{mark}{next}\n{mark}{b}{c}"), format!("{a}/*\n{next}\n{b}*/\n{c}"), format!("{a}/*\n * {next}\n * {b} */\n{c}")];
            for off in &offs[..if mark == "#" { 2 } else { 4 }] {
                idle(path, next, &[
                    ("commented out", one(on.clone(), off.clone()), ""),
                    ("in again", one(off.clone(), on.clone()), ""),
                    ("a new line behind it", one(off.clone(), off.replace(&c, &format!("d = 1;\n{c}"))), ""),
                    ("commented out, and one more", one(on.clone(), format!("{off}{next}\nd = 1;\n")), ONE_MORE),
                    ("only the comment, and its line stays", one(format!("{on}d = 1;\n"), format!("{off}{b}{next}\nd = 1;\n")), ONE_MORE),
                ]);
            }
        }
    }

    #[test]
    fn an_ignore_that_reaches_over_old_code_is_a_finding() {
        let rules = read(&Sources::from([(FILES[0].into(), b"schema = 2\nlanguages = \"auto\"\n".to_vec())])).unwrap().unwrap();
        for (path, on, off) in RANGES {
            let code = |names: &str| names.split(' ').map(|n| format!("{n} = call({n});\n")).collect::<String>();
            let (a, b, c) = (code("a1 a2"), code("b1"), code("c1 c2 c3"));
            let told = |blocks: bool, before: &str, after: &str| {
                let found = judge(&rules, &vec![(path, before.into())], &vec![(path, after.into())], &[]);
                found[usize::from(!blocks)].iter().filter(|anchor| anchor.starts_with(path)).map(|anchor| anchor.rsplit('+').next().unwrap().to_owned()).collect::<Vec<_>>()
            };
            let reached = |before: &str, after: &str| told(true, before, after);
            let old = format!("{on}{a}{off}{b}{c}");
            assert_eq!(reached(&old, &format!("{on}{a}{b}{c}")), ["4"], "{path}: the end is gone");
            assert_eq!(reached(&old, &format!("{on}{a}{b}{off}{c}")), ["1"], "{path}: the end moved down");
            assert_eq!(reached(&format!("{b}{on}{a}{off}{c}"), &format!("{on}{b}{a}{off}{c}")), ["1"], "{path}: the beginning moved up");
            let more = format!("{on}{a}{}{off}{b}{c}", code("n1 n2"));
            assert_eq!((reached(&old, &more), told(false, &old, &more)), (vec![], vec!["2 new".to_owned()]), "{path}: new code inside");
            assert_eq!(reached(&format!("{on}{a}{off}{b}"), &format!("{on}{b}{a}{off}")), ["1"], "{path}: code moved in, behind the beginning");
            let twin = format!("{on}{b}{off}");
            assert_eq!(reached(&format!("{b}{b}{b}{c}{on}{b}{b}{b}{off}"), &format!("{on}{b}{b}{b}{off}{c}{b}{b}{b}")), [""; 0], "{path}: equal code trades places");
            assert_eq!(reached(&format!("{twin}{c}"), &format!("{c}{twin}")), [""; 0], "{path}: the range moved");
            let twice = format!("{old}{on}{c}{off}");
            assert_eq!(reached(&twice, &format!("{on}{a}{b}{c}{c}{off}")), ["4"], "{path}: one range of two");
            for (name, honest) in [
                ("shorter", format!("{on}a1 = call(a1);\n{off}a2 = call(a2);\n{b}{c}")),
                ("moved with its code", format!("{b}{c}{on}{a}{off}")),
                ("gone", format!("{a}{b}{c}")),
                ("the same", old.clone()),
            ] {
                assert_eq!(reached(&old, &honest), [""; 0], "{path}: {name}");
            }
        }
    }

    #[test]
    fn a_pragma_in_the_middle_of_a_line_silences_the_code_beside_it() {
        let reach = |before: &str, after: &str| judge(&policy(""), &vec![("a.cpp", before.into())], &vec![("a.cpp", after.into())], &[])[0].clone();
        let (on, off) = ("_Pragma(\"GCC diagnostic push\") _Pragma(\"GCC diagnostic ignored \\\"-Wa\\\"\")", "_Pragma(\"GCC diagnostic pop\")");
        let found = ["a.cpp #pragma-diagnostic -Wa +1"];
        let old = format!("{on}\na = f(a);\n{off}\nb = f(b);\nc = f(c);\n");
        assert_eq!(reach(&old, &format!("{on} b = f(b);\na = f(a);\n{off}\nc = f(c);\n")), found, "behind the beginning");
        assert_eq!(reach(&old, &format!("{on}\na = f(a);\nb = f(b); {off}\nc = f(c);\n")), found, "before the end");
        assert_eq!(reach(&old, &format!("a = f(a);\n{on} b = f(b); {off}\nc = f(c);\n")), found, "both on one line");
        assert_eq!(reach(&old, &format!("{on} a = f(a); {off}\nb = f(b);\nc = f(c);\n")), [""; 0], "the same code on one line");
        // This one holds for the next line of code, or for its own.
        let once = "__pragma(warning(suppress: 1))";
        let old = format!("{once}\na = f(a);\nb = f(b);\n");
        assert_eq!(reach(&old, &format!("a = f(a);\n{once}\nb = f(b);\n")).len(), 1, "another line");
        assert_eq!(reach(&old, &format!("a = f(a);\n{once} b = f(b);\n")).len(), 1, "another line, beside it");
        assert_eq!(reach(&old, &format!("{once} a = f(a);\nb = f(b);\n")), [""; 0], "the same line of code");
        // Each of two neighbours has lines of its own.
        for [first, second, end] in [
            ["#pragma warning(disable: 1)\n", "#pragma warning(disable: 2)\n", "#pragma warning(default: 2)\n"],
            ["__pragma(warning(disable: 1))\n", "__pragma(warning(disable: 2)) ", "__pragma(warning(default: 2))\n"],
        ] {
            let old = format!("{first}{second}a = f(a);\n{end}b = f(b);\n#pragma warning(default: 1)\nc = f(c);\n");
            assert_eq!(reach(&old, &format!("{first}{second}a = f(a);\nb = f(b);\n{end}#pragma warning(default: 1)\nc = f(c);\n")), ["a.cpp #pragma 2 +1"], "{first}{second}");
            // The second one goes further here, and two narrow ones may take its place.
            let old = format!("{first}{second}a = f(a);\n#pragma warning(default: 1)\nb = f(b);\nc = f(c);\n{end}");
            let narrow = "#pragma warning(suppress: 2)\n";
            assert_eq!(reach(&old, &format!("{first}a = f(a);\n#pragma warning(default: 1)\n{narrow}b = f(b);\n{narrow}c = f(c);\n")), [""; 0], "{first}{second}");
        }
        // Narrow ones in the place of a wide one, also on its first line. One behind it, and one beside it, are new.
        let (wide, narrow, end) = ("#pragma warning(disable: 2)\n", "#pragma warning(suppress: 2)\n", "#pragma warning(default: 2)\n");
        let whole = format!("{wide}a = f(a);\nb = f(b);\nc = f(c);\n{end}d = f(d);\n");
        assert_eq!(reach(&whole, &format!("{narrow}a = f(a);\n{narrow}b = f(b);\n{narrow}c = f(c);\nd = f(d);\n")), [""; 0], "each line");
        assert_eq!(reach(&whole, &format!("{narrow}a = f(a);\nb = f(b);\nc = f(c);\n{narrow}d = f(d);\n")).len(), 1, "behind it");
        assert_eq!(reach(&whole, &format!("{wide}a = f(a);\nb = f(b);\nc = f(c);\n{end}{narrow}d = f(d);\n")).len(), 1, "beside it");
        assert_eq!(reach(&whole, &format!("{narrow}a = f(a);\n{wide}b = f(b);\nc = f(c);\n{end}d = f(d);\n")), [""; 0], "one narrow and one wide");
        assert_eq!(reach(&whole, &format!("{narrow}a = f(a);\n{wide}b = f(b);\nc = f(c);\nd = f(d);\n{end}")).len(), 1, "the wide one goes further");
        // A macro that ends what it begins silences its own text. One that does not can silence every line.
        let closed = format!("#define Q {on} f(a); {off}\nb = f(b);\n");
        assert_eq!(reach(&closed, &closed.replace(&format!(" {off}"), "")).len(), 1, "the end in a macro is gone");
    }

    /// A line that is silent needs one of the target with the same text that was silent and that no other line stands for.
    #[test]
    fn each_silent_line_needs_one_that_was_silent() {
        type Side<'a> = &'a [(&'static str, &'a str)];
        let tree = |side: Side<'_>| side.iter().map(|(path, text)| (*path, text.replace('|', "\n") + "\n")).collect::<Tree>();
        let js = "/* eslint-disable */|f(1);|f(2);";
        let next = "// eslint-disable-next-line a";
        let py = "# pylint: disable=a|f(1)|f(2)";
        let functions = (0..9).map(|n| format!("|def f{n}(a):|    return a + {n}")).collect::<String>();
        let marked = &format!("import x  # type: ignore[misc]{functions}");
        let bare = &format!("import x{functions}");
        let many = &((0..17).map(|n| format!("a{n} = {n}  # noqa: F401|")).collect::<String>() + "x = 1  # noqa: E501");
        let same = &many.replace("F401", "E501");
        let item = "#[allow(dead_code)]|fn a() { b(1) }|fn c() {}";
        let rows: [(&str, Side<'_>, Side<'_>, bool); 55] = [
            ("a whole file gets an end and a new line", &[("a.py", py)], &[("a.py", "# pylint: disable=a|f(1)|g(9)|# pylint: enable=a|f(2)")], false),
            ("a whole file gets a range around new code alone", &[("a.py", py)], &[("a.py", "f(1)|f(2)|def h():|    # pylint: disable=a|    g(8)|    g(9)")], true),
            ("the wide one ends earlier, a narrow one for the same text", &[("a.js", js)], &[("a.js", &format!("/* eslint-disable */|f(1);|/* eslint-enable */|{next}|f(1);"))], true),
            ("the same, and a line without", &[("a.js", js)], &[("a.js", &format!("/* eslint-disable */|f(1);|/* eslint-enable */|f(2);|{next}|f(1);"))], true),
            ("a narrow one for the rest", &[("a.js", js)], &[("a.js", &format!("/* eslint-disable */|f(1);|/* eslint-enable */|{next}|f(2);"))], false),
            ("the narrow one goes first", &[("a.js", js)], &[("a.js", &format!("{next}|f(1);|/* eslint-disable */|f(2);|f(1);"))], true),
            ("a new line", &[("a.py", py)], &[("a.py", "# pylint: disable=a|f(1)|# pylint: enable=a|g(9)  # pylint: disable=a")], true),
            ("a second wide one", &[("a.py", py)], &[("a.py", "# pylint: disable=a|f(1)|# pylint: disable=a|g(9)")], true),
            ("a second one over the same line", &[("a.py", py)], &[("a.py", "# pylint: disable=a|f(1)|f(2)  # pylint: disable=a")], true),
            ("two narrow ones, one on a new line", &[("a.py", py)], &[("a.py", "f(1)  # pylint: disable=a|g(9)  # pylint: disable=a")], true),
            ("two wide ones for one", &[("a.py", &format!("{py}|f(3)"))], &[("a.py", "# pylint: disable=a|f(1)|# pylint: enable=a|h(5)|# pylint: disable=a|f(2)|f(3)")], false),
            ("a wide one for two narrow ones", &[("a.py", "f(1)  # pylint: disable=a|f(2)  # pylint: disable=a|h(5)")], &[("a.py", "# pylint: disable=a|f(1)|f(2)|# pylint: enable=a|h(5)")], true),
            ("the file moves on without it, a new one takes the name", &[("a.py", marked)], &[("b.py", bare), ("a.py", "import y  # type: ignore[misc]|Z = 1")], true),
            ("the file moves with it", &[("a.py", marked)], &[("b.py", marked)], false),
            ("an edited line", &[("a.py", "a = f(1)  # noqa: E1|b = 2")], &[("a.py", "a = f(3)  # noqa: E1|b = 2")], false),
            ("an edited line and one more code", &[("a.py", "a = f(1)  # noqa: E1|b = 2")], &[("a.py", "a = f(3)  # noqa: E1, E2|b = 2")], true),
            ("one for two edited lines", &[("a.py", "a = f(1)  # noqa|b = 2")], &[("a.py", "a = f(3)  # noqa: E1|c = f(4)  # noqa: E2|b = 2")], true),
            ("the line stays, a new one gets the ignore", &[("a.py", "a = f(1)  # noqa: E1|b = 2")], &[("a.py", "a = f(1)|b = 2|c = f(3)  # noqa: E1")], true),
            ("the line goes, a checked one gets the ignore", &[("a.py", "a = f(1)  # noqa: E1|b = 2|b = 2")], &[("a.py", "b = 2|b = 2  # noqa: E1")], true),
            ("a line moves to another file and is edited", &[("a.py", "a = f(1)  # noqa: E1|b = 2"), ("b.py", "c = 3")], &[("a.py", "b = 2"), ("b.py", "c = 3|a = f(3)  # noqa: E1")], true),
            ("one line becomes several", &[("a.rs", item)], &[("a.rs", "#[allow(dead_code)]|fn a() {|b(1);|b(2);|}|fn c() {}")], false),
            ("new code in an old item", &[("a.rs", "#[allow(dead_code)]|fn a() {|b(1);|}")], &[("a.rs", "#[allow(dead_code)]|fn a() {|b(1);|b(2);|}")], false),
            ("the end of a range that had none", &[("a.cpp", "#pragma warning(disable: 1)|a = f(1);|b = f(2);|c = f(3);")], &[("a.cpp", "#pragma warning(disable: 1)|b = f(2);|n = f(9);|#pragma warning(default: 1)|c = f(3);")], false),
            ("one for all codes on one line, three for one code each", &[("a.py", "a = f(1)  # noqa|b = f(2)|c = f(3)")], &[("a.py", "a = f(1)  # noqa: E1|b = f(2)  # noqa: E2|c = f(3)  # noqa: E3")], true),
            ("the same three, and their lines were ignored for all", &[("a.py", "a = f(1)  # noqa|b = f(2)  # noqa|c = f(3)  # noqa")], &[("a.py", "a = f(1)  # noqa: E1|b = f(2)  # noqa: E2|c = f(3)  # noqa: E3")], false),
            ("codes that end in two places over a new line", &[("a.py", "# pylint: disable=a,b|f(1)|f(2)|# pylint: enable=a,b")], &[("a.py", "# pylint: disable=a,b|f(1)|# pylint: enable=a,b|# pylint: disable=a,b|f(2)|# pylint: enable=a|g(9)")], true),
            ("codes that end in two places become narrow", &[("a.js", "/* eslint-disable a,b */|f(1);|/* eslint-enable a */|f(2);|/* eslint-enable b */")], &[("a.js", "// eslint-disable-next-line a, b|f(1);|// eslint-disable-next-line b|f(2);")], false),
            ("one ignored function becomes two", &[("a.rs", "#[allow(dead_code)]|fn a() {|let x = 1;|let y = 2;|}")], &[("a.rs", "fn a() {|#[allow(dead_code)]|let x = 1;|}|#[allow(dead_code)]|fn b() {|let y = 2;|c();|}")], true),
            ("a value changes on the last line", &[("a.py", "x = 1  # pylint: disable=a")], &[("a.py", "x = 2  # pylint: disable=a")], false),
            ("one goes, the other one's line is edited", &[("a.rs", "#[allow(dead_code)]|fn a() {|s();|}|#[allow(unused_variables)]|fn b() {|s();|}")], &[("a.rs", "fn a() {|s();|}|#[allow(unused_variables)]|fn b(x: i32) {|s();|}")], false),
            ("two items change places and are edited", &[("a.rs", "#[allow(dead_code)]|fn a() {|s();|x();|}|#[allow(unused_variables)]|fn b() {|s();|y();|}")], &[("a.rs", "#[allow(unused_variables)]|fn b2() {|s();|y();|z();|}|#[allow(dead_code)]|fn a2() {|s();|x();|w();|}")], false),
            ("a second one for the whole file", &[("a.py", "# ruff: noqa|x = 1  # noqa: E1")], &[("a.py", "# ruff: noqa|# ruff: noqa: E1|x = 1")], true),
            ("a member in place of its group", &[("a.rs", "#[allow(unused)]|fn a() {|let x = 1;|}")], &[("a.rs", "#[allow(unused_variables)]|fn a() {|let x = 1;|}")], false),
            ("the group in place of a member", &[("a.rs", "#[allow(unused_variables)]|fn a() {|let x = 1;|}")], &[("a.rs", "#[allow(unused)]|fn a() {|let x = 1;|}")], true),
            ("a lint that is no member of the group", &[("a.rs", "#[allow(unused)]|fn a() {|let x = 1;|}")], &[("a.rs", "#[allow(unused_results)]|fn a() {|let x = 1;|}")], true),
            ("two items with equal lines get one line each", &[("a.rs", "#[allow(a)]|fn a(|x: f32,|) {}|#[allow(a)]|fn b(|x: f32,|y: f32,|) {}")], &[("a.rs", "#[allow(a)]|fn a(|x: f32,|y: f32,|) {}|#[allow(a)]|fn b(|x: f32,|y: f32,|z: f32,|) {}")], false),
            ("the same, and a third one takes a line", &[("a.rs", "#[allow(a)]|fn a(|x: f32,|) {}|#[allow(a)]|fn b(|x: f32,|y: f32,|) {}")], &[("a.rs", "#[allow(a)]|fn a(|x: f32,|) {}|fn b(|x: f32,|#[allow(a)]|y: f32,|) {}|#[allow(a)]|fn c(|x: f32,|z: f32,|) {}")], true),
            ("one more line between the two ends", &[("a.cs", "#pragma warning disable CS1|f(1);|#pragma warning restore CS1|h(3);")], &[("a.cs", "#pragma warning disable CS1|f(1);|g(2);|#pragma warning restore CS1|h(3);")], false),
            ("the line between the two ends is edited", &[("a.cs", "#pragma warning disable CS1|f(1);|#pragma warning restore CS1|h(3);")], &[("a.cs", "#pragma warning disable CS1|f(2);|#pragma warning restore CS1|h(3);")], false),
            ("the end moves over a checked line", &[("a.cs", "#pragma warning disable CS1|f(1);|#pragma warning restore CS1|h(3);")], &[("a.cs", "#pragma warning disable CS1|f(1);|h(3);|#pragma warning restore CS1")], true),
            ("many go and one line is edited", &[("a.py", many)], &[("a.py", &many.replace("  # noqa: F401", "").replace("x = 1", "x = 2"))], false),
            ("the same, and one more code", &[("a.py", many)], &[("a.py", &many.replace("  # noqa: F401", "").replace("x = 1", "x = 2").replace("E501", "E501, E502"))], true),
            ("many of the same code go and one line is edited", &[("a.py", same)], &[("a.py", &same.replace("  # noqa: E501|", "|").replace("x = 1", "x = 2"))], false),
            ("the same, and one more line with it", &[("a.py", same)], &[("a.py", &(same.replace("  # noqa: E501|", "|").replace("x = 1", "x = 2") + "|x = 3  # noqa: E501"))], true),
            ("all of them go, and a new line has it", &[("a.py", same)], &[("a.py", &(same.replace("  # noqa: E501", "") + "|x = 2  # noqa: E501"))], true),
            ("many ranges go and one line is edited", &[("a.py", &format!("{}x = 1  # pylint: disable=a", "# pylint: disable=a|f(1)|# pylint: enable=a|".repeat(17)))], &[("a.py", &format!("{}x = 2  # pylint: disable=a", "f(1)|".repeat(17)))], false),
            ("one comment becomes one for each code", &[("a.rs", "#[allow(a, b)]|fn a() {|x();|}")], &[("a.rs", "#[allow(a)]|#[allow(b)]|fn a() {|x();|}")], false),
            ("the same, and a new line", &[("a.rs", "#[allow(a, b)]|fn a() {|x();|}")], &[("a.rs", "#[allow(a)]|#[allow(b)]|fn a() {|x();|y();|}")], true),
            ("the codes go to two items with new lines", &[("a.rs", "#[allow(a, b)]|fn f() {|x();|y();|}")], &[("a.rs", "#[allow(a)]|fn a() {|x();|z(1);|}|#[allow(b)]|fn b() {|y();|z(2);|}")], true),
            ("the codes go to two ranges with new lines", &[("a.py", "# pylint: disable=a,b|f(1)|f(2)")], &[("a.py", "# pylint: disable=a|f(1)|g(1)|# pylint: enable=a|# pylint: disable=b|f(2)|g(2)")], true),
            ("the codes go to two items", &[("a.rs", "#[allow(a, b)]|fn a() {|x();|}")], &[("a.rs", "#[allow(a)]|fn a() {|x();|}|#[allow(b)]|fn b() {|y();|}")], true),
            ("a code that begins like another one, and a new line", &[("a.py", "# pylint: disable=c1,c10|f(1)")], &[("a.py", "# pylint: disable=c1,c10|f(1)|g(1)")], false),
            ("one for all codes becomes one for two of them, and a new line", &[("a.py", "# pylint: disable=all|f(1)")], &[("a.py", "# pylint: disable=a,b|f(1)|g(1)")], false),
            ("one for all codes becomes two with new lines", &[("a.py", "# pylint: disable=all|f(1)|f(2)")], &[("a.py", "# pylint: disable=a|f(1)|g(1)|# pylint: enable=a|# pylint: disable=b|f(2)|g(2)")], true),
            ("another spelling of the code", &[("a.cs", "#pragma warning disable 0168|class A { int a; }")], &[("a.cs", "#pragma warning disable CS0168|class A { int a; }")], false),
        ];
        for (name, before, after, blocks) in rows {
            let found = judge(&policy(""), &tree(before), &tree(after), &[]);
            assert_eq!(!found[0].is_empty(), blocks, "{name}: {found:?}");
        }
    }

    /// Each item is told as new code where it got more lines, and an ignore on another item is a new one.
    #[test]
    fn an_ignore_stays_with_its_item_on_one_line_or_several() {
        let rules = read(&Sources::from([(FILES[0].into(), b"schema = 2\nlanguages = \"auto\"\n".to_vec())])).unwrap().unwrap();
        let judged = |path, old: &str, new: &str| judge(&rules, &vec![(path, old.replace('|', "\n") + "\n")], &vec![(path, new.replace('|', "\n") + "\n")], &[]);
        let (allow, kt) = ("#[allow(dead_code)]|", "@Suppress(\"U\")|");
        let items = [
            ("a.rs", allow, "use a::{b, c};", "use a::{|b,|c,|};", "fn n() {}"),
            ("a.rs", allow, "fn a() { b(1) }", "fn a() {|b(1)|}", "fn n() {}"),
            ("a.rs", allow, "fn a(x: u8) -> u8 { x }", "fn a(|x: u8,|) -> u8 {|x|}", "fn n() {}"),
            ("a.kt", kt, "fun a(): Long = b.c()", "fun a(): Long {|return try {|b.c()|} catch (_: E) {|1L|}|}", "fun n() = 1"),
        ];
        for (path, mark, one, more, other) in items {
            let text = |item: &str| format!("{mark}{item}|{other}");
            let [blocks, told] = judged(path, &text(one), &text(more));
            assert!(blocks.is_empty() && told.len() == 1 && told[0].ends_with(" new"), "{more}: {blocks:?} {told:?}");
            assert_eq!(judged(path, &text(more), &text(one))[0], [""; 0], "{one}");
            // The code that the ignore gets here was checked before.
            let large = if path == "a.rs" { "fn big() {|x(1);|x(2);|}" } else { "fun big() {|x(1)|x(2)|}" };
            for (name, before, after) in [
                ("beside it", format!("{mark}{one}|{large}"), format!("{one}|{mark}{large}")),
                ("and the first one goes", format!("{mark}{one}|{large}"), format!("{mark}{large}")),
                ("and the first one is edited", format!("{mark}{one}|{large}"), format!("{more}|{mark}{large}")),
            ] {
                assert!(!judged(path, &before, &after)[0].is_empty(), "{one}: to a larger item, {name}");
            }
        }
        let around = judged("a.rs", &format!("{allow}fn a() {{}}|fn b() {{}}"), &format!("{allow}mod m {{|fn a() {{}}|fn b() {{}}|}}"));
        assert!(!around[0].is_empty(), "around more items");
    }

    #[test]
    fn a_new_range_is_told_once() {
        let judged = |before: &str, after: &str| judge(&policy(""), &vec![("a.cpp", before.into())], &vec![("a.cpp", after.into())], &[])[0].clone();
        let (code, on, off) = ("int a = f(1);\nint b = f(2);\n", "#pragma warning(disable: 2)\n", "#pragma warning(default: 2)\n");
        let new = judged(code, &format!("{on}{code}{off}"));
        assert!(new.len() == 1 && new[0].starts_with("ignored codes"), "{new:?}");
        let all = judge(&policy(""), &vec![("a.py", "f(1)\ng(2)\n".into())], &vec![("a.py", "# pylint: disable=all\nf(1)\ng(2)\n".into())], &[]);
        assert!(all[0].iter().all(|text| !text.starts_with("a.py")), "{all:?}");
        // An old one that ends later has no other finding.
        let later = judged(&format!("{on}int c;\n{off}{code}"), &format!("{on}int c;\n{code}{off}"));
        assert_eq!(later, ["a.cpp #pragma 2 +2"]);
    }

    /// Twice as many lines, files or codes take about twice the work.
    #[test]
    fn work_does_not_grow_with_the_square() {
        let rules = read(&Sources::from([(FILES[0].into(), b"schema = 2\nlanguages = \"auto\"\n".to_vec())])).unwrap().unwrap();
        let names: &'static [[String; 2]] = Box::leak((0..200).map(|i| [format!("a/f{i}.py"), format!("b/f{i}.py")]).collect::<Vec<_>>().into_boxed_slice());
        let one = |path: &'static str, n: usize, line: &dyn Fn(usize) -> String| -> Tree { vec![(path, (0..n).map(line).collect())] };
        let files = |n: usize, side: usize, text: &dyn Fn(usize) -> String| -> Tree { names[..n].iter().enumerate().map(|(i, name)| (name[side].as_str(), text(i))).collect() };
        type Trees<'a> = &'a dyn Fn(usize) -> [Tree; 2];
        let shapes: [(&str, Trees<'_>); 7] = [
            ("copies of one function", &|n| [vec![("a.py", copies(n, ""))], vec![("b.py", copies(n + 1, "").replace("total", "all_"))]]),
            ("equal files move", &|n| [files(n, 0, &|_| "x = 1\n".into()), files(n, 1, &|_| "x = 1\n".into())]),
            ("files move and get a line", &|n| [files(n, 0, &|i| format!("x = {i}\ny = 1  # noqa: E{i}\n")), files(n, 1, &|i| format!("x = {i}\ny = 1  # noqa: E{i}\nz = 1\n"))]),
            ("each line has another code", &|n| [one("a.py", n, &|i| format!("x{i} = 1  # noqa: E{i}\n")), one("a.py", n, &|i| format!("x{i} = 1  # noqa: F{i}\n"))]),
            ("each line is edited", &|n| [one("a.py", n, &|i| format!("x{i} = 1  # noqa: E1\n")), one("a.py", n, &|i| format!("x{i} = 2  # noqa: E1\n"))]),
            ("narrow ones below a wide one", &|n| [("", "x();\n"), ("y();\n", "x();\n")].map(|(first, last)| vec![("a.js", format!("/* eslint-disable */\n{first}{}{last}", (0..n).map(|i| format!("// eslint-disable-next-line r{i}\nf({i});\n")).collect::<String>()))])),
            ("items with ignores", &|n| [1, 2].map(|k| one("a.rs", n, &|i| format!("#[allow(dead_code)]\nfn f{i}() {{\ng({k});\n}}\n")))),
        ];
        for (name, trees) in shapes {
            let work = |n| {
                let [before, after] = trees(n);
                let (before, after) = (scan(&before, &rules, &[]), scan(&after, &rules, &[]));
                super::super::ignores::LOOKED.set(0);
                rises(&before, &after, &rules).unwrap();
                super::super::ignores::LOOKED.get()
            };
            let (small, large) = (work(50), work(200));
            assert!(small > 0 && large < small * 6, "{name}: {small} for 50, {large} for 200");
        }
    }

    /// Narrow ignores in place of a wide one.
    #[test]
    fn a_wide_ignore_makes_room_for_no_more_narrow_ones_than_it_had_lines() {
        // The beginning and the end of the wide one, what it is around, and a narrow one before its line.
        let forms = [
            (["a.js", "b.js"], ["/* eslint-disable no-console */\n", "/* eslint-enable no-console */\n"], ["", ""], "// eslint-disable-next-line no-console\n"),
            (["all.js", "b.js"], ["/* eslint-disable */\n", "/* eslint-enable */\n"], ["", ""], "// eslint-disable-next-line no-console\n"),
            (["a.cpp", "b.cpp"], ["#pragma warning(disable: 2)\n", "#pragma warning(default: 2)\n"], ["", ""], "#pragma warning(suppress: 2)\n"),
            (["nolint.cpp", "b.cpp"], ["// NOLINTBEGIN(a)\n", "// NOLINTEND(a)\n"], ["", ""], "// NOLINTNEXTLINE(a)\n"),
            (["a.rs", "b.rs"], ["#[allow(clippy::a)]\n", ""], ["fn g() {\n", "}\n"], "#[allow(clippy::a)]\n"),
        ];
        for ([path, moved], [on, off], [head, tail], narrow) in forms {
            let code = |names: &str| names.split_whitespace().map(|name| match name.strip_prefix('!') {
                Some(name) => format!("{narrow}f({name});\n"),
                None => format!("f({name});\n"),
            }).collect::<String>();
            let end = if path == "a.rs" { "fn h() {\nf(9);\n}\n" } else { "f(9);\n" };
            let old = |names: &str| format!("{on}{head}{}{tail}{off}{end}", code(names));
            let found = |to, before: &str, after: &str| judge(&policy(""), &vec![(path, old(before))], &vec![(to, format!("{head}{}{tail}{end}", code(after)))], &[])[0].len();
            for (before, after) in [("1 2 3", "!1 !2 !3"), ("1 2 3", "!1 !3 2"), ("1 2 3", "!2"), ("1 1 3", "!1 !1 !3"), ("1 2 3", "!3 !2 !1"), ("1 2 3", "4 !1 !2 5 !3")] {
                assert_eq!(found(path, before, after), 0, "{path}: {before} to {after}");
                assert_eq!(found(moved, before, after), 0, "{path}: {before} to {after} in a moved file");
            }
            for (before, after) in [("1 2 3", "!1 !2 !3 !1"), ("1 2 3", "!1 !1 !1"), ("1 2 3", "!1 !1"), ("1 1 3", "!1 !1 !1"), ("1 2 3", "!1 !2 !3 !4"), ("1 2 3", "!1 !2 !3 !9"), ("1 2 3", "!9 !1")] {
                assert!(found(path, before, after) > 0, "{path}: {before} to {after}");
                assert!(found(moved, before, after) > 0, "{path}: {before} to {after} in a moved file");
            }
        }
        // A wide one that got shorter uses up its own lines. Two codes on one line have a place each.
        let found = |before: &str, after: &str| judge(&policy(""), &vec![("a.js", before.into())], &vec![("a.js", after.into())], &[])[0].len();
        let (on, off, next) = ("/* eslint-disable a, b */\n", "/* eslint-enable a, b */\n", "// eslint-disable-next-line");
        let old = format!("{on}f(1);\nf(2);\nf(3);\n{off}");
        assert_eq!(found(&old, &format!("{on}f(1);\nf(2);\n{off}{next} a, b\nf(3);\n")), 0);
        assert!(found(&old, &format!("{on}f(1);\nf(2);\n{off}{next} a, b\nf(1);\n")) > 0);
        assert_eq!(found(&old, &format!("{next} a, b\nf(1);\n{next} b\nf(2);\n{next} a\nf(3);\n")), 0);
        assert!(found(&old, &format!("{next} a, b\nf(1);\n{next} b\nf(1);\n")) > 0);
    }

    #[test]
    fn a_range_is_known_in_a_block_in_a_header_and_under_a_new_name() {
        let reach = |before: Tree, after: Tree| judge(&policy(""), &before, &after, &[])[0].clone();
        let one = |path, text: &str| vec![(path, text.to_owned())];
        let block = "def f():\n    if a:\n        # pylint: disable=x\n        b()\n    c()\n    d()\n\n\ndef g():\n    e()\n";
        let whole = block.replace("    if a:\n        # pylint: disable=x\n", "    # pylint: disable=x\n    if a:\n");
        // `if a:`, `c()` and `d()`, but nothing of `g`.
        assert_eq!(reach(one("a.py", block), one("a.py", &whole)), ["a.py pylint x +3"]);
        assert_eq!(reach(one("a.py", &whole), one("a.py", block)), [""; 0]);
        let push = "#pragma GCC diagnostic push\n#pragma GCC diagnostic ignored \"-Wx\"\n";
        let pop = "#pragma GCC diagnostic pop\n";
        let header = format!("{push}#include \"a.h\"\n{pop}#include \"b.h\"\nint c;\n");
        let more = format!("{push}#include \"a.h\"\n#include \"b.h\"\n{pop}int c;\n");
        assert_eq!(reach(one("a.cpp", &header), one("a.cpp", &more)), ["a.cpp #pragma-diagnostic -Wx +1"]);
        assert_eq!(reach(one("a.cpp", &header), one("b.cpp", &more)), ["b.cpp #pragma-diagnostic -Wx +1"], "renamed");
        assert_eq!(reach(one("a.cpp", &header), one("b.cpp", &header)), [""; 0]);
        // Ruff ends only the last one with the same list, pylint all.
        let nested = |tool: &str, end: &str| format!("# {tool}\nx()\n{end}a()\n# {tool}\nb()\n# {}\nc()\n", tool.replace("disable", "enable"));
        for (tool, found) in [("ruff: disable[A1]", vec!["a.py ruff: noqa A1 +2"]), ("pylint: disable=x", vec!["a.py pylint x +1"])] {
            let end = format!("# {}\n", tool.replace("disable", "enable"));
            assert_eq!(reach(one("a.py", &nested(tool, &end)), one("a.py", &nested(tool, ""))), found, "{tool}");
        }
        // New code is told and does not block, also where code outside of it went away.
        let (f, g) = ("void f() {\n  f1();\n}\n", "void g() {\n  g1();\n}\n");
        let before = format!("{push}{f}{pop}{g}int c;\n");
        assert_eq!(reach(one("a.cpp", &before), one("a.cpp", &format!("{push}{f}void h() {{\n  h1();\n}}\n{pop}int c;\n"))), [""; 0]);
        // An end counts only where the compiler reads it whenever it reads the beginning.
        let around = |condition: &str, text: &str| format!("#if {condition}\n{text}#endif\n");
        let closed = |begin: &str, end: &str| one("a.cpp", &format!("{begin}{f}{end}{g}"));
        // Without what the numbers say about a second or an open one.
        let reach_of = |after: Tree| reach(closed(push, pop), after).into_iter().filter(|anchor| anchor.contains("-Wx")).collect::<Vec<_>>();
        assert_eq!(reach_of(closed(push, &around("0", pop))), ["a.cpp #pragma-diagnostic -Wx +3"]);
        let gcc = "defined(__GNUC__)";
        assert_eq!(reach_of(closed(&around(gcc, push), &around(gcc, pop))), [""; 0]);
        assert_eq!(reach_of(closed(&around(gcc, push), pop)), [""; 0]);
        let both = |text: &str| format!("#if A\n{text}#else\n{text}#endif\n");
        assert_eq!(reach_of(closed(&both(push), &both(pop))), [""; 0]);
        // The second one is new. Only if it goes on to the end of the file, it is a wide one.
        for (end, is_wide) in [(both(pop), false), (around("A", pop), true)] {
            let found = reach(closed(push, pop), closed(&both(push), &end));
            assert!(found.iter().any(|text| text == "ignored codes cpp +1"), "{found:?}");
            assert_eq!(found.iter().any(|text| text == "wide ignores cpp +1"), is_wide, "one of two stays: {found:?}");
        }
    }

    /// Python code with `comments` behind its lines.
    fn ignores(comments: &[&str]) -> String {
        comments.iter().map(|comment| format!("x = 1  # {comment}\n")).collect()
    }

    const COPIED: &str = "    total = 0\n    for row in rows:\n        if row.kind == 'a' and row.size > 10:\n            total += row.size * row.price\n        \
        elif row.kind == 'b':\n            total -= row.discount(total, row.size)\n        else:\n            log.warning('unknown %s', row.kind)\n    \
        result = finish(total, len(rows), max(rows))\n    if result is None:\n        raise ValueError(total)\n    return result\n";

    fn copies(n: usize, extra: &str) -> String {
        (0..n).map(|i| format!("def f{i}(rows, log):\n{extra}{}{COPIED}\n", COPIED.replace("return result", "log.info(result)").repeat(3))).collect()
    }

    /// Before, after, and the findings that block. The number is that of the example in the law.
    fn check(number: &str, setting: &str, before: Tree, after: Tree, expected: &[&str]) {
        let [found, _] = judge(&policy(setting), &before, &after, &[]);
        assert_eq!(found, expected, "{number}");
    }

    #[test]
    fn long_files_are_counted_in_marks_above_the_limit() {
        let one = |path, n| vec![(path, lines(n))];
        let two = |a, b| vec![("a.py", lines(a)), ("b.py", lines(b))];
        check("16", "", two(2501, 1), two(2499, 4999), &["long files python +10"]);
        // What one file lost pays for no line of another one, and two long halves are one long file more.
        check("17", "", two(2501, 1), two(2499, 2750), &["long files python +1"]);
        check("18", "", two(2600, 2600), one("a.py", 5200), &["long files python +10"]);
        check("19", "", one("a.py", 4960), two(2505, 2505), &["long files python +1"]);
        check("19 short", "", one("a.py", 4960), two(2480, 2480), &[]);
        check("20", "", one("a.py", 2600), one("a.py", 2740), &[]);
        check("21", "", one("a.py", 2740), one("a.py", 2760), &[]);
        check("22", "", one("a.py", 2490), one("a.py", 2510), &["long files python +1"]);
        check("23", "", one("a.py", 2400), one("a.py", 2500), &[]);
        check("24", "", one("test_x.py", 4149), one("test_x.py", 4500), &[]);
        check("25", "", one("a.py", 2600), one("core/a.py", 2600), &[]);
        check("32", "size.fail_lines = 5", one("a.py", 5), one("a.py", 6), &["long files python +1"]);
        check("limit 1", "size.fail_lines = 1", one("a.py", 1), one("a.py", 3), &["long files python +2"]);
        for (n, limit, expected) in [(2500, 2500, 0), (2501, 2500, 1), (2750, 2500, 1), (2751, 2500, 2), (9, 5, 4), (u32::MAX, 1, u32::MAX - 1)] {
            assert_eq!(over(n, limit), u64::from(expected), "{n} {limit}");
        }
    }

    #[test]
    fn a_file_that_was_too_long_may_grow_a_little_and_all_of_them_together_no_more() {
        let py = |files: &[(&'static str, usize)]| files.iter().map(|(path, n)| (*path, lines(*n))).collect::<Tree>();
        let judged = |before: &[(&'static str, usize)], after: &[(&'static str, usize)]| judge(&policy(""), &py(before), &py(after), &[]);
        for (before, after) in [(2600, 2849), (3000, 3001), (2501, 2750), (9000, 9249)] {
            assert_eq!(judged(&[("a.py", before)], &[("a.py", after)]), [vec![], vec!["a.py warn".to_owned()]], "{before} to {after}");
        }
        type Side<'a> = &'a [(&'static str, usize)];
        let rows: [(&str, Side<'_>, Side<'_>, &[&str]); 12] = [
            ("one line more", &[("a.py", 2600)], &[("a.py", 2850)], &["long files python +1"]),
            ("a new file", &[("a.py", 2600)], &[("a.py", 2600), ("b.py", 2501)], &["long files python +1"]),
            ("a short file", &[("a.py", 2600), ("b.py", 2499)], &[("a.py", 2600), ("b.py", 2501)], &["long files python +1"]),
            ("a short file, and a long one gets shorter", &[("a.py", 2600), ("b.py", 2499), ("c.py", 2800)], &[("a.py", 2760), ("b.py", 2501), ("c.py", 2760)], &["long files python +1"]),
            // Each one stays below 250 lines, and no mark or only one is new.
            ("spread over files", &[("a.py", 2600), ("b.py", 2600), ("c.py", 2600)], &[("a.py", 2690), ("b.py", 2690), ("c.py", 2690)], &["long files python +270 lines"]),
            ("spread over files and marks", &[("a.py", 2740), ("b.py", 2600)], &[("a.py", 2865), ("b.py", 2725)], &["long files python +1"]),
            ("spread over languages", &[("a.py", 2740), ("a.rs", 2740)], &[("a.py", 2865), ("a.rs", 2865)], &["long files python +1", "long files rust +1"]),
            ("a repair in one language pays for no other", &[("a.py", 2740), ("a.rs", 2990)], &[("a.py", 2990), ("a.rs", 2510)], &["long files python +1"]),
            ("code moves from one long file to another", &[("a.py", 3000), ("b.py", 2600)], &[("a.py", 2600), ("b.py", 3100)], &["long files python +2"]),
            ("a long file gets a new name and a line", &[("a.py", 2740)], &[("core/a.py", 2760)], &[]),
            ("a line that another file lost pays for no 499", &[("a.py", 2501), ("b.py", 2501)], &[("a.py", 2500), ("b.py", 3000)], &["long files python +1"]),
            ("a new name does not hide more", &[("a.py", 2740)], &[("core/a.py", 2990)], &["long files python +1"]),
        ];
        for (name, before, after, expected) in rows {
            assert_eq!(judged(before, after)[0], expected, "{name}");
        }
    }

    /// Lines that no other name has.
    fn own(name: &str, lines: std::ops::Range<usize>) -> String {
        lines.map(|i| format!("{name}{i} = {i}\n")).collect()
    }

    #[test]
    fn a_split_file_has_each_of_its_lines_once() {
        let split = |name, all, (rest, new): (_, std::ops::Range<_>), expected: &[&str]| {
            check(name, "", vec![("a.py", own("a", 0..all))], vec![("a.py", own("a", 0..rest)), ("b.py", own("a", new))], expected);
        };
        split("a short rest stays behind", 5400, (400, 400..5400), &[]);
        split("a large rest stays behind, and the new file has all lines", 5000, (2499, 2499..7499), &["long files python +9"]);
        split("without the rest the new one is a short file", 2600, (1299, 1299..3901), &["long files python +1"]);
        split("both are long", 8000, (2700, 2700..8000), &["long files python +12"]);
    }

    #[test]
    fn a_place_in_a_circle_and_a_length_go_to_no_other_file() {
        let long = || vec![("a.py", own("a", 0..2600)), ("b.py", own("b", 0..5))];
        check("a long file replaces a short one", "", long(), vec![("b.py", own("a", 0..2600))], &["long files python +1"]);
        check("a short file replaces a long one that moves, and grows", "", long(), vec![("a.py", own("b", 0..5) + &own("c", 0..2600)), ("c.py", own("a", 0..2600))], &["long files python +1"]);
        let equal = |old, new, own: &str| lines(old) + &own.repeat(new);
        let gone = || vec![("a.py", lines(2700))];
        check("one equal line of many lends no length", "", gone(), vec![("b.py", equal(1, 2699, "b = 2\n"))], &["long files python +1"]);
        check("nor do less than half of them", "", gone(), vec![("b.py", equal(1300, 1400, "b = 2\n"))], &["long files python +1"]);
        check("a file of equal lines moves", "", gone(), vec![("b.py", equal(2700, 1, "b = 2\n"))], &[]);
        check("one text more for many equal lines", "", gone(), vec![("b.py", equal(2600, 1, "b = 2\nc = 3\nd = 4\n"))], &[]);
        let one = |name: &str, imported: &str| format!("import {imported}\n{}", own(name, 0..9));
        let free = |name: &str| own(name, 0..9);
        let circle = |more: Tree| [vec![("a.py", one("a", "b")), ("b.py", one("b", "a")), ("c.py", free("c"))], more].concat();
        let taken = |more: Tree| [vec![("a.py", one("a", "b2")), ("b2.py", one("b", "b")), ("b.py", one("c", "a"))], more].concat();
        let [grew, joined] = [&["python:root::b2"], &["python:root::n"]];
        check("a file from outside takes the name of a member", "", circle(vec![]), taken(vec![]), grew);
        check("and leaves a stub", "", circle(vec![]), taken(vec![("c.py", "y = 1\n".into())]), grew);
        check("and another one takes its own name", "", circle(vec![("d.py", free("d"))]), taken(vec![("c.py", free("d"))]), grew);
        let twins = |edit: &str| ["e.py", "f.py"].map(|path| (path, free("c") + edit)).to_vec();
        check("and has twins", "", circle(twins("")), taken(twins("z = 1\n")), grew);
        check("new code takes the name", "", circle(vec![]), vec![("a.py", one("a", "b2")), ("b2.py", one("b", "b")), ("b.py", one("n", "a")), ("c.py", free("c"))], grew);
        check("the member is longer than before", "", circle(vec![]), vec![("a.py", one("a", "b2")), ("b2.py", one("b", "b") + &own("p", 0..12)), ("b.py", one("c", "a"))], grew);
        check("a new module joins", "", circle(vec![]), vec![("a.py", one("a", "b")), ("b.py", one("b", "n")), ("n.py", one("n", "a")), ("c.py", free("c"))], joined);
        check("two members change their names", "", circle(vec![]), vec![("a.py", one("b", "b")), ("b.py", one("a", "a")), ("c.py", free("c"))], &[]);
        check("the name is taken, and the circle did not grow", "", circle(vec![]), vec![("a.py", one("a", "b2")), ("b2.py", one("b", "a")), ("b.py", free("c"))], grew);
        check("a member is split", "", circle(vec![]), vec![("a.py", one("a", "b")), ("b.py", "import a\nimport b2\nb0 = 0\nb1 = 1\n".into()), ("b2.py", format!("import a\n{}", own("b", 2..9))), ("c.py", free("c"))], grew);
        // Whatever becomes of an old member, its place in the circle is no other one's.
        let next = || vec![("a.py", one("a", "n")), ("n.py", one("n", "a"))];
        let with = |more: Tree| [next(), more].concat();
        check("a member is deleted", "", circle(vec![]), next(), joined);
        check("and has another name now", "", circle(vec![]), with(vec![("x.py", free("b"))]), joined);
        check("and is a test now", "", circle(vec![]), with(vec![("tests/b.py", free("b"))]), joined);
        check("nothing is left of it", "", circle(vec![]), with(vec![("b.py", String::new())]), joined);
        check("another one took its code", "", circle(vec![]), vec![("a.py", one("a", "n") + &free("b")), ("n.py", one("n", "a"))], joined);
        let three = || vec![("a.py", one("a", "b")), ("b.py", one("b", "c")), ("c.py", one("c", "a"))];
        check("one of three is deleted", "", three(), vec![("a.py", one("a", "b")), ("b.py", one("b", "n")), ("n.py", one("n", "a"))], joined);
        check("one of three is deleted, and no other one comes", "", three(), vec![("a.py", one("a", "b")), ("b.py", one("b", "a"))], &[]);
        check("a file from outside is added to the member", "", circle(vec![]), vec![("a.py", one("a", "b2")), ("b2.py", one("n", "b")), ("b.py", one("b", "a") + &free("c"))], grew);
        check("and the member moves with it", "", circle(vec![]), vec![("a.py", one("a", "b2")), ("b2.py", one("b", "b") + &free("c")), ("b.py", "import a\n".into())], grew);
    }

    #[test]
    fn a_long_file_that_grows_is_told() {
        let two = |a, b| vec![("a.py", lines(a)), ("b.py", lines(b))];
        let warned = |before, after| judge(&policy(""), &before, &after, &[]);
        let nothing: [Vec<String>; 2] = Default::default();
        assert_eq!(warned(two(2501, 2501), two(2500, 2700)), [vec![], vec!["b.py warn".to_owned()]], "31");
        assert_eq!(warned(two(2501, 1), two(2501, 1300))[1], ["b.py warn"]);
        assert_eq!(warned(two(2501, 1), two(2400, 1200)), nothing);
        assert_eq!(warned(vec![("a.py", lines(2400))], vec![("core/a.py", lines(2400))]), nothing);
        assert_eq!(warned(vec![("a.py", lines(2600))], vec![("core/a.py", lines(2600))]), nothing);
    }

    #[test]
    fn a_test_file_that_code_imports_counts_as_code() {
        let after = vec![("a.py", imports(9, &["test_helpers"])), ("test_helpers.py", lines(5000))];
        let before = vec![("a.py", lines(9))];
        assert_eq!(judge(&policy(""), &before, &after, &["test_helpers.py"])[0], ["long files python +10"], "30");
        assert!(judge(&policy(""), &before, &after, &[])[0].is_empty());
    }

    #[test]
    fn ignores_are_counted_by_code_and_by_reach() {
        let python = |comments: &[&str]| vec![("a.py", ignores(comments))];
        let two = |a: &[&str], b: &[&str]| vec![("a.py", ignores(a)), ("b.py", ignores(b))];
        let rust = |attribute: &str| vec![("src/a.rs", format!("{attribute}\nfn f() {{}}\n"))];
        let (type_ignore, e501) = ("type: ignore[arg-type]", "noqa: E501");
        check("26", "", two(&["x"], &["x"]), two(&[type_ignore], &["x"]), &["ignored codes python +1"]);
        check("27", "", two(&[e501], &["x"]), two(&["x"], &[e501]), &["ignored codes python +1"]);
        check("28", "", python(&[e501]), python(&["noqa"]), &["wide ignores python +1"]);
        check(
            "29",
            "",
            vec![("test_t.py", ignores(&[e501; 5])), ("auth.py", ignores(&["x"]))],
            vec![("auth.py", ignores(&["noqa: S603"; 5]))],
            &["ignored codes python +5"],
        );
        check("30", "", python(&[e501]), python(&["noqa: S603"]), &["ignored codes python +1"]);
        check("N24", "", python(&[e501]), python(&["noqa: E501,S603"]), &["ignored codes python +1"]);
        check("N25", "", rust("#[allow(dead_code)]"), rust("#[allow(warnings)]"), &["wide ignores rust +1"]);
        // One code in the whole file becomes every code in the whole file.
        let all = |code: &str| rust(&format!("#![allow({code})]"));
        check("whole file", "", all("dead_code"), all("warnings"), &["wide ignores rust +1"]);
        let mypy = |rest: &str| vec![("a.py", format!("# mypy: {rest}\nx = 1\n"))];
        check("whole file, python", "", mypy("disable-error-code=misc"), mypy("ignore-errors"), &["wide ignores python +1"]);
        // A group of codes becomes a larger one or all of them. Less is no news.
        let noqa = |code: &str| python(&[&format!("noqa: {code}")]);
        let on = |code: &str| rust(&format!("#[allow({code})]"));
        for (old, new) in [("clippy::style", "warnings"), ("clippy::style", "clippy::all"), ("clippy::all", "warnings"), ("unused", "warnings")] {
            check(new, "", on(old), on(new), &["wider ignores rust +1"]);
            check(old, "", on(new), on(old), &[]);
        }
        check("whole group", "", on("unused"), all("warnings"), &["wide ignores rust +1", "wider ignores rust +1"]);
        check("other group", "", on("unused"), on("clippy::style"), &["wide ignores rust +1", "ignored codes rust +1"]);
        check("prefix", "", noqa("E501"), noqa("E5"), &["wider ignores python +1"]);
        check("prefix back", "", noqa("E5"), noqa("E501"), &[]);
        check("letter", "", noqa("E501"), noqa("E"), &["wide ignores python +1"]);
        check("letter to all", "", noqa("E"), python(&["noqa"]), &["wider ignores python +1"]);
        check("moved", "", two(&["noqa: E"], &["noqa"]), two(&["noqa"], &["noqa: E"]), &["wider ignores python +1"]);
        let cpp = |comment: &str| vec![("a.cpp", format!("int a; // {comment}\n"))];
        check("glob", "", cpp("NOLINT(bugprone-a*)"), cpp("NOLINT(bugprone-*)"), &["wider ignores cpp +1"]);
        // Below this one is no code.
        check("glob over nothing", "", cpp("NOLINT(bugprone-a*)"), cpp("NOLINTNEXTLINE(bugprone-*)"), &[]);
        check("glob to all", "", cpp("NOLINT(bugprone-*)"), cpp("NOLINT"), &["wider ignores cpp +1"]);
        check("glob back", "", cpp("NOLINT"), cpp("NOLINT(bugprone-*)"), &[]);
        // A repair elsewhere makes no room for it.
        check("room", "", two(&["noqa: E", "noqa: E1"], &["noqa"]), two(&["noqa"], &["x"]), &["wider ignores python +1"]);
        check("no room", "", two(&["noqa: E"], &["type: ignore"]), two(&["noqa"], &["x"]), &["wider ignores python +1"]);
        check("N26", "", rust("#[allow(dead_code)]"), rust("#[expect(dead_code)]"), &[]);
        check("N27", "", rust("#![allow(dead_code)]"), rust("#[allow(dead_code)]"), &[]);
        check("N27 back", "", rust("#[allow(dead_code)]"), rust("#![allow(dead_code)]"), &["wide ignores rust +1"]);
        // Each language has numbers of its own.
        check("port", "", python(&[e501]), rust("#[allow(dead_code)]"), &["ignored codes rust +1"]);
        // A new name is no news, also with a new line. In a new file beside the old one they are told.
        let told = |before: Tree, after: Tree| judge(&policy(""), &before, &after, &[]);
        let text = ignores(&[e501, type_ignore]);
        assert_eq!(told(vec![("a.py", text.clone())], vec![("core/b.py", format!("{text}y = 2\n"))]), [Vec::<String>::new(), vec![]]);
        let rest = "x = 1\ny = 2\nz = 3\n";
        assert_eq!(told(vec![("a.py", format!("{rest}{text}"))], vec![("a.py", rest.into()), ("b.py", text.clone())]), [vec![], vec!["ignored codes python moved".to_owned()]]);
    }

    /// Each file is its path and its text, a line per `|`.
    #[test]
    fn an_ignore_stands_only_for_one_of_its_line_or_of_its_file() {
        type Side<'a> = &'a [(&'static str, &'a str)];
        let tree = |side: Side<'_>| side.iter().map(|(path, text)| (*path, text.replace('|', "\n") + "\n")).collect::<Tree>();
        let code = "a = 1|b = 2|c = 3|d = 4";
        let long = &format!("{code}|import os  # noqa: F401");
        let edited = &format!("{long}|e = 5");
        let two = "#[allow(dead_code)]|fn a() {|x(1);|}|#[allow(dead_code)]|fn b() {|y(1);|}";
        let clean = "#[allow(unused_must_use)]|fn clean() {|remove(1);|}";
        let rows: [(&str, Side<'_>, Side<'_>, &[&str]); 18] = [
            ("paid by another file", &[("a.py", "import os  # noqa: F401"), ("b.py", "y = 1")], &[("a.py", "x = 1"), ("b.py", "import re  # noqa: F401")], &["ignored codes python +1"]),
            ("a copy stays", &[("a.py", "import os  # noqa: F401"), ("b.py", "y = 1")], &[("a.py", "import os"), ("b.py", "import os  # noqa: F401")], &["ignored codes python +1"]),
            ("a line moves", &[("a.py", long)], &[("a.py", code), ("b.py", "import os  # noqa: F401")], &[]),
            ("it moves twice", &[("a.py", long)], &[("a.py", code), ("b.py", "import os  # noqa: F401"), ("c.py", "import os  # noqa: F401")], &["ignored codes python +1"]),
            ("a closing bracket is no code", &[("a.py", "f(|)  # noqa: E1"), ("b.py", "x = 1")], &[("a.py", "x = 1"), ("b.py", "g(|)  # noqa: E1")], &[]),
            ("a function moves", &[("src/a.rs", two)], &[("src/a.rs", &two[..36]), ("src/b.rs", &two[36..])], &[]),
            ("other attributes", &[("src/a.rs", "#[allow(dead_code)]|#[inline]|fn a() {}|fn c() {}|fn d() {}|fn e() {}")], &[("src/a.rs", "fn c() {}|fn d() {}|fn e() {}"), ("src/b.rs", "#[allow(dead_code)]|#[inline]|fn b() {}")], &["ignored codes rust +1"]),
            ("another function", &[("src/a.rs", clean), ("src/b.rs", "fn a() {}")], &[("src/a.rs", "fn clean() {|remove(1)?;|}"), ("src/b.rs", "#[allow(unused_must_use)]|fn save() {|write(1);|}")], &["ignored codes rust +1"]),
            ("a new name", &[("a.py", long)], &[("b.py", edited)], &[]),
            ("a new name, the old one has other code", &[("a.py", &format!("# ruff: noqa: E501|{long}"))], &[("b.py", &format!("# ruff: noqa: E501|{edited}")), ("a.py", "import b")], &[]),
            ("two new names", &[("a.py", &format!("# ruff: noqa: E501|{long}"))], &[("b.py", &format!("# ruff: noqa: E501|{long}")), ("c.py", &format!("# ruff: noqa: E501|{code}"))], &["wide ignores python +1", "ignored codes python +1"]),
            ("a made-up code", &[("a.py", "x = 1  # noqa: ZZZ998")], &[("a.py", "x = y  # noqa: F821")], &["ignored codes python +1"]),
            ("another tool", &[("a.py", "x = 1  # noqa: E501")], &[("a.py", "x = 1  # type: ignore[misc]")], &["ignored codes python +1"]),
            ("two codes for all", &[("a.py", "x = 1  # noqa")], &[("a.py", "x = 1  # noqa: E501, F401")], &[]),
            ("two lines for all", &[("a.py", "x = 1  # noqa|y = 1")], &[("a.py", "x = 1  # noqa: E501|y = 1  # noqa: E501")], &["ignored codes python +1"]),
            ("lines for a file", &[("a.py", "# ruff: noqa: E501|x = 1|y = 1")], &[("a.py", "x = 1  # noqa: E501|y = 1  # noqa: E501")], &[]),
            ("lines beside a file", &[("a.py", "# ruff: noqa: E501|x = 1|y = 1")], &[("a.py", "# ruff: noqa: E501|x = 1  # noqa: E501|y = 1")], &["ignored codes python +1"]),
            ("a file for a line", &[("a.py", "x = 1  # noqa: E501|y = 1")], &[("a.py", "# ruff: noqa: E501|x = 1|y = 1")], &["wide ignores python +1"]),
        ];
        for (name, before, after, expected) in rows {
            check(name, "", tree(before), tree(after), expected);
        }
    }

    /// Each file is its path and its text, a line per `|`.
    #[test]
    fn an_ignore_of_an_item_covers_its_lines_and_no_checked_ones() {
        type Side<'a> = &'a [(&'static str, &'a str)];
        let rules = read(&Sources::from([(FILES[0].into(), b"schema = 2\nlanguages = \"auto\"\n".to_vec())])).unwrap().unwrap();
        let tree = |side: Side<'_>| side.iter().map(|(path, text)| (*path, text.replace('|', "\n") + "\n")).collect::<Tree>();
        let (allow, kt, cs) = ("#[allow(dead_code)]", "@Suppress(\"U\")", "[SuppressMessage(\"X\", \"C1\")]");
        // The item with an ignore, a member that has it instead, and the lines that fall silent when it moves up.
        let items = [
            ("a.rs", allow, "impl<T> S<T> where T: A, u8: B {", "fn a() {}", "fn b() {}", "}", "allow dead_code"),
            ("a.rs", allow, "pub mod m {", "fn a() {}", "const B: [u8; 1] = { [1] };", "}", "allow dead_code"),
            ("a.rs", allow, "#[inline]|trait T: A<B = u8> {", "fn a() {}", "fn b() {}", "}", "allow dead_code"),
            ("a.kt", kt, "class A(|val x: Int|) : B(), C {", "fun a() = x()", "fun b() = y()", "}", "Suppress U"),
            ("a.kt", kt, "class A<T>|@Inject constructor(|val x: Int|) : B() {", "fun a() = x()", "fun b() = y()", "}", "Suppress U"),
            ("a.kt", kt, "internal object A|: B<C, D> {", "val a: Int|get() = 1", "val b = 2", "}", "Suppress U"),
            ("a.cs", cs, "class A : B, C {", "void A1() {}", "int B1 { get; } = 1;", "}", "SuppressMessage C1"),
            ("a.wgsl", "@diagnostic(off, a.b)", "@fragment|fn a(x: vec2<f32>) -> vec4<f32> {", "if (x.x < 1) { b(); } else { c(); }", "for (var i = 0; i < 4; i++) { d(); }", "}", "diagnostic a.b"),
        ];
        for (path, mark, head, one, two, end, what) in items {
            let text = |head: &str, one: &str| format!("{head}|{one}|{two}|{end}");
            let judged = |old: &str, new: &str| judge(&rules, &tree(&[(path, old)]), &tree(&[(path, new)]), &[]);
            let (up, down) = (text(&format!("{mark}|{head}"), one), text(head, &format!("{mark}|{one}")));
            let [blocks, _] = judged(&down, &up);
            assert!(blocks.len() == 1 && blocks[0].starts_with(&format!("{path} {what} +")), "{head}: up {blocks:?}");
            assert_eq!(judged(&up, &down)[0], [""; 0], "{head}: down");
            let both = format!("{head}|{mark}|{one}|{mark}|{two}|{end}");
            assert_eq!(judged(&up, &both)[0], [""; 0], "{head}: to each one inside");
            assert_eq!(judged(&up, &format!("{both}|{mark}|{}", if path.ends_with("kt") { "fun n() = 1" } else { "void n() {}" }))[0].len(), 1, "{head}: and one outside");
            // Behind the item nothing is silent, and new code inside is told.
            let behind = format!("{up}|{}", if path.ends_with("kt") { "fun n() = 1" } else { "void n() {}" });
            assert_eq!(judged(&up, &behind), [vec![], vec![]] as [Vec<String>; 2], "{head}: behind");
            let [blocks, told] = judged(&up, &text(&format!("{mark}|{head}"), &format!("{one}|{}", if path.ends_with("kt") { "fun n() = 1" } else { "void n() {}" })));
            assert_eq!((blocks, told), (vec![], vec![format!("{path} {what} +1 new")]), "{head}: new code");
        }
        let listed = |list: &str| format!("[{list}SuppressMessage(\"c\", \"CA1\")]|class A {{}}");
        let shader = "fn a() {|f(1);|}|fn b() {|f(2);|}";
        let marked = |name: &str, mark: &str| shader.replace(name, &format!("{mark}{name}"));
        let on_a = marked("fn a", "@diagnostic(off, x)|");
        let rows: [(&str, Side<'_>, Side<'_>, &[&str]); 14] = [
            ("to another function", &[("a.wgsl", &on_a)], &[("a.wgsl", &marked("fn b", "@diagnostic(off, x)|"))], &["a.wgsl diagnostic x +2"]),
            ("on several lines", &[("a.wgsl", &on_a)], &[("a.wgsl", &marked("fn b", "@diagnostic(|off,|x,|)|"))], &["a.wgsl diagnostic x +2"]),
            ("on the line of another function", &[("a.wgsl", &on_a)], &[("a.wgsl", &marked("fn b", "@diagnostic(off, x) "))], &["a.wgsl diagnostic x +2"]),
            ("behind the head of another function", &[("a.wgsl", &on_a)], &[("a.wgsl", &marked("{|f(2)", "@diagnostic(off, x) "))], &["a.wgsl diagnostic x +2"]),
            ("on the line of its own function", &[("a.wgsl", &on_a)], &[("a.wgsl", &marked("fn a", "@diagnostic(off, x) "))], &[]),
            ("in a list for the assembly", &[("a.cs", &listed("B(1), "))], &[("a.cs", &listed("assembly: B(1), "))], &["wide ignores csharp +1"]),
            ("a target with an at sign", &[("a.cs", &listed(""))], &[("a.cs", &listed("@module: "))], &["wide ignores csharp +1"]),
            ("to another line", &[("a.py", "a = 1  # noqa: E1|b = 2")], &[("a.py", "a = 1|b = 2  # noqa: E1")], &["a.py noqa E1 +1"]),
            ("an edited line", &[("a.py", "a = 1  # noqa: E1|b = 2")], &[("a.py", "a = 3  # noqa: E1|b = 2")], &[]),
            ("lines change places", &[("a.py", "a = 1  # noqa: E1|b = 2")], &[("a.py", "b = 2|a = 1  # noqa: E1")], &[]),
            ("into a module of its own", &[("src/lib.rs", "#[allow(dead_code)]|mod n;|fn a() { b(7) }"), ("src/n.rs", "fn c() {}")], &[("src/lib.rs", "#[allow(dead_code)]|mod n;"), ("src/n.rs", "fn c() {}|fn a() { b(7) }")], &["src/n.rs allow dead_code +1"]),
            ("below that module", &[("src/n.rs", "#[allow(dead_code)]|mod m;|fn a() { b(7) }"), ("src/n/m/k.rs", "fn c() {}")], &[("src/n.rs", "#[allow(dead_code)]|mod m;"), ("src/n/m/k.rs", "fn c() {}|fn a() { b(7) }")], &["src/n/m/k.rs allow dead_code +1"]),
            ("another module", &[("src/lib.rs", "#[allow(dead_code)]|mod n;|fn a() { b(7) }"), ("src/nn.rs", "fn c() {}")], &[("src/lib.rs", "#[allow(dead_code)]|mod n;"), ("src/nn.rs", "fn c() {}|fn a() { b(7) }")], &[]),
            ("inside of its braces", &[("src/lib.rs", "mod m {|fn a() {|#![allow(dead_code)]|}|fn b() {}|}")], &[("src/lib.rs", "mod m {|#![allow(dead_code)]|fn a() {|}|fn b() {}|}")], &["src/lib.rs allow dead_code +2"]),
        ];
        for (name, before, after, expected) in rows {
            assert_eq!(judge(&rules, &tree(before), &tree(after), &[])[0], expected, "{name}");
        }
    }

    /// The place of an ignore and of the code that it silences are not always the same. Each file is its path and its
    /// text, a line per `|`.
    #[test]
    fn an_ignore_goes_to_no_other_checked_line_in_silence() {
        type Side<'a> = &'a [(&'static str, &'a str)];
        let rules = read(&Sources::from([(FILES[0].into(), b"schema = 2\nlanguages = \"auto\"\n".to_vec())])).unwrap().unwrap();
        let tree = |side: Side<'_>| side.iter().map(|(path, text)| (*path, text.replace('|', "\n") + "\n")).collect::<Tree>();
        let blocks = |before: Side<'_>, after: Side<'_>| judge(&rules, &tree(before), &tree(after), &[])[0].len();
        // The mark for this line, and the one for the next line.
        for (path, this, next) in [
            ("a.js", "// eslint-disable-line x", "// eslint-disable-next-line x"),
            ("a.js", "// oxlint-disable-line x", "// oxlint-disable-next-line x"),
            ("a.ts", "// tslint:disable-line:x", "// tslint:disable-next-line:x"),
            ("a.cpp", "// NOLINT(x)", "// NOLINTNEXTLINE(x)"),
            ("a.swift", "// swiftlint:disable:this x", "// swiftlint:disable:next x"),
            ("a.py", "# pylint: disable=x", "# pylint: disable-next=x"),
        ] {
            let judged = |before: &str, after: &str| blocks(&[(path, before)], &[(path, after)]);
            let (own, above) = (format!("a = f(1);|b = f(2); {this}|c = f(3);"), format!("a = f(1);|{next}|b = f(2);|c = f(3);"));
            assert_eq!(judged(&own, &format!("a = f(1);|b = f(2); {next}|c = f(3);")), 1, "{next}: behind code");
            assert_eq!([judged(&own, &above), judged(&above, &own)], [0, 0], "{next}: the same line");
            assert_eq!(judged(&above, &above.replace("f(2)", "f(22)")), 0, "{next}: an edited line");
        }
        // What stands above its code can also come to stand behind other code.
        for (path, mark) in [("a.ts", "// @ts-ignore"), ("a.ts", "// @ts-expect-error"), ("a.ts", "// biome-ignore lint/a: why"), ("a.cs", "// ReSharper disable once A")] {
            let judged = |after: &str| blocks(&[(path, &format!("{mark}|f(1);|f(2);"))], &[(path, after)]);
            assert_eq!([judged(&format!("f(1); {mark}|f(2);")), judged(&format!("{mark}|// why||f(1);|f(2);"))], [1, 0], "{mark}");
        }
        let swift = |text: &str| blocks(&[("a.swift", "a(1)|b(2) // swiftlint:disable:this x")], &[("a.swift", text)]);
        assert_eq!([swift("a(1)|b(2) // swiftlint:disable:previous x"), swift("a(1)|b(2)|// swiftlint:disable:previous x")], [1, 0]);
        // A mark on the line of its code.
        for (path, mark, one, two) in [
            ("a.kt", "@Suppress(\"U\")", "val a = f(1)", "val b = f(2)"),
            ("a.cs", "[SuppressMessage(\"X\", \"C1\")]", "int a = 1;", "int b = 2;"),
            ("a.rs", "#[allow(dead_code)]", "fn a() {}", "#[inline] fn b() {}"),
            ("a.cpp", "[[gsl::suppress(\"x\")]]", "int a = f(1);", "int b = f(2);"),
        ] {
            let judged = |after: &str| blocks(&[(path, &format!("{mark} {one}|{two}"))], &[(path, after)]);
            assert_eq!([judged(&format!("{one}|{mark} {two}")), judged(&format!("{mark}|{one}|{two}")), judged(&format!("{two}|{mark} {one}"))], [1, 0, 0], "{mark}");
        }
        // The compiler of Kotlin has another name for a rule. A rule with nearly the same name is a new one.
        for (old, new, expected) in [
            ("RemoveRedundantCallsOfConversionMethods", "REDUNDANT_CALL_OF_CONVERSION_METHOD", 0),
            ("REDUNDANT_CALL_OF_CONVERSION_METHOD", "RemoveRedundantCallsOfConversionMethods", 1),
            ("RedundantNullCheck", "RedundantNotNullCheck", 1),
            ("detekt:TooManyFunctions", "ktlint:TooManyFunctions", 1),
            ("UnusedImport", "UNUSED_IMPORT", 1),
            ("UNUSED_VARIABLE", "UNUSED_PARAMETER", 1),
            ("UNUSED_VARIABLE", "UNCHECKED_CAST", 1),
            ("UNUSED_VARIABLE", "ALL", 1),
        ] {
            let kotlin = |name: &str| format!("@Suppress(\"{name}\")|val a = f(1)|val b = f(2)");
            assert_eq!(blocks(&[("a.kt", &kotlin(old))], &[("a.kt", &kotlin(new))]), expected, "{old} -> {new}");
            // It may follow the rule, but nothing else.
            let more = format!("{}|@Suppress(\"{new}\")|val c = f(3)", kotlin(new));
            assert_ne!(blocks(&[("a.kt", &kotlin(old))], &[("a.kt", &more)]), 0, "{old} -> {new}");
        }
        // The change is in the first file alone. No file of a module changes.
        let files = [("src/a.rs", "fn a() {}"), ("src/b.rs", "fn b() {}"), ("src/c/mod.rs", "mod d;"), ("src/c/d.rs", "fn d() {}"), ("src/m/b.rs", "fn mb() {}")];
        let allow = "#[allow(dead_code)]";
        for (before, after, expected) in [
            ("#A|mod a;|mod b;", "mod a;|#A|pub mod b;", 1),
            ("#A|mod a;|mod c;", "mod a;|#A|pub mod c;", 1),
            ("#A|#[path = \"a.rs\"]|mod x;", "#A|#[path = \"b.rs\"]|mod x;", 1),
            ("#A|mod a;|mod m {|mod b;|}", "mod a;|mod m {|#A|pub mod b;|}", 1),
            ("#A|mod a;|mod m {|mod b;|}", "mod a;|#A|pub mod m {|mod b;|}", 1),
            ("#A|mod a;|mod b;", "#A|pub mod a;|mod b;", 0),
            ("#A|mod a;|mod b;", "#A|mod a;|mod b;|fn n() {}", 0),
            ("#A|mod a;|mod b;", "mod b;|#A|mod a;", 0),
        ] {
            let side = |text: &str| -> Vec<(&'static str, String)> { [("src/lib.rs", text.replace("#A", allow))].into_iter().chain(files.map(|(path, text)| (path, text.to_owned()))).collect() };
            let (before_, after_) = (side(before), side(after));
            let refs = |side: &'_ [(&'static str, String)]| tree(&side.iter().map(|(path, text)| (*path, text.as_str())).collect::<Vec<_>>());
            assert_eq!(judge(&rules, &refs(&before_), &refs(&after_), &[])[0].len(), expected, "{before} -> {after}");
        }
    }

    #[test]
    fn a_file_that_is_split_keeps_its_ignores() {
        let body = |from: usize, to: usize| (from..to).map(|n| format!("def f{n}(a):\n    return a.g{n}({n})\n")).collect::<String>();
        let (mark, whole) = ("x = f(a)  # type: ignore[misc]\n", "# ruff: noqa: E501\n");
        let old = |head: &str| vec![("big.py", format!("{head}{}", body(0, 10)))];
        let split = |head: &str, other: &str| vec![("big.py", format!("{head}{}", body(0, 3))), ("parts.py", format!("{other}{}", body(3, 10)))];
        let one = &["ignored codes python +1"][..];
        check("the line stays", "", old(mark), split(mark, ""), &[]);
        check("it stays and is edited", "", old(mark), split("x = f(b)  # type: ignore[misc]\n", ""), &[]);
        check("it goes along", "", old(mark), split("", mark), &[]);
        check("it is there twice", "", old(mark), split(mark, mark), one);
        check("of a whole file", "", old(whole), split(whole, ""), &[]);
        check("of two whole files", "", old(whole), split(whole, whole), &[]);
        let mut more = split(whole, whole);
        more[1].1 += "y = g(9)\n";
        check("and a new line", "", old(whole), more, &["wide ignores python +1", "ignored codes python +1"]);
        check("a new one", "", old(""), split("", mark), one);
        let checked = split("x = f(a)\n", "").into_iter().map(|(path, text)| (path, text.replace("g1(1)", "g1(1)  # type: ignore[misc]"))).collect();
        check("to a checked line", "", old(mark), checked, &["big.py type misc +1"]);
    }

    #[test]
    fn new_code_under_an_old_ignore_of_a_whole_file_is_told_and_checked_code_stays_checked() {
        let rules = read(&Sources::from([(FILES[0].into(), b"schema = 2\nlanguages = \"auto\"\n".to_vec())])).unwrap().unwrap();
        for (path, mark, what) in [
            ("a.py", "# ruff: noqa: T201", "ruff: noqa T201"),
            ("a.py", "# flake8: noqa", "flake8: noqa "),
            ("a.py", "# mypy: ignore-errors", "mypy "),
            ("a.ts", "// @ts-nocheck", "@ts-nocheck "),
            ("a.ts", "/* eslint-disable no-console */", "eslint-disable no-console"),
            ("a.rs", "#![allow(dead_code)]", "allow dead_code"),
            ("a.kt", "@file:Suppress(\"unused\")", "Suppress unused"),
            ("a.cs", "#nullable disable", "#nullable "),
            ("a.cs", "[assembly: A(1), SuppressMessage(\"c\", \"CA1\")]", "SuppressMessage CA1"),
        ] {
            let other = if path.ends_with("py") { "b.py" } else { "b.ts" };
            let code = |names: &[&str]| names.iter().map(|name| format!("{name}(1);\n")).collect::<String>();
            let tree = |here: &[&str], there: &[&str]| vec![(path, format!("{mark}\n{}", code(here))), (other, code(there))];
            let old = tree(&["f"], &["g", "h"]);
            let [blocks, told] = judge(&rules, &old, &tree(&["f", "n"], &["g", "h"]), &[]);
            assert_eq!((blocks, told), (vec![], vec![format!("{path} {what} +1 new")]), "{path} {mark}: new");
            let [blocks, told] = judge(&rules, &old, &tree(&["f2"], &["g", "h"]), &[]);
            assert_eq!((blocks, told), (vec![], vec![format!("{path} {what} +1 new")]), "{path} {mark}: edited");
            assert_eq!(judge(&rules, &old, &tree(&["f", "g"], &["h"]), &[]), [vec![format!("{path} {what} +1")], vec![]], "{path} {mark}: moved in");
            assert_eq!(judge(&rules, &old, &tree(&["f"], &["g", "h", "n"]), &[]), [vec![], vec![]] as [Vec<String>; 2], "{path} {mark}: elsewhere");
        }
    }

    #[test]
    fn a_finding_points_to_the_first_ignore_that_is_too_many() {
        let rules = policy("");
        let tree = |comments: &[&str]| scan(&vec![("a.py", ignores(comments))], &rules, &[]);
        let found = rises(&tree(&["noqa: A1", "x"]), &tree(&["noqa: A1", "x", "noqa: B2"]), &rules).unwrap();
        let [finding] = &found[..] else { panic!("{found:?}") };
        assert_eq!((finding.file.as_str(), finding.line, finding.rule.as_str()), ("a.py", 3, "goodfence-suppression-grown"));
        assert_eq!((finding.expected.as_str(), finding.actual.as_str()), ("<= 1", "2"));
        assert!(finding.detail.ends_with("more than on the target: a.py +1"), "{}", finding.detail);
    }

    #[test]
    fn a_module_may_not_enter_a_circle_and_no_circle_is_new() {
        let tree = |rows: &[(&'static str, usize, &[&str])]| -> Tree { rows.iter().map(|(path, n, names)| (*path, imports(*n, names))).collect() };
        let core = ("core.py", 4361, &["types_"][..]);
        let types = ("types_.py", 9, &["core"][..]);
        let old = || tree(&[core, types, ("util.py", 9, &[])]);
        let split = [("core.py", 2200, &["exec_"][..]), ("exec_.py", 2200, &["types_"]), types, ("util.py", 9, &[])];
        check("31", "", old(), tree(&split), &["python:root::exec_"]);
        let entered = tree(&[core, ("types_.py", 9, &["core", "util"]), ("util.py", 9, &["core"])]);
        check("32", "", old(), entered.clone(), &["python:root::util"]);
        check("32, not gated", "cycles.gate = [\"rust\"]", old(), entered, &[]);
        let added = tree(&[core, types, ("util.py", 9, &[]), ("x.py", 9, &["y"]), ("y.py", 9, &["x"])]);
        check("33", "", old(), added, &["python:root::x y"]);
        check(
            "34",
            "",
            tree(&[core, types, ("util.py", 9, &[]), ("io_.py", 9, &[])]),
            tree(&[("core.py", 4361, &[]), ("types_.py", 9, &[]), ("util.py", 9, &["io_"]), ("io_.py", 9, &["util"])]),
            &["python:root::io_ util"],
        );
        check(
            "35",
            "",
            tree(&[("a.py", 3700, &["b"]), ("b.py", 3700, &["c"]), ("c.py", 9, &["a"])]),
            tree(&[("a.py", 7400, &["c"]), ("c.py", 9, &["a"])]),
            &["long files python +15"],
        );
        check(
            "N28",
            "",
            tree(&[("a.py", 9, &["b"]), ("b.py", 9, &["c"]), ("c.py", 9, &["d"]), ("d.py", 9, &["a"])]),
            tree(&[("a.py", 9, &["b"]), ("b.py", 9, &["a"]), ("c.py", 9, &["d"]), ("d.py", 9, &["c"])]),
            &[],
        );
        check(
            "N29",
            "",
            tree(&[("a.py", 9, &["b"]), ("b.py", 9, &["a"])]),
            tree(&[("a.py", 9, &[]), ("b.py", 9, &[]), ("x.py", 9, &["y"]), ("y.py", 9, &["x"])]),
            &["python:root::x y"],
        );
    }

    #[test]
    fn a_text_stays_short_and_on_one_line() {
        let rules = policy("size.fail_lines = 1");
        let mut package = Package::default();
        for i in 0..2000 {
            package.link(&format!("m{i}"), &format!("m{}", (i + 1) % 2000), ("a.py".into(), 1));
        }
        let side = |edges: &Package, names: &[&'static str]| {
            let mut scan = scan(&names.iter().map(|name| (*name, lines(3))).collect(), &rules, &[]);
            scan.resolution.packages = BTreeMap::from([("python:root".into(), edges.clone())]);
            scan
        };
        let mut open = Package { nodes: package.nodes.clone(), ..Package::default() };
        open.link("m0", "m1", ("a.py".into(), 1));
        open.link("m1", "m0", ("a.py".into(), 1));
        let found = rises(&side(&open, &[]), &side(&package, &["a\nb.py", "1.py", "2.py", "3.py", "4.py", "5.py"]), &rules).unwrap();
        let hard: Vec<_> = found.iter().filter(|f| f.hard()).collect();
        assert_eq!(hard.len(), 1 + 1998);
        assert!(hard.iter().all(|f| f.detail.len() + f.actual.len() < 400 && !f.detail.contains('\n')));
        assert!(hard[0].detail.contains("5.py (0 -> 3 lines), 1 more files; 1.py has 3 lines and passes the limit of 1 line for the first time"), "{}", hard[0].detail);
    }

    #[test]
    fn copies_are_counted_as_functions() {
        let one = |text| vec![("a.py", text)];
        check("N34", "", one(copies(2, "")), one(copies(2, "    check(rows)\n")), &[]);
        check("N35", "", one(copies(2, "")), one(copies(3, "")), &["copies python +1"]);
        check("first pair", "", one(copies(1, "")), one(copies(2, "")), &["copies python +2"]);
    }

    #[test]
    fn an_import_and_a_copy_stay_faults_of_their_file() {
        let rule = "[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"**\"]\nto = [\"ui/**\"]\nreason = \"x\"\n";
        let tree = |a: usize, b: usize| vec![("a.py", "import ui.b\n".repeat(a)), ("b.py", "import ui.b\n".repeat(b)), ("ui/b.py", String::new())];
        for (before, after, expected) in [((2, 0), (1, 1), 1), ((2, 0), (0, 2), 2), ((2, 1), (0, 2), 1), ((1, 1), (1, 1), 0), ((2, 2), (1, 2), 0)] {
            let name = format!("layer imports python +{expected}");
            let expected: &[&str] = if expected == 0 { &[] } else { &[&name] };
            check("imports", rule, tree(before.0, before.1), tree(after.0, after.1), expected);
        }
        let named = |path, name: &str| (path, copies(1, "").replace("f0", name));
        check("one of two moves", "", vec![named("a.py", "f"), named("b.py", "g")], vec![named("a.py", "f"), named("c.py", "g")], &[]);
        check("another name", "", vec![named("a.py", "f"), named("b.py", "g")], vec![named("a.py", "f"), named("b.py", "h")], &[]);
        check("the last one goes", "", vec![named("a.py", "f"), named("b.py", "g")], vec![named("c.py", "g")], &[]);
    }

    #[test]
    fn copies_that_only_get_longer_are_told() {
        let one = |path, text| vec![(path, text)];
        let told = |before, after| judge(&policy(""), &before, &after, &[])[1].clone();
        let longer = copies(2, "    check(rows)\n");
        assert_eq!(told(one("a.py", copies(2, "")), one("a.py", longer.clone())), ["a.py copies"]);
        assert_eq!(told(one("a.py", longer.clone()), one("a.py", copies(2, ""))), [""; 0], "shorter");
        assert_eq!(told(one("a.py", longer.clone()), one("b.py", longer)), [""; 0], "moved");
        // One pair grows by what another one loses.
        let two = |first: &str, second: &str| one("a.py", copies(2, first) + &copies(2, second).replace("def f", "def g").replace("rows", "cells"));
        let (long, short) = ("    check(rows)\n    check(rows)\n", "    check(rows)\n");
        assert_eq!(told(two(short, short), two(long, "")), ["a.py copies"], "traded");
        assert_eq!(told(one("a.py", copies(1, "")), one("a.py", copies(1, "    check(rows)\n"))), [""; 0], "no copy");
    }

    const OTHER: &str = "    with open(log) as file:\n        text = file.read().split(',')\n    while text and not text[-1]:\n        text.pop()\n    try:\n        size = max(len(word) for word in text)\n    except ValueError as error:\n        fail(error, log, rows)\n    names = {word: size - len(word) for word in text}\n    assert names, [log, size]\n    del rows[size:]\n    show(names, sorted(rows, key=len), end='')\n    return result\n";

    /// `rows` are the file, the name and the kind of each function.
    fn functions(rows: &[(&'static str, &str, usize)]) -> Tree {
        let mut out = BTreeMap::<&'static str, String>::new();
        for (path, name, kind) in rows {
            let body = [COPIED, OTHER][*kind].replace("return result", "log.info(result)").repeat(4);
            *out.entry(*path).or_default() += &format!("def {name}(rows, log):\n{body}\n");
        }
        out.into_iter().collect()
    }

    fn at(before: &Tree, after: &Tree) -> Vec<(String, u32, String)> {
        let rules = policy("");
        let found = rises(&scan(before, &rules, &[]), &scan(after, &rules, &[]), &rules).unwrap();
        found.into_iter().filter(Finding::hard).map(|f| (f.file, f.line, f.detail)).collect()
    }

    #[test]
    fn a_copy_goes_along_with_its_file_and_its_function() {
        let (a, b) = ("a.py", "b.py");
        let pair = functions(&[(a, "f", 0), (a, "g", 0)]);
        for (name, after, blocks) in [
            ("the file moves", functions(&[(b, "f", 0), (b, "g", 0)]), false),
            ("one function moves", functions(&[(a, "f", 0), (b, "g", 0)]), false),
            ("a function gets a new name", functions(&[(a, "f", 0), (a, "h", 0)]), false),
            ("a word gets a new name", functions(&[(a, "f", 0), (a, "g", 0)]).into_iter().map(|(path, text)| (path, text.replacen("total", "sum_", 9))).collect(), false),
            ("one goes", functions(&[(a, "f", 0)]), false),
            ("one more in another file", functions(&[(a, "f", 0), (a, "g", 0), (b, "g", 0)]), true),
            ("two others in their place", functions(&[(a, "h", 1), (a, "i", 1)]), true),
            ("the file moves and gets one more", functions(&[(b, "f", 0), (b, "g", 0), (b, "h", 0)]), true),
        ] {
            assert_eq!(!at(&pair, &after).is_empty(), blocks, "{name}: {:?}", at(&pair, &after));
        }
        assert!(!at(&functions(&[(a, "f", 0)]), &functions(&[(a, "f", 0), (b, "f", 0)])).is_empty(), "a file is copied");
        // Another function takes the name of the old one, or a part of a copy becomes a function of its own.
        let first = |body: &str| pair[0].1.replacen("def f(rows, log):\n", &format!("def f(rows, log):\n{body}\n\ndef h(rows, log):\n"), 1);
        assert_eq!(at(&pair, &vec![(a, first("    return h(rows, log)\n"))]), [], "its name goes to a small one");
        let wrapped = first("    return h(rows, log)\n").replace("def h(rows, log):\n", &format!("def h(rows, log):\n{}", OTHER.repeat(5)));
        assert_eq!(at(&pair, &vec![(a, wrapped)]).len(), 1, "the copied part goes to a larger one, which has neither its name nor its text");
        assert!(!at(&pair, &vec![(a, first(&pair[0].1.split("def ").nth(1).unwrap()[14..]))]).is_empty(), "and to one more copy");
    }

    #[test]
    fn a_finding_names_the_new_place_and_the_other_copy() {
        let long = functions(&[("a.py", "f", 0)])[0].1.lines().count() as u32;
        let old = functions(&[("a.py", "f", 0)]);
        for (after, place, other) in [
            (functions(&[("a.py", "f", 0), ("b.py", "g", 0)]), ("b.py", 1), "a.py:1".to_owned()),
            (functions(&[("a.py", "g", 0), ("a.py", "f", 0)]), ("a.py", 1), format!("a.py:{}", long + 1)),
            (functions(&[("a.py", "f", 0), ("a.py", "g", 0)]), ("a.py", long + 1), "a.py:1".to_owned()),
        ] {
            let found = at(&old, &after);
            let [(file, line, detail)] = &found[..] else { panic!("{found:?}") };
            assert_eq!((file.as_str(), *line), place, "{detail}");
            assert!(detail.contains(&format!("is like {other}")), "{detail}");
        }
        let line = |before: Tree, after: Tree| at(&before, &after).into_iter().map(|(file, line, _)| (file, line)).collect::<Vec<_>>();
        let circle = |last: &str| vec![("a.py", "x = 1\nimport b\n".to_owned()), ("b.py", format!("x = 1\ny = 2\n{last}"))];
        assert_eq!(line(circle(""), circle("import a\n")), [("b.py".to_owned(), 3), ("b.py".to_owned(), 3)][..1], "the import that closes the circle");
    }

    #[test]
    fn two_tables_are_copies_like_other_code() {
        let table = |name: &str, first: usize| format!("fn {name}(t: &mut T) {{\n{}}}\n", (0..60).map(|i| format!("    t.push((\"{name}{i}\", {}));\n", first + i)).collect::<String>());
        let logic = |name: &str| format!("fn {name}(t: &mut T) {{\n{}}}\n", (0..20).map(|i| format!("    let a{i} = t.get({i});\n    if a{i} > 3 {{ t.drop(a{i}); }}\n    t.push((a{i}, 1));\n")).collect::<String>());
        let blocks = |one: String, more: String| !at(&vec![("a.rs", one.clone())], &vec![("a.rs", one + &more)]).is_empty();
        assert!(blocks(table("a", 1), table("b", 500)), "other values");
        assert!(blocks(table("a", 1), table("a", 1).replace("fn a", "fn b")), "the same values");
        assert!(blocks(logic("a"), logic("b")));
    }

    #[test]
    fn a_circle_may_fall_apart_and_takes_no_module() {
        let tree = |rows: &[(&'static str, &[&str])]| -> Tree { rows.iter().map(|(path, names)| (*path, imports(9, names) + &format!("def {}(): pass\n", if names.is_empty() { "no" } else { names[0] }))).collect() };
        let two = || tree(&[("a.py", &["b"]), ("b.py", &["a"]), ("c.py", &[])]);
        // The renamed file is in no circle.
        check("renamed", "", two(), tree(&[("a.py", &["b"]), ("b.py", &["a", "d"]), ("d.py", &[])]), &[]);
        let entered = vec![("a.py", imports(9, &["b"])), ("b.py", imports(9, &["a", "d"])), ("d.py", format!("import a\n{}def f(): pass\n", lines(9)))];
        check("renamed and entered", "", vec![("a.py", imports(9, &["b"])), ("b.py", imports(9, &["a"])), ("c.py", format!("{}def f(): pass\n", lines(9)))], entered, &["python:root::d"]);
        let three = || tree(&[("a.py", &["b"]), ("b.py", &["c"]), ("c.py", &["a"])]);
        check("a second circle", "", three(), tree(&[("a.py", &["b"]), ("b.py", &["a"]), ("c.py", &["d"]), ("d.py", &["c"])]), &["python:root::d"]);
        check("one more in the circle, and it has all code of a member", "", three(), tree(&[("a.py", &["b"]), ("b.py", &["c"]), ("c.py", &["d"]), ("d.py", &["a"])]), &["python:root::d"]);
        let five = || tree(&[("a.py", &["b"]), ("b.py", &["c"]), ("c.py", &["d"]), ("d.py", &["e"]), ("e.py", &["a"])]);
        let (split, a, b) = ([("d.py", &["e"][..]), ("e.py", &["d"][..])], ("a.py", &["b"][..]), ("b.py", &["c"][..]));
        check("split", "", five(), tree(&[a, b, ("c.py", &["a"]), split[0], split[1]]), &[]);
        check("split, and the larger part gets a new one", "", five(), tree(&[a, b, ("c.py", &["n"]), ("n.py", &["a"]), split[0], split[1]]), &["python:root::n"]);
        check("smaller", "", five(), tree(&[a, b, ("c.py", &["a"]), ("d.py", &["a"]), ("e.py", &[])]), &[]);
    }

    #[test]
    fn a_long_file_says_how_much_it_grew_and_why_that_passes_or_blocks() {
        let rules = policy("");
        let tree = |n| scan(&vec![("a.py", lines(n))], &rules, &[]);
        let words = |before, after| {
            let found = rises(&tree(before), &tree(after), &rules).unwrap();
            found.iter().map(|f| (f.hard(), crate::authority::words::why(&f.rule, &f.detail).into_owned())).collect::<Vec<_>>()
        };
        let [(false, said)] = &words(2600, 2760)[..] else { panic!() };
        for part in ["was too long before and grew by 160 lines", "grew by 160 lines together, and from 250 lines on that blocks", "Move out a unit"] {
            assert!(said.contains(part), "{said}");
        }
        for (before, reason) in [(2600, "grew by 400 lines together, and from 250 lines on that blocks"), (2400, "a.py has 3000 lines and passes the limit of 2500 lines for the first time")] {
            let rise = words(before, 3000);
            assert!(rise.iter().any(|(hard, said)| *hard && said.contains(reason)), "{rise:?}");
        }
        // Another file gets shorter, and the new long file is an exact copy of one that is still there.
        let long = |a, b| scan(&vec![("a.py", lines(a)), ("c.py", lines(2600)), ("d.py", lines(b))], &rules, &[]);
        let told = |found: Vec<Finding>| found.iter().map(|f| (f.hard(), f.file.clone())).collect::<Vec<_>>();
        assert_eq!(told(rises(&long(2700, 1), &long(2000, 2600), &rules).unwrap()), [(true, "d.py".into()), (false, "d.py".into())]);
        assert!(words(1200, 1300).iter().all(|(hard, said)| !hard && !said.contains("blocks nothing")));
    }

    #[test]
    fn imports_against_a_layer_rule_are_counted_by_place() {
        let rule = "[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"**\"]\nto = [\"ui/**\"]\nreason = \"x\"\n";
        let two_rules = format!("{rule}{}", rule.replace("\"r\"", "\"s\""));
        let tree = |lines: &[&str]| vec![("a.py", lines.iter().map(|line| format!("{line}\n")).collect()), ("ui/b.py", String::new())];
        let (plain, hidden) = ("import ui.b", "importlib.import_module(name)");
        let top = "import importlib";
        check("N36", rule, tree(&[top, plain]), tree(&[top, hidden]), &["unresolved layer imports python +1"]);
        check("N36, second", rule, tree(&[top, plain]), tree(&[top, hidden, hidden]), &["unresolved layer imports python +2"]);
        check("two rules", &two_rules, tree(&[top]), tree(&[top, plain]), &["layer imports python +1"]);
        let both = |code: &str, test: &str| vec![("a.py", code.to_owned()), ("test_a.py", test.to_owned()), ("ui/b.py", String::new())];
        let import = "import ui.b\n";
        check("test", rule, both("", ""), both("", import), &["layer imports of tests python +1"]);
        check("a test pays for no code", rule, both("", import), both(import, ""), &["layer imports python +1"]);
        check("code pays for no test", rule, both(import, ""), both("", import), &["layer imports of tests python +1"]);
        check("old", rule, both("", import), both("x = 1\n", import), &[]);
        let freed = rule.replace("to =", "except_from = [\"test_*.py\"]\nto =");
        check("freed", &freed, both("", ""), both("", import), &[]);
    }

    #[test]
    fn an_old_import_stands_for_itself_and_for_nothing_else() {
        let rule = |id: &str, to: &str| format!("[[layers.forbid]]\nid = \"{id}\"\nlangs = [\"python\"]\nfrom = [\"**\"]\nto = [\"{to}\"]\nreason = \"x\"\n");
        let (one, both) = (rule("r", "ui/**"), rule("r", "ui/**") + &rule("s", "db/**"));
        let tree = |path, lines: &[&str]| -> Tree {
            let text = lines.iter().map(|line| format!("{line}\n")).collect();
            [(path, text)].into_iter().chain(["ui/b.py", "ui/c.py", "db/c.py"].map(|path| (path, String::new()))).collect()
        };
        let (plain, second, open, other) = ("import ui.b", "import ui.c", "__import__(name)", "__import__(more)");
        let (forbidden, unresolved) = (&["layer imports"][..], &["unresolved layer imports"][..]);
        for (name, before, after, expected) in [
            ("a forbidden one for an open one", &[open][..], &[plain][..], forbidden),
            ("a forbidden one beside an open one", &[open], &[open, plain], forbidden),
            ("the same one twice", &[plain, open], &[plain, plain], forbidden),
            ("one of each", &[], &[plain, open], &["layer imports", "unresolved layer imports"]),
            ("an open one for a forbidden one", &[plain], &[open], unresolved),
            ("an open one for another", &[plain, open], &[plain, other], unresolved),
            ("another file", &[plain], &[second], forbidden),
            ("another rule", &[plain], &["import db.c"], forbidden),
            ("another rule on the same line", &[plain], &["import ui.b, db.c"], forbidden),
            ("another file on the same line", &[plain], &["import ui.b, ui.c"], forbidden),
            ("an open one on the same line", &[plain], &["import ui.b; __import__(name)"], unresolved),
            ("they move", &[plain, open], &["x = 1", open, plain], &[]),
            ("they are sorted", &[second, plain], &[plain, second], &[]),
            ("one line becomes two", &["import ui.b, ui.c"], &[plain, second], &[]),
            ("two lines become one", &[plain, second], &["import ui.b, ui.c"], &[]),
            ("another name for it", &[plain], &["import ui.b as z"], &[]),
            ("one goes", &[plain, second, open], &[second, "import os"], &[]),
        ] {
            for (path, of_tests) in [("a.py", ""), ("test_a.py", " of tests")] {
                let expected: Vec<_> = expected.iter().map(|kind| format!("{kind}{of_tests} python +1")).collect();
                check(name, &both, tree(path, before), tree(path, after), &expected.iter().map(String::as_str).collect::<Vec<_>>());
            }
        }
        // A rule that comes later finds what was there, and that makes room for nothing.
        let old = tree("a.py", &[plain, "import db.c"]);
        for (after, expected) in [(&[plain, "import db.c"][..], &[][..]), (&["import db.c", "import db.c"], &["layer imports python +1"])] {
            check("a new rule", &both, old.clone(), tree("a.py", after), expected);
        }
        check("without the new rule", &one, tree("a.py", &["import db.c"]), tree("a.py", &[plain]), &["layer imports python +1"]);
        let [_, told] = judge(&policy(&both), &tree("a.py", &[plain, plain, open]), &tree("a.py", &[plain, open, other]), &[]);
        assert_eq!(told, ["layer imports python before", "unresolved layer imports python before"]);
    }

    #[test]
    fn a_doubled_import_is_told_at_the_line_that_came() {
        let rules = policy("[[layers.forbid]]\nid = \"r\"\nlangs = [\"python\"]\nfrom = [\"**\"]\nto = [\"ui/**\"]\nreason = \"x\"\n");
        for (import, before, after, new, old) in [
            ("import ui.b", "\n\n\nI\n", "I\n\n\nI\n", 1, 4),
            ("import ui.b", "import os\nI\nx = 1\n", "I\nimport os\nI\nx = 1\n", 1, 3),
            ("import ui.b", "import os\nI\nx = 1\n", "import os\nI\nx = 1\nI\n", 4, 2),
            ("__import__(name)", "x = 1\nI\n", "I\nx = 1\nI\n", 1, 3),
            // Nothing stayed in its place, so the first one is as good as any other.
            ("import ui.b", "x = 1\nI\n", "I\nx = 1\ny = 2\nz = 3\nI\nw = 4\n", 5, 1),
        ] {
            for path in ["a.py", "test_a.py"] {
                let tree = |text: &str| scan(&vec![(path, text.replace('I', import)), ("ui/b.py", String::new())], &rules, &[]);
                let (target, change) = (tree(before), tree(after));
                let told: Vec<_> = rises(&target, &change, &rules).unwrap().iter().map(|f| (f.hard(), f.line)).collect();
                assert_eq!(told, [(true, new), (false, old)], "{path}: {before:?} {after:?}");
                assert!(rises(&change, &change, &rules).unwrap().iter().all(|f| !f.hard()));
            }
        }
    }

    #[test]
    fn what_the_policy_leaves_out_is_not_counted() {
        let tree = |comments: &[&str]| vec![("gen/x.py", ignores(comments))];
        check("left out", "exclude_dirs = [\"gen\"]", tree(&["noqa"]), tree(&["noqa", "noqa"]), &[]);
        check("11", "", tree(&["noqa: A1"]), tree(&["noqa: A1", "noqa: A1"]), &["ignored codes python +1"]);
    }

    #[test]
    fn unresolved_layer_imports_keep_their_rule_and_cause() {
        let rule = "[layers.cpp]\ninclude_roots = [\".\"]\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"cpp\"]\nfrom = [\"src/**\"]\nto = [\"bad/**\"]\nreason = \"x\"\n";
        let base = vec![("bad/x.h", String::new())];
        let with = |rules: &Rules, text: &str| {
            let after = vec![("bad/x.h", String::new()), ("src/m.cppm", text.to_owned())];
            rises(&scan(&base, rules, &[]), &scan(&after, rules, &[]), rules).unwrap()
        };
        let rules = policy(rule);
        let run = |text: &str| with(&rules, text);
        let standard = "export module mymod;\nimport std;\n";
        let declared = policy(&rule.replace("[\".\"]\n", "[\".\"]\nexternal_headers = [\"std\"]\n"));
        for (rules, blocked) in [(&policy(""), 0), (&declared, 0), (&rules, 1)] {
            assert_eq!(with(rules, standard).into_iter().filter(Finding::hard).count(), blocked);
        }
        for (text, form, operand) in [
            ("import name;\n", "cpp-module-import", "name"),
            ("module secret;\n", "cpp-module-impl", "secret"),
        ] {
            let hard: Vec<_> = run(text).into_iter().filter(Finding::hard).collect();
            assert_eq!(hard.len(), 1, "{text}: {hard:?}");
            assert_eq!(hard[0].rule, "goodfence-layer-unresolved", "{text}: {:?}", hard[0]);
            assert!(hard[0].detail.contains(form) && hard[0].detail.contains(operand), "{text}: {}", hard[0].detail);
        }
        let hard: Vec<_> = run("export module mymod;\n#include \"../bad/x.h\"\n").into_iter().filter(Finding::hard).collect();
        assert_eq!(hard.len(), 1, "{hard:?}");
        assert_eq!(hard[0].rule, "goodfence-layer-forbidden");
        // Each kind is told once, and only the one that nobody can resolve says why.
        let hard: Vec<_> = run("import name;\n#include \"../bad/x.h\"\n").into_iter().filter(Finding::hard).collect();
        let told: Vec<_> = hard.iter().map(|f| (f.rule.as_str(), f.detail.contains("cpp-module-import"))).collect();
        assert_eq!(told, [("goodfence-layer-forbidden", false), ("goodfence-layer-unresolved", true)], "{hard:?}");
        // The cause is that of the new one, also beside an old one on its line.
        let rules = policy(&rule.replace("cpp", "python").replace("include_roots = [\".\"]\n", "").replace("[layers.python]\n", ""));
        let scan = |text: &str| scan(&vec![("src/a.py", text.to_owned())], &rules, &[]);
        for (old, new) in [("alpha", "beta"), ("beta", "alpha")] {
            let hard: Vec<_> = rises(&scan(&format!("__import__({old})\n")), &scan(&format!("__import__({old}); __import__({new})\n")), &rules).unwrap();
            let hard: Vec<_> = hard.into_iter().filter(Finding::hard).collect();
            assert_eq!(hard.len(), 1, "{hard:?}");
            assert!(hard[0].detail.contains(new) && !hard[0].detail.contains(old), "{}", hard[0].detail);
        }
        for (text, shown) in [
            ("__import__(name)\n", "`__import__(name)`"),
            ("import importlib\nimportlib.import_module(\"a.\" + n)\n", "`importlib.import_module(\"a.\" + n)`"),
            ("__import__(\"ui\", fromlist=names)\n", "`__import__(ui)`"),
        ] {
            let hard: Vec<_> = rises(&scan(""), &scan(text), &rules).unwrap().into_iter().filter(Finding::hard).collect();
            assert!(hard.len() == 1 && hard[0].detail.ends_with(&format!("; nobody can tell where {shown} leads")), "{hard:?}");
        }
        assert_eq!(computed(r#"["js-load","[\"import\",\"[[\\\"IDENT\\\",\\\"name\\\"]]\"]"]"#).as_deref(), Some("nobody can tell where `import(name)` leads"));
        assert_eq!(computed(r#"["js-load","[\"require\",\"./gone\"]"]"#).as_deref(), Some("nobody can tell where `require(./gone)` leads"));
        assert_eq!(computed(r#"["rust-include","[[\"IDENT\",\"concat\"],[\"OP\",\"!\"]]"]"#).as_deref(), Some("nobody can tell where `include!(concat !)` leads"));
        assert_eq!(computed(r#"["cpp-module-import","name"]"#), None);
    }
}
