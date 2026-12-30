//! Tests that are gone or check less.
use super::approval::subject;
use crate::{
    authority::{Finding, Scan, test_integrity::test_package_of},
    facts_types::{FileFacts, TestFact},
    resolvers::language,
    types::{FenceResult, Problem},
};
use rustc_hash::FxBuildHasher;
use sha2::{Digest, Sha256};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    hash::BuildHasher,
};

/// No reason lets an old test pass that ran.
pub(crate) const DOES_NOT_RUN: &str = "A skipped test finds nothing. Let it run again, or ask the owner to approve it.";
/// The words of the other one go on, where the language takes a reason above a test.
pub(crate) const DOES_NOT_RUN_THERE: &str = "A skipped test finds nothing. Let it run again, or ask the owner to approve it. A new test may be skipped \
    in a mark right above it, with a reason that begins with `reproducer:`.";
/// Decided: the reason frees a single test.
const CLASS_DOES_NOT_RUN: &str = "A skipped test finds nothing. Let it run again, or ask the owner to approve it. A reason that begins with \
    `reproducer:` frees a single new test, in a mark right above it, and not a whole class.";
/// How to go on where tests without a fixed title count together.
const WAY_ON: &str = "Put the check back, ask the owner to approve it, or first give the test a fixed title in a pull request of its own. \
    There it can also be deleted, unless the policy says `removed = \"block\"`";
/// A reason with a reproducer lets this one pass.
pub(crate) const NEW_ONE_DOES_NOT_RUN: &str = "a new test is skipped without a reproducer";

#[derive(Debug, Default)]
pub struct Tested {
    pub findings: Vec<Finding>,
    /// Whether these block is a setting of the policy.
    pub removed: Vec<Finding>,
    /// The file and the line of each new script test that leaves out one system alone, while each old one still has all it had.
    pub new: BTreeSet<(String, u32)>,
}

/// Each test with a title that is gone is the same one as a new test with its name, else as the new test with the nearest body.
/// What is left over is removed. The order of the files and of the tests in them changes nothing.
pub fn compare(target: &Scan, change: &Scan) -> FenceResult<Tested> {
    let (before, after) = read_differing(target, change);
    // Each old test gets one partner at most, so that no new one stands for two and nothing is lost between them.
    let mut pairs = Pairs::new(&before, &after);
    // Whatever is the same in more ways goes first, and its own package before any other one, where it can be a copy.
    pairs.join_equal(|_, t| t.titled().then_some((t.file, t.name(), &t.tokens)));
    pairs.join_equal(|_, t| t.titled().then_some((&t.package, t.name(), &t.tokens)));
    pairs.join_equal(|_, t| (!t.titled()).then_some((&t.package, t.text())));
    // One that only got a title in its package, or lost it, could take the name of another test and hide its loss.
    for from in [TARGET, CHANGE] {
        pairs.join_equal(|side, t| (t.titled() == (side == from)).then_some((&t.package, t.text())));
    }
    // The line of a test without a title is no name.
    pairs.join_equal(|_, t| t.titled().then_some((t.file, t.name())));
    pairs.join_equal(|_, t| t.titled().then_some((&t.package, t.name())));
    pairs.join_equal(|_, t| t.titled().then_some((t.name(), &t.tokens)));
    pairs.join_equal(|_, t| (t.titled() && !t.tokens.is_empty()).then_some((t.file, &t.tokens)));
    // One that was skipped may have lost its title when it runs again.
    pairs.join_equal(|side, t| ((t.titled() || side == CHANGE && !t.fact.skipped) && !t.tokens.is_empty()).then_some((&t.package, &t.tokens)));
    pairs.join_equal(|_, t| t.titled().then_some(t.name()));
    pairs.join_equal(|_, t| (!t.tokens.is_empty()).then_some(t.text()));
    pairs.join_equal(|_, t| (t.titled() && !t.tokens.is_empty()).then_some(&t.tokens));
    // From here on only those with a title are compared one by one. The others count with their package.
    for (taken, tests) in pairs.taken.iter_mut().zip([&before, &after]) {
        taken.iter_mut().zip(tests).for_each(|(taken, test)| *taken |= !test.titled());
    }
    let all_compared = pairs.join_nearest();

    let mut report = Report::default();
    if !all_compared {
        report.too_many(&before, &after, &pairs);
    }
    for &(b, c) in &pairs.joined {
        report.pair(&before[b], &after[c]);
    }
    let is_less = report.packages(&pairs);
    // A lost test could be the new one in another form, and one of the same name could hide the old one or be it.
    let lost: BTreeSet<_> = pairs.open(TARGET).map(|b| before[b].language).collect();
    let known: BTreeSet<String> = before.iter().map(Test::place).collect();
    for c in pairs.open(CHANGE) {
        report.skip(None, &after[c], !lost.contains(after[c].language) && !known.contains(&after[c].place()));
    }
    for b in pairs.open(TARGET) {
        report.removed(&before[b]);
    }
    // An old test that got another body may have given its own to a test with a new name.
    let changed: Vec<_> = pairs.joined.iter().filter(|(b, c)| before[*b].tokens != after[*c].tokens).map(|pair| &before[pair.0]).collect();
    let open: Vec<_> = pairs.open(CHANGE).map(|c| &after[c]).collect();
    if all_compared && open.len().saturating_mul(changed.len()) < NEW_LIMIT {
        let is_known = |test: &Test<'_>| changed.iter().any(|old| nearness(&old.tokens, &test.tokens).is_some());
        let is_kept = !is_less && is_all_kept(target, change, &pairs);
        let new = open.into_iter().filter(|test| is_kept && test.fact.guarded && !is_known(test));
        report.tested.new = new.map(|test| (test.file.to_owned(), test.fact.line)).collect();
    }
    Ok(report.tested)
}

fn scripts(scan: &Scan) -> BTreeMap<&str, &FileFacts> {
    scan.files.iter().filter(|file| language(file.dialect) == "jsts").map(|file| (file.raw_path.as_str(), file)).collect()
}

/// Whether each script test with a title that the target has still stands with everything that its body had. Only then no part of an old test can
/// be in a new one.
fn is_all_kept(target: &Scan, change: &Scan, pairs: &Pairs<'_, '_>) -> bool {
    let (scripts, after) = (scripts(target), scripts(change));
    let [before, now] = pairs.tests;
    let mut unread = target.files.iter().filter(|file| !file.test_integrity.unread.is_empty());
    pairs.open(TARGET).all(|b| !scripts.contains_key(before[b].file))
        && pairs.joined.iter().all(|&(b, c)| !scripts.contains_key(before[b].file) || has_all(&now[c].tokens, &before[b].tokens))
        && unread.all(|file| after.get(file.raw_path.as_str()).is_some_and(|now| has_all(&now.test_integrity.unread, &file.test_integrity.unread)))
}

/// Whether the sorted `all` holds each of the sorted `part` as often.
fn has_all(all: &[u64], part: &[u64]) -> bool {
    let mut all = all.iter();
    part.iter().all(|wanted| all.find(|one| *one >= wanted) == Some(wanted))
}

struct Test<'a> {
    file: &'a str,
    language: &'static str,
    /// Its language and the folder that counts as one package, such as `jsts:web`.
    package: String,
    fact: &'a TestFact,
    /// The functions of its file that have asserts.
    helpers: &'a [String],
    /// Sorted, because a body is compared as a bag of tokens.
    tokens: Vec<u64>,
}

impl<'a> Test<'a> {
    fn new(file: &'a FileFacts, fact: &'a TestFact) -> Self {
        let mut tokens = fact.tokens.to_vec();
        tokens.sort_unstable();
        let language = language(file.dialect);
        Self { file: &file.raw_path, language, package: test_package_of(&file.raw_path, language), fact, helpers: &file.test_integrity.helpers, tokens }
    }

    fn text(&self) -> (&[u64], u32, bool) {
        (&self.tokens, self.fact.asserts, self.fact.skipped)
    }

    fn name(&self) -> &'a str {
        &self.fact.name
    }

    /// The readers call a test without a title after its line, such as `it@L12`.
    fn titled(&self) -> bool {
        self.name().rsplit_once("@L").is_none_or(|(_, line)| line != self.fact.line.to_string())
    }

    /// Without the line of a test that has no title: a line above it must not change what a person approved.
    fn place(&self) -> String {
        let name = if self.titled() { self.name() } else { self.name().rsplit_once('@').map_or("", |(kind, _)| kind) };
        format!("{}\0{name}", self.file)
    }

    /// What an approval holds on to: the test and its body, but not the file, because a test may move.
    fn body(&self) -> [&[u8]; 2] {
        [if self.titled() { self.name().as_bytes() } else { b"" }, self.fact.body.as_bytes()]
    }

    fn called(&self) -> String {
        if self.titled() { format!("test {}", self.name()) } else { "test without a title".into() }
    }

    /// The first function of its file with asserts that it seems to call.
    fn helper(&self) -> Option<&'a str> {
        let hash = |word: &str| FxBuildHasher.hash_one(word);
        let named: BTreeMap<u64, &str> = self.helpers.iter().map(|name| (hash(name), name.as_str())).collect();
        self.fact.tokens.windows(2).find_map(|pair| named.get(&pair[0]).filter(|_| pair[1] == hash("(")).copied())
    }

    fn symbol(&self) -> String {
        format!("{}::{}", self.file, self.name())
    }
}

/// The tests of all files whose tests are not the same on both sides.
fn read_differing<'a>(target: &'a Scan, change: &'a Scan) -> (Vec<Test<'a>>, Vec<Test<'a>>) {
    let by_path = |scan: &'a Scan| -> BTreeMap<&'a str, &'a FileFacts> {
        scan.files.iter().map(|f| (f.raw_path.as_str(), f)).collect()
    };
    let (before, after) = (by_path(target), by_path(change));
    let differing = |side: &BTreeMap<&'a str, &'a FileFacts>, other: &BTreeMap<&'a str, &'a FileFacts>| -> Vec<Test<'a>> {
        let files = side.iter().filter(|(path, file)| other.get(*path).is_none_or(|other| other.test_integrity.tests != file.test_integrity.tests));
        files.flat_map(|(_, file)| file.test_integrity.tests.iter().map(|fact| Test::new(file, fact))).collect()
    };
    (differing(&before, &after), differing(&after, &before))
}

const TARGET: usize = 0;
const CHANGE: usize = 1;

/// How many pairs of new tests and changed ones are looked at. With more of them no test counts as new.
const NEW_LIMIT: usize = 1 << 16;
/// How many tokens are compared at most to find the nearest bodies.
const TOKEN_LIMIT: usize = 1 << 29;
/// What it costs to look at a pair and to remember one, in tokens.
const PAIR_COST: usize = 16;
const NEAR_COST: usize = 256;

struct Pairs<'t, 'a> {
    tests: [&'t [Test<'a>]; 2],
    taken: [Vec<bool>; 2],
    joined: Vec<(usize, usize)>,
}

impl<'t, 'a> Pairs<'t, 'a> {
    fn new(before: &'t [Test<'a>], after: &'t [Test<'a>]) -> Self {
        Self { tests: [before, after], taken: [vec![false; before.len()], vec![false; after.len()]], joined: vec![] }
    }

    fn open(&self, side: usize) -> impl Iterator<Item = usize> + '_ {
        (0..self.tests[side].len()).filter(move |&i| !self.taken[side][i])
    }

    fn join(&mut self, before: usize, after: usize) {
        self.taken[TARGET][before] = true;
        self.taken[CHANGE][after] = true;
        self.joined.push((before, after));
    }

    /// Joins open tests with equal keys, the one with the most asserts with the one with the most. So a thinned test cannot
    /// hide behind a small one of the same name. One that is skipped goes with a skipped one first.
    fn join_equal<K: Ord>(&mut self, key: impl Fn(usize, &'t Test<'a>) -> Option<K>) {
        for apart in [true, false] {
            let mut groups: BTreeMap<(K, &str, bool), [Vec<usize>; 2]> = BTreeMap::new();
            for side in [TARGET, CHANGE] {
                for i in self.open(side) {
                    let test = &self.tests[side][i];
                    if let Some(key) = key(side, test) {
                        groups.entry((key, test.language, apart && test.fact.skipped)).or_default()[side].push(i);
                    }
                }
            }
            for mut group in groups.into_values() {
                for side in [TARGET, CHANGE] {
                    group[side].sort_by_key(|&i| (Reverse(self.tests[side][i].fact.asserts), self.tests[side][i].fact.skipped));
                }
                let [before, after] = group;
                for (b, c) in before.into_iter().zip(after) {
                    self.join(b, c);
                }
            }
        }
    }

    /// Joins open tests by their bodies, the nearest pair of all first. False if there are too many of them,
    /// and then it joins none.
    fn join_nearest(&mut self) -> bool {
        let size = |i: usize| self.tests[CHANGE][i].tokens.len();
        let [before, mut after] = [TARGET, CHANGE].map(|side| -> Vec<usize> {
            self.open(side).filter(|&i| !self.tests[side][i].tokens.is_empty()).collect()
        });
        after.sort_by_key(|&c| size(c));
        let (mut left, mut near) = (TOKEN_LIMIT, vec![]);
        for b in before {
            let test = &self.tests[TARGET][b];
            let len = test.tokens.len();
            // Bodies with lengths this far apart cannot be near.
            let first = after.partition_point(|&c| size(c) * 5 < len * 3);
            for &c in after[first..].iter().take_while(|&&c| size(c) * 3 <= len * 5) {
                let other = &self.tests[CHANGE][c];
                if other.language != test.language { continue }
                let Some(rest) = left.checked_sub(PAIR_COST + len + size(c)) else { return false };
                left = rest;
                let Some(nearness) = nearness(&test.tokens, &other.tokens) else { continue };
                let Some(rest) = left.checked_sub(NEAR_COST) else { return false };
                left = rest;
                near.push((Reverse(nearness), test.file != other.file, Reverse(test.fact.asserts), b, c));
            }
        }
        near.sort_unstable();
        for (_, _, _, b, c) in near {
            if !self.taken[TARGET][b] && !self.taken[CHANGE][c] {
                self.join(b, c);
            }
        }
        true
    }
}

/// How near two sorted bags are, if at least 0.6 of all their tokens are in both. A larger number is nearer.
fn nearness(a: &[u64], b: &[u64]) -> Option<u64> {
    let all = a.len() + b.len();
    // shared / (all - shared) >= 0.6
    let enough = |shared: usize| shared * 8 >= all * 3;
    let (mut i, mut j, mut shared) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        if !enough(shared + (a.len() - i).min(b.len() - j)) {
            return None;
        }
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => (i, j, shared) = (i + 1, j + 1, shared + 1),
        }
    }
    // Two empty bodies are equal.
    enough(shared).then(|| ((shared as u64) << 32) / all.max(1) as u64)
}

#[derive(Default)]
struct Report {
    tested: Tested,
    anchors: BTreeMap<(&'static str, String), usize>,
}

impl Report {
    /// `amount` says how much is lost and never how much is there, so that the anchor stays when the target moves.
    fn finding(&mut self, rule: &'static str, test: &Test<'_>, amount: &str, expected: String, actual: String, detail: String) -> Finding {
        let mut anchor = format!("{}\0{amount}", test.place());
        // Tests of one name in one file are findings of their own.
        let equal = self.anchors.entry((rule, anchor.clone())).or_default();
        *equal += 1;
        if *equal > 1 {
            anchor = format!("{anchor}\0{equal}");
        }
        Finding::of(Problem {
            blocks: true,
            rule: rule.into(),
            file: test.file.into(),
            line: test.fact.line,
            symbol: test.symbol(),
            expected,
            actual,
            detail,
            anchor,
        })
    }

    fn pair(&mut self, before: &Test<'_>, after: &Test<'_>) {
        let (had, has) = (before.fact.asserts, after.fact.asserts);
        let lost = if has < had {
            Some((format!("asserts -{}", had - has), format!("at least {had} asserts"), has.to_string()))
        } else if after.tokens.is_empty() && !before.tokens.is_empty() {
            Some(("emptied".into(), "a body".into(), "an empty body".into()))
        } else {
            None
        };
        if let Some((amount, expected, actual)) = lost {
            let mut detail = String::from("the test checks less than on the target");
            if (before.file, before.name()) != (after.file, after.name()) {
                detail += &format!(", where it is {}", before.symbol());
            }
            if has < had {
                detail += &format!(": {} assert{} fewer", had - has, if had - has == 1 { "" } else { "s" });
                if let Some(name) = after.helper() {
                    detail += &format!(". It calls `{name}`, which has asserts. If they moved there, the owner can approve the change once for all its tests");
                }
            }
            let mut finding = self.finding("goodfence-test-weakened", after, &amount, expected, actual, detail);
            finding.words = if amount == "emptied" { format!("{}: empty body", after.called()) } else { format!("{}: {has} of {had} asserts left", after.called()) };
            finding.subject = subject([before.body(), after.body()].concat());
            self.tested.findings.push(finding);
        }
        self.skip(Some(before), after, false);
    }

    fn skip(&mut self, before: Option<&Test<'_>>, after: &Test<'_>, is_new: bool) {
        let (explained, no_reason) = (after.fact.explained, after.fact.no_reason);
        if after.fact.skipped && !before.is_some_and(|b| b.fact.skipped) && !(is_new && explained && !no_reason) {
            let detail = match (is_new, explained, no_reason) {
                (true, true, true) => CLASS_DOES_NOT_RUN,
                (true, _, false) => NEW_ONE_DOES_NOT_RUN,
                _ => DOES_NOT_RUN,
            }
            .into();
            let mut finding = self.finding("goodfence-test-skip-added", after, "skipped", "a test that runs".into(), "skipped".into(), detail);
            finding.words = format!("{} does not run", after.called());
            let nothing = [&b""[..]; 2];
            finding.subject = subject([before.map_or(nothing, Test::body), after.body()].concat());
            self.tested.findings.push(finding);
        }
    }

    /// Nothing tells which test without a title is which. So where one is new, edited or gone, the tests of its package that
    /// are not the same on both sides count together, whatever title they have. Whether any package has less now.
    fn packages(&mut self, pairs: &Pairs<'_, '_>) -> bool {
        let mut packages: BTreeMap<&str, [Vec<&Test<'_>>; 2]> = BTreeMap::new();
        let (mut whole, mut edited) = (packages.clone(), BTreeSet::new());
        let partners: BTreeMap<_, _> = pairs.joined.iter().flat_map(|&(b, c)| [((TARGET, b), &pairs.tests[CHANGE][c]), ((CHANGE, c), &pairs.tests[TARGET][b])]).collect();
        for side in [TARGET, CHANGE] {
            for (i, test) in pairs.tests[side].iter().enumerate() {
                whole.entry(&test.package).or_default()[side].push(test);
                let partner = partners.get(&(side, i));
                if partner.is_some_and(|partner| partner.text() == test.text()) {
                    continue;
                }
                if side == CHANGE {
                    edited.insert(test.language);
                }
                // One that goes to another package fills no gap there.
                if partner.is_none_or(|partner| partner.package == test.package) {
                    packages.entry(&test.package).or_default()[side].push(test);
                }
            }
        }
        // One that leaves a system out is told and let through, so it makes up for nothing. One without a body checks nothing.
        let is_run = |test: &Test<'_>| !test.fact.skipped && !test.fact.guarded && !test.tokens.is_empty();
        let count = |tests: &[&Test<'_>]| {
            let run = tests.iter().filter(|test| is_run(test));
            (run.clone().count(), run.map(|test| u64::from(test.fact.asserts)).sum::<u64>())
        };
        let kept = pairs.joined.iter().map(|&(b, c)| (&pairs.tests[TARGET][b], &pairs.tests[CHANGE][c]));
        let kept: BTreeSet<_> = kept.filter(|(b, c)| is_run(c) && c.fact.asserts >= b.fact.asserts).map(|(b, _)| std::ptr::from_ref(b)).collect();
        let has_less = |[had, has]: &[Vec<&Test<'_>>; 2]| count(has).0 < count(had).0 || count(has).1 < count(had).1;
        // Tests that change places leave a gap where they stood. Without a package that has less in all, nothing is lost.
        let fallen: BTreeSet<_> = whole.values().filter(|sides| has_less(sides)).map(|[had, _]| had[0].language).collect();
        let mut is_less = false;
        for (package, [had, has]) in packages {
            let Some(test) = has.iter().chain(&had).find(|test| !test.titled()) else { continue };
            let ((run, asserts), (runs, left)) = (count(&had), count(&has));
            if !edited.contains(test.language) {
                had.iter().filter(|test| !test.titled()).for_each(|test| self.removed(test));
            } else if fallen.contains(test.language) && (runs < run || left < asserts) {
                is_less = true;
                let [expected, actual] = [(run, asserts), (runs, left)].map(|(tests, asserts)| format!("active tests: {tests}, asserts: {asserts}"));
                let amount = format!("{package} tests -{} asserts -{}", run.saturating_sub(runs), asserts.saturating_sub(left));
                let lost = had.iter().find(|test| test.titled() && is_run(test) && !kept.contains(&std::ptr::from_ref(**test)));
                let lost = lost.map(|test| format!(". `{}` is gone or checks less", test.name())).unwrap_or_default();
                let detail = format!("the changed tests of the package {package} count together, because one of them has no fixed title. Now {actual}; on the target {expected}{lost}. {WAY_ON}");
                let mut finding = self.finding("goodfence-test-weakened", test, &amount, expected.clone(), actual.clone(), detail);
                finding.words = format!("changed tests of {package}: {actual}, before {expected}");
                finding.subject = subject(had.iter().chain(&has).flat_map(|test| test.body()));
                self.tested.findings.push(finding);
            }
        }
        is_less
    }

    fn removed(&mut self, before: &Test<'_>) {
        let detail = "no new test has its name or a similar body".into();
        let mut finding = self.finding("goodfence-test-removed", before, "removed", "the test".into(), "gone".into(), detail);
        finding.words = format!("{} is gone", before.called());
        finding.subject = subject(before.body());
        self.tested.removed.push(finding);
    }

    /// One finding for each file with tests that nobody compared.
    fn too_many(&mut self, before: &[Test<'_>], after: &[Test<'_>], pairs: &Pairs<'_, '_>) {
        let new = pairs.open(CHANGE).count();
        let mut files = BTreeSet::new();
        // Nobody knows what is in it, so the approval holds only while none of these tests changes.
        let all = [(TARGET, before), (CHANGE, after)].map(|(side, tests)| subject(pairs.open(side).flat_map(|i| tests[i].body())));
        for test in pairs.open(TARGET).map(|b| &before[b]).filter(|t| files.insert(t.file)) {
            let detail = format!("too many tests are gone and new at once to find out which became which: {new} of {} are new", after.len());
            let mut finding = self.finding("goodfence-test-weakened", test, "not compared", "a smaller change".into(), "not compared".into(), detail);
            finding.words = format!("tests of {} not compared", test.file);
            finding.subject = Sha256::digest(subject([test.file.as_bytes(), &all[TARGET], &all[CHANGE]])).to_vec();
            self.tested.findings.push(finding);
        }
    }
}

#[cfg(test)]
mod comparisons {
    use super::*;
    use crate::facts_types::{FileFacts, FileRole, LangDialect};
    use crate::law::approval::{Place, sort};

    type Row<'a> = (&'a str, &'a str, u32, &'a str);

    /// A tree with these tests: file, name, asserts and one token per word. A name with `~` before it is skipped.
    fn tree(rows: &[Row<'_>]) -> Scan {
        let mut files: BTreeMap<&str, Vec<TestFact>> = BTreeMap::new();
        for &(file, name, asserts, body) in rows {
            let bare = name.trim_start_matches('~');
            let line = bare.rsplit_once("@L").map_or(1, |(_, line)| line.parse().unwrap());
            let tokens = body.split_whitespace().map(|w| w.bytes().fold(7, |h: u64, b| h * 257 + u64::from(b))).collect();
            let fact = TestFact { name: bare.into(), line, asserts, skipped: bare != name, explained: false, no_reason: false, guarded: false, tokens, body: body.into() };
            files.entry(file).or_default().push(fact);
        }
        let mut scan = Scan::empty();
        for (path, tests) in files {
            let mut file = FileFacts {
                raw_path: path.into(),
                content_sha256: String::new(),
                dialect: match path.rsplit_once('.').map(|(_, end)| end) {
                    Some("rs") => LangDialect::Rust,
                    Some("js") => LangDialect::JavaScript,
                    Some("ts") => LangDialect::TypeScript,
                    Some("c") => LangDialect::C,
                    Some("cpp") => LangDialect::Cpp,
                    _ => LangDialect::Python2,
                },
                role: FileRole::Test,
                decode_mode: String::new(),
                line_count: 1,
                token_count: 1,
                bodies: vec![],
                imports: vec![],
                directives: vec![],
                errors: vec![],
                ignores: vec![],
                reach: Default::default(),
                names: Default::default(),
                test_integrity: Default::default(),
            };
            file.test_integrity.tests = tests;
            scan.files.push(file);
        }
        scan
    }

    /// Findings and gone tests, each as rule and anchor.
    fn answer(before: &[Row<'_>], after: &[Row<'_>]) -> (Vec<String>, Vec<String>) {
        let tested = compare(&tree(before), &tree(after)).unwrap();
        let names = |findings: Vec<Finding>| {
            let mut names: Vec<String> =
                findings.iter().map(|f| format!("{} {}", f.rule.trim_start_matches("goodfence-test-"), f.anchor.replace('\0', " "))).collect();
            names.sort();
            names
        };
        (names(tested.findings), names(tested.removed))
    }

    fn own(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    const A: Row<'_> = ("t.py", "test_a", 3, "a b c d e");
    const B: Row<'_> = ("t.py", "test_b", 2, "p q r s t");

    #[test]
    fn rows_of_the_law() {
        // Row, target, change, findings, gone tests. What stops, asks or only prints is decided where the policy is known.
        type Case<'a> = (&'a str, &'a [Row<'a>], &'a [Row<'a>], &'a [&'a str], &'a [&'a str]);
        let cases: &[Case<'_>] = &[
            ("5", &[A, B], &[A, ("t.py", "~test_b", 2, "p q r s t")], &["skip-added t.py test_b skipped"], &[]),
            ("41 to 47", &[A, B], &[A], &[], &["removed t.py test_b removed"]),
            ("48", &[A, B], &[A, ("t.py", "test_b2", 2, "p q r s u")], &[], &[]),
            ("49", &[A, B], &[A, ("t.py", "test_b2", 1, "p q r s u")], &["weakened t.py test_b2 asserts -1"], &[]),
            ("50", &[A, B], &[A, ("u.py", "test_b", 2, "p q r s t")], &[], &[]),
            ("51", &[A, B], &[("t.py", "test_a", 1, "a b c d e"), B], &["weakened t.py test_a asserts -2"], &[]),
            ("52", &[A, B], &[A, B, ("t.py", "~test_c", 1, "z")], &["skip-added t.py test_c skipped"], &[]),
            ("N1", &[A], &[("t.py", "test_a2", 1, "a b c d f")], &["weakened t.py test_a2 asserts -2"], &[]),
            ("N2", &[("a.py", "x", 2, "k"), ("b.py", "x", 2, "k")], &[("c.py", "x", 2, "k")], &[], &["removed b.py x removed"]),
            ("N3", &[("a.py", "x", 1, "k"), ("b.py", "x", 1, "m")], &[("a.py", "x", 1, "k")], &[], &["removed b.py x removed"]),
            (
                "N4",
                &[("t.py", "~test_old", 1, "o"), ("t.py", "test_auth", 1, "k")],
                &[("t.py", "~test_auth", 1, "k")],
                &["skip-added t.py test_auth skipped"],
                &["removed t.py test_old removed"],
            ),
            ("N5", &[("t.js", "it@L1", 3, "k"), ("t.js", "it@L2", 1, "m")], &[("t.js", "it@L1", 1, "new"), ("t.js", "it@L2", 3, "k")], &[], &[]),
        ];
        for (row, before, after, findings, removed) in cases {
            assert_eq!(answer(before, after), (own(findings), own(removed)), "row {row}");
        }
    }

    #[test]
    fn a_thinned_test_does_not_pass_because_another_takes_its_partner() {
        // `test_a` is gone and comes first. It is near enough to `test_b2`, but `test_b` is nearer.
        let before = [("t.py", "test_a", 1, "p q r s x y"), ("t.py", "test_b", 5, "p q r s t u")];
        let after = [("t.py", "test_b2", 1, "p q r s t v")];
        let pairs = own(&["weakened t.py test_b2 asserts -4"]);
        assert_eq!(answer(&before, &after), (pairs.clone(), own(&["removed t.py test_a removed"])));
        // Equally near: the one that loses more.
        let before = [("t.py", "test_a", 1, "p q r s t u"), before[1]];
        assert_eq!(answer(&before, &after).0, pairs);
        // The same name goes before a nearer body.
        let before = [("t.py", "test_a", 1, "p q r"), ("t.py", "test_b", 5, "x y z")];
        assert_eq!(answer(&before, &[("u.py", "test_b", 2, "p q r")]).0, own(&["weakened u.py test_b asserts -3"]));
    }

    #[test]
    fn a_body_is_near_from_three_fifths_on() {
        let gone = own(&["removed t.py test_a removed"]);
        let before = [("t.py", "test_a", 2, "a b c d")];
        assert_eq!(answer(&before, &[("t.py", "test_z", 1, "a b c e")]), (own(&["weakened t.py test_z asserts -1"]), vec![]));
        assert_eq!(answer(&before, &[("t.py", "test_z", 1, "a b e f")]), (vec![], gone.clone()));
        // A token counts as often as it is there.
        assert_eq!(answer(&before, &[("t.py", "test_z", 1, "a a a a b c d")]), (vec![], gone.clone()));
        // The two shortest and longest bodies that can still be near.
        assert!(nearness(&[], &[]).is_some(), "a test without a body beside another");
        assert!(nearness(&[1, 2, 3], &[1, 2, 3, 4, 5]).is_some());
        assert!(nearness(&[1, 2, 3], &[1, 2, 3, 4, 5, 6]).is_none());
        assert_eq!(answer(&[("t.py", "test_a", 2, "a b c")], &[("t.py", "test_z", 1, "a b c d e")]).1, own(&[]));
        assert_eq!(answer(&[("t.py", "test_a", 2, "a b c d e")], &[("t.py", "test_z", 1, "a b c")]).1, own(&[]));
        // Two empty bodies are no sign of a rename.
        assert_eq!(answer(&[("t.py", "test_a", 0, "")], &[("t.py", "test_z", 0, "")]), (vec![], gone));
    }

    #[test]
    fn tests_of_one_name_in_one_file_are_all_compared() {
        let before = [("t.py", "test_a", 5, "a b c d e"), ("t.py", "test_a", 3, "p q r")];
        // The thinned one stands behind the one that did not change.
        let after = [("t.py", "test_a", 3, "p q r"), ("t.py", "test_a", 2, "a b")];
        assert_eq!(answer(&before, &after), (own(&["weakened t.py test_a asserts -3"]), vec![]));
        let after = [("t.py", "test_a", 4, "a b c d"), ("t.py", "test_a", 2, "p q")];
        let both = own(&["weakened t.py test_a asserts -1", "weakened t.py test_a asserts -1 2"]);
        assert_eq!(answer(&before, &after), (both, vec![]));
        assert_eq!(answer(&before, &after[..1]), (own(&["weakened t.py test_a asserts -1"]), own(&["removed t.py test_a removed"])));
    }

    #[test]
    fn an_emptied_body_is_found_without_a_lost_assert() {
        let before = [("t.py", "test_a", 0, "run it")];
        assert_eq!(answer(&before, &[("t.py", "test_a", 0, "")]).0, own(&["weakened t.py test_a emptied"]));
        assert_eq!(answer(&before, &[("t.py", "test_a", 0, "run")]).0, own(&[]));
        assert_eq!(answer(&[("t.py", "test_a", 0, "")], &[("t.py", "test_a", 0, "")]).0, own(&[]));
    }

    #[test]
    fn a_skip_is_new_once() {
        let skipped = ("t.py", "~test_a", 2, "a b c d e");
        for moved in [("u.py", "~test_a", 2, "a b c d e"), ("t.py", "~test_z", 2, "a b c d f"), ("t.py", "test_a", 2, "a b c d e")] {
            assert_eq!(answer(&[skipped], &[moved]), (vec![], vec![]));
        }
        let new = [("t.py", "~test_z", 1, "a b c d f")];
        let both = own(&["skip-added t.py test_z skipped", "weakened t.py test_z asserts -1"]);
        assert_eq!(answer(&[("t.py", "test_a", 2, "a b c d e")], &new).0, both);
    }

    #[test]
    fn tests_without_a_title_count_with_their_package() {
        let less = |place: &str, package: &str, tests: u32, asserts: u32| vec![format!("weakened {place} it jsts:{package} tests -{tests} asserts -{asserts}")];
        let before = [("red/a.js", "it@L1", 3, "k"), ("red/b.js", "sums", 2, "m"), ("red/b.js", "~it@L9", 2, "o")];
        let (one, name, off) = (before[0], before[1], before[2]);
        // What stands with the same text on both sides says nothing, wherever it is and with or without a title.
        for moved in [("blue/a.js", "it@L7", 3, "k"), ("blue/a.js", "loads", 3, "k")] {
            assert_eq!(answer(&before, &[moved, name, off]), (vec![], vec![]));
            assert_eq!(answer(&[moved, name, off], &before), (vec![], vec![]));
        }
        // Without any other change a deletion is told, also of a skipped one.
        assert_eq!(answer(&before, &[name]), (vec![], own(&["removed red/a.js it removed", "removed red/b.js it removed"])));
        assert_eq!(answer(&before, &[one, off]), (vec![], own(&["removed red/b.js sums removed"])));
        // Beside another change nothing may be less, whether it has a title or not.
        assert_eq!(answer(&before, &[("red/b.js", "sums", 2, "m2"), off]), (less("red/a.js", "red", 1, 3), vec![]));
        assert_eq!(answer(&before, &[("red/a.js", "it@L1", 1, "x"), name, off]), (less("red/a.js", "red", 0, 2), vec![]));
        assert_eq!(answer(&before, &[("red/a.js", "loads", 1, "x"), name, off]), (less("red/a.js", "red", 0, 2), vec![]));
        assert_eq!(answer(&before, &[("red/a.js", "loads", 4, "x"), ("blue/a.js", "it@L1", 1, "y"), name, off]), (vec![], vec![]));
        assert_eq!(answer(&before, &[("red/a.js", "it@L1", 4, "x"), off]), (less("red/a.js", "red", 1, 1), own(&["removed red/b.js sums removed"])));
        // Another package makes up for nothing, and neither does another language, a skipped test or a title elsewhere.
        assert_eq!(answer(&before, &[("red/a.js", "it@L1", 2, "x"), ("blue/a.js", "it@L1", 9, "y"), name, off]), (less("red/a.js", "red", 0, 1), vec![]));
        assert_eq!(answer(&[one], &[("red/a.js", "it@L1", 2, "x"), ("red/a.cpp", "y", 9, "y")]), (less("red/a.js", "red", 0, 1), vec![]));
        assert_eq!(answer(&[one], &[("red/a.js", "~it@L1", 3, "x")]), (less("red/a.js", "red", 1, 3), vec![]));
        assert_eq!(answer(&[one, ("red/b.js", "same", 3, "k")], &[("red/a.js", "it@L1", 1, "x"), ("red/b.js", "same", 3, "k")]), (less("red/a.js", "red", 0, 2), vec![]));
        // Tests that change places take nothing away, if no package has less in all. One that moves in makes up for nothing.
        let (x, y) = (("red/a.js", "it@L1", 1, "x"), ("blue/a.js", "it@L1", 1, "y"));
        assert_eq!(answer(&[x, y], &[("red/a.js", "it@L1", 1, "y"), ("blue/a.js", "it@L1", 2, "x2")]), (vec![], vec![]));
        assert_eq!(answer(&[x, y], &[("red/a.js", "it@L1", 1, "y"), ("blue/a.js", "it@L1", 0, "x2")]).0, less("red/a.js", "red", 1, 1));
        assert_eq!(answer(&[one, y], &[("red/a.js", "it@L1", 2, "k2"), ("red/a.js", "it@L5", 1, "y")]), (less("red/a.js", "red", 0, 1), vec![]));
        // Its copy in another package does not stand for a test that checks less under its own title, also beside a twin.
        let (long, copy) = (("red/a.js", "long", 3, "k"), ("blue/c.js", "it@L1", 3, "k"));
        assert_eq!(answer(&[long], &[("red/a.js", "long", 1, "k1"), copy]).0, own(&["weakened red/a.js long asserts -2"]));
        assert_eq!(answer(&[long, ("red/a.js", "twin", 3, "k")], &[("red/a.js", "long", 1, "z"), ("red/a.js", "twin", 3, "p"), copy]).0, own(&["weakened red/a.js long asserts -2"]));
        // One that goes to another file with its title and its text is itself, whatever else has that text or that title there.
        let (kept, free) = (("red/a.js", "kept", 3, "s t u c c c"), ("red/a.js", "it@L1", 3, "s t u c c c"));
        let (gone, more, small) = (("red/b.js", "kept", 3, "s t u c c c"), ("red/a.js", "it@L1", 4, "s t u c c c c"), ("red/b.js", "small", 2, "s t u c c"));
        assert_eq!(answer(&[kept, free], &[more, gone, small]), (vec![], vec![]));
        assert_eq!(answer(&[kept, free], &[more, small]).0, own(&["weakened red/b.js small asserts -1"]));
        assert_eq!(answer(&[kept], &[("red/a.js", "kept", 1, "z"), gone]), (vec![], vec![]));
        // It may only get another title in its package, and one that was skipped may run again without one.
        let elsewhere = ("blue/c.js", "kept", 1, "z");
        assert_eq!(answer(&[kept], &[("red/a.js", "total", 3, "s t u c c c"), elsewhere]), (vec![], vec![]));
        assert_eq!(answer(&[("red/a.js", "~kept", 3, "s t u c c c")], &[free, elsewhere]), (vec![], vec![]));
        // But its copy in another package hides nothing, also if the thinner one stands in another file.
        assert_eq!(answer(&[kept], &[("red/b.js", "kept", 1, "z"), ("blue/c.js", "kept", 3, "s t u c c c")]).0, own(&["weakened red/b.js kept asserts -2"]));
        // One that goes to another package under its title fills no gap there, and neither does one that stays with another title.
        let (from, gap) = (("blue/c.js", "sums", 2, "n"), ("red/a.js", "it@L1", 2, "x"));
        assert_eq!(answer(&[from, gap], &[("red/a.js", "sums", 3, "n2")]), (less("red/a.js", "red", 1, 2), vec![]));
        assert_eq!(answer(&[long, gap], &[("red/a.js", "total", 3, "k"), copy]), (less("red/a.js", "red", 1, 2), vec![]));
        assert_eq!(answer(&[from, ("blue/c.js", "it@L5", 2, "n"), ("red/a.js", "sums", 0, "y")], &[("blue/c.js", "sums", 3, "n3"), ("red/a.js", "sums", 2, "n")]).0, less("blue/c.js", "blue", 1, 1));
        // An empty one was no test that ran, so nothing is lost with it.
        assert_eq!(answer(&[("red/a.js", "it@L1", 0, ""), y], &[("blue/a.js", "it@L1", 1, "y"), ("blue/a.js", "it@L2", 1, "z")]), (vec![], vec![]));
        // One that gets the name of another test hides nothing of that one, whether it is gone or stands there with less.
        let taken = ("red/b.js", "sums", 3, "k");
        assert_eq!(answer(&before, &[taken, off]), (vec![], own(&["removed red/b.js sums removed"])));
        assert_eq!(answer(&before, &[taken, ("red/b.js", "sums", 1, "m2"), off]).0, own(&["weakened red/b.js sums asserts -1"]));
        assert_eq!(answer(&before, &[taken, ("red/b.js", "it@L9", 2, "m"), off]), (vec![], vec![]));
        // One that gives its name away is still there, but only with all it had.
        assert_eq!(answer(&[name], &[("red/b.js", "sums", 1, "x"), ("red/b.js", "it@L9", 2, "m")]), (vec![], vec![]));
        assert_eq!(answer(&[name], &[("red/b.js", "sums", 1, "x"), ("red/b.js", "it@L9", 1, "m")]).0, own(&["weakened red/b.js sums asserts -1"]));
        // One of them runs again. A skipped one was never lost.
        assert_eq!(answer(&before, &[one, name, ("red/b.js", "it@L9", 0, "o")]), (vec![], vec![]));
        // A title that only looks like a line is a title.
        let titled = |asserts| tree(&[("t.js", "it@L7", asserts, "k")]);
        let (mut before, mut after) = (titled(3), titled(1));
        before.files[0].test_integrity.tests[0].line = 1;
        after.files[0].test_integrity.tests[0].line = 2;
        assert_eq!(compare(&before, &after).unwrap().findings.len(), 1);
    }

    #[test]
    fn tests_of_two_languages_are_never_compared() {
        let old = ("t.rs", "adds", 2, "a b c d e");
        let script = |asserts| ("t.js", "adds", asserts, "a b c d e");
        // The script test has the name and even the body, and the Rust test is the one that got another name.
        assert_eq!(answer(&[old], &[("t.rs", "adds2", 2, "a b c d f"), script(1)]), (vec![], vec![]));
        assert_eq!(answer(&[old], &[("t.rs", "adds2", 1, "a b c d f"), script(2)]), (own(&["weakened t.rs adds2 asserts -1"]), vec![]));
        assert_eq!(answer(&[old], &[script(2)]), (vec![], own(&["removed t.rs adds removed"])));
        assert_eq!(answer(&[old, script(2)], &[old, script(1)]).0, own(&["weakened t.js adds asserts -1"]));
        // A file with another ending can be of the same language.
        for (from, to) in [("t.js", "t.ts"), ("t.c", "t.cpp")] {
            assert_eq!(answer(&[(from, "x", 2, "k")], &[(to, "x", 2, "k")]), (vec![], vec![]));
            assert_eq!(answer(&[(from, "x", 2, "k")], &[(to, "x", 1, "k")]).0, vec![format!("weakened {to} x asserts -1")]);
        }
    }

    /// A test of a random tree. Its body is a word and a number of edits.
    #[derive(Clone, Copy, PartialEq)]
    struct Random {
        file: &'static str,
        title: Option<&'static str>,
        body: (&'static str, usize),
        asserts: u32,
        state: State,
    }

    #[derive(Clone, Copy, PartialEq, PartialOrd, Eq, Ord)]
    enum State {
        Runs,
        Skipped,
        OnSomeSystems,
    }

    impl Random {
        fn package(&self) -> &'static str {
            self.file.split_once('/').unwrap().0
        }

        /// Version 0.18.0 counted no test that is empty or always true.
        fn counts(&self) -> bool {
            self.is_active() && self.body.0 != "true"
        }

        fn is_active(&self) -> bool {
            self.state == State::Runs && self.body.0 != "empty"
        }

        fn has_title(&self, other: &Self) -> bool {
            self.title == other.title
        }

        fn has_text(&self, other: &Self) -> bool {
            (self.body, self.asserts) == (other.body, other.asserts)
        }

        /// Whether `other` can be this test in another package: with the same text, or with a title and no check less.
        fn may_be(&self, other: &Self) -> bool {
            let is_same = self.has_text(other) || self.title.is_some() && other.title.is_some() && (self.title == other.title || self.body.0 == other.body.0) && self.asserts <= other.asserts;
            is_same && self.counts() && other.counts() && self.package() != other.package() && self.file.ends_with("cpp") == other.file.ends_with("cpp")
        }
    }

    fn random_scan(tests: &[Random]) -> Scan {
        let rows: Vec<_> = tests.iter().zip(1..).map(|(test, line)| {
            let name = test.title.map_or(format!("it@L{line}"), String::from);
            let words: String = if test.body.0 == "empty" { String::new() } else { (0..5).map(|n| format!("{}{n} ", test.body.0)).collect::<String>() + &format!("edit{} ", test.body.1) };
            (format!("{}{name}", if test.state == State::Runs { "" } else { "~" }), words + &"check ".repeat(test.asserts as usize))
        }).collect();
        let mut scan = tree(&tests.iter().zip(&rows).map(|(test, (name, body))| (test.file, name.as_str(), test.asserts, body.as_str())).collect::<Vec<_>>());
        for file in &mut scan.files {
            let own = tests.iter().zip(1..).filter(|(test, _)| test.file == file.raw_path);
            for (fact, (test, line)) in file.test_integrity.tests.iter_mut().zip(own) {
                (fact.line, fact.guarded) = (line, test.state == State::OnSomeSystems);
            }
        }
        scan
    }

    /// The rule of version 0.18.0: in no package may fewer tests run, and all of them together may not have fewer checks.
    fn has_fallen(before: &[Random], after: &[Random], counts: fn(&Random) -> bool) -> bool {
        let sums = |tests: &[Random], package: &str| {
            let own = tests.iter().filter(|test| counts(test) && test.package() == package);
            (own.clone().count(), own.map(|test| test.asserts).sum::<u32>())
        };
        before.iter().map(Random::package).any(|package| {
            let ((tests, asserts), (now, left)) = (sums(before, package), sums(after, package));
            now < tests || left < asserts
        })
    }

    /// Whether nothing has fallen once the tests are out on both sides that may have moved to another package.
    fn is_only_moved(before: &[Random], after: &[Random], may_go: &dyn Fn(&Random) -> bool) -> bool {
        let without = |tests: &[Random], at: usize| [&tests[..at], &tests[at + 1..]].concat();
        !has_fallen(before, after, Random::counts)
            || (0..before.len()).any(|b| may_go(&before[b]) && (0..after.len()).any(|c| before[b].may_be(&after[c]) && is_only_moved(&without(before, b), &without(after, c), may_go)))
    }

    /// Whether the package of `old` has fewer tests now that are the `same`.
    fn is_fewer(before: &[Random], after: &[Random], old: &Random, same: fn(&Random, &Random) -> bool) -> bool {
        let count = |tests: &[Random]| tests.iter().filter(|test| test.package() == old.package() && same(old, test)).count();
        count(after) < count(before)
    }

    /// What version 0.18.0 stops still stops, and what it lets pass still passes. Each difference has a name here.
    #[test]
    fn random_changes_get_the_answer_of_the_plain_sums() {
        const FILES: [&str; 4] = ["red/a.js", "red/b.js", "blue/a.js", "tan/a.cpp"];
        const TITLES: [Option<&str>; 4] = [None, Some("a"), Some("b"), Some("c")];
        let changes = std::env::var("RANDOM_CHANGES").map_or(20_000, |count| count.parse().unwrap());
        let mut seed = 7_u64;
        let mut next = |below: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % below
        };
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for _ in 0..changes {
            let mut one = || {
                let state = [State::Runs, State::Runs, State::Runs, State::Runs, State::Runs, State::Runs, State::Skipped, State::OnSomeSystems][next(8)];
                let body = ["f", "g", "h", "f", "g", "h", "f", "g", "empty", "true"][next(10)];
                // Only a test with a title can be one for some systems.
                let title = if state == State::OnSomeSystems { TITLES[1 + next(3)] } else { TITLES[next(6) % 4] };
                Random { file: FILES[next(4)], title, body: (body, 0), asserts: match body { "empty" => 0, "true" => 1, _ => next(4) as u32 }, state }
            };
            let mut before: Vec<_> = (0..8).map(|_| one()).collect();
            let new = [one(), one(), one()];
            before.truncate(1 + next(8));
            let mut after = before.clone();
            for new in &new[..1 + next(3)] {
                let (at, to) = (next(after.len().max(1)), next(after.len().max(1)));
                let is_real = after.get(at).is_some_and(|test| !matches!(test.body.0, "empty" | "true"));
                match next(9) {
                    _ if after.is_empty() => after.push(*new),
                    0 if is_real => after[at].body.1 += 1,
                    1 if is_real => after[at].asserts = next(4) as u32,
                    2 => drop(after.remove(at)),
                    3 if after[at].state != State::OnSomeSystems => after[at].title = new.title,
                    4 => after[at].file = new.file,
                    5 if after[at].title.is_some() => after[at].state = new.state,
                    6 => after.push(Random { file: new.file, title: new.title.or(after[at].title), ..after[at] }),
                    7 => (after[at].file, after[to].file) = (after[to].file, after[at].file),
                    8 if after[at].state != State::OnSomeSystems => after.push(Random { file: new.file, title: None, ..after[at] }),
                    _ => after.push(*new),
                }
            }
            let tested = compare(&random_scan(&before), &random_scan(&after)).unwrap();
            let is_told = |file: &str, line: u32| tested.new.contains(&(file.to_owned(), line));
            // Each new skip and each new test without a real check stops at its place, then as now.
            let places = |tests: &[Random], is_after: bool| {
                let mut places: BTreeMap<_, usize> = BTreeMap::new();
                for (test, _) in tests.iter().zip(1..).filter(|(test, line)| !test.counts() && !(is_after && is_told(test.file, *line))) {
                    *places.entry((test.file, test.title, test.state, if test.state == State::Runs { test.body.0 } else { "" })).or_default() += 1;
                }
                places
            };
            let old_places = places(&before, false);
            if places(&after, true).iter().any(|(place, count)| old_places.get(place).is_none_or(|old| old < count)) {
                continue;
            }
            let findings: Vec<_> = tested.findings.iter().filter(|finding| !is_told(&finding.file, finding.line)).collect();
            let shown = || {
                let show = |tests: &[Random]| tests.iter().map(|t| format!("{} {:?} {:?} x{} {}", t.file, t.title, t.body, t.asserts, t.state as u8)).collect::<Vec<_>>().join("\n  ");
                format!("\n  {}\n=>\n  {}\n{:?}", show(&before), show(&after), findings.iter().map(|finding| &finding.anchor).collect::<Vec<_>>())
            };
            // Whether the title of an old test is gone from its package. One without a title may have got it there.
            let got_title = |new: &Random| {
                let is_same = |a: &Random, b: &Random| a.has_title(b) && a.has_text(b);
                before.iter().any(|old| old.title.is_none() && old.package() == new.package() && old.has_text(new) && is_fewer(&before, &after, old, is_same))
            };
            let own: Vec<_> = after.iter().filter(|new| !got_title(new)).copied().collect();
            let has_no_title = |old: &Random| is_fewer(&before, &own, old, Random::has_title);
            if has_fallen(&before, &after, Random::counts) {
                let is_removed = |test: &Random, line: u32| tested.removed.iter().any(|gone| (gone.file.as_str(), gone.line) == (test.file, line));
                let left: Vec<_> = before.iter().zip(1..).filter(|(test, line)| !is_removed(test, *line)).map(|(test, _)| *test).collect();
                let name = match findings.is_empty() {
                    false => "stops",
                    // Changelog: deleted tests warn.
                    true if !has_fallen(&left, &after, Random::counts) => "told as removed",
                    true if is_only_moved(&left, &after, &|old| old.title.is_none() || has_no_title(old)) => "moved to another package",
                    true => panic!("0.18.0 stops this:{}", shown()),
                };
                *seen.entry(name).or_default() += 1;
                continue;
            }
            *seen.entry("passes").or_default() += usize::from(findings.is_empty());
            let times = |tests: &[Random], one: &Random| tests.iter().filter(|test| *test == one).count();
            for finding in &findings {
                let test = after[..].get(finding.line as usize - 1).filter(|test| test.file == finding.file);
                let is_package = finding.detail.contains("count together");
                // Only what is not there any more can be what this test had before: one with its title that is not in its package
                // with its text, or one whose title and whose text have both gone from there.
                let is_less = |old: &Random, new: &Random| {
                    let is_gone = |same| is_fewer(&before, &after, old, same);
                    let is_one = if old.title == new.title {
                        is_gone(|a, b| a.has_title(b) && a.has_text(b)) && (old.package() == new.package() || has_no_title(old) && is_gone(Random::has_text))
                    } else {
                        old.body.0 == new.body.0 && has_no_title(old) && is_gone(Random::has_text)
                    };
                    old.title.is_some() && is_one && old.file.ends_with("cpp") == new.file.ends_with("cpp") && (old.asserts > new.asserts || new.body.0 == "empty")
                };
                let is_second = |old: &Random, new: &Random| {
                    let has_other_title = |now: &Random| now.title.is_some() && before.iter().any(|other| other.has_title(now) && !other.has_title(old));
                    let is_there = after.iter().any(|now| now.package() == old.package() && now.has_text(old) && has_other_title(now));
                    let is_one = if old.has_title(new) { old.package() != new.package() } else { old.body.0 == new.body.0 };
                    old.title.is_some() && is_one && old.asserts > new.asserts && is_there && has_no_title(old)
                };
                let name = match test {
                    // Changelog: every skip in C++, JavaScript and TypeScript needs an owner, so also one in the place of another.
                    Some(test) if finding.rule.ends_with("skip-added") && test.state != State::Runs && times(&before, test) < times(&after, test) => "another test is skipped",
                    // Changelog: a test that checks less than before.
                    Some(test) if !is_package && before.iter().any(|old| is_less(old, test)) => "a test with a title checks less",
                    // Titles go before texts, so one that takes the title of another old test is compared with that one.
                    Some(test) if !is_package && before.iter().any(|old| is_second(old, test)) => "the text stands under the title of another test",
                    // Changelog, known limits: one that is always true counts like any other.
                    _ if is_package && has_fallen(&before, &after, Random::is_active) => "one that is always true",
                    _ => panic!("0.18.0 lets this pass:{}", shown()),
                };
                *seen.entry(name).or_default() += 1;
            }
        }
        println!("{changes} changes: {seen:?}");
        assert!(seen.len() >= 7, "{seen:?}");
    }

    #[test]
    fn the_order_of_files_and_tests_changes_nothing() {
        let before = [A, B, ("u.py", "x", 4, "a b c d g"), ("v.py", "x", 2, "p q r s v"), ("v.py", "y", 1, "a b c d h")];
        let after = [("t.py", "test_z", 1, "a b c d f"), ("w.py", "x", 2, "p q r s w"), ("w.py", "~n", 1, "p q r s u"), ("w.py", "m", 0, "a b c d i")];
        let first = answer(&before, &after);
        assert!(!first.0.is_empty());
        for turn in 0..before.len() {
            let (mut b, mut a) = (before, after);
            b.rotate_left(turn);
            a.rotate_left(turn % after.len());
            assert_eq!(answer(&b, &a), first);
        }
    }

    /// `count` tests in one file, all with names and bodies of their own.
    fn many(prefix: &str, count: u64, shared: u64) -> Scan {
        let mut scan = tree(&[("t.py", "seed", 1, "s")]);
        let start = prefix.bytes().fold(0, |h: u64, b| h * 257 + u64::from(b)) << 32;
        let test = |i: u64| TestFact {
            name: format!("{prefix}{i}"),
            line: 1,
            asserts: 1,
            skipped: false,
            explained: false,
            no_reason: false,
            guarded: false,
            tokens: (0..60).map(|k| if k < shared { k } else { start + i * 64 + k }).collect(),
            body: format!("{prefix}{i}"),
        };
        scan.files[0].test_integrity.tests = (0..count).map(test).collect();
        scan
    }

    #[test]
    fn a_change_of_too_many_tests_is_a_finding_and_no_silence() {
        let tested = compare(&many("a", 10_000, 0), &many("b", 10_000, 0)).unwrap();
        assert_eq!(tested.findings.len(), 1);
        assert_eq!(tested.findings[0].anchor, "t.py\0a0\0not compared");
        assert_eq!(tested.removed.len(), 10_000);
        // All near each other: what is remembered has a limit too.
        assert_eq!(compare(&many("a", 3_000, 59), &many("b", 3_000, 59)).unwrap().findings.len(), 1);
        // The same number with other names or lengths is no problem.
        assert_eq!(compare(&many("a", 10_000, 60), &many("b", 10_000, 60)).unwrap().removed.len(), 0);
        assert_eq!(compare(&many("a", 500, 0), &many("b", 500, 0)).unwrap().findings.len(), 0);
    }

    #[test]
    fn an_approval_binds_the_test_and_its_body_and_not_its_place() {
        fn one(before: &[Row<'_>], after: &[Row<'_>]) -> String {
            let tested = compare(&tree(before), &tree(after)).unwrap();
            let place = Place::new("1", "main", "c0ffee").unwrap();
            let open = sort([tested.findings, tested.removed].concat(), &[], &place).open;
            assert_eq!(open.len(), 1);
            open[0].line.clone()
        }
        let thin = ("t.py", "test_a", 1, "a b c");
        let first = one(&[A, B], &[thin, B]);
        assert!(first.starts_with("goodfence approve main: test test_a: 1 of 3 asserts left ["), "{first}");
        // Another test changes, one is new, or the file moves.
        let new = ("t.py", "test_n", 1, "n");
        assert_eq!(first, one(&[A, B], &[new, thin, ("t.py", "test_b", 3, "p q r s t u")]));
        assert_eq!(first, one(&[A], &[("sub/t.py", "test_a", 1, "a b c")]));
        // The body changes on either side with the same number of asserts, or the same happens to another test.
        assert_ne!(first, one(&[A], &[("t.py", "test_a", 1, "a b d")]));
        assert_ne!(first, one(&[("t.py", "test_a", 3, "a b c d f")], &[thin]));
        assert_ne!(first, one(&[("t.py", "test_z", 3, "a b c d e")], &[("t.py", "test_z", 1, "a b c")]));
        let gone = one(&[A, B], &[B]);
        assert!(gone.starts_with("goodfence approve main: test test_a is gone ["), "{gone}");
        assert_ne!(gone, one(&[("t.py", "test_a", 3, "a b c d f"), B], &[B]));
        let skipped = one(&[A], &[("t.py", "~test_a", 3, A.3)]);
        assert!(skipped.starts_with("goodfence approve main: test test_a does not run ["), "{skipped}");
        // The same thing twice is one line with a number, so it does not cover a third.
        let twice = one(&[A, ("u.py", A.1, A.2, A.3)], &[]);
        assert!(twice.ends_with(" x2]") && gone.ends_with(" x1]"), "{twice}");
    }

    /// What the finding of a package says: how to go on, which test with a title lost something, and the line for the owner.
    #[test]
    fn the_finding_of_a_package_names_a_way_and_the_test_that_lost() {
        let (row, sums, adds) = (("t/a.js", "it@L1", 2, "k"), ("t/a.js", "sums", 3, "a b c d e"), ("t/a.js", "adds", 2, "p q r s t"));
        let said = |after: &[Row<'_>]| {
            let found = compare(&tree(&[row, sums, adds]), &tree(after)).unwrap().findings;
            let detail = found.iter().find(|f| f.detail.contains("count together")).map(|f| f.detail.clone()).unwrap();
            assert!(detail.ends_with(WAY_ON), "{detail}");
            let open = sort(found, &[], &Place::new("1", "main", "c0ffee").unwrap()).open;
            assert!(open.iter().any(|card| card.line.starts_with("goodfence approve main: changed tests of jsts:t: ")), "{detail}");
            detail
        };
        let edited = ("t/a.js", "it@L1", 2, "k2");
        // Of two tests with one name the other one still stands.
        let twins = [row, sums, ("t/a.js", "sums", 2, "p q r s t")];
        let found = compare(&tree(&twins), &tree(&[edited, sums])).unwrap().findings;
        assert!(found[0].detail.contains("`sums` is gone or checks less"), "{}", found[0].detail);
        for (after, lost) in [
            (vec![edited, ("t/a.js", "sums", 1, "a b c d x"), adds], Some("sums")),
            (vec![edited, sums], Some("adds")),
            (vec![edited, ("t/a.js", "~sums", 3, "a b c d e"), adds], Some("sums")),
            // One that only has another name now, or that checks more, lost nothing.
            (vec![("t/a.js", "it@L1", 0, "k2"), ("t/a.js", "totals", 3, "a b c d x"), ("t/a.js", "adds", 3, "p q r s x")], None),
            (vec![("t/a.js", "it@L1", 1, "k2"), sums, adds], None),
        ] {
            let detail = said(&after);
            assert_eq!(detail.contains("` is gone or checks less"), lost.is_some(), "{detail}");
            assert!(lost.is_none_or(|name| detail.contains(&format!("`{name}` is gone or checks less"))), "{detail}");
        }
    }

    #[test]
    fn an_approval_of_too_many_tests_ends_with_any_change_of_them() {
        let subject = |after: &Scan| compare(&many("a", 3_000, 59), after).unwrap().findings.remove(0).subject;
        let mut after = many("b", 3_000, 59);
        let first = subject(&after);
        assert_eq!(first, subject(&after));
        after.files[0].test_integrity.tests[2_999].body = "other".into();
        assert_ne!(first, subject(&after));
    }

    #[test]
    fn names_from_a_repository_stay_in_their_fields() {
        let before = [("t.js", "a\nb \u{1b}[31m", 2, "k")];
        let (findings, _) = answer(&before, &[("t.js", before[0].1, 1, "k")]);
        assert_eq!(findings, own(&["weakened t.js a\nb \u{1b}[31m asserts -1"]));
    }
}
