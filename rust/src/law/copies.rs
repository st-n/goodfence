//! Which functions are copies of another one, and which of them the target had.
//!
//! A copy is old if it was one copy of the same family there: by its name in its file, or by its text, also in another file.
//! Each old copy stands for one. All others are new, and a function that nobody touched is not to blame for that.
//!
//! What makes an old copy longer gets a word and stops nobody, as long as one change adds few lines.
use super::ignores::looked;
use crate::{authority::Scan, facts_types::{BodyFact, FileRole}, resolvers::language};
use std::{cmp::Reverse, collections::{BTreeMap, BTreeSet, HashMap}};

pub(super) struct Copy<'a> {
    pub path: &'a str,
    pub lang: &'static str,
    pub line: u32,
    /// The target had this copy.
    pub is_old: bool,
    /// Its text is new or stands in another place.
    pub is_fresh: bool,
    /// The tokens that it had on the target, if it got longer.
    pub grew: Option<[u32; 2]>,
    /// Another one of its family.
    pub twin: (&'a str, u32),
    /// The folder of somebody else that came with this copy and with all that it is like.
    pub came_with: Option<&'a str>,
}

/// So many lines of copied code may one change add to its old copies in one language, where a word is enough.
const MOST_LINES: usize = 100;
/// A line of code has about as many tokens. So nobody hides a copy on few long lines.
const LINE_TOKENS: usize = 12;

/// Folders for the code of others, and how the file begins that says whose it is.
const FOREIGN: [&str; 10] = ["vendor", "vendored", "third_party", "third-party", "thirdparty", "3rdparty", "external", "extern", "ext", "deps"];
const LICENCES: [&str; 4] = ["LICENSE", "LICENCE", "COPYING", "NOTICE"];

/// The outermost new folder of this file that has the code of somebody else: it has its own licence, or it lies in a folder
/// for such code.
fn foreign_folder<'a>(path: &'a str, [old, now]: [&BTreeSet<&str>; 2]) -> Option<&'a str> {
    let is_foreign = |folder: &&str| {
        let inside = format!("{folder}/");
        let below = |paths: &BTreeSet<&str>| paths.range(&*inside..).take_while(|path| path.starts_with(&inside)).map(|path| path[inside.len()..].to_uppercase()).collect::<Vec<_>>();
        let has_licence = || below(now).iter().any(|name| !name.contains('/') && LICENCES.iter().any(|word| name.starts_with(word)));
        let is_in_place = folder.rsplit('/').nth(1).is_some_and(|above| FOREIGN.contains(&&*above.to_lowercase()));
        (is_in_place || has_licence()) && below(old).is_empty()
    };
    path.match_indices('/').map(|(at, _)| &path[..at]).find(is_foreign)
}

struct Body<'a> {
    path: &'a str,
    lang: &'static str,
    fact: &'a BodyFact,
}

/// Tests may be long and have copies.
pub(super) fn is_code(role: FileRole) -> bool {
    role != FileRole::Test
}

/// The functions of all code, and the families among them, without tests.
fn read(scan: &Scan) -> (Vec<Body<'_>>, Vec<Vec<usize>>) {
    let files = scan.files.iter().filter(|f| is_code(f.role)).map(|f| (f.raw_path.as_str(), language(f.dialect), &f.bodies));
    let scripts = scan.scripts.iter().filter(|f| is_code(f.role)).map(|f| (f.path.as_str(), f.lang, &f.bodies));
    let bodies: Vec<_> = files.chain(scripts).flat_map(|(path, lang, bodies)| bodies.iter().map(move |fact| Body { path, lang, fact })).collect();
    let members: BTreeSet<&str> = scan.families.iter().flat_map(|family| &family.members).map(String::as_str).collect();
    let mut at = HashMap::<String, Vec<usize>>::new();
    for (i, body) in bodies.iter().enumerate() {
        // Most files have no copy, so their functions need no name here.
        if members.range(body.path..).next().is_some_and(|member| member.starts_with(body.path)) {
            at.entry(format!("{}{}", body.path, body.fact.symbol)).or_default().push(i);
        }
    }
    let families = scan.families.iter().map(|family| family.members.iter().filter_map(|member| at.get(member)).flatten().copied().collect::<Vec<_>>()).filter(|family| family.len() > 1).collect();
    (bodies, families)
}

/// Which of these the other list does not have. Each one stands for one.
fn more<T: Eq + std::hash::Hash>(now: impl Iterator<Item = T>, old: impl Iterator<Item = T>) -> impl Iterator<Item = T> {
    let mut left = HashMap::<T, usize>::new();
    old.for_each(|one| *left.entry(one).or_default() += 1);
    now.filter(move |one| left.get_mut(one).filter(|n| **n > 0).map(|n| *n -= 1).is_none())
}

/// How many statements and tokens each member of these families shares with another one. A name or a line break makes no
/// difference.
fn shared<'a>(bodies: &[Body<'_>], families: impl Iterator<Item = &'a Vec<usize>>) -> HashMap<usize, [usize; 2]> {
    // How often each statement stands there, and its tokens.
    let count = |at: usize| {
        let mut counts = HashMap::<u64, [usize; 2]>::new();
        for one in &bodies[at].fact.statements {
            looked();
            counts.entry(one.key).or_insert([0, one.weight as usize])[0] += 1;
        }
        counts
    };
    let mut out = HashMap::new();
    for family in families {
        let mut all = HashMap::<u64, usize>::new();
        family.iter().flat_map(|at| count(*at)).for_each(|(key, [n, _])| *all.entry(key).or_default() += n);
        for at in family {
            let most: &mut [usize; 2] = out.entry(*at).or_default();
            let sum = count(*at).into_iter().map(|(key, [n, tokens])| [n.min(all[&key] - n), tokens]).fold([0; 2], |sum, [n, tokens]| [sum[0] + n, sum[1] + n * tokens]);
            *most = [0, 1].map(|i| most[i].max(sum[i]));
        }
    }
    out
}

pub(super) fn copies<'a>(target: &'a Scan, change: &'a Scan) -> Vec<Copy<'a>> {
    let (now, families) = read(change);
    let members: BTreeSet<usize> = families.iter().flatten().copied().collect();
    if members.is_empty() {
        return Vec::new();
    }
    let (was, old_families) = read(target);
    let families_of = |families: &[Vec<usize>]| {
        let mut out = HashMap::<usize, Vec<usize>>::new();
        families.iter().enumerate().for_each(|(i, family)| family.iter().for_each(|at| out.entry(*at).or_default().push(i)));
        out
    };
    let (of, old_of) = (families_of(&families), families_of(&old_families));
    let mut found = BTreeMap::<usize, usize>::new();
    let mut used = vec![false; was.len()];
    type Same<'a> = (Option<&'a str>, &'static str, Option<&'a str>, Option<&'a str>);
    let mut pair = |key: &dyn Fn(&Body<'a>) -> Same<'a>, may: &dyn Fn(&BodyFact, &BodyFact) -> bool| {
        let mut free = HashMap::<_, Vec<usize>>::new();
        // A copy goes first, and those in front before those behind.
        let mut order: Vec<usize> = (0..was.len()).filter(|at| !used[*at]).collect();
        order.sort_by_key(|at| (old_of.contains_key(at), Reverse(*at)));
        order.into_iter().for_each(|at| free.entry(key(&was[at])).or_default().push(at));
        for i in &members {
            if !found.contains_key(i) && let Some(at) = free.get_mut(&key(&now[*i])).and_then(|free| free.pop_if(|at| may(was[*at].fact, now[*i].fact))) {
                (used[at], _) = (true, found.insert(*i, at));
            }
        }
    };
    let digest = |body: &Body<'a>| Some(body.fact.body_digest.as_str());
    let symbol = |body: &Body<'a>| Some(body.fact.symbol.as_str());
    // With the same name at least half of the shorter one has to be in both.
    let is_half = |old: &BodyFact, now: &BodyFact| {
        let [was, is] = [old, now].map(|fact| fact.seed_hashes.len());
        (is - more(now.seed_hashes.iter(), old.seed_hashes.iter()).count()) * 2 >= was.min(is).max(1)
    };
    pair(&|body| (Some(body.path), body.lang, symbol(body), digest(body)), &|_, _| true);
    pair(&|body| (Some(body.path), body.lang, symbol(body), None), &is_half);
    pair(&|body| (None, body.lang, None, digest(body)), &|_, _| true);
    let is_same_text = |i: usize| found.get(&i).is_some_and(|at| was[*at].fact.body_digest == now[i].fact.body_digest);
    let olds = |i: usize| found.get(&i).and_then(|at| old_of.get(at)).into_iter().flatten().copied();
    let mut fresh = BTreeSet::new();
    // Those that were no copy of the family of the target that most of them are from.
    let news: Vec<BTreeSet<usize>> = families.iter().map(|family| {
        let mut sizes = BTreeMap::<usize, usize>::new();
        family.iter().inspect(|_| looked()).flat_map(|i| olds(*i)).for_each(|old| *sizes.entry(old).or_default() += 1);
        let from = sizes.into_iter().max_by_key(|(old, n)| (*n, Reverse(*old))).map(|(old, _)| old);
        let new: BTreeSet<usize> = family.iter().copied().filter(|i| !olds(*i).any(|old| Some(old) == from)).collect();
        // A function that was there and was no copy became one by its own change or by that of another one.
        let touched = if new.iter().any(|i| found.contains_key(i)) { family.iter().collect::<Vec<_>>() } else { new.iter().collect() };
        fresh.extend(touched.into_iter().copied().filter(|i| !is_same_text(*i)));
        new
    }).collect();
    let edited: Vec<(usize, usize)> = found.iter().map(|(i, at)| (*i, *at)).filter(|(i, _)| !fresh.contains(i) && !is_same_text(*i)).collect();
    let touched = |of: &HashMap<usize, Vec<usize>>, side: &dyn Fn(&(usize, usize)) -> usize| edited.iter().filter_map(|one| of.get(&side(one))).flatten().copied().collect::<BTreeSet<_>>();
    let shares = shared(&now, touched(&of, &|one| one.0).iter().map(|family| &families[*family]));
    let before = shared(&was, touched(&old_of, &|one| one.1).iter().map(|family| &old_families[*family]));
    // Only what they share more than before counts, so a copy may get shorter or go its own way.
    let more_lines = |(i, at): &(usize, usize)| {
        let [lines, tokens] = [0, 1].map(|k| shares[i][k].saturating_sub(before.get(at).map_or(0, |old| old[k])));
        lines.max(tokens / LINE_TOKENS)
    };
    let mut grown = BTreeMap::<&str, Vec<(usize, usize)>>::new();
    for (i, lines) in edited.iter().map(|one| (one.0, more_lines(one))).filter(|(_, lines)| *lines > 0) {
        grown.entry(now[i].lang).or_default().push((i, lines));
    }
    let too_much = grown.into_values().filter(|all| all.iter().map(|one| one.1).sum::<usize>() > MOST_LINES);
    fresh.extend(too_much.flatten().map(|one| one.0));
    let is_fresh = |i: usize| fresh.contains(&i);
    // The first two of each family, old ones before new ones, and whether one of it is new.
    let firsts: Vec<(Vec<usize>, bool)> = families.iter().map(|family| {
        let mut all: Vec<_> = family.iter().inspect(|_| looked()).map(|i| (is_fresh(*i), *i)).collect();
        all.sort_unstable();
        (all.iter().take(2).map(|one| one.1).collect(), all.iter().any(|one| one.0))
    }).collect();
    let [old_paths, new_paths] = [target, change].map(|scan| scan.paths.iter().map(String::as_str).chain(scan.files.iter().map(|f| f.raw_path.as_str())).collect::<BTreeSet<_>>());
    // Only a stop asks for it, and a file has one answer for all of its functions.
    let asked: BTreeSet<&str> = members.iter().filter(|i| is_fresh(**i)).map(|i| now[*i].path).collect();
    let came: BTreeMap<&str, &str> = asked.into_iter().filter_map(|path| Some((path, foreign_folder(path, [&old_paths, &new_paths])?))).collect();
    let mut out: Vec<_> = members.iter().copied().map(|i| {
        // Two that nobody touched are no new copies, whatever else made them count.
        let is_old = !is_fresh(i) && !of[&i].iter().any(|family| firsts[*family].1 && news[*family].contains(&i));
        let twin = of[&i].iter().flat_map(|family| &firsts[*family].0).copied().filter(|mate| *mate != i).min_by_key(|mate| (is_fresh(*mate), *mate)).unwrap_or(i);
        let tokens = found.get(&i).filter(|at| old_of.contains_key(at)).map(|at| [was[*at].fact.body_tokens, now[i].fact.body_tokens]);
        let body = &now[i];
        let came_with = came.get(body.path).copied().filter(|folder| of[&i].iter().all(|family| families[*family].iter().all(|mate| came.get(now[*mate].path) == Some(folder))));
        Copy { path: body.path, lang: body.lang, line: body.fact.start_line, is_old, is_fresh: is_fresh(i), grew: tokens.filter(|[was, now]| was < now), twin: (now[twin].path, now[twin].fact.start_line), came_with }
    }).collect();
    out.sort_by_key(|copy| (!copy.is_old, !copy.is_fresh, copy.path, copy.line));
    out
}
