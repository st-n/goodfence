//! Which ignores and which lines of the target stand for those of the change.
//!
//! A line that is silent now needs a line of its own with the same text that was silent for the same codes: in the same
//! file, or in another one that has lost it. So an ignore may get narrower, be split, or move with its code. An old ignore
//! stands for one comment at most: a wide one that goes on may have new lines, and one whose line was edited stays.
//!
//! An ignore over no code has no line to be known by. Such ones are counted: they are new if their package has more ignores.
//! One that is gone stands for one that silences a single line of its file, because joining a call moves its comment there.
use super::{copies::is_code, ignores::{ByCode, Ignore, Key, codes, inside, is_wider, looked}};
use crate::{authority::Scan, cfamily::reach::{Line, NO_WORD}, graph::LayerKey};
use std::{cell::RefCell, cmp::Reverse, collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque}, rc::Rc};

/// For each path the digest of the file, its lines of code, and whether it is code. A test has no lines.
type Texts<'a> = BTreeMap<&'a str, (&'a str, &'a [Line], bool)>;

/// In so many files a line says nothing about where one of them came from.
const COMMON: usize = 16;

fn texts(scan: &Scan) -> Texts<'_> {
    let files = scan.files.iter().map(|file| (file.raw_path.as_str(), file.content_sha256.as_str(), file.reach.code.as_slice(), file.role));
    let scripts = scan.scripts.iter().map(|file| (file.path.as_str(), file.digest.as_str(), file.code.as_slice(), file.role));
    files.chain(scripts).map(|(path, digest, code, role)| (path, (digest, if is_code(role) { code } else { &[] }, is_code(role)))).collect()
}

/// What a file is known by. That is its code alone, because the tests inside may move to a file of their own. Equal lines
/// count as often as they are there, so that one of them does not stand for a whole file.
#[derive(Default)]
struct Lines { each: HashMap<u64, usize>, all: usize }

impl Lines {
    fn of((_, code, _): &(&str, &[Line], bool)) -> Self {
        let mut out = Self::default();
        for line in code.iter().inspect(|_| looked()).filter(|line| line.1 != NO_WORD) {
            *out.each.entry(line.1).or_default() += 1;
            out.all += 1;
        }
        out
    }

    fn shared(&self, other: &Self) -> usize {
        self.each.iter().filter_map(|(text, n)| other.each.get(text).map(|m| *n.min(m))).sum()
    }
}

/// For each file of the change the one of the target that it was. Under a new name that is one that is gone, or has other
/// code now, and that had the same content or at least half of its lines. Each old file stands for one. No test was code
/// before, and no code a test: what only tests have now is gone, exactly like deleted code.
pub(super) struct Homes<'a> {
    scans: [&'a Scan; 2],
    old: Texts<'a>,
    new: Texts<'a>,
    renamed: BTreeMap<&'a str, &'a str>,
    places: HashMap<&'a str, Place<'a>>,
    /// How many more lines with this text a file has now, and all code together. A line in a test says nothing about an
    /// ignore in code.
    more: HashMap<(Place<'a>, u64), i64>,
    more_in_all: HashMap<u64, i64>,
}

/// A file of the target or what became of it, or else one that is new.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Place<'a> { Old(&'a str), New(&'a str) }

impl<'a> Homes<'a> {
    pub fn of(target: &'a Scan, change: &'a Scan) -> Self {
        let (old, new) = (texts(target), texts(change));
        let mut same = BTreeMap::<(&str, bool), VecDeque<&str>>::new();
        let mut gone = BTreeMap::new();
        for (path, file) in &old {
            let (content, known) = ((file.0, file.2), Lines::of(file));
            let is_kept = new.get(path).is_some_and(|now| (now.0, now.2) == content || now.2 == file.2 && known.shared(&Lines::of(now)) * 2 >= known.all);
            if !is_kept {
                same.entry(content).or_default().push_back(path);
                gone.insert(*path, known);
            }
        }
        // Most of what has this name now is a rest of the old file.
        let is_rest = |from: &str| new.get(from).is_some_and(|now| {
            let now = Lines::of(now);
            now.shared(&Lines::of(&old[from])) * 2 >= now.all.max(1)
        });
        // Equal files are paired in their order. Only the others are compared line by line.
        let mut renamed = BTreeMap::new();
        for (path, (digest, _, is_code)) in new.iter().filter(|(path, _)| !old.contains_key(*path)) {
            looked();
            if let Some(from) = same.get_mut(&(*digest, *is_code)).and_then(VecDeque::pop_front) {
                gone.remove(from);
                renamed.insert(*path, from);
            }
        }
        let mut holders = HashMap::<u64, Vec<&str>>::new();
        for (path, lines) in &gone {
            lines.each.keys().for_each(|text| holders.entry(*text).or_default().push(path));
        }
        let mut close = BTreeSet::new();
        for (path, file) in new.iter().filter(|(path, _)| !old.contains_key(*path) && !renamed.contains_key(*path)) {
            let mut shared = BTreeMap::<&str, usize>::new();
            let known = Lines::of(file);
            for (text, n, from) in known.each.iter().filter_map(|(text, n)| Some((text, n, holders.get(text)?))).filter(|(.., from)| from.len() <= COMMON) {
                for from in from {
                    looked();
                    *shared.entry(from).or_default() += gone[from].each[text].min(*n);
                }
            }
            close.extend(shared.into_iter().filter(|(from, lines)| lines * 2 >= known.all.max(gone[from].all)).map(|(from, lines)| (Reverse(lines), *path, from)));
        }
        let mut spent = BTreeSet::new();
        for (_, path, from) in close {
            if !renamed.contains_key(path) && spent.insert(from) {
                renamed.insert(path, from);
            }
        }
        // Where a file moved on, what has its old name now is new.
        let has_moved: HashSet<&str> = renamed.values().copied().filter(|from| !is_rest(from)).collect();
        let places = new.keys().map(|path| (*path, match renamed.get(path) {
            Some(from) if has_moved.contains(from) => Place::Old(from),
            None if old.contains_key(path) && !has_moved.contains(path) => Place::Old(path),
            _ => Place::New(path),
        })).collect();
        let mut homes = Self { scans: [target, change], old, new, renamed, places, more: HashMap::new(), more_in_all: HashMap::new() };
        let (mut more, mut more_in_all) = (HashMap::new(), HashMap::new());
        for (files, by) in [(&homes.old, -1), (&homes.new, 1)] {
            for (path, file) in files.iter().filter(|(path, _)| !homes.is_same(path)) {
                let place = if by < 0 { Place::Old(path) } else { homes.places[path] };
                for line in file.1.iter().filter(|line| line.1 != NO_WORD) {
                    *more.entry((place, line.1)).or_default() += by;
                    *more_in_all.entry(line.1).or_default() += by;
                }
            }
        }
        (homes.more, homes.more_in_all) = (more, more_in_all);
        homes
    }

    /// A file that gave most of its code to a new one still was itself.
    pub fn home(&self, path: &'a str) -> &'a str {
        self.renamed.get(path).copied().unwrap_or(path)
    }

    /// The file of the target that this one is, if it is no new one.
    pub fn origin(&self, path: &str) -> Option<&'a str> {
        self.places.get(path).and_then(|place| match place { Place::Old(path) => Some(*path), Place::New(_) => None })
    }

    /// The name on the target of the file with this forbidden import, if that file is gone and had the same one there. Of
    /// several equal files that are gone, nobody knows which one it was.
    fn import_before(&self, key: &LayerKey) -> Option<&'a str> {
        let from = self.origin(&key.source).filter(|from| !self.new.contains_key(from))?;
        let twins = self.old.iter().filter(|(path, file)| file.0 == self.old[from].0 && !self.new.contains_key(*path)).count();
        (twins == 1 && self.scans[0].had_import(self.scans[1], key, from)).then_some(from)
    }

    /// The same for a file whose forbidden imports in this language are all old ones.
    pub fn imports_before(&self, path: &str, lang: &str) -> Option<&'a str> {
        let mut keys = self.scans[1].resolution.layers.keys().filter(|key| key.source == path && key.lang == lang && key.kind != "unresolved");
        let from = self.import_before(keys.next()?)?;
        keys.all(|key| self.import_before(key).is_some()).then_some(from)
    }

    /// The package of a file of the change. One that only moved still counts where it was.
    fn package(&self, path: &'a str) -> &'a str {
        match self.places[path] { Place::Old(from) => self.scans[0].package(from), Place::New(path) => self.scans[1].package(path) }
    }

    fn more_of(&self, place: Place<'a>, text: u64) -> i64 {
        self.more.get(&(place, text)).copied().unwrap_or(0)
    }

    /// Nobody edited it, and it still is code or still is a test. The ignores of a test come new with it into code.
    fn is_same(&self, path: &str) -> bool {
        self.old.get(path).zip(self.new.get(path)).is_some_and(|(old, new)| (old.0, old.2) == (new.0, new.2))
    }
}

/// An ignore of the change and what it had on the target.
pub(super) struct Mark<'a, 'b> {
    pub one: &'b Ignore<'a>,
    pub new_codes: u64,
    pub old_codes: u64,
    pub old_reach: u64,
    /// One of its codes, and the smaller one that it took the place of.
    pub wider: Option<(&'a str, &'a str)>,
    /// It is an old one, but these lines were not silent for this code.
    pub beyond: BTreeMap<&'a str, Vec<u32>>,
    /// The old one silenced no code, so its line may have been checked.
    pub was_idle: bool,
}

impl Mark<'_, '_> {
    /// Whether the numbers or its lines tell it already.
    pub fn is_new(&self) -> bool {
        self.new_codes > 0 || self.old_reach < self.one.reach || self.wider.is_some() || !self.beyond.is_empty()
    }
}

/// A line of code and the ignores that silence it.
struct Spot<'a> { file: &'a str, line: Line, by: Vec<usize> }

/// So many lines of the same text are compared, and no more.
const MANY: usize = 16;

fn spots<'a>(files: &Texts<'_>, all: &[Ignore<'a>], homes: &Homes<'a>) -> Vec<Spot<'a>> {
    let mut found = BTreeMap::<(&str, Line), Vec<usize>>::new();
    for (i, one) in all.iter().enumerate().filter(|(_, one)| !homes.is_same(one.file)) {
        let code = files.get(one.file).map_or(&[][..], |file| file.1);
        inside(code, one.lines).for_each(|line| found.entry((one.file, line)).or_default().push(i));
    }
    found.into_iter().map(|((file, line), by)| Spot { file, line, by }).collect()
}

fn covers(one: &Ignore<'_>, key: Key<'_>) -> bool {
    codes(one).any(|(lang, tool, code)| (lang, tool) == (key.0, key.1) && (code == key.2 || is_wider(tool, code, key.2)))
}

/// It holds for all that is written between a beginning and an end, even if that is one line now.
fn is_open(one: &Ignore<'_>) -> bool {
    one.is_wide || one.is_range && one.lines.0 > one.line
}

/// Whether the old one reached as far. Several lines are more than one, a file is more than a part of it.
fn is_as_wide(old: &Ignore<'_>, new: &Ignore<'_>) -> bool {
    old.whole >= new.whole && is_open(old) >= new.is_wide
}

/// Ignores over a line, each with one of its codes, and the old one that it stands for there.
type Paid<'a> = Rc<Vec<(usize, Key<'a>, Option<usize>)>>;

/// What the ignores over a line of the target are worth for those over one of the change. Those over each other need as
/// many over each other. Lines with the same ignores have the same answer.
struct Payers<'a, 'b> { sides: [&'b [Ignore<'a>]; 2], known: RefCell<HashMap<[Vec<usize>; 2], Paid<'a>>> }

impl<'a> Payers<'a, '_> {
    fn of(&self, new: &Spot<'_>, old: Option<&Spot<'_>>) -> Paid<'a> {
        let by = [old.map_or_else(Vec::new, |old| old.by.clone()), new.by.clone()];
        if let Some(known) = self.known.borrow().get(&by) {
            return known.clone();
        }
        let [olds, news] = [0, 1].map(|side| {
            let mut out = ByCode::<Vec<usize>>::new();
            by[side].iter().for_each(|i| codes(&self.sides[side][*i]).for_each(|key| out.entry(key).push(*i)));
            out
        });
        let over = |side: usize, all: &ByCode<'a, Vec<usize>>, key| {
            let mut found: Vec<usize> = all.covering(key).flatten().copied().inspect(|_| looked()).collect();
            found.sort_by_key(|i| {
                let one = &self.sides[side][*i];
                (Reverse((one.whole, one.is_wide, one.reach)), *i)
            });
            found.dedup();
            found
        };
        let [before, after] = self.sides;
        let mut out = Vec::new();
        for (key, own) in news.iter() {
            let (mut olds, news) = (over(0, &olds, *key), over(1, &news, *key));
            let mut paid = vec![None; news.len()];
            // One that looks as before is the old one. Who comes later has what is left.
            let is_alike = |old: &Ignore<'_>, new: &Ignore<'_>| (old.whole, old.is_wide, old.codes.len()) == (new.whole, new.is_wide, new.codes.len());
            for may in [is_alike, is_as_wide] {
                for (i, paid) in news.iter().zip(&mut paid).filter(|(_, paid)| paid.is_none()) {
                    *paid = olds.iter().take(MANY).position(|at| may(&before[*at], &after[*i])).map(|nth| olds.remove(nth));
                }
            }
            out.extend(news.into_iter().zip(paid).filter(|(i, _)| own.contains(i)).map(|(i, paid)| (i, *key, paid)));
        }
        let out = Rc::new(out);
        self.known.borrow_mut().insert(by, out.clone());
        out
    }
}

/// How often something was used up, for each file and text.
#[derive(Default)]
struct Spent<'a>(HashMap<(Place<'a>, u64), i64>);

impl<'a> Spent<'a> {
    fn of(&self, place: Place<'a>, text: u64) -> i64 {
        self.0.get(&(place, text)).copied().unwrap_or(0)
    }

    fn has(&self, place: Place<'a>, text: u64, most: i64) -> bool {
        self.of(place, text) < most
    }

    fn take(&mut self, place: Place<'a>, text: u64, most: i64) -> bool {
        let n = self.0.entry((place, text)).or_default();
        let is_free = *n < most;
        *n += i64::from(is_free);
        is_free
    }
}

/// For each silent line the one of the target that pays for it, whatever its codes are. Each pays once: first for a line
/// with the same ignores in its file, then for one there that needs no more, then for one that came to another file.
fn partners<'a>(payers: &Payers<'a, '_>, [old, new]: [&[Spot<'a>]; 2], homes: &Homes<'a>, came: &mut Spent<'a>, left: &mut Spent<'a>) -> Vec<Option<usize>> {
    let [before, after] = payers.sides;
    let kind = |all: &[Ignore<'a>], spot: &Spot<'_>| {
        let mut kinds: Vec<_> = spot.by.iter().map(|i| {
            let mut keys: Vec<_> = codes(&all[*i]).collect();
            keys.sort_unstable();
            (keys, all[*i].whole, all[*i].is_wide)
        }).collect();
        kinds.sort_unstable();
        kinds
    };
    let mut out = vec![None; new.len()];
    let mut free = vec![true; old.len()];
    let best = |spot: &Spot<'_>, open: &mut Vec<usize>| {
        let score = |at: usize| {
            let found = payers.of(spot, Some(&old[at]));
            let is_alike = found.iter().any(|(i, _, by)| by.is_some_and(|by| before[by].is_wide == after[*i].is_wide));
            (found.iter().filter(|one| one.2.is_some()).count(), is_alike)
        };
        let nth = (open.len().saturating_sub(MANY)..open.len()).max_by_key(|nth| score(open[*nth]))?;
        Some(open.remove(nth))
    };
    for (is_other, has_same_kind) in [(false, true), (false, false), (true, true), (true, false)] {
        // Each list is taken from its end.
        let mut open = HashMap::<_, Vec<usize>>::new();
        let mut lost = Spent::default();
        for (at, spot) in old.iter().enumerate().rev().filter(|(at, _)| free[*at]) {
            let (place, text) = (Place::Old(spot.file), spot.line.1);
            if !is_other || lost.take(place, text, -homes.more_of(place, text) - left.of(place, text)) {
                let from = if is_other { "" } else { spot.file };
                open.entry((from, text, has_same_kind.then(|| kind(before, spot)))).or_default().push(at);
            }
        }
        for (spot, out) in new.iter().zip(&mut out).filter(|(_, out)| out.is_none()) {
            let (place, text) = (homes.places[spot.file], spot.line.1);
            let from = match place { _ if is_other => "", Place::Old(file) => file, Place::New(_) => continue };
            let Some(open) = open.get_mut(&(from, text, has_same_kind.then(|| kind(after, spot)))).filter(|open| !open.is_empty()) else { continue };
            if is_other && !came.take(place, text, homes.more_of(place, text)) {
                continue;
            }
            *out = if has_same_kind { open.pop() } else { best(spot, open) };
            for at in out.iter() {
                free[*at] = false;
                if is_other {
                    left.take(Place::Old(old[*at].file), text, i64::MAX);
                }
            }
        }
    }
    out
}

pub(super) fn marks<'a, 'b>(before: &'b [Ignore<'a>], after: &'b [Ignore<'a>], homes: &Homes<'a>) -> Vec<Mark<'a, 'b>> {
    let payers = Payers { sides: [before, after], known: RefCell::default() };
    let (old, new) = (spots(&homes.old, before, homes), spots(&homes.new, after, homes));
    let (mut came, mut left) = (Spent::default(), Spent::default());
    let partners = partners(&payers, [&old, &new], homes, &mut came, &mut left);
    // Which ones of the change each one of the target stands for, and the other way round.
    let (mut used, mut from) = (vec![BTreeSet::new(); before.len()], vec![BTreeSet::new(); after.len()]);
    // For each ignore and code the least reach that its lines had, and the lines that had none.
    let mut had = BTreeMap::<(usize, Key<'a>), (Option<u64>, Vec<u32>)>::new();
    let comment = |one: &Ignore<'a>| (one.file, one.line);
    let mut shared = BTreeMap::<_, usize>::new();
    for (spot, partner) in new.iter().zip(partners) {
        for &(i, key, payer) in payers.of(spot, partner.map(|at| &old[at])).iter() {
            let had = had.entry((i, key)).or_default();
            match payer {
                Some(at) => {
                    had.0 = Some(had.0.map_or(before[at].reach, |least| least.min(before[at].reach)));
                    used[at].insert(i);
                    from[i].insert(at);
                    *shared.entry((comment(&after[i]), comment(&before[at]))).or_default() += 1;
                }
                None => had.1.push(spot.line.0),
            }
        }
    }
    // Each comment is one of the target at most, the one that it has most lines of. Equal lines in two items change nothing.
    let mut close: Vec<_> = shared.into_iter().map(|((now, was), lines)| (Reverse(lines), now, was)).collect();
    close.sort_unstable();
    let (mut origin, mut spent) = (BTreeMap::new(), BTreeSet::new());
    for (_, now, was) in close {
        if !origin.contains_key(&now) && spent.insert(was) {
            origin.insert(now, was);
        }
    }
    // It belongs to a line or an item, and to no other lines.
    let is_single = |one: &Ignore<'_>| !(one.is_range && one.is_wide);
    // Those of the target that nobody stands for, by file. One whose line is still there was not edited.
    // Those over no code have no such line, so their file has to have fewer that look the same.
    let mut fewer = HashMap::<_, i64>::new();
    let sides = before.iter().map(|one| (one, Place::Old(one.file), 1)).chain(after.iter().map(|one| (one, homes.places[one.file], -1)));
    sides.filter(|(one, ..)| one.is_idle() && one.part == 0).for_each(|(one, place, by)| *fewer.entry((place, one.word, &one.codes)).or_default() += by);
    let mut is_gone = |one: &'b Ignore<'a>| match one.over {
        Some(was) => is_single(one) && homes.more_in_all.get(&was).is_some_and(|more| *more < 0),
        None => one.whole || one.part == 0 && fewer.get_mut(&(Place::Old(one.file), one.word, &one.codes)).is_some_and(|left| {
            *left -= 1;
            *left >= 0
        }),
    };
    let mut open = BTreeMap::<(&str, bool), ByCode<RefCell<Vec<usize>>>>::new();
    for (at, one) in before.iter().enumerate().filter(|(at, one)| used[*at].is_empty() && !homes.is_same(one.file) && is_gone(one)).rev() {
        let open = open.entry((one.file, one.is_idle())).or_insert_with(ByCode::new);
        codes(one).for_each(|key| open.entry(key).get_mut().push(at));
    }
    let mut out: Vec<_> = after.iter().map(|one| Mark { one, new_codes: 0, old_codes: 0, old_reach: 0, wider: None, beyond: BTreeMap::new(), was_idle: false }).collect();
    let mut unpaid = Vec::new();
    for (i, one) in after.iter().enumerate() {
        if homes.is_same(one.file) {
            (out[i].old_codes, out[i].old_reach) = (codes(one).count() as u64, one.reach);
            continue;
        }
        if one.is_idle() {
            continue;
        }
        if from[i].is_empty() && let Place::Old(file) = homes.places[one.file] {
            // None of its lines was silent. It still is the old one if both are for the whole file or for nothing, or if the
            // line of the old one was edited: one text went away and another one came.
            let is_edit = |at: usize| {
                let (Some(was), Some(now)) = (before[at].over, one.over) else { return false };
                is_single(one) && before[at].modules == one.modules && homes.more_in_all.get(&now).is_some_and(|more| *more > 0)
                    && left.has(Place::Old(file), was, -homes.more_of(Place::Old(file), was)) && came.has(Place::Old(file), now, homes.more_of(Place::Old(file), now))
            };
            let may = |at: usize| before[at].is_idle() || is_edit(at) || before[at].over.is_none() && one.over.is_none() && is_as_wide(&before[at], one);
            // For each one how many of the codes it had, the first one in the file last.
            let mut covered = BTreeMap::<Reverse<usize>, usize>::new();
            let is_line = !(one.whole || one.is_wide || one.is_range);
            let open: Vec<_> = [false, true].iter().filter(|is_idle| is_line || !**is_idle).filter_map(|is_idle| open.get(&(file, *is_idle))).collect();
            for list in codes(one).collect::<BTreeSet<_>>().into_iter().flat_map(|key| open.iter().flat_map(move |open| open.covering(key))) {
                let mut list = list.borrow_mut();
                while list.last().is_some_and(|at| !used[*at].is_empty()) {
                    list.pop();
                }
                list.iter().rev().filter(|at| used[**at].is_empty()).take(MANY).for_each(|at| *covered.entry(Reverse(*at)).or_default() += 1);
            }
            let best = covered.into_iter().filter(|(at, _)| may(at.0)).max_by_key(|(at, had)| (had * 2 + usize::from(before[at.0].codes.len() == one.codes.len()), !before[at.0].is_idle()));
            if let Some((Reverse(at), _)) = best {
                before[at].over.iter().for_each(|was| _ = left.take(Place::Old(file), *was, i64::MAX));
                one.over.iter().for_each(|now| _ = came.take(Place::Old(file), *now, i64::MAX));
                used[at].insert(i);
                out[i].was_idle = before[at].is_idle();
                codes(one).filter(|key| covers(&before[at], *key)).for_each(|key| _ = had.insert((i, key), (Some(before[at].reach), Vec::new())));
            }
        }
        for key in codes(one).collect::<BTreeSet<_>>() {
            let (reach, lines) = had.remove(&(i, key)).unwrap_or_default();
            // Only the one comment that a wide old one stands for may have new lines, and only if no new one took a part of it.
            let is_whole = |at: usize| origin.get(&comment(one)) == Some(&comment(&before[at])) && used[at].iter().all(|other| origin.contains_key(&comment(&after[*other])));
            let stays = |at: &&usize| is_whole(**at) && is_open(&before[**at]) && is_as_wide(&before[**at], one) && covers(&before[**at], key) && [homes.home(one.file), one.file].contains(&before[**at].file);
            let reach = if lines.is_empty() { reach } else { from[i].iter().find(stays).map(|at| before[*at].reach) };
            match reach {
                Some(reach) => {
                    out[i].old_codes += 1;
                    out[i].old_reach = out[i].old_reach.max(reach).min(one.reach);
                }
                None => unpaid.push((i, key, lines)),
            }
        }
    }
    tell(before, homes, unpaid, &used, &mut out);
    count_idle(before, homes, &used, &mut out);
    out
}

/// An ignore over no code is new if its package has more comments than before, without those that are told as new. Any old
/// one that is gone stands for it, if it does not stand for one that silences code.
fn count_idle<'a>(before: &[Ignore<'a>], homes: &Homes<'a>, used: &[BTreeSet<usize>], marks: &mut [Mark<'a, '_>]) {
    let mut more = HashMap::<_, i64>::new();
    for (one, used) in before.iter().zip(used).filter(|(one, _)| one.part == 0) {
        // One that went to another package with its code leaves no room where it was.
        let package = used.first().map_or_else(|| homes.scans[0].package(one.file), |i| homes.package(marks[*i].one.file));
        *more.entry((one.lang, package)).or_default() -= 1;
    }
    let is_counted = |mark: &&Mark<'a, '_>| mark.one.part == 0 && (mark.new_codes == 0 || mark.one.is_idle());
    marks.iter().filter(is_counted).for_each(|mark| *more.entry((mark.one.lang, homes.package(mark.one.file))).or_default() += 1);
    // The finding names one that the file did not have, and the last one of them.
    let known: HashSet<_> = before.iter().map(|one| (one.file, one.word, &one.codes)).collect();
    let mut idle: Vec<_> = marks.iter_mut().rev().filter(|mark| mark.one.is_idle() && !homes.is_same(mark.one.file)).collect();
    idle.sort_by_key(|mark| known.contains(&(homes.home(mark.one.file), mark.one.word, &mark.one.codes)));
    for mark in idle {
        let more = more.entry((mark.one.lang, homes.package(mark.one.file))).or_default();
        let is_new = mark.one.part == 0 && *more > 0;
        *more -= i64::from(is_new);
        let codes = codes(mark.one).count() as u64;
        if is_new {
            mark.new_codes = codes;
        } else {
            (mark.old_codes, mark.old_reach) = (codes, mark.one.reach);
        }
    }
}

/// An ignore and a code that nobody paid for, and its lines. All of these block. What is left on the target tells why.
fn tell<'a>(before: &[Ignore<'a>], homes: &Homes<'a>, unpaid: Vec<(usize, Key<'a>, Vec<u32>)>, used: &[BTreeSet<usize>], marks: &mut [Mark<'a, '_>]) {
    // Those that stand for nobody, and for each ignore of the change those that stand for it alone.
    let mut open = HashMap::<_, BTreeMap<&str, VecDeque<usize>>>::new();
    let mut own = HashMap::<usize, Vec<usize>>::new();
    for (at, (one, used)) in before.iter().zip(used).enumerate() {
        match used.first() {
            None => codes(one).for_each(|key| open.entry((one.file, key.0, key.1)).or_default().entry(key.2).or_default().push_back(at)),
            Some(i) if used.len() == 1 => own.entry(*i).or_default().push(at),
            Some(_) => {}
        }
    }
    let mut is_used = vec![false; before.len()];
    for (i, (lang, tool, code), lines) in unpaid {
        let mark = &mut marks[i];
        let one = mark.one;
        let ours: Vec<_> = own.get(&i).into_iter().flatten().flat_map(|at| codes(&before[*at]).filter(|key| (key.0, key.1) == (lang, tool)).map(move |key| (*at, key.2))).collect();
        let mut free = match homes.places[one.file] { Place::Old(file) => open.get_mut(&(file, lang, tool)), Place::New(_) => None };
        let covers = |old: &str| old == code || is_wider(tool, old, code);
        let mut find = |may: &dyn Fn(&str) -> bool| ours.iter().copied().find(|(_, old)| may(old)).or_else(|| {
            free.as_mut()?.iter_mut().filter(|(old, _)| may(old)).find_map(|(old, all)| {
                while all.front().is_some_and(|at| is_used[*at]) {
                    all.pop_front();
                }
                Some((*all.front()?, *old))
            })
        });
        let found = find(&covers).or_else(|| find(&|old| is_wider(tool, code, old))).map(|(at, old)| (at, old, mark.old_reach.max(before[at].reach).min(one.reach)));
        let is_larger = |at: usize, old: &str| is_wider(tool, code, old) && (before[at].group || before[at].reach >= one.reach);
        let Some((at, old, reach)) = found.filter(|(at, old, reach)| is_larger(*at, old) || *reach < one.reach || !lines.is_empty()) else {
            mark.new_codes += 1;
            continue;
        };
        if is_larger(at, old) {
            mark.wider = Some((code, old));
        } else if reach == one.reach {
            let mut lines = lines;
            lines.sort_unstable();
            mark.beyond.insert(code, lines);
        }
        if !std::mem::replace(&mut is_used[at], true) {
            own.entry(i).or_default().push(at);
        }
        (mark.old_codes, mark.old_reach) = (mark.old_codes + 1, reach);
    }
}

/// For each line of `new` the line of `old` that stayed in its place: those that both have once and in the same order, and
/// the equal ones around them.
pub(super) fn aligned(old: &[Line], new: &[Line]) -> Vec<Option<usize>> {
    let mut places = HashMap::<u64, [Vec<usize>; 2]>::new();
    for (side, lines) in [old, new].into_iter().enumerate() {
        lines.iter().enumerate().for_each(|(i, line)| places.entry(line.1).or_default()[side].push(i));
    }
    let single = |line: &Line| match &places[&line.1] {
        [old, new] if old.len() == 1 && new.len() == 1 => Some(old[0]),
        _ => None,
    };
    // The longest rising row of them: for each length its smallest end, and for each end the one before it.
    let (mut ends, mut before) = (Vec::<(usize, usize)>::new(), vec![None; new.len()]);
    for (i, at) in new.iter().enumerate().filter_map(|(i, line)| Some((i, single(line)?))) {
        let length = ends.partition_point(|end| end.0 < at);
        before[i] = length.checked_sub(1).map(|last| ends[last].1);
        if length == ends.len() { ends.push((at, i)) } else { ends[length] = (at, i) }
    }
    let mut out = vec![None; new.len()];
    let mut next = ends.last().map(|end| end.1);
    while let Some(i) = next {
        out[i] = single(&new[i]);
        next = before[i];
    }
    let mut spent: Vec<bool> = vec![false; old.len()];
    out.iter().flatten().for_each(|at| spent[*at] = true);
    let mut grow = |i: usize, at: Option<usize>| {
        if let Some(at) = at.filter(|at| out[i].is_none() && old.get(*at).is_some_and(|line| line.1 == new[i].1) && !spent[*at]) {
            (out[i], spent[at]) = (Some(at), true);
        }
        out[i]
    };
    let mut last = Some(0);
    for i in 0..new.len() {
        last = grow(i, last).map(|at| at + 1);
    }
    let mut last = old.len().checked_sub(1);
    for i in (0..new.len()).rev() {
        last = grow(i, last).and_then(|at| at.checked_sub(1));
    }
    out
}
