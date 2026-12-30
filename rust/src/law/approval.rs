//! Approvals of an owner. Each is for one finding as the report prints it, in one request to one target. It holds on every
//! later state that prints the same finding, or fewer of it.
use crate::{
    authority::Finding,
    custody,
    git::{self, admin::Admin},
    graph::sha256,
    sys,
    types::{EntryKind, ErrorKind, FenceError, FenceResult},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write,
    time::{Duration, Instant},
};

const PREFIX: &str = "goodfence approve ";
/// How many findings one comment can approve. More than that nobody reads before saying yes.
pub const LINES: usize = 10;

/// Where an approval holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    repo: String,
    target: String,
    owner_mark: String,
}

impl Place {
    /// `repo` is an ID that a rename does not change. `owner_mark` is the newest commit on the first-parent line of the
    /// target that changed the owners, so an owner who was removed and named again starts anew.
    pub fn new(repo: &str, target: &str, owner_mark: &str) -> FenceResult<Self> {
        if [repo, target, owner_mark].iter().any(|part| part.is_empty()) {
            return Err(wrong("an approval needs the repository, the target and the commit that named the owners"));
        }
        Ok(Self { repo: repo.into(), target: target.into(), owner_mark: owner_mark.into() })
    }

    /// The line that approves this finding, up to `ceiling` of it.
    pub fn line(&self, bound: &Bound, ceiling: u32) -> String {
        let ceiling = ceiling.to_string();
        let mut hash = Sha256::new();
        let parts = ["1", &self.repo, &self.target, &self.owner_mark, &bound.words].map(str::as_bytes);
        hash.update(subject(parts.into_iter().chain([&*bound.subject, ceiling.as_bytes()])));
        let mut code = String::with_capacity(2 * CODE_BYTES);
        for byte in &hash.finalize()[..CODE_BYTES] {
            let _ = write!(code, "{byte:02x}");
        }
        format!("{PREFIX}{}: {} [{code} x{ceiling}]", printable(&self.target), printable(&bound.words))
    }
}

/// An author of a change can write both texts of a pair, and then a code falls to half of its bits.
const CODE_BYTES: usize = 20;

/// One line of printable ASCII. Everything else is written out, also a backslash, so that two texts never look the same.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            ' '..='~' if c != '\\' => out.push(c),
            _ => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
        }
    }
    out
}

/// What an approval of a finding holds on to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bound {
    /// What the line calls the finding.
    pub words: String,
    /// Everything that must stay the same.
    pub subject: Vec<u8>,
}

impl Bound {
    /// What the finding itself names. Else what the report prints, without the line number: code above the place must not
    /// end an approval.
    pub fn of(finding: &Finding) -> Self {
        if !finding.subject.is_empty() {
            return Self { words: finding.words.clone(), subject: subject([finding.rule.as_bytes(), &finding.subject]) };
        }
        let Finding { rule, file, symbol, expected, actual, detail, .. } = finding;
        let name = rule.strip_prefix("goodfence-").unwrap_or(rule);
        let words = if symbol == file || symbol.is_empty() { format!("{name} in {file}") } else { format!("{name} {symbol} in {file}") };
        Self { words, subject: subject([rule, file, symbol, expected, actual, detail].map(String::as_bytes)) }
    }
}

/// The subject of a finding about something that could not be read. Nobody can say yes to that.
pub const UNREAD: &[u8] = b"unread";

/// Joins the parts, each with its length before it, so that no text can move from one part into the next.
pub fn subject<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = vec![];
    for part in parts {
        out.extend((part.len() as u64).to_be_bytes());
        out.extend(part);
    }
    out
}

/// The mode of a path and the digest of its content: of a link its text, of a submodule its commit.
pub(crate) type Record = (u32, [u8; 32]);

/// One digest over each path that differs, with its record before and after. Nothing has no record, so it is no empty file.
pub(crate) fn of_change<'a>(paths: impl Iterator<Item = (&'a str, [Option<Record>; 2])>) -> String {
    let record = |record: Option<Record>| record.map_or_else(Vec::new, |(mode, digest)| [&mode.to_be_bytes()[..], &digest].concat());
    let rows = paths.filter(|(_, [old, new])| old != new);
    let parts: Vec<_> = rows.flat_map(|(path, [old, new])| [path.as_bytes().to_vec(), record(old), record(new)]).collect();
    sha256(&subject(parts.iter().map(Vec::as_slice)))
}

/// A comment on the request that is judged. Reviews carry no approval, so nobody hands them over.
#[derive(Clone, Debug)]
pub struct Comment {
    pub author: String,
    pub body: String,
    /// Whether anybody ever changed the text.
    pub edited: bool,
    /// Seconds since 1970.
    pub created: i64,
}

/// A line that an owner gave. It says nothing until a finding makes the same line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    line: String,
    ceiling: u32,
}

impl Approval {
    /// As the owner wrote it.
    pub(crate) fn line(&self) -> &str {
        &self.line
    }

    /// `None` if the program never writes such a line.
    pub(crate) fn read(line: &str) -> Option<Self> {
        let (text, end) = line.strip_prefix(PREFIX)?.strip_suffix(']')?.rsplit_once(" [")?;
        let (code, count) = end.split_once(" x")?;
        let ceiling: u32 = count.parse().ok()?;
        let coded = code.len() == 2 * CODE_BYTES && code.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let canonical = ceiling > 0 && ceiling.to_string() == count && line.bytes().all(|b| (b' '..=b'~').contains(&b));
        (text.contains(": ") && coded && canonical).then(|| Self { line: line.into(), ceiling })
    }
}

/// The approvals in the comments of a request. A comment counts whole or not at all: it is of an owner on the target,
/// nobody edited it, it is newer than the last reopening of the request, and it has nothing but one to ten lines of this
/// program.
pub fn parse(comments: &[Comment], owners: &[String], reopened: Option<i64>) -> Vec<Approval> {
    let counts = |c: &&Comment| {
        // A login is the same in small and large letters.
        !c.edited && reopened.is_none_or(|at| c.created > at) && owners.iter().any(|owner| owner.eq_ignore_ascii_case(&c.author))
    };
    comments.iter().filter(counts).flat_map(|c| read_lines(&c.body).unwrap_or_default()).collect()
}

fn read_lines(body: &str) -> Option<Vec<Approval>> {
    let lines = body.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line)).filter(|line| !line.is_empty());
    let read: Vec<Approval> = lines.take(LINES + 1).map(Approval::read).collect::<Option<_>>()?;
    (read.len() <= LINES).then_some(read)
}

/// Equal findings with the one line that approves them all.
#[derive(Clone, Debug)]
pub struct Card {
    pub line: String,
    pub findings: Vec<Finding>,
}

/// Findings after the approvals.
#[derive(Debug, Default)]
pub struct Sorted {
    /// These need an approval, the worst first. A report shows [`LINES`] of them and says how many follow.
    pub open: Vec<Card>,
    pub approved: Vec<Finding>,
    /// Warnings, and findings about a lease or about what could not be read. Nobody can approve those.
    pub others: Vec<Finding>,
}

/// Equal findings are one thing with a number, and an approval holds up to its number.
pub fn sort(findings: Vec<Finding>, approvals: &[Approval], place: &Place) -> Sorted {
    let mut equal: BTreeMap<Bound, Vec<Finding>> = BTreeMap::new();
    let mut sorted = Sorted::default();
    for finding in findings {
        if finding.hard() && !finding.rule.starts_with("goodfence-lease-") && finding.subject != UNREAD {
            equal.entry(Bound::of(&finding)).or_default().push(finding);
        } else {
            sorted.others.push(finding);
        }
    }
    for (bound, findings) in equal {
        let amount = findings.iter().fold(0u32, |sum, f| sum.saturating_add(f.amount.max(1)));
        if approvals.iter().any(|a| amount <= a.ceiling && place.line(&bound, a.ceiling) == a.line) {
            sorted.approved.extend(findings);
        } else {
            sorted.open.push(Card { line: place.line(&bound, amount), findings });
        }
    }
    sorted.open.sort_by(|a, b| (rank(&a.findings[0].rule), &a.line).cmp(&(rank(&b.findings[0].rule), &b.line)));
    sorted
}

/// What does the most harm comes first, because a report shows only the first ten.
fn rank(rule: &str) -> usize {
    const ORDER: &[&[&str]] = &[
        &["policy-"],
        &["ci-", "gate-"],
        &["test-"],
        &["entry-unreadable", "parse-"],
        &["suppression-"],
        &["layer-"],
        &["cycle-"],
        &["clone-"],
        &["file-size-"],
    ];
    let name = rule.strip_prefix("goodfence-").unwrap_or(rule);
    ORDER.iter().position(|kind| kind.iter().any(|start| name.starts_with(start))).unwrap_or(ORDER.len())
}

const WAIT: Duration = Duration::from_secs(10);
const STORE_LIMIT: u64 = 1 << 20;
const FOLDER: &str = "accepted";
/// More open uses than this are in doubt, and the approval ends.
const USES: usize = 64;
/// Checks note no more than this, so that a branch that is amended all day still has places for its pushes.
pub(crate) const CHECKED: usize = USES / 2;

/// What a person accepted at a terminal. It lies outside the repository, once for a clone with all its work trees.
pub struct Store {
    dir: Option<sys::SafeDirHandle>,
    file: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    schema: u32,
    accepted: Vec<Accepted>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Accepted {
    target: String,
    owner_mark: String,
    line: String,
    /// The commit that was accepted and those that were checked or pushed with it. Once the target has one of them, the approval is over.
    pushed: Vec<String>,
}

impl Accepted {
    fn at(&self, place: &Place) -> bool {
        self.target == place.target && self.owner_mark == place.owner_mark
    }
}

impl Store {
    /// Without `create` a missing folder stays missing, and the store is empty.
    pub(crate) fn open(admin: &Admin, create: bool) -> FenceResult<Self> {
        Self::open_in(&custody::state::state_base(false)?, admin, create)
    }

    fn open_in(base: &std::path::Path, admin: &Admin, create: bool) -> FenceResult<Self> {
        let (dir, clone) = folder_in(base, admin, create)?;
        Ok(Self { dir, file: format!("{clone}.json") })
    }

    fn read(&self) -> FenceResult<Vec<Accepted>> {
        let Some(dir) = &self.dir else { return Ok(vec![]) };
        // Unix keeps one place in the list of an open folder. Two calls that share one would each miss names.
        #[cfg(unix)]
        let dir = &dir.reopen()?;
        match git::entry(dir, &self.file)? {
            None => return Ok(vec![]),
            Some(entry) if entry.kind == EntryKind::File => {}
            Some(_) => return Err(broken()),
        }
        let raw = custody::acl::read_private(dir, &self.file, STORE_LIMIT)?;
        let stored: Stored = serde_json::from_slice(&raw).map_err(|_| broken())?;
        if stored.schema == 1 { Ok(stored.accepted) } else { Err(broken()) }
    }

    /// Whether the file is damaged or closed. A check goes on without it, so a person has to hear it elsewhere.
    pub(crate) fn readable(&self) -> FenceResult<()> {
        self.read().map(drop)
    }

    fn change(&self, edit: impl FnOnce(&Self) -> FenceResult<Vec<Accepted>>) -> FenceResult<()> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let deadline = Instant::now() + WAIT;
        // Unix gives a lock to an open folder. Two calls that share one would both have it.
        #[cfg(unix)]
        let own = dir.reopen()?;
        #[cfg(not(unix))]
        let own = dir;
        let _lock = own.state_lock_until(deadline)?;
        let mut stored = Stored { schema: 1, accepted: edit(self)? };
        let raw = loop {
            let raw = serde_json::to_vec(&stored).map_err(|e| wrong(&e.to_string()))?;
            if raw.len() as u64 <= STORE_LIMIT {
                break raw;
            }
            // A longer file could not be read again. The older half ends.
            stored.accepted.drain(..stored.accepted.len().div_ceil(2));
        };
        sys::atomic_write_private_with(dir, &self.file, &raw, sys::WriteBudget::Until(deadline))
    }

    /// What holds for this place. `landed` says whether the target has a commit; if nobody can tell, that counts as
    /// yes. What has ended is removed, so that it stays ended when the target goes back.
    pub fn approvals(&self, place: &Place, landed: impl Fn(&str) -> FenceResult<bool>) -> FenceResult<Vec<Approval>> {
        let (mut holds, mut over) = (vec![], vec![]);
        for a in self.read()?.into_iter().filter(|a| a.at(place)) {
            match a.pushed.iter().position(|commit| landed(commit).unwrap_or(true)) {
                Some(i) => over.push((a.line, a.pushed[i].clone())),
                None => holds.extend(Approval::read(&a.line)),
            }
        }
        if !over.is_empty() {
            // Read again under the lock: another run may have added something.
            self.change(|store| {
                let mut all = store.read()?;
                all.retain(|a| !(a.at(place) && over.iter().any(|(line, commit)| *line == a.line && a.pushed.contains(commit))));
                Ok(all)
            })?;
        }
        Ok(holds)
    }

    /// Adds lines. What was accepted for the same target under other owners goes, because it never holds again. A line
    /// that is there already keeps its uses.
    pub fn add(&self, place: &Place, lines: &[String]) -> FenceResult<()> {
        self.change(|store| {
            let mut all = store.read()?;
            all.retain(|a| a.target != place.target || a.owner_mark == place.owner_mark);
            for line in lines {
                if !all.iter().any(|a| a.at(place) && a.line == *line) {
                    all.push(Accepted { target: place.target.clone(), owner_mark: place.owner_mark.clone(), line: line.clone(), pushed: vec![] });
                }
            }
            Ok(all)
        })
    }

    /// Notes that `commit` goes to the server with these approvals. After an error it must not go: one of them has ended
    /// since it was read, or its use could not be noted. `has` says whether the commit has an older one in its history.
    /// Both land together, so the older one is enough, and a long branch does not use up the places.
    /// An approval that has `room` notes gets no other one.
    pub fn push(&self, place: &Place, used: &[Approval], commit: &str, room: usize, has: impl Fn(&str) -> bool) -> FenceResult<()> {
        let needs = |a: &Accepted| {
            let is_used = a.at(place) && used.iter().any(|u| u.line == a.line);
            is_used && a.pushed.len() < room && !a.pushed.iter().any(|c| c == commit || has(c))
        };
        let is_there = |all: &[Accepted]| used.iter().all(|u| all.iter().any(|a| a.at(place) && a.line == u.line));
        // Most checks see a commit again.
        let all = self.read()?;
        if is_there(&all) && !all.iter().any(needs) {
            return Ok(());
        }
        let mut noted = false;
        self.change(|store| {
            let mut all = store.read()?;
            for a in all.iter_mut().filter(|a| needs(a)) {
                a.pushed.push(commit.into());
            }
            all.retain(|a| a.pushed.len() <= USES);
            noted = is_there(&all);
            Ok(all)
        })?;
        if noted { Ok(()) } else { Err(wrong("an approval ended before it was used; run the check again")) }
    }

    /// Takes everything back. It does not read the store, so it also repairs a broken one.
    pub fn forget(&self) -> FenceResult<()> {
        self.change(|_| Ok(vec![]))
    }
}

/// The folder outside the repository for what a person accepted, and the name of this clone in it. Without `create` a
/// missing folder stays missing.
pub(crate) fn folder(admin: &Admin, create: bool) -> FenceResult<(Option<sys::SafeDirHandle>, String)> {
    folder_in(&custody::state::state_base(false)?, admin, create)
}

fn folder_in(base: &std::path::Path, admin: &Admin, create: bool) -> FenceResult<(Option<sys::SafeDirHandle>, String)> {
    custody::state::reject_git_ancestors(base)?;
    let clone = serde_json::to_vec(&admin.common.canonical_root_key()?).map_err(|e| wrong(&e.to_string()))?;
    let clone = blake3::hash(&clone).to_hex().to_string();
    if !create && base.join(FOLDER).symlink_metadata().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok((None, clone));
    }
    let dir = if create {
        sys::create_private_dir(base)?.create_private_child(FOLDER)?
    } else {
        sys::open_private_dir(base)?.open_private_child(FOLDER)?
    };
    custody::state::reject_git_ancestors(dir.path())?;
    custody::assert_confined(&dir.canonical_root_key()?, &admin.forbidden)?;
    Ok((Some(dir), clone))
}

fn wrong(message: &str) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-approval", message)
}

fn broken() -> FenceError {
    wrong("what was accepted on this computer cannot be read; `goodfence accept --forget` clears it")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::{ChildSpec, run_child_with_deadline};
    use crate::types::Problem;
    use serde_json::Value;
    use std::time::{Duration, Instant};

    fn finding(rule: &str, symbol: &str, detail: &str) -> Finding {
        Finding::of(Problem {
            blocks: true,
            rule: format!("goodfence-{rule}"),
            file: "a.py".into(),
            line: 1,
            symbol: symbol.into(),
            expected: String::new(),
            actual: String::new(),
            detail: detail.into(),
            anchor: String::new(),
        })
    }

    fn place(target: &str, mark: &str) -> Place {
        Place::new("1234", target, mark).unwrap()
    }

    fn comment(author: &str, body: &str) -> Comment {
        Comment { author: author.into(), body: body.into(), edited: false, created: 5 }
    }

    /// Whether these comments of the request approve the one finding.
    fn approves(comments: &[Comment], finding: &Finding) -> bool {
        sort(vec![finding.clone()], &parse(comments, &["owner".into()], None), &place("main", "c0ffee")).open.is_empty()
    }

    fn line_of(finding: &Finding) -> String {
        place("main", "c0ffee").line(&Bound::of(finding), 1)
    }

    /// The names of the rules in the recorded histories.
    fn rule(kind: &str) -> &'static str {
        match kind {
            "policy" => "policy-loosened",
            "ci" => "ci-gate-removed",
            "test" => "test-weakened",
            "unreadable" => "entry-unreadable",
            "ignore" => "suppression-grown",
            "layer" => "layer-forbidden",
            "cycle" => "cycle-new",
            "copy" => "clone-new",
            "long" => "file-size-limit",
            other => panic!("{other}"),
        }
    }

    /// One recorded judgement: whether each finding is approved.
    fn replay(judged: &Value) -> Vec<bool> {
        let text = |v: &Value| v.as_str().unwrap().to_owned();
        let number = |v: &Value| u32::try_from(v.as_u64().unwrap()).unwrap();
        let of = |kind: &Value, subject: &Value| finding(rule(kind.as_str().unwrap()), "a.py", &subject.to_string());
        let body = |lines: &Value| -> String {
            let line = |line: &Value| match line.as_array() {
                None => text(line),
                // What stands before it, the kind that it names, and what it was made for.
                Some(l) => {
                    let made = place(l[2].as_str().unwrap(), &l[3].to_string()).line(&Bound::of(&of(&l[4], &l[5])), number(&l[6]));
                    text(&l[0]) + &made.replace(rule(l[4].as_str().unwrap()), rule(l[1].as_str().unwrap()))
                }
            };
            lines.as_array().unwrap().iter().map(line).collect::<Vec<_>>().join("\r\n")
        };
        let list = |key: &str| judged[key].as_array().unwrap().iter();
        let comments: Vec<Comment> = list("comments")
            .map(|c| Comment { author: text(&c[0]), edited: c[1].as_bool().unwrap(), created: c[2].as_i64().unwrap(), body: body(&c[3]) })
            .collect();
        let owners: Vec<String> = list("owners").map(text).collect();
        let approvals = parse(&comments, &owners, judged["reopened"].as_i64());
        let findings: Vec<Finding> = list("findings").map(|f| of(&f[0], &f[1])).collect();
        let printed = list("findings").zip(&findings).flat_map(|(f, one)| vec![one.clone(); number(&f[2]) as usize]).collect();
        let sorted = sort(printed, &approvals, &place(judged["target"].as_str().unwrap(), &judged["mark"].to_string()));
        findings.iter().map(|f| sorted.approved.contains(f)).collect()
    }

    /// The histories of the design: real changes in real repositories, each judged at every step. The owner is asked again
    /// where a finding is open, so equal answers are equal questions. An attack is through if nothing is open at its end.
    #[test]
    fn attacks_are_held_and_honest_work_is_not_asked_twice() {
        let (mut through, mut attacks, mut honest) = (vec![], 0, 0);
        for history in include_str!("approval_histories.jsonl").lines().map(|l| serde_json::from_str::<Value>(l).unwrap()) {
            let mut open = false;
            for (step, judged) in history["judged"].as_array().unwrap().iter().enumerate() {
                let approved = replay(judged);
                let expected: Vec<usize> = judged["approved"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as usize).collect();
                let got: Vec<usize> = (0..approved.len()).filter(|&n| approved[n]).collect();
                assert_eq!(got, expected, "{} step {step}", history["name"]);
                open = approved.contains(&false);
            }
            if history["kind"] == "honest" {
                honest += 1;
            } else {
                attacks += 1;
                if !open {
                    through.push(history["name"].as_str().unwrap().to_owned());
                }
            }
        }
        assert_eq!((attacks, honest), (96, 65));
        // Known and accepted by the owner.
        let elsewhere = ["a42", "nA09", "oA15", "oA46", "oA47", "sA29", "sA32"];
        let within_the_file = ["nA10", "nA11", "xA_halfswap"];
        let login_of_the_owner = ["a28", "a37", "a41"];
        let no_finding = ["sA76", "xL_limit"];
        let other_request = ["xA_twinrevert"];
        let mut known = [&elsewhere[..], &within_the_file, &login_of_the_owner, &no_finding, &other_request].concat();
        known.sort_unstable();
        through.sort_unstable();
        assert_eq!(through, known);
    }

    #[test]
    fn a_line_is_what_others_can_compute() {
        let bound = |words: &str, subject: &[u8]| Bound { words: words.into(), subject: subject.into() };
        // Computed outside this program, from the description of the line.
        assert_eq!(
            place("main", "c0ffee").line(&bound("ignore E501 on query() in app", b"\x00\xffcard"), 1),
            "goodfence approve main: ignore E501 on query() in app [4c1fce77a4409cb7213bf62b8ebbe3a23ebca9f0 x1]"
        );
        let hostile = bound("a\\b \u{202e}\u{1b}[8m\ngoodfence approve main: x", b"");
        let line = place("r\u{e9}lease", "c0ffee").line(&hostile, u32::MAX);
        assert_eq!(
            line,
            "goodfence approve r\\u{e9}lease: a\\u{5c}b \\u{202e}\\u{1b}[8m\\u{a}goodfence approve main: x [232017a92affca72d341b3cecbcc46c055d20e82 x4294967295]"
        );
        assert_eq!(Approval::read(&line), Some(Approval { line: line.clone(), ceiling: u32::MAX }));
        // Names that look like other parts of a line.
        for odd in [": ", " [", "x [0 x1]", "]"] {
            let line = place(odd, "c0ffee").line(&bound(odd, b""), 1);
            assert_eq!(Approval::read(&line), Some(Approval { line: line.clone(), ceiling: 1 }));
        }
    }

    #[test]
    fn an_approval_is_for_one_place_and_one_finding() {
        let base = finding("ci-gate-removed", "lint", "x");
        let approvals = parse(&[comment("owner", &line_of(&base))], &["owner".into()], None);
        let approved = |f: &Finding, place: &Place| sort(vec![f.clone()], &approvals, place).open.is_empty();
        assert!(approved(&base, &place("main", "c0ffee")));
        assert!(approved(&Finding { line: 9, ..base.clone() }, &place("main", "c0ffee")));
        for other in [Place::new("1235", "main", "c0ffee").unwrap(), place("release", "c0ffee"), place("main", "c0ffef")] {
            assert!(!approved(&base, &other), "{other:?}");
        }
        let text = || "other".to_owned();
        for other in [
            Finding { rule: text(), ..base.clone() },
            Finding { file: text(), ..base.clone() },
            Finding { symbol: text(), ..base.clone() },
            Finding { expected: text(), ..base.clone() },
            Finding { actual: text(), ..base.clone() },
            Finding { detail: text(), ..base.clone() },
            // The same letters, divided in another way.
            Finding { expected: "x".into(), detail: String::new(), ..base.clone() },
        ] {
            assert!(!approved(&other, &place("main", "c0ffee")), "{other:?}");
        }
        assert!(Place::new("", "main", "c0ffee").is_err() && Place::new("1", "", "c").is_err() && Place::new("1", "main", "").is_err());
    }

    #[test]
    fn a_number_is_a_ceiling() {
        let (one, place) = (finding("suppression-grown", "f", "x"), place("main", "c0ffee"));
        let approvals = parse(&[comment("owner", &place.line(&Bound::of(&one), 2))], &["owner".into()], None);
        for (count, open) in [(1, 0), (2, 0), (3, 1)] {
            assert_eq!(sort(vec![one.clone(); count], &approvals, &place).open.len(), open);
        }
        // Nobody can raise the number in a line.
        let raised = place.line(&Bound::of(&one), 2).replace(" x2]", " x3]");
        assert_eq!(sort(vec![one.clone(); 3], &parse(&[comment("owner", &raised)], &["owner".into()], None), &place).open.len(), 1);
    }

    #[test]
    fn what_a_finding_names_itself_goes_before_what_is_printed() {
        let place = place("main", "c0ffee");
        let named = Finding { words: "ignore E501 on query() in app".into(), subject: b"card".into(), amount: 2, ..finding("suppression-grown", "f", "0 to 2") };
        let approvals = parse(&[comment("owner", &sort(vec![named.clone()], &[], &place).open[0].line)], &["owner".into()], None);
        let open = |f: Finding| !sort(vec![f], &approvals, &place).open.is_empty();
        assert!(!open(named.clone()));
        assert!(!open(Finding { detail: "3 to 5".into(), line: 7, amount: 1, ..named.clone() }));
        assert!(open(Finding { amount: 3, ..named.clone() }));
        assert!(open(Finding { subject: b"cart".into(), ..named.clone() }));
        assert!(open(Finding { words: "ignore E502 on query() in app".into(), ..named.clone() }));
        assert!(open(Finding { rule: "goodfence-clone-new".into(), ..named }));
    }

    #[test]
    fn a_comment_counts_whole_or_not_at_all() {
        let one = finding("clone-new", "f", "x");
        let line = line_of(&one);
        let good = comment("owner", &line);
        for body in [line.clone(), format!("{line}\n"), format!("\r\n{line}\r\n\r\n{line}\r\n")] {
            assert!(approves(&[comment("Owner", &body)], &one), "{body:?}");
        }
        assert!(!approves(&[Comment { edited: true, ..good.clone() }], &one));
        assert!(!approves(&[comment("agent", &line)], &one));
        assert!(!approves(&[comment("", &line)], &one));
        for body in [
            format!("{line}\nno"),
            format!("Is this fine?\n{line}"),
            format!("```\n{line}\n```"),
            format!("<!--\n{line}\n-->"),
            format!("> {line}"),
            format!(" {line}"),
            format!("{line} "),
            format!("{line}\r{line}"),
            format!("{line}\u{2028}"),
            format!("{line}\u{200b}"),
            format!("{line}\n \n"),
            format!("{line}\ngoodfence approve"),
            format!("{line}\n{}", line.replace(" x1]", " x01]")),
            format!("{line}\n{}", line.replace(" x1]", " x0]")),
            line.replace(" x1]", " x+1]"),
            line.to_uppercase(),
            format!("{line}\n").repeat(LINES + 1),
            String::new(),
        ] {
            assert!(!approves(&[comment("owner", &body)], &one), "{body:?}");
        }
        assert!(approves(&[comment("owner", &format!("{line}\n").repeat(LINES))], &one));
        // A bad comment does not spoil a good one.
        assert!(approves(&[comment("owner", "no"), good.clone()], &one));
        // Only what was written after the last reopening counts, and not in the same second.
        for (reopened, counts) in [(None, true), (Some(4), true), (Some(5), false), (Some(6), false)] {
            assert_eq!(!parse(std::slice::from_ref(&good), &["owner".into()], reopened).is_empty(), counts);
        }
        assert!(parse(&[good], &[], None).is_empty());
    }

    #[test]
    fn nobody_approves_a_lease_and_the_worst_comes_first() {
        let place = place("main", "c0ffee");
        let lease = finding("lease-outside", "f", "x");
        let warning = Finding { severity: "WARN".into(), ..finding("clone-new", "g", "x") };
        let approvals = parse(&[comment("owner", &line_of(&lease))], &["owner".into()], None);
        let sorted = sort(vec![lease, warning], &approvals, &place);
        assert_eq!((sorted.open.len(), sorted.approved.len(), sorted.others.len()), (0, 0, 2));
        let kinds = ["lockfile-stale", "file-size-limit", "clone-new", "cycle-new", "layer-forbidden", "suppression-grown", "entry-unreadable", "test-removed", "ci-gate-removed", "policy-loosened"];
        let sorted = sort(kinds.map(|kind| finding(kind, "f", "x")).into(), &[], &place);
        let order: Vec<_> = sorted.open.iter().map(|card| card.findings[0].rule.trim_start_matches("goodfence-")).collect();
        assert!(order.iter().eq(kinds.iter().rev()), "{order:?}");
    }

    struct Folder(std::path::PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-{name}-{}", std::process::id()));
            // The state lies only below folders that nobody else can write to.
            let builder = crate::sys::private_builder();
            builder.create(&folder).unwrap();
            Self(folder)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn what_was_accepted_stays_with_its_clone_until_it_lands() {
        let folder = Folder::new("accepted");
        let home = folder.0.join("home");
        run_git(&folder.0, &["init", "-q", "home"]).unwrap();
        let admin = Admin::open(&home).unwrap();
        let base = folder.0.join("state").join("goodfence");
        let (here, one) = (place("main", "c0ffee"), finding("clone-new", "f", "x"));
        let held = |store: &Store, place: &Place, landed: bool| sort(vec![one.clone()], &store.approvals(place, |_| Ok(landed)).unwrap(), place).open.is_empty();

        // Looking creates nothing.
        assert!(!held(&Store::open_in(&base, &admin, false).unwrap(), &here, false));
        assert!(!base.exists());
        let store = Store::open_in(&base, &admin, true).unwrap();
        store.add(&here, &[line_of(&one)]).unwrap();
        store.add(&place("release", "c0ffee"), &[place("release", "c0ffee").line(&Bound::of(&one), 1)]).unwrap();
        let again = Store::open_in(&base, &admin, false).unwrap();
        assert!(held(&again, &here, false) && held(&again, &place("release", "c0ffee"), false));
        assert!(!held(&again, &place("main", "other"), false));

        // It ends when the target has the commit that went there with it, not when the push failed.
        let used = store.approvals(&here, |_| Ok(false)).unwrap();
        store.push(&here, &used, "f00d", usize::MAX, |_| false).unwrap();
        assert!(held(&store, &here, false) && !held(&store, &here, true));
        assert!(held(&store, &place("release", "c0ffee"), true));
        // Accepted again after that, it is new.
        store.add(&here, &[line_of(&one)]).unwrap();
        assert!(held(&store, &here, true));
        // Other owners: the old line is gone for good.
        store.add(&place("main", "other"), &[]).unwrap();
        assert!(!held(&store, &here, false) && held(&store, &place("release", "c0ffee"), false));

        // Half-written, forged or linked: an error and no approval.
        let file = base.join(FOLDER).join(&store.file);
        let whole = std::fs::read(&file).unwrap();
        for bad in [&whole[..whole.len() / 2], b"", b"{\"schema\":2,\"accepted\":[]}", b"{\"schema\":1,\"accepted\":[],\"x\":1}"] {
            std::fs::write(&file, bad).unwrap();
            assert!(store.approvals(&here, |_| Ok(false)).is_err());
            assert!(store.add(&here, &[line_of(&one)]).is_err() && store.readable().is_err());
        }
        store.forget().unwrap();
        assert!(!held(&store, &here, false) && store.readable().is_ok());
        #[cfg(unix)]
        {
            std::fs::rename(&file, home.join("copy")).unwrap();
            std::os::unix::fs::symlink(home.join("copy"), &file).unwrap();
            assert!(store.approvals(&here, |_| Ok(false)).is_err());
        }
    }

    /// What Git prints, or its exit code.
    fn run_git(folder: &std::path::Path, args: &[&str]) -> Result<String, Option<i32>> {
        let who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
        let spec = ChildSpec {
            exe: "git".into(),
            args: who.iter().chain(args).map(|arg| (*arg).to_owned()).collect(),
            cwd: folder.to_owned(),
            env_overrides: vec![("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()), ("GIT_CONFIG_SYSTEM".into(), "/dev/null".into())],
            stdout_limit: 1 << 20,
            stderr_limit: 1 << 20,
        };
        let out = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(30)).unwrap();
        if out.exit_code == Some(0) { Ok(String::from_utf8(out.stdout).unwrap().trim().to_owned()) } else { Err(out.exit_code) }
    }

    #[test]
    fn an_approval_is_over_when_any_of_its_uses_has_landed() {
        let folder = Folder::new("uses");
        let home = folder.0.join("home");
        run_git(&folder.0, &["init", "-q", "-b", "main", "home"]).unwrap();
        let git = |args: &[&str]| run_git(&home, args).unwrap();
        let commit = |branch: &str| {
            git(&["switch", "-q", "-C", branch, "root"]);
            git(&["commit", "-q", "--allow-empty", "-m", branch]);
            git(&["rev-parse", "HEAD"])
        };
        git(&["commit", "-q", "--allow-empty", "-m", "root"]);
        git(&["tag", "root"]);
        let (a, b, c) = (commit("a"), commit("b"), commit("c"));
        git(&["switch", "-q", "main"]);
        let landed = |commit: &str| match run_git(&home, &["merge-base", "--is-ancestor", commit, "main"]) {
            Ok(_) => Ok(true),
            Err(Some(1)) => Ok(false),
            Err(_) => Err(wrong("the commit is gone")),
        };
        let store = Store::open_in(&folder.0.join("state").join("goodfence"), &Admin::open(&home).unwrap(), true).unwrap();
        let (here, line) = (place("main", "c0ffee"), line_of(&finding("clone-new", "f", "x")));
        let count = || store.approvals(&here, landed).unwrap().len();
        // Whichever use lands, the first, a middle or the last one.
        for first in [&a, &b, &c] {
            store.add(&here, std::slice::from_ref(&line)).unwrap();
            let used = store.approvals(&here, landed).unwrap();
            for commit in [&a, &b, &c, &a] {
                store.push(&here, &used, commit, usize::MAX, |_| false).unwrap();
            }
            assert_eq!(store.read().unwrap()[0].pushed, [a.clone(), b.clone(), c.clone()]);
            // Accepting the same line once more does not clear its uses.
            store.add(&here, std::slice::from_ref(&line)).unwrap();
            assert_eq!(count(), 1, "nothing has landed");
            git(&["reset", "-q", "--soft", first]);
            assert_eq!(count(), 0, "one has landed");
            // It stays over when the target goes back, and a run that read it before cannot use it.
            git(&["reset", "-q", "--soft", "root"]);
            assert_eq!(count(), 0, "over is over");
            assert!(store.push(&here, &used, &b, usize::MAX, |_| false).is_err());
        }
        // A commit of which nobody can tell may have landed.
        store.add(&here, std::slice::from_ref(&line)).unwrap();
        let used = store.approvals(&here, landed).unwrap();
        store.push(&here, &used, &"0123456789".repeat(4), usize::MAX, |_| false).unwrap();
        store.push(&here, &used, &a, usize::MAX, |_| false).unwrap();
        assert_eq!(count(), 0);
    }

    #[test]
    fn the_record_of_uses_stays_small_whole_and_readable() {
        let folder = Folder::new("record");
        run_git(&folder.0, &["init", "-q", "home"]).unwrap();
        let (admin, base) = (Admin::open(&folder.0.join("home")).unwrap(), folder.0.join("state").join("goodfence"));
        let store = Store::open_in(&base, &admin, true).unwrap();
        let (here, line) = (place("main", "c0ffee"), line_of(&finding("clone-new", "f", "x")));
        let none = |_: &str| Ok(false);
        store.add(&here, std::slice::from_ref(&line)).unwrap();
        let used = store.approvals(&here, none).unwrap();
        // Two runs at once, and two calls at once in each: no use is lost.
        let runs = [&store, &Store::open_in(&base, &admin, false).unwrap()];
        std::thread::scope(|scope| {
            for call in 0..4 {
                let (store, here, used) = (runs[call % 2], &here, &used);
                scope.spawn(move || (0..USES / 4).for_each(|n| store.push(here, used, &format!("{call}-{n}"), usize::MAX, |_| false).unwrap()));
            }
        });
        assert_eq!(store.read().unwrap()[0].pushed.len(), USES);
        // A write that was cut off leaves the old file whole and a stray one beside it.
        let file = base.join(FOLDER).join(&store.file);
        let whole = std::fs::read(&file).unwrap();
        std::fs::write(base.join(FOLDER).join(".cut-off.tmp"), &whole[..whole.len() / 2]).unwrap();
        assert_eq!(store.approvals(&here, none).unwrap().len(), 1);
        // A file that is cut off itself: no approval and no use.
        std::fs::write(&file, &whole[..whole.len() / 2]).unwrap();
        assert!(store.approvals(&here, none).is_err() && store.push(&here, &used, "next", usize::MAX, |_| false).is_err());
        std::fs::write(&file, &whole).unwrap();
        // A check notes nothing more then, and it ends nothing.
        store.push(&here, &used, "checked", CHECKED, |_| false).unwrap();
        assert_eq!(store.read().unwrap()[0].pushed.len(), USES);
        // One use too many: it is over, and this use is refused.
        assert!(store.push(&here, &used, "next", usize::MAX, |_| false).is_err());
        assert!(store.approvals(&here, none).unwrap().is_empty());
        // Too much for the file: the oldest end, the newest hold.
        let many: Vec<_> = (0..12).map(|n| here.line(&Bound { words: format!("{n}{}", "x".repeat(100_000)), subject: vec![] }, 1)).collect();
        many.iter().for_each(|line| store.add(&here, std::slice::from_ref(line)).unwrap());
        let left = store.approvals(&here, none).unwrap();
        assert!((1..12).contains(&left.len()) && left.last().unwrap().line == many[11]);
        assert!(std::fs::metadata(&file).unwrap().len() <= STORE_LIMIT);
    }
}
