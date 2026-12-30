//! One finding from its first run to its end.
pub use super::ledger::{End, Seen};
use super::{
    files::{self, Top},
    ledger::{FORGET, Ledger, Mark, Row, Salt, Sighting},
    state::{self, Consent, Recorded},
};
use crate::{
    authority::{Finding, Outcome},
    check::report::{Channel, Report},
    custody::state::state_base,
    git::{admin::Admin, pack::Database},
    stop::authority::discover_git_toplevel,
    types::FenceResult,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::{Duration, Instant},
};

pub(super) const TIME: Duration = Duration::from_secs(1);

/// Only a stop compares the policy files with those of the target branch. Another run cannot tell that they are in order.
const STOP_ONLY: &str = "goodfence-policy-drift";
/// With one of these findings the check did not ask the other rules.
const CUT_SHORT: [&str; 3] = ["goodfence-policy-mixed", "goodfence-policy-alias", "goodfence-baseline-invalid"];
/// The check could not read the file, so it cannot say that something in it is gone.
const NOT_READ: [&str; 3] = ["goodfence-entry-unreadable", "goodfence-parse-limit", "goodfence-parse-skipped"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Episode {
    pub rule: String,
    /// A salted hash of file, symbol and the number among equal ones, so that the store holds no name of the project.
    pub anchor: [u8; 16],
    /// Seconds since 1970.
    pub first: i64,
    pub last: i64,
    pub ended: Option<i64>,
    /// How many runs saw it.
    pub runs: u32,
    pub end: End,
    pub seen: BTreeSet<Seen>,
}

#[derive(Clone, Debug)]
pub struct Found {
    pub rule: String,
    pub file: String,
    pub symbol: String,
    pub line: u64,
    /// Whether it blocks. A warning opens no episode, but the finding is not gone either.
    pub hard: bool,
    pub approved: bool,
}

impl From<&Finding> for Found {
    fn from(f: &Finding) -> Self {
        Self { rule: f.rule.clone(), file: f.file.clone(), symbol: f.symbol.clone(), line: f.line.into(), hard: f.hard(), approved: false }
    }
}

impl Found {
    /// What a verdict found, also what does not stop this run.
    pub fn all(outcome: &Outcome) -> Vec<Self> {
        let approved = outcome.approved.iter().map(|f| Self { approved: true, ..f.into() });
        outcome.findings.iter().chain(&outcome.for_ci).map(Self::from).chain(approved).collect()
    }
}

/// What one run saw.
#[derive(Clone, Debug)]
pub struct Run {
    pub seen: Seen,
    /// The commit that was checked, or the one below the folder.
    pub commit: String,
    /// The commit of the target that it was compared with.
    pub base: Option<String>,
    /// Whether every rule was asked and every finding is in `found`.
    pub complete: bool,
    pub found: Vec<Found>,
}

impl Run {
    /// `None` for a run of the CI: its machine keeps nothing.
    pub fn of(report: &Report, commit: &str) -> Option<Self> {
        let seen = match report.channel {
            Channel::Check => Seen::Check,
            Channel::Stop => Seen::Stop,
            Channel::PrePush { to_target: false } => Seen::Push,
            Channel::PrePush { to_target: true } => Seen::Target,
            Channel::Ci => return None,
        };
        let outcome = report.result.as_ref().ok()?;
        let found = Found::all(outcome);
        Some(Self { seen, commit: commit.into(), base: report.base.clone(), complete: report.complete, found })
    }

    fn reads_folder(&self) -> bool {
        matches!(self.seen, Seen::Check | Seen::Stop)
    }

    /// Every finding with its number among those with the same rule, file and symbol.
    fn numbered(&self) -> Vec<(&Found, u32)> {
        // A stop knows no warnings, so these come after the others and leave their numbers as they are.
        let mut found: Vec<&Found> = self.found.iter().collect();
        found.sort_by_key(|f| (!f.hard && !f.approved, f.line));
        let mut numbers = BTreeMap::new();
        found.into_iter().map(|f| {
            let number = numbers.entry((&f.rule, &f.file, &f.symbol)).or_insert(0u32);
            *number += 1;
            (f, *number)
        }).collect()
    }
}

/// New episodes of one run, so that a single bad run does not push out those of all others.
const NEW_PER_RUN: usize = 64;

/// Records one run, also a clean one. Nobody sees an error: counting must not change a verdict or its output.
pub fn observe(root: &Path, report: &Report, commit: &str, now: i64) -> FenceResult<()> {
    let Some(run) = Run::of(report, commit) else { return Ok(()) };
    record(&state_base(false)?, root, &run, now, Instant::now() + TIME).map(|_| ())
}

/// The episodes of the repository at `root`, as they stand at `now`.
pub fn episodes(root: &Path, now: i64) -> FenceResult<Vec<Episode>> {
    history_in(&state_base(false)?, Some(root), now).map(|(episodes, _)| episodes)
}

/// The episodes and how many findings got none. Without a repository those of all.
pub(super) fn history_in(base: &Path, root: Option<&Path>, now: i64) -> FenceResult<(Vec<Episode>, u64)> {
    if state::is_missing(base) {
        return Ok((vec![], 0));
    }
    let dir = state::open_state_in(base, None, false)?;
    let Some(salt) = Salt::read(&dir)? else { return Ok((vec![], 0)) };
    let repo = match root.map(discover_git_toplevel).transpose()?.flatten() {
        Some(top) => Some(mark_repository(&salt, &Admin::open(&top)?)),
        None => None,
    };
    let mut ledger = Ledger::read(&dir)?;
    ledger.expire(now);
    let left_out = ledger.left_out.iter().filter(|entry| repo.is_none_or(|repo| entry.repo == repo)).map(|entry| entry.count).sum();
    let rows = ledger.rows.into_iter().filter(|row| repo.is_none_or(|repo| row.repo == repo));
    let episodes = rows.map(|row| Episode {
        rule: row.rule,
        anchor: row.anchor.bytes(),
        first: row.first,
        last: row.last,
        ended: row.ended,
        runs: row.runs,
        end: row.end,
        seen: row.seen,
    }).collect();
    Ok((episodes, left_out))
}

fn mark_folder(salt: &Salt, kind: &str, folder: &Path) -> Mark {
    let folder = folder.canonicalize().unwrap_or_else(|_| folder.to_path_buf());
    salt.mark(kind, &[folder.as_os_str().as_encoded_bytes()])
}

/// All worktrees of a repository share it.
fn mark_repository(salt: &Salt, admin: &Admin) -> Mark {
    mark_folder(salt, "repository", admin.common.path())
}

/// A finding of this run, ready for the ledger.
struct Sighted {
    rule: String,
    anchor: Mark,
    symbol: Mark,
    route: Vec<Mark>,
    listed: Listed,
}

enum Listed {
    Blocks(Sighting),
    Warns,
    Approved,
}

/// Where the run stands, and what it needs to judge an episode that it does not see any more.
struct Scene<'a> {
    salt: &'a Salt,
    db: &'a Database,
    top: Top<'a>,
    /// The version of the target.
    base: Option<Top<'a>>,
    repo: Mark,
    tree: Mark,
    branch: Option<Mark>,
    commit: Mark,
    history: BTreeSet<Mark>,
}

impl Scene<'_> {
    fn sight(&self, run: &Run, committed: &Top<'_>) -> Vec<Sighted> {
        let mut contents = BTreeMap::new();
        run.numbered().into_iter().map(|(f, number)| {
            let listed = if f.approved {
                Listed::Approved
            } else if f.hard {
                let (content, committed) = *contents.entry(&f.file).or_insert_with(|| {
                    let now = files::content(self.db, self.salt, &self.top, &f.file);
                    (now, !run.reads_folder() || now == files::content(self.db, self.salt, committed, &f.file))
                });
                Listed::Blocks(Sighting { tree: self.tree, branch: self.branch, commit: self.commit, committed, content })
            } else {
                Listed::Warns
            };
            Sighted {
                rule: f.rule.clone(),
                anchor: self.salt.mark("finding", &[f.file.as_bytes(), f.symbol.as_bytes(), &number.to_le_bytes()]),
                symbol: self.salt.mark("symbol", &[f.symbol.as_bytes()]),
                route: self.salt.route(&f.file),
                listed,
            }
        }).collect()
    }

    /// Whether this run looked at the place where the episode was seen last. A finding in a folder that nobody committed
    /// says nothing about another folder, also if both stand on the same commit.
    fn covers(&self, run: &Run, at: &Sighting) -> bool {
        let known = self.history.contains(&at.commit);
        let same_place = at.tree == self.tree && at.branch == self.branch && (self.branch.is_some() || known);
        same_place && (run.reads_folder() || at.committed) || known && at.committed
    }

    /// How an episode ended that a complete run does not list. `None` if that cannot be told.
    fn end_of(&self, row: &Row) -> FenceResult<Option<End>> {
        let Some(path) = files::find(self.db, self.salt, &self.top, &row.route)? else { return Ok(Some(End::Removed)) };
        let Some(now) = files::content(self.db, self.salt, &self.top, &path) else { return Ok(None) };
        if row.at.content == Some(now) {
            return Ok(Some(End::Removed));
        }
        let target = self.base.as_ref().map(|base| files::content(self.db, self.salt, base, &path));
        Ok(target.map(|target| if target == Some(now) { End::Removed } else { End::Repaired }))
    }

    fn apply(&self, ledger: &mut Ledger, run: &Run, mut sighted: Vec<Sighted>, now: i64) -> FenceResult<()> {
        let listed: BTreeSet<(String, Mark)> = sighted.iter().map(|s| (s.rule.clone(), s.anchor)).collect();
        let cut = |s: &Sighted| CUT_SHORT.contains(&s.rule.as_str());
        let complete = run.complete && !sighted.iter().any(cut);
        let not_read: BTreeSet<Vec<Mark>> =
            sighted.iter().filter(|s| NOT_READ.contains(&s.rule.as_str())).map(|s| s.route.clone()).collect();
        let mut opened = Vec::new();
        let before = ledger.rows.len();
        // The order of the hashes favours no rule and no file.
        sighted.sort_by(|a, b| (a.anchor, &a.rule).cmp(&(b.anchor, &b.rule)));
        for s in sighted {
            let new = (s.rule.clone(), s.symbol);
            let room = ledger.rows.len() - before < NEW_PER_RUN;
            if self.see(ledger, run.seen, s, room, now) {
                opened.push(new);
            }
        }
        if !complete {
            return Ok(());
        }
        for row in ledger.rows.iter_mut().filter(|row| row.repo == self.repo && row.end == End::Open) {
            if listed.contains(&(row.rule.clone(), row.anchor))
                || row.rule == STOP_ONLY && run.seen != Seen::Stop
                || not_read.contains(&row.route)
                || !self.covers(run, &row.at)
            {
                continue;
            }
            let Some(end) = self.end_of(row)? else { continue };
            // The same finding is new in another file, so it was moved and not repaired.
            let moved = opened.iter().position(|(rule, symbol)| (rule, symbol) == (&row.rule, &row.symbol));
            let end = if moved.map(|at| opened.swap_remove(at)).is_some() { End::Removed } else { end };
            row.close(end, now);
        }
        Ok(())
    }

    /// Adds one finding of this run, a new one only if there is `room`. The answer is whether it was not there before.
    fn see(&self, ledger: &mut Ledger, seen: Seen, s: Sighted, room: bool, now: i64) -> bool {
        let same = |row: &&mut Row| row.repo == self.repo && row.rule == s.rule && row.anchor == s.anchor;
        let known = ledger.rows.iter_mut().filter(same).filter(|row| row.ended.is_none_or(|ended| now - ended <= FORGET)).max_by_key(|row| row.last);
        let at = match s.listed {
            Listed::Blocks(at) => at,
            Listed::Warns => return false,
            Listed::Approved => {
                if let Some(row) = known.filter(|row| matches!(row.end, End::Open | End::Approved)) {
                    row.see(seen, now);
                    if row.end == End::Open {
                        row.close(End::Approved, now);
                    }
                }
                return false;
            }
        };
        if let Some(row) = known {
            let was_open = row.end == End::Open;
            row.see(seen, now);
            (row.at, row.end, row.ended) = (at, End::Open, None);
            return !was_open;
        }
        let finding = self.salt.mark("left out", &[s.rule.as_bytes(), &s.anchor.bytes()]);
        if let Some(known) = ledger.leave_out(self.repo, finding, room, now) {
            return !known;
        }
        ledger.rows.push(Row {
            repo: self.repo,
            rule: s.rule,
            anchor: s.anchor,
            symbol: s.symbol,
            route: s.route,
            at,
            first: now,
            last: now,
            ended: None,
            runs: 1,
            end: End::Open,
            seen: [seen].into(),
        });
        true
    }
}

/// Reads the repository without the lock, because others wait for it, and changes the ledger with it.
pub(super) fn record(base: &Path, root: &Path, run: &Run, now: i64, deadline: Instant) -> FenceResult<Recorded> {
    if state::is_left_out(base, root) {
        return Ok(Recorded::Declined);
    }
    let dir = state::open_state_in(base, Some(root), false)?;
    let consents = || state::consent(&dir) == Some(Consent::Episodes);
    let Some(top) = discover_git_toplevel(root)?.filter(|_| consents()) else { return Ok(Recorded::Declined) };
    let admin = Admin::open(&top)?;
    let salt = match Salt::read(&dir)? {
        Some(salt) => salt,
        None if run.found.iter().any(|f| f.hard) => Salt::read_or_make(&dir, &dir.state_lock_until(deadline)?, deadline)?,
        None => return Ok(Recorded::Declined), // No salt, no episode.
    };
    let repo = mark_repository(&salt, &admin);
    if !run.found.iter().any(|f| f.hard) && !Ledger::read(&dir)?.is_open_in(repo) {
        return Ok(Recorded::Declined);
    }
    let db = Database::load(&admin.common, admin.cfg.hash)?;
    if state::is_vetoed(&top, &admin, &db) {
        return Ok(Recorded::Declined);
    }
    let commit = files::parse(&run.commit)?;
    let stored = Top::Stored(files::root_tree(&db, commit)?);
    let branch = files::head(&admin)?.filter(|(_, head)| *head == run.commit).and_then(|(branch, _)| branch);
    let scene = Scene {
        top: if run.reads_folder() { Top::Folder(&admin.root) } else { Top::Stored(files::root_tree(&db, commit)?) },
        base: run.base.as_deref().map(|id| files::root_tree(&db, files::parse(id)?).map(Top::Stored)).transpose()?,
        repo,
        tree: mark_folder(&salt, "worktree", &top),
        branch: branch.map(|name| salt.mark("branch", &[name.as_bytes()])),
        commit: files::mark_commit(&salt, &run.commit),
        history: files::history(&db, &salt, commit, deadline)?,
        salt: &salt,
        db: &db,
    };
    let sighted = scene.sight(run, &stored);
    let _lock = dir.state_lock_until(deadline)?;
    // Somebody may have forbidden it, withdrawn the consent or reset the history in the meantime.
    if state::folder_veto(&top) || !consents() || Salt::read(&dir)?.as_ref() != Some(&salt) {
        return Ok(Recorded::Declined);
    }
    let mut ledger = Ledger::read(&dir)?;
    ledger.expire(now);
    scene.apply(&mut ledger, run, sighted, now)?;
    ledger.trim(now);
    ledger.write(&dir, deadline)?;
    Ok(Recorded::Counted)
}
