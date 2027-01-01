#![forbid(unsafe_code)]
//! Which repositories one Stop has to judge. The agent app names folders. Each one stands for the goodfence repository
//! around it, or else for those below it. The one that the agent is in is always judged, any other one only if this
//! conversation changed it. What could not be looked at is an answer too, never a clean one.

use super::authority::{RepoInspection, holds_policy, inspect_and_snapshot, inspect_used, orphan_policy};
use super::display::safe_display_text;
use super::gate::StopArgs;
use super::outcome::{Cause, StopOutcome, Verdict};
use crate::authority::{Config, FILES};
use crate::check::target;
use crate::git::{self, admin::{Admin, Ancestry, ORIGIN_HEAD}, belonging, index::Index, pack::Database, status::{add_ignores, matches_ignore}};
use crate::resolvers::Sources;
use crate::supervisor::parse_strict_json;
use crate::types::{FenceResult, NO_ACCESS};
use gix_attributes::glob::pattern::Case;
use serde_json::Value;
use std::collections::VecDeque;
use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Time is what ends a search: a folder with a hundred projects holds more than any count that looked generous once. Of
/// the time that is left, this part is for looking, so that what was found can still be checked.
const SEARCH_PART: u32 = 3;
/// A large folder would cost that much at every stop, and more hardly finds more.
const SEARCH_LIMIT: Duration = Duration::from_secs(5);
/// Only the folders still to be opened take memory. This many take about a hundred megabytes.
const MAX_WAITING: usize = 500_000;

/// When the conversation began, if the message says so.
pub(super) fn began(raw: &[u8]) -> Option<SystemTime> {
    let Ok(Value::Object(map)) = parse_strict_json(raw) else { return None };
    // The app creates this file with the conversation and only appends to it.
    ["transcript_path", "transcriptPath"].into_iter()
        .find_map(|key| std::fs::metadata(map.get(key)?.as_str()?).ok()?.created().ok())
}

/// What was judged: the answer, and the folder that decided it.
pub(super) struct Judged {
    pub(super) outcome: StopOutcome,
    pub(super) place: PathBuf,
}

/// Judges every repository once and gives one answer: the first findings, else all that went wrong, else a clean one.
/// The first of `folders` is the one that the agent is in. `given`: somebody named it by hand, so it stands alone.
pub(super) fn judge(
    args: &StopArgs, given: bool, folders: &[PathBuf], began: Option<SystemTime>, deadline: Instant,
    gate: impl Fn(&StopArgs) -> StopOutcome,
) -> Judged {
    let here = real(folders.first().unwrap_or(&args.root));
    let mut all = vec![here.clone()];
    // The app may still name a folder that is gone, such as a removed worktree. In a closed one the gate says so.
    let is_there = |folder: &PathBuf| folder.metadata().map_or_else(|e| !is_gone(&e), |meta| meta.is_dir());
    for folder in folders.iter().skip(1).filter(|folder| !given && is_there(folder)).map(|folder| real(folder)) {
        if !all.contains(&folder) {
            all.push(folder);
        }
    }
    let at = |root: &Path| gate(&StopArgs { root: root.to_path_buf(), ..args.clone() });
    // The gate looks itself whether goodfence is in use. One clean repository, the usual case, needs no other look.
    let mut first = Some(at(&here)).filter(|outcome| outcome.verdict != Verdict::NotApplicable);
    if all.len() == 1 && let Some(clean) = first.take_if(|outcome| outcome.verdict == Verdict::Clean) {
        return Judged { outcome: clean, place: here };
    }
    let (mut repositories, mut open) = (Vec::new(), Vec::new());
    let looking = search_end(Instant::now(), deadline);
    for (i, folder) in all.iter().enumerate() {
        let late = Instant::now() >= deadline; // Then no more looking: a file system that hangs would cost the answer.
        let found = if late {
            vec![folder.clone()]
        } else if *folder == here && first.is_some() {
            vec![around(folder)]
        } else {
            match inspect_and_snapshot(folder, |_| {}) {
                Ok(RepoInspection::Attached(found)) => vec![found.toplevel],
                Err(_) => vec![folder.clone()], // The gate says why.
                Ok(_) if given => Vec::new(),
                Ok(_) if let Ok(Some(orphan)) = orphan_policy(folder) => vec![orphan],
                Ok(_) => search(folder, began, own_part(Instant::now(), looking, all.len() - i), MAX_WAITING).unwrap_or_else(|(found, why)| {
                    open.push((Cause::Folders, folder.clone(), format!(
                        "not every folder below {} was looked at: {why}; start the agent in the repository", shown(folder)
                    )));
                    found
                }),
            }
        };
        for repository in found {
            if !repositories.contains(&repository) {
                repositories.push(repository);
            }
        }
    }
    let (mut clean, mut given_up) = (None::<StopOutcome>, None);
    for repository in repositories {
        let is_here = here.starts_with(&repository);
        let done = first.take_if(|_| is_here);
        if done.is_none() && Instant::now() >= deadline {
            open.push((Cause::Deadline, repository.clone(), format!("no time was left to check {}", shown(&repository))));
        } else if is_here || changed(&repository, began, deadline) {
            let mut outcome = done.unwrap_or_else(|| at(&repository));
            match &outcome.verdict {
                Verdict::Findings => return Judged { outcome: with_place(outcome, &repository, &open), place: repository },
                Verdict::Undecided(cause, why) => open.push((*cause, repository.clone(), format!("{why} (in {})", shown(&repository)))),
                Verdict::GivenUp(_) => given_up = given_up.or(Some(Judged { outcome, place: repository })),
                Verdict::Clean => {
                    let earlier = clean.as_mut().and_then(|clean| clean.notice.take());
                    outcome.notice = earlier.into_iter().chain(outcome.notice.take()).reduce(|a, b| format!("{a}; {b}"));
                    clean = Some(outcome);
                }
                Verdict::NotApplicable => {}
            }
        }
    }
    if let Some((cause, place, _)) = open.first().cloned() {
        let why: Vec<_> = open.into_iter().map(|(_, _, why)| why).collect();
        return Judged { outcome: StopOutcome::undecided(cause, why.join("; ")), place };
    }
    given_up.unwrap_or_else(|| Judged { outcome: clean.unwrap_or_else(|| StopOutcome::new(Verdict::NotApplicable)), place: here })
}

/// The repository that the gate judged for this folder.
fn around(folder: &Path) -> PathBuf {
    match inspect_and_snapshot(folder, |_| {}) {
        Ok(RepoInspection::Attached(found)) => found.toplevel,
        _ => folder.to_path_buf(),
    }
}

/// The one name of a folder, whatever links lead to it.
fn real(path: &Path) -> PathBuf {
    // The gate does not take the verbatim form that Windows gives back.
    let path = if cfg!(windows) { std::path::absolute(path) } else { path.canonicalize() }.unwrap_or_else(|_| path.to_path_buf());
    path.components().collect()
}

fn shown(path: &Path) -> String {
    safe_display_text(&path.to_string_lossy())
}

/// The paths in the findings are relative, and the agent may be somewhere else.
fn with_place(mut outcome: StopOutcome, repository: &Path, open: &[(Cause, PathBuf, String)]) -> StopOutcome {
    let (head, rest) = outcome.stderr_summary.split_once('\n').unwrap_or((&outcome.stderr_summary, ""));
    let mut lines = vec![head.to_owned(), format!("  in the repository {}", shown(repository))];
    lines.extend(open.iter().map(|(_, _, why)| format!("  Also: {why}")));
    lines.push(rest.to_owned());
    outcome.stderr_summary = lines.join("\n");
    outcome
}

/// When all searches of one Stop end.
fn search_end(now: Instant, deadline: Instant) -> Instant {
    now + (deadline.saturating_duration_since(now) / SEARCH_PART).min(SEARCH_LIMIT)
}

/// When the search of one start folder ends. Each of those that are `left` gets the same part of the time that the ones
/// before it did not need, so that a large folder hides no small one beside it.
fn own_part(now: Instant, end: Instant, left: usize) -> Instant {
    now + end.saturating_duration_since(now) / u32::try_from(left).unwrap_or(u32::MAX)
}

type Found = Vec<PathBuf>;

/// The goodfence repositories below a folder. Nearest first, so that a large folder of data hides none beside it. Left out
/// are links, hidden folders, folders of other users, and the names that a policy leaves out unless it says otherwise.
/// The error holds what was found before the search ended early. No more than `room` folders wait to be opened.
fn search(top: &Path, began: Option<SystemTime>, deadline: Instant, room: usize) -> Result<Found, (Found, String)> {
    let skipped = Config::default();
    let (mut found, mut waiting) = (Vec::new(), VecDeque::from([top.to_path_buf()]));
    let mut closed = None::<PathBuf>;
    while let Some(dir) = waiting.pop_front() {
        if Instant::now() >= deadline {
            return Err(cut_short(found, closed, "no time was left"));
        }
        let list = std::fs::read_dir(&dir);
        let own = match dir.symlink_metadata() {
            Ok(meta) => Some(meta).filter(is_own),
            Err(e) => {
                closed = closed.or_else(|| hides_work(&e, &dir).then(|| dir.clone()));
                None
            }
        };
        if own.as_ref().is_some_and(|meta| may_hold_work(meta, list.is_ok(), began)) {
            closed.get_or_insert_with(|| dir.clone());
        }
        let Ok(list) = list else { continue };
        let (mut below, mut marked) = (Vec::new(), false);
        for entry in list {
            // One folder alone can hold millions of files.
            if Instant::now() >= deadline {
                return Err(cut_short(found, closed, "no time was left"));
            }
            let Ok(entry) = entry else {
                closed.get_or_insert_with(|| dir.clone());
                break;
            };
            let name = entry.file_name();
            marked |= name == ".git";
            let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or_else(|e| {
                closed = closed.take().or_else(|| hides_work(&e, &entry.path()).then(|| entry.path()));
                false
            });
            if is_dir && name.to_str().is_none_or(|name| !name.starts_with('.') && !skipped.excludes_dir(name)) {
                if waiting.len() + below.len() >= room {
                    return Err(cut_short(found, closed, "there are too many"));
                }
                below.push(entry.path());
            }
        }
        // A policy in no repository at all is what is left when somebody deletes `.git`. In another one it is an example.
        let left_over = || holds_policy(&dir) && !dir.ancestors().any(|above| above.join(".git").symlink_metadata().is_ok());
        let used = || if marked { belonging::is_top(&dir) && !matches!(inspect_used(&dir, |_| {}), Ok(None)) } else { left_over() };
        if dir != top && own.is_some() && used() {
            found.push(dir);
        } else {
            // Each file system lists in an order of its own, and the first findings are the answer.
            below.sort();
            waiting.extend(below);
        }
    }
    match closed {
        Some(dir) => Err((found, format!("{} cannot be opened", shown(&dir)))),
        None => Ok(found),
    }
}

/// What a search found before it ended early, and why it ended. A closed folder before that is a fault of its own.
fn cut_short(found: Found, closed: Option<PathBuf>, why: &str) -> (Found, String) {
    let closed = closed.map(|dir| format!(", and {} cannot be opened", shown(&dir))).unwrap_or_default();
    (found, format!("{why}{closed}"))
}

/// Only then nothing is there. After any other error nobody knows.
fn is_gone(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
}

/// Whether this conversation can have worked below a folder of this user that is not open to it. Work below a folder that
/// may be passed does not change the folder. Without that right, somebody has to open it first, and that changes it.
fn may_hold_work(meta: &Metadata, is_listed: bool, began: Option<SystemTime>) -> bool {
    let may_pass = may_pass(meta);
    !(is_listed && (may_pass || cfg!(not(unix)))) && (may_pass || began.is_none_or(|began| is_newer(meta, began)))
}

/// Whether an error about an entry hides work. One that is gone hides none. Without a right, the folder above it was
/// judged already, or it belongs to somebody else.
fn hides_work(e: &io::Error, entry: &Path) -> bool {
    let is_ours = || entry.parent().is_some_and(|above| above.symlink_metadata().is_ok_and(|meta| is_own(&meta) && may_pass(&meta)));
    cfg!(unix) && !is_gone(e) && (e.kind() != io::ErrorKind::PermissionDenied || is_ours())
}

/// Whether the owner may open a name in this folder, without the right to list it. Windows is not asked.
fn may_pass(meta: &Metadata) -> bool {
    #[cfg(unix)]
    return std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o100 != 0;
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

#[cfg(unix)]
fn is_own(meta: &Metadata) -> bool {
    std::os::unix::fs::MetadataExt::uid(meta) == crate::sys::current_euid()
}
#[cfg(not(unix))]
fn is_own(_: &Metadata) -> bool {
    true
}

/// A move keeps the time of the content, but not the one of the entry.
fn is_newer(meta: &Metadata, since: SystemTime) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let entry = std::time::Duration::new(meta.ctime().max(0) as u64, meta.ctime_nsec().max(0) as u32);
        if SystemTime::UNIX_EPOCH + entry >= since {
            return true;
        }
    }
    meta.modified().is_ok_and(|time| time >= since)
}

/// What a look found. Nothing there is an answer too. After any other error nobody can say that nothing changed.
fn look<T>(found: io::Result<T>) -> io::Result<Option<T>> {
    match found {
        Err(e) if is_gone(&e) => Ok(None),
        found => found.map(Some),
    }
}

/// The same for what Git keeps. Damaged data was read, and then it counts as missing.
fn look_in_git<T>(found: FenceResult<T>) -> io::Result<Option<T>> {
    match found {
        Err(e) if e.code == NO_ACCESS => Err(io::ErrorKind::PermissionDenied.into()),
        found => Ok(found.ok()),
    }
}

/// The Git folders of a checkout, if everything that names them can be read.
fn git_folders(checkout: &Path) -> io::Result<Vec<PathBuf>> {
    let (folders, last) = belonging::find_git_folders(checkout);
    look(last).map(|_| folders)
}

/// Whether this conversation can have changed the repository. Without a start, all open work counts. "Unchanged" has to be
/// proven: an error or no answer in time counts as a change, and the check then says what is wrong.
fn changed(top: &Path, began: Option<SystemTime>, deadline: Instant) -> bool {
    match began {
        Some(began) => is_touched(top, began, deadline).unwrap_or(true),
        None => open_work(top).unwrap_or(true),
    }
}

fn is_touched(top: &Path, began: SystemTime, deadline: Instant) -> io::Result<bool> {
    let newer = |path: PathBuf| look(path.symlink_metadata()).map(|found| found.is_some_and(|meta| is_newer(&meta, began)));
    let any_newer = |git: &PathBuf, files: &[&str]| files.iter().any(|file| newer(git.join(file)).unwrap_or(true));
    let admin = look_in_git(Admin::open_unvetted(top))?;
    // A new branch writes the settings too. They only matter if the check now refuses them.
    if admin.as_ref().is_none_or(|a| a.vet().is_err()) && git_folders(top)?.iter().any(|git| any_newer(git, &["config"])) {
        return Ok(true);
    }
    // Without the index nobody knows what Git tracks. Then no file counts as ignored, and all of them are looked at.
    let index = admin.as_ref().map(|a| look_in_git(Index::load(&a.git, a.cfg.hash, true))).transpose()?.flatten();
    let mut ignores = gix_ignore::Search::default();
    if let Some(admin) = &admin {
        // The rules of the user come first, so without them only more files are looked at.
        for rules in [&git::user::ignored(admin), &admin.excludes] {
            add_ignores(&mut ignores, rules, "exclude", None).map_err(io::Error::other)?;
        }
    }
    let case = if admin.is_some_and(|a| a.cfg.case_fold) { Case::Fold } else { Case::Sensitive };
    let mut pending = vec![(top.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        let Some(meta) = look(dir.symlink_metadata())? else { continue };
        // A folder changes with every name in it, so this finds what was deleted too.
        if Instant::now() >= deadline || is_newer(&meta, began) {
            return Ok(true);
        }
        // Nobody could work in a folder that they may not pass, and to open it changes it.
        if cfg!(unix) && !may_pass(&meta) {
            continue;
        }
        let mut is_touched_here = || -> io::Result<bool> {
            if let Some(bytes) = look(std::fs::read(dir.join(".gitignore")))? {
                add_ignores(&mut ignores, &bytes, &format!("{prefix}.gitignore"), Some(Path::new(""))).map_err(io::Error::other)?;
            }
            for entry in look(std::fs::read_dir(&dir))?.into_iter().flatten() {
                let entry = entry?;
                let name = entry.file_name();
                if name == ".git" {
                    // A commit, a checkout or a reset, also in a submodule. A fetch, `git status` and another worktree of the
                    // repository do not write here.
                    if git_folders(&dir)?.first().is_some_and(|git| any_newer(git, &["HEAD", "logs/HEAD", "reftable/tables.list"])) {
                        return Ok(true);
                    }
                    continue;
                }
                let Some(kind) = look(entry.file_type())? else { continue };
                let path = format!("{prefix}{}{}", git::shown(name.as_encoded_bytes()), if kind.is_dir() { "/" } else { "" });
                if index.as_ref().is_some_and(|index| {
                    !index.files.range(path.clone()..).next().is_some_and(|(next, _)| next.starts_with(&path))
                        && matches_ignore(&ignores, path.trim_end_matches('/'), kind.is_dir(), case)
                }) {
                    continue;
                }
                if kind.is_dir() {
                    pending.push((entry.path(), path));
                } else if newer(entry.path())? {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        match is_touched_here() {
            Ok(false) => {}
            Err(_) if !is_own(&meta) => {} // This user could not work in the folder of somebody else either.
            answer => return answer,
        }
    }
    Ok(false)
}

/// Whether there is work that the protected branch does not hold.
fn open_work(top: &Path) -> FenceResult<bool> {
    let admin = Admin::open(top)?;
    let head = admin.resolve("HEAD")?.oid;
    let database = Database::load(&admin.common, admin.cfg.hash)?;
    if git::status::is_dirty(&admin, &database)? {
        return Ok(true);
    }
    let policy = std::fs::read(top.join(FILES[0])).map(|bytes| Sources::from([(FILES[0].to_owned(), bytes)])).unwrap_or_default();
    let target = target::choose(&admin, &database, &crate::law::settings(&policy)?, head)?.unwrap_or_else(|| ORIGIN_HEAD.into());
    if target::is_itself(&admin, &database, &target, head)? {
        return Ok(true);
    }
    let Some(target) = admin.try_resolve(&target)? else { return Ok(true) };
    let target = database.batch().peel(target.oid)?;
    Ok(Ancestry::new(&database, target).bases(head)? != [head])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The repository that is nearest lies beside folders that the search does not reach any more.
    #[test]
    fn a_search_that_ends_early_says_so_and_keeps_what_it_found() {
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-search-ends-{}", std::process::id()));
        for folder in ["a/.goodfence", "a/.git/objects", "a/.git/refs", "b/1", "b/2", "b/3", "c"] {
            std::fs::create_dir_all(top.join(folder)).unwrap();
        }
        std::fs::write(top.join("a/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(top.join("a").join(FILES[0]), "schema = 2\n").unwrap();
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        // While `b` is read, `c` waits too: with the three folders in `b` that makes four.
        let answers = [(now, 4), (later, 3), (later, 4)].map(|(until, room)| search(&top, None, until, room));
        std::fs::remove_dir_all(&top).unwrap();
        let found = vec![top.join("a")];
        assert_eq!(answers, [
            Err((Vec::new(), "no time was left".to_owned())), Err((found.clone(), "there are too many".to_owned())), Ok(found),
        ]);
    }

    #[cfg(unix)]
    #[test]
    fn a_search_that_ends_early_still_names_the_closed_folder() {
        use std::os::unix::fs::PermissionsExt;
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-search-closed-{}", std::process::id()));
        for folder in ["a", "b/1", "b/2", "b/3"] { std::fs::create_dir_all(top.join(folder)).unwrap(); }
        let closed = |mode| std::fs::set_permissions(top.join("a"), std::fs::Permissions::from_mode(mode)).unwrap();
        closed(0);
        let answer = search(&top, None, Instant::now() + Duration::from_secs(60), 2);
        closed(0o700);
        std::fs::remove_dir_all(&top).unwrap();
        assert_eq!(answer, Err((Vec::new(), format!("there are too many, and {} cannot be opened", top.join("a").display()))));
    }

    #[test]
    fn every_start_folder_gets_its_part_of_the_time_and_what_others_left() {
        let now = Instant::now();
        let after = |ms| now + Duration::from_millis(ms);
        assert_eq!([30_000, 19_000, 9_000, 0].map(|left| search_end(now, after(left))), [5_000, 5_000, 3_000, 0].map(after));
        // A large folder before two small ones: it ends after its third, and the small ones hardly need theirs.
        assert_eq!(own_part(now, after(3_000), 3), after(1_000));
        assert_eq!(own_part(after(1_000), after(3_000), 2), after(2_000));
        assert_eq!(own_part(after(1_010), after(3_000), 1), after(3_000));
        assert_eq!(own_part(after(3_001), after(3_000), 1), after(3_001));
    }
}
