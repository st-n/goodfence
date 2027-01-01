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
use crate::types::FenceResult;
use gix_attributes::glob::pattern::Case;
use serde_json::Value;
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

/// Time is what ends a search: a folder with a hundred projects holds more than any count that looked generous once. Of
/// the time that is left, this part is for looking, so that what was found can still be checked.
const SEARCH_PART: u32 = 3;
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
    // The app may still name a folder that is gone, such as a removed worktree.
    for folder in folders.iter().skip(1).filter(|folder| !given && folder.is_dir()).map(|folder| real(folder)) {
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
    let looking = search_until(Instant::now(), deadline);
    for folder in &all {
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
                Ok(_) => search(folder, began, looking, MAX_WAITING).unwrap_or_else(|(found, why)| {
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
fn search_until(now: Instant, deadline: Instant) -> Instant {
    now + deadline.saturating_duration_since(now) / SEARCH_PART
}

type Found = Vec<PathBuf>;

/// The goodfence repositories below a folder. Nearest first, so that a large folder of data hides none beside it. Left out
/// are links, hidden folders, folders of other users, and the names that a policy leaves out unless it says otherwise.
/// The error holds what was found before the search ended early. No more than `room` folders wait to be opened.
fn search(top: &Path, began: Option<SystemTime>, deadline: Instant, room: usize) -> Result<Found, (Found, &'static str)> {
    let skipped = Config::default();
    let (mut found, mut level) = (Vec::new(), vec![top.to_path_buf()]);
    let (mut is_start, mut closed) = (true, false);
    while !level.is_empty() {
        for dir in std::mem::take(&mut level) {
            if Instant::now() >= deadline {
                return Err((found, "no time was left"));
            }
            let is_own = || dir.symlink_metadata().ok().filter(is_own);
            let Ok(list) = std::fs::read_dir(&dir) else {
                // Nobody could work in it without opening it, and that changes the folder.
                closed |= is_own().is_some_and(|meta| began.is_none_or(|began| is_newer(&meta, began)));
                continue;
            };
            let (mut below, mut marked) = (Vec::new(), false);
            for entry in list {
                // One folder alone can hold millions of files.
                if Instant::now() >= deadline {
                    return Err((found, "no time was left"));
                }
                let Ok(entry) = entry else { closed = true; break };
                let name = entry.file_name();
                marked |= name == ".git";
                if entry.file_type().is_ok_and(|kind| kind.is_dir())
                    && name.to_str().is_none_or(|name| !name.starts_with('.') && !skipped.excludes_dir(name))
                {
                    if level.len() + below.len() >= room {
                        return Err((found, "there are too many"));
                    }
                    below.push(entry.path());
                }
            }
            // A policy in no repository at all is what is left when somebody deletes `.git`. In another one it is an example.
            let left_over = || holds_policy(&dir) && !dir.ancestors().any(|above| above.join(".git").symlink_metadata().is_ok());
            let used = || if marked { belonging::is_top(&dir) && !matches!(inspect_used(&dir, |_| {}), Ok(None)) } else { left_over() };
            if !std::mem::take(&mut is_start) && is_own().is_some() && used() {
                found.push(dir);
            } else {
                // Each file system lists in an order of its own, and the first findings are the answer.
                below.sort();
                level.append(&mut below);
            }
        }
    }
    if closed { Err((found, "one of them cannot be opened")) } else { Ok(found) }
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

/// Whether this conversation can have changed the repository. Without a start, all open work counts. No answer in time
/// counts as a change: the check then has no time either, and says so.
fn changed(top: &Path, began: Option<SystemTime>, deadline: Instant) -> bool {
    let Some(began) = began else { return open_work(top).unwrap_or(true) };
    let newer = |path: PathBuf| path.symlink_metadata().is_ok_and(|meta| is_newer(&meta, began));
    // Git may be broken here. Then nothing counts as tracked or ignored.
    let admin = Admin::open_unvetted(top).ok();
    // A commit, a checkout or a reset. A fetch, `git status` and another worktree of the repository do not write here.
    let folders = belonging::git_folders(top);
    if folders.first().is_some_and(|git| ["HEAD", "logs/HEAD", "reftable/tables.list"].iter().any(|file| newer(git.join(file)))) {
        return true;
    }
    // A new branch writes the settings too. They only matter if the check now refuses them.
    if admin.as_ref().is_none_or(|a| a.vet().is_err()) && folders.iter().any(|git| newer(git.join("config"))) {
        return true;
    }
    let tracked = admin.as_ref().and_then(|a| Index::load(&a.git, a.cfg.hash, true).ok()).map(|index| index.files).unwrap_or_default();
    let mut ignores = gix_ignore::Search::default();
    if let Some(admin) = &admin {
        for rules in [&git::user::ignored(admin), &admin.excludes] {
            let _ = add_ignores(&mut ignores, rules, "exclude", None);
        }
    }
    let case = if admin.is_some_and(|a| a.cfg.case_fold) { Case::Fold } else { Case::Sensitive };
    let mut pending = vec![(top.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        // A folder changes with every name in it, so this finds what was deleted too.
        if Instant::now() >= deadline || newer(dir.clone()) {
            return true;
        }
        if let Ok(bytes) = std::fs::read(dir.join(".gitignore")) {
            let _ = add_ignores(&mut ignores, &bytes, &format!("{prefix}.gitignore"), Some(Path::new("")));
        }
        // This user could not work in a folder that they cannot open.
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
            let path = format!("{prefix}{}{}", git::shown(name.as_encoded_bytes()), if is_dir { "/" } else { "" });
            let ignored = || matches_ignore(&ignores, path.trim_end_matches('/'), is_dir, case);
            if name == ".git" || (!tracked.range(path.clone()..).next().is_some_and(|(next, _)| next.starts_with(&path)) && ignored()) {
                continue;
            }
            if is_dir {
                pending.push((entry.path(), path));
            } else if newer(entry.path()) {
                return true;
            }
        }
    }
    false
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
    use std::time::Duration;

    #[test]
    fn a_search_that_ends_early_says_so_and_leaves_time_for_the_check() {
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-search-time-{}", std::process::id()));
        for folder in ["a/b", "a/c", "d"] {
            std::fs::create_dir_all(top.join(folder)).unwrap();
        }
        let now = Instant::now();
        let later = now + Duration::from_secs(60);
        let answers = [(now, 2), (later, 1), (later, 2)].map(|(until, room)| search(&top, None, until, room));
        std::fs::remove_dir_all(&top).unwrap();
        assert_eq!(answers, [Err((Vec::new(), "no time was left")), Err((Vec::new(), "there are too many")), Ok(Vec::new())]);
        assert_eq!(search_until(now, now + Duration::from_secs(18)), now + Duration::from_secs(6));
        assert_eq!(search_until(now, now), now);
    }
}
