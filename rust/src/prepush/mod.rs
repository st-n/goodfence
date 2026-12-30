#![forbid(unsafe_code)]
//! Pre-push reads Git objects directly. A refusal says which file, key and reason, never file contents.

pub(crate) mod history;
pub mod plan;
pub mod refs;
pub(crate) mod remote;
pub(crate) mod search;

use crate::{
    authority::local::Own,
    git::{admin::{Admin, Owner}, pack::Database},
    stop::safe_display_text,
    types::{ErrorKind, FenceError, FenceResult},
};
use gix_hash::ObjectId as Id;
use std::{
    collections::BTreeSet,
    io::{IsTerminal, Read},
    path::Path,
    time::{Duration, Instant},
};

pub(crate) use plan::{refuse, remaining};

const ASKED: &[u8] = b"refs/for/HEAD";

/// Git tidies its storage in two steps: it adds the new pack, and a moment later it deletes the old ones. So reading
/// starts again at once, and once more after a pause.
pub(crate) fn once_settled<T>(mut read: impl FnMut() -> FenceResult<T>) -> FenceResult<T> {
    for pause in [0, 500] {
        match read() {
            Err(e) if e.kind == ErrorKind::ConcurrentChurn => std::thread::sleep(Duration::from_millis(pause)),
            result => return result,
        }
    }
    read()
}

pub(crate) struct Push {
    pub admin: Admin,
    pub db: Database,
    pub jobs: Vec<plan::Evaluation>,
    /// A person or an agent asks what a push would say. Nothing is pushed.
    pub only_asks: bool,
}

/// `read` keeps what Git wrote to stdin, so that a second try sees the same.
pub(crate) fn prepare(args: &[String], read: &mut Option<Vec<u8>>, deadline: Instant) -> FenceResult<Option<Push>> {
    remaining(deadline)?;
    let manual = args == ["--head"];
    if !manual && !matches!(args.len(), 0 | 2) {
        return Err(refuse(
            "expected a remote name and URL, --head, or no arguments",
        ));
    }
    let stdin = std::io::stdin();
    let manual = manual || stdin.is_terminal();
    if read.is_none() {
        let mut input = Vec::new();
        if !manual {
            stdin
                .take(refs::MAX_BYTES as u64 + 1)
                .read_to_end(&mut input)
                .map_err(|_| refuse("cannot read ref updates"))?;
        }
        *read = Some(input);
    }
    let input = read.as_deref().unwrap_or_default();
    if !manual && input.is_empty() {
        return Ok(None);
    }
    let mismatch = || refuse("Git environment does not match this repository");
    if std::env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES").is_some_and(|dirs| !dirs.is_empty()) {
        return Err(mismatch());
    }
    let mut admin = Admin::objects_of(Path::new("."), Owner::Own)?;
    let mut updates = if manual {
        let Some(head) = admin.try_resolve("HEAD")? else {
            return Ok(None);
        };
        vec![refs::RefUpdate {
            new: head.oid,
            old: None,
            remote: ASKED.to_vec(),
            change: refs::Change::Create,
        }]
    } else {
        refs::parse(input, admin.cfg.hash).map_err(|error| {
            if error.code == "too-many" {
                refuse("too many pending refs")
            } else {
                refuse("malformed or truncated ref updates")
            }
        })?
    };
    if !admin.matches_environment() {
        return Err(mismatch());
    }
    let db = Database::load(&admin.common, admin.cfg.hash)?;
    let (commits, gap) = plan::objects(&db, &updates)?;
    updates.retain(|u| !u.remote.starts_with(b"refs/notes/"));
    if updates.is_empty() {
        return Ok(None);
    }
    let brings_commits = updates.iter().any(|u| !u.new.is_null());
    let pair = match args {
        [name, url] if !manual => Some((name.as_str(), url.as_str())),
        _ => None,
    };
    let (mut own, mut others, mut has_rules) = (vec![], vec![], false);
    for u in updates {
        match plan::by_own_rules(&admin, &db, &u, &commits, pair, deadline)? {
            Some(jobs) => {
                has_rules = true;
                own.extend(jobs);
            }
            None => others.push(u),
        }
    }
    let judged = if others.is_empty() { None } else { jobs(&admin, &db, others, &commits, gap, pair, deadline)? };
    if brings_commits && (has_rules || judged.is_some()) {
        admin.load_push_attributes()?;
    }
    let mut jobs = judged.unwrap_or_default();
    jobs.extend(own);
    Ok(Some(Push { admin, db, jobs, only_asks: manual }))
}

fn jobs(
    admin: &Admin,
    db: &Database,
    mut updates: Vec<refs::RefUpdate>,
    commits: &plan::Commits,
    gap: Option<FenceError>,
    pair: Option<(&str, &str)>,
    deadline: Instant,
) -> FenceResult<Option<Vec<plan::Evaluation>>> {
    let Some(plan::Attached { target, mistake, only }) = plan::attachment(admin, db, &updates, commits, pair.map(|p| p.0))? else {
        if let Some(gap) = gap {
            return Err(gap);
        }
        refuse_dropped(admin, db, commits, &updates, &plan::accepted(admin, db, &updates, commits, pair, true)?, deadline)?;
        return Ok(None);
    };
    if !only.is_empty() {
        let (own, others): (Vec<_>, Vec<_>) = updates.into_iter().partition(|u| commits.get(&u.new).copied().flatten().is_some_and(|head| only.contains(&head)));
        if !others.is_empty() {
            // Each part is judged as if it were pushed alone. Only a deleted branch leaves a gap, and those are in the second.
            let mut all = jobs(admin, db, own, commits, None, pair, deadline)?.unwrap_or_default();
            all.extend(jobs(admin, db, others, commits, gap, pair, deadline)?.unwrap_or_default());
            return Ok(Some(all));
        }
        // Nothing is left out where somebody asks about a commit, or where a hook without arguments can mean several servers.
        let known = if pair.is_some() || admin.cfg.remotes.len() == 1 && own.iter().all(|u| u.remote != ASKED) { plan::accepted(admin, db, &own, commits, pair, false)? } else { vec![] };
        updates = plan::news(own, commits, &target, db, &known);
    }
    let mut search = search::PolicySearch::new(db);
    for commit in updates.iter().filter_map(|u| commits.get(&u.new).copied().flatten()) {
        if let Some((path, _)) = search.alias(commit)? {
            let path = safe_display_text(&path);
            return Err(refuse(format!("`{path}`: {}", search::alias_way(&path))));
        }
    }
    let tip = admin.try_resolve(&target.tracking())?.map(|rev| db.peel(rev.oid)).transpose()?;
    if !tip.map_or(Ok(false), |tip| search.has_policy(tip))? {
        // The deleted branch may be the only one with a policy.
        if let Some(gap) = gap
            && Own::read(admin)?.is_none()
        {
            return Err(gap);
        }
        refuse_dropped(admin, db, commits, &updates, tip.as_slice(), deadline)?;
    }
    let jobs = plan::plan(&updates, commits, pair, &target, admin, db, deadline)?;
    if let Some(mistake) = mistake.filter(|_| jobs.is_empty()) {
        return Err(mistake);
    }
    Ok(Some(jobs))
}

/// Commits that bring a policy and delete it again leave files without one, but the server gets all of the commits.
fn refuse_dropped(admin: &Admin, db: &Database, commits: &plan::Commits, updates: &[refs::RefUpdate], known: &[Id], deadline: Instant) -> FenceResult<()> {
    let heads: BTreeSet<_> = updates.iter().filter_map(|u| commits.get(&u.new).copied().flatten()).collect();
    let main = crate::check::target::remote_branch(admin, db).ok().flatten().map(|(_, main)| main);
    for head in heads {
        if let Some(lost) = history::dropped(db, head, known, main, deadline)? {
            return Err(refuse(format!("{}. If it was only a trial, join these commits into one", lost.way_back())));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/ng/P/native_prepush.rs"]
mod native_prepush;
