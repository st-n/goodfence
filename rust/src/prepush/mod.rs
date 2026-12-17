#![forbid(unsafe_code)]
//! Pre-push reads Git objects directly. Only fixed diagnostics leave the hook.

pub mod plan;
pub mod refs;
pub(crate) mod remote;

use crate::{
    git::{self, admin::Admin, pack::Database},
    types::FenceResult,
};
use std::{
    io::{IsTerminal, Read},
    path::Path,
    time::Instant,
};

pub(crate) use plan::{refuse, remaining};

pub(crate) struct Push {
    pub admin: Admin,
    pub db: Database,
    pub jobs: Vec<plan::Evaluation>,
}

pub(crate) fn prepare(args: &[String], deadline: Instant) -> FenceResult<Option<Push>> {
    remaining(deadline)?;
    let manual = args == ["--head"];
    if !manual && !matches!(args.len(), 0 | 2) {
        return Err(refuse(
            "expected a remote name and URL, --head, or no arguments",
        ));
    }
    let stdin = std::io::stdin();
    let manual = manual || stdin.is_terminal();
    let mut input = Vec::new();
    if !manual {
        stdin
            .take(refs::MAX_BYTES as u64 + 1)
            .read_to_end(&mut input)
            .map_err(|_| refuse("cannot read ref updates"))?;
        if input.is_empty() {
            return Ok(None);
        }
    }
    let mismatch = || refuse("Git environment does not match this repository");
    if std::env::var_os("GIT_ALTERNATE_OBJECT_DIRECTORIES").is_some() {
        return Err(mismatch());
    }
    let admin = Admin::objects(Path::new("."))?;
    let mut updates = if manual {
        let Some(head) = admin.try_resolve("HEAD")? else {
            return Ok(None);
        };
        vec![refs::RefUpdate {
            new: head.oid,
            old: None,
            remote: b"refs/for/HEAD".to_vec(),
            change: refs::Change::Create,
        }]
    } else {
        refs::parse(&input, admin.cfg.hash).map_err(|error| {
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
    let commits = plan::objects(&db, &updates)?;
    updates.retain(|u| !u.remote.starts_with(b"refs/notes/"));
    if updates.is_empty() {
        return Ok(None);
    }
    let pair = match args {
        [name, url] if !manual => Some((name.as_str(), url.as_str())),
        _ => None,
    };
    let Some(target) = plan::attachment(&admin, &db, &updates, &commits, pair.map(|p| p.0))? else {
        return Ok(None);
    };
    if git::entry(&admin.common, "shallow")?.is_some() {
        return Err(refuse("shallow repository, fetch full history"));
    }
    let jobs = plan::plan(&updates, &commits, pair, &target, &admin, &db, deadline)?;
    Ok(Some(Push { admin, db, jobs }))
}

#[cfg(test)]
#[path = "../../../tests/ng/P/native_prepush.rs"]
mod native_prepush;
