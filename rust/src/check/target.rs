#![forbid(unsafe_code)]
//! Which commit a check without `--target`, a Stop and a push compare with. The change must not choose it, so its own
//! policy has the last word, not the first.
use crate::authority::{Config, FILES, NEWER, bootstrap};
use crate::git::{self, admin::{self, Admin, Ancestry}, belonging::MARKER_REL, pack::Database, Leaf, status::keep_tree};
use crate::prepush::{remote::{self, RemoteKey, effective_remote_urls}, search::{self, PolicySearch}};
use crate::resolvers::Sources;
use crate::types::{ErrorKind, FenceError, FenceResult};
use gix_hash::ObjectId as Id;
use gix_object::Kind;
use serde_json::Value;
use std::collections::BTreeSet;

pub(super) const TARGET_MISSING: &str = "goodfence-target-missing";

pub(super) fn target_error(message: &str) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, TARGET_MISSING, message)
}

/// HEAD, or a place relative to it. Some file systems find HEAD by `head` too.
pub(crate) fn is_place_of_head(spec: &str) -> bool {
    admin::is_relative_to_head(spec) || ["HEAD", "refs/HEAD"].iter().any(|name| spec.eq_ignore_ascii_case(name))
}

/// Whether the target in a policy can only be the change itself. A place relative to HEAD is never the branch that others
/// merge into. A branch at HEAD, such as `main` for work on `main`, only counts where the remote has nothing else, or if it
/// is one of the remote: whoever just pushed is there too.
pub(crate) fn is_itself(admin: &Admin, db: &Database, spec: &str, head: Id) -> FenceResult<bool> {
    if is_place_of_head(spec) {
        return Ok(true);
    }
    let Some((name, tip)) = tip_of(admin, db, spec.into())? else { return Ok(false) };
    let is_behind = |remote: Option<(String, Id)>| remote.is_some_and(|(_, remote)| remote != head);
    Ok(tip == head && !is_agreed(admin, db, &name, head) && !is_elsewhere(admin, &name) && is_behind(tip_of(admin, db, admin::ORIGIN_HEAD.into())?))
}

/// Whether the note of this clone and the rules at `head` name the same branch of the remote, `name`. One of them alone may
/// be a part of the change. Rules for `main` mean the one of `origin`. All three can be made here, so with version 2 on
/// either side only a branch of another repository counts. Version 1 alone keeps its answer.
fn is_agreed(admin: &Admin, db: &Database, name: &str, head: Id) -> bool {
    let is_it = |spec: Option<String>| spec.and_then(|spec| tip_of(admin, db, spec).ok().flatten()).is_some_and(|(found, _)| found == name);
    let rules = team_policy(db, head).ok().flatten().and_then(|config| config.target);
    let there = rules.as_deref().map(|name| format!("origin/{}", name.strip_prefix("refs/heads/").unwrap_or(name)));
    let default = tip_of(admin, db, admin::ORIGIN_HEAD.into()).ok().flatten().map(|(_, tip)| tip);
    let is_old = || [Some(head), default].into_iter().flatten().all(|commit| schema(db, commit).is_ok_and(|number| number < 2));
    (is_elsewhere(admin, name) || name.starts_with("refs/remotes/") && is_old()) && is_it(attached(admin)) && (is_it(rules) || is_it(there))
}

pub(crate) fn self_referential(spec: &str) -> FenceError {
    target_error(&format!("self-referential team target `{spec}`: name the branch that you merge into, for example `origin/main`"))
}

/// The target that the rules had before the change at `head` dropped them or gave them another one. The policy where the
/// work left its target tells that. If there is none, but rules with another target stood in the history of this work, the
/// last ones judge: the branch that they meant, or their own commit if that has no rules. The same holds for a branch of a
/// remote at `head`, which was just pushed, if the default branch is another one.
pub(crate) fn old_target(admin: &Admin, db: &Database, head: Id) -> FenceResult<Option<(String, Id)>> {
    let team = |commit: Id| team_policy(db, commit).ok().flatten();
    // Beside a remote, `main` in this clone may be old. Its full name, so that a tag does not hide the branch.
    let main = || {
        let local = ["refs/heads/main", "refs/heads/master"].into_iter().map(|name| tip_of(admin, db, name.into()));
        std::iter::once(Ok(remote_branch(admin, db).ok().flatten())).chain(local).find_map(Result::transpose).transpose()
    };
    // A project without rules can have a history that was cut off, and that is no fault.
    let left = |tip: Id| Ancestry::new(db, tip).bases(head).ok().and_then(|bases| bases.first().copied());
    let branch = |target: Option<String>| target.filter(|spec| !is_place_of_head(spec));
    let own = team(head).map(|config| config.target);
    let named = own.clone().and_then(branch);
    let target = named.clone().map_or_else(main, |spec| tip_of(admin, db, spec))?;
    if named.is_some() && target.is_none() {
        return Ok(None);
    }
    let is_pushed = target.as_ref().is_some_and(|(name, tip)| *tip == head && is_elsewhere(admin, name))
        && tip_of(admin, db, admin::ORIGIN_HEAD.into())?.is_some_and(|(_, tip)| tip != head);
    let target = target.map(|(_, tip)| tip);
    let start = target.and_then(left);
    let mut before = start.filter(|_| !is_pushed).and_then(team);
    let mut last = None;
    if before.is_none() {
        let is_other = |commit| team(commit).is_some_and(|before| own.as_ref() != Some(&before.target));
        // No work of one branch is longer.
        let mut steps = 0..1024;
        let is_last = |search: &mut PolicySearch, commit| {
            Ok(Some(commit) == start && commit != head || steps.next().is_none() || search.folder(commit)?.any && is_other(commit))
        };
        last = PolicySearch::new(db).back_to(head, is_last)?;
        before = last.and_then(team);
    }
    let Some(before) = before.filter(|before| own.as_ref() != Some(&before.target)) else { return Ok(None) };
    let old = branch(before.target).map(|spec| tip_of(admin, db, spec)).transpose()?.flatten();
    let old = match old.filter(|(_, tip)| *tip != head) { None => main()?, found => found };
    // Whoever takes back rules that the main branch never had has none to lose.
    let last = last.filter(|_| own.is_some() || old.is_none());
    // Another name for the same commit changes nothing, and where the owner ended the rules nobody misses them.
    let judges = old.filter(|&(_, tip)| tip != head && (named.is_none() || Some(tip) != target) && left(tip).and_then(team).is_some());
    Ok(judges.or(last.map(|commit| (commit.to_string(), commit))))
}

/// What the law of schema 2 compares with. A check, a Stop and a push all ask `measure`, so they cannot disagree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Measure {
    /// Neither the work nor the remote has a policy of schema 2: the rules of schema 1 choose.
    Schema1,
    /// The branch that a remote merges into, as last fetched. No policy, note or branch of this clone can name another.
    Remote { name: String, commit: Id },
    /// No branch of a remote is here. `remote` is the one that was never fetched; without any, the clone may remember
    /// a commit.
    Absent { remote: Option<String> },
}

/// `head` is the commit with the work: HEAD, or the commit that is pushed.
pub(crate) fn measure(admin: &Admin, db: &Database, head: Id) -> FenceResult<Measure> {
    let remote = remote_branch(admin, db);
    let accepted = match &remote {
        Ok(Some((_, commit))) => schema(db, *commit),
        Ok(None) => Ok(1),
        Err(err) => Err(err.clone()),
    };
    // A remote that cannot be read is no matter of schema 1, which may never have asked it. But an object that Git just
    // moves is no answer yet.
    let accepted = match accepted {
        Err(err) if err.kind == ErrorKind::ConcurrentChurn => return Err(err),
        Ok(found) => found,
        // Then any branch there may be the one that counts.
        Err(_) => highest(db, &main_remote(admin, db)?.map_or(Ok(vec![]), |remote| fetched(admin, db, remote))?)?,
    };
    if schema(db, head)?.max(accepted) < 2 {
        return Ok(Measure::Schema1);
    }
    if let Some((name, commit)) = remote? {
        return Ok(Measure::Remote { name, commit });
    }
    refuse_several(admin, db)?;
    Ok(Measure::Absent { remote: main_remote(admin, db)?.map(str::to_owned) })
}

/// Refuses remotes among which nobody can tell the one that this clone merges into. Whoever sets up a policy that `measure`
/// will judge by asks this first.
pub(crate) fn refuse_several(admin: &Admin, db: &Database) -> FenceResult<()> {
    if others(admin).is_empty() || main_remote(admin, db)?.is_some() || remote_branch(admin, db)?.is_some() {
        return Ok(());
    }
    Err(target_error("several remotes and none is called `origin` or `upstream`: rename the one that you merge into, \
        for example `git remote rename NAME upstream`"))
}

/// In a fork, `origin` is the copy and is often old. The project itself is called `upstream` there.
const PREFERRED: [&str; 2] = ["upstream", "origin"];

/// Whether the address of a remote leads back to this clone. Its branches are then what somebody here made of them.
fn is_this_clone(admin: &Admin, remote: &str) -> bool {
    // Windows has several spellings of one folder: `C:\a`, `\\?\C:\a`, and others in short or small letters.
    let whole = |dir: &std::path::Path| dir.canonicalize().unwrap_or_else(|_| dir.to_owned());
    let common = whole(admin.common.path());
    addresses(admin, remote).iter().any(|url| {
        // Git skips the host of such an address, whatever it is. Only on Windows it is the computer that has the folder.
        let path = url.strip_prefix("file://").filter(|_| !cfg!(windows)).and_then(|rest| Some(format!("file://{}", &rest[rest.find('/')?..])));
        let RemoteKey::Local { real, .. } = remote::parse(path.as_ref().unwrap_or(url), admin.root.path()) else { return false };
        real.starts_with(&common) || Admin::objects(&real).is_ok_and(|other| whole(other.common.path()) == common)
    })
}

/// Whether a ref is one of this clone, also if it looks like a branch of a remote.
pub(crate) fn is_here(admin: &Admin, name: &str) -> bool {
    !name.starts_with("refs/remotes/") || admin.cfg.remotes.iter().any(|remote| is_from(remote, name) && is_this_clone(admin, remote))
}

/// Whether a ref is a branch of another repository.
fn is_elsewhere(admin: &Admin, name: &str) -> bool {
    others(admin).iter().any(|remote| is_from(remote, name))
}

fn is_from(remote: &str, name: &str) -> bool {
    name.strip_prefix("refs/remotes/").and_then(|name| name.strip_prefix(remote)).is_some_and(|rest| rest.starts_with('/'))
}

/// Where Git fetches a remote from and pushes it to. A push writes the branches of the remote here, as a fetch does.
fn addresses(admin: &Admin, remote: &str) -> Vec<String> {
    effective_remote_urls(&admin.cfg, remote).into_iter().filter(|url| !url.is_empty()).collect()
}

/// The remotes that are another repository. Without an address nobody ever fetched from there.
fn others(admin: &Admin) -> Vec<&str> {
    let names = admin.cfg.remotes.iter().map(String::as_str);
    names.filter(|name| !addresses(admin, name).is_empty() && !is_this_clone(admin, name)).collect()
}

/// The target in a policy, without the folder of the ref. A commit or a place relative to HEAD is no branch.
fn named(policy: &Sources) -> Option<String> {
    let spec = crate::law::settings(policy).ok()?.target?;
    let spec = ["refs/remotes/", "refs/heads/"].into_iter().find_map(|folder| spec.strip_prefix(folder)).unwrap_or(&spec);
    (!admin::is_relative_to_head(spec) && Id::from_hex(spec.as_bytes()).is_err()).then(|| spec.to_owned())
}

/// The remote that this clone merges into. None if there is none, or if the names do not tell. Only the fetched policy may
/// name another one, never that of the change.
fn main_remote<'a>(admin: &'a Admin, db: &Database) -> FenceResult<Option<&'a str>> {
    let remotes = others(admin);
    let only = remotes.first().filter(|_| remotes.len() == 1).copied();
    let Some(main) = PREFERRED.into_iter().find(|name| remotes.contains(name)).or(only) else { return Ok(None) };
    let policy = |remote: &str| match branch_of(admin, db, remote) {
        Ok(Some((_, commit))) => search::policy_of(admin, db, commit).map(Some),
        Err(err) if err.kind == ErrorKind::ConcurrentChurn => Err(err),
        _ => Ok(None),
    };
    let first = if remotes.contains(&"origin") { "origin" } else { main };
    let Some(own) = policy(first)? else { return Ok(Some(main)) };
    let target = named(&own).unwrap_or_default();
    let is_named = |name: &&&str| **name != "origin" && target.strip_prefix(**name).is_some_and(|rest| rest.starts_with('/'));
    // Beside the project, only the default branch of the copy may name another remote. Anybody can push the others.
    let may_name = first == main || default_of(admin, db, first)?.is_some();
    if may_name && let Some(remote) = remotes.iter().find(is_named) && policy(remote)?.is_some() {
        return Ok(Some(remote));
    }
    // A fork that went its own way has a policy, and the project that it came from has none.
    let left = !own.is_empty() && policy(main)?.is_some_and(|project| project.is_empty());
    Ok(Some(if left { first } else { main }))
}

/// The line for each check where the branch that is compared is not the one that the policy names. That `origin` has
/// another name for whoever wrote the policy changes nothing, so only `doctor` says it. `tip` is what a push or a
/// Stop has compared: with a note in the clone that is not always what a check takes.
pub(crate) fn told(admin: &Admin, db: &Database, head: Id, tip: Option<Id>) -> FenceResult<Option<String>> {
    let line = differs(admin, db, head)?.filter(|(_, is_name)| !is_name).map(|(line, _)| line);
    Ok(line.or_else(|| way_out(admin, db, head, tip)))
}

/// What to do where the work follows the rules of another branch of the remote, such as `release`, and is compared with the
/// default one all the same. It chooses nothing: an agent can push a branch with looser rules too.
fn way_out(admin: &Admin, db: &Database, head: Id, tip: Option<Id>) -> Option<String> {
    let rules = |commit: Id| team_policy(db, commit).ok().flatten();
    let branch = |rules: &Config| {
        let spec = rules.target.as_deref()?;
        let spec = ["refs/remotes/", "refs/heads/"].into_iter().find_map(|folder| spec.strip_prefix(folder)).unwrap_or(spec);
        Some(admin.cfg.remotes.iter().find_map(|remote| spec.strip_prefix(remote.as_str())?.strip_prefix('/')).unwrap_or(spec).to_owned())
    };
    let own = rules(head)?;
    let names = [choose(admin, db, &own, head).ok().flatten(), Some(admin::ORIGIN_HEAD.into())].into_iter().flatten();
    let (compared, _) = names.filter_map(|name| tip_of(admin, db, name).ok()?).find(|(_, found)| tip.is_none_or(|tip| tip == *found))?;
    let (remote, main) = compared.strip_prefix("refs/remotes/")?.split_once('/')?;
    let named = branch(&own).filter(|name| name != main)?;
    // `HEAD` is only another name for the branch that was compared.
    let wanted = format!("refs/remotes/{remote}/{named}");
    let (_, there) = tip_of(admin, db, wanted.clone()).ok()?.filter(|(name, _)| *name == wanted)?;
    // Somebody copies these commands into a shell.
    let is_plain = |name: &str| name.chars().all(|c| c.is_alphanumeric() || "/._-+@=#".contains(c));
    let is_schema1 = measure(admin, db, head).ok()? == Measure::Schema1;
    if branch(&rules(there)?)? != named || ![remote, main, &named].into_iter().all(is_plain) || is_schema1 && remote != "origin" {
        return None;
    }
    let note = if is_schema1 && attached(admin).is_some() { format!(", and delete .git/{MARKER_REL}") } else { String::new() };
    Some(format!("Compared with `{remote}/{main}`. If this work is for `{named}` under its own rules: `goodfence check --target {remote}/{named}`; \
        for the hooks `git remote set-head {remote} {named}` in this clone{note}."))
}

/// What is compared instead of the branch in the policy, and whether that may be the same branch under another name of its
/// remote. A policy that names no remote means `origin`.
pub(crate) fn differs(admin: &Admin, db: &Database, head: Id) -> FenceResult<Option<(String, bool)>> {
    let Measure::Remote { name, .. } = measure(admin, db, head)? else { return Ok(None) };
    let compared = name.strip_prefix("refs/remotes/").unwrap_or(&name);
    let Some((remote, branch)) = compared.split_once('/') else { return Ok(None) };
    let known = |name: &str| admin.cfg.remotes.contains(name);
    let origin = branch_of(admin, db, "origin").ok().flatten().map_or(head, |(_, commit)| commit);
    let mut policy = search::policy_of(admin, db, origin)?;
    let is_first = policy.is_empty();
    if is_first {
        policy = search::policy_of(admin, db, head)?;
    }
    let named = named(&policy);
    let says = if named.is_some() { " as the policy says" } else { "" };
    let mut wanted = named.unwrap_or_else(|| branch.into());
    let of_remote = format!("{}/{wanted}", if known("origin") { "origin" } else { remote });
    if !wanted.contains('/') || admin.try_resolve(&format!("refs/remotes/{of_remote}"))?.is_some() {
        wanted = of_remote;
    }
    let first = wanted.split('/').next().unwrap_or_default();
    if let Some(own) = [first, "upstream"].into_iter().find(|name| is_this_clone(admin, name)) {
        return Ok(Some((format!("`{own}` is this clone itself, so it does not count. Compared with `{compared}`."), false)));
    }
    let why = match (remote, first) {
        ("upstream", "origin") => ": in a fork, `origin` is your copy".into(),
        _ if is_first => format!(": it counts as the default branch there and has no rules yet. If others merge into another one: git remote set-head {remote} BRANCH"),
        _ => String::new(),
    };
    let is_same = wanted == compared || wanted == format!("{remote}/HEAD");
    // Any other remote than `origin` is one that somebody added or renamed here.
    let is_name = remote == "origin" && !known(first) && wanted.split_once('/').is_some_and(|(_, rest)| rest == branch);
    Ok((!is_same).then(|| (format!("Compared with `{compared}`, not `{wanted}`{says}{why}."), is_name)))
}

/// The branch of a remote that others merge into, as last fetched.
pub(crate) fn remote_branch(admin: &Admin, db: &Database) -> FenceResult<Option<(String, Id)>> {
    // Branches of a remote that nobody configured are what a fetch left here.
    let counts = !admin.cfg.remotes.contains("origin") || others(admin).contains(&"origin");
    let origin = || if counts { tip_of(admin, db, admin::ORIGIN_HEAD.into()) } else { Ok(None) };
    let Some(remote) = main_remote(admin, db)? else { return origin() };
    // A remote that was never fetched says nothing yet, and the copy is no newer than the project.
    branch_of(admin, db, remote)?.map_or_else(origin, |found| Ok(Some(found)))
}

fn tip_of(admin: &Admin, db: &Database, name: String) -> FenceResult<Option<(String, Id)>> {
    let Some(found) = admin.try_resolve(&name)? else { return Ok(None) };
    Ok(Some((found.canonical.unwrap_or(name), db.peel(found.oid)?)))
}

/// The default branch of a remote, as far as Git or its name tells.
fn default_of(admin: &Admin, db: &Database, remote: &str) -> FenceResult<Option<(String, Id)>> {
    let tip = |name| tip_of(admin, db, name);
    let origin = tip(admin::ORIGIN_HEAD.into())?;
    if remote == "origin" && origin.is_some() {
        return Ok(origin);
    }
    // `git remote add` sets no default branch. A fork has the default branch of its project.
    let same = origin.as_ref().and_then(|(name, _)| name.strip_prefix("refs/remotes/origin/"));
    let mut names = ["HEAD"].into_iter().chain(same).chain(["main", "master"]);
    names.find_map(|branch| tip(format!("refs/remotes/{remote}/{branch}")).transpose()).transpose()
}

fn branch_of(admin: &Admin, db: &Database, remote: &str) -> FenceResult<Option<(String, Id)>> {
    let tip = |name| tip_of(admin, db, name);
    // A default branch without rules counts too. If others had a say then, whoever pushes the first rules would choose.
    let default = default_of(admin, db, remote)?;
    if default.is_some() {
        return Ok(default);
    }
    // A project without `main` says in its rules which branch it merges into. All of its branches have to agree, or whoever
    // pushes one would choose. Before the first rules there is nothing to lose.
    let fetched = fetched(admin, db, remote)?;
    let target = |tip: Id| {
        let policy = search::policy_at(db, tip).ok().filter(|policy| !policy.is_empty())?;
        // Whoever has no fork calls the project `origin`, and its rules do so too. Others call it by its name.
        let mut remotes = [remote, "origin"].into_iter().chain(admin.cfg.remotes.iter().map(String::as_str));
        Some(named(&policy).map(|name| remotes.find_map(|remote| name.strip_prefix(remote)?.strip_prefix('/')).unwrap_or(&name).to_owned()))
    };
    let mut targets: BTreeSet<_> = fetched.iter().filter_map(|&tip| target(tip)).collect();
    if targets.is_empty() {
        targets.extend(tip("HEAD".into())?.and_then(|(_, head)| target(head)));
    }
    if let (Some(Some(branch)), 1) = (targets.first(), targets.len())
        && let Some(found) = tip(format!("refs/remotes/{remote}/{branch}"))?
    {
        return Ok(Some(found));
    }
    if !fetched.is_empty() {
        return Err(target_error(&format!("the default branch of `{remote}` is not known here. Without a network write its name in the place of BRANCH in \
            `git remote set-head {remote} BRANCH`. Else the server says it: git remote set-head {remote} --auto")));
    }
    Ok(None)
}

/// The branches of a remote.
fn fetched(admin: &Admin, db: &Database, remote: &str) -> FenceResult<Vec<Id>> {
    let prefix = format!("refs/remotes/{remote}/");
    let packed = git::Packed::load(&admin.common, "")?;
    let mut tips = vec![];
    for name in git::belonging::branches(admin, &packed)?.iter().filter(|name| name.starts_with(&prefix)) {
        match admin.branch(name, &packed).and_then(|found| found.map(|found| db.peel(found.oid)).transpose()) {
            Ok(tip) => tips.extend(tip),
            Err(err) if err.kind == ErrorKind::ConcurrentChurn => return Err(err),
            // A branch without a commit has nothing to say.
            Err(_) => (),
        }
    }
    Ok(tips)
}

/// The highest number that a branch of these has. A trial of a later release says nothing about the others, unless there
/// is nothing else.
fn highest(db: &Database, tips: &[Id]) -> FenceResult<i64> {
    let (mut known, mut later) = (None, 1);
    for &tip in tips {
        let found = schema(db, tip)?;
        if needs_later(db, tip)? {
            later = later.max(found);
        } else {
            known = known.max(Some(found));
        }
    }
    Ok(known.unwrap_or(later))
}

fn needs_later(db: &Database, commit: Id) -> FenceResult<bool> {
    let policy = search::policy_at(db, commit)?;
    Ok(crate::law::settings(&policy).is_err_and(|err| err.code == NEWER))
}

/// The number in the policy of a commit. A text that cannot be read counts as schema 1, whose reader says what is wrong.
fn schema(db: &Database, commit: Id) -> FenceResult<i64> {
    let Some(id) = PolicySearch::new(db).folder(commit)?.files[0] else { return Ok(1) };
    let text = db.batch().get(id, Kind::Blob)?;
    let table = str::from_utf8(&text).ok().and_then(|text| toml::from_str::<toml::Table>(text).ok());
    Ok(table.and_then(|table| table.get("schema")?.as_integer()).unwrap_or(1))
}

/// If `commit` has a policy, and its settings. A tree that the check refuses chooses no target, so all of it is read.
pub(super) fn policy_of(db: &Database, commit: Id) -> FenceResult<(bool, Option<Leaf>)> {
    keep_tree(db, commit, |files| (bootstrap::has_policy(files.keys().map(String::as_str)), files.get(FILES[0]).cloned()))
}

/// The policy that `commit` holds, if it is a team policy that can be read.
fn team_policy(db: &Database, commit: Id) -> FenceResult<Option<Config>> {
    let (has_policy, settings) = policy_of(db, commit)?;
    if !has_policy {
        return Ok(None);
    }
    let mut data = Sources::new();
    if let Some(leaf) = settings {
        let id = Id::from_hex(leaf.oid.as_bytes()).map_err(|_| git::invalid())?;
        data.insert(FILES[0].into(), db.batch().get(id, Kind::Blob)?);
    }
    Ok(crate::law::settings(&data).ok().filter(|config| config.mode == "team"))
}

/// The target in the note that `attach` left in this clone. A damaged note says nothing, as in Python.
pub(crate) fn attached(admin: &Admin) -> Option<String> {
    use crate::custody::open::{Custody, Role, What};
    let custody = Custody::of(Role::Read);
    let note = |dir| custody.optional(dir, MARKER_REL, What::Marker, 65536).ok().flatten();
    let map = crate::supervisor::parse_strict_json(&note(&admin.git).or_else(|| note(&admin.common))?).ok()?;
    map.get("target").and_then(Value::as_str).map(|name| name.trim().to_owned()).filter(|name| !name.is_empty())
}

/// The target that this clone or its remote names. The remote's team policy may name another branch of the remote.
fn anchored(admin: &Admin, db: &Database, head: Id) -> FenceResult<Option<String>> {
    let tip = |spec: &str| -> FenceResult<_> {
        let Some(found) = admin.try_resolve(spec)? else { return Ok(None) };
        Ok(Some((db.batch().peel(found.oid)?, found.canonical)))
    };
    if let Some(spec) = attached(admin)
        && let Ok(Some((commit, name))) = tip(&spec)
        // A branch of this clone at HEAD is the change itself, such as work on `main` that is not pushed yet.
        && (commit != head || name.is_some_and(|name| is_agreed(admin, db, &name, head)))
        && team_policy(db, commit)?.is_some()
    {
        return Ok(Some(spec));
    }
    let Some((commit, name)) = tip(admin::ORIGIN_HEAD)? else { return Ok(None) };
    let Some(policy) = team_policy(db, commit)? else { return Ok(None) };
    if let Some(spec) = policy.target
        && let Ok(Some((commit, Some(name)))) = tip(&spec)
        && name.starts_with("refs/remotes/")
        && commit != head
    {
        return Ok(Some(spec));
    }
    Ok(Some(name.unwrap_or_else(|| admin::ORIGIN_HEAD.into())))
}

/// Refuses what can never name a branch to merge into: HEAD, or a text that Git takes for no name. A branch that is only not
/// here, one that is really called `head`, and a commit that the owner chose as the start are none of these.
fn refuse_no_branch(admin: &Admin, spec: &str) -> FenceResult<()> {
    let is_branch = match admin.try_resolve(spec) {
        Err(err) if err.code == admin::INVALID_NAME => return Err(err),
        Ok(Some(_)) => !admin::is_relative_to_head(spec),
        _ => !is_place_of_head(spec) && Id::from_hex(spec.as_bytes()).is_err(),
    };
    if is_branch { Ok(()) } else { Err(self_referential(spec)) }
}

/// `own` is the policy committed at `head`.
pub(crate) fn choose(admin: &Admin, db: &Database, own: &Config, head: Id) -> FenceResult<Option<String>> {
    if let Measure::Remote { name, .. } = measure(admin, db, head)? {
        return Ok(Some(name));
    }
    let tip = |spec: &str| admin.try_resolve(spec)?.map(|rev| db.batch().peel(rev.oid)).transpose();
    let named = own.target.clone().filter(|_| own.mode == "team");
    let anchor = anchored(admin, db, head)?;
    let is_own = anchor.is_none();
    // Otherwise the branch of the server would be compared in its place, and nobody would hear of the mistake.
    if let Some(named) = named.as_deref().filter(|_| !is_own) {
        refuse_no_branch(admin, named)?;
    }
    let spec = match (anchor, named) {
        // Both mean the same commit, so the person reads the name that they wrote, unless that is the change itself.
        (Some(anchor), Some(named)) if tip(&named).ok().flatten() == tip(&anchor)? && !is_itself(admin, db, &named, head)? => named,
        (Some(anchor), _) => anchor,
        (None, Some(named)) => named,
        (None, None) => return Ok(own.target.clone()),
    };
    if is_itself(admin, db, &spec, head)? {
        return Err(self_referential(&spec));
    }
    // On `main` with the target `main`, only the changes since the last commit are compared; `not_compared` says so.
    let old = if is_own { old_target(admin, db, head)? } else { None };
    Ok(Some(old.map_or(spec, |(name, _)| name)))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::supervisor::{ChildSpec, run_child_with_deadline};
    use std::time::{Duration, Instant};

    pub(in crate::check) struct Clone(pub std::path::PathBuf);

    impl Drop for Clone {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Clone {
        pub fn new(name: &str) -> Self {
            // The program gets its folder in this form too, and not as `\\?\C:\...`.
            let temp = crate::custody::paths::plain(std::env::temp_dir().canonicalize().unwrap());
            let root = temp.join(format!("gf-target-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let clone = Self(root);
            clone.git(&["init", "-q", "-b", "main"]);
            clone
        }
        pub fn git(&self, args: &[&str]) -> String {
            let who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
            let spec = ChildSpec {
                exe: "git".into(),
                args: who.iter().chain(args).map(|arg| (*arg).to_owned()).collect(),
                cwd: self.0.clone(),
                env_overrides: vec![("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()), ("GIT_CONFIG_NOSYSTEM".into(), "1".into())],
                stdout_limit: 1 << 20,
                stderr_limit: 1 << 20,
            };
            let out = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(30)).unwrap();
            assert_eq!(out.exit_code, Some(0), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap()
        }
        /// A commit with this policy, and `refs` that name it.
        fn commit(&self, policy: &str, refs: &[&str]) {
            std::fs::create_dir_all(self.0.join(".goodfence")).unwrap();
            std::fs::write(self.0.join(FILES[0]), policy).unwrap();
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "--allow-empty", "-m", "a commit"]);
            for name in refs {
                self.git(&["update-ref", name, "HEAD"]);
            }
        }
        fn remote(&self, name: &str) {
            self.git(&["config", &format!("remote.{name}.url"), "../elsewhere.git"]);
        }
        /// The name that `measure` gives, after a look that it belongs to the commit.
        fn asked(&self) -> FenceResult<String> {
            let admin = Admin::open(&self.0)?;
            let db = Database::load(&admin.common, admin.cfg.hash)?;
            Ok(match measure(&admin, &db, admin.resolve("HEAD")?.oid)? {
                Measure::Remote { name, commit } => {
                    assert_eq!(commit, admin.resolve(&name)?.oid, "{name}");
                    name
                }
                Measure::Schema1 => "schema 1".into(),
                Measure::Absent { remote } => format!("absent {remote:?}"),
            })
        }
    }

    const ONE: &str = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n";
    const TWO: &str = "schema = 2\n";
    const ORIGIN: &str = "refs/remotes/origin/main";
    const UPSTREAM: &str = "refs/remotes/upstream/main";

    #[test]
    fn the_project_counts_before_the_fork() {
        let clone = Clone::new("fork");
        clone.commit(TWO, &[ORIGIN]);
        clone.commit(TWO, &[UPSTREAM, "refs/remotes/upstream/next", "refs/remotes/origin/next"]);
        clone.commit(TWO, &[]);
        clone.remote("origin");
        assert_eq!(clone.asked().unwrap(), ORIGIN, "nobody configured the other remote");
        clone.remote("upstream");
        assert_eq!(clone.asked().unwrap(), UPSTREAM);
        clone.git(&["symbolic-ref", admin::ORIGIN_HEAD, "refs/remotes/origin/next"]);
        assert_eq!(clone.asked().unwrap(), "refs/remotes/upstream/next", "a fork has the default branch of its project");
        clone.git(&["symbolic-ref", "refs/remotes/upstream/HEAD", UPSTREAM]);
        assert_eq!(clone.asked().unwrap(), UPSTREAM, "the project says so itself");
    }

    /// What a person reads about the choice.
    fn line(clone: &Clone) -> String {
        let admin = Admin::open(&clone.0).unwrap();
        let db = Database::load(&admin.common, admin.cfg.hash).unwrap();
        told(&admin, &db, admin.resolve("HEAD").unwrap().oid, None).unwrap().unwrap_or_default()
    }

    /// Whoever adds such a remote chooses its branches. The work of this clone would be the project then.
    #[test]
    fn a_remote_that_is_this_clone_does_not_count() {
        let clone = Clone::new("itself");
        clone.commit("schema = 2\ntarget = \"origin/main\"\n", &[ORIGIN]);
        clone.commit(TWO, &[UPSTREAM]);
        clone.remote("origin");
        clone.remote("upstream");
        let set = |url: &str| clone.git(&["config", "remote.upstream.url", url]);
        assert_eq!(clone.asked().unwrap(), UPSTREAM);
        assert_eq!(line(&clone), "Compared with `upstream/main`, not `origin/main` as the policy says: in a fork, `origin` is your copy.");
        let name = clone.0.file_name().unwrap().to_str().unwrap().to_owned();
        let other = Clone::new("itself-other");
        clone.git(&["config", "url../.insteadof", "short:"]);
        let mut urls = vec![".".to_owned(), "./.git".into(), format!("../{name}"), "short:".into()];
        #[cfg(unix)]
        {
            let here = clone.0.display().to_string();
            let [work, link] = ["work", "link"].map(|name| other.0.join(name).display().to_string());
            clone.git(&["worktree", "add", "-q", "--detach", &work]);
            std::os::unix::fs::symlink(&clone.0, &link).unwrap();
            // Git asks no computer for a `file://` address, and takes the path behind any name.
            urls.extend(["", "localhost", "127.0.0.1", "[::1]", "nobody.invalid"].map(|host| format!("file://{host}{here}")));
            urls.extend([format!("{here}/.git/"), here, work, link]);
        }
        for url in &urls {
            set(url);
            assert_eq!(clone.asked().unwrap(), ORIGIN, "{url}");
            assert_eq!(line(&clone), "`upstream` is this clone itself, so it does not count. Compared with `origin/main`.", "{url}");
        }
        #[cfg(windows)]
        {
            // The same folder: `clone` removes it, this one must not.
            let small = std::mem::ManuallyDrop::new(Clone(clone.0.to_str().unwrap().to_lowercase().into()));
            assert_eq!(small.asked().unwrap(), ORIGIN, "opened under another spelling");
        }
        // Git writes the branches of a remote at each push too. Many people turn pushes off with a word that is no folder.
        set("../elsewhere.git");
        for (url, expected) in [("no_push", UPSTREAM), ("../another.git", UPSTREAM), (".", ORIGIN)] {
            clone.git(&["config", "remote.upstream.pushurl", url]);
            assert_eq!(clone.asked().unwrap(), expected, "{url}");
        }
        clone.git(&["config", "--unset-all", "remote.upstream.pushurl"]);
        clone.git(&["config", "remote.upstream.prune", "true"]);
        clone.git(&["config", "--unset-all", "remote.upstream.url"]);
        assert_eq!(clone.asked().unwrap(), ORIGIN, "a remote without an address");
        assert_eq!(line(&clone), "", "it is no fork");
        set(&other.0.display().to_string());
        assert_eq!(clone.asked().unwrap(), UPSTREAM, "another repository on this computer counts");
        #[cfg(unix)]
        {
            set(&format!("file://127.0.0.1{}", other.0.display()));
            assert_eq!(clone.asked().unwrap(), UPSTREAM, "another repository behind the name of a host");
        }
        set(".");
        clone.git(&["config", "remote.origin.url", "."]);
        assert_eq!(clone.asked().unwrap(), "absent None");
    }

    #[test]
    fn the_fetched_policy_may_name_the_remote_and_the_change_may_not() {
        let clone = Clone::new("named");
        clone.commit("schema = 2\ntarget = \"company/main\"\n", &[ORIGIN, "refs/remotes/company/main", UPSTREAM]);
        clone.commit("schema = 2\ntarget = \"mine/main\"\n", &["refs/remotes/mine/main"]);
        for name in ["origin", "upstream", "mine"] {
            clone.remote(name);
        }
        assert_eq!(clone.asked().unwrap(), UPSTREAM, "nobody configured the one that is named");
        assert_eq!(line(&clone), "Compared with `upstream/main`, not `company/main` as the policy says.");
        clone.remote("company");
        assert_eq!(clone.asked().unwrap(), "refs/remotes/company/main");
        assert_eq!(line(&clone), "");
        clone.git(&["update-ref", "-d", "refs/remotes/company/main"]);
        assert_eq!(clone.asked().unwrap(), UPSTREAM, "it was never fetched");
    }

    #[test]
    fn a_fork_that_went_its_own_way_is_its_own_project() {
        let clone = Clone::new("hard");
        clone.git(&["commit", "-q", "--allow-empty", "-m", "the project has no policy"]);
        clone.git(&["update-ref", UPSTREAM, "HEAD"]);
        clone.commit("schema = 2\ntarget = \"origin/main\"\n", &[ORIGIN]);
        clone.remote("origin");
        clone.remote("upstream");
        assert_eq!((clone.asked().unwrap().as_str(), line(&clone).as_str()), (ORIGIN, ""));
    }

    /// Every other spelling of the same branch says nothing new.
    #[test]
    fn a_clone_of_the_project_reads_no_line() {
        for target in ["", "target = \"main\"\n", "target = \"origin/main\"\n", "target = \"refs/remotes/origin/main\"\n", "target = \"origin/HEAD\"\n"] {
            let clone = Clone::new("quiet");
            clone.commit(&format!("schema = 2\n{target}"), &[ORIGIN]);
            assert_eq!(line(&clone), "", "without a remote: {target}");
            clone.remote("origin");
            assert_eq!(line(&clone), "", "{target}");
            clone.remote("upstream");
            assert_eq!((clone.asked().unwrap().as_str(), line(&clone).as_str()), (ORIGIN, ""), "never fetched: {target}");
            clone.git(&["update-ref", UPSTREAM, "HEAD"]);
            assert!(line(&clone).starts_with("Compared with `upstream/main`, not `origin/"), "{target}");
            assert_eq!(line(&clone).contains("as the policy says"), !target.is_empty(), "{target}");
        }
    }

    /// `git fetch` of an older Git does not note the default branch.
    #[test]
    fn a_project_without_a_known_default_branch_is_not_replaced_by_its_fork() {
        let clone = Clone::new("trunk");
        clone.commit(TWO, &[ORIGIN]);
        clone.commit(TWO, &["refs/remotes/upstream/trunk"]);
        clone.commit(TWO, &[]);
        clone.remote("origin");
        clone.remote("upstream");
        assert!(clone.asked().unwrap_err().message.contains("git remote set-head upstream --auto"));
        clone.git(&["symbolic-ref", "refs/remotes/upstream/HEAD", "refs/remotes/upstream/trunk"]);
        assert_eq!(clone.asked().unwrap(), "refs/remotes/upstream/trunk");
        // The change cannot take the question away.
        clone.git(&["symbolic-ref", "--delete", "refs/remotes/upstream/HEAD"]);
        clone.commit(ONE, &[]);
        assert!(clone.asked().is_err());
        clone.git(&["config", "--unset", "remote.upstream.url"]);
        assert_eq!(clone.asked().unwrap(), ORIGIN, "a remote that is gone has no say");
        clone.git(&["update-ref", "refs/remotes/origin/trunk", ORIGIN]);
        clone.git(&["update-ref", "-d", ORIGIN]);
        assert!(clone.asked().unwrap_err().message.contains("git remote set-head origin --auto"));
    }

    /// The rules on the remote name the branch, if they all name the same one.
    #[test]
    fn the_rules_of_a_project_without_main_name_its_branch() {
        const DEVELOP: &str = "refs/remotes/origin/develop";
        for own in ["origin/develop", "develop", "refs/remotes/origin/develop"] {
            let rules = format!("schema = 2\ntarget = \"{own}\"\n");
            let clone = Clone::new("no-main");
            clone.commit(&rules, &[DEVELOP]);
            clone.commit(&rules, &["refs/remotes/origin/work"]);
            clone.remote("origin");
            assert_eq!(clone.asked().unwrap(), DEVELOP);
            // The change names another branch, first only here and then on the remote too.
            clone.commit("schema = 2\ntarget = \"origin/work\"\n", &[]);
            assert_eq!(clone.asked().unwrap(), DEVELOP);
            clone.git(&["update-ref", "refs/remotes/origin/work", "HEAD"]);
            assert!(clone.asked().unwrap_err().message.contains("git remote set-head origin --auto"), "{own}");
        }
        // Rules without a target do not agree with a branch that names itself.
        let clone = Clone::new("no-name");
        clone.commit(TWO, &[DEVELOP]);
        clone.commit("schema = 2\ntarget = \"origin/work\"\n", &["refs/remotes/origin/work"]);
        clone.remote("origin");
        assert!(clone.asked().is_err());
    }

    /// Version 1 did without `config.toml`. Such a branch has rules, and they name no target.
    #[test]
    fn stored_numbers_alone_are_rules_too() {
        let with_numbers = |name: &str, branch: &str| {
            let clone = Clone::new(name);
            std::fs::create_dir_all(clone.0.join(".goodfence")).unwrap();
            std::fs::write(clone.0.join(FILES[1]), "schema = 1\ndetector = \"goodfence/2\"\n").unwrap();
            clone.git(&["add", "-A"]);
            clone.git(&["commit", "-q", "-m", "numbers"]);
            clone.git(&["update-ref", branch, "HEAD"]);
            std::fs::remove_file(clone.0.join(FILES[1])).unwrap();
            clone.remote("origin");
            clone
        };
        let clone = with_numbers("numbers", "refs/remotes/origin/trunk");
        clone.git(&["update-ref", "refs/remotes/origin/work", "HEAD"]);
        for refs in [&[][..], &["refs/remotes/origin/work"]] {
            clone.commit("schema = 2\ntarget = \"origin/work\"\n", refs);
            assert!(clone.asked().unwrap_err().message.contains("git remote set-head origin --auto"), "{refs:?}");
        }
        clone.git(&["symbolic-ref", admin::ORIGIN_HEAD, "refs/remotes/origin/trunk"]);
        assert_eq!(clone.asked().unwrap(), "refs/remotes/origin/trunk");
        let fork = with_numbers("numbers-fork", UPSTREAM);
        fork.commit("schema = 2\ntarget = \"origin/main\"\n", &[ORIGIN]);
        fork.remote("upstream");
        assert_eq!(fork.asked().unwrap(), UPSTREAM, "the project has rules, so its fork does not replace it");
    }

    /// Without a known default branch any branch may be the target, but not one that tries a later release.
    #[test]
    fn a_trial_of_a_later_release_does_not_speak_for_the_other_branches() {
        for later in ["schema = 99\n", "schema = 2\nrequires = \"99.0\"\n"] {
            let clone = Clone::new("trial");
            clone.commit(later, &["refs/remotes/origin/exp"]);
            clone.commit(ONE, &[]);
            clone.remote("origin");
            let unknown = |clone: &Clone| clone.asked().unwrap_err().message.contains("git remote set-head origin --auto");
            assert!(unknown(&clone), "{later}: it is the only branch there");
            clone.commit(ONE, &["refs/remotes/origin/trunk"]);
            clone.commit(ONE, &[]);
            assert_eq!(clone.asked().unwrap(), "schema 1", "{later}");
            clone.commit(TWO, &["refs/remotes/origin/next"]);
            clone.commit(ONE, &[]);
            assert!(unknown(&clone), "{later}: this program reads the policy of `next`");
            clone.git(&["symbolic-ref", admin::ORIGIN_HEAD, "refs/remotes/origin/exp"]);
            assert_ne!(clone.asked().ok().as_deref(), Some("schema 1"), "{later}: the default branch counts");
        }
    }

    #[test]
    fn nothing_in_the_change_or_the_clone_names_another_target() {
        let clone = Clone::new("own");
        clone.commit(TWO, &[ORIGIN]);
        clone.commit("schema = 2\ntarget = \"origin/lax\"\n", &["refs/remotes/origin/lax", "refs/heads/lax"]);
        std::fs::write(clone.0.join(".git").join(MARKER_REL), r#"{"mode":"team","target":"origin/lax"}"#).unwrap();
        clone.remote("origin");
        assert_eq!(clone.asked().unwrap(), ORIGIN);
        // Going back to the old schema does not bring its rules back.
        clone.commit("schema = 1\nmode = \"team\"\ntarget = \"origin/lax\"\n", &[]);
        assert_eq!(clone.asked().unwrap(), ORIGIN);
    }

    #[test]
    fn schema_1_keeps_its_own_rules() {
        let clone = Clone::new("old");
        clone.commit(ONE, &[ORIGIN, UPSTREAM]);
        clone.commit(ONE, &[]);
        clone.remote("origin");
        clone.remote("upstream");
        assert_eq!(clone.asked().unwrap(), "schema 1");
        // A remote that schema 1 never asks may be broken.
        clone.git(&["symbolic-ref", "refs/remotes/upstream/HEAD", "refs/heads/main"]);
        assert_eq!(clone.asked().unwrap(), "schema 1");
        clone.commit(TWO, &[]);
        assert!(clone.asked().is_err(), "a branch of this clone does not stand in for the remote");
    }

    #[test]
    fn only_a_clone_without_a_remote_may_remember() {
        let clone = Clone::new("alone");
        clone.commit(TWO, &["refs/heads/other"]);
        assert_eq!(clone.asked().unwrap(), "absent None");
        clone.remote("github");
        assert_eq!(clone.asked().unwrap(), "absent Some(\"github\")");
        clone.git(&["update-ref", "refs/remotes/github/master", "HEAD"]);
        assert_eq!(clone.asked().unwrap(), "refs/remotes/github/master");
        clone.remote("backup");
        assert!(clone.asked().unwrap_err().message.contains("git remote rename"));
    }

    /// A name that Git takes for its own folder. The branch of the remote with it says which branch counts, or HEAD has it.
    #[test]
    fn a_tree_that_the_check_refuses_chooses_no_target() {
        let clone = Clone::new("refused");
        clone.commit(ONE, &["refs/remotes/origin/main"]);
        std::fs::write(clone.0.join("tree"), [&b"100644 .GIT\0"[..], &[1; 20]].concat()).unwrap();
        let tree = clone.git(&["hash-object", "-w", "--literally", "-t", "tree", "tree"]);
        let commit = clone.git(&["commit-tree", "-m", "a name", tree.trim()]);
        clone.git(&["update-ref", "refs/remotes/origin/team", commit.trim()]);
        clone.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/team"]);
        let chosen = |head: &str| {
            let admin = Admin::open(&clone.0).unwrap();
            let db = Database::load(&admin.common, admin.cfg.hash).unwrap();
            choose(&admin, &db, &Config::parse(&Sources::new()).unwrap(), admin.resolve(head).unwrap().oid)
        };
        assert_eq!(chosen("refs/remotes/origin/main").unwrap_err().code, "goodfence-nonportable-component");
        clone.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
        assert_eq!(chosen("refs/remotes/origin/team").unwrap().as_deref(), Some("origin/main"));
        let (admin, commit) = (Admin::open(&clone.0).unwrap(), "refs/remotes/origin/team");
        let db = Database::load(&admin.common, admin.cfg.hash).unwrap();
        assert!(policy_of(&db, admin.resolve(commit).unwrap().oid).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn a_link_in_the_place_of_the_settings_is_no_team_policy() {
        let clone = Clone::new("link");
        let target = || {
            let admin = Admin::open(&clone.0).unwrap();
            let db = Database::load(&admin.common, admin.cfg.hash).unwrap();
            team_policy(&db, admin.resolve("HEAD").unwrap().oid).unwrap().map(|config| config.target)
        };
        clone.commit(ONE, &[]);
        assert_eq!(target(), Some(Some("origin/main".into())));
        let settings = clone.0.join(FILES[0]);
        std::fs::rename(&settings, clone.0.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("../elsewhere", &settings).unwrap();
        clone.git(&["add", "-A"]);
        clone.git(&["commit", "-q", "-m", "a link"]);
        assert_eq!(target(), None);
        std::fs::remove_file(&settings).unwrap();
        std::fs::write(clone.0.join(FILES[1]), "").unwrap();
        clone.git(&["add", "-A"]);
        clone.git(&["commit", "-q", "-m", "no settings"]);
        assert_eq!(target(), Some(None), "a policy without this file has the usual settings");
    }
}
