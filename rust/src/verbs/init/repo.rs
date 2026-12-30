#![forbid(unsafe_code)]
//! What `goodfence init` must know about the repository before it may create a policy.

use crate::{
    authority::{FILES, local::{Own, PIN_FILE}},
    check::target::{refuse_several, remote_branch},
    git::{
        self, Packed,
        admin::{Admin, Ancestry, INVALID_NAME, ORIGIN_HEAD},
        pack::{Batch, Database},
    },
    graph::invalid,
    law,
    prepush::history,
    stop::authority::{NO_FOLDER, discover_git_toplevel, read_commit_policy_tree},
    types::{EntryKind, FenceError, FenceResult},
    verbs::attach::made::{EXCLUDE, with_line},
};
use gix_ignore::glob::pattern::Case;
use gix_hash::ObjectId;
use std::{
    collections::BTreeSet,
    io::ErrorKind,
    path::{Path, PathBuf},
};

/// The files that `init` writes for everybody.
const POLICY: [&str; 2] = [FILES[0], super::files::ATTRIBUTES.0];

pub(in crate::verbs) struct Repo {
    pub root: PathBuf,
    pub admin: Admin,
    pub head: ObjectId,
    /// The branch that is checked out, without `refs/heads/`.
    pub branch: Option<String>,
    pub database: Database,
}

pub(in crate::verbs) struct Target {
    /// As it is written to the policy.
    pub name: String,
    pub tip: ObjectId,
    canonical: Option<String>,
}

/// A commit that has a policy.
pub(in crate::verbs) struct Existing {
    pub place: String,
    /// It is on the protected branch.
    pub in_force: bool,
    pub here: bool,
}

impl Target {
    fn is_branch(&self) -> bool {
        self.canonical.as_deref().is_some_and(|c| c.starts_with("refs/heads/") || c.starts_with("refs/remotes/"))
    }
    /// Its name if it is a branch of this clone and not of a server.
    pub fn local_branch(&self) -> Option<&str> {
        self.canonical.as_deref()?.strip_prefix("refs/heads/")
    }
    /// `main` of `refs/remotes/origin/main`, to talk about the branch on the server.
    pub fn remote_branch(&self) -> Option<(&str, &str)> {
        self.canonical.as_deref()?.strip_prefix("refs/remotes/")?.split_once('/')
    }
}

impl Repo {
    pub fn open(root: &Path) -> FenceResult<Self> {
        let abs = crate::custody::acl::resolve_user_dir(root)?;
        let root = discover_git_toplevel(&abs)?
            .ok_or_else(|| invalid("this folder is not in a Git repository; run `git init` and commit your files first"))?;
        let admin = Admin::open(&root).map_err(|e| {
            invalid(format!(
                "goodfence does not work with the Git settings of this repository ({}). \
                 `git config --show-origin --list` shows where each one is set",
                e.message
            ))
        })?;
        if git::entry(&admin.common, "shallow")?.is_some() {
            return Err(invalid("this is a shallow clone; run `git fetch --unshallow` first"));
        }
        let head = admin
            .try_resolve("HEAD")?
            .ok_or_else(|| invalid("the repository has no commit yet; commit your files first"))?;
        let database = Database::load(&admin.common, admin.cfg.hash)?;
        let branch = head.canonical.as_deref().and_then(|c| c.strip_prefix("refs/heads/")).map(str::to_owned);
        Ok(Self { head: database.peel(head.oid)?, root, admin, branch, database })
    }

    /// The branch on the server wins: a branch that is only here can be moved by anybody who can commit here.
    pub fn target(&self, wanted: Option<&str>) -> FenceResult<Target> {
        let find = |name: &str| -> FenceResult<Option<Target>> {
            let Some(rev) = self.admin.try_resolve(name)? else { return Ok(None) };
            let name = match rev.canonical.as_deref().and_then(|c| c.strip_prefix("refs/remotes/")) {
                Some(remote) if name == ORIGIN_HEAD => remote.to_owned(),
                _ => name.to_owned(),
            };
            Ok(Some(Target { name, tip: self.database.peel(rev.oid)?, canonical: rev.canonical }))
        };
        if let Some(name) = wanted {
            let plain = !name.contains(['"', '\\']) && !name.chars().any(char::is_control);
            // A branch, not a commit: a commit never moves, so the policy could never take effect.
            // Two things with this name have a refusal of their own, which says how to write the branch.
            let found = match find(name) {
                Err(e) if e.code == INVALID_NAME => None,
                found => found?,
            };
            return found
                .filter(|t| plain && !matches!(name, "HEAD" | "@") && t.is_branch())
                .ok_or_else(|| invalid(format!("there is no branch `{name}`; name the branch that others merge into, for example `--target origin/main`")));
        }
        if let Some((canonical, tip)) = remote_branch(&self.admin, &self.database)? {
            let name = canonical.strip_prefix("refs/remotes/").unwrap_or(&canonical).to_owned();
            return Ok(Target { name, tip, canonical: Some(canonical) });
        }
        refuse_several(&self.admin, &self.database)?;
        for name in ["main", "master"] {
            if let Some(target) = find(name)? {
                return Ok(target);
            }
        }
        Err(invalid("cannot tell which branch to protect; name the one that others merge into, for example `--target origin/main`"))
    }

    /// Whether everything on the target is part of the commit that is checked out.
    pub fn contains(&self, target: &Target) -> FenceResult<bool> {
        Ok(Ancestry::new(&self.database, target.tip).bases(self.head)? == [target.tip])
    }

    /// A policy that the commits here had and lost, and how to have it again. What the server has was accepted there;
    /// a branch of this clone accepts nothing, so all its commits count.
    pub fn lost_policy(&self, target: &Target) -> FenceResult<Option<String>> {
        let since = target.remote_branch().map(|_| target.tip);
        Ok(history::ended(&self.database, self.head, since, None)?.first().map(|lost| lost.way_back()))
    }

    /// A commit that has a policy: the one that is checked out, the target, or the tip of any branch of this clone.
    /// So neither an old branch nor another target gives a second policy beside the one in force.
    pub fn existing_policy(&self, target: &Target) -> FenceResult<Option<Existing>> {
        let mut tips = vec![(format!("`{}`", target.name), target.tip), ("the commit that is checked out".to_owned(), self.head)];
        let packed = Packed::load(&self.admin.common, "")?;
        for name in crate::prepush::plan::branches(&self.admin, &packed)? {
            if let Some(rev) = self.admin.branch(&name, &packed)? {
                tips.push((format!("`{}`", name.trim_start_matches("refs/heads/").trim_start_matches("refs/remotes/")), rev.oid));
            }
        }
        let mut batch = self.database.batch();
        let mut seen = BTreeSet::new();
        for (label, oid) in tips {
            let incomplete = |e: FenceError| {
                if e.message == NO_FOLDER {
                    return e;
                }
                invalid(format!("cannot read {label} ({}). This clone may lack a part of the history: make a new clone without `--filter`", e.message))
            };
            let Some(commit) = batch.commit(oid).map_err(incomplete)? else { continue };
            if seen.insert(commit) && self.has_policy(&mut batch, commit).map_err(incomplete)? {
                return Ok(Some(Existing { place: label, in_force: commit == target.tip, here: commit == self.head }));
            }
        }
        Ok(None)
    }

    /// A policy that this program judges by, or that a later one does. Old settings without the numbers that belonged to
    /// them are none.
    fn has_policy(&self, batch: &mut Batch<'_>, commit: ObjectId) -> FenceResult<bool> {
        let files = read_commit_policy_tree(batch, commit)?;
        let policy = if files.contains_key(FILES[0]) { crate::prepush::search::policy_at(&self.database, commit)? } else { Default::default() };
        Ok(files.contains_key(FILES[1]) || law::takes(&policy) || policy.values().any(|config| law::refuse_newer(config).is_err()))
    }

    /// A policy for this clone alone is not in any commit, but Git ignores it and a pin remembers it.
    /// With `wanted` the rule for Git may be there already, but not the policy.
    pub fn local_policy(&self, wanted: bool) -> FenceResult<Option<&'static str>> {
        if git::entry(&self.admin.git, PIN_FILE)?.is_some() || Own::read(&self.admin)?.is_some() {
            return Ok(Some("this clone has a local goodfence policy"));
        }
        if wanted {
            return Ok(None);
        }
        let ignored = |text: &[u8]| {
            String::from_utf8_lossy(text).lines().any(|l| matches!(l.trim().trim_matches('/'), ".goodfence" | ".goodfence/*" | ".goodfence/**"))
        };
        if ignored(&self.admin.excludes) {
            return Ok(Some("`.git/info/exclude` tells Git to ignore .goodfence/, as for a policy of this clone alone"));
        }
        let own = git::optional(&self.admin.root, ".gitignore", 1 << 20)?.unwrap_or_default();
        Ok(ignored(&own).then_some("`.gitignore` tells Git to ignore .goodfence/"))
    }

    /// Whether another rule would still bring the policy to Git after `keep_out`. That of a later file wins.
    pub fn stays_seen(&self) -> FenceResult<bool> {
        Ok(self.ignored_by(&with_line(Some(&self.admin.excludes), EXCLUDE))?.contains(&None))
    }

    /// A policy file that `git add` would leave out without a word, and the ignore file that says so.
    pub fn ignored(&self) -> FenceResult<Option<(&'static str, String)>> {
        let rules = self.ignored_by(&self.admin.excludes)?;
        Ok(POLICY.into_iter().zip(rules).find_map(|(path, rule)| Some((path, rule?))))
    }

    /// For each policy file the ignore file that leaves it out.
    fn ignored_by(&self, excludes: &[u8]) -> FenceResult<[Option<String>; 2]> {
        let mut rules = gix_ignore::Search::default();
        // Rules begin at the folder of their file. Those of `info/exclude` begin at the top folder.
        let mut add = |bytes: &[u8], from: &str, root: Option<&Path>| {
            rules
                .add_patterns_buffer(bytes, from, root, Default::default())
                .map_err(|_| invalid(format!("cannot read {from}")))
        };
        // The later file wins, as in Git.
        if let Some(file) = git::user::ignore_file(&self.admin)? {
            match std::fs::read(&file) {
                Ok(bytes) => add(&bytes, &file.to_string_lossy(), None)?,
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
                Err(e) => return Err(invalid(format!("cannot read {} ({e})", file.display()))),
            }
        }
        add(excludes, "exclude", None)?;
        for file in [".gitignore", ".goodfence/.gitignore"] {
            if let Some(bytes) = git::optional(&self.admin.root, file, 1 << 20)? {
                add(&bytes, file, Some(Path::new("")))?;
            }
        }
        let case = if self.admin.cfg.case_fold { Case::Fold } else { Case::Sensitive };
        let find = |path: &str, folder: bool| {
            rules
                .pattern_matching_relative_path(path.into(), Some(folder), case)
                .filter(|m| !m.pattern.is_negative())
                .map(|m| m.source.filter(|p| *p != Path::new("exclude")).map_or_else(|| ".git/info/exclude".to_owned(), |p| p.display().to_string()))
        };
        // Git does not look into a folder that it ignores.
        let folder = find(".goodfence", true);
        Ok(POLICY.map(|path| folder.clone().or_else(|| find(path, false))))
    }

    pub fn has(&self, rel: &str) -> FenceResult<bool> {
        let Some((dir, name)) = rel.split_once('/') else { return Ok(git::entry(&self.admin.root, rel)?.is_some()) };
        match git::entry(&self.admin.root, dir)? {
            None => Ok(false),
            Some(meta) if meta.kind == EntryKind::Dir => Ok(git::entry(&self.admin.root.open_child_dir(dir)?, name)?.is_some()),
            Some(_) => Err(invalid(format!("{dir} is not a folder; move it away first"))),
        }
    }
}

pub(super) fn is_policy_file(path: &str) -> bool {
    FILES.contains(&path) || path == super::files::ATTRIBUTES.0
}
