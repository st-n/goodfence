//! One clone as `attach`, `detach` and `doctor` see it: its folders, its policy and the branch that it is measured against.
use crate::custody::open::{Custody, Role, What};
use crate::{
    authority::FILES,
    check::target::{Measure, measure, refuse_several, remote_branch},
    custody::{home::{Use, bind}, paths},
    git::{
        self, Dir, Packed,
        admin::{self, Admin, ORIGIN_HEAD, Owner},
        index::Index,
        pack::Database,
    },
    graph::invalid,
    law,
    resolvers::Sources,
    stop::authority::{NO_FOLDER, discover_checkout, read_commit_policy_tree},
    sys,
    types::{EntryKind, FenceResult},
};
use gix_hash::ObjectId;
use gix_object::Kind;
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const LIMIT: u64 = 16 << 20;
/// The beginning of the name of a file that is not in its place yet. A run that was cut off can leave one.
pub(crate) const ASIDE: &str = ".gf-tmp-";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Layout {
    /// `.git` is a folder, and nobody else uses it.
    Main,
    /// Made by `git worktree add`. Its hooks and its `info/exclude` belong to the main checkout.
    Linked,
    /// A submodule, or a repository made with `--separate-git-dir`.
    Separate,
}

pub(crate) struct Checkout {
    pub top: PathBuf,
    pub admin: Admin,
    pub layout: Layout,
    pub database: Database,
}

pub(crate) struct Target {
    pub name: String,
    pub tip: ObjectId,
}

impl Checkout {
    /// `None` if `path` is in no repository.
    pub fn open(path: &Path, owner: Owner) -> FenceResult<Option<Self>> {
        let path = crate::custody::acl::resolve_user_dir(path)?;
        let Some(top) = discover_checkout(&path, owner)? else { return Ok(None) };
        let role = if owner == Owner::Own { Role::Attach } else { Role::Read };
        let custody = Custody::of(role);
        let admin = Admin::open_unvetted_of(&top, owner, custody)?;
        admin.vet()?;
        let layout = if git::entry(&admin.root, ".git")?.is_some_and(|e| e.kind == EntryKind::Dir) {
            Layout::Main
        } else if git::entry(&admin.git, "commondir")?.is_some() {
            Layout::Linked
        } else {
            Layout::Separate
        };
        let database = Database::load(&admin.common, admin.cfg.hash)?;
        Ok(Some(Self { top, admin, layout, database }))
    }

    /// Whoever sets up or takes back a clone holds this from the first look to the last word. The system gives it back if
    /// the program is killed.
    pub fn lock(&self) -> FenceResult<sys::StateLock<'_>> {
        self.admin.git.state_lock_until(Instant::now() + Duration::from_secs(10)).map_err(|e| match e.code {
            "goodfence-state-lock-timeout" => invalid(
                "another `goodfence attach` or `goodfence detach` works on this clone, or waits for an answer; let it finish, then run the same command again",
            ),
            _ => e,
        })
    }

    /// The Git folder of this checkout, to talk about it. It is written to through `admin.git`.
    pub fn git_path(&self, rel: &str) -> PathBuf {
        paths::plain(self.admin.git.path().to_path_buf()).join(rel)
    }

    /// The Git folder that all worktrees share, to talk about it.
    pub fn common_path(&self, rel: &str) -> PathBuf {
        paths::plain(self.admin.common.path().to_path_buf()).join(rel)
    }

    /// Refuses a file or folder that everybody can change, or that lies in such a folder. It need not be there yet.
    pub fn judge(&self, path: &Path) -> FenceResult<()> {
        bind(path, Use::Project, "what attach uses").map(drop)
    }

    pub fn is_shallow(&self) -> FenceResult<bool> {
        Ok(git::entry(&self.admin.common, "shallow")?.is_some())
    }

    /// The policy files on disk.
    pub fn policy(&self) -> FenceResult<Sources> {
        let mut found = Sources::new();
        let Some(entry) = git::entry(&self.admin.root, ".goodfence")? else { return Ok(found) };
        if entry.kind != EntryKind::Dir { return Err(invalid(NO_FOLDER)); }
        let dir = self.admin.custody.folder(&self.admin.root, ".goodfence")?;
        for path in FILES {
            let name = path.trim_start_matches(".goodfence/");
            if let Some(bytes) = self.admin.custody.optional(&dir, name, What::Policy, LIMIT)? {
                found.insert(path.to_owned(), bytes.into_bytes());
            }
        }
        Ok(found)
    }

    pub fn head(&self) -> FenceResult<ObjectId> {
        let head = self.admin.try_resolve("HEAD")?.ok_or_else(|| invalid("the repository has no commit yet; commit your files first"))?;
        self.database.peel(head.oid)
    }

    /// The branch that others merge into: `wanted`, or the default branch of the server.
    pub fn target(&self, wanted: Option<&str>) -> FenceResult<Target> {
        let wanted = wanted.map(str::trim).filter(|name| !name.is_empty());
        let found = self.admin.try_resolve(wanted.unwrap_or(ORIGIN_HEAD))?;
        let Some(found) = found else {
            return Err(invalid(wanted.map_or_else(
                || "cannot determine protected target ref: pass `--target <ref>`, set `target` in `.goodfence/config.toml`, \
                    or configure `refs/remotes/origin/HEAD` (refusing unsafe HEAD~1/@{upstream} fallback)".to_owned(),
                |name| format!("target `{name}` does not exist here; name the branch that others merge into, for example `--target origin/main`"),
            )));
        };
        let name = wanted.map(str::to_owned).or(found.canonical).unwrap_or_else(|| ORIGIN_HEAD.into());
        Ok(Target { name, tip: self.database.peel(found.oid)? })
    }

    /// The branch that `check` compares with. Each clone has its own name for the server, so a policy for everybody only
    /// names it where `check` goes by that name too. Before the first policy it is the branch that `init` protects.
    pub fn protected(&self, files: &Sources, named: Option<&str>) -> FenceResult<Target> {
        if law::settings(files)?.mode != "local"
            && let Measure::Remote { name, commit } = measure(&self.admin, &self.database, self.head()?)?
        {
            return Ok(Target { name, tip: commit });
        }
        if named.is_none() {
            if let Some((name, tip)) = remote_branch(&self.admin, &self.database)? {
                return Ok(Target { name, tip });
            }
            refuse_several(&self.admin, &self.database)?;
        }
        self.target(named)
    }

    /// The commit that the work here and `target` have in common.
    pub fn merge_base(&self, target: &Target) -> FenceResult<ObjectId> {
        admin::merge_bases(&self.database, target.tip, self.head()?)?.first().copied().ok_or_else(|| {
            invalid(format!("target `{}` cannot resolve merge-base with HEAD: they have no common history", target.name))
        })
    }

    /// The policy that is part of `commit`.
    pub fn committed(&self, commit: ObjectId) -> FenceResult<Option<Sources>> {
        let mut batch = self.database.batch();
        let mut found = Sources::new();
        for (path, entry) in read_commit_policy_tree(&mut batch, commit)? {
            let id = ObjectId::from_hex(entry.oid.as_bytes()).map_err(|_| git::invalid())?;
            found.insert(path, batch.get(id, Kind::Blob)?);
        }
        Ok(is_policy(&found).then_some(found))
    }

    /// How to bring back a policy that somebody deleted here, in the files or in a commit of this branch. A check of the files
    /// is content once they are back, but a push and CI read the commit. If the target has none any more, its owner ended it.
    pub fn deleted(&self, files: &Sources, target: Option<&Target>) -> FenceResult<Option<String>> {
        let start = target.map(|target| self.merge_base(target)).transpose()?;
        let ended = match target.zip(start) {
            Some((target, start)) => self.committed(start)?.is_some() && self.committed(target.tip)?.is_none(),
            None => false,
        };
        let head = self.head()?;
        if is_policy(files) {
            let is_lost = !ended && self.committed(head)?.is_none() && start.is_some_and(|start| self.committed(start).is_ok_and(|old| old.is_some()));
            return Ok(is_lost.then(|| "the policy is in no commit yet: git add .goodfence, then commit it".into()));
        }
        for commit in [Some(head), start].into_iter().flatten() {
            if !ended && self.committed(commit)?.is_some() {
                return Ok(Some(format!("the policy was deleted here. Bring it back: git checkout {} -- .goodfence", commit.to_hex_with_len(12))));
            }
        }
        Ok(None)
    }

    /// Whether Git carries the policy folder to others, or will with the next commit.
    pub fn tracks_policy(&self) -> FenceResult<bool> {
        if git::entry(&self.admin.git, "index")?.is_none() {
            return Ok(false);
        }
        let index = Index::load(&self.admin.git, self.admin.cfg.hash, true)?;
        Ok(index.files.keys().any(|path| path.starts_with(".goodfence/")))
    }

    /// A branch or HEAD by its exact name, without the names that Git tries besides.
    pub fn exact(&self, name: &str) -> FenceResult<Option<ObjectId>> {
        let packed = Packed::load(&self.admin.common, "")?;
        self.admin.branch(name, &packed)?.map(|rev| self.database.peel(rev.oid)).transpose()
    }
}

/// A config alone is only the beginning of a policy with stored numbers.
pub(crate) fn is_policy(files: &Sources) -> bool {
    files.contains_key(FILES[1]) || law::takes(files)
}

/// Whether a new file has this name until it takes its place.
pub(crate) fn is_aside(name: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix(ASIDE).and_then(|rest| rest.split_once('-')).is_some_and(|(run, count)| is_number(run) && is_number(count))
}

/// Deletes what a run that was cut off left in the folder of the policy, and tells a person about it. `written` is the
/// text that this run has just put in the place of another one: only a run of this program can have had it before. Every
/// other file with such a name may be somebody's own and stays.
pub(crate) fn clear_leftovers(folder: &Dir, written: Option<&[u8]>) -> FenceResult<Vec<String>> {
    let mut lines = Vec::new();
    for entry in folder.read_dir_entries()?.into_iter().filter(|entry| entry.kind == EntryKind::File) {
        let Some(name) = String::from_utf8(entry.raw_name).ok().filter(|name| is_aside(name)) else { continue };
        let has_text = |text| git::read(folder, &name, Some(&entry.identity), LIMIT).is_ok_and(|(bytes, _)| bytes == text);
        lines.push(if written.is_some_and(has_text) && folder.unlink_child(&name).is_ok() {
            format!("Deleted .goodfence/{name}: a run that was cut off left it.")
        } else {
            format!(".goodfence/{name} looks like the rest of a run that was cut off. Delete it if it is not yours.")
        });
    }
    Ok(lines)
}

/// Replace the content of a plain file, or create it. `change` gets the old content; `None` or the same leaves the file
/// alone. Somebody who writes at the same time is not overwritten, and a link is never followed. The file keeps its rights,
/// its owner, its group and its access list.
pub(crate) fn rewrite(dir: &Dir, name: &str, change: impl FnOnce(Option<&[u8]>) -> Option<Vec<u8>>) -> FenceResult<bool> {
    rewrite_as(dir, name, |old| old, change)
}

/// `rights` gets the rights of the old file and says which ones the new one has. It has them before it is in its place.
pub(crate) fn rewrite_as(
    dir: &Dir, name: &str, rights: impl FnOnce(Option<u32>) -> Option<u32>, change: impl FnOnce(Option<&[u8]>) -> Option<Vec<u8>>,
) -> FenceResult<bool> {
    let seen = dir.lookup_child(name)?;
    let old = match &seen {
        None => None,
        Some(entry) if entry.kind == EntryKind::File => {
            let what = if name == git::belonging::MARKER_REL { What::Marker } else { What::Kept };
            Some(Custody::of(Role::Attach).read(dir, name, what, Some(&entry.identity), LIMIT)?.0.into_bytes())
        },
        Some(_) => return Err(invalid(format!("refusing to write symlinked or unsafe file `{name}`"))),
    };
    let had = if seen.is_some() { Some(dir.child_rights(name)?) } else { None };
    let rights = rights(had);
    let Some(new) = change(old.as_deref()).filter(|new| old.as_ref() != Some(new) || rights != had) else { return Ok(false) };
    let seen = seen.map(|entry| entry.identity);
    let check = || {
        crate::failpoints::hit(&format!("attach_ready:{name}"));
        if dir.lookup_child(name)?.map(|entry| entry.identity) == seen { Ok(()) } else { Err(git::churn()) }
    };
    match (had, rights) {
        (Some(_), Some(mode)) => sys::atomic_write_like(dir, name, &new, mode, check),
        (None, Some(mode)) => sys::atomic_write_mode(dir, name, &new, mode, check),
        (_, None) => sys::atomic_write_profile_with(dir, name, &new, sys::WriteBudget::Patient, check),
    }?;
    crate::failpoints::hit(&format!("attach_done:{name}"));
    Ok(true)
}
