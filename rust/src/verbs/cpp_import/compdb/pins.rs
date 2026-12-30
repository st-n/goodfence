//! Files and folders that the user named, read without links and pinned, so that a later look can tell that they changed.
use super::folders::{MAX_PATH, ensure};
use crate::{
    graph::invalid,
    policy_values::is_control_or_format,
    sys::{self, SafeDirHandle},
    types::{EntryKind, FenceResult, FileIdentity},
};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};

const DATABASE: &str = "compile_commands.json";

/// Volume and number of a file or folder.
pub type Id = (u128, u128);

fn id(of: &FileIdentity) -> Id {
    (of.volume_id, of.file_id)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    File(FileIdentity),
    /// The time of a folder does not count: a build writes into it all the time.
    Folder { id: Id, entries: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    path: PathBuf,
    /// The folders above it.
    above: Vec<Id>,
    seen: Seen,
    digest: [u8; 32],
}

impl Pin {
    pub fn id(&self) -> Id {
        match &self.seen {
            Seen::File(file) => id(file),
            Seen::Folder { id, .. } => *id,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn verify(&self) -> FenceResult<()> {
        let now = match &self.seen {
            Seen::File(file) => read(&self.path, file.size)?.0,
            Seen::Folder { entries, .. } => list(&self.path, *entries)?.pin,
        };
        ensure(now == *self, "a file that changed")
    }
}

/// Refuses what another account could have written, as for every file that the policy comes from.
#[cfg(unix)]
fn trusted(path: &Path, opened: &FileIdentity) -> FenceResult<()> {
    use crate::custody::acl::is_sticky_temp_mode;
    let found = sys::lstat_posix(path)?;
    let ours = (found.uid == 0 || found.uid == sys::current_euid()) && found.mode & 0o002 == 0;
    ensure((u128::from(found.dev), u128::from(found.ino)) == id(opened), "a path that changed")?;
    ensure(ours || is_sticky_temp_mode(found.mode), "a file or folder of another account")
}

#[cfg(windows)]
fn trusted(path: &Path, _opened: &FileIdentity) -> FenceResult<()> {
    sys::inspect_win_acl_path(path)?.evaluate(&path.display().to_string(), false, false).map(drop)
}

fn open(path: &Path) -> FenceResult<(SafeDirHandle, Vec<Id>)> {
    let root = path.ancestors().last().filter(|root| root.is_absolute()).ok_or_else(|| invalid("a path that is not absolute"))?;
    let (mut dir, mut above, mut ids) = (SafeDirHandle::open_root(root)?, Vec::new(), Vec::new());
    for part in path.strip_prefix(root).map_err(|_| invalid("a path without a root"))?.components() {
        match part {
            Component::Normal(name) => {
                let name = name.to_str().ok_or_else(|| invalid("a path that is not UTF-8"))?;
                let child = dir.open_child_dir(name)?;
                trusted(child.path(), &child.dir_identity()?)?;
                above.push(std::mem::replace(&mut dir, child));
            }
            // No part before it is a link, so the folder above is the one that this handle came from.
            Component::ParentDir => dir = above.pop().unwrap_or(dir),
            _ => return Err(invalid("a path with an unknown part")),
        }
        ids.push(id(&dir.dir_identity()?));
    }
    Ok((dir, ids))
}

/// Runs `look` in the folder `path` and refuses the answer if the path leads somewhere else afterwards.
fn inside<T>(path: &Path, look: impl FnOnce(&SafeDirHandle) -> FenceResult<T>) -> FenceResult<(T, Vec<Id>)> {
    let (dir, above) = open(path)?;
    let answer = look(&dir)?;
    ensure(open(path)?.1 == above, "a folder that changed")?;
    Ok((answer, above))
}

/// A regular file of ours with one name. `None`: there is no such file.
fn regular(dir: &SafeDirHandle, name: &str) -> FenceResult<Option<FileIdentity>> {
    let Some(entry) = dir.lookup_child(name)? else { return Ok(None) };
    // Before it is opened: opening a pipe or a device can do something.
    ensure(entry.kind == EntryKind::File, "a database that is no regular file")?;
    trusted(&dir.path().join(name), &entry.identity)?;
    dir.verify_single_link(name, &entry.identity)?;
    Ok(Some(entry.identity))
}

pub fn absolute(path: &Path) -> FenceResult<PathBuf> {
    let path = std::path::absolute(path).map_err(|_| invalid("a path that is not absolute"))?;
    let text = path.to_str().ok_or_else(|| invalid("a path that is not UTF-8"))?;
    ensure(text.len() <= MAX_PATH && !text.contains(is_control_or_format), "a path that is too long or has an invisible character")?;
    Ok(path)
}

pub fn read(path: &Path, limit: u64) -> FenceResult<(Pin, Vec<u8>)> {
    let parts = path.parent().zip(path.file_name().and_then(|name| name.to_str()));
    let (parent, name) = parts.ok_or_else(|| invalid("a path without a file name"))?;
    let ((file, data), above) = inside(parent, |dir| {
        let before = regular(dir, name)?.ok_or_else(|| invalid("a database that is not there"))?;
        let (handle, _) = dir.open_child_file(name, Some(&before))?;
        let (data, after) = handle.read_all_bounded(limit)?;
        ensure(before == after && regular(dir, name)? == Some(after), "a file that changed while it was read")?;
        Ok((after, data))
    })?;
    Ok((Pin { path: path.into(), above, seen: Seen::File(file), digest: Sha256::digest(&data).into() }, data))
}

/// A folder of packages, each with its own folder below it.
pub struct Packages {
    pub pin: Pin,
    pub entries: usize,
    pub databases: Vec<PathBuf>,
}

pub fn list(path: &Path, limit: usize) -> FenceResult<Packages> {
    let ((folder, entries, digest, databases), above) = inside(path, |dir| {
        let entries = dir.read_dir_entries()?;
        ensure(entries.len() <= limit, "a folder with too many entries")?;
        let (mut digest, mut databases) = (Sha256::new(), Vec::new());
        for entry in &entries {
            let name = str::from_utf8(&entry.raw_name).map_err(|_| invalid("a name that is not UTF-8"))?;
            ensure(!name.contains(is_control_or_format), "a name with an invisible character")?;
            ensure(matches!(entry.kind, EntryKind::Dir | EntryKind::File), "a link or a special file beside the packages")?;
            digest.update(format!("{name}\0{:?}\0{}\n", id(&entry.identity), entry.identity.mode));
            if entry.kind == EntryKind::File {
                continue;
            }
            let package = dir.open_child_dir(name)?;
            let opened = package.dir_identity()?;
            ensure(id(&opened) == id(&entry.identity), "a folder that changed")?;
            trusted(package.path(), &opened)?;
            if let Some(file) = regular(&package, DATABASE)? {
                digest.update(format!("{file:?}\n"));
                databases.push(path.join(name).join(DATABASE));
            }
        }
        Ok((id(&dir.dir_identity()?), entries.len(), digest.finalize().into(), databases))
    })?;
    let pin = Pin { path: path.into(), above, seen: Seen::Folder { id: folder, entries }, digest };
    Ok(Packages { pin, entries, databases })
}
