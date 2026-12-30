//! Where a pack is written: a folder of the caller, outside of everything that belongs to the repository.
use crate::custody;
use crate::graph::invalid;
use crate::sys::SafeDirHandle;
use crate::types::{CanonicalRootKey, FenceError, FenceResult};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The caller gave the path, and it may have a secret in it, so a message counts its folders and names none.
fn part(path: &Path) -> String {
    let count = path.components().filter(|part| matches!(part, std::path::Component::Normal(_))).count();
    format!("folder {count} of the --out path")
}

fn failed(path: &Path, error: &io::Error) -> FenceError {
    invalid(format!("{}: {error}", part(path)))
}

fn outside(folder: &Path, forbidden: &[CanonicalRootKey]) -> FenceResult<()> {
    let key = SafeDirHandle::open_root(folder)?.canonical_root_key()?;
    custody::assert_confined(&key, forbidden).map_err(|_| inside(folder))?;
    no_git_folder(folder)
}

/// Finds the folder `path` and refuses it if somebody else can change it. With `create` it exists afterwards. `None`:
/// there is no such folder, and nothing speaks against making it.
pub fn find(path: &Path, forbidden: &[CanonicalRootKey], create: bool) -> FenceResult<Option<PathBuf>> {
    let path = std::path::absolute(path).map_err(|error| failed(path, &error))?;
    no_git_folder(&path)?;
    walk(&path, forbidden, create)
}

fn no_git_folder(path: &Path) -> FenceResult<()> {
    if custody::state::is_in_git_folder(path) {
        return Err(inside(path));
    }
    Ok(())
}

fn inside(folder: &Path) -> FenceError {
    invalid(format!("{} must lie strictly outside git repository/admin paths", part(folder)))
}

/// `Err` if a pack is in the folder already. Two packs in one folder would look like one.
pub fn check_fresh(folder: &Path) -> FenceResult<()> {
    for name in ["MANIFEST.json", "patch", "b"] {
        match folder.join(name).symlink_metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(failed(folder, &error)),
            Ok(_) => return Err(invalid(format!("refusing to overwrite existing output file `{name}` (pass a fresh --out dir)"))),
        }
    }
    Ok(())
}

/// Goes down from the root, one name at a time. Follows a link only if its owner is trusted, and never the last one.
#[cfg(unix)]
fn walk(path: &Path, forbidden: &[CanonicalRootKey], create: bool) -> FenceResult<Option<PathBuf>> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::Component;
    const MAX_LINKS: usize = 16;

    let user = crate::sys::current_euid();
    let trust = |path: &Path, meta: &fs::Metadata| {
        let open = !meta.is_symlink() && meta.mode() & 0o002 != 0;
        // In a folder such as /tmp nobody can replace what belongs to another.
        let sticky = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
        let owner = meta.uid() == 0 || meta.uid() == user;
        if owner && (!open || sticky) { Ok(()) } else { Err(invalid(format!("untrusted owner or permissions at {}", part(path)))) }
    };
    let names = |path: &Path| -> Vec<OsString> {
        let is_name = |part: &Component| matches!(part, Component::Normal(_) | Component::ParentDir);
        path.components().filter(is_name).map(|part| part.as_os_str().to_owned()).collect()
    };
    let mut pending = VecDeque::new();
    for name in names(path) {
        // `..` in what the caller wrote takes back the name before it, as in a shell.
        if name == ".." { pending.pop_back(); } else { pending.push_back((name, false)); }
    }
    if pending.is_empty() {
        return Err(invalid("invalid --out directory"));
    }
    let mut folder = PathBuf::from("/");
    let mut links = 0;
    while let Some((name, from_link)) = pending.pop_front() {
        if name == ".." {
            folder.pop();
            continue;
        }
        let next = folder.join(name);
        let mut found = next.symlink_metadata();
        if found.as_ref().is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
            if from_link {
                return Err(invalid(format!("dangling symlink at {}", part(&next))));
            }
            if !create {
                return Ok(None);
            }
            private_folder(&next).map_err(|error| failed(&next, &error))?;
            found = next.symlink_metadata();
        }
        let meta = found.map_err(|error| failed(&next, &error))?;
        trust(&next, &meta)?;
        if meta.is_symlink() {
            links += 1;
            if pending.is_empty() || links > MAX_LINKS {
                return Err(invalid(format!("refusing symlink at {}", part(&next))));
            }
            let target = fs::read_link(&next).map_err(|error| failed(&next, &error))?;
            if target.is_absolute() {
                folder = "/".into();
            }
            names(&target).into_iter().rev().for_each(|name| pending.push_front((name, true)));
            continue;
        }
        if !meta.is_dir() {
            return Err(invalid(format!("{} is not a directory", part(&next))));
        }
        outside(&next, forbidden)?;
        folder = next;
    }
    let meta = folder.symlink_metadata().map_err(|error| failed(&folder, &error))?;
    if meta.uid() != user {
        return Err(invalid(format!("{} is not owned by current user", part(&folder))));
    }
    if create && meta.mode() & 0o777 != 0o700 {
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).map_err(|error| failed(&folder, &error))?;
    }
    Ok(Some(folder))
}

/// The rights of Windows are lists, and `sys` judges them.
#[cfg(windows)]
fn walk(path: &Path, forbidden: &[CanonicalRootKey], create: bool) -> FenceResult<Option<PathBuf>> {
    let existing = path.ancestors().find(|folder| folder.is_dir()).ok_or_else(|| invalid("invalid --out directory"))?;
    outside(existing, forbidden)?;
    if create {
        crate::sys::create_private_dir(path)?;
    }
    Ok((create || existing == path).then(|| path.to_path_buf()))
}

/// What was made so far. It is removed again unless everything was written.
#[derive(Default)]
struct Written {
    files: Vec<PathBuf>,
    folder: Option<PathBuf>,
}

impl Drop for Written {
    fn drop(&mut self) {
        for file in self.files.iter().rev() {
            let _ = fs::remove_file(file);
        }
        if let Some(folder) = &self.folder {
            let _ = fs::remove_dir(folder);
        }
    }
}

/// Writes the members of a pack, or nothing. The manifest comes last: a folder without one is no pack, whatever stopped
/// the program.
pub fn write(folder: &Path, members: &BTreeMap<String, Vec<u8>>) -> FenceResult<()> {
    check_fresh(folder)?;
    let mut written = Written::default();
    let bodies = folder.join("b");
    if members.keys().any(|name| name.starts_with("b/")) {
        private_folder(&bodies).map_err(|error| failed(&bodies, &error))?;
        written.folder = Some(bodies.clone());
    }
    for (name, data) in members.iter().rev() {
        let path = folder.join(name);
        let mut file = new_file().open(&path).map_err(|error| failed(&path, &error))?;
        written.files.push(path);
        file.write_all(data).and_then(|()| file.sync_all()).map_err(|error| failed(folder, &error))?;
    }
    #[cfg(unix)]
    for folder in written.folder.iter().map(PathBuf::as_path).chain([folder]) {
        fs::File::open(folder).and_then(|folder| folder.sync_all()).map_err(|error| failed(folder, &error))?;
    }
    std::mem::take(&mut written.files);
    written.folder = None;
    Ok(())
}

#[cfg(unix)]
fn private_folder(path: &Path) -> io::Result<()> {
    std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700).create(path)
}

/// Windows takes the rights from the folder above, and that one is private.
#[cfg(windows)]
fn private_folder(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

fn new_file() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o400);
    options
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_failure_takes_back_what_was_written_and_nothing_else() {
        let folder = std::env::temp_dir().join(format!("gf-pack-folder-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("mine.txt"), "mine").unwrap();
        // Written from the last name to the first: the patch and a body are there before the wrong name fails.
        let members = ["patch", "b/0001.head", "a/no-such-folder"].map(|name| (name.to_owned(), b"x".to_vec()));
        write(&folder, &members.clone().into()).unwrap_err();
        let left = |folder: &Path| fs::read_dir(folder).unwrap().map(|item| item.unwrap().file_name()).collect::<Vec<_>>();
        assert_eq!(left(&folder), ["mine.txt"]);
        write(&folder, &members[..2].iter().cloned().collect()).unwrap();
        assert_eq!(left(&folder).len(), 3);
        write(&folder, &members[..2].iter().cloned().collect()).unwrap_err();
        assert_eq!(left(&folder).len(), 3);
        fs::remove_dir_all(&folder).unwrap();
    }
}
