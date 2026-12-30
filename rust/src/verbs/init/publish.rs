#![forbid(unsafe_code)]
//! No file of a policy ever replaces another, and the one that makes it a policy appears last.

use std::{
    fs::{self, File},
    io::{Error, ErrorKind, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const FOLDER: &str = ".goodfence";
const ASIDE: &str = ".goodfence-init-";

/// Folders of runs that were interrupted. Another run may still write to one, so only a person may delete them.
pub(super) fn leftovers(root: &Path) -> Vec<String> {
    let names = fs::read_dir(root).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
    names.filter(|name| name.starts_with(ASIDE)).collect()
}

/// Whether a file belongs to such a run, and not to the project.
pub(super) fn is_aside(path: &str) -> bool {
    path.starts_with(ASIDE)
}

/// Write everything beside the folder first, where a full disk or an interruption leaves no policy.
/// `files` are paths below `.goodfence/`; the caller has seen that the folder is a real one if it exists.
pub(super) fn publish(root: &Path, files: &[(&str, &[u8])]) -> Result<(), Error> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let aside = root.join(format!("{ASIDE}{}-{now}", std::process::id()));
    fs::create_dir(&aside)?;
    let result = prepare(&aside, files).and_then(|()| appear(&root.join(FOLDER), &aside, files));
    // It is gone if the whole folder was renamed.
    let _ = fs::remove_dir_all(&aside);
    result
}

fn name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

fn prepare(aside: &Path, files: &[(&str, &[u8])]) -> Result<(), Error> {
    for (rel, bytes) in files {
        crate::failpoints::hit("init_before_write");
        let mut file = File::create_new(aside.join(name(rel)))?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    Ok(())
}

fn appear(folder: &Path, aside: &Path, files: &[(&str, &[u8])]) -> Result<(), Error> {
    if fs::symlink_metadata(folder).is_err() {
        // A folder never takes the place of a file or of a folder that has files.
        fs::rename(aside, folder)?;
        return synced(folder).and_then(|()| synced(folder.parent().unwrap_or(folder)));
    }
    // There are other files already. A hard link fails where a file is, and the last one makes it a policy.
    // Nothing is taken back after a failure: another run may count on these files already, and the next one completes them.
    for (rel, bytes) in files {
        crate::failpoints::hit("init_before_link");
        let path = folder.join(name(rel));
        match fs::hard_link(aside.join(name(rel)), &path) {
            // Another run was faster and wrote the same.
            Err(e) if e.kind() == ErrorKind::AlreadyExists && fs::symlink_metadata(&path)?.is_file() && fs::read(&path)? == *bytes => {}
            result => result?,
        }
    }
    synced(folder)
}

/// Writes the names in a folder to the disk. Until then a power cut can take new files away again.
fn synced(folder: &Path) -> Result<(), Error> {
    // Windows opens no folder as a file, and keeps the names in its own journal.
    if cfg!(unix) { File::open(folder)?.sync_all() } else { Ok(()) }
}
