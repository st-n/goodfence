//! Filesystem edge of the settle job: the two-copy atomic state export, purge verification and the
//! inbox reader. Everything above this module is pure.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::receipt::MAX_OBJECT;
use crate::settle::{self, Object};
use crate::state::{Purged, State};

pub const CURRENT: &str = "current.json";
pub const PREVIOUS: &str = "previous.json";

pub fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let mut file = File::create(&tmp).map_err(|e| format!("create {name}: {e}"))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| format!("write {name}: {e}"))?;
    fs::rename(&tmp, dir.join(name)).map_err(|e| format!("rename {name}: {e}"))?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(|e| format!("sync dir: {e}"))
}

pub fn load_state(dir: &Path) -> Result<State, String> {
    match fs::read(dir.join(CURRENT)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("state is not valid: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(format!("read state: {e}")),
    }
}

/// Writes the scrubbed previous copy first, then the new current copy, each atomically. The current copy is
/// replaced only if its version is still `loaded_version`: a concurrent run makes this one fail, not overwrite.
pub fn write_two_copies(dir: &Path, previous: &State, current: &State, loaded_version: u64) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create state dir: {e}"))?;
    if load_state(dir)?.version != loaded_version {
        return Err("state changed during this run; refusing to overwrite".into());
    }
    let dump = |s: &State| serde_json::to_vec(s).map_err(|e| format!("encode state: {e}"));
    write_atomic(dir, PREVIOUS, &dump(previous)?)?;
    write_atomic(dir, CURRENT, &dump(current)?)
}

/// Proves every purged row is gone from both copies: neither its table key, its row key nor its pseudonym
/// may appear anywhere in either file.
pub fn verify_purged(dir: &Path, purged: &[Purged]) -> Result<(), String> {
    for name in [CURRENT, PREVIOUS] {
        let text = fs::read_to_string(dir.join(name)).map_err(|e| format!("read {name}: {e}"))?;
        for p in purged {
            if [&p.repo_key, &p.row_key, &p.anon].iter().any(|needle| text.contains(needle.as_str())) {
                return Err(format!("purged row still present in {name}"));
            }
        }
    }
    Ok(())
}

fn safe_name(name: &str) -> bool {
    !name.is_empty() && name.split('/').all(|part| !part.is_empty() && part != "." && part != ".." && !part.contains(['\\', '\0']))
}

fn walk(root: &Path, rel: &Path, out: &mut Vec<String>) -> Result<(), String> {
    for entry in fs::read_dir(root.join(rel)).map_err(|e| format!("read inbox: {e}"))? {
        let entry = entry.map_err(|e| format!("read inbox: {e}"))?;
        let here: PathBuf = rel.join(entry.file_name());
        let kind = entry.file_type().map_err(|e| format!("stat inbox: {e}"))?;
        if kind.is_dir() {
            walk(root, &here, out)?;
        } else if let Some(name) = here.to_str().filter(|n| safe_name(n)) {
            out.push(name.replace(std::path::MAIN_SEPARATOR, "/"));
        }
    }
    Ok(())
}

/// Describes every regular file under `inbox` (symlinks are never followed), then reads the bytes of the objects
/// `settle` will actually verify and nothing else. Memory is therefore bounded by `MAX_FILES` objects of at most
/// `MAX_OBJECT` bytes each, however many objects are queued: deferred and oversize objects carry their size alone.
pub fn read_inbox(inbox: &Path, created: &dyn Fn(&str) -> Option<i64>) -> Result<Vec<Object>, String> {
    let mut names = Vec::new();
    walk(inbox, Path::new(""), &mut names)?;
    names.sort();
    let mut objects: Vec<Object> = names.into_iter().map(|name| describe(inbox, name, created)).collect::<Result<_, _>>()?;
    let wanted: BTreeSet<String> = settle::scheduled(&objects).into_iter().map(str::to_owned).collect();
    for obj in objects.iter_mut().filter(|o| wanted.contains(&o.name)) {
        obj.data = read_bytes(&inbox.join(&obj.name), &obj.name)?;
    }
    Ok(objects)
}

fn describe(inbox: &Path, name: String, created: &dyn Fn(&str) -> Option<i64>) -> Result<Object, String> {
    let meta = fs::symlink_metadata(inbox.join(&name)).map_err(|e| format!("stat {name}: {e}"))?;
    let size = if meta.is_file() { meta.len() } else { u64::MAX };
    Ok(Object { created: created(&name), name, size, data: Vec::new() })
}

fn read_bytes(path: &Path, name: &str) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    File::open(path).and_then(|f| f.take(MAX_OBJECT as u64).read_to_end(&mut data)).map_err(|e| format!("read {name}: {e}"))?;
    Ok(data)
}

/// Deletes processed objects. Deferred ones are left for the next run.
pub fn delete_objects(inbox: &Path, names: &[String]) -> Result<(), String> {
    for name in names.iter().filter(|n| safe_name(n)) {
        fs::remove_file(inbox.join(name)).map_err(|e| format!("delete {name}: {e}"))?;
    }
    Ok(())
}
