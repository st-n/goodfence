//! What a crash leaves behind for `goodfence bug-report --crash`: one file for its user alone, with the place in this
//! program and nothing about the project.
use super::bundle::Bundle;
use crate::{
    custody::state::{reject_git_ancestors, state_base},
    git::entry,
    graph::invalid,
    impact::state::{env_veto, repo_veto},
    sys::{self, SafeDirHandle},
    types::FenceResult,
};
use std::panic::Location;

const FOLDER: &str = "bug-report";
const NAME: &str = "crash.json";
const MAX_BYTES: u64 = 1 << 20;

/// From now on a crash of this process leaves a report. The usual message still comes first. A Stop hook replaces this
/// with an answer of its own.
pub fn keep_the_next(command: Option<String>) {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        before(info);
        // Nobody could take the output. That is no mistake of this program, and it must not replace the report of one.
        if info.payload_as_str().is_some_and(|text| text.starts_with("failed printing to std")) {
            return;
        }
        keep(command.as_deref(), info.location());
    }));
}

/// Keeps the place of a crash, unless the user or the project does not want local records. A second failure stays
/// silent: the first one is what counts.
fn keep(command: Option<&str>, place: Option<&Location<'_>>) {
    if env_veto() || repo_veto(".".as_ref()) {
        return;
    }
    let bundle = Bundle::crashed(command, place.map_or("external".into(), |place| frame(place.file(), place.line())));
    let _ = bundle.cleared().and_then(|data| {
        let base = state_base(false)?;
        reject_git_ancestors(&base)?;
        let folder = sys::create_private_dir(&base)?.create_private_child(FOLDER)?;
        sys::atomic_write_private(&folder, NAME, data.as_bytes())
    });
}

pub fn saved() -> FenceResult<Bundle> {
    let none = || invalid("there is no crash report, or its folder is not private");
    let folder = state_base(false).and_then(|base| sys::open_private_dir(&base)?.open_private_child(FOLDER)).map_err(|_| none())?;
    Bundle::parse(&read(&folder)?.ok_or_else(none)?)
}

fn read(folder: &SafeDirHandle) -> FenceResult<Option<Vec<u8>>> {
    if entry(folder, NAME)?.is_none() {
        return Ok(None);
    }
    let (file, _) = folder.open_child_file(NAME, None)?;
    sys::verify_private_leaf(&file)?;
    Ok(Some(file.read_all_bounded(MAX_BYTES)?.0))
}

/// A place in this program. The compiler writes the path of a library with the folders of whoever built it.
fn frame(file: &str, line: u32) -> String {
    let file = file.replace('\\', "/");
    let own = file.strip_prefix("rust/").unwrap_or(&file).strip_prefix("src/").and_then(|path| path.strip_suffix(".rs"));
    own.map_or("external".into(), |path| format!("goodfence.{}:panic:{line}", path.trim_end_matches("/mod").replace('/', ".")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crash_names_a_place_in_this_program_and_nobody_elses_folders() {
        assert_eq!(frame("src/check/mod.rs", 12), "goodfence.check:panic:12");
        assert_eq!(frame("rust\\src\\cli.rs", 7), "goodfence.cli:panic:7");
        assert_eq!(frame("/home/somebody/.cargo/registry/src/toml/src/lib.rs", 1), "external");
        let here = Location::caller();
        let bundle = Bundle::crashed(Some("check"), frame(here.file(), here.line()));
        let data = serde_json::to_vec(&bundle).unwrap();
        assert_eq!(Bundle::parse(&data).unwrap(), bundle);
    }
}
