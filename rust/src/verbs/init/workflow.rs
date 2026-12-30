#![forbid(unsafe_code)]
//! `goodfence init --workflow`: the files with which GitHub checks each pull request and owners approve in comments.

use super::repo::Repo;
use crate::{authority::FILES, cli::VERSION, gate_configs::requests::OWN, graph::invalid, hostcfg::read_project_file_strict, law, types::FenceResult};
use std::{
    fs::{self, File},
    io::{ErrorKind, Write},
    path::Path,
};

const FOLDER: [&str; 2] = [".github", "workflows"];
const GUIDE: &str = "https://github.com/st-n/goodfence/blob/main/docs/APPROVE.md";

/// Shows the files, and writes them with `apply`. It never replaces one, because the owner may have changed it.
pub(super) fn execute(root: &Path, apply: bool, argv: &[String]) -> FenceResult<String> {
    let repo = Repo::open(root)?;
    let mut missing = vec![];
    for (path, text) in OWN {
        let text = text.replace("{VERSION}", VERSION);
        match read_project_file_strict(&repo.root, path)? {
            Some((old, _)) if old == text.as_bytes() => {}
            Some(_) => return Err(invalid(format!("{path} exists already with other content, and init never replaces it; move it away first"))),
            None => missing.push((path, text)),
        }
    }
    if missing.is_empty() {
        return Ok("goodfence init: the workflows are there already, as this version writes them\n".into());
    }
    if !apply {
        let shown: String = missing.iter().map(|(path, text)| format!("--- {path}\n{text}\n")).collect();
        let next = super::report::apply_command(argv, cfg!(windows));
        return Ok(format!("goodfence init: preview, nothing is written\n\n{shown}Next, if this is right:\n  {next}\n"));
    }
    let mut out = String::from("goodfence init: written, but not in force yet:\n");
    for (path, text) in &missing {
        create(&repo.root, path, text.as_bytes()).map_err(|e| invalid(format!("cannot write {path} ({e})")))?;
        out += &format!("  {path}\n");
    }
    // Version 1 refuses `owners` as an unknown setting.
    let is_older = match read_project_file_strict(&repo.root, FILES[0])? {
        Some((config, _)) => !law::takes(&[(FILES[0].to_owned(), config.clone())].into()) && law::refuse_newer(&config).is_ok(),
        None => repo.has(FILES[1])?,
    };
    let first = if is_older { "  The policy is of version 1, which knows no owners. Make version 2 of it first: goodfence migrate --write\n" } else { "" };
    Ok(out + &format!(
        "\nThe second one may start runs and set marks at GitHub. If you do not want that, delete it: then an owner clicks\n\
         \"Re-run jobs\" after each approval, and after taking one back.\n\nNext:\n{first}  \
         1. Name who may approve, in .goodfence/config.toml, above the first line that begins with [:\n     \
         owners = [\"their-login-at-GitHub\"]\n     \
         If the policy is merged already, this line makes the check red once, and an owner merges it all the same.\n  \
         2. Commit all of it and merge it into the default branch of the repository.\n  \
         3. Do the settings at GitHub that the guide names. Without them the check does not run, or does not stop a merge:\n     {GUIDE}\n"
    ))
}

fn create(root: &Path, path: &str, text: &[u8]) -> std::io::Result<()> {
    let mut folder = root.to_owned();
    for name in FOLDER {
        folder.push(name);
        match fs::create_dir(&folder) {
            // A link could lead out of the repository.
            Err(e) if e.kind() == ErrorKind::AlreadyExists && fs::symlink_metadata(&folder)?.is_dir() => {}
            result => result?,
        }
    }
    let mut file = File::create_new(root.join(path))?;
    file.write_all(text)?;
    file.sync_all()
}
