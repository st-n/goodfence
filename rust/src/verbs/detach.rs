//! `goodfence detach`: takes out what `goodfence attach` put in. A policy that Git tracks belongs to everybody and stays.
use super::attach::{
    answer,
    checkout::{ASIDE, Checkout, Layout, is_policy, rewrite},
    helps, hook,
    made::{IGNORE, Made, hiding},
    open, shown,
};
use crate::{
    authority::{ATTRIBUTES, FILES, local::{Own, PIN_FILE}},
    git::{self, Dir, belonging::MARKER_REL},
    graph::{invalid, sha256},
    prepush::plan,
    sys,
    types::{EntryKind, FenceResult, FileIdentity},
};
use std::path::PathBuf;

pub(crate) const USAGE: &str = "\
goodfence detach [REPO]
  Undo `goodfence attach` in this clone: the note in the Git folder, the hook if
  goodfence wrote it, and the policy if only this clone has it, with your yes to
  it in all work folders. In a work folder of `git worktree` that yes stays. Files that
  the setup did not make stay. It lists the files and asks first, so it needs a
  terminal. Exit code: 0 done, 2 refused.";

pub fn run(argv: &[String]) -> i32 {
    if let Some(code) = helps(argv, USAGE) {
        return code;
    }
    if sys::stdin_is_interactive_tty() {
        return answer("detach", execute(argv), "");
    }
    answer("detach", Err(invalid("`goodfence detach` requires an interactive TTY (refusing non-TTY self-approval).")), "")
}

/// A file that goes, as it was when the owner saw its name.
struct Ours<'a> {
    folder: &'a Dir,
    name: &'a str,
    seen: FileIdentity,
    path: PathBuf,
    /// What the owner has to know about it.
    but: &'static str,
}

fn execute(argv: &[String]) -> FenceResult<(String, bool)> {
    let repo = match argv {
        [] => ".",
        [repo] if !repo.starts_with('-') => repo,
        _ => return Err(invalid("expected only the folder of a repository; see `goodfence detach --help`")),
    };
    let clone = open(repo.as_ref())?;
    let _lock = clone.lock()?;
    let shared = clone.tracks_policy()?;
    let hooks = (clone.layout == Layout::Main).then(|| clone.admin.git.open_child_dir("hooks").ok()).flatten();
    let policy = match git::entry(&clone.admin.root, ".goodfence")? {
        Some(entry) if entry.kind != EntryKind::Dir => return Err(invalid("refusing symlinked .goodfence")),
        Some(_) => Some(clone.admin.root.open_child_dir(".goodfence")?),
        None => None,
    };

    let made = Made::read(&clone)?;
    let halves: Vec<String> = match &policy {
        Some(policy) => policy.read_dir_entries()?.into_iter().filter_map(|entry| String::from_utf8(entry.raw_name).ok()).filter(|name| name.starts_with(ASIDE)).collect(),
        None => Vec::new(),
    };

    let mut ours = Vec::new();
    let mut add = |folder, name, path: PathBuf, but| -> FenceResult<()> {
        if let Some(seen) = Dir::lookup_child(folder, name)? {
            ours.push(Ours { folder, name, seen: seen.identity, path, but });
        }
        Ok(())
    };
    if let Some(hooks) = &hooks
        && git::optional(hooks, hook::NAME, 64 << 10).ok().flatten().is_some_and(|text| hook::is_ours(&text))
    {
        add(hooks, hook::NAME, clone.git_path("hooks").join(hook::NAME), "")?;
    }
    if let Some(policy) = policy.as_ref().filter(|_| !shared) {
        // The numbers first: without them the rest is no policy, and nothing refuses what is only half removed.
        for path in [FILES[1], FILES[0], FILES[2], FILES[3], ATTRIBUTES, IGNORE] {
            let Some(bytes) = git::optional(&clone.admin.root, path, 16 << 20)? else { continue };
            let but = match made.as_ref().map(|made| made.files.get(path)) {
                Some(Some(first)) if *first == sha256(&bytes) => "",
                Some(Some(_)) => " (changed since the setup)",
                Some(None) => {
                    crate::check::render::print(format!("keep {} (not made by the setup)\n", shown(&clone.top.join(path).display().to_string())).as_bytes())?;
                    continue;
                }
                None => " (goodfence does not know who made it)",
            };
            add(policy, path.trim_start_matches(".goodfence/"), clone.top.join(path), but)?;
        }
        for name in &halves {
            add(policy, name, clone.top.join(".goodfence").join(name), "")?;
        }
    }
    add(&clone.admin.git, PIN_FILE, clone.git_path(PIN_FILE), "")?;
    // The note goes last, so that a run that was interrupted leaves the clone attached.
    add(&clone.admin.git, MARKER_REL, clone.git_path(MARKER_REL), "")?;

    for file in &ours {
        crate::check::render::print(format!("remove {}{}\n", shown(&file.path.display().to_string()), file.but).as_bytes())?;
    }
    // One yes holds for all work folders, so only the main one ends it.
    let accepted = Own::read(&clone.admin)?.is_some_and(|own| own.has_record());
    let ends = accepted && clone.layout != Layout::Linked;
    if ends {
        crate::check::render::print(b"end the policy that you accepted for this clone, in all its work folders\n")?;
    }
    let done = ends || !ours.is_empty();
    if done && !crate::check::render::asks("Remove these files? [y/N] ") {
        return Err(invalid("detach cancelled"));
    }
    for file in &ours {
        if file.folder.lookup_child(file.name)?.map(|entry| entry.identity) != Some(file.seen) {
            return Err(invalid(format!("{} changed in this moment; run the same command again", file.path.display())));
        }
        file.folder.unlink_child(file.name)?;
    }
    if ends {
        Own::forget(&clone.admin)?;
    }
    let gone: Vec<PathBuf> = ours.into_iter().map(|file| file.path).collect();
    if let Some(policy) = policy {
        let is_empty = policy.read_dir_entries()?.is_empty();
        // Windows keeps a folder that somebody holds open.
        drop(policy);
        if !shared && is_empty {
            std::fs::remove_dir(clone.top.join(".goodfence")).map_err(|e| invalid(format!("cannot remove .goodfence: {e}")))?;
        }
    }
    let line = show(&clone, made.is_some_and(|made| made.line))?;
    Made::forget(&clone)?;
    // The answer is about what is there now. Other programs do not know the lock.
    if let Some(back) = gone.iter().find(|path| path.symlink_metadata().is_ok()) {
        return Err(invalid(format!("{} came back in this moment; run the same command again", back.display())));
    }
    if accepted && !ends {
        return Ok((format!("goodfence detach: this work folder still goes by the policy that you accepted for the clone; `goodfence detach` in the main one ends it{line}"), done));
    }
    let text = match attached(&clone) {
        None => format!("goodfence detach: this clone is no longer attached{line}"),
        Some(reason) => format!(
            "goodfence detach: still attached, because this repository or its target branch tracks a goodfence policy{reason}. \
             `check` and Stop still use it; `goodfence setup --remove` removes the Stop hook{line}"
        ),
    };
    Ok((text, done))
}

/// Let Git see the folder again: take out the line that `attach` wrote. One of the owner stays, and the answer says so.
fn show(clone: &Checkout, is_ours: bool) -> FenceResult<String> {
    let (root, path, line) = hiding(clone);
    let Some(text) = git::optional(root, path, 16 << 20)? else { return Ok(String::new()) };
    let lines = text.split_inclusive(|b| *b == b'\n').enumerate();
    // Ours is the last one: `attach` adds it below an older one that holds nothing.
    let Some((at, _)) = lines.filter(|(_, l)| l.trim_ascii_end() == line.as_bytes()).last() else { return Ok(String::new()) };
    if !is_ours {
        return Ok(format!("; the line {line} in {path} stays, because goodfence does not know who wrote it"));
    }
    let (folder, name) = path.split_once('/').unwrap_or_default();
    rewrite(&root.open_child_dir(folder)?, name, |old| {
        (old? == text).then(|| text.split_inclusive(|b| *b == b'\n').enumerate().filter(|(i, _)| *i != at).flat_map(|(_, l)| l).copied().collect())
    })?;
    Ok(String::new())
}

/// Whether goodfence still checks this clone, with the reason if its policy cannot be read.
fn attached(clone: &Checkout) -> Option<String> {
    match clone.policy() {
        Ok(files) if is_policy(&files) => return Some(String::new()),
        Err(e) => return Some(format!(" ({})", e.message)),
        Ok(_) => {}
    }
    match plan::attachment(&clone.admin, &clone.database, &[], &plan::Commits::new(), None) {
        Ok(found) => found.map(|_| String::new()),
        Err(e) => Some(format!(" ({})", e.message)),
    }
}
