//! What `attach` made in a clone, so that `detach` can tell it from the files and lines of the owner. It is written down
//! before the first of them is there, and it goes last. And how the policy of one clone stays out of Git.
use super::checkout::{Checkout, Layout, rewrite};
use crate::{
    authority::FILES,
    git,
    graph::{invalid, sha256},
    types::FenceResult,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const NAME: &str = "goodfence-attach-made.json";
pub(super) const FOLDER: &str = ".goodfence";
pub(crate) const IGNORE: &str = ".goodfence/.gitignore";
/// Git reads this line in `info/exclude`.
pub(crate) const EXCLUDE: &str = "/.goodfence/";

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Made {
    /// The policy files with the digest of their first content.
    pub files: BTreeMap<String, String>,
    /// Whether the line that hides the policy from Git is ours.
    pub line: bool,
}

impl Made {
    /// `None` if nobody wrote it down, as before version 0.19, or if it cannot be read.
    pub fn read(clone: &Checkout) -> FenceResult<Option<Self>> {
        Ok(git::optional(&clone.admin.git, NAME, 1 << 16)?.and_then(|raw| serde_json::from_slice(&raw).ok()))
    }

    pub fn add(&mut self, path: &str, bytes: &[u8]) {
        self.files.insert(path.to_owned(), sha256(bytes));
    }

    pub fn write(&self, clone: &Checkout) -> FenceResult<()> {
        let text = serde_json::to_string_pretty(self).map_err(|e| invalid(e.to_string()))? + "\n";
        rewrite(&clone.admin.git, NAME, |_| Some(text.into_bytes())).map(drop)
    }

    pub fn forget(clone: &Checkout) -> FenceResult<()> {
        if git::entry(&clone.admin.git, NAME)?.is_some() { clone.admin.git.unlink_child(NAME) } else { Ok(()) }
    }
}

/// Whether `line` holds. The last rule wins, so one that stands above a way back (`!`) holds nothing.
fn has_line(text: &[u8], line: &str) -> bool {
    text.rsplit(|b| *b == b'\n').take_while(|l| !l.starts_with(b"!")).any(|l| l.trim_ascii_end() == line.as_bytes())
}

pub(crate) fn with_line(text: Option<&[u8]>, line: &str) -> Vec<u8> {
    let mut text = text.unwrap_or_default().to_vec();
    if !has_line(&text, line) {
        let eol: &[u8] = if text.windows(2).any(|w| w == b"\r\n") { b"\r\n" } else { b"\n" };
        if !text.is_empty() && !text.ends_with(b"\n") {
            text.extend(eol);
        }
        text.extend(line.as_bytes());
        text.extend(eol);
    }
    text
}

/// Where the line stands that keeps the policy out of Git, and the line.
pub(crate) fn hiding(clone: &Checkout) -> (&git::Dir, &'static str, &'static str) {
    if clone.layout == Layout::Main { (&clone.admin.git, "info/exclude", EXCLUDE) } else { (&clone.admin.root, IGNORE, "*") }
}

/// Keep the policy out of Git. The exclude file of a linked worktree belongs to all of them, and that of a submodule to
/// the repository around it.
fn hide(clone: &Checkout) -> FenceResult<String> {
    if clone.layout == Layout::Main {
        let info = clone.admin.git.ensure_profile_dir("info")?;
        rewrite(&info, "exclude", |old| Some(with_line(old, EXCLUDE)))?;
        return Ok(format!(" (excluded {EXCLUDE} in {})", clone.git_path("info").join("exclude").display()));
    }
    rewrite(&clone.admin.root.ensure_profile_dir(FOLDER)?, ".gitignore", |old| Some(with_line(old, "*")))?;
    let layout = if clone.layout == Layout::Linked { "linked worktree" } else { "submodule/separate-git-dir" };
    Ok(format!(" ({layout}: skipped info/exclude; updated {})", clone.top.join(FOLDER).join(".gitignore").display()))
}

/// Write down what the setup makes and, if it `hides` the policy, tell Git to leave it out. This comes before the file is
/// there, so that Git never sees it. What an earlier run wrote down stays, or `detach` would take our line for the owner's.
pub(crate) fn keep_out(clone: &Checkout, config: &[u8], hides: bool) -> FenceResult<String> {
    let mut made = Made::read(clone)?.unwrap_or_default();
    if hides {
        let (root, path, line) = hiding(clone);
        clone.judge(&root.path().join(path))?;
        let old = git::optional(root, path, 16 << 20)?;
        if old.is_none() && path == IGNORE {
            made.add(IGNORE, b"*\n");
        }
        made.line |= !has_line(&old.unwrap_or_default(), line);
    }
    made.add(FILES[0], config);
    made.write(clone)?;
    if hides { hide(clone) } else { Ok(String::new()) }
}
