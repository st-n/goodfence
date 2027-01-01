#![forbid(unsafe_code)]
//! Which repositories a folder belongs to, and which branches exist in one.
use super::*;

/// The note that `attach` leaves in the Git folder.
pub const MARKER_REL: &str = "goodfence-attached.json";
/// The digest of the policy that the owner accepted for this clone alone, in the Git folder that all work trees share.
pub(crate) const OWN_NOTE: &str = "goodfence-own-policy";

/// Whether `dir` itself is the top of a repository. Git passes over a `.git` that is none, unless a policy was here: then
/// somebody damaged it. A repository in a form that goodfence cannot read is one all the same.
pub(crate) fn is_top(dir: &Path) -> bool {
    match dir.join(".git").symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        _ => {}
    }
    let found = || {
        let root = admin::anchor(dir)?;
        entry(&root, ".git")?.map_or(Ok(false), |marker| admin::is_repository(&root, dir, marker.kind))
    };
    found().unwrap_or(true) || has_traces(dir)
}

/// The next repository above `checkout`. Git stops at the nearest one, so a repository made inside another one would
/// hide the outer. The search ends at a shared temporary folder, where anybody can put a repository, and passes over
/// a folder of another user, as Git does.
pub(crate) fn enclosing(checkout: &Path) -> Option<PathBuf> {
    for dir in checkout.ancestors().skip(1) {
        #[cfg(unix)]
        {
            let Ok(st) = crate::sys::lstat_posix(dir) else { continue };
            if custody::metadata::is_sticky_temp_mode(st.mode) {
                break;
            }
            if st.uid != 0 && st.uid != crate::sys::current_euid() {
                continue;
            }
        }
        if is_top(dir) {
            return Some(dir.to_path_buf());
        }
    }
    None
}

/// The path in a file such as `.git`. Only the end of the line goes: for Git, a blank before it is a part of the name.
pub(super) fn path_in(text: &str) -> &str {
    let text = text.strip_suffix('\n').unwrap_or(text);
    text.strip_suffix('\r').unwrap_or(text)
}

/// The Git folders of a checkout: its own, and the common one of a linked worktree. Nothing is checked.
pub(crate) fn git_folders(checkout: &Path) -> Vec<PathBuf> {
    find_git_folders(checkout).0
}

/// The same, and the error of the last file that could have named another one. Most often that file is not there.
pub(crate) fn find_git_folders(checkout: &Path) -> (Vec<PathBuf>, std::io::Result<()>) {
    let mut last = Ok(());
    let mut text = |path: &Path| std::fs::read_to_string(path).map_err(|e| last = Err(e)).ok();
    let marker = checkout.join(".git");
    let own = if marker.is_file() {
        let Some(line) = text(&marker) else { return (Vec::new(), last) };
        checkout.join(path_in(line.strip_prefix("gitdir: ").unwrap_or_default()))
    } else {
        marker
    };
    let common = text(&own.join("commondir")).map(|to| own.join(path_in(&to)));
    (std::iter::once(own).chain(common).collect(), last)
}

/// Whether the Git folder of `inner` lies in that of `outer`. If one of them cannot be found, nothing shows that the two
/// are strangers.
fn is_part_of(inner: &Path, outer: &Path) -> bool {
    let real = |folder: Option<PathBuf>| folder.and_then(|folder| folder.canonicalize().ok());
    inner.join(".git").is_file()
        && match (real(git_folders(inner).into_iter().next()), real(git_folders(outer).pop())) {
            (Some(own), Some(common)) => own.starts_with(common),
            _ => true,
        }
}

/// The project around `top` that `top` is a part of: as a submodule, or as a worktree in the folder of its own project.
pub(crate) fn outer(top: &Path) -> Option<PathBuf> {
    enclosing(top).filter(|outer| is_part_of(top, outer))
}

/// Whether anything says that goodfence is in use here, even if nothing else can be read: the policy folder, the note
/// that `attach` leaves, or a policy file in the index.
pub(crate) fn has_traces(checkout: &Path) -> bool {
    let in_index = |git: &PathBuf| {
        let raw = std::fs::read(git.join("index")).unwrap_or_default();
        // The length of the whole path stands before it. Deeper folders of that name, such as examples, do not count.
        memchr::memmem::find_iter(&raw, b".goodfence/").any(|at| {
            let length = raw[at..].iter().take_while(|byte| **byte != 0).count();
            at > 1 && usize::from(u16::from_be_bytes([raw[at - 2], raw[at - 1]]) & 0xfff) == length
        })
    };
    checkout.join(".goodfence").symlink_metadata().is_ok()
        || git_folders(checkout).iter().any(|git| [MARKER_REL, OWN_NOTE].iter().any(|note| git.join(note).exists()) || in_index(git))
}

/// The full names of all local and remote-tracking branches. Leftovers that Git ignores are left out.
pub(crate) fn branches(admin: &admin::Admin, packed: &Packed) -> Result<BTreeSet<String>> {
    const LIMIT: usize = 100_000;
    let branch = |name: &String| !is_odd(name) && (name.starts_with("refs/heads/") || name.starts_with("refs/remotes/"));
    if let Some(table) = &admin.cfg.table {
        return Ok(table.keys().filter(|name| branch(name)).cloned().collect());
    }
    let common = &admin.common;
    let mut names: BTreeSet<_> = packed.names.keys().cloned().collect();
    let Some(refs) = entry(common, "refs")? else { return Ok(names) };
    check(refs.kind == EntryKind::Dir)?;
    let refs = common.open_child_dir("refs")?;
    let mut pending = Vec::new();
    for space in ["heads", "remotes"] {
        if entry(&refs, space)?.is_some() {
            pending.push((refs.open_child_dir(space)?, format!("refs/{space}")));
        }
    }
    while let Some((dir, prefix)) = pending.pop() {
        for e in dir.read_dir_entries()? {
            let Ok(name) = utf(&e.raw_name) else { continue };
            if name.starts_with('.') || name.ends_with(".lock") {
                continue;
            }
            let path = format!("{prefix}/{name}");
            match e.kind {
                EntryKind::Dir => pending.push((dir.open_child_dir(name)?, path)),
                EntryKind::File => {
                    names.insert(path);
                }
                _ => {}
            }
            check(names.len() + pending.len() <= LIMIT)?;
        }
    }
    names.retain(branch);
    Ok(names)
}
