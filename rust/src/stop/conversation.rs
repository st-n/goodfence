#![forbid(unsafe_code)]
//! What goodfence remembers of one conversation, outside the session store: the notices it gave, that it has seen the
//! conversation, and the first base it compared with. A notice counts as given only by a complete note, which is written
//! after the answer. Everything else costs one of three attempts, so damage makes no loop.
//!
//! The user's own processes can delete or forge these files, the agent too. They stop a loop and a moved branch, they
//! do not stop an attacker with the user's rights. The check in CI does.

use super::outcome::{Cause, Receipt};
use super::state::{NOTES, held, outside_git, sha256_hex};
use crate::custody::{home::{Use, bind, locate}, state::{state_base, validate_state_base_path}};
use crate::types::{ErrorKind, FenceError, FenceResult};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Conversations without an id share one folder for each host and workspace.
const NAMELESS: &str = "nameless-";
const MAX_NOTICES: usize = 3;

fn refused(what: &str, error: &std::io::Error) -> FenceError {
    FenceError::new(ErrorKind::IoRefusal, "goodfence-state-conversation", format!("{what}: {error}"))
}

fn create_folder(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.recursive(true).create(path) {
        Ok(()) if path.symlink_metadata()?.is_dir() => Ok(()),
        Ok(()) => Err(std::io::ErrorKind::NotADirectory.into()),
        Err(e) => Err(e),
    }
}

fn exclusive(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    // The name counts. The text only helps to read the folder, so a full disk does not undo the notice.
    let mut file = match options.open(path) {
        // Something that a stranger left here takes no number away from us.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && path.symlink_metadata().is_ok() && !counts(path) => {
            fs::remove_file(path)?;
            options.open(path)?
        }
        opened => opened?,
    };
    let _ = file.write_all(text.as_bytes());
    Ok(())
}

/// Whether this is a note of ours. Another user may have left files here while the folder was open to everybody.
fn counts(note: &Path) -> bool {
    crate::supervisor::is_own_file(note)
}

/// A state folder is trusted only if nobody but root and this user can change it or the way to it, and in any other
/// nothing counts, neither a note nor a sign of a repository, because a stranger could have put it there to silence us.
///
/// Follows `below` from the state folder on. The notes lie in the user's own folder if any part of that is not trusted.
fn place(base: Option<&Path>, below: &[&str]) -> FenceResult<PathBuf> {
    let configured = base.is_none();
    let base = base.map_or_else(|| state_base(false), |base| validate_state_base_path(base).map(|()| base.to_path_buf()));
    let checked = |base: &Path| below.iter().try_fold(held(base)?, |at, name| held(&at.join(name)));
    match (base.and_then(|base| Ok((checked(&base)?, base))), own_folder().filter(|_| configured)) {
        (Ok((at, base)), _) => outside_git(&base).map(|()| at),
        (Err(_), Some(own)) => checked(&own),
        (Err(refusal), None) => Err(refusal),
    }
}

/// Where the notes go if others can write to the chosen state folder. Without any note, a host that does not say whether
/// a hook already made the agent go on would hear nothing at all, or the same for ever.
fn own_folder() -> Option<PathBuf> {
    let below = if cfg!(windows) { r"AppData\Local\goodfence" } else { ".local/state/goodfence" };
    let home = locate(Use::Memory).ok()??;
    bind(&home.join(below), Use::Memory, "the notes of the stop check").ok().map(|(own, _)| own)
}

fn folder(base: Option<&Path>) -> FenceResult<PathBuf> {
    let notes = place(base, &[NOTES])?;
    let base = notes.parent().unwrap_or(&notes);
    // The session store checks the rights of this folder when it opens it, so it must not be born with others.
    if !base.is_dir() {
        crate::sys::create_private_dir(base)?;
    }
    Ok(notes)
}

/// The folder that stands for a conversation without an id.
pub(super) fn workspace(root: &Path) -> PathBuf {
    std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf())
}

#[derive(Clone, Debug)]
pub struct Conversation {
    dir: PathBuf,
    nameless: bool,
}

/// What a stop may still say about a cause that it cannot mend.
pub(super) enum Turn {
    /// Nothing proves that the agent was told. The file becomes the proof once the answer is out.
    Tell(Option<PathBuf>),
    /// The agent was told, or the limit is reached. The file, if any, notes that a stop was let through since.
    Quiet(Option<PathBuf>),
}

/// A note proves something only if it is complete, and its last byte says so.
pub(super) fn told_text(cause: Cause) -> String {
    format!("{}\n", cause.id())
}

fn read_note(path: &Path) -> Option<String> {
    let known = counts(path) && path.symlink_metadata().is_ok_and(|m| m.is_file() && m.len() < 64);
    let text = known.then(|| fs::read_to_string(path).ok()).flatten()?;
    text.strip_suffix('\n').map(str::to_owned)
}

impl Conversation {
    pub fn open(base: Option<&Path>, host: &str, id: Option<&str>, workspace: &Path) -> FenceResult<Self> {
        crate::failpoints::hit("stop_notes");
        folder(base)?;
        let this = Self::at(base, host, id, workspace)?;
        create_folder(&this.dir).map_err(|e| refused("cannot create the notes of this conversation", &e))?;
        held(&this.dir)?;
        Ok(this)
    }

    /// Where the notes are or would be. This writes nothing.
    pub(super) fn at(base: Option<&Path>, host: &str, id: Option<&str>, workspace: &Path) -> FenceResult<Self> {
        let (prefix, key) = match id {
            Some(id) => ("", format!("{host}\0{id}")),
            None => (NAMELESS, format!("{host}\0\0{}", workspace.display())),
        };
        let dir = place(base, &[NOTES, &format!("{prefix}{}", sha256_hex(key.as_bytes()))])?;
        Ok(Self { dir, nameless: id.is_none() })
    }

    /// Whether a note could be made here, without making its folder.
    pub(super) fn writable(&self) -> bool {
        let Some(there) = self.dir.ancestors().find(|folder| folder.exists()) else { return false };
        let probe = there.join(format!("probe-{}", std::process::id()));
        exclusive(&probe, "").and_then(|()| fs::remove_file(probe)).is_ok()
    }

    fn names(&self) -> std::io::Result<Vec<String>> {
        let entries = match fs::read_dir(&self.dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries?,
        };
        let names = entries.map(|entry| entry.map(|e| counts(&e.path()).then(|| e.file_name().to_string_lossy().into_owned())));
        names.filter_map(Result::transpose).collect()
    }

    /// The numbers of the files with this prefix.
    fn numbers(&self, prefix: &str) -> std::io::Result<Vec<u64>> {
        Ok(self.names()?.iter().filter_map(|name| name.strip_prefix(prefix)?.parse().ok()).collect())
    }

    /// `new_turn` is the word of the host: whether a hook already made the agent go on. It ends a loop where no note can.
    /// Otherwise one stop goes between two notices, a cause is told once, and three attempts are the limit.
    pub(super) fn turn(&self, cause: Cause, new_turn: Option<bool>) -> Turn {
        let (Ok(told), Ok(gone)) = (self.numbers("told-"), self.numbers("gone-")) else { return Self::by_host(new_turn) };
        let last = told.iter().max().copied().unwrap_or(0);
        let note = |n: u64| read_note(&self.dir.join(format!("told-{n}"))).filter(|id| Cause::ALL.iter().any(|c| c.id() == id));
        let next = (told.len() < MAX_NOTICES).then(|| self.dir.join(format!("told-{}", last + 1)));
        // The notes of a conversation without an id may be about another one.
        if self.nameless && new_turn == Some(true) {
            return Turn::Tell(next);
        }
        if note(last).is_some() && gone.iter().max().is_none_or(|&gone| gone < last) {
            return Turn::Quiet(Some(self.dir.join(format!("gone-{last}"))));
        }
        if next.is_none() || told.iter().any(|&n| note(n).is_some_and(|id| id == cause.id())) {
            return Turn::Quiet(None);
        }
        Turn::Tell(next)
    }

    pub(super) fn by_host(new_turn: Option<bool>) -> Turn {
        if new_turn == Some(true) { Turn::Tell(None) } else { Turn::Quiet(None) }
    }

    /// The right to tell the agent now, with the place of its proof taken.
    pub(super) fn claim(memory: &FenceResult<Self>, cause: Cause, new_turn: Option<bool>) -> Option<Receipt> {
        for _ in 0..=MAX_NOTICES {
            match memory.as_ref().map_or_else(|_| Self::by_host(new_turn), |memory| memory.turn(cause, new_turn)) {
                Turn::Tell(None) => return Some(Receipt(None)),
                Turn::Tell(Some(note)) => match exclusive(&note, "") {
                    Ok(()) => return Some(Receipt(Some((note, told_text(cause))))),
                    // Another hook of this stop took the place, and may still fail to answer.
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(_) => return (new_turn == Some(true)).then_some(Receipt(None)),
                },
                Turn::Quiet(gone) => {
                    if let Some(gone) = gone {
                        let _ = exclusive(&gone, "");
                    }
                    return None;
                }
            }
        }
        None
    }

    /// The number of this block in `repo`, besides the count of the session store. Above `limit` nothing more is written.
    pub fn count_block(&self, repo: &str, new_turn: bool, limit: u64) -> FenceResult<u64> {
        let failed = |e: std::io::Error| refused("cannot count a block", &e);
        if new_turn {
            self.forget_blocks(repo);
        }
        let prefix = in_repo("block", repo);
        let n = 1 + self.numbers(&prefix).map_err(failed)?.into_iter().max().unwrap_or(0);
        if n <= limit {
            exclusive(&self.dir.join(format!("{prefix}{n}")), "").map_err(failed)?;
        }
        Ok(n)
    }

    /// After a check without findings.
    pub fn forget_blocks(&self, repo: &str) {
        let mine = [in_repo("block", repo), in_repo("tree", repo)];
        self.forget(|name| mine.iter().any(|prefix| name.starts_with(prefix)));
    }

    /// Whether the agent heard of these findings in this turn and all files are still as in `tree`. Else the note that it
    /// did, for when the answer is out. Notes about other files go: whoever comes back to old files has worked.
    pub(super) fn heard(&self, repo: &str, tree: &str, findings: &str) -> Result<(), Receipt> {
        let note = self.dir.join(format!("{}{tree}-{findings}", in_repo("tree", repo)));
        let (all, same) = (in_repo("tree", repo), format!("{}{tree}-", in_repo("tree", repo)));
        self.forget(|name| name.starts_with(&all) && !name.starts_with(&same));
        if counts(&note) { Ok(()) } else { Err(Receipt(Some((note, String::new())))) }
    }

    /// Whether anything was blocked in this turn while all files were as in `tree`.
    pub(super) fn has_blocked(&self, repo: &str, tree: &str) -> bool {
        let prefix = format!("{}{tree}-", in_repo("tree", repo));
        self.names().is_ok_and(|names| names.iter().any(|name| name.starts_with(&prefix)))
    }

    /// Notes `what` about `key`. False if it was noted already, or if nothing can be noted: then nobody could end a loop.
    pub(super) fn is_first(&self, repo: &str, what: &str, key: &str) -> bool {
        exclusive(&self.dir.join(format!("{}{key}", in_repo(what, repo))), "").is_ok()
    }

    /// After a verified clean check of everything that the message named. A later fault is a new one.
    pub fn checked(&self) {
        self.forget(|name| name.starts_with("told-") || name.starts_with("gone-"));
    }

    fn forget(&self, is_old: impl Fn(&str) -> bool) {
        for name in self.names().unwrap_or_default().iter().filter(|name| is_old(name)) {
            let _ = fs::remove_file(self.dir.join(name));
        }
    }

    /// Whether an earlier stop of this conversation left any trace.
    pub fn seen(&self) -> FenceResult<bool> {
        let before = !self.names().map_err(|e| refused("cannot read the notes of this conversation", &e))?.is_empty();
        match exclusive(&self.dir.join("seen"), "") {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(refused("cannot note this conversation", &e)),
            _ => Ok(before),
        }
    }

    /// Whether this conversation was told that the protected policy is now the one of `base`.
    pub fn knows_policy(&self, repo: &str, base: &str) -> bool {
        read_note(&self.policy_note(repo, base)).is_some()
    }

    pub(super) fn policy_receipt(&self, repo: &str, base: &str) -> Receipt {
        Receipt(Some((self.policy_note(repo, base), "told\n".into())))
    }

    fn policy_note(&self, repo: &str, base: &str) -> PathBuf {
        self.dir.join(format!("{}{base}", in_repo("policy", repo)))
    }

    /// Whether this conversation was compared with a protected base in `repo`. Without the session store only a block tells.
    pub fn knows_repository(&self, repo: &str) -> bool {
        let traces = [in_repo("base", repo), in_repo("block", repo)];
        !self.nameless && self.names().is_ok_and(|names| names.iter().any(|name| traces.iter().any(|trace| name.starts_with(trace))))
    }

    /// The commit that this conversation was first compared with in `repo`. The name of the file holds it, so that the
    /// note is complete as soon as it exists. Without an id there is no conversation to remember.
    pub fn first_base(&self, repo: &str, now: Option<&str>) -> FenceResult<Option<String>> {
        if self.nameless {
            return Ok(None);
        }
        let prefix = in_repo("base", repo);
        let names = self.names().map_err(|e| refused("cannot read the notes of this conversation", &e))?;
        if let Some(first) = names.iter().filter_map(|n| n.strip_prefix(&prefix)).min() {
            return Ok(Some(first.to_owned()));
        }
        let Some(now) = now else { return Ok(None) };
        match exclusive(&self.dir.join(format!("{prefix}{now}")), "") {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                Err(refused("cannot note the base of this conversation", &e))
            }
            _ => Ok(None), // A stop at the same time noted the same commit.
        }
    }
}

fn in_repo(what: &str, repo: &str) -> String {
    format!("{what}-{}-", &repo[..16.min(repo.len())])
}

/// Whether the notes of any conversation tell of this repository.
pub(super) fn any_knows_repository(base: Option<&Path>, repo: &str) -> bool {
    let Ok(all) = place(base, &[NOTES]).and_then(|notes| fs::read_dir(notes).map_err(|e| refused("no notes", &e))) else { return false };
    all.flatten().any(|entry| Conversation { dir: entry.path(), nameless: false }.knows_repository(repo))
}

/// Whether nothing in the state folder remembers any earlier stop, of whatever conversation.
pub fn remembers_nothing(base: Option<&Path>) -> bool {
    place(base, &[NOTES]).is_ok_and(|notes| !notes.exists() && !notes.with_file_name("hook-state").exists())
}

/// Whether a notice could be given at all, for `hook test` and `doctor`.
pub fn notices_work(base: Option<&Path>) -> FenceResult<()> {
    let probe = folder(base)?.join(format!("probe-{}", std::process::id()));
    let tried = create_folder(&probe).and_then(|()| exclusive(&probe.join("told-1"), "probe"));
    let _ = fs::remove_dir_all(&probe);
    tried.map_err(|e| refused("cannot write to the state folder", &e))
}

/// The owner's way to hear again about conversations that have no id.
pub fn forget_nameless(base: Option<&Path>) {
    let Ok(entries) = folder(base).and_then(|dir| fs::read_dir(dir).map_err(|e| refused("no notes", &e))) else { return };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(NAMELESS) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[cfg(unix)]
    fn rights(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// What the mode gives to everybody, as Windows writes it down.
    #[cfg(windows)]
    fn rights(path: &Path, mode: u32) {
        let everybody = match mode & 0o077 {
            0 => "",
            bits if bits & 0o022 != 0 => ":(OI)(CI)M",
            _ => ":(OI)(CI)RX",
        };
        let change = if everybody.is_empty() { "/remove:g" } else { "/grant:r" };
        let everybody = if path.is_dir() { everybody.to_owned() } else { everybody.replace("(OI)(CI)", "") };
        let done = crate::supervisor::process::command("icacls").arg(path).args([change, &format!("*S-1-1-0{everybody}")]).output().unwrap();
        assert!(done.status.success(), "{done:?}");
    }

    #[cfg(windows)]
    fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
        use std::os::windows::fs::{symlink_dir, symlink_file};
        if target.as_ref().is_dir() { symlink_dir(target, link) } else { symlink_file(target, link) }
    }

    #[test]
    fn notes_count_only_where_nobody_else_can_write_them() {
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-open-notes-{}", std::process::id()));
        let (state, way) = (top.join("state"), top.join("way"));
        fs::create_dir_all(&state).unwrap();
        symlink(&state, &way).unwrap();
        let open = |base: &Path| Conversation::open(Some(base), "cursor", Some("a"), Path::new("/repo"));
        let notes = open(&state).unwrap().dir;
        // Which folder has other rights, and whether its notes still count. One that may only be passed through is fine.
        // A shared folder with the sticky bit may lie on the way, as `/tmp` does. Windows has no such bit.
        let all = notes.parent().unwrap().to_path_buf();
        let cases = [
            (&state, 0o777, false), (&all, 0o777, false), (&notes, 0o777, false), (&top, 0o777, false),
            (&state, 0o1777, false), (&all, 0o1777, false), (&notes, 0o1777, false), (&top, 0o1777, true),
            (&state, 0o755, true), (&top, 0o311, true),
        ];
        let cases: Vec<_> = cases.into_iter().filter(|(_, mode, _)| cfg!(unix) || mode & 0o1000 == 0).collect();
        let answers = cases.iter().map(|&(folder, mode, _)| {
            rights(folder, mode);
            let there = [&state, &way].map(|base| {
                [open(base).is_ok(), Conversation::at(Some(base), "cursor", Some("a"), Path::new("/repo")).is_ok()]
            });
            rights(folder, 0o700);
            there
        }).collect::<Vec<_>>();
        fs::remove_dir_all(&top).unwrap();
        assert_eq!(answers, cases.iter().map(|&(_, _, counts)| [[counts; 2]; 2]).collect::<Vec<_>>());
    }

    #[test]
    fn a_note_counts_only_if_nobody_else_can_have_written_it() {
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-strange-notes-{}", std::process::id()));
        let notes = Conversation::open(Some(&top.join("state")), "cursor", Some("a"), Path::new("/repo")).unwrap();
        let put = |name: &str, text: &str, mode| {
            fs::write(notes.dir.join(name), text).unwrap();
            rights(&notes.dir.join(name), mode);
        };
        let ours = notes.count_block("repo", false, 9).unwrap();
        put("block-repo-1", "", 0o666);
        put("block-repo-8", "", 0o666);
        put("base-repo-moved", "", 0o666);
        put("policy-repo-moved", "told\n", 0o666);
        symlink("block-repo-8", notes.dir.join("block-repo-7")).unwrap();
        put("tree-repo-t-f", "", 0o666);
        let heard = notes.heard("repo", "t", "f").is_ok();
        let strange = (notes.count_block("repo", false, 9).unwrap(), notes.first_base("repo", None).unwrap(), notes.knows_policy("repo", "moved"), heard);
        for name in ["block-repo-7", "block-repo-8"] {
            fs::remove_file(notes.dir.join(name)).unwrap();
        }
        put("block-repo-8", "", 0o644);
        let counted = notes.count_block("repo", false, 9).unwrap();
        fs::remove_dir_all(&top).unwrap();
        assert_eq!((ours, strange, counted), (1, (1, None, false, false), 9));
    }
}
