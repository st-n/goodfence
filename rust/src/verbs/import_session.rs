//! One run of `cpp-import` or `unity-import`: the files that it read are still the same when it writes.
use crate::{
    authority::{Config, FILES, Policy, local},
    custody,
    git::{
        self, Dir, Tree,
        admin::{Admin, anchor},
        pack::Database,
        status::{Live, View, scan_with},
    },
    law,
    lease::witness::Witness,
    resolvers::{
        Sources,
        ctx::{Listing, Read},
    },
    stop::{authority::discover_git_toplevel, safe_display_text},
    sys,
    types::{EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity},
    verbs::attach::checkout::{clear_leftovers, is_aside},
};
use gix_object::Kind;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_FILE: u64 = 64 << 20;
const MAX_POLICY: u64 = 32 << 20;

pub struct Session {
    pub root: PathBuf,
    pub config: Config,
    /// The policy files as they were read, by path. Those of `head` for `--verify`.
    pub texts: BTreeMap<String, String>,
    pub listing: Listing,
    pub read: Box<dyn Read>,
    /// The commit that is checked out. `None` outside of Git.
    pub head: Option<String>,
    /// Why nothing may be written yet: with `--verify`, whether the policy files differ from `head`.
    pub drift: BTreeSet<String>,
    purpose: Purpose,
    seen: Seen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Propose,
    /// Compare with the last commit and write nothing.
    Verify,
    Write,
}

impl Purpose {
    /// What the command does if its options also ask for `wanted`.
    pub fn and(self, wanted: Self) -> FenceResult<Self> {
        if self != Self::Propose && self != wanted {
            return Err(refused("--write is not allowed with --verify"));
        }
        Ok(wanted)
    }

    /// An agent may propose and compare. Only a person changes the policy.
    pub fn needs_a_person(self, command: &str) -> FenceResult<()> {
        if self == Self::Write && !sys::stdin_is_interactive_tty() {
            return Err(refused(format!("`goodfence {command} --write` needs a person at a terminal")));
        }
        Ok(())
    }
}

/// What a run says: the lines for a person, the text for the policy, and the exit code.
#[derive(Debug, Default)]
pub struct Answer {
    pub lines: Vec<String>,
    pub tables: String,
    pub code: i32,
    /// The policy is in its place, so what is said about it is only a summary.
    pub done: bool,
}

/// Prints the answer of `command` and returns its exit code.
pub fn finish(command: &str, answer: FenceResult<Answer>) -> i32 {
    match answer {
        Ok(Answer { lines, tables, code, done }) => {
            let lines: String = lines.iter().map(|line| format!("{line}\n")).collect();
            let said = crate::check::render::print_beside(&lines).and(crate::check::render::print(tables.as_bytes()));
            crate::check::render::end(command, said, done, code)
        }
        Err(e) => {
            // The code tells a program that something is missing here, and not in the project.
            let message = if e.kind == ErrorKind::UnsupportedOnPlatform { e.to_string() } else { e.message };
            eprintln!("{command} refused: {}", safe_display_text(&message));
            2
        }
    }
}

/// A refusal in words of this program. It ends the command with exit code 2.
pub fn refused(message: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::SnapshotMismatch, "goodfence-import", message)
}

type Files = Arc<BTreeMap<String, FileIdentity>>;

/// What has to be the same at the end. The identity of a file has its times and its size, so it stands for the content.
#[derive(Default, PartialEq)]
struct Seen {
    /// Volume and number: a folder gets another time with every file that is written into it.
    root: (u128, u128),
    head: Option<String>,
    files: Files,
    policy: BTreeMap<&'static str, (FileIdentity, Vec<u8>)>,
}

/// The repository at one moment.
struct Look {
    seen: Seen,
    root: Dir,
    listing: Listing,
    git: Option<(Database, View)>,
}

/// The new policy lies there for a moment before it takes the place of the old one.
fn is_own_file(path: &str) -> bool {
    path.strip_prefix(".goodfence/").is_some_and(is_aside)
}

/// The files on the disk, each as it was when it was listed.
struct Disk {
    root: Dir,
    files: Files,
}

impl Read for Disk {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        let one = |path: &&str| match self.files.get(*path) {
            Some(listed) => git::read(&self.root, path, Some(listed), MAX_FILE).map(|(bytes, _)| Some(bytes)),
            None => Ok(None),
        };
        paths.iter().map(one).collect()
    }
}

/// The files of a commit.
struct Commit {
    db: Database,
    tree: Tree,
}

impl Read for Commit {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        let mut batch = self.db.batch();
        let one = |path: &&str| match self.tree.get(*path).filter(|leaf| is_file(leaf.mode)) {
            Some(leaf) => {
                let id = gix_hash::ObjectId::from_hex(leaf.oid.as_bytes()).map_err(|_| git::invalid())?;
                batch.get(id, Kind::Blob).map(Some)
            }
            None => Ok(None),
        };
        paths.iter().map(one).collect()
    }
}

fn is_file(mode: u32) -> bool {
    matches!(mode, 0o100_644 | 0o100_755)
}

/// The policy files on the disk. Git can ignore them, so they are not looked up in a listing.
fn policy_files(root: &Dir) -> FenceResult<BTreeMap<&'static str, (FileIdentity, Vec<u8>)>> {
    let unsafe_path = || refused("unsafe policy path: .goodfence and its files must be a real folder and regular files");
    let named = |dir: &Dir, name: &str, kind: EntryKind| {
        // On some systems another spelling is the same file, and on the others it looks like one.
        let mut twins = dir.read_dir_entries()?.into_iter().filter(|entry| entry.raw_name.eq_ignore_ascii_case(name.as_bytes()));
        match (twins.next(), twins.next()) {
            (None, _) => Ok(None),
            (Some(entry), None) if entry.raw_name == name.as_bytes() && entry.kind == kind => Ok(Some(entry.identity)),
            _ => Err(unsafe_path()),
        }
    };
    let mut found = BTreeMap::new();
    if named(root, ".goodfence", EntryKind::Dir)?.is_none() {
        return Ok(found);
    }
    let folder = root.open_child_dir(".goodfence")?;
    for path in FILES {
        let name = path.rsplit('/').next().unwrap_or(path);
        if let Some(listed) = named(&folder, name, EntryKind::File)? {
            folder.verify_single_link(name, &listed).map_err(|_| unsafe_path())?;
            let (bytes, identity) = git::read(&folder, name, Some(&listed), MAX_POLICY)?;
            found.insert(path, (identity, bytes));
        }
    }
    Ok(found)
}

fn look(path: &Path) -> FenceResult<Look> {
    match look_once(path) {
        // Git packs its objects in the background after a commit.
        Err(e) if e.kind == ErrorKind::ConcurrentChurn => look_once(path),
        result => result,
    }
}

fn look_once(path: &Path) -> FenceResult<Look> {
    let root = anchor(path)?;
    let id = root.dir_identity()?;
    let mut seen = Seen { root: (id.volume_id, id.file_id), policy: policy_files(&root)?, ..Seen::default() };
    if git::entry(&root, ".git")?.is_none() {
        let files = custody::walk_worktree(&root, |path| path != ".git")?;
        let listing = Listing::new(files.iter().map(|(path, id)| (path, id.mode)));
        seen.files = Arc::new(files.into_iter().filter(|(path, _)| !is_own_file(path)).collect());
        return Ok(Look { seen, root, listing, git: None });
    }
    let admin = Admin::open(path)?;
    if admin.try_resolve("HEAD")?.is_none() {
        return Err(refused("the repository has no commit yet; commit your files first"));
    }
    let db = Database::load(&admin.common, admin.cfg.hash)?;
    let live = Live { keep: |_| false, by_size: |_| false, missing_target: &git::invalid, bytes: BTreeMap::new(), pack_first: true };
    let mut witness = Witness::load(&admin.root, b"", false, true);
    let (view, mut files) = scan_with(&admin, &db, "HEAD", &mut witness, id, Some(live), |_, files, _| Ok(files.clone()))?;
    let mut listing = Listing::new(view.work.iter().map(|(path, leaf)| (path, leaf.mode)));
    for hidden in &view.unreadable {
        listing.files.remove(&hidden.path);
        listing.blocked.insert(hidden.path.clone(), "unreadable".into());
    }
    files.retain(|path, _| !is_own_file(path));
    seen.files = Arc::new(files);
    seen.head = Some(view.head_id.clone());
    Ok(Look { seen, root, listing, git: Some((db, view)) })
}

/// The settings of a policy whose files are all valid.
fn policy(files: &Sources) -> FenceResult<Config> {
    let read = || match law::config(files)? {
        Some(config) => Ok(config),
        None if files.contains_key(FILES[1]) => Policy::load(files).map(|policy| policy.config),
        None => Config::parse(files),
    };
    read().map_err(|e| if e.kind == ErrorKind::UnsupportedOnPlatform { e } else { refused(format!("invalid policy: {}", e.message)) })
}

fn texts(files: Sources) -> FenceResult<BTreeMap<String, String>> {
    let text = |(path, bytes)| Ok((path, String::from_utf8(bytes).map_err(|_| refused("invalid policy: a file is not UTF-8"))?));
    files.into_iter().map(text).collect()
}

pub fn open(root: &Path, lang: &str, purpose: Purpose) -> FenceResult<Session> {
    let not_the_root = || refused("expected repository root");
    let root = root.canonicalize().map_err(|_| not_the_root())?;
    // The form of a path without `\\?\` is the one that every other command uses.
    #[cfg(windows)]
    let root = PathBuf::from(root.to_str().and_then(|path| path.strip_prefix(r"\\?\")).ok_or_else(not_the_root)?);
    let top = discover_git_toplevel(&root).map_err(|e| refused(format!("expected repository root: {}", e.message)))?;
    if top.is_none() && purpose == Purpose::Verify || top.is_some_and(|top| top != root) {
        return Err(not_the_root());
    }
    let Look { seen, root: folder, mut listing, git } = look(&root)?;
    let mut files: Sources = seen.policy.iter().map(|(&path, (_, bytes))| (path.to_owned(), bytes.clone())).collect();
    let mut config = policy(&files)?;
    let mut drift = BTreeSet::new();
    let read: Box<dyn Read> = match git {
        Some((db, view)) if purpose == Purpose::Verify => {
            // Git compares: a checkout can have other line ends than the commit.
            let differs = |path: &&str| view.base.get(*path) != view.work.get(*path) || view.base.contains_key(*path) != files.contains_key(*path);
            if FILES.iter().any(differs) {
                drift.insert("worktree-policy".into());
            }
            listing = Listing::new(view.base.iter().map(|(path, leaf)| (path, leaf.mode)));
            let commit = Commit { db, tree: view.base };
            if FILES.iter().any(|path| commit.tree.get(*path).is_some_and(|leaf| !is_file(leaf.mode))) {
                return Err(refused("unsafe policy path: a policy file of the last commit is a link"));
            }
            files = FILES.iter().zip(commit.read(&FILES)?).filter_map(|(path, bytes)| Some(((*path).to_owned(), bytes?))).collect();
            config = policy(&files)?;
            Box::new(commit)
        }
        _ => Box::new(Disk { root: folder, files: seen.files.clone() }),
    };
    if purpose == Purpose::Write && !(files.contains_key(FILES[0]) && config.languages().contains(lang)) {
        return Err(refused(format!("writing requires an existing config with {lang:?} in `languages`")));
    }
    let session = Session { root, config, texts: texts(files)?, listing, read, head: seen.head.clone(), drift, purpose, seen };
    session.accepted()?;
    Ok(session)
}

impl Session {
    /// A policy that only this clone has may only be changed while it is the one that a person accepted.
    fn accepted(&self) -> FenceResult<()> {
        if self.purpose != Purpose::Write || self.config.mode != "local" {
            return Ok(());
        }
        let is_accepted = match local::Own::read(&Admin::open(&self.root)?)? {
            Some(own) => own.is_as_accepted(),
            None => local::Worktree::open(&self.root)?.verified().is_ok(),
        };
        if is_accepted { Ok(()) } else { Err(refused("the local policy is not the one that a person accepted")) }
    }

    /// Refuses if anything that this session read is different now: `HEAD`, a file, or the policy. Call it before you
    /// show an answer; [`Self::write`] calls it itself, in its last moment.
    pub fn unchanged(&self) -> FenceResult<()> {
        if look(&self.root)?.seen != self.seen {
            return Err(refused("the repository or its policy changed meanwhile; run the command again"));
        }
        self.accepted()
    }

    /// `config.toml` with `tables` behind it, in its own line ends, and what the policy says then. TOML cannot change a
    /// key that is there already, so nothing of the old policy gets another meaning.
    pub fn appended(&self, tables: &str) -> FenceResult<(String, Config)> {
        let old = self.texts.get(FILES[0]).map_or("", String::as_str);
        let newline = if old.contains("\r\n") { "\r\n" } else { "\n" };
        let tables = format!("\n{}\n", tables.trim_end_matches('\n')).replace('\n', newline);
        let text = format!("{old}{tables}");
        let config = self.with(&text).map_err(|_| refused("cannot append without changing existing policy"))?;
        Ok((text, config))
    }

    fn with(&self, config: &str) -> FenceResult<Config> {
        let mut files: Sources = self.texts.iter().map(|(path, text)| (path.clone(), text.clone().into_bytes())).collect();
        files.insert(FILES[0].into(), config.into());
        policy(&files)
    }

    /// Writes `config.toml`, if no file of this session changed. `false` if it already has this text. `inputs` refuses if
    /// something changed that the caller read outside of the repository.
    pub fn write(&self, config: &str, inputs: impl Fn() -> FenceResult<()>) -> FenceResult<bool> {
        if self.purpose != Purpose::Write || !self.drift.is_empty() {
            return Err(refused("publication refused"));
        }
        self.with(config)?;
        let root = anchor(&self.root)?;
        let folder = root.open_child_dir(".goodfence")?;
        if self.texts.get(FILES[0]).is_some_and(|old| old == config) {
            self.unchanged()?;
            inputs()?;
            return Ok(false);
        }
        sys::atomic_write_like(&folder, "config.toml", config.as_bytes(), folder.child_rights("config.toml")?, || {
            // The last moment before the new file takes the place of the old one. Until the disk has the new file, anything
            // can change. The policy comes last, because it is what would be lost.
            self.unchanged()?;
            inputs()?;
            if policy_files(&root)? != self.seen.policy {
                return Err(refused("the policy changed meanwhile; run the command again"));
            }
            self.accepted()
        })?;
        Ok(true)
    }

    /// Ends a run with `--write`: [`Self::write`], and what a person has to know then.
    pub fn close_with(&self, config: &str, mut lines: Vec<String>, inputs: impl Fn() -> FenceResult<()>) -> FenceResult<Answer> {
        let changed = self.write(config, inputs)?;
        lines.push(if changed { "Config updated." } else { "Config already matches." }.into());
        // The policy is in its place, so nothing here may make the run look like a failure.
        let folder = anchor(&self.root).and_then(|root| root.open_child_dir(".goodfence"));
        lines.extend(folder.and_then(|folder| clear_leftovers(&folder, changed.then_some(config.as_bytes()))).unwrap_or_default());
        if changed && self.config.mode == "local" {
            let command = if law::takes(&Sources::from([(FILES[0].to_owned(), config.into())])) { "accept" } else { "attach" };
            lines.push(format!("Only this clone has the policy: look at the change, then accept it with `goodfence {command}`."));
        }
        Ok(Answer { lines, done: true, ..Answer::default() })
    }

    /// Ends a run that writes nothing. `review` is what a person has to look at first.
    pub fn close(&self, mut lines: Vec<String>, review: &BTreeSet<String>, tables: &str) -> FenceResult<Answer> {
        self.unchanged()?;
        lines.extend(review.iter().map(|what| format!("review {what}")));
        let is_complete = review.is_empty();
        lines.push(if !is_complete { "incomplete" } else if self.purpose == Purpose::Verify { "verified" } else { "complete" }.into());
        // A person may paste the text without looking at the exit code.
        let mark = if is_complete { "" } else { "# Partial proposal - review required\n" };
        let tables = if self.purpose == Purpose::Propose { format!("{mark}{tables}\n") } else { String::new() };
        Ok(Answer { lines, tables, code: i32::from(!is_complete), done: false })
    }

    /// A session about files that are not on a disk.
    #[cfg(test)]
    pub fn in_memory(root: PathBuf, config: Config, listing: Listing, read: Box<dyn Read>) -> Self {
        let (texts, seen) = Default::default();
        Self { root, config, texts, listing, read, head: None, drift: BTreeSet::new(), purpose: Purpose::Propose, seen }
    }
}

#[cfg(test)]
pub mod tests;
