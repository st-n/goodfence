#![forbid(unsafe_code)]
use super::*;
use super::convert::Transform;
use super::raw::{BareCr, Raw};
use crate::{lease::witness::Witness, types::{DirEntryMeta, Unreadable}};
use admin::{Admin, Revision, config_error};
use gix_attributes::{
    Search,
    glob::pattern::Case,
    search::{MetadataCollection, Outcome},
};
use index::Index;
use pack::{Batch, Database};

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct View {
    pub base: Tree,
    pub index: Tree,
    pub work: Tree,
    pub raw: BTreeMap<String, Raw>,
    pub base_id: String,
    pub head_id: String,
    pub index_digest: [u8; 32],
    pub controls: [u8; 32],
    /// The rules of files whose stored bytes can differ from the checkout. Filled for live checks only.
    #[serde(skip)]
    pub rules: BTreeMap<String, Transform>,
    /// The target commit of a live check, if it is not the base.
    #[serde(skip)]
    pub moved: Option<Id>,
    /// What a live check had to leave out, one line each.
    #[serde(skip)]
    pub warnings: Vec<String>,
    /// Paths of a live check whose files nobody could read. The index or the target says what they hold.
    #[serde(skip)]
    pub kept: BTreeSet<String>,
    #[serde(skip)]
    pub unreadable: Vec<Unreadable>,
    /// Only a policy with layers relies on the ancestry of the listed entries.
    #[serde(skip)]
    pub layer_issues: Vec<Unreadable>,
}

pub(crate) fn tree(db: &Database, commit: Id) -> Result<Tree> {
    match db.trees.lock().map_err(|_| invalid())?.remove(&commit) {
        Some(known) => Ok(known),
        None => read_tree(db, commit),
    }
}

/// Asks the tree of a commit that the check itself mostly reads next, and keeps it for `tree`.
pub(crate) fn keep_tree<T>(db: &Database, commit: Id, ask: impl FnOnce(&Tree) -> T) -> Result<T> {
    let mut known = db.trees.lock().map_err(|_| invalid())?;
    if let Some(files) = known.get(&commit) {
        return Ok(ask(files));
    }
    let files = read_tree(db, commit)?;
    let answer = ask(&files);
    known.insert(commit, files);
    Ok(answer)
}

fn read_tree(db: &Database, commit: Id) -> Result<Tree> {
    let mut db = db.batch();
    let data = db.get(commit, Kind::Commit)?;
    let root = gix_object::CommitRefIter::from_bytes(&data, commit.kind())
        .tree_id()
        .map_err(|_| invalid())
        .about(|| format!("the commit {commit}"), FSCK)?;
    tree_at(&mut db, root)
}

pub(crate) fn tree_at(db: &mut Batch, root: Id) -> Result<Tree> {
    entries(db, root).about(|| format!("the folder with the ID {root}"), FSCK)
}

fn entries(db: &mut Batch, root: Id) -> Result<Tree> {
    let mut pending = vec![(String::new(), root)];
    let mut result = Tree::new();
    let mut count = 0;
    while let Some((prefix, id)) = pending.pop() {
        let data = db.get(id, Kind::Tree)?;
        let mut names = BTreeSet::new();
        for item in gix_object::TreeRefIter::from_bytes(&data, id.kind()) {
            let e = item.map_err(|_| invalid())?;
            let name = shown(e.filename);
            count += 1;
            if count > 200_000 {
                return Err(undecided("a commit has more than 200,000 files and folders, which is the limit"));
            }
            let path = format!("{prefix}{name}");
            check(path.len() <= 4096)?;
            if name.contains('/') || !names.insert(name.clone()) {
                let what = format!("a folder in Git has the name {name:?}, which is a path or is there twice");
                return Err(FenceError::new(ErrorKind::UnsafePathName, "goodfence-invalid-tree-path", what));
            }
            if e.mode.is_tree() {
                pending.push((format!("{path}/"), e.oid.to_owned()));
            } else {
                result.insert(path, Leaf::new(e.mode.value().into(), e.oid.to_owned())?);
            }
        }
        // The check names one that only some system cannot store.
        custody::paths::unportable(names.iter().map(|n| &**n).filter(|name| !is_odd(name)))?;
    }
    // Each complete sibling set above was checked, including empty
    // directories. A tree component cannot contain a separator, and we
    // reject duplicate entries even when one is a directory.
    Ok(result)
}

pub(crate) type Controls = BTreeMap<String, Vec<u8>>;
type Files = BTreeMap<String, FileIdentity>;

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn attrs(db: &Database, files: &Tree, hash: Hash) -> Result<Controls> {
    let mut db = db.batch();
    files
        .iter()
        // Git follows no link here.
        .filter(|(p, e)| basename(p) == ".gitattributes" && matches!(e.mode, 0o100644 | 0o100755))
        .map(|(path, e)| {
            let data = match db.get(oid(e.oid.as_bytes(), hash)?, Kind::Blob) {
                Err(e) if e.code == TOO_LARGE => Err(invalid()),
                read => read.and_then(|data| check(data.len() <= 1 << 20).map(|()| data)),
            };
            let data = data.about(|| format!("`{path}`"), "make the file smaller than 1 MiB")?;
            Ok((path.clone(), data))
        })
        .collect()
}

fn monitored(path: &str) -> bool {
    let lower = path.to_lowercase();
    let file = basename(&lower);
    lower.starts_with(".goodfence/")
        || matches!(
            file,
            "cargo.toml" | "cargo.lock" | "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "uv.lock"
        )
        || file.rsplit_once('.').is_some_and(|(_, ext)| {
            matches!(
                ext,
                "py" | "rs"
                    | "c"
                    | "cc"
                    | "cpp"
                    | "cxx"
                    | "h"
                    | "hh"
                    | "hpp"
                    | "cs"
                    | "swift"
                    | "kt"
                    | "kts"
                    | "js"
                    | "jsx"
                    | "ts"
                    | "tsx"
                    | "mjs"
                    | "cjs"
                    | "mts"
                    | "cts"
                    | "wgsl"
                    | "wesl"
                    | "hlsl"
                    | "hlsli"
                    | "ush"
                    | "usf"
                    | "fxh"
                    | "cginc"
                    | "compute"
                    | "gdshader"
                    | "gdshaderinc"
                    | "sh"
                    | "bash"
                    | "ps1"
                    | "psm1"
                    | "psd1"
            )
        })
}

#[test]
fn monitors_script_and_manifest_attributes() {
    for ext in ["sh", "bash", "ps1", "psm1", "psd1"] {
        let path = format!("src/app.{ext}");
        assert!(monitored(&path) && monitored(&path.to_uppercase()));
    }
    assert!(!monitored("assets/art.png"));
}

struct Attributes(Search, MetadataCollection, bool);

impl Attributes {
    /// `user` holds the attributes from outside of the repository. A later file counts more.
    fn new(user: &[Vec<u8>], controls: &Controls, info: &[u8]) -> Result<Self> {
        let mut metadata = MetadataCollection::default();
        let mut search = Search::default();
        if controls.is_empty() && info.is_empty() && user.iter().all(Vec::is_empty) {
            return Ok(Self(search, metadata, false));
        }
        search
            .add_patterns_buffer(
                b"[attr]binary -diff -merge -text",
                "builtin".into(),
                None,
                &mut metadata,
                true,
            )
            .map_err(|_| config_error())?;
        let mut attr_files: Vec<(&str, &[u8])> = controls
            .iter()
            .filter(|(p, _)| basename(p) == ".gitattributes")
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        attr_files.sort_by_key(|&(p, _)| (p.bytes().filter(|&b| b == b'/').count(), p));
        let user = user.iter().map(|bytes| ("user", bytes.as_slice()));
        for (path, bytes) in user.chain(attr_files).chain([("attributes", info)]) {
            search
                .add_patterns_buffer(
                    &attribute_lines(bytes),
                    on_disk(Path::new(""), path),
                    Some(Path::new("")),
                    &mut metadata,
                    !path.contains('/'),
                )
                .map_err(|_| config_error())?;
        }
        Ok(Self(search, metadata, true))
    }

    fn rules(&self, path: &str, case: Case, autocrlf: bool, scope: Scope) -> Result<Transform> {
        if !self.2 {
            return Ok(Transform {
                auto: autocrlf,
                binary: !autocrlf,
                ..Default::default()
            });
        }
        let mut out = Outcome::default();
        out.initialize(&self.1);
        self.0
            .pattern_matching_relative_path((&*raw_name(path)).into(), case, Some(false), &mut out);
        let mut rule = Transform::default();
        let (mut text, mut crlf, mut eol) = (None, None, false);
        for m in out.iter() {
            let assignment = m.assignment.to_string();
            let (name, value) = assignment.split_once('=').unwrap_or((&assignment, ""));
            match assignment.as_str() {
                _ if scope == Scope::Audit && !matches!(name, "filter" | "working-tree-encoding") => (),
                "text" | "text=input" => text = Some(LineEnds::Text),
                "-text" => text = Some(LineEnds::Keep),
                "text=auto" => text = Some(LineEnds::Auto),
                "crlf" | "crlf=input" => crlf = Some(LineEnds::Text),
                "-crlf" => crlf = Some(LineEnds::Keep),
                "crlf=auto" => crlf = Some(LineEnds::Auto),
                "eol=lf" | "eol=crlf" => eol = true,
                "filter=lfs" if !monitored(path) => rule.lfs = true,
                _ if scope != Scope::Lease && matches!(name, "filter" | "working-tree-encoding") => {
                    if monitored(path) {
                        return Err(attribute_error(name, path));
                    }
                    if name == "filter" || value.is_empty() {
                        rule.opaque = true;
                    } else {
                        rule.encoding = Some(value.to_owned());
                    }
                }
                "ident" if scope != Scope::Lease => rule.ident = true,
                _ if scope != Scope::Lease && name == "merge" => (), // Only a merge reads it.
                s if s.starts_with("merge=")
                    && !matches!(s, "merge=text" | "merge=binary" | "merge=union") =>
                {
                    return Err(attribute_error(name, path));
                }
                s if s.starts_with("filter=")
                    || s.starts_with("working-tree-encoding=")
                    || matches!(s, "filter" | "working-tree-encoding" | "ident") =>
                {
                    return Err(attribute_error(name, path));
                }
                _ => (),
            }
        }
        // The order of Git's `convert_attrs`: `text` counts more than its old name `crlf`, and a line end makes a text.
        let ends = match text.or(crlf) {
            None if eol => LineEnds::Text,
            None if autocrlf => LineEnds::Auto,
            None => LineEnds::Keep,
            Some(ends) => ends,
        };
        rule.auto = ends == LineEnds::Auto;
        rule.text = ends == LineEnds::Text;
        rule.binary = ends == LineEnds::Keep;
        Ok(rule)
    }
}

/// Whether these `.gitattributes` alone call a file binary: Git shows no lines of it and changes none of its line ends.
pub(crate) fn is_binary_by(files: &Controls, path: &str) -> Result<bool> {
    let Attributes(search, names, _) = Attributes::new(&[], files, b"")?;
    let mut out = Outcome::default();
    out.initialize(&names);
    search.pattern_matching_relative_path(path.into(), Case::Sensitive, Some(false), &mut out);
    let unset = |name: &str| out.iter().any(|found| found.assignment.to_string() == name);
    Ok(unset("-text") && unset("-diff"))
}

#[derive(Clone, Copy, PartialEq)]
enum LineEnds {
    Keep,
    Auto,
    Text,
}

/// Who asks for the rules of a path.
#[derive(Clone, Copy, PartialEq)]
enum Scope {
    /// A lease proves that nothing else changed, so it refuses every rule it cannot replay.
    Lease,
    /// A live check follows Git as far as a file outside the monitored set allows.
    Live,
    /// Committed trees: only the rules that hide the text of a monitored file matter.
    Audit,
}

fn attribute_error(name: &str, path: &str) -> FenceError {
    let message = format!("unsupported {name} attribute for `{path}`");
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-lease-invalid", message)
}

fn case_of(admin: &Admin) -> Case {
    if admin.cfg.case_fold { Case::Fold } else { Case::Sensitive }
}

pub(crate) fn audit(admin: &Admin, db: &Database, files: &Tree) -> Result<()> {
    for controls in readings(attrs(db, files, admin.cfg.hash)?) {
        let attributes = Attributes::new(&[], &controls, &admin.info_attrs)?;
        for path in files.keys().filter(|p| monitored(p)) {
            attributes.rules(path, case_of(admin), false, Scope::Audit)?;
        }
    }
    Ok(())
}

/// The same for the files of a change. Neither may a change begin to give the settings of the checks such a rule: the tools
/// would read another text than the one judged here. An old rule stops nobody.
pub(crate) fn audit_change(admin: &Admin, db: &Database, [old, new]: [&Tree; 2], is_setting: fn(&str) -> bool) -> Result<()> {
    audit(admin, db, new)?;
    let (before, after) = (attrs(db, old, admin.cfg.hash)?, attrs(db, new, admin.cfg.hash)?);
    if before == after {
        return Ok(());
    }
    let before = Attributes::new(&[], &before, b"")?;
    let is_changed = |rules: &Attributes, path| {
        rules.rules(path, case_of(admin), false, Scope::Audit).map(|rule| rule.lfs || rule.opaque || rule.encoding.is_some())
    };
    for after in readings(after) {
        let after = Attributes::new(&[], &after, b"")?;
        for path in new.keys().filter(|path| is_setting(path)) {
            if is_changed(&after, path)? && !is_changed(&before, path)? {
                return Err(attribute_error("filter or working-tree-encoding", path));
            }
        }
    }
    Ok(())
}

struct Walk {
    control_ids: Files,
    files: Files,
    controls: Controls,
    links: Tree,
    symlinks: BTreeMap<String, Vec<u8>>,
    kept: Tree,
    unreadable: Vec<Unreadable>,
    layer_issues: Vec<Unreadable>,
}

/// What a live walk compares with, to tell a change from a state that the target already has.
struct Known<'a> {
    base: &'a Tree,
    /// The folders in `.gitmodules`.
    modules: BTreeSet<String>,
}

fn below<'a>(files: &'a Tree, folder: &'a str) -> impl Iterator<Item = (&'a String, &'a Leaf)> {
    files.range(folder.to_owned()..).take_while(move |(path, _)| path.starts_with(folder))
}

fn submodules(root: &Dir) -> Result<BTreeSet<String>> {
    let bytes = optional(root, ".gitmodules", 1 << 20)?.unwrap_or_default();
    let file = gix_config::File::from_bytes_no_includes(&bytes, gix_config::file::Metadata::api(), Default::default())
        .map_err(|_| undecided("Git cannot read `.gitmodules`: repair the file"))?;
    let rows = file.sections().filter(|s| s.header().name().eq_ignore_ascii_case(b"submodule"));
    Ok(rows.flat_map(|s| s.body().values("path")).map(|path| String::from_utf8_lossy(&path).into_owned()).collect())
}

/// Why the user cannot open this path now, if it is there. Then Git goes on without it, and a live check says so.
fn denied(path: &Path) -> Option<&'static str> {
    let result = if path.is_dir() { std::fs::read_dir(path).map(drop) } else { std::fs::File::open(path).map(drop) };
    let error = result.err()?;
    // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION
    if cfg!(windows) && matches!(error.raw_os_error(), Some(32 | 33)) {
        return Some(HELD);
    }
    (error.kind() == std::io::ErrorKind::PermissionDenied).then_some(DENIED)
}

pub(crate) const DENIED: &str = "you may not read it: change its permissions";
const NO_FILE: &str = "this system has no file of its own for such a name, so only what Git has stored is checked: rename it";

/// Of the byte order marks, Git skips only that of UTF-8. The pattern library skips others too, but only in front.
fn without_mark(bytes: &[u8]) -> Vec<u8> {
    [b"#\n", bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)].concat()
}

// Git ends the last line of an ignore file itself, so a CR there is part of the line end.
fn ignore_lines(ignore: &[u8]) -> Vec<u8> {
    let lines = without_mark(ignore);
    lines.split(|&b| b == b'\n').flat_map(|line| [until_zero(line), b"\n"].concat()).collect()
}

/// For Git, a zero byte ends the line. A CR before it belongs to the pattern, which then matches no name we accept.
fn until_zero(line: &[u8]) -> &[u8] {
    match line.iter().position(|&b| b == 0) {
        Some(end) if line[..end].ends_with(b"\r") => b"",
        Some(end) => &line[..end],
        None => line,
    }
}

/// Git takes the CR of a line end away from a file of the work folder, and not from one that it has stored. If that decides
/// whether a line is too long, a commit is asked both ways.
fn readings(files: Controls) -> Vec<Controls> {
    let is_open = |line: &[u8]| line.len() == 2049 && line.ends_with(b"\r\n");
    let stored = |bytes: &Vec<u8>| {
        let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        bytes.split_inclusive(|&b| b == b'\n').filter(|line| !is_open(line)).flatten().copied().collect()
    };
    let stored: Controls = files.iter().map(|(path, bytes)| (path.clone(), stored(bytes))).collect();
    if stored == files { vec![files] } else { vec![files, stored] }
}

/// As in Git, a line that is not valid counts for nothing: a negative pattern, a wrong name, more than 2 KiB.
fn attribute_lines(bytes: &[u8]) -> Vec<u8> {
    let valid = |line: &[u8]| {
        line.len() < 2048
            && gix_attributes::parse(line).all(|row| row.is_ok_and(|(_, mut values, _)| values.all(|v| v.is_ok())))
    };
    let bytes = without_mark(bytes);
    let ends = bytes.split(|&b| b == b'\n').map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let lines = ends.map(until_zero).filter(|line| valid(line));
    lines.flat_map(|line| [line, b"\n"].concat()).collect()
}

/// Whether a file that is not tracked is ignored, for generated input. `files` are ordered from the top down.
#[cfg(test)]
pub(super) fn ignored_file(files: &[(String, &[u8])], path: &str) -> bool {
    let mut search = gix_ignore::Search::default();
    let ends = path.match_indices('/').map(|(at, _)| at).chain([path.len()]);
    let mut excluded = false;
    for end in ends {
        let part = &path[..end];
        excluded = excluded || matches_ignore(&search, part, end < path.len(), Case::Sensitive);
        for (file, bytes) in files.iter().filter(|(file, _)| file.strip_suffix("/.gitignore") == Some(part) && !excluded) {
            add_ignores(&mut search, bytes, file, Some(Path::new(""))).unwrap();
        }
    }
    excluded
}

#[cfg(test)]
pub(super) fn stored(files: &Controls, path: &str, autocrlf: bool, bytes: &[u8]) -> Result<Vec<u8>> {
    let rules = Attributes::new(&[], files, b"")?.rules(path, Case::Sensitive, autocrlf, Scope::Live)?;
    rules.clean(bytes, || Ok(Vec::new()))
}

/// Git leaves out the files of another repository, so an agent could work there unseen.
const INSIDE: [&str; 2] = [
    "it is a Git repository of its own, so its files are not checked: ask the owner to move it, to ignore it or to make it a submodule",
    "it is a Git repository of its own and no submodule, so its files are not checked: move it away, or use `git submodule add`",
];

/// Whose files are checked there.
pub(crate) const LINKED: &str = "it is another worktree of this repository: add it to .gitignore or .git/info/exclude";

/// Whether these files belong to another checkout, by what the walk has seen there.
pub(crate) fn is_elsewhere(found: &Unreadable) -> bool {
    found.reason == LINKED || INSIDE.contains(&found.reason.as_str())
}

/// Whether there is anything but folders and Git data.
fn holds_files(dir: &Dir) -> Result<bool> {
    for e in dir.read_dir_entries()? {
        if e.raw_name != b".git" && (e.kind != EntryKind::Dir || holds_files(&dir.open_child_dir(utf(&e.raw_name)?)?)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Git's own test: a file with a pointer, or a folder with the parts of a Git directory.
fn is_checkout(dir: &Dir, kind: EntryKind) -> bool {
    kind == EntryKind::File
        || dir.open_child_dir(".git").is_ok_and(|git| {
            ["HEAD", "objects", "refs"].iter().all(|name| entry(&git, name).is_ok_and(|e| e.is_some()))
        })
}

/// `path` is one from `shown`, as `source` is below.
pub(crate) fn matches_ignore(search: &gix_ignore::Search, path: &str, directory: bool, case: Case) -> bool {
    search
        .pattern_matching_relative_path((&*raw_name(path)).into(), Some(directory), case)
        .is_some_and(|m| !m.pattern.is_negative())
}

pub(crate) fn add_ignores(search: &mut gix_ignore::Search, bytes: &[u8], source: &str, root: Option<&Path>) -> Result<()> {
    search
        .add_patterns_buffer(&ignore_lines(bytes), on_disk(Path::new(""), source), root, Default::default())
        .map_err(|_| config_error())
}

/// The name that Git on macOS takes for a file: each accent joined with the letter before it, in the order of the disk.
/// Unlike NFC, this neither sorts the accents nor replaces a letter that has a second code.
pub(super) fn precomposed(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match out.chars().next_back().and_then(|last| unicode_normalization::char::compose(last, c)) {
            Some(joined) => {
                out.pop();
                out.push(joined);
            }
            None => out.push(c),
        }
    }
    out
}

/// Git on macOS works with these names, and the disk finds a file by either form.
fn precompose(mut entries: Vec<DirEntryMeta>) -> Vec<DirEntryMeta> {
    for e in entries.iter_mut().filter(|e| !e.raw_name.is_ascii()) {
        if let Ok(name) = str::from_utf8(&e.raw_name) {
            e.raw_name = precomposed(name).into_bytes();
        }
    }
    entries
}

/// Where names differ in case only, Git goes on with the one in the index after a rename on the disk. The disk itself says
/// whether both names lead to one file, so a second file beside a tracked one keeps its own name.
fn names_of_index(dir: &Dir, prefix: &str, tracked: &Tree, mut entries: Vec<DirEntryMeta>) -> Vec<DirEntryMeta> {
    let here = || below(tracked, prefix).map(|(path, _)| path[prefix.len()..].split('/').next().unwrap_or_default());
    let is_tracked = |name: &str| {
        let path = format!("{prefix}{name}");
        tracked.contains_key(&path) || below(tracked, &format!("{path}/")).next().is_some()
    };
    let mut known = None;
    for e in &mut entries {
        let Ok(name) = str::from_utf8(&e.raw_name) else { continue };
        if is_tracked(name) {
            continue;
        }
        let known = known.get_or_insert_with(|| here().map(|name| (name.to_ascii_lowercase(), name)).collect::<BTreeMap<_, _>>());
        if let Some(other) = known.get(&name.to_ascii_lowercase())
            && let Ok(Some(same)) = dir.lookup_child(other)
            && (same.identity.volume_id, same.identity.file_id) == (e.identity.volume_id, e.identity.file_id)
        {
            e.raw_name = other.as_bytes().to_vec();
        }
    }
    entries
}

fn walk(
    a: &Admin,
    idx: &Index,
    cache: &mut Witness,
    previous: Option<&Walk>,
    case: Case,
    user: &[u8],
    known: Option<&Known>,
) -> Result<Walk> {
    let scope = if known.is_some() { Scope::Live } else { Scope::Lease };
    #[cfg(unix)]
    let user_id = crate::sys::current_euid();
    let mut layer_issues = Vec::new();
    let (mut kept, mut unreadable) = (Tree::new(), Vec::new());
    let mut ignores = gix_ignore::Search::default();
    // Of two patterns that match, the later one counts.
    add_ignores(&mut ignores, user, "user", None)?;
    add_ignores(&mut ignores, &a.excludes, "exclude", None)?;
    // Unvisited siblings hold names only. Open handles are bounded by depth.
    let mut stack = Vec::new();
    let mut current = (None, String::new(), false);
    #[cfg(windows)]
    let mut buffer = Box::new([0u64; 8192]);
    let mut files = Files::new();
    let mut controls = Controls::new();
    let mut control_ids = Files::new();
    let mut links = Tree::new();
    let mut symlinks = BTreeMap::new();
    let mut total = 0;
    'walk: loop {
        let (owned, prefix, mut excluded) = current;
        let dir = owned.as_ref().unwrap_or(&a.root);
        let mut children = Vec::new();
        #[cfg(windows)]
        let entries = dir.read_dir_entries_with_buf(&mut buffer)?;
        #[cfg(unix)]
        let entries = dir.read_dir_entries()?;
        let entries = if cfg!(target_os = "macos") && a.cfg.precompose { precompose(entries) } else { entries };
        let entries = if case == Case::Fold { names_of_index(dir, &prefix, &idx.files, entries) } else { entries };
        // A live check names what is wrong with a name and goes on. A lease takes only names that every system can store.
        if known.is_none() {
            let siblings = entries.iter().filter(|e| e.raw_name != b".git").map(|e| {
                let name = || shown(&e.raw_name);
                str::from_utf8(&e.raw_name).map_err(|_| undecided(format!("the name of `{prefix}{}` is not UTF-8: rename the file", name())))
            });
            custody::paths::validate_siblings(siblings.collect::<Result<Vec<_>>>()?)?;
        }
        total += entries.len();
        check(prefix.len() <= 4096).about(|| format!("`{prefix}`"), "the path is longer than 4,096 bytes; shorten it")?;
        if total > 250_000 {
            return Err(undecided("more than 250,000 files and folders: add generated folders to .gitignore"));
        }
        // Below a tracked file, Git only skips the `.git` entry.
        let nested = !prefix.is_empty() && below(&idx.files, &prefix).next().is_none() && entries.iter().any(|e| e.raw_name == b".git" && is_checkout(dir, e.kind));
        if nested {
            let Some(known) = known else {
                return Err(undecided(format!(
                    "`{prefix}` is another Git checkout: add it to .gitignore or .git/info/exclude, or move it away",
                )));
            };
            // Of such a folder, Git reports only what it already tracks.
            if !excluded && holds_files(dir).unwrap_or(true) {
                let linked = dir.canonical_root_key().is_ok_and(|key| a.forbidden.contains(&key));
                let reason = if linked {
                    LINKED
                } else {
                    INSIDE[0]
                };
                let new = !linked && known.base.get(prefix.trim_end_matches('/')).is_none_or(|leaf| leaf.mode != LINK);
                unreadable.push(Unreadable { path: prefix.trim_end_matches('/').into(), kind: EntryKind::Dir, reason: reason.into(), new });
            }
            excluded = true;
        }
        if !excluded && let Some(bytes) = idx.rules.get(&format!("{prefix}.gitignore"))
            && !entries.iter().any(|e| e.raw_name == b".gitignore")
        {
            add_ignores(&mut ignores, bytes, &format!("{prefix}.gitignore"), Some(Path::new("")))?;
        }
        for name in [".gitignore", ".gitattributes"] {
            if let Some(meta) = entries.iter().find(|e| e.raw_name == name.as_bytes()) {
                let path = format!("{prefix}{name}");
                let identity = identity_now(dir, meta)?;
                let regular = meta.kind == EntryKind::File;
                let bytes = match previous {
                    _ if !regular => None,
                    // Without its bytes in the first walk, it could not be read then.
                    Some(prev) => {
                        let bytes = prev.controls.get(&path);
                        check(bytes.is_some() || known.is_some()).map_err(|_| churn())?;
                        bytes.cloned()
                    }
                    None => match cache.control(dir, &path, identity, idx.stable(&path, identity)) {
                        Ok(bytes) => Some(bytes),
                        Err(_) if known.is_some() && denied(&on_disk(&a.path, &path)).is_some() => None,
                        Err(e) => return Err(e),
                    },
                };
                let Some(bytes) = bytes else {
                    let Some(known) = known else {
                        return Err(undecided(format!("`{path}` is not a regular file: replace it with one")));
                    };
                    // Git goes on without its rules. If it ignores the file too, nothing further on names it.
                    let hidden = regular && !idx.files.contains_key(&path) && matches_ignore(&ignores, &path, false, case);
                    if !excluded && (hidden || !regular) {
                        let before = known.base.get(&path);
                        let new = if hidden { before.is_some() } else { before.is_none_or(|leaf| leaf.mode != 0o120000) };
                        let reason = if hidden { denied(&on_disk(&a.path, &path)).unwrap_or(DENIED) } else { "it is not a regular file, so its rules do not count: replace it with one" };
                        unreadable.push(Unreadable { path, kind: meta.kind, reason: reason.into(), new });
                    }
                    continue;
                };
                if name == ".gitignore" && !excluded {
                    add_ignores(&mut ignores, &bytes, &path, Some(Path::new("")))?;
                }
                control_ids.insert(path.clone(), identity);
                controls.insert(path, bytes);
            }
        }
        for e in entries {
            if e.raw_name == b".git" {
                continue;
            }
            let name = &*shown(&e.raw_name);
            let path = format!("{prefix}{name}");
            let directory = e.kind == EntryKind::Dir;
            let ignored = excluded || matches_ignore(&ignores, &path, directory, case);
            let tracked = idx.files.get(&path);
            let sub = format!("{path}/");
            if let Some(known) = known {
                // On Windows, a colon or the name of a device leads to something else than this file.
                let odd = is_odd(&path) || custody::paths::validate_single_component(name).is_err();
                let module = tracked.filter(|leaf| directory && leaf.mode == LINK);
                let is_shut = || directory && matches!(open_dir(dir, name), Err(e) if e.kind == ErrorKind::UnsafePathName);
                // What is in a folder is named file by file, so a new one below an old name is a new one.
                if odd && (!directory || module.is_some() || is_shut()) {
                    let tracked_below = directory && below(&idx.files, &sub).next().is_some();
                    if ignored && tracked.is_none() && !tracked_below {
                        continue;
                    }
                    let same = match (module, tracked) {
                        // Where nobody can say which commit is checked out, the one in the index counts.
                        (Some(leaf), _) => known.base.get(&path) == Some(leaf) && a.submodule(&path, leaf, false).map_or(true, |head| head == *leaf),
                        (None, Some(leaf)) => idx.unchanged(&path, e.identity) && known.base.get(&path) == Some(leaf),
                        (None, None) => directory && below(known.base, &sub).next().is_some(),
                    };
                    let reason = if is_odd(&path) && (!directory || module.is_some()) { ODD_NAME } else { NO_FILE };
                    kept.extend(tracked.map(|leaf| (path.clone(), leaf.clone())));
                    kept.extend(below(&idx.files, &sub).map(|(p, leaf)| (p.clone(), leaf.clone())));
                    unreadable.push(Unreadable { path, kind: e.kind, reason: reason.into(), new: !same });
                    continue;
                }
                if ignored && tracked.is_none() && !directory && monitored(&path) && known.base.contains_key(&path) {
                    let reason = "it was taken out of Git, but it is still here, and a rule ignores it: delete it or the rule";
                    unreadable.push(Unreadable { path, kind: e.kind, reason: reason.into(), new: true });
                    continue;
                }
            }
            if directory {
                if let Some(link) = tracked.filter(|l| l.mode == LINK) {
                    if let Some(known) = known
                        && !known.modules.contains(&path)
                        && dir.open_child_dir(name).is_ok_and(|d| entry(&d, ".git").is_ok_and(|e| e.is_some()))
                    {
                        let reason = INSIDE[1];
                        let new = known.base.get(&path).is_none_or(|leaf| leaf.mode != LINK);
                        unreadable.push(Unreadable { path: path.clone(), kind: EntryKind::Dir, reason: reason.into(), new });
                    }
                    links.insert(path.clone(), a.submodule(&path, link, scope == Scope::Lease)?);
                    files.insert(path, e.identity);
                    continue;
                }
                let has_files = |tree: &Tree| below(tree, &sub).next().is_some();
                if !ignored || has_files(&idx.files) || known.is_some_and(|k| has_files(k.base)) {
                    children.push((name.to_owned(), sub, ignored));
                }
            } else if !ignored || tracked.is_some() {
                let identity = identity_now(dir, &e)?;
                match e.kind {
                    // The index alone says that it is a link, and Git stores it as one again.
                    EntryKind::File if idx.plain_links && tracked.is_some_and(|leaf| leaf.mode == 0o120000) => {
                        symlinks.insert(path.clone(), read(dir, name, Some(&identity), MAX as u64)?.0);
                    }
                    EntryKind::File => {}
                    EntryKind::Symlink => {
                        let target = read_link(dir, name).map_err(|e| match e.code {
                            "goodfence-abs-symlink" => undecided(format!(
                                "`{path}` is a link with a full path, and goodfence reads only relative ones on Windows: make it relative or remove it",
                            )),
                            _ => e,
                        })?;
                        check(dir.stat_child(name)?.identity == e.identity)?;
                        if scope == Scope::Lease {
                            custody::paths::reject_absolute_link(utf(&target)?)?;
                        }
                        symlinks.insert(path.clone(), target);
                    }
                    // Git does not list a socket or a pipe.
                    EntryKind::Special if scope == Scope::Live => {
                        if tracked.is_some() {
                            let reason = "a socket, a pipe or a device has taken the place of the file: restore the file";
                            unreadable.push(Unreadable { path, kind: e.kind, reason: reason.into(), new: true });
                        }
                        continue;
                    }
                    EntryKind::ReparseMountPoint => {
                        return Err(undecided(format!(
                            "`{path}` is a junction, and Git takes in the folder behind it as if it were here: add it to .gitignore or remove it",
                        )));
                    }
                    _ => {
                        return Err(undecided(format!(
                            "`{path}` is neither a file, a folder nor a link: add it to .gitignore or remove it",
                        )));
                    }
                }
                files.insert(path, identity);
            }
        }
        let keep = if stack.len() < 64 { owned } else { None };
        stack.push((keep, children));
        while !stack.is_empty() {
            let depth = stack.len();
            let (parent, pending) = stack.last_mut().unwrap();
            if let Some((name, sub, ignored)) = pending.pop() {
                let child = match parent.as_ref() {
                    Some(p) => open_dir(p, &name),
                    None if depth == 1 => open_dir(&a.root, &name),
                    None => descend(&a.root, sub.trim_end_matches('/')),
                };
                let child = match (child, known) {
                    (Ok(child), _) => child,
                    (Err(_), Some(_)) if let Some(reason) = denied(&on_disk(&a.path, &sub)) => {
                        // For Git, the files that it tracks there are deleted. That would be a wrong answer here.
                        kept.extend(below(&idx.files, &sub).map(|(p, leaf)| (p.clone(), leaf.clone())));
                        // Nobody sees whether a file behind the closed door is still the old one.
                        unreadable.push(Unreadable { path: sub.trim_end_matches('/').into(), kind: EntryKind::Dir, reason: reason.into(), new: true });
                        continue;
                    }
                    (Err(e), _) => {
                        return Err(match parent.as_ref().or((depth == 1).then_some(&a.root)) {
                            Some(at) => gone(at, &name, e),
                            None => e,
                        });
                    }
                };
                #[cfg(unix)]
                if known.is_some() && sub != ".goodfence/" && let Err(e) = child.trusted_for(user_id) {
                    layer_issues.push(Unreadable {
                        path: sub.trim_end_matches('/').into(), kind: EntryKind::Dir, reason: e.message, new: true,
                    });
                }
                current = (Some(child), sub, ignored);
                continue 'walk;
            }
            stack.pop();
        }
        break;
    }
    // Git on Windows lists no file with a colon, and a disk that takes two names for one lists only one of them. The other
    // file is not deleted.
    for (path, leaf) in idx.files.iter().filter(|(path, _)| !files.contains_key(*path) && !is_odd(path)) {
        let Some(known) = known.filter(|_| !kept.contains_key(path) && !links.contains_key(path)) else { continue };
        let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
        let has_no_place = || path.split('/').any(|part| custody::paths::validate_single_component(part).is_err());
        let is_unlisted = || {
            let found = if folder.is_empty() { a.root.lookup_child(name) } else { descend(&a.root, folder).and_then(|dir| dir.lookup_child(name)) };
            matches!(found, Ok(Some(e)) if e.kind == EntryKind::File)
        };
        if has_no_place() || case == Case::Fold && is_unlisted() {
            kept.insert(path.clone(), leaf.clone());
            unreadable.push(Unreadable { path: path.clone(), kind: EntryKind::File, reason: NO_FILE.into(), new: known.base.get(path) != Some(leaf) });
        }
    }
    // Each component and folded sibling set (including ignored names)
    // was checked at enumeration, before descent.
    // A link is data for Git and is never followed, so a live check takes any target.
    // A lease only accepts links to regular files observed by the same no-follow walk.
    // Leading '..' may climb within the checkout, never past its root.
    for (path, target) in symlinks.iter().filter(|_| scope == Scope::Lease) {
        // `lib/`, `.`, `..` and `a//b` name no file by themselves, so the person learns which link it is.
        let refuse = || {
            FenceError::new(ErrorKind::UnsafeConfig, "goodfence-link", format!(
                "the link `{path}` points to a folder or to something that is not in Git, and goodfence cannot follow it; \
                 put a copy in its place, or remove it"
            ))
        };
        let mut parent = Path::new(path).parent().ok_or_else(invalid)?;
        let mut tail = utf(target)?;
        while let Some((first, rest)) = tail.split_once('/') {
            match first {
                "." => {}
                ".." => parent = parent.parent().ok_or_else(refuse)?,
                _ => break,
            }
            tail = rest;
        }
        if tail.split('/').any(|part| custody::validate_repo_path_component(part).is_err()) {
            return Err(refuse());
        }
        let resolved = if parent.as_os_str().is_empty() {
            tail.to_owned()
        } else {
            format!("{}/{tail}", parent.to_str().ok_or_else(invalid)?)
        };
        if !files.get(&resolved).is_some_and(|id| matches!(id.mode, 0o100644 | 0o100755)) {
            return Err(refuse());
        }
    }
    let linked_targets: Vec<String> = symlinks
        .iter()
        .filter_map(|(path, target)| {
            let tail = std::str::from_utf8(target).ok()?;
            if tail.starts_with('/') || tail.contains([':', '\\']) {
                return None;
            }
            let mut parts: Vec<&str> = Path::new(path).parent()?.to_str()?.split('/').filter(|p| !p.is_empty()).collect();
            for part in tail.split('/') {
                match part {
                    "" | "." => {}
                    ".." => { parts.pop()?; }
                    _ => parts.push(part),
                }
            }
            Some(parts.join("/"))
        })
        .collect();
    layer_issues.retain(|issue: &Unreadable| {
        let prefix = format!("{}/", issue.path);
        files.range(prefix.clone()..).next().is_some_and(|(path, _)| path.starts_with(&prefix))
            || below(&idx.files, &prefix).next().is_some()
            || known.is_some_and(|known| below(known.base, &prefix).next().is_some())
            || symlinks.range(prefix.clone()..).next().is_some_and(|(path, _)| path.starts_with(&prefix))
            || below(&kept, &prefix).next().is_some()
            || below(&links, &prefix).next().is_some()
            || linked_targets.iter().any(|target| target == &issue.path || target.starts_with(&prefix))
    });
    Ok(Walk {
        layer_issues,
        files,
        control_ids,
        controls,
        links,
        symlinks,
        kept,
        unreadable,
    })
}

// Only live advisory checks can defer clean reads. The consumer must
// resolve every deferred OID (or read its pinned file) before walk two.
pub(crate) struct Live<'a> {
    pub keep: fn(&str) -> bool,
    /// Kept files that may be too large to read. Whoever needs one says so.
    pub by_size: fn(&str) -> bool,
    pub missing_target: &'a dyn Fn() -> FenceError,
    pub bytes: BTreeMap<String, Vec<u8>>,
    pub pack_first: bool,
}

pub(crate) fn scan(a: &Admin, spec: &str, cache: &mut Witness, lease_id: FileIdentity) -> Result<View> {
    a.vet_lease()?;
    let db = Database::load(&a.common, a.cfg.hash)?;
    scan_with(a, &db, spec, cache, lease_id, None, |_, _, _| Ok(())).map(|(view, _)| view)
}

/// The object that Git would store for a file with these bytes.
fn stored_id(rules: &Transform, bytes: &[u8], indexed: Option<&Leaf>, batch: &mut Batch, hash: Hash) -> Result<Id> {
    let clean = rules.clean(bytes, || match indexed {
        Some(e) => batch.get(oid(e.oid.as_bytes(), hash)?, Kind::Blob),
        None => Ok(Vec::new()),
    })?;
    gix_object::compute_hash(hash, Kind::Blob, &clean).map_err(|_| invalid())
}

/// The same for one file on disk, by the settings and attributes that a live check follows.
pub(crate) fn would_store(a: &Admin, batch: &mut Batch, index: &Index, path: &str, bytes: &[u8]) -> Result<Id> {
    let hash = a.cfg.hash;
    let user = user::settings(a)?;
    let mut cfg = a.cfg.clone();
    user.apply(&mut cfg);
    let case = if cfg.case_fold { Case::Fold } else { Case::Sensitive };
    let mut controls = Controls::new();
    for folder in [""].into_iter().chain(path.match_indices('/').map(|(at, _)| &path[..=at])) {
        let name = format!("{folder}.gitattributes");
        // As in Git, the index stands in for a file that is not on disk.
        let staged = index.files.get(&name).filter(|leaf| matches!(leaf.mode, 0o100644 | 0o100755));
        let rows = match (optional(&a.root, &name, 1 << 20)?, staged) {
            (Some(rows), _) => rows,
            (None, Some(leaf)) => batch.get(oid(leaf.oid.as_bytes(), hash)?, Kind::Blob)?,
            (None, None) => continue,
        };
        controls.insert(name, rows);
    }
    let attributes = Attributes::new(&user.attributes, &controls, &a.info_attrs)?;
    let rules = attributes.rules(path, case, user.autocrlf(a.cfg.autocrlf), Scope::Live)?;
    stored_id(&rules, bytes, index.files.get(path), batch, hash)
}

/// Whether the working tree or the index holds anything that HEAD does not.
pub(crate) fn is_dirty(a: &Admin, db: &Database) -> Result<bool> {
    let live = Live { keep: |_| false, by_size: |_| false, missing_target: &invalid, bytes: BTreeMap::new(), pack_first: true };
    let mut witness = Witness::load(&a.root, b"", false, true);
    let (view, ()) = scan_with(a, db, "HEAD", &mut witness, a.root.dir_identity()?, Some(live), |_, _, _| Ok(()))?;
    Ok(view.index != view.base || view.work != view.index || !view.unreadable.is_empty())
}

pub(crate) fn scan_with<T>(
    a: &Admin,
    db: &Database,
    spec: &str,
    cache: &mut Witness,
    lease_id: FileIdentity,
    mut live: Option<Live>,
    consume: impl FnOnce(&View, &BTreeMap<String, FileIdentity>, Option<Live>) -> Result<T>,
) -> Result<(View, T)> {
    let hash = a.cfg.hash;
    let scope = if live.is_some() { Scope::Live } else { Scope::Lease };
    let settings = || if scope == Scope::Live { user::settings(a) } else { Ok(user::User::default()) };
    let user = settings()?;
    let mut cfg = a.cfg.clone();
    user.apply(&mut cfg);
    let case = if cfg.case_fold { Case::Fold } else { Case::Sensitive };
    // Before the first commit, the files are compared with nothing.
    let is_new = live.is_some() && spec == "HEAD" && a.try_resolve(spec)?.is_none();
    let revision = |a: &Admin, spec: &str| if is_new && a.try_resolve(spec)?.is_none() { Ok(Revision::nothing(hash)) } else { a.resolve(spec) };
    let head = revision(a, "HEAD")?;
    let base_ref = match &live {
        _ if is_new => revision(a, spec)?,
        Some(options) => a.try_resolve(spec)?.ok_or_else(|| (options.missing_target)())?,
        None => a.resolve(spec)?,
    };
    let mut idx = match is_new && entry(&a.git, "index")?.is_none() {
        true => Index::empty(&a.git)?,
        false => Index::load(&a.git, hash, live.is_some())?,
    };
    idx.expand(db)?;
    idx.plain_links = !cfg.symlinks;
    if idx.added_later {
        db.store_blob(Vec::new())?;
    }
    let base_id = if spec == "HEAD" {
        base_ref.oid
    } else {
        db.peel(base_ref.oid)?
    };
    // As in Python, a live check compares with the merge base. Work on the target is not a change here.
    let target_id = base_id;
    let bases = match &live {
        Some(_) if !is_new => admin::common_commits(db, target_id, head.oid, spec)?,
        _ => vec![target_id],
    };
    let base_id = bases[0];
    let base = match bases[..] {
        _ if is_new => Tree::new(),
        [only] if only == head.oid => tree(db, only)?,
        _ => merge::common_state(db, &bases, target_id, &tree(db, head.oid)?)?,
    };
    let before = attrs(db, &base, hash)?;
    let old = Attributes::new(&user.attributes, &before, &a.info_attrs)?;
    let mut staged = attrs(db, &idx.files, hash)?;
    let cached = (before != staged)
        .then(|| Attributes::new(&user.attributes, &staged, &a.info_attrs))
        .transpose()?;
    let mut drift = false;
    let autocrlf = user.autocrlf(a.cfg.autocrlf);
    let modules = if live.is_some() { submodules(&a.root)? } else { BTreeSet::new() };
    let known = live.is_some().then_some(Known { base: &base, modules });
    let mut walk1 = walk(a, &idx, cache, None, case, &user.ignored, known.as_ref())?;
    let mut unreadable = std::mem::take(&mut walk1.unreadable);
    let mut h = blake3::Hasher::new();
    for bytes in [&a.config_digest[..], &a.info_attrs, &a.excludes] {
        frame(&mut h, bytes);
    }
    for bytes in [&user.ignored].into_iter().chain(&user.attributes).filter(|b| !b.is_empty()) {
        frame(&mut h, bytes);
    }
    for (path, data) in &walk1.controls {
        frame(&mut h, path.as_bytes());
        frame(&mut h, data);
        if basename(path) == ".gitattributes" {
            drift |= staged.get(path) != Some(data);
            staged.insert(path.clone(), data.clone());
        }
    }
    let controls = *h.finalize().as_bytes();

    let active = drift
        .then(|| Attributes::new(&user.attributes, &staged, &a.info_attrs))
        .transpose()?;
    let mut retained = 0usize;
    let mut batch = db.batch();
    let mut convertible = BTreeMap::new();
    let mut work = walk1.links.clone();
    let mut kept: BTreeSet<_> = walk1.kept.keys().cloned().collect();
    let mut raw = BTreeMap::new();
    let paths: BTreeSet<_> = base
        .keys()
        .chain(idx.files.keys())
        .chain(walk1.files.keys())
        .collect();
    for path in paths {
        let mut rules = old.rules(path, case, autocrlf, scope)?;
        for attrs in [cached.as_ref(), active.as_ref()].into_iter().flatten() {
            rules = attrs.rules(path, case, autocrlf, scope)?;
        }
        if let Some(leaf) = walk1.kept.get(path) {
            work.insert(path.clone(), leaf.clone());
            continue;
        }
        let Some(&id) = walk1.files.get(path) else {
            if idx.left_out.contains(path) && let Some(leaf) = idx.files.get(path) {
                work.insert(path.clone(), leaf.clone());
                kept.insert(path.clone());
            }
            continue;
        };
        check((lease_id.volume_id, lease_id.file_id) != (id.volume_id, id.file_id))?;
        let transform = rules.key(cfg.filemode);
        if work.contains_key(path) {
            continue;
        }
        if let Some(bytes) = walk1.symlinks.get(path) {
            let oid = gix_object::compute_hash(hash, Kind::Blob, bytes).map_err(|_| invalid())?;
            work.insert(path.clone(), Leaf::new(0o120000, oid)?);
            raw.insert(path.clone(), Raw { digest: *blake3::hash(bytes).as_bytes(), bare_cr: BareCr::Unknown });
            continue;
        }
        let indexed = idx.files.get(path);
        let policy = path.starts_with(".goodfence/");
        if live.is_some() && rules.converts() {
            convertible.insert(path.clone(), rules.clone());
        }
        if idx.stable(path, id)
            && let Some(e) = indexed
            && (!policy || live.is_none())
            && let Some((leaf, hit)) = cache.hit(path, id, transform, e)
        {
            work.insert(path.clone(), leaf);
            raw.insert(path.clone(), hit);
            continue;
        }
        if live
            .as_ref()
            .is_some_and(|l| rules.by_content() || ((l.pack_first || walk1.files.len() > 5000) && !drift))
            && !policy
            && !walk1.controls.contains_key(path)
            && let Some(e) = indexed
            && matches!(e.mode, 0o100644 | 0o100755)
            && (!cfg.filemode || e.mode == id.mode)
            && idx.unchanged(path, id)
        {
            work.insert(path.clone(), e.clone());
            continue;
        }
        #[cfg(feature = "failpoints")]
        if live.is_some() && !policy && !walk1.controls.contains_key(path) {
            crate::failpoints::hit("fact_disk_read");
        }
        let mut keep_unread = |reason: &str| {
            // Its rights are part of what changed: behind them an edit can hide, and the time of the file can be set back.
            let same = idx.unchanged(path, id) && indexed.is_some() && base.get(path) == indexed;
            if let Some(leaf) = indexed {
                work.insert(path.clone(), leaf.clone());
                kept.insert(path.clone());
            }
            unreadable.push(Unreadable { path: path.clone(), kind: EntryKind::File, reason: reason.into(), new: !same });
        };
        if let Some(options) = &live {
            let large = id.size > MAX as u64;
            if large && (!(options.keep)(path) || (options.by_size)(path)) {
                // No rule can look into this file. That it changed is all that counts. Its own time can be set back after
                // an edit, so the time of its entry counts too, as in Git.
                let digest = *blake3::hash(format!("{} {} {}", id.size, id.mtime_ns, id.change_time_ns).as_bytes()).as_bytes();
                let leaf = match indexed.filter(|_| idx.unchanged(path, id)) {
                    Some(leaf) => leaf.clone(),
                    None => {
                        let oid = gix_object::compute_hash(hash, Kind::Blob, &digest).map_err(|_| invalid())?;
                        raw.insert(path.clone(), Raw { digest, bare_cr: BareCr::No });
                        Leaf::new(id.mode, oid)?
                    }
                };
                work.insert(path.clone(), leaf);
                continue;
            }
            if large {
                keep_unread("it is larger than 64 MiB");
                continue;
            }
        }
        let control = walk1.controls.get(path);
        let contents = match control {
            Some(bytes) => bytes.clone(),
            None => match cache.open(&a.root, path, id, MAX as u64) {
                Ok(bytes) => bytes,
                Err(_) if live.is_some() && let Some(reason) = denied(&a.path.join(path)) => {
                    keep_unread(reason);
                    continue;
                }
                Err(e) => return Err(e),
            },
        };
        let bytes = &contents;
        // Git changes a file that it has under older rules only when somebody writes it, and a commit has it as it is.
        let as_is = gix_object::compute_hash(hash, Kind::Blob, bytes).map_err(|_| invalid())?;
        let stored = match indexed {
            Some(leaf) if live.is_some() && leaf.oid == as_is => as_is,
            _ => stored_id(&rules, bytes, indexed, &mut batch, hash)?,
        };
        let mode = if cfg.filemode {
            id.mode
        } else {
            indexed
                .filter(|l| l.mode == 0o100755)
                .map_or(0o100644, |l| l.mode)
        };
        let leaf = Leaf::new(mode, stored)?;
        let hit = Raw { digest: *blake3::hash(bytes).as_bytes(), bare_cr: BareCr::of(bytes) };
        if let Some(l) = &mut live
            && (l.keep)(path)
        {
            retained += contents.len();
            if retained > 1 << 30 {
                return Err(undecided("the changed files hold more than 1 GiB of source: leave generated ones to .gitignore"));
            }
            l.bytes.insert(path.clone(), contents);
        }
        if indexed == Some(&leaf) && (!policy || live.is_none()) {
            cache.record(path, id, transform, leaf.clone(), hit, control.cloned());
        }
        work.insert(path.clone(), leaf);
        raw.insert(path.clone(), hit);
    }
    let known = known.map(|k| k.modules);
    let view = View {
        base,
        index: std::mem::take(&mut idx.files),
        work,
        raw,
        base_id: base_id.to_string(),
        head_id: head.oid.to_string(),
        index_digest: idx.digest,
        controls,
        rules: convertible,
        moved: (target_id != base_id).then_some(target_id),
        warnings: user.warnings.clone(),
        kept,
        unreadable,
        layer_issues: std::mem::take(&mut walk1.layer_issues),
    };
    let result = consume(&view, &walk1.files, live)?;
    idx.files = view.index;
    crate::failpoints::hit("lease_recheck");
    let fresh = Admin::open(&a.path)?;
    let known = known.map(|modules| Known { base: &view.base, modules });
    let walk2 = walk(&fresh, &idx, cache, Some(&walk1), case, &user.ignored, known.as_ref())?;
    idx.verify_unchanged(&fresh.git)?;
    db.recheck(&fresh.common)?;
    let changed = [
        (fresh.forbidden != a.forbidden, "a worktree of this repository"),
        (fresh.config_digest != a.config_digest || settings()? != user, "a file with Git settings"),
        (fresh.info_attrs != a.info_attrs || fresh.excludes != a.excludes, "`.git/info`"),
        (revision(&fresh, "HEAD")? != head, "`HEAD`"),
        (revision(&fresh, spec)? != base_ref, "the target"),
        (walk2.control_ids != walk1.control_ids || walk2.files != walk1.files, "a file"),
        (walk2.links != walk1.links, "a submodule"),
        (walk2.symlinks != walk1.symlinks, "a link"),
        (walk2.layer_issues != view.layer_issues, "the owner or rights of a folder"),
        (walk2.kept != walk1.kept, "a file that nobody may read"),
    ];
    if let Some((_, what)) = changed.into_iter().find(|(changed, _)| *changed) {
        return Err(churn()).about(|| what.into(), "");
    }
    Ok((
        View {
            index: idx.files,
            ..view
        },
        result,
    ))
}
