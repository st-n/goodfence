//! What a review reads from a repository: two commits, their files, and the patch between them.
use super::entry::PEEK;
use crate::git::{self, admin::{self, Admin}, pack::{Batch, Database}};
use crate::graph::invalid;
use crate::supervisor::{ChildRawOutput, ChildSpec, MAX_CHILD_STDERR_BYTES, foreign};
use crate::types::FenceResult;
use gix_hash::ObjectId as Id;
use gix_object::{Kind, tree::EntryKind};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const GIT_TIME: Duration = Duration::from_secs(120);
const MAX_PATH: usize = 4096;
const MAX_FILES: usize = 200_000;
const NULL: &str = "/dev/null"; // Git for Windows maps this name to its own null device.
/// The patch is text that Git writes. No setting of the user and no program that the repository names has a part in it.
const GIT_FLAGS: [&str; 19] = [
    "--no-optional-locks", "--no-replace-objects",
    "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.hooksPath=/dev/null",
    "-c", "diff.external=", "-c", "protocol.allow=never", "-c", "core.attributesFile=/dev/null",
    "-c", "advice.graftFileDeprecated=false", "-c", "core.quotePath=false", "--work-tree=.",
];
const GIT_ENV: [(&str, &str); 10] = [
    ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_SYSTEM", NULL), ("GIT_CONFIG_GLOBAL", NULL),
    ("GIT_TERMINAL_PROMPT", "0"), ("GIT_NO_LAZY_FETCH", "1"), ("GIT_NO_REPLACE_OBJECTS", "1"),
    ("GIT_ALLOW_PROTOCOL", ""), ("GIT_ATTR_NOSYSTEM", "1"), ("GIT_GRAFT_FILE", NULL), ("LC_ALL", "C"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File {
    kind: EntryKind,
    pub oid: Id,
}

impl File {
    pub fn mode(&self) -> &'static str {
        match self.kind {
            EntryKind::Tree => "040000",
            EntryKind::Blob => "100644",
            EntryKind::BlobExecutable => "100755",
            EntryKind::Link => "120000",
            EntryKind::Commit => "160000",
        }
    }
    #[cfg(test)]
    pub fn regular(oid: Id) -> Self {
        Self { kind: EntryKind::Blob, oid }
    }
    pub fn is_submodule(&self) -> bool {
        self.kind == EntryKind::Commit
    }
    pub fn is_regular(&self) -> bool {
        matches!(self.kind, EntryKind::Blob | EntryKind::BlobExecutable)
    }
}

/// The letter that Git shows for a change.
pub fn status(sides: &[Option<File>; 2]) -> &'static str {
    match sides {
        [None, _] => "A",
        [_, None] => "D",
        [Some(a), Some(b)] if a.is_regular() == b.is_regular() && (a.is_regular() || a.kind == b.kind) => "M",
        _ => "T",
    }
}

pub type Changes = BTreeMap<Vec<u8>, [Option<File>; 2]>;

pub struct Source {
    pub admin: Admin,
    db: Database,
    pub base: Id,
    pub head: Id,
}

impl Source {
    /// The head of the checkout at `top`, and where its work began: the merge base with `target`.
    pub fn open(admin: Admin, target: Option<&str>) -> FenceResult<Self> {
        if git::entry(&admin.common, "shallow")?.is_some() {
            return Err(invalid("shallow clone detected (`--is-shallow-repository=true`): fetch full history first"));
        }
        let db = Database::load(&admin.common, admin.cfg.hash)?;
        let head = admin.try_resolve("HEAD")?.ok_or_else(|| invalid("cannot resolve review head"))?;
        let head = db.peel(head.oid)?;
        let named = target.map(str::trim).filter(|name| !name.is_empty());
        let found = admin.try_resolve(named.unwrap_or(admin::ORIGIN_HEAD))?;
        let target = match (found, named) {
            (Some(found), _) => db.peel(found.oid)?,
            (None, Some(_)) => return Err(no_merge_base()),
            (None, None) => return Err(invalid(
                "cannot determine target ref: pass `--target <ref>` or configure `refs/remotes/origin/HEAD` \
                 (refusing unsafe HEAD~1/@{upstream} fallback)",
            )),
        };
        let bases = admin::merge_bases(&db, target, head)?;
        let mut source = Self { admin, db, base: *bases.first().ok_or_else(no_merge_base)?, head };
        if bases.len() > 1 {
            // Git has an order for equal answers, and the first one is the merge base that everybody sees.
            let out = source.git(&["merge-base".into(), head.to_string(), target.to_string()], 256)?;
            let first = Id::from_hex(out.stdout.trim_ascii()).ok().filter(|id| succeeded(&out) && bases.contains(id));
            source.base = first.ok_or_else(no_merge_base)?;
        }
        Ok(source)
    }

    pub fn batch(&self) -> Batch<'_> {
        self.db.batch()
    }

    /// The files that differ between the two commits.
    pub fn changes(&self) -> FenceResult<Changes> {
        let mut batch = self.batch();
        let trees = [root(&mut batch, self.base)?, root(&mut batch, self.head)?];
        compare(&mut batch, trees.map(Some))
    }

    /// All files of a commit.
    pub fn files(&self, commit: Id) -> FenceResult<BTreeMap<Vec<u8>, File>> {
        let mut batch = self.batch();
        let tree = root(&mut batch, commit)?;
        let files = compare(&mut batch, [None, Some(tree)])?;
        Ok(files.into_iter().filter_map(|(path, [_, file])| Some((path, file?))).collect())
    }

    /// The size of a file and its first bytes.
    pub fn measure(&self, batch: &mut Batch, id: Id) -> FenceResult<(u64, Vec<u8>)> {
        match batch.get(id, Kind::Blob) {
            Ok(mut data) => {
                let size = data.len() as u64;
                data.truncate(PEEK);
                Ok((size, data))
            }
            // Only Git reads a file of any size. It stops when nobody reads on.
            Err(error) if error.code == git::TOO_LARGE => {
                let failed = || invalid("git changed blob size check failed");
                let size = self.git(&["cat-file".into(), "-s".into(), id.to_string()], 64)?;
                let text = std::str::from_utf8(&size.stdout).ok().filter(|_| succeeded(&size));
                let size = text.and_then(|text| text.trim().parse().ok()).ok_or_else(failed)?;
                let start = self.git(&["cat-file".into(), "blob".into(), id.to_string()], PEEK)?;
                if start.timed_out || start.stdout.len() != PEEK { Err(failed()) } else { Ok((size, start.stdout)) }
            }
            Err(error) => Err(error),
        }
    }

    /// The patch of the files in `taken` as Git writes it, without those in `left_out`. `None`: it is longer than `limit`.
    pub fn patch(&self, taken: &[Vec<u8>], left_out: &[Vec<u8>], limit: usize) -> FenceResult<Option<Vec<u8>>> {
        let mut args: Vec<String> = [
            "diff", "--text", "--no-ext-diff", "--no-textconv", "--full-index", "--no-renames", "--no-color",
            "--src-prefix=a/", "--dst-prefix=b/",
        ].map(String::from).to_vec();
        args.extend([self.base.to_string(), self.head.to_string(), "--".into()]);
        // A name that is no UTF-8 cannot be given to Git here, so either all files that stay or all that go have to be named.
        let named = |paths: &[Vec<u8>], sign: &str| -> Option<Vec<String>> {
            paths.iter().map(|path| Some(format!("{sign}{}", std::str::from_utf8(path).ok()?))).collect()
        };
        if !left_out.is_empty() {
            let without = named(left_out, ":(exclude,literal)").map(|paths| [vec![".".into()], paths].concat());
            args.extend(without.or_else(|| named(taken, ":(literal)")).ok_or_else(|| {
                invalid("the name of a changed binary file or submodule is not UTF-8, and that of a changed text neither: rename one of them")
            })?);
        }
        let out = self.git(&args, limit)?;
        if out.stdout_overflow {
            return Ok(None);
        }
        if succeeded(&out) { Ok(Some(out.stdout)) } else { Err(invalid("git patch generation failed")) }
    }

    fn git(&self, args: &[String], limit: usize) -> FenceResult<ChildRawOutput> {
        let folder = self.admin.git.path().to_str().ok_or_else(|| invalid("the path of the Git folder is not UTF-8"))?;
        let git = foreign::find_git(&self.admin.closed)?;
        let spec = ChildSpec {
            exe: git.file.clone(),
            args: GIT_FLAGS.map(String::from).into_iter().chain([format!("--git-dir={folder}")]).chain(args.iter().cloned()).collect(),
            cwd: self.admin.path.clone(),
            env_overrides: GIT_ENV.map(|(name, value)| (name.into(), value.into())).to_vec(),
            stdout_limit: limit,
            stderr_limit: MAX_CHILD_STDERR_BYTES,
        };
        foreign::start_git(&git, spec, "GIT_", None, Instant::now() + GIT_TIME)
    }

    /// `Err` if the objects changed while they were read.
    pub fn recheck(&self) -> FenceResult<()> {
        self.db.recheck(&self.admin.common)
    }
}

fn succeeded(out: &ChildRawOutput) -> bool {
    out.exit_code == Some(0) && !out.timed_out && !out.stdout_overflow
}

fn no_merge_base() -> crate::types::FenceError {
    invalid("cannot resolve git merge-base")
}

fn root(batch: &mut Batch, commit: Id) -> FenceResult<Id> {
    let data = batch.get(commit, Kind::Commit)?;
    gix_object::CommitRefIter::from_bytes(&data, commit.kind()).tree_id().map_err(|_| git::invalid())
}

/// The files in which two trees differ. A folder that is the same on both sides is not opened.
fn compare(batch: &mut Batch, trees: [Option<Id>; 2]) -> FenceResult<Changes> {
    let mut changes = Changes::new();
    let mut pending = vec![(Vec::new(), trees)];
    while let Some((prefix, trees)) = pending.pop() {
        let mut names = Changes::new();
        for (side, id) in trees.into_iter().enumerate() {
            let Some(id) = id else { continue };
            let data = batch.get(id, Kind::Tree)?;
            for item in gix_object::TreeRefIter::from_bytes(&data, id.kind()) {
                let item = item.map_err(|_| git::invalid())?;
                let path = [&prefix[..], item.filename].concat();
                if path.len() > MAX_PATH {
                    return Err(invalid("a path in this commit is longer than 4096 bytes"));
                }
                names.entry(path).or_default()[side] = Some(File { kind: item.mode.kind(), oid: item.oid.to_owned() });
            }
        }
        for (path, sides) in names {
            if sides[0] == sides[1] {
                continue;
            }
            let folders = sides.map(|file| file.filter(|file| file.kind == EntryKind::Tree).map(|file| file.oid));
            let files = sides.map(|file| file.filter(|file| file.kind != EntryKind::Tree));
            if files != [None, None] {
                changes.insert(path.clone(), files);
                if changes.len() > MAX_FILES {
                    return Err(invalid("more than 200000 files to compare"));
                }
            }
            if folders != [None, None] {
                pending.push(([&path[..], b"/"].concat(), folders));
            }
        }
    }
    Ok(changes)
}
