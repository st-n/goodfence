#![forbid(unsafe_code)]
//! The merge that `check --ci` and pre-push judge, made by Git itself.
//!
//! A wrong merge would be a wrong verdict, so Git is the only judge. `merge.rs` serves where no Git may be started. It runs with the isolation of the Python engine (`git_io.py`): a verified executable outside the
//! repository, no inherited `GIT_*`, no user or system configuration, no hooks, drivers, transports or replacements.
use super::*;
use crate::supervisor::{ChildRawOutput, ChildSpec, MAX_CHILD_STDERR_BYTES, MAX_CHILD_STDOUT_BYTES, foreign};
use crate::custody::home::{Scratch, scratch};
use crate::types::{CanonicalRootKey, Closed};
use admin::Admin;
use std::{
    time::{Duration, Instant},
};

const NULL: &str = "/dev/null"; // Git for Windows maps this name to its own null device.
const DEADLINE: Duration = Duration::from_secs(120);
const FLAGS: [&str; 26] = [
    "--no-optional-locks", "--no-replace-objects",
    "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "core.hooksPath=/dev/null",
    "-c", "diff.external=", "-c", "protocol.allow=never", "-c", "core.attributesFile=/dev/null",
    "-c", "merge.default=", "-c", "merge.renormalize=false", "-c", "merge.renames=true",
    "-c", "merge.directoryRenames=conflict", "-c", "merge.renameLimit=7000", "-c", "advice.graftFileDeprecated=false",
];
const ENV: [(&str, &str); 10] = [
    ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_CONFIG_SYSTEM", NULL), ("GIT_CONFIG_GLOBAL", NULL),
    ("GIT_TERMINAL_PROMPT", "0"), ("GIT_NO_LAZY_FETCH", "1"), ("GIT_NO_REPLACE_OBJECTS", "1"),
    ("GIT_ALLOW_PROTOCOL", ""), ("GIT_ATTR_NOSYSTEM", "1"), ("LC_ALL", "C"),
    ("GIT_OPTIONAL_LOCKS", "0"),
];

fn refuse(message: impl Into<String>) -> FenceError {
    crate::graph::invalid(message)
}

/// A private Git directory of its own. It holds a copy of the objects that the merge needs. Nothing in the repository
/// can change what Git does here, and Git changes nothing in the repository, not even the date of an object.
fn object_store(hash: Hash) -> Result<Scratch> {
    let store = scratch("merge").map_err(|e| refuse(e.message))?;
    let at = &store.path;
    let fill = || {
        for dir in ["work", "refs", "objects/pack", "objects/info"] {
            std::fs::create_dir_all(at.join(dir))?;
        }
        std::fs::write(at.join("HEAD"), "ref: refs/heads/main\n")?;
        let format = match hash {
            Hash::Sha256 => "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectformat = sha256\n",
            _ => "[core]\n\trepositoryformatversion = 0\n",
        };
        std::fs::write(at.join("config"), format)
    };
    fill().map_err(|e: std::io::Error| refuse(format!("cannot fill the temporary directory `{}`: {e}", at.display())))?;
    Ok(store)
}

fn git_dir(path: &Path) -> Result<String> {
    custody::paths::plain(path.to_owned()).to_str().map(|p| format!("--git-dir={p}")).ok_or_else(invalid)
}

struct Git<'a> {
    exe: &'a foreign::Found,
    until: Instant,
    grafts: String,
    /// Where Git reads and writes objects, if that is not where the repository has them.
    objects: Option<String>,
    partial: bool,
}

impl Git<'_> {
    fn run(&self, cwd: &Path, place: &[String], args: &[String], input: Option<&[u8]>) -> Result<ChildRawOutput> {
        let spec = ChildSpec {
            exe: self.exe.file.clone(),
            args: FLAGS.map(String::from).iter().chain(place).chain(args).cloned().collect(),
            cwd: cwd.to_owned(),
            env_overrides: ENV
                .map(|(k, v)| (k.into(), v.into()))
                .into_iter()
                .chain([("GIT_GRAFT_FILE".into(), self.grafts.clone())])
                .chain(pack::sees_whole_history().then(|| ("GIT_SHALLOW_FILE".into(), String::new())))
                .chain(self.objects.clone().map(|dir| ("GIT_OBJECT_DIRECTORY".into(), dir)))
                .collect(),
            stdout_limit: MAX_CHILD_STDOUT_BYTES,
            stderr_limit: MAX_CHILD_STDERR_BYTES,
        };
        foreign::start_git(self.exe, spec, "GIT_", input, self.until)
    }

    fn failed(&self, what: &str, out: &ChildRawOutput) -> FenceError {
        if self.partial && !out.timed_out {
            // Git may fetch nothing here, and what it says about a missing object differs from command to command.
            return pack::missing(&format!("`git {what}` failed, probably"));
        }
        let text = String::from_utf8_lossy(&out.stderr);
        let line = text.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("no reason given");
        refuse(format!("`git {what}` failed: {}", line.chars().take(400).collect::<String>()))
    }

    /// The tree and the conflicting paths in Git's order. `None`: this Git does not know the command.
    fn merge(&self, cwd: &Path, place: &[String], base: Option<Id>, sides: [Id; 2]) -> Result<Option<(Id, Vec<String>)>> {
        let mut args = ["merge-tree", "--write-tree", "--name-only", "--no-messages", "-z"].map(String::from).to_vec();
        args.extend(base.map(|b| format!("--merge-base={b}")));
        args.extend(sides.map(|s| s.to_string()));
        let out = self.run(cwd, place, &args, None)?;
        let code = out.exit_code.filter(|_| !out.timed_out && !out.stdout_overflow);
        let malformed = || refuse("invalid git merge-tree response");
        match code {
            Some(code @ (0 | 1)) => {
                let text = out.stdout.strip_suffix(b"\0").ok_or_else(malformed)?;
                let mut fields = text.split(|&b| b == 0);
                let tree = oid(fields.next().ok_or_else(malformed)?, sides[0].kind()).map_err(|_| malformed())?;
                let paths: Vec<_> = fields.map(|p| String::from_utf8_lossy(p).into_owned()).collect();
                // Exit code and paths are two answers to one question. They must agree.
                if (code == 0) != paths.is_empty() {
                    return Err(malformed());
                }
                Ok(Some((tree, paths)))
            }
            Some(129) => Ok(None),
            _ => Err(self.failed("merge-tree --write-tree", &out)),
        }
    }

    /// Copies what the merge reads. With one merge base that is three commits without their history. With several, Git
    /// merges the bases first and needs the history.
    fn copy(&self, admin: &Admin, scratch: &Scratch, bases: &[Id], sides: [Id; 2]) -> Result<()> {
        let mut input = String::new();
        let commits: Vec<Id> = sides.iter().chain(bases).copied().collect();
        if bases.len() == 1 {
            commits.iter().for_each(|id| input += &format!("--shallow {id}\n"));
        }
        commits.iter().for_each(|id| input += &format!("{id}\n"));
        // `pack-objects` keeps its temporary files where the repository is. So it runs in the private directory and only
        // reads the other objects, and the merge after it no longer sees them.
        let borrowed = scratch.path.join("objects/info/alternates");
        let failed = |e: std::io::Error| refuse(format!("cannot write to a temporary directory: {e}"));
        let objects = custody::paths::plain(admin.common_path().join("objects"));
        std::fs::write(&borrowed, format!("{}\n", objects.to_str().ok_or_else(invalid)?)).map_err(failed)?;
        let pack = scratch.path.join("objects/pack/pack");
        let pack = pack.to_str().ok_or_else(invalid)?;
        let args = ["pack-objects", "--revs", "-q", "--window=0", "--compression=1", pack].map(String::from);
        let out = self.run(&scratch.path, &[git_dir(&scratch.path)?], &args, Some(input.as_bytes()))?;
        std::fs::remove_file(&borrowed).map_err(failed)?;
        if out.timed_out || out.exit_code != Some(0) {
            return Err(self.failed("pack-objects", &out));
        }
        Ok(())
    }
}

/// Every ref that Git keeps in tables instead of files, as a file would hold it: an ID, or `ref: ` and a name. The format
/// is Git's own, so Git reads it. `None`: there is no Git here that knows it.
pub(super) fn refs(git: &Path, closed: &Closed) -> Result<Option<BTreeMap<String, String>>> {
    let Ok(exe) = foreign::find_git(closed) else { return Ok(None) };
    let run = Git { exe: &exe, until: Instant::now() + DEADLINE, grafts: NULL.into(), objects: None, partial: false };
    let args = ["for-each-ref", "--include-root-refs", "--format=%(objectname) %(refname) %(symref)"].map(String::from);
    let out = run.run(git, &[git_dir(git)?], &args, None)?;
    if out.stdout_overflow {
        return Err(undecided("the refs of this repository take more than 8 MiB: delete branches that nobody needs"));
    }
    let unknown = out.stderr.windows(18).any(|w| w == b"unknown repository");
    match out.exit_code.filter(|_| !out.timed_out) {
        Some(0) => (),
        Some(129) => return Ok(None),
        Some(128) if unknown => return Ok(None),
        _ => return Err(run.failed("for-each-ref", &out)),
    }
    let rows = out.stdout.split(|&b| b == b'\n').filter(|line| !line.is_empty()).map(|line| {
        let mut fields = line.splitn(3, |&b| b == b' ').map(ref_name);
        let (id, name, target) = (fields.next()?, fields.next()?, fields.next()?);
        Some((name.into_owned(), if target.is_empty() { id.into_owned() } else { format!("ref: {target}") }))
    });
    rows.collect::<Option<_>>().map(Some).ok_or_else(|| refuse("invalid git for-each-ref response"))
}

pub(crate) struct Merged {
    /// At a conflicting path, this holds what Git leaves there: usually both versions between conflict markers.
    pub tree: Tree,
    pub conflicts: Vec<String>,
    id: Id,
}

/// A private directory with all that one merge reads. The merge can run there or in the repository, and it writes its
/// objects into that directory both times.
struct Bench<'a> {
    git: Git<'a>,
    scratch: Scratch,
    base: Option<Id>,
    sides: [Id; 2],
}

impl<'a> Bench<'a> {
    fn new(exe: &'a foreign::Found, admin: &Admin, db: &pack::Database, bases: &[Id], sides: [Id; 2], until: Instant) -> Result<Self> {
        let scratch = object_store(sides[0].kind())?;
        if !db.shallow.is_empty() {
            let rows: String = db.shallow.iter().map(|id| format!("{id}\n")).collect();
            std::fs::write(scratch.path.join("shallow"), rows)
                .map_err(|e| refuse(format!("cannot write to a temporary directory: {e}")))?;
        }
        let objects = scratch.path.join("objects").to_str().ok_or_else(invalid)?.to_owned();
        let git = Git { exe, until, grafts: NULL.into(), objects: Some(objects), partial: db.partial() };
        git.copy(admin, &scratch, bases, sides)?;
        Ok(Self { git, scratch, base: bases.first().copied().filter(|_| bases.len() == 1), sides })
    }

    fn merge(&mut self, cwd: &Path, place: &[String]) -> Result<Option<(Id, Vec<String>)>> {
        let result = self.git.merge(cwd, place, self.base, self.sides)?;
        if result.is_none() && let Some(base) = self.base.take() {
            // Git 2.38 and 2.39 have no `--merge-base`. There, give both sides the merge base as their only parent.
            let [target, head] = self.sides;
            let rows = format!("{target} {base}\n{head} {base}\n{base}\n");
            let grafts = self.scratch.path.join("grafts");
            self.git.grafts = grafts.to_str().ok_or_else(invalid)?.to_owned();
            std::fs::write(&grafts, rows)
                .map_err(|e| refuse(format!("cannot write to a temporary directory: {e}")))?;
            return self.git.merge(cwd, place, None, self.sides);
        }
        Ok(result)
    }

    /// The merge without the settings and attributes of this repository.
    fn alone(&mut self, db: &pack::Database, bases: &[Id]) -> Result<Option<Merged>> {
        let place = [git_dir(&self.scratch.path)?, "--work-tree=.".into()];
        let work = self.scratch.path.join("work");
        let Some((id, conflicts)) = self.merge(&work, &place)? else { return Ok(None) };
        let hash = id.kind();
        let own = pack::Database::load(&admin::anchor(&self.scratch.path)?, hash)?;
        let mut batch = own.batch();
        let tree = status::tree_at(&mut batch, id)?;
        let known: BTreeSet<_> = bases.iter().chain(&self.sides).map(|&c| status::tree(db, c)).collect::<Result<Vec<_>>>()?
            .iter().flat_map(|t| t.values()).map(|leaf| leaf.oid.clone()).collect();
        for leaf in tree.values().filter(|leaf| leaf.mode != LINK && !known.contains(&leaf.oid)) {
            db.store_blob(batch.get(oid(leaf.oid.as_bytes(), hash)?, Kind::Blob)?)?;
        }
        Ok(Some(Merged { tree, conflicts, id }))
    }
}

/// The merge of `head` into `target` as Git makes it without the settings and attributes of this repository.
/// `None`: there is no Git here that can and may do it.
pub(crate) fn merge(
    admin: &Admin,
    db: &pack::Database,
    bases: &[Id],
    sides: [Id; 2],
    until: Instant,
) -> Result<Option<Merged>> {
    let Ok(exe) = foreign::find_git(&admin.closed) else { return Ok(None) };
    Bench::new(&exe, admin, db, bases, sides, until)?.alone(db, bases)
}

/// The merge that `check --ci` judges. Anything but one clean answer is refused. No Git in one of the folders `also` makes it.
pub(crate) fn clean_merge(
    admin: &Admin,
    db: &pack::Database,
    bases: &[Id],
    sides: [Id; 2],
    also: &[CanonicalRootKey],
) -> Result<Tree> {
    let until = Instant::now() + DEADLINE;
    let mut skipped = Vec::new();
    let exe = foreign::find_git_in(&admin.closed.and(also), &mut skipped);
    let skipped = foreign::name_skipped(&skipped);
    let missing = || refuse(format!("no trusted Git executable found: `check --ci` needs Git 2.38 or later to merge diverged branches{skipped}"));
    let exe = exe.map_err(|_| missing())?;
    let name = foreign::short(&exe.file.to_string_lossy());
    let old = || refuse(format!("the Git `{name}` has no `merge-tree --write-tree`: `check --ci` needs Git 2.38 or later{skipped}"));
    let conflict = |paths: &[String]| {
        refuse(format!("prospective merge conflict at {}", paths.first().map_or("", String::as_str)))
    };
    let mut bench = Bench::new(&exe, admin, db, bases, sides, until)?;
    // Git reads merge attributes from the checkout and from `.git/info/attributes`. The merge in the private directory
    // sees none of them. Both must give the same tree.
    let here = bench.merge(&admin.path, &[git_dir(admin.admin_path())?])?.ok_or_else(old)?;
    if !here.1.is_empty() {
        return Err(conflict(&here.1));
    }
    let merged = bench.alone(db, bases)?.ok_or_else(old)?;
    if merged.id != here.0 || !merged.conflicts.is_empty() {
        return Err(refuse(ATTRIBUTE_MERGE));
    }
    Ok(merged.tree)
}

/// The same sentence as in `git_io.py`.
const ATTRIBUTE_MERGE: &str = "merge conflict that only a `merge` attribute hides; \
    merge the target into the branch and resolve it before running CI check";
