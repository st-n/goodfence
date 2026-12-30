//! `goodfence check --output`: a report as a file. The checked project must not choose which file a report replaces, so
//! its own links are refused. Links elsewhere belong to the caller and are followed.
use crate::{
    custody::{paths::{fold_key, follow}, state::is_in_git_folder},
    git::{
        Dir,
        admin::{Admin, anchor},
        belonging::{enclosing, is_top, outer},
        entry,
        index::Index,
        pack::Database,
        shown,
    },
    lease, sys,
    types::{EntryKind, ErrorKind, FenceError, FenceResult},
};
use std::path::{Component, Path, PathBuf, is_separator};

/// Where the report goes. Whoever makes one has checked the place, before anything is judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Destination {
    /// Without links, so that one on the way to it later is a change.
    folder: PathBuf,
    name: String,
    /// The project and the lease whose report this is, and the path that was asked for.
    lease: Option<[PathBuf; 3]>,
    /// Whether the umask counts for a new file. A report of `check` can be read by whoever reads the log.
    has_usual_rights: bool,
}

fn refuse(message: String) -> FenceError {
    FenceError::new(ErrorKind::CustodyEscape, "goodfence-output", message)
}

fn unusable(path: &Path, why: impl std::fmt::Display) -> FenceError {
    refuse(format!("cannot write the report to `{}`: {why}", path.display()))
}

impl Destination {
    /// `root` is the project that is checked, whether it exists or not. If it is not known, no link is followed.
    pub fn new(path: &str, root: Option<&Path>) -> FenceResult<Self> {
        let given = Path::new(path);
        let is_dir_name = path.ends_with(is_separator) || path == "." || path.ends_with("/.") || (cfg!(windows) && path.ends_with("\\."));
        let name = given.file_name().and_then(|name| name.to_str()).filter(|_| !is_dir_name);
        let name = name.ok_or_else(|| unusable(given, "it names a folder; write to a file path outside `.git` and `.goodfence`"))?;
        let (folder, links) = resolve(given.parent().unwrap_or(given))?;
        refuse_links_of(root, &links)?;
        let place = Self { folder, name: name.into(), lease: None, has_usual_rights: false };
        let (dir, missing) = place.open()?;
        if missing.is_empty() {
            place.is_free(&dir)?;
        }
        if let Some(why) = place.belongs_to_git() {
            return Err(unusable(given, why));
        }
        Ok(place)
    }

    /// For whoever makes no folders for it, as a shell that writes a file.
    pub(crate) fn in_folder(self) -> FenceResult<Self> {
        if self.open()?.1.is_empty() { Ok(Self { has_usual_rights: true, ..self }) } else { Err(unusable(&self.folder.join(&self.name), "there is no such folder")) }
    }

    /// The report of a check with a lease. It lies outside the project, as the lease does, and never replaces the lease.
    pub fn of_lease(path: &str, root: &Path, lease: &Path) -> FenceResult<Self> {
        let lease = [root, lease, Path::new(path)].map(Path::to_path_buf);
        admit(&lease)?;
        Ok(Self { lease: Some(lease), ..Self::new(path, Some(root))? })
    }

    pub(crate) fn write(&self, bytes: &[u8]) -> FenceResult<()> {
        let failed = |e: FenceError| unusable(&self.folder.join(&self.name), e.message);
        let still_admitted = || self.lease.as_ref().map_or(Ok(()), admit);
        still_admitted()?;
        let (mut dir, missing) = self.open()?;
        for name in missing {
            dir = dir.ensure_profile_dir(name).map_err(failed)?;
        }
        let check = || self.is_free(&dir).and_then(|()| still_admitted());
        check()?;
        // Whoever judged a project in between can have staged a file with this name.
        let last_look = || check().and_then(|()| self.belongs_to_git().map_or(Ok(()), |why| Err(refuse(why.into()))));
        let old = rights(&dir.path().join(&self.name));
        if old.is_none() && self.has_usual_rights {
            return sys::atomic_write_by_umask(&dir, &self.name, bytes, last_look).map_err(failed);
        }
        let mode = old.unwrap_or(if self.lease.is_some() { 0o600 } else { 0o644 });
        sys::atomic_write_mode(&dir, &self.name, bytes, mode, last_look).map_err(failed)
    }

    /// The part of the folder that exists, opened without following a link, and the names that are missing below it.
    fn open(&self) -> FenceResult<(Dir, Vec<&str>)> {
        let failed = |why: &str| unusable(&self.folder.join(&self.name), why);
        let there = self.folder.ancestors().find(|dir| dir.symlink_metadata().is_ok());
        let there = there.ok_or_else(|| failed("no folder above it exists"))?;
        let missing = self.folder.strip_prefix(there).map_err(|e| failed(&e.to_string()))?;
        let missing = missing.iter().map(|name| name.to_str().ok_or_else(|| failed("a name is not UTF-8")));
        let missing = missing.collect::<FenceResult<_>>()?;
        let dir = anchor(there).map_err(|e| failed(&format!("`{}` is no folder that is safe to use ({})", there.display(), e.message)))?;
        Ok((dir, missing))
    }

    /// Whether the report would lie in a Git folder, or take the place of a file of a project or of one around it. Where Git cannot be asked, any
    /// file that is there may be one.
    fn belongs_to_git(&self) -> Option<&'static str> {
        let file = self.folder.join(&self.name);
        if has_reserved_component(&file, ".goodfence") {
            return Some("this is in `.goodfence`, where goodfence keeps its policy; choose a path outside `.goodfence` and `.git`");
        }
        if has_reserved_component(&file, ".git") || is_in_git_folder(&file) {
            return Some("this is in the folder that Git keeps for itself; choose a path outside `.git` and `.goodfence`");
        }
        let tracks = |top: &Path| -> FenceResult<bool> {
            let a = Admin::open_unvetted(top)?;
            if entry(&a.git, "index")?.is_none() {
                return Ok(false);
            }
            let mut index = Index::load(&a.git, a.cfg.hash, true)?;
            index.expand(&Database::load(&a.common, a.cfg.hash)?)?;
            let below = file.strip_prefix(top).unwrap_or(&file).as_os_str().as_encoded_bytes();
            let key = fold_key(&if cfg!(windows) { String::from_utf8_lossy(below).replace('\\', "/").into() } else { shown(below) });
            Ok(index.files.keys().any(|path| fold_key(path) == key))
        };
        std::iter::successors(enclosing(&file), |top| enclosing(top)).find_map(|top| match tracks(&top) {
            Ok(is_tracked) => is_tracked.then_some("Git tracks this file; choose a name that is not in Git"),
            Err(_) => file.exists().then_some("nobody can say whether Git tracks this file; choose a new name outside the project"),
        })
    }

    /// Only a plain file may be replaced.
    fn is_free(&self, dir: &Dir) -> FenceResult<()> {
        match dir.lookup_child(&self.name)? {
            Some(entry) if entry.kind != EntryKind::File => Err(unusable(
                &self.folder.join(&self.name),
                "a link, a folder or a device is there; choose a plain file path outside `.git` and `.goodfence`",
            )),
            _ => Ok(()),
        }
    }
}

fn admit([root, lease, output]: &[PathBuf; 3]) -> FenceResult<()> {
    lease::engine::admit_output(root, lease, output).map_err(|e| refuse(format!("cannot verify lease or report destination: {}", e.message)))
}

/// The real path, and every link on the way, each named by its real folder.
fn resolve(path: &Path) -> FenceResult<(PathBuf, Vec<PathBuf>)> {
    let (real, steps) = follow(path).map_err(|e| unusable(path, e))?;
    let links = steps.into_iter().filter(|step| step.target.is_some()).filter_map(|step| Some(step.folder.join(step.name?)));
    Ok((real, links.collect()))
}

/// Whether a path component names `target` (`.git` or `.goodfence`), also under upper/lower case, NFKC,
/// trailing dots/spaces, NTFS streams, ignorable/bidi characters, or 8.3 short-name aliases.
fn is_reserved_name(name: &str, target: &str) -> bool {
    let cleaned: String = name
        .chars()
        .filter(|&c| !matches!(c, '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'))
        .collect();
    let folded = fold_key(&cleaned);
    let base = folded.split(':').next().unwrap_or(&folded).trim_end_matches(['.', ' ']);
    if base == target {
        return true;
    }
    if let Some((stem, num)) = base.rsplit_once('~')
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
    {
        return match target {
            ".git" => matches!(stem, "git" | ".git"),
            ".goodfence" => matches!(stem, "goodfe" | ".goodf" | "goodf" | ".good"),
            _ => false,
        };
    }
    false
}

fn has_reserved_component(path: &Path, target: &str) -> bool {
    path.components().any(|c| matches!(c, Component::Normal(name) if is_reserved_name(&name.to_string_lossy(), target)))
}

fn refuse_links_of(root: Option<&Path>, links: &[PathBuf]) -> FenceResult<()> {
    let links: Vec<&PathBuf> = links.iter().filter(|link| !is_system_link(link)).collect();
    let Some(first) = links.first() else { return Ok(()) };
    let root = root.ok_or_else(|| {
        refuse(format!(
            "refusing the link `{}`: the project is not known; write to a path without links, outside the project",
            first.display()
        ))
    })?;
    if let Some(link) = links.iter().find(|link| is_foreign(link)) {
        return Err(refuse(format!(
            "refusing the link `{}` of another user; write to a folder of your own without links",
            link.display()
        )));
    }
    let project = project(root)?.iter().map(|dir| identity(dir)).collect::<FenceResult<Vec<_>>>()?;
    for link in links {
        for dir in link.ancestors().skip(1) {
            if is_of_project(dir, &project)? {
                return Err(refuse(format!(
                    "refusing symlink of the checked project: `{}`; choose a path outside the project or without a link from it",
                    link.display()
                )));
            }
        }
    }
    Ok(())
}

/// The resolved Git folders of `dir` (its own and its common folder). Returns `Ok(None)` when `dir` has no `.git`,
/// and refuses when `.git` exists here but cannot be read.
fn git_dirs_of(dir: &Path) -> FenceResult<Option<Vec<PathBuf>>> {
    #[cfg(all(test, unix))]
    tests::note_disk_look();
    let doubt = |why: &str| {
        refuse(format!(
            "cannot inspect `.git` in `{}` ({why}); write to a path without links, outside the project",
            dir.display()
        ))
    };
    let marker = dir.join(".git");
    let meta = match marker.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => return Ok(None),
        Err(_) => return Err(doubt("permission denied or unreadable")),
    };
    let own = if meta.is_dir() {
        marker
    } else if meta.is_file() {
        let text = std::fs::read_to_string(&marker).map_err(|_| doubt("cannot read `.git`"))?;
        let target = text
            .strip_prefix("gitdir: ")
            .map(|s| s.trim_end_matches(['\r', '\n']))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| doubt("invalid `.git` pointer"))?;
        dir.join(target)
    } else {
        return Err(doubt("`.git` is a link or special file"));
    };
    let own = own.canonicalize().map_err(|_| doubt("Git folder cannot be read"))?;
    let mut dirs = vec![own.clone()];
    let cd = own.join("commondir");
    match cd.symlink_metadata() {
        Ok(st) if st.is_file() => {
            let rel = std::fs::read_to_string(&cd).map_err(|_| doubt("cannot read `commondir`"))?;
            let common = own
                .join(rel.trim_end_matches(['\r', '\n']))
                .canonicalize()
                .map_err(|_| doubt("common Git folder cannot be read"))?;
            dirs.push(common);
        }
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => {}
        _ => return Err(doubt("unreadable `commondir`")),
    }
    Ok(Some(dirs))
}

/// Whether `dir` is of the project, or a worktree sharing one of its Git folders (wherever moved or split).
fn is_of_project(dir: &Path, project: &[(u128, u128)]) -> FenceResult<bool> {
    if project.contains(&identity(dir)?) {
        return Ok(true);
    }
    let Some(gits) = git_dirs_of(dir)? else { return Ok(false) };
    for git in gits {
        for anc in git.ancestors() {
            if identity(anc).is_ok_and(|id| project.contains(&id)) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The folders of the checked project: the root, its worktree and Git folders, and the outer one of a submodule or of a
/// worktree inside another. A folder above a wrong root is not the project, only a worktree around it is.
fn project(root: &Path) -> FenceResult<Vec<PathBuf>> {
    let (folder, links) = resolve(root)?;
    let mut inside: Vec<PathBuf> = links
        .iter()
        .filter(|link| !is_system_link(link))
        .filter_map(|link| link.parent())
        .map(Path::to_path_buf)
        .collect();
    inside.extend(folder.ancestors().find(|dir| dir.is_dir()).map(Path::to_path_buf));
    let mut project: Vec<PathBuf> = folder.is_dir().then_some(folder).into_iter().collect();
    while let Some(dir) = inside.pop() {
        let Some(top) = (if is_top(&dir) { Some(dir) } else { enclosing(&dir) }) else { continue };
        inside.extend(outer(&top));
        if let Some(gits) = git_dirs_of(&top)? {
            project.extend(gits);
        }
        project.push(top);
    }
    Ok(project)
}

#[cfg(unix)]
fn is_system_link(link: &Path) -> bool {
    link.parent() == Some(Path::new("/"))
        && sys::lstat_posix(Path::new("/")).is_ok_and(|above| above.uid == 0 && above.mode & 0o022 == 0)
        && sys::lstat_posix(link).is_ok_and(|st| st.uid == 0 && st.mode & 0o170_000 == 0o120_000)
}

#[cfg(windows)]
fn is_system_link(_link: &Path) -> bool {
    false
}

#[cfg(unix)]
fn is_foreign(link: &Path) -> bool {
    sys::lstat_posix(link).map_or(true, |st| st.uid != 0 && st.uid != sys::current_euid())
}

#[cfg(unix)]
fn rights(file: &Path) -> Option<u32> {
    sys::lstat_posix(file).ok().map(|st| st.mode & 0o777)
}

#[cfg(windows)]
fn is_foreign(_link: &Path) -> bool {
    false
}

#[cfg(windows)]
fn rights(_file: &Path) -> Option<u32> {
    None
}

/// The same folder can have two paths, for example through a mount.
#[cfg(unix)]
fn identity(dir: &Path) -> FenceResult<(u128, u128)> {
    #[cfg(test)]
    tests::note_disk_look();
    sys::lstat_posix(dir).map(|st| (st.dev.into(), st.ino.into()))
}

#[cfg(windows)]
fn identity(dir: &Path) -> FenceResult<(u128, u128)> {
    Dir::open_root(dir)?.dir_identity().map(|id| (id.volume_id, id.file_id))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{cell::Cell, fs, os::unix::fs::symlink};

    thread_local! {
        static DISK_LOOKS: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn note_disk_look() {
        DISK_LOOKS.with(|n| n.set(n.get() + 1));
    }

    fn count_looks<T>(f: impl FnOnce() -> T) -> (T, usize) {
        DISK_LOOKS.with(|n| n.set(0));
        let out = f();
        (out, DISK_LOOKS.with(Cell::get))
    }

    #[test]
    fn eighty_worktrees_do_not_grow_the_number_of_disk_looks() {
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-publish-wt80-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        let main = top.join("main");
        fs::create_dir_all(top.join("outside")).unwrap();
        fs::create_dir_all(&main).unwrap();
        git(&main, &["init", "-q"]);
        fs::write(main.join("a.py"), "x = 1\n").unwrap();
        git(&main, &["add", "a.py"]);
        git(&main, &["-c", "user.name=T", "-c", "user.email=t@e.invalid", "commit", "-qm", "init"]);
        symlink("outside", top.join("res")).unwrap();
        let add_wt = |i: usize| {
            let wt = top.join(format!("w{i}"));
            let admin = main.join(format!(".git/worktrees/w{i}"));
            fs::create_dir_all(&wt).unwrap();
            fs::create_dir_all(&admin).unwrap();
            fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display())).unwrap();
            fs::write(admin.join("commondir"), "../..\n").unwrap();
            fs::write(admin.join("gitdir"), format!("{}\n", wt.join(".git").display())).unwrap();
            fs::write(admin.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            wt
        };
        add_wt(0);
        let (_, looks_1) = count_looks(|| Destination::new(top.join("res/r1").to_str().unwrap(), Some(&main)).unwrap());
        let mut last_wt = top.join("w0");
        for i in 1..80 {
            last_wt = add_wt(i);
        }
        let (_, looks_80) = count_looks(|| Destination::new(top.join("res/r80").to_str().unwrap(), Some(&main)).unwrap());
        assert_eq!(looks_80, looks_1, "disk looks grew with worktree count: 1 -> {looks_1}, 80 -> {looks_80}");
        symlink("../outside", last_wt.join("hop")).unwrap();
        assert!(Destination::new(last_wt.join("hop/v").to_str().unwrap(), Some(&main)).is_err());
        fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn a_folder_that_becomes_a_link_after_the_check_is_not_followed() {
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-publish-{}", std::process::id()));
        for name in ["repo/plain", "outside"] {
            fs::create_dir_all(top.join(name)).unwrap();
        }
        let to = |path: &str| Destination::new(top.join(path).to_str().unwrap(), Some(&top.join("repo"))).unwrap();
        let (there, below) = (to("repo/plain/report"), to("repo/plain/new/report"));
        fs::rename(top.join("repo/plain"), top.join("repo/moved")).unwrap();
        symlink(top.join("outside"), top.join("repo/plain")).unwrap();
        assert!(there.write(b"x").is_err() && below.write(b"x").is_err());
        assert_eq!(fs::read_dir(top.join("outside")).unwrap().count(), 0);

        // The same places are fine as soon as the folder is one again.
        fs::remove_file(top.join("repo/plain")).unwrap();
        fs::rename(top.join("repo/moved"), top.join("repo/plain")).unwrap();
        there.write(b"x").unwrap();
        below.write(b"y").unwrap();
        assert_eq!(fs::read(top.join("repo/plain/new/report")).unwrap(), b"y");
        fs::remove_dir_all(top).unwrap();
    }

    /// Runs Git in the folder, with no settings of the user.
    fn git(folder: &Path, args: &[&str]) {
        let spec = crate::supervisor::ChildSpec {
            exe: "git".into(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            cwd: folder.to_path_buf(),
            env_overrides: vec![("GIT_CONFIG_GLOBAL".into(), "/dev/null".into()), ("GIT_CONFIG_NOSYSTEM".into(), "1".into())],
            stdout_limit: 1 << 20,
            stderr_limit: 1 << 20,
        };
        let out = crate::supervisor::run_child_with_deadline(&spec, std::time::Instant::now() + std::time::Duration::from_secs(30)).unwrap();
        assert_eq!(out.exit_code, Some(0), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn a_file_that_was_staged_after_the_first_look_is_not_replaced() {
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-publish-staged-{}", std::process::id()));
        fs::create_dir_all(&top).unwrap();
        git(&top, &["init", "-q"]);
        let place = |name: &str| {
            fs::write(top.join(name), "KEEP ME").unwrap();
            Destination::new(top.join(name).to_str().unwrap(), Some(&top)).unwrap()
        };
        let (early, free) = (place("early"), place("free"));
        git(&top, &["add", "early"]);
        let why = early.write(b"x").unwrap_err().message;
        assert!(why.contains("Git tracks this file") && fs::read(top.join("early")).unwrap() == b"KEEP ME", "{why}");
        free.write(b"x").unwrap();
        assert_eq!(fs::read(top.join("free")).unwrap(), b"x");
        #[cfg(feature = "failpoints")]
        {
            let _serial = crate::failpoints::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            let (late, folder, writer) = (place("late"), top.clone(), std::thread::current().id());
            crate::failpoints::install("atomic_write_before_rename", Box::new(move |_| {
                // The other tests write at the same time.
                if std::thread::current().id() == writer {
                    git(&folder, &["add", "late"]);
                }
            }));
            let result = late.write(b"x");
            crate::failpoints::clear("atomic_write_before_rename");
            assert!(result.unwrap_err().message.contains("Git tracks this file"));
            assert_eq!(fs::read(top.join("late")).unwrap(), b"KEEP ME");
            let names = fs::read_dir(&top).unwrap().count();
            assert_eq!(names, 4, "the new file is gone too");
        }
        fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn a_place_beside_a_lease_is_asked_about_again_before_the_report_is_there() {
        use std::os::unix::fs::PermissionsExt;
        let top = std::env::temp_dir().canonicalize().unwrap().join(format!("gf-publish-lease-{}", std::process::id()));
        for name in ["repo/.git/objects", "repo/.git/refs", "task"] {
            fs::create_dir_all(top.join(name)).unwrap();
        }
        fs::write(top.join("repo/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(top.join("repo/.git/config"), "[core]\n\trepositoryformatversion = 0\n").unwrap();
        let rights = |name: &str, mode| fs::set_permissions(top.join(name), fs::Permissions::from_mode(mode)).unwrap();
        rights("task", 0o755);
        fs::write(top.join("task/lease"), "x").unwrap();
        rights("task/lease", 0o644);
        let place = Destination::of_lease(top.join("task/report").to_str().unwrap(), &top.join("repo"), &top.join("task/lease")).unwrap();
        place.write(b"x").unwrap();
        for (name, open, closed) in [("task", 0o777, 0o755), ("task/report", 0o666, 0o600)] {
            rights(name, open);
            assert!(place.write(b"y").is_err(), "{name}");
            rights(name, closed);
        }
        assert_eq!(fs::read(top.join("task/report")).unwrap(), b"x");
        place.write(b"y").unwrap();
        fs::remove_dir_all(top).unwrap();
    }
}
