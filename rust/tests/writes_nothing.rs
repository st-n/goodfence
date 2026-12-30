#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Looking at a project changes nothing in it and nothing in its Git folder. So it also works where nobody may write, and
//! no path that a caller names leads into a Git folder.

#[path = "support/repo.rs"]
mod support;

use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
};
use support::{Repo, lines, text};

const HIDES: &str = "only a `merge` attribute hides";
const CI: &[&str] = &["check", "--ci", "--target", "origin/main"];

/// Every command that only looks, and what it is asked. `TASK` is a folder outside the project.
const LOOKS: &[&[&str]] = &[
    CI,
    &["check"],
    &["check", "--format", "sarif", "--output", "TASK/report"],
    &["check", "--lease", "TASK/lease.toml"],
    &["lease-check", "--lease", "TASK/lease.toml"],
    &["report"],
    &["review", "pack", "--target", "origin/main", "--dry-run"],
    &["review", "pack", "--target", "origin/main", "--out", "TASK/pack"],
    &["impact"],
    &["facts", "--jsonl"],
    &["facts", "--jsonl", "--check"],
    &["hook", "pre-push", "--head"],
];

/// The branch `work` and its target changed one file at its two ends.
fn apart(target: &str) -> Repo {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"origin/main\"\n");
    repo.write("src/a.py", &lines(20));
    repo.publish("start");
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("src/a.py", &lines(20).replace("v19 = 19", "v19 = 'work'"));
    repo.commit("work");
    repo.git(&["switch", "-q", "main"]);
    repo.write("src/a.py", &lines(20).replace(target, "v = 'target'"));
    repo.publish("target");
    repo.git(&["switch", "-q", "work"]);
    // Without loose objects there is no folder yet for any object of the merge.
    repo.git(&["repack", "-adq"]);
    repo.git(&["prune-packed"]);
    let task = outside(&repo, "task");
    fs::create_dir(&task).unwrap();
    let base = repo.git(&["merge-base", "HEAD", "main"]);
    let lease = format!("schema = 1\nbase = \"{}\"\nallow_globs = [\"src/**\"]\n", base.trim());
    fs::write(task.join("lease.toml"), lease).unwrap();
    for path in [task.clone(), task.join("lease.toml")] {
        allow(&path, 0o700);
    }
    repo
}

fn clean() -> Repo {
    apart("v0 = 0")
}

fn outside(repo: &Repo, name: &str) -> PathBuf {
    repo.root.parent().unwrap().join(name)
}

fn allow(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

type Row = (PathBuf, u32, (i64, i64), Vec<u8>);

/// Everything below `dir`: rights, the time of the last change, and what is in it.
fn state(dir: &Path) -> Vec<Row> {
    let mut rows = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let meta = path.symlink_metadata().unwrap();
        let body = if meta.is_symlink() {
            fs::read_link(&path).unwrap().into_os_string().into_encoded_bytes()
        } else if meta.is_dir() {
            rows.extend(state(&path));
            Vec::new()
        } else {
            fs::read(&path).unwrap()
        };
        rows.push((path, meta.mode(), (meta.mtime(), meta.mtime_nsec()), body));
    }
    rows.sort();
    rows
}

/// The exit code and the answer, after proof that nothing below `dirs` changed.
#[track_caller]
fn looks(repo: &Repo, args: &[&str], dirs: &[&Path]) -> (Option<i32>, String) {
    let before: Vec<_> = dirs.iter().map(|dir| state(dir)).collect();
    let out = if args == ["hook", "stop"] { repo.stop() } else { repo.goodfence(args) };
    for (dir, before) in dirs.iter().zip(before) {
        let after = state(dir);
        let changed: Vec<_> = after.iter().filter(|row| !before.contains(row)).map(|row| &row.0).collect();
        assert!(changed.is_empty() && after.len() == before.len(), "{args:?} changed {changed:?}");
    }
    (out.status.code(), text(&out.stdout) + &text(&out.stderr))
}

/// Does something while nobody may write below `dir`.
fn protected(dir: &Path, work: impl Fn()) {
    protect(dir, true);
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
    // Otherwise nobody could delete the folder.
    protect(dir, false);
    done.unwrap_or_else(|why| std::panic::resume_unwind(why));
}

/// Takes the right to write from everything below `dir`, or gives it back.
fn protect(dir: &Path, is_protected: bool) {
    if !is_protected {
        allow(dir, 0o755);
    }
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let meta = path.symlink_metadata().unwrap();
        if meta.is_dir() {
            protect(&path, is_protected);
        } else if meta.is_file() {
            allow(&path, if is_protected { 0o444 } else { 0o644 });
        }
    }
    if is_protected {
        allow(dir, 0o555);
    }
}

#[test]
fn no_command_that_looks_changes_a_project_and_each_works_without_the_right_to_write() {
    let repo = clean();
    let task = outside(&repo, "task");
    let ask = |args: &[&str]| {
        let args: Vec<String> = args.iter().map(|word| word.replace("TASK", task.to_str().unwrap())).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, said) = looks(&repo, &args, &[&repo.root]);
        for made in ["pack", "report"].map(|name| task.join(name)).iter().filter(|made| made.exists()) {
            if made.is_dir() { fs::remove_dir_all(made) } else { fs::remove_file(made) }.unwrap();
        }
        assert_eq!(code, Some(0), "{args:?}: {said}");
    };
    let all = || LOOKS.iter().copied().chain([&["hook", "stop"][..]]);
    all().for_each(ask);
    protected(&repo.root, || all().for_each(ask));
}

/// Some versions of Git renew the date of an object that they would write if it is there already, also in a folder that they
/// only borrow from.
#[test]
fn a_merge_that_was_made_before_keeps_its_dates() {
    let repo = clean();
    repo.git(&["switch", "-q", "-c", "merged"]);
    repo.git(&["merge", "-q", "--no-edit", "main"]);
    repo.git(&["switch", "-q", "work"]);
    repo.git(&["repack", "-adq"]);
    let (code, said) = looks(&repo, CI, &[&repo.root]);
    assert_eq!(code, Some(0), "{said}");
}

/// Whoever prepares the folders of `.git/objects` as links chooses no place where the check writes.
#[test]
fn links_in_the_object_folder_lead_no_file_elsewhere() {
    let repo = clean();
    let elsewhere = outside(&repo, "elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    for n in 0..=255 {
        let _ = symlink(&elsewhere, repo.root.join(format!(".git/objects/{n:02x}")));
    }
    let (code, said) = looks(&repo, CI, &[&repo.root, &elsewhere]);
    assert_eq!(code, Some(0), "{said}");
}

/// A `merge` attribute hides a conflict from Git, but not from the check, wherever it stands. That holds without the right
/// to write too.
#[test]
fn no_attribute_hides_a_conflict() {
    let both = "v19 = 19";
    let conflict = |repo: &Repo, why: &str| {
        let (code, said) = looks(repo, CI, &[&repo.root]);
        assert!(code == Some(2) && said.contains(why), "{code:?} {said}");
    };
    let row = "*.py merge=union\n";
    let repo = apart(both);
    conflict(&repo, "prospective merge conflict at src/a.py");
    for file in [".git/info/attributes", ".gitattributes", "src/.gitattributes"] {
        repo.write(file, row);
        conflict(&repo, HIDES);
        protected(&repo.root, || conflict(&repo, HIDES));
        fs::remove_file(repo.root.join(file)).unwrap();
    }
    // Git matches the name as the setting of the repository says.
    repo.write(".git/info/attributes", "*.PY merge=union\n");
    conflict(&repo, "prospective merge conflict at src/a.py");
    repo.git(&["config", "core.ignorecase", "true"]);
    conflict(&repo, HIDES);
    repo.git(&["config", "core.ignorecase", "false"]);
    fs::remove_file(repo.root.join(".git/info/attributes")).unwrap();
    repo.write(".gitattributes", row);
    repo.commit("the attribute is a part of the change");
    conflict(&repo, HIDES);
}

/// A linked work folder, a submodule, a shallow clone and one without the old files.
#[test]
fn every_kind_of_clone_is_merged_without_a_change() {
    for (target, code) in [("v0 = 0", 0), ("v19 = 19", 2)] {
        let repo = apart(target);
        repo.git(&["config", "uploadpack.allowFilter", "true"]);
        repo.git(&["branch", "-f", "main", "origin/main"]);
        let top = repo.root.parent().unwrap();
        let from = format!("file://{}", repo.root.display());
        repo.git(&["worktree", "add", "-q", "../linked", "-b", "linked", "work"]);
        let clone = |options: &[&str], to: &str| repo.git(&[&["clone", "-q", "-b", "work"], options, &[to]].concat());
        clone(&["--depth", "2", "--no-single-branch", &from], "../shallow");
        clone(&["--filter=blob:none", &from], "../partial");
        let outer = Repo::new();
        outer.git(&["-c", "protocol.file.allow=always", "submodule", "--quiet", "add", "-b", "work", &from, "part"]);
        let git = repo.root.join(".git");
        for (dir, admin) in [
            (top.join("linked"), git.clone()),
            (top.join("shallow"), git.clone()),
            (outer.root.join("part"), outer.root.join(".git")),
        ] {
            let args = [CI, &["--root", dir.to_str().unwrap()]].concat();
            let (got, said) = looks(&repo, &args, &[&dir, &admin]);
            assert_eq!(got, Some(code), "{dir:?}: {said}");
            assert_eq!(said.contains("prospective merge conflict"), code == 2, "{dir:?}: {said}");
        }
        // The old version of the file is missing here, and nothing may fetch it.
        let partial = top.join("partial");
        let args = [CI, &["--root", partial.to_str().unwrap()]].concat();
        let (got, said) = looks(&repo, &args, &[&partial, &git]);
        assert!(got == Some(2) && said.contains("missing"), "{got:?} {said}");
    }
}

/// Git starts programs from its folder, so a report there could be one. It does not count whose folder it is, what it is
/// called, or whether it is there yet.
#[test]
fn no_report_and_no_pack_goes_into_a_git_folder() {
    let repo = clean();
    let top = repo.root.parent().unwrap();
    repo.git(&["worktree", "add", "-q", "../linked", "-b", "linked", "work"]);
    repo.git(&["clone", "-q", "-b", "work", "--separate-git-dir", "../apart", ".", "../files"]);
    repo.git(&["clone", "-q", "--bare", ".", "../bare"]);
    repo.git(&["init", "-q", "../stranger"]);
    let outer = Repo::new();
    let from = format!("file://{}", repo.root.display());
    outer.git(&["-c", "protocol.file.allow=always", "submodule", "--quiet", "add", "-b", "work", &from, "part"]);
    let part = outer.root.join("part");
    let (root, linked, files) = (repo.root.clone(), top.join("linked"), top.join("files"));
    symlink(root.join(".git/hooks"), top.join("way")).unwrap();
    let ask = |root: &Path, path: &Path| {
        let root = root.to_str().unwrap();
        let [report, facts, pack] = ["report", "facts", "pack"].map(|end| path.with_extension(end).into_os_string().into_string().unwrap());
        [
            &["check", "--ci", "--target", "origin/main", "--format", "sarif", "--root", root, "--output", &report][..],
            &["facts", "--jsonl", "--root", root, "--output", &facts],
            &["review", "pack", "--target", "origin/main", "--root", root, "--out", &pack],
        ]
        .map(|args| (repo.goodfence(args), args.join(" ")))
    };
    // Whoever owns a folder can give it the rights of a shared one, and Git takes a `HEAD` that is a link.
    repo.git(&["clone", "-q", "--bare", ".", "../shared"]);
    allow(&top.join("shared/hooks"), 0o1777);
    repo.git(&["init", "-q", "--bare", "../headed"]);
    fs::remove_file(top.join("headed/HEAD")).unwrap();
    symlink("refs/heads/none", top.join("headed/HEAD")).unwrap();
    let folders = [
        &root, &linked, &files, &outer.root, &top.join("bare"), &top.join("apart"), &top.join("stranger"), &top.join("shared"), &top.join("headed"),
    ];
    let before = folders.map(|dir| state(dir));
    for (project, place) in [
        (&root, root.join(".git/hooks")),
        (&root, root.join(".git")),
        (&root, top.join("task/../repo/.git/info")),
        (&root, top.join("way")),
        (&root, top.join("bare/hooks")),
        (&root, top.join("shared/hooks")),
        (&root, top.join("headed/hooks")),
        (&root, top.join("stranger/.git/hooks")),
        (&linked, root.join(".git/hooks")),
        (&linked, root.join(".git/worktrees/linked")),
        (&files, top.join("apart/hooks")),
        (&part, outer.root.join(".git/hooks")),
        (&part, outer.root.join(".git/modules/part/hooks")),
        (&outer.root, outer.root.join(".git/modules/part/hooks")),
    ] {
        for (out, asked) in ask(project, &place.join("post-merge")) {
            assert_eq!(out.status.code(), Some(2), "{asked}: {}{}", text(&out.stdout), text(&out.stderr));
        }
    }
    let after = folders.map(|dir| state(dir));
    assert!(before == after, "a Git folder has changed");
    // It can become a Git folder later, and some disks take each spelling for the same name.
    for place in ["task/.git", "task/.GIT/hooks", "task/new/.Git/hooks"] {
        for (out, asked) in ask(&root, &top.join(place).join("post-merge")) {
            assert_eq!(out.status.code(), Some(2), "{asked}: {}{}", text(&out.stdout), text(&out.stderr));
        }
    }
    assert_eq!(fs::read_dir(top.join("task")).unwrap().count(), 1, "only the lease is there");
    // Names that only look alike are nothing of Git.
    for place in ["task/.github", "task/notes.git", "task/plain"] {
        let dir = top.join(place);
        fs::create_dir(&dir).unwrap();
        allow(&dir, 0o700);
        fs::write(dir.join("HEAD"), "a file of somebody\n").unwrap();
        for (out, asked) in ask(&root, &dir.join("made")) {
            assert_eq!(out.status.code(), Some(0), "{asked}: {}{}", text(&out.stdout), text(&out.stderr));
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 4, "{place}");
    }
}

/// Whoever works in the project around a submodule could change a lease there. In the Git folder of a stranger a lease is
/// only read.
#[test]
fn a_lease_leaves_nothing_in_a_git_folder() {
    let repo = clean();
    let outer = Repo::new();
    let from = format!("file://{}", repo.root.display());
    outer.git(&["-c", "protocol.file.allow=always", "submodule", "--quiet", "add", "-b", "work", &from, "part"]);
    outer.git(&["init", "-q", "../stranger"]);
    let top = outer.root.parent().unwrap();
    let lease = fs::read(outside(&repo, "task/lease.toml")).unwrap();
    for (place, code, remembers) in [
        (outer.root.join(".git/task"), 1, false),
        (outer.root.join("task"), 1, false),
        (top.join("stranger/.git/task"), 0, false),
        (top.join("task"), 0, true),
    ] {
        fs::create_dir(&place).unwrap();
        fs::write(place.join("lease.toml"), &lease).unwrap();
        for (path, mode) in [(place.clone(), 0o700), (place.join("lease.toml"), 0o600)] {
            allow(&path, mode);
        }
        let file = place.join("lease.toml");
        let out = outer.goodfence(&["lease-check", "--root", "part", "--lease", file.to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(code), "{place:?}: {}{}", text(&out.stdout), text(&out.stderr));
        assert_eq!(fs::read_dir(&place).unwrap().count(), if remembers { 2 } else { 1 }, "{place:?}");
        if !remembers {
            let report = place.join("report");
            let args = ["check", "--root", "part", "--lease", file.to_str().unwrap(), "--output", report.to_str().unwrap()];
            assert_eq!(outer.goodfence(&args).status.code(), Some(2), "{place:?}");
            assert!(!report.exists(), "{place:?}");
        }
    }
}
