//! A checkout that belongs to another user, as a container job finds it: who may read it, and what must stay one's own.
//!
//! A preloaded library stands in for the other user, for goodfence and for Git alike, so that Git itself is the judge of
//! what `safe.directory` means.
#![cfg(target_os = "linux")] // The stand-in is a preload.
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.

#[path = "support/repo.rs"]
mod support;

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use support::{BASELINE, CONFIG, Repo, text};

/// `GF_FOREIGN` names what belongs to user 4242, as `device:inode` words.
const OWNERS: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
static int foreign(dev_t dev, ino_t ino) {
    char *all = getenv("GF_FOREIGN"), word[64];
    snprintf(word, sizeof word, " %llu:%llu ", (unsigned long long)dev, (unsigned long long)ino);
    return all && strstr(all, word);
}
#define OWNER(name, params, args) \
    int name params { \
        static int (*real) params; \
        if (!real) real = dlsym(RTLD_NEXT, #name); \
        int rc = real args; \
        if (rc == 0 && foreign(b->st_dev, b->st_ino)) b->st_uid = 4242; \
        return rc; \
    }
#define BOTH(name, kind) \
    OWNER(name, (const char *p, struct kind *b), (p, b)) \
    OWNER(l##name, (const char *p, struct kind *b), (p, b)) \
    OWNER(f##name, (int f, struct kind *b), (f, b))
BOTH(stat, stat)
BOTH(stat64, stat64)
OWNER(fstatat, (int f, const char *p, struct stat *b, int g), (f, p, b, g))
OWNER(fstatat64, (int f, const char *p, struct stat64 *b, int g), (f, p, b, g))
int statx(int f, const char *p, int g, unsigned int mask, struct statx *b) {
    static int (*real)(int, const char *, int, unsigned int, struct statx *);
    if (!real) real = dlsym(RTLD_NEXT, "statx");
    int rc = real(f, p, g, mask, b);
    if (rc == 0 && foreign(makedev(b->stx_dev_major, b->stx_dev_minor), b->stx_ino)) b->stx_uid = 4242;
    return rc;
}
"#;

fn owners() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("other-owner-{}", std::process::id()));
        let (source, library) = (base.with_extension("c"), base.with_extension("so"));
        fs::write(&source, OWNERS).unwrap();
        let built = Command::new("cc").args(["-shared", "-fPIC", "-o"]).arg(&library).arg(&source).arg("-ldl").status();
        assert!(built.is_ok_and(|status| status.success()), "cc builds the stand-in for the other user");
        library
    })
}

struct World {
    repo: Repo,
    /// The checkout where the commands run.
    at: PathBuf,
    /// Not below the folders above the checkout, which may belong to the other user too.
    home: PathBuf,
    _keeps_home: Repo,
    /// What belongs to the other user, by its path from the first checkout or, after `~/`, from the home folder.
    foreign: Vec<&'static str>,
    env: Vec<(&'static str, String)>,
}

impl World {
    /// The branch `work` is one commit before the target, with a skipped test if it is `bad`.
    fn new(foreign: &[&'static str], bad: bool) -> Self {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", CONFIG);
        repo.write(".goodfence/baseline.toml", BASELINE);
        repo.publish("start");
        repo.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("tests/test_a.py", &format!("import pytest\n\n\n{}def test_a():\n    assert 1 + 1 == 2\n", if bad { "@pytest.mark.skip\n" } else { "" }));
        repo.commit("work");
        let apart = Repo::new();
        let home = apart.root.parent().unwrap().join("home");
        fs::create_dir_all(&home).unwrap();
        Self { at: repo.root.clone(), repo, home, _keeps_home: apart, foreign: foreign.to_vec(), env: Vec::new() }
    }

    fn top(&self) -> &str {
        self.at.to_str().unwrap()
    }

    /// A path as in `foreign`.
    fn place(&self, path: &str) -> PathBuf {
        path.strip_prefix("~/").map_or_else(|| self.repo.root.join(path), |rest| self.home.join(rest))
    }

    fn settings(&self, text: &str) {
        fs::write(self.home.join(".gitconfig"), text).unwrap();
    }

    fn trusted(self) -> Self {
        self.settings(&format!("[safe]\n\tdirectory = {}\n", self.top()));
        self
    }

    fn run(&self, program: &str, args: &[&str], input: &str) -> (i32, String) {
        let words = self.foreign.iter().map(|path| {
            let st = self.place(path).symlink_metadata().unwrap();
            format!(" {}:{} ", st.dev(), st.ino())
        });
        let mut child = Command::new(program)
            .args(args)
            .current_dir(&self.at)
            .env("LD_PRELOAD", owners())
            .env("GF_FOREIGN", words.collect::<String>())
            .env("HOME", &self.home)
            .env("GOODFENCE_STATE_DIR", self.home.join("state"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_CONFIG_GLOBAL")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("CI")
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // A command that asks for nothing can be gone by now.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let out = child.wait_with_output().unwrap();
        (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr))
    }

    fn goodfence(&self, args: &[&str]) -> (i32, String) {
        let other = std::env::var("GOODFENCE_TEST_BIN").ok();
        self.run(other.as_deref().unwrap_or(env!("CARGO_BIN_EXE_goodfence")), args, "")
    }

    fn readers(&self) -> [(i32, String); 3] {
        READERS.map(|args| self.goodfence(args))
    }
}

/// The commands that only read, and how each one refuses.
const READERS: [&[&str]; 3] = [&["check", "--ci", "--target", "origin/main"], &["doctor"], &["review", "pack", "--dry-run"]];
const REFUSED: [i32; 3] = [2, 1, 2];

fn codes(answers: &[(i32, String); 3]) -> [i32; 3] {
    [answers[0].0, answers[1].0, answers[2].0]
}

#[test]
fn what_only_reads_takes_a_checkout_that_git_trusts() {
    // The folder alone, those above it too as in a container, and the Git folder with settings that are one's own.
    for foreign in [&["."][..], &[".", ".."], &[".", ".git"], &[".git"], &[".", ".git/HEAD", ".goodfence", "tests/test_a.py"]] {
        let world = World::new(foreign, false);
        let answers = world.readers();
        assert_eq!(codes(&answers), REFUSED, "{foreign:?}: {answers:?}");
        let world = world.trusted();
        let answers = world.readers();
        assert_eq!(codes(&answers), [0; 3], "{foreign:?}: {answers:?}");
        assert!(answers[1].1.contains("only `check --ci` works here"), "{}", answers[1].1);
        // From a folder inside, too.
        let below = world.goodfence(&["check", "--ci", "--target", "origin/main", "--root", "tests"]);
        assert_eq!(below.0, 0, "{foreign:?}: {}", below.1);
    }
    let bad = World::new(&[".", ".."], true).trusted().goodfence(READERS[0]);
    assert!(bad.0 == 1 && bad.1.contains("goodfence-test-skip-added"), "{bad:?}");
}

#[test]
fn a_linked_worktree_needs_trust_only_for_itself() {
    let mut world = World::new(&[], false);
    world.repo.git(&["switch", "-q", "main"]);
    world.repo.git(&["worktree", "add", "-q", "../linked", "work"]);
    world.at = world.repo.root.join("../linked").canonicalize().unwrap();
    for foreign in [&["../linked"][..], &["../linked", "."]] {
        world.settings("");
        world.foreign = foreign.to_vec();
        assert_eq!(codes(&world.readers()), REFUSED, "{foreign:?}");
        world = world.trusted();
        let answers = world.readers();
        assert_eq!(codes(&answers), [0; 3], "{foreign:?}: {answers:?}");
    }
}

/// These say where the repository is and how it is read.
#[test]
fn trust_in_the_folder_is_none_in_the_settings_of_the_repository() {
    for file in [".git/config", ".git/config.worktree", ".git"] {
        let world = World::new(&["."], false).trusted();
        match file {
            ".git/config.worktree" => {
                world.repo.git(&["config", "extensions.worktreeConfig", "true"]);
                world.repo.write(file, "");
            }
            ".git" => drop(world.repo.git(&["init", "-q", "--separate-git-dir", "../apart"])),
            _ => {}
        }
        assert_eq!(codes(&world.readers()), [0; 3], "{file}");
        let world = World { foreign: vec![".", file], ..world };
        let answers = world.readers();
        assert_eq!(codes(&answers), REFUSED, "{file}: {answers:?}");
        for (_, said) in &answers {
            assert!(said.contains(&format!("`{}/{file}` belongs to user 4242", world.top())), "{said}");
        }
    }
    let world = World::new(&["."], false).trusted();
    fs::set_permissions(world.repo.root.join(".git/config"), fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(codes(&world.readers()), REFUSED);
}

/// Every command that opens a checkout, with the word `ok` or `refused` for its answer.
fn all_answers(world: &World) -> Vec<(&'static str, &'static str, String)> {
    let stop = world.run(env!("CARGO_BIN_EXE_goodfence"), &["hook", "stop", "--host", "claude-code"], "{\"session_id\":\"s\"}").1;
    let [ci, doctor, pack] = world.readers();
    let mut all = vec![("check --ci", ci), ("doctor", doctor), ("review pack", pack)];
    all.push(("check", world.goodfence(&["check", "--target", "origin/main"])));
    all.push(("pre-push", world.goodfence(&["hook", "pre-push", "--head"])));
    all.push(("attach", world.goodfence(&["attach", "--target", "origin/main"])));
    let mut all: Vec<_> = all.into_iter().map(|(name, (code, said))| (name, if code == 0 { "ok" } else { "refused" }, said)).collect();
    all.push(("stop", if stop.contains("\"continue\":false") { "refused" } else { "ok" }, stop));
    all
}

/// Whoever owns such a file decides what Git does here, also where everything else is one's own.
#[test]
fn a_settings_file_of_somebody_else_is_refused_in_ones_own_checkout() {
    const LINKED: &str = ".git/worktrees/linked/";
    let everywhere = &["check --ci", "doctor", "review pack", "check", "pre-push", "attach", "stop"][..];
    for (file, refusing) in [
        (".git/config", everywhere),
        (".git/config.worktree", everywhere),
        (".git/more", everywhere),
        (".git", everywhere),
        (&*format!("{LINKED}commondir"), everywhere),
        ("~/.gitconfig", everywhere),
        ("~/more", everywhere),
        (&*format!("{LINKED}gitdir"), &["attach", "stop"]),
        (".git/worktrees", &["pre-push", "attach", "stop"]),
        (".git/info/attributes", &["pre-push"]),
        (".git/info", &["pre-push"]),
        (".git/info/exclude", &[]),
        (".git/info/grafts", &[]),
        (".git/HEAD", &[]),
        (".git/index", &[]),
    ] {
        let mut world = World::new(&[], false);
        let settings = "[user]\n\tname = x\n";
        match file {
            ".git/config.worktree" => world.repo.write(file, settings),
            ".git/more" => {
                world.repo.write(file, settings);
                world.repo.git(&["config", "include.path", "more"]);
            }
            ".git" => drop(world.repo.git(&["init", "-q", "--separate-git-dir", "../apart"])),
            "~/.gitconfig" => world.settings(settings),
            "~/more" => {
                fs::write(world.home.join("more"), settings).unwrap();
                world.settings("[include]\n\tpath = more\n");
            }
            ".git/info/attributes" | ".git/info" => world.repo.write(".git/info/attributes", "* text=auto\n"),
            ".git/info/exclude" | ".git/info/grafts" => world.repo.write(file, "# nothing\n"),
            _ if LINKED.starts_with(file) || file.starts_with(LINKED) => {
                world.repo.git(&["switch", "-q", "main"]);
                world.repo.git(&["worktree", "add", "-q", "../linked", "work"]);
                world.at = world.repo.root.join("../linked").canonicalize().unwrap();
            }
            _ => {}
        }
        for (name, answer, said) in all_answers(&world) {
            assert_eq!(answer, "ok", "own {file}: {name}: {said}");
        }
        let file: &'static str = String::leak(file.to_owned());
        world.foreign = vec![file];
        for (name, answer, said) in all_answers(&world) {
            assert_eq!(answer, if refusing.contains(&name) { "refused" } else { "ok" }, "{file}: {name}: {said}");
            let named = file.rsplit('/').next().unwrap();
            assert!(answer == "ok" || said.contains(&format!("{named}`")), "{file}: {name}: {said}");
        }
        // As in 0.18.0, a file that everybody can write is no more one's own than that of another user.
        world.foreign.clear();
        let before = world.place(file).metadata().unwrap().mode() & 0o755;
        for more in [0o020, 0o022] {
            let mode = before | more;
            fs::set_permissions(world.place(file), fs::Permissions::from_mode(mode)).unwrap();
            for (name, answer, said) in all_answers(&world) {
                // A private group adds no writer, even on a worktree pointer.
                let is_refused = refusing.contains(&name) && more == 0o022;
                assert_eq!(answer, if is_refused { "refused" } else { "ok" }, "{file} {mode:o}: {name}: {said}");
                assert!(more == 0o020 || answer == "ok" || said.contains("chmod o-w"), "{file}: {name}: {said}");
            }
        }
    }
}

/// The hooks refuse Git folders that everybody on the machine can write to, as 0.18.0 does, while keeping an
/// ordinary private-group checkout (umask 002) and unrelated Git subfolders free.
#[test]
fn open_git_folders_are_refused_as_in_published_release() {
    let all_ok = |world: &World, label: &str| {
        for (name, answer, said) in all_answers(world) {
            assert_eq!(answer, "ok", "{label}: {name}: {said}");
        }
    };
    let expect_refused = |world: &World, refusing: &[&str], label: &str| {
        for (name, answer, said) in all_answers(world) {
            let want = if refusing.contains(&name) { "refused" } else { "ok" };
            assert_eq!(answer, want, "{label}: {name}: {said}");
            if answer == "refused" && matches!(name, "pre-push" | "stop" | "check" | "check --ci") {
                assert!(said.contains("chmod"), "{label}: {name}: {said}");
            }
        }
    };

    // Main checkout: open `.git`, open checkout, sticky checkout, and unrelated subfolders.
    for (rel, mode, refusing) in [
        (".git", 0o775, &[][..]),
        (".", 0o775, &[]),
        (".git/objects", 0o777, &[]),
        (".git/refs", 0o777, &[]),
        (".git/hooks", 0o777, &[]),
        (".git/objects", 0o1777, &[]),
        (".git/refs", 0o1777, &[]),
        (".git/hooks", 0o1777, &[]),
        (".git", 0o777, &["pre-push", "attach", "stop"]),
        (".", 0o777, &["pre-push", "attach", "stop", "check", "doctor", "review pack"]),
        (".", 0o1777, &["pre-push", "attach", "stop", "check", "doctor", "review pack"]),
    ] {
        let world = World::new(&[], false);
        fs::create_dir_all(world.repo.root.join(".git/hooks")).unwrap();
        let target = world.repo.root.join(rel);
        fs::set_permissions(&target, fs::Permissions::from_mode(mode)).unwrap();
        expect_refused(&world, refusing, &format!("main {rel} {mode:o}"));
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Linked worktree: open worktree entry, common `.git`, main checkout, sticky worktree checkout, and sticky entry.
    for (rel, mode, refusing) in [
        (".git/worktrees/linked", 0o775, &[][..]),
        (".git/worktrees/linked", 0o1777, &["pre-push", "attach", "stop"]),
        (".git", 0o1777, &["pre-push", "attach", "stop"]),
        (".git/worktrees/linked", 0o777, &["pre-push", "attach", "stop"]),
        (".git", 0o777, &["pre-push", "attach", "stop"]),
        (".", 0o777, &["pre-push", "attach", "stop"]),
        ("../linked", 0o777, &["attach", "stop", "check", "doctor", "review pack"]),
        ("../linked", 0o1777, &["pre-push", "attach", "stop", "check", "doctor", "review pack"]),
    ] {
        let mut world = World::new(&[], false);
        world.repo.git(&["switch", "-q", "main"]);
        world.repo.git(&["worktree", "add", "-q", "../linked", "work"]);
        world.at = world.repo.root.join("../linked").canonicalize().unwrap();
        let target = world.repo.root.join(rel);
        fs::set_permissions(&target, fs::Permissions::from_mode(mode)).unwrap();
        expect_refused(&world, refusing, &format!("linked {rel} {mode:o}"));
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // Sticky parent above a normal checkout stays free everywhere; non-sticky world-writable parent stops pre-push.
    let world = World::new(&[], false);
    let parent = world.repo.root.parent().unwrap().to_path_buf();
    let before = parent.metadata().unwrap().mode() & 0o7777;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o1777)).unwrap();
    all_ok(&world, "sticky parent");
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
    let (code, said) = world.goodfence(&["hook", "pre-push", "--head"]);
    fs::set_permissions(&parent, fs::Permissions::from_mode(before)).unwrap();
    assert!(code == 2 && said.contains("chmod o-w"), "open parent pre-push: {code} {said}");
}

/// The hooks refuse only what they go by.
#[test]
fn a_hook_takes_what_it_does_not_need_from_somebody_else() {
    let refusing = |world: &World| all_answers(world).into_iter().filter(|(_, answer, _)| *answer != "ok").collect::<Vec<_>>();
    // Nothing leads from the main checkout to its linked worktrees.
    let mut world = World::new(&[], false);
    world.repo.git(&["worktree", "add", "-q", "--detach", "../linked"]);
    world.foreign = vec![".git/worktrees"];
    assert_eq!(refusing(&world), []);
    // In a sticky folder, nobody can replace the entry of somebody else.
    world.foreign.clear();
    world.at = world.repo.root.join("../linked").canonicalize().unwrap();
    fs::set_permissions(world.repo.root.join(".git/worktrees"), fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(refusing(&world), []);
    // No attributes are in this folder.
    let world = World::new(&[".git/info"], false);
    assert_eq!(refusing(&world), []);
    // Without a policy, the attributes judge nothing. A push that only deletes a branch brings nothing to judge.
    let world = World::new(&[".git/info/attributes"], false);
    world.repo.write(".git/info/attributes", "* text=auto\n");
    let null = "0".repeat(40);
    let push = |name: &str, new: &str, old: &str| {
        let line = format!("{name} {new} refs/heads/work {old}\n");
        world.run(env!("CARGO_BIN_EXE_goodfence"), &["hook", "pre-push", "origin", "../nowhere"], &line)
    };
    let head = world.repo.head();
    assert_eq!(push("refs/heads/work", &head, &null).0, 2);
    assert_eq!(push("(delete)", &null, &head).0, 0);
    // A branch that moves back brings no new commit, but it is judged.
    let main = world.repo.git(&["rev-parse", "main"]).trim().to_owned();
    let line = format!("refs/heads/main {main} refs/heads/main {head}\n");
    assert_eq!(world.run(env!("CARGO_BIN_EXE_goodfence"), &["hook", "pre-push", "origin", "../nowhere"], &line).0, 2);
    let bare = World::new(&[".git/info/attributes"], false);
    bare.repo.write(".git/info/attributes", "* text=auto\n");
    bare.repo.git(&["checkout", "-q", "--orphan", "empty"]);
    bare.repo.git(&["rm", "-rqf", "."]);
    bare.repo.write("a.py", "x = 1\n");
    bare.repo.commit("no policy");
    bare.repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    bare.repo.git(&["branch", "-qD", "main", "work"]);
    let (code, said) = bare.goodfence(&["hook", "pre-push", "--head"]);
    assert_eq!(code, 0, "{said}");
}

#[test]
fn a_refusal_names_both_users_and_the_way_out() {
    let world = World::new(&["."], false);
    let us = world.home.metadata().unwrap().uid();
    let top = world.top();
    let [ci, doctor, pack] = world.readers();
    for (_, said) in [world.goodfence(&["check"]), ci, doctor, pack] {
        assert!(said.contains(&format!("`{top}` belongs to user 4242, and goodfence runs as user {us}. Run it as user 4242")), "{said}");
        assert!(said.contains(&format!("`chown -R {us} {top}`")), "{said}");
        assert!(said.contains(&format!("`git config --global --add safe.directory {top}` is enough for `check --ci`, `doctor` and `review pack`")), "{said}");
    }
}

/// The owner of a folder above can put another checkout in its place, also where nobody else may list that folder.
#[test]
fn a_folder_of_somebody_else_above_the_checkout_is_refused_by_its_owner() {
    let world = World::new(&[".."], false);
    let above = world.repo.root.parent().unwrap().to_owned();
    let answers = [0o755, 0o311].map(|mode| {
        fs::set_permissions(&above, fs::Permissions::from_mode(mode)).unwrap();
        let check = world.goodfence(&["check"]);
        let stop = world.run(env!("CARGO_BIN_EXE_goodfence"), &["hook", "stop", "--host", "claude-code"], "{\"session_id\":\"s\"}");
        fs::set_permissions(&above, fs::Permissions::from_mode(0o755)).unwrap();
        [check, stop]
    });
    for (code, said) in answers.iter().flatten() {
        assert!(said.contains(&format!("`{}` belongs to user 4242, who can replace everything below it", above.display())) && !said.contains("chown"), "{code} {said}");
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!((answers[0][0].0, answers[0][1].1.contains("this work was NOT checked: other users")), (2, true), "{answers:?}");
}

/// What writes into the checkout, or judges it while somebody works there, does not ask Git.
#[test]
fn what_writes_or_judges_the_work_is_as_strict_as_before() {
    let hook = |world: &World| world.run(env!("CARGO_BIN_EXE_goodfence"), &["hook", "stop", "--host", "claude-code"], "{\"session_id\":\"s\"}");
    let world = World::new(&["."], true);
    let stop = hook(&world);
    let world = world.trusted();
    assert_eq!(hook(&world), stop);
    for args in [&["check"][..], &["attach"], &["init"], &["hook", "pre-push", "--head"]] {
        let (code, said) = world.goodfence(args);
        assert!(code == 2 && said.contains("belongs to user 4242"), "{args:?}: {code} {said}");
    }
}

/// Git runs under the same stand-in, and goodfence agrees with it about every way to write the setting.
#[test]
fn trust_is_read_as_git_reads_it() {
    let world = World::new(&["."], false);
    let (top, home) = (world.top().to_owned(), world.home.to_str().unwrap().to_owned());
    let above = Path::new(&top).parent().unwrap().to_str().unwrap().to_owned();
    symlink(&above, world.home.join("way")).unwrap();
    fs::write(world.home.join("more"), "[safe]\n\tdirectory = *\n").unwrap();
    let mut seen = [0; 2];
    let mut compare = |world: &World, what: &str| {
        let git = world.run("git", &["status", "--porcelain"], "");
        let ours = world.goodfence(READERS[0]);
        assert_eq!((git.0 == 0, ours.0), (git.0 == 0, if git.0 == 0 { 0 } else { 2 }), "{what}: {git:?} {ours:?}");
        seen[usize::from(git.0 == 0)] += 1;
    };
    let entries = |values: &[&str]| values.iter().map(|value| format!("[safe]\n\tdirectory{value}\n")).collect::<String>();
    for values in [
        &[&*format!("={top}")][..], &[&format!("={top}/")], &[&format!("={above}/*")], &[&format!("={home}/way/repo")], &[&format!("={home}/way/*")],
        &["=~/way/repo"], &["=~/way/*"], &["=/*"], &["=."], &["=*"], &["=", "=*"], &[&format!("=:(optional){top}")],
        &["=*", "="], &["=*", ""], &["=./*"], &["=repo"], &[&format!("={above}")], &[&format!("={top}/*")], &[&format!("={above}/**")], &[&format!("={top}/.git")],
        &["=/nowhere", "=/nowhere/*"], &["=~nobody-of-this-name/x", "=*"],
    ] {
        world.settings(&entries(values));
        compare(&world, &format!("{values:?}"));
    }
    for condition in ["include", "includeIf \"gitdir:**\"", "includeIf \"gitdir:/**\"", "includeIf \"onbranch:**\"", &format!("includeIf \"gitdir:{top}/\"")] {
        world.settings(&format!("[{condition}]\n\tpath = more\n"));
        compare(&world, condition);
    }
    for text in ["[SAFE]\n\tDirectory = *\n", "[safe \"x\"]\n\tdirectory = *\n", ""] {
        world.settings(text);
        compare(&world, text);
    }
    let mut world = world;
    let more = format!("{home}/more");
    for env in [
        vec![("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "safe.directory"), ("GIT_CONFIG_VALUE_0", "*")],
        vec![("GIT_CONFIG_PARAMETERS", "'safe.directory'='*'")],
        vec![("GIT_CONFIG_GLOBAL", &more)],
        vec![("GIT_CONFIG_NOSYSTEM", "0"), ("GIT_CONFIG_SYSTEM", &more)],
        vec![("GIT_CONFIG_GLOBAL", &more), ("GIT_CONFIG_PARAMETERS", "'safe.directory'=''")],
    ] {
        world.env = env.iter().map(|(name, value)| (*name, (*value).to_owned())).collect();
        compare(&world, &format!("{env:?}"));
    }
    world.env.clear();
    fs::create_dir_all(world.home.join(".config/git")).unwrap();
    fs::copy(&more, world.home.join(".config/git/config")).unwrap();
    compare(&world, "XDG");
    fs::remove_dir_all(world.home.join(".config")).unwrap();
    world.repo.git(&["config", "safe.directory", "*"]);
    compare(&world, "the settings of the project");
    assert!(seen[0] > 10 && seen[1] > 10, "{seen:?}");
}

/// Git takes such a file. Whoever owns the checkout may own the home folder of a container job too.
#[test]
fn settings_that_belong_to_somebody_else_give_no_trust() {
    let world = World::new(&[".", "~/.gitconfig"], false).trusted();
    assert_eq!(codes(&world.readers()), REFUSED);
}

/// The file of the machine is looked for beside the first Git on `PATH`, which the project can bring along.
#[test]
fn a_git_of_the_project_brings_no_settings_of_the_machine() {
    let mut world = World::new(&["."], false);
    world.repo.write("etc/gitconfig", "[safe]\n\tdirectory = *\n");
    world.repo.write("bin/git", "#!/bin/sh\nexit 1\n");
    fs::set_permissions(world.repo.root.join("bin/git"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}/bin:{}", world.top(), std::env::var("PATH").unwrap());
    world.env = vec![("GIT_CONFIG_NOSYSTEM", "0".into()), ("PATH", path)];
    let (code, said) = world.goodfence(READERS[0]);
    assert!(code == 2 && said.contains("belongs to user 4242"), "{code} {said}");
}

/// The agent is above the repository. Groups and access lists can open a folder of somebody else, so its owner says
/// nothing. Only what this user may not pass cannot hold their work, such as the data of a service.
#[test]
fn a_folder_of_somebody_else_counts_by_what_this_user_may_do_there() {
    let mut world = World::new(&["src"], true);
    world.repo.write("src/test_b.py", "def test_b():\n    assert 1 + 1 == 2\n");
    world.repo.write("src/.gitignore", "*.log\n");
    world.repo.commit("shared");
    let (top, above) = (world.repo.root.clone(), world.repo.root.parent().unwrap().to_owned());
    let mode = |path: &str, bits| fs::set_permissions(top.join(path), fs::Permissions::from_mode(bits)).unwrap();
    world.at = above.clone();
    let mut wrong = Vec::new();
    for (i, (folder, rules, edits, is_told)) in [
        (0o770, 0o644, false, false), (0o770, 0o644, true, true), (0o770, 0, true, true), (0o330, 0o644, true, true), (0, 0o644, false, false),
    ].into_iter().enumerate() {
        mode("src/.gitignore", rules);
        mode("src", folder);
        std::thread::sleep(std::time::Duration::from_millis(30));
        let log = above.join(format!("log{i}.jsonl"));
        fs::write(&log, "{}\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        if edits { fs::write(top.join("src/test_b.py"), format!("import pytest\n@pytest.mark.skip\ndef test_b():\n    assert {i} + 1 == 2\n")).unwrap(); }
        let message = format!("{{\"session_id\":\"s{i}\",\"cwd\":{above:?},\"transcript_path\":{log:?}}}");
        let (code, said) = world.run(env!("CARGO_BIN_EXE_goodfence"), &["hook", "stop", "--host", "claude-code"], &message);
        mode("src", 0o755);
        mode("src/.gitignore", 0o644);
        if code != 0 || said.contains("goodfence stop hook: ") != is_told || said.is_empty() == is_told { wrong.push(format!("{folder:o} {rules:o} {edits}: {code} {said}")); }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
