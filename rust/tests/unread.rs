#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! No answer of the program leaves out silently that something could not be read.

#[path = "support/repo.rs"]
mod support;

use std::{
    ffi::OsStr,
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    process::{Command, Output},
};
use support::{BASELINE, CONFIG, Repo, text};

const RULE: &str = "[[layers.forbid]]\nid='core'\nlangs=['python']\nfrom=['core/**']\nto=['app/**']\nreason='Core stands alone.'\n";

/// Every command that counts, lists or records something. Without a file it has no answer.
const NUMBERS: [&[&str]; 4] = [&["report"], &["report", "--json"], &["report", "--layer-baseline"], &["facts", "--jsonl"]];

fn repo(config: &str) -> Repo {
    let repo = Repo::new();
    for (path, body) in [("app/x.py", "a = 1\n"), ("core/h/a.py", "import app.x\n"), (".goodfence/baseline.toml", BASELINE)] {
        repo.write(path, body);
    }
    repo.write(".goodfence/config.toml", &format!("{CONFIG}{config}"));
    repo.publish("a policy");
    repo
}

fn mode(repo: &Repo, path: &str, mode: u32) {
    fs::set_permissions(repo.root.join(path), fs::Permissions::from_mode(mode)).unwrap();
}

fn said(out: &Output) -> String {
    format!("{:?} {}{}", out.status.code(), text(&out.stdout), text(&out.stderr))
}

/// No numbers without `path`, and the check and the Stop hook name it.
#[track_caller]
fn told_everywhere(repo: &Repo, path: &str) {
    for args in NUMBERS {
        let out = repo.goodfence(args);
        assert!(out.status.code() == Some(2) && text(&out.stderr).contains(path), "{args:?}: {}", said(&out));
        assert!(!text(&out.stdout).contains("app/x.py"), "{args:?}: {}", said(&out));
    }
    // Without the policy itself, the check refuses.
    let checked = said(&repo.goodfence(&["check"]));
    let refuses = path.starts_with(".goodfence/") && checked.starts_with("Some(2)") && checked.contains(path);
    assert!(refuses || checked.contains(&format!(" goodfence-entry-unreadable {path}:1 ")), "{checked}");
    let stopped = said(&repo.stop());
    assert!(stopped.contains(path), "{stopped}");
}

#[test]
fn a_rule_for_one_generated_file_does_not_excuse_its_folder() {
    for rights in [0o000, 0o111] {
        // A session hears of a gap once, so each of the two has its own.
        let repo = repo(&format!("generated_globs=['core/h/file']\n{RULE}"));
        mode(&repo, "core/h", rights);
        told_everywhere(&repo, "core/h");
        mode(&repo, "core/h", 0o755);
    }
}

#[test]
fn a_folder_that_can_be_entered_but_not_listed_is_no_other_repository() {
    let repo = repo(RULE);
    fs::create_dir(repo.root.join("core/h/.git")).unwrap();
    repo.write("core/h/b.py", "import app.x\n");
    mode(&repo, "core/h", 0o111);
    told_everywhere(&repo, "core/h");
    mode(&repo, "core/h", 0o755);
}

#[test]
fn an_edited_policy_that_cannot_be_read_does_not_leave_the_old_one_in_force() {
    let repo = repo("");
    repo.write(".goodfence/config.toml", &format!("{CONFIG}{RULE}"));
    mode(&repo, ".goodfence/config.toml", 0);
    told_everywhere(&repo, ".goodfence/config.toml");
    mode(&repo, ".goodfence/config.toml", 0o644);
}

#[test]
fn what_the_policy_leaves_out_as_a_whole_is_not_missing() {
    let repo = repo("generated_globs=['made/**', '**/*.gen.py']\nexclude_dirs=['.git', 'private']\n");
    for (path, closed) in [("made/deep/a.py", "made/deep"), ("app/private/a.py", "app/private"), ("app/one.gen.py", "app/one.gen.py")] {
        repo.write(path, "x = 1\n");
        mode(&repo, closed, 0);
        for args in NUMBERS {
            let out = repo.goodfence(args);
            assert!(out.status.code() == Some(0), "{closed} {args:?}: {}", said(&out));
        }
        mode(&repo, closed, 0o755);
    }
}

/// Only code that is missing makes the numbers wrong. The rest is named, as the check does.
#[test]
fn what_holds_no_code_is_named_and_the_numbers_are_there() {
    let repo = repo(RULE);
    std::os::unix::fs::symlink("../app/x.py", repo.root.join("core/link.py")).unwrap();
    repo.write("secret.pem", "key\n");
    let mut named = vec!["core/link.py", "secret.pem"];
    // macOS stores no such name on its disk.
    if fs::write(repo.root.join(OsStr::from_bytes(b"caf\xe9.txt")), "x\n").is_ok() {
        named.push("caf\\xe9.txt");
    }
    repo.publish("a link, a key and an odd name");
    mode(&repo, "secret.pem", 0);
    for args in NUMBERS {
        let out = repo.goodfence(args);
        let told = text(&out.stderr);
        assert!(out.status.code() == Some(0) && named.iter().all(|path| told.contains(&format!("not read: `{path}`"))), "{args:?}: {}", said(&out));
        assert!(args[0] == "report" || text(&out.stdout).contains("core/h/a.py"), "{}", said(&out));
    }
    mode(&repo, "secret.pem", 0o644);
    // The name alone says that code is missing here.
    if fs::write(repo.root.join(OsStr::from_bytes(b"caf\xe9.py")), "x = 1\n").is_ok() {
        for args in NUMBERS {
            let out = repo.goodfence(args);
            assert!(out.status.code() == Some(2) && text(&out.stderr).contains("caf\\xe9.py"), "{args:?}: {}", said(&out));
        }
    }
}

/// Git goes on without such rules, so nobody hears of the file that they would bring back.
#[test]
fn rules_that_git_ignores_and_nobody_can_read_are_named() {
    let repo = repo("");
    repo.write(".gitignore", "*.gen.py\ncore/.gitignore\n/data/\n");
    repo.publish("ignored files");
    repo.write("core/.gitignore", "!keep.gen.py\n");
    repo.write("core/keep.gen.py", "x = 1\n");
    // A cache or a database of another account is an ordinary thing in a project.
    repo.write("data/db/.gitignore", "*\n");
    mode(&repo, "data/db/.gitignore", 0);
    mode(&repo, "data/db", 0);
    let quiet = said(&repo.goodfence(&["check"]));
    assert!(!quiet.contains("entry-unreadable") && !quiet.contains("core/.gitignore"), "{quiet}");
    mode(&repo, "core/.gitignore", 0);
    let checked = said(&repo.goodfence(&["check"]));
    assert!(checked.starts_with("Some(0)") && checked.contains("WARN goodfence-entry-unreadable core/.gitignore:1 "), "{checked}");
    mode(&repo, "core/.gitignore", 0o644);
    repo.git(&["add", "-f", "core/.gitignore"]);
    repo.publish("the rules are recorded");
    repo.git(&["rm", "-q", "--cached", "core/.gitignore"]);
    mode(&repo, "core/.gitignore", 0);
    let checked = said(&repo.goodfence(&["check"]));
    assert!(checked.starts_with("Some(1)") && checked.contains("HARD FAIL goodfence-entry-unreadable core/.gitignore:1 "), "{checked}");
    repo.publish("they are gone");
    for args in [&["report"][..], &["facts", "--jsonl"]] {
        let out = repo.goodfence(args);
        assert!(out.status.code() == Some(0) && text(&out.stderr).contains("not read: `core/.gitignore`"), "{args:?}: {}", said(&out));
    }
    assert!(!said(&repo.stop()).contains("block"));
    // The first policy is about the last commit, and that does not have the file.
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.publish("no policy");
    let made = repo.goodfence(&["init", "--target", "origin/main"]);
    assert!(made.status.code() == Some(0), "{}", said(&made));
    mode(&repo, "core/.gitignore", 0o644);
    mode(&repo, "data/db", 0o755);
}

#[test]
fn a_push_names_what_it_did_not_check() {
    let repo = repo("");
    // macOS stores no such name on its disk, but a commit from elsewhere can hold one. So it goes into the commit only.
    let row = [b"100644,", repo.git(&["rev-parse", "HEAD:app/x.py"]).trim().as_bytes(), b",app/caf\xe9.py"].concat();
    let added = Command::new("git").current_dir(&repo.root).args(["update-index", "--add", "--cacheinfo"]).arg(OsStr::from_bytes(&row)).status();
    assert!(added.unwrap().success());
    repo.git(&["commit", "-q", "-m", "an old one"]);
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("app/new.py", "b = 1\n");
    repo.git(&["add", "app/new.py"]);
    repo.git(&["commit", "-q", "-m", "work"]);
    let pushed = repo.push(&["work"], 0);
    assert!(pushed.contains("NOT checked: app/caf") && pushed.contains("not UTF-8"), "{pushed}");
}

#[test]
fn a_first_policy_and_the_facts_of_a_commit_need_every_file() {
    let repo = Repo::new();
    repo.write("app/x.py", "a = 1\n");
    repo.write("app/big.py", &"#\n".repeat(33 << 20));
    repo.publish("code");
    let made = repo.goodfence(&["init", "--target", "origin/main"]);
    assert!(made.status.code() == Some(2) && !repo.root.join(".goodfence").exists(), "{}", said(&made));
    fs::remove_file(repo.root.join("app/big.py")).unwrap();
    let out = repo.goodfence(&["facts", "--jsonl", "--tree", "HEAD"]);
    assert!(out.status.code() == Some(2) && text(&out.stderr).contains("`app/big.py`: it is larger"), "{}", said(&out));
}

#[test]
fn a_submodule_names_what_nobody_can_read_there() {
    let repo = repo("");
    let inner = Repo::new();
    inner.write("a.py", "x = 1\n");
    inner.commit("inner");
    repo.git(&["-c", "protocol.file.allow=always", "submodule", "add", "-q", inner.root.to_str().unwrap(), "lib"]);
    repo.publish("a submodule");
    repo.write("lib/b.py", "x = 1\n");
    mode(&repo, "lib/b.py", 0);
    let checked = text(&repo.goodfence(&["check"]).stdout);
    assert!(checked.contains("goodfence-entry-unreadable lib/b.py:1 "), "{checked}");
}

/// As a home folder on a shared computer: everybody may pass through, and only its owner may list it. The state folder and
/// the other checkouts lie below it too.
#[test]
fn a_repository_below_a_folder_that_cannot_be_listed_is_checked() {
    let mut repo = repo(RULE);
    let above = repo.root.parent().unwrap().to_owned();
    repo.git(&["worktree", "add", "-q", "-b", "side", "../side"]);
    std::os::unix::fs::symlink("repo", above.join("way")).unwrap();
    for path in ["repo", "repo/.git", "side"] {
        fs::set_permissions(above.join(path), fs::Permissions::from_mode(0o755)).unwrap();
    }
    repo.write("core/h/b.py", "import app.x\n");
    fs::copy(repo.root.join("core/h/b.py"), above.join("side/core/h/b.py")).unwrap();
    let mut answers = Vec::new();
    // The rights of such a folder count as those of any other: in the last one everybody can change the names.
    for rights in [0o755, 0o311, 0o111, 0o777, 0o333] {
        // Each time the conversation is a new one.
        fs::create_dir(above.join("state")).unwrap();
        fs::set_permissions(above.join("state"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&above, fs::Permissions::from_mode(rights)).unwrap();
        answers.push(["repo", "side", "way"].map(|name| {
            repo.root = above.join(name);
            [repo.goodfence(&["check"]), repo.stop(), repo.goodfence(&["doctor", "--install"])].map(|out| said(&out))
        }));
        fs::set_permissions(&above, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(above.join("state")).unwrap();
    }
    let [listed, passed, only_passed, open, open_unlisted] = &answers[..] else { unreachable!() };
    for [check, stop, _] in listed {
        assert!(check.starts_with("Some(1)") && check.contains("core/h/b.py") && stop.contains("core/h/b.py"), "{check}\n{stop}");
    }
    for [check, stop, _] in open {
        assert!(check.starts_with("Some(2)") && check.contains("everybody can change") && stop.contains("NOT checked"), "{check}\n{stop}");
    }
    // The group may write, and nobody can read there who else may.
    repo.root = above.join("repo");
    fs::create_dir(above.join("state")).unwrap();
    fs::set_permissions(&above, fs::Permissions::from_mode(0o331)).unwrap();
    let shared = said(&repo.stop());
    fs::set_permissions(&above, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(shared.contains("group-writable on ") && shared.contains("access list could not be read"), "{shared}");
    assert_eq!(passed, listed);
    assert_eq!(only_passed, listed);
    assert_eq!(open_unlisted, open);
}

/// A call that succeeds may change `errno`, and the C library of some systems does it when it gives or takes memory.
#[cfg(target_os = "linux")]
#[test]
fn the_reason_of_a_refusal_survives_the_memory_that_its_text_needs() {
    const MEMORY: &str = "#include <errno.h>\n#include <stddef.h>\n\
        extern void *__libc_malloc(size_t); extern void __libc_free(void *);\n\
        void *malloc(size_t n) { void *p = __libc_malloc(n); if (p) errno = EAGAIN; return p; }\n\
        void free(void *p) { __libc_free(p); errno = EAGAIN; }\n";
    let repo = repo(RULE);
    let above = repo.root.parent().unwrap().to_owned();
    fs::write(above.join("memory.c"), MEMORY).unwrap();
    let library = above.join("memory.so");
    let built = Command::new("cc").args(["-shared", "-fPIC", "-o"]).arg(&library).arg(above.join("memory.c")).status().unwrap();
    assert!(built.success());
    let check = || said(&repo.goodfence_with(&["check"], "LD_PRELOAD", library.to_str().unwrap()));
    repo.write("core/h/b.py", "import app.x\n");
    fs::set_permissions(&above, fs::Permissions::from_mode(0o711)).unwrap();
    let listed = check();
    fs::set_permissions(&above, fs::Permissions::from_mode(0o311)).unwrap();
    let passed = check();
    fs::set_permissions(&above, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(listed.starts_with("Some(1)"), "{listed}");
    assert_eq!(passed, listed);
    mode(&repo, ".git/refs", 0);
    let refused = check();
    mode(&repo, ".git/refs", 0o755);
    assert!(refused.contains("goodfence-io-access") && refused.contains(".git/refs`: Permission denied"), "{refused}");
}
