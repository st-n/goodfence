#![allow(clippy::disallowed_methods)] // Drives the real Git.
//! A clone without its whole history, and one with refs in tables, are judged as far as Git has what is asked for.

#[path = "support/git_place.rs"]
mod support;

#[cfg(unix)]
use std::{os::unix::fs::symlink, path::Path, process::Command};
use std::{fs, io::Write, process::Stdio};
use support::{CONFIG, Place, SKIP, TEST, knows_reftable, place, place_with};

const HELP: &str = "run `git fetch --unshallow`, or set `fetch-depth: 0` for actions/checkout";

/// A clone with `depth` commits of each branch. Of the three commits that both have, `origin/main` has moved on by
/// `ahead`, and `topic` by two.
fn shallow(ahead: usize, depth: usize) -> (Place, Place) {
    let source = place();
    source.git(&["switch", "-q", "main"]);
    for (branch, file) in [("main", "a"), ("main", "b"), ("topic", "c"), ("topic", "d")] {
        source.git(&["switch", "-q", if file == "c" { "-C" } else { "--no-guess" }, branch]);
        source.write(file, "x\n");
        source.commit(file);
    }
    source.git(&["switch", "-q", "main"]);
    for i in 0..ahead {
        source.write(&format!("target-{i}"), "x\n");
        source.commit("target");
    }
    let clone = Place { root: source.root.join("clone"), env: source.env.clone() };
    fs::create_dir_all(clone.root.join("home")).unwrap();
    let from = format!("file://{}{}", if cfg!(windows) { "/" } else { "" }, source.at("repo"));
    let depth = format!("--depth={depth}");
    clone.git_in("", &["clone", "-q", "-b", "topic", "--no-single-branch", &depth, &from, "repo"]);
    assert_eq!(clone.git(&["rev-parse", "--is-shallow-repository"]), "true");
    (source, clone)
}

#[test]
fn a_shallow_clone_with_the_common_commit_is_judged() {
    // The common commit is the last one that the clone has, or there are more below it.
    for (ahead, depth) in [(0, 3), (1, 3), (2, 3), (1, 4)] {
        let (_source, clone) = shallow(ahead, depth);
        let common = clone.git(&["merge-base", "topic", "origin/main"]);
        assert!(!common.is_empty());
        clone.judged(&format!("{ahead} {depth}"));
    }
}

#[test]
fn a_shallow_clone_without_the_common_commit_names_the_missing_one() {
    let (source, clone) = shallow(1, 1);
    let missing = source.git(&["rev-parse", "topic~1"]);
    let other = source.git(&["rev-parse", "main~1"]);
    for (code, said) in [clone.live(), clone.ci(), clone.pre_push()] {
        assert!(code == 2 && said.contains(HELP), "{code} {said}");
        assert!(said.contains(&missing) || said.contains(&other), "{said}");
    }
    // A step back from HEAD is no way around it.
    let (code, said) = clone.run("repo", &["check", "--no-cache", "--target", "HEAD~1"]);
    assert!(code == 2 && said.contains(HELP), "{code} {said}");
    clone.git(&["fetch", "-q", "--unshallow"]);
    clone.judged("unshallow");
}

#[test]
fn a_target_that_a_shallow_clone_lacks_is_named() {
    let (_source, clone) = shallow(0, 1);
    clone.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
    let (code, said) = clone.ci();
    assert!(code == 2 && said.contains(HELP) && said.contains("`origin/main`"), "{code} {said}");
}

#[test]
fn a_push_reads_refs_in_tables() {
    if !knows_reftable(&place()) {
        return;
    }
    let place = place_with(&["--ref-format=reftable"]);
    place.judged("reftable");
    // The default branch of the server gives the target, and there is one of its own there.
    place.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
    place.git(&["update-ref", "refs/remotes/origin/other", "topic"]);
    let (code, text) = place.pre_push();
    assert!(code == 1 && text.contains("goodfence-test-skip-added"), "{code} {text}");
}

/// A link that a sparse checkout leaves out is as it was.
#[cfg(unix)]
#[test]
fn a_link_that_is_left_out_is_no_change() {
    let place = place();
    fs::create_dir_all(place.root.join("repo/left")).unwrap();
    std::os::unix::fs::symlink("../readme", place.root.join("repo/left/link")).unwrap();
    place.commit("link");
    place.git(&["sparse-checkout", "set", "tests"]);
    let (code, text) = place.live();
    assert_eq!(code, 0, "{text}");
    place.write("tests/test_a.py", SKIP);
    place.finds("tests/test_a.py", place.live());
}

/// Without `core.symlinks`, as on most Windows machines, Git writes a link as a plain file with its target.
#[test]
fn a_link_in_a_plain_file_is_no_change() {
    let place = place();
    place.git(&["config", "core.symlinks", "false"]);
    for (name, target) in [("code.py", "x.py"), ("words", "readme")] {
        place.write(name, target);
        let id = place.git(&["hash-object", "-w", name]);
        place.git(&["update-index", "--add", "--cacheinfo", &format!("120000,{id},{name}")]);
    }
    place.commit("links");
    assert!(place.git(&["ls-files", "-s"]).contains("120000"), "Git keeps them as links");
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    let (code, text) = place.live();
    assert_eq!((code, place.ci().0), (0, 0), "{text}");
    // Another target is another link.
    place.write("code.py", "y.py");
    let (code, text) = place.live();
    assert!(code == 1 && text.contains("goodfence-entry-unreadable code.py"), "{code} {text}");
    // With the setting, Git sees a file in the place of the link.
    place.write("code.py", "x.py");
    place.git(&["config", "core.symlinks", "true"]);
    assert!(place.git(&["status", "--porcelain"]).contains("T code.py"));
    let (code, text) = place.live();
    assert_eq!(code, 0, "{text}");
}

/// A policy that a branch of the server has cannot be dropped, whichever way the clone stores its refs.
#[test]
fn a_dropped_policy_is_found_with_refs_in_tables() {
    for tables in [false, true] {
        if tables && !knows_reftable(&place()) {
            return;
        }
        let place = if tables { place_with(&["--ref-format=reftable"]) } else { place() };
        place.write(".goodfence/config.toml", &CONFIG.replace("origin/main", "origin/release"));
        place.commit("policy");
        place.git(&["update-ref", "refs/remotes/origin/release", "HEAD"]);
        // Nothing but the branch of the server tells of it.
        place.git(&["update-ref", "-d", "refs/remotes/origin/main"]);
        place.git(&["branch", "-qD", "main"]);
        fs::remove_dir_all(place.root.join("repo/.goodfence")).unwrap();
        place.commit("no policy");
        let mut hook = place.command(env!("CARGO_BIN_EXE_goodfence"), "repo", &["hook", "stop", "--host", "claude-code"]);
        let mut hook = hook.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        hook.stdin.take().unwrap().write_all(b"{\"session_id\":\"s\"}").unwrap();
        let out = hook.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(text.contains("goodfence-policy-drift"), "{tables}: {text}");
    }
}

/// `git fetch --depth` can bring commits that lie before one at which the clone still ends.
#[test]
fn a_commit_where_the_clone_ends_has_no_parents() {
    let place = place();
    place.git(&["switch", "-qc", "side", "main"]);
    place.write("tests/test_a.py", SKIP);
    place.commit("skip");
    // The target took it back.
    place.write("tests/test_a.py", TEST);
    place.commit("no skip");
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.git(&["switch", "-q", "--detach", "HEAD~1"]);
    place.write("more", "x\n");
    place.commit("end");
    let end = place.git(&["rev-parse", "HEAD"]);
    place.git(&["switch", "-q", "topic"]);
    place.git(&["merge", "-q", "--no-edit", &end]);
    assert_eq!(place.live().0, 0);
    fs::write(place.root.join("repo/.git/shallow"), format!("{end}\n")).unwrap();
    assert_eq!(place.git(&["merge-base", "HEAD", "origin/main"]), place.git(&["rev-parse", "main"]), "Git");
    place.finds("tests/test_a.py", place.live());
    place.finds("tests/test_a.py", place.ci());
    let (code, text) = place.pre_push();
    assert!(code == 1 && text.contains("goodfence-test-skip-added"), "{code} {text}");
}

/// The clone has both last common commits, and nothing before them.
#[test]
fn two_last_common_commits_are_enough_in_a_shallow_clone() {
    let source = place();
    source.git(&["switch", "-q", "main"]);
    source.write("other", "x\n");
    source.commit("main");
    source.git(&["tag", "one"]);
    source.git(&["merge", "-q", "--no-edit", "topic"]);
    source.git(&["switch", "-q", "topic"]);
    source.git(&["merge", "-q", "--no-edit", "one"]);
    // The clone would bring more commits for it.
    source.git(&["tag", "-d", "one"]);
    let clone = Place { root: source.root.join("clone"), env: source.env.clone() };
    fs::create_dir_all(clone.root.join("home")).unwrap();
    let from = format!("file://{}{}", if cfg!(windows) { "/" } else { "" }, source.at("repo"));
    clone.git_in("", &["clone", "-q", "-b", "topic", "--no-single-branch", "--depth=2", &from, "repo"]);
    assert_eq!(clone.git(&["merge-base", "--all", "HEAD", "origin/main"]).lines().count(), 2, "Git");
    clone.judged("two last common commits");
}

/// `git` gives an empty variable to a hook to say that nothing is cut off, whatever a file of the clone says.
#[test]
fn an_empty_name_of_the_shallow_file_counts_for_the_merge_too() {
    let mut place = place();
    place.git(&["switch", "-q", "main"]);
    place.write("other", "x\n");
    place.commit("the target moves on");
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.git(&["switch", "-q", "topic"]);
    // The parent of this commit is here, and Git no longer looks for it.
    fs::write(place.root.join("repo/.git/shallow"), place.git(&["rev-parse", "topic"]) + "\n").unwrap();
    let (code, said) = place.ci();
    assert!(code == 2, "{said}");
    place.env.push(("GIT_SHALLOW_FILE", String::new()));
    place.judged("nothing is cut off");
}

/// A project whose `topic` and `origin/main` have both moved on, so that `check --ci` needs a Git that merges.
#[cfg(unix)]
fn diverged() -> Place {
    let place = place();
    place.git(&["switch", "-qc", "moved", "origin/main"]);
    place.write("target", "x\n");
    place.commit("target");
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.git(&["switch", "-q", "topic"]);
    place
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
}

/// A program `git` in this folder that runs `script`.
#[cfg(unix)]
fn put_git(folder: &Path, script: &str) {
    fs::create_dir_all(folder).unwrap();
    fs::write(folder.join("git"), format!("#!/bin/sh\n{script}\n")).unwrap();
    set_mode(&folder.join("git"), 0o755);
}

/// 0.18.0 named the folder as `PATH` does. A link in the repository is no way to Git, wherever a branch lets it lead. One in
/// another repository is, as in a home folder whose settings are kept in Git.
#[cfg(unix)]
#[test]
fn no_link_of_the_repository_chooses_the_git_that_merges() {
    let mut place = diverged();
    place.git_in("home", &["init", "-q"]);
    let (tools, ran) = (place.root.join("tools"), place.root.join("ran"));
    put_git(&tools, &format!("echo >> '{}'\nexec /usr/bin/git \"$@\"", ran.display()));
    let path = std::env::var("PATH").unwrap();
    // Nobody can list the last folder, as `/home` on some computers.
    fs::create_dir(place.root.join("shut")).unwrap();
    for (link, runs) in [("repo/way", false), ("home/way", true), ("shut/way", true)] {
        symlink(&tools, place.root.join(link)).unwrap();
        set_mode(&place.root.join("shut"), if link == "shut/way" { 0o311 } else { 0o755 });
        place.env = vec![("PATH", format!("{}:{path}", place.at(link)))];
        for (dir, root) in [("repo", "."), ("", "repo")] {
            let (code, said) = place.run(dir, &["check", "--ci", "--root", root, "--target", "origin/main"]);
            assert_eq!((code, fs::remove_file(&ran).is_ok()), (0, runs), "{link} from {dir:?}: {said}");
        }
    }
    set_mode(&place.root.join("shut"), 0o755);
}

/// The answer of a Git before 2.38 to `merge-tree --write-tree`.
#[cfg(unix)]
const OLD_GIT: &str = "case \"$*\" in *merge-tree*) exit 129;; esac\nexec /usr/bin/git \"$@\"";

/// Gives the folder to a group that others can be in. An account in one group only has none to give.
#[cfg(unix)]
fn share(folder: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, chown};
    let groups = Command::new("id").arg("-G").output().unwrap().stdout;
    let own = fs::metadata(folder).unwrap().gid();
    let other = String::from_utf8(groups).unwrap().split_whitespace().map(|gid| gid.parse().unwrap()).find(|gid| *gid != own);
    if other.is_none() {
        eprintln!("this account is in one group only, so no folder can belong to another one");
    }
    other.is_some_and(|gid| chown(folder, None, Some(gid)).is_ok())
}

/// Nix gives its store the mode 1775: a group adds names there, and the sticky bit keeps it from those of others.
#[cfg(unix)]
#[test]
fn a_store_that_a_group_adds_to_holds_programs_that_may_run() {
    let mut place = diverged();
    let at = |path: &str| place.root.join(path);
    let (store, bin, links) = (at("store"), at("store/h-git/bin"), at("links"));
    put_git(&bin, "exec /usr/bin/git \"$@\"");
    put_git(&at("old"), OLD_GIT);
    fs::copy(env!("CARGO_BIN_EXE_goodfence"), bin.join("goodfence")).unwrap();
    fs::create_dir(&links).unwrap();
    symlink(&bin, at("way")).unwrap();
    symlink(bin.join("git"), links.join("git")).unwrap();
    if ![&store, &bin, &links].iter().all(|folder| share(folder)) {
        return;
    }
    let path = |first: &str| format!("{}:{}:{}", place.at(first), place.at("old"), std::env::var("PATH").unwrap());
    // Only a folder above the program may be shared so: beside the program, a new name would be a new program.
    let cases = [
        (&store, 0o1775, "way", 0), (&store, 0o1777, "way", 0), (&store, 0o755, "links", 0),
        (&store, 0o775, "way", 2), (&store, 0o777, "way", 2), (&bin, 0o1775, "way", 2), (&links, 0o1775, "links", 2),
    ].map(|(folder, mode, first, expected)| (folder, mode, first, expected, path(first)));
    for (folder, mode, first, expected, path) in cases {
        set_mode(folder, mode);
        place.env = vec![("PATH", path)];
        let (code, said) = place.ci();
        assert_eq!(code, expected, "Git by {first}, {mode:o} {}: {said}", folder.display());
        if first == "way" {
            let out = place.command(bin.join("goodfence").to_str().unwrap(), "repo", &["hook", "test", "--host", "codex", "--preview"]).output().unwrap();
            assert_eq!(out.status.code(), Some(expected), "goodfence, {mode:o} {}: {out:?}", folder.display());
        }
        set_mode(folder, 0o755);
    }
}

/// An old Git at the end of `PATH` alone would send the user to the wrong installation.
#[cfg(unix)]
#[test]
fn a_check_without_a_git_that_merges_names_each_git_that_it_skipped() {
    let mut place = diverged();
    let good = "exec /usr/bin/git \"$@\"";
    for folder in ["repo/\u{1b}[31m\nodd", "repo/tools", "open", "plain"] {
        put_git(&place.root.join(folder), good);
    }
    put_git(&place.root.join("old"), OLD_GIT);
    fs::create_dir(place.root.join("none")).unwrap();
    symlink(place.root.join("repo/tools"), place.root.join("way")).unwrap();
    symlink(place.root.join("plain"), place.root.join("repo/way")).unwrap();
    fs::create_dir(place.root.join("links")).unwrap();
    symlink(place.root.join("repo/tools/git"), place.root.join("links/git")).unwrap();
    set_mode(&place.root.join("open"), 0o777);
    let system = std::env::var("PATH").unwrap();
    let mut said_with = |folders: &[&str], last: &str| {
        let path: Vec<_> = folders.iter().chain([&last]).map(|folder| place.at(folder)).collect();
        place.env = vec![("PATH", format!("{}:{system}", path.join(":")))];
        place.ci()
    };
    let cases = [
        ("way", "/way/git` is reached through this repository"), ("links", "/links/git` is reached through this repository"),
        ("repo/tools", "/repo/tools/git` is reached through this repository"),
        ("repo/way", "/repo/way/git` is reached through this repository"), ("open", "/open/git`: world-writable ancestor: "),
        ("repo/\u{1b}[31m\nodd", "/repo/\\x1b[31m\\nodd/git`: "),
    ];
    for (folder, words) in cases {
        let (code, said) = said_with(&[folder, "none"], "old");
        assert!(code == 2 && said.contains("needs Git 2.38 or later") && said.contains(words), "{folder:?}: {code} {said}");
        assert!(!said.contains("/none/") && !said.contains('\u{1b}') && said.trim_end().lines().count() == 1, "{folder:?}: {said:?}");
        // Who has a Git that merges hears nothing.
        let (code, said) = said_with(&[folder], "plain");
        assert!(code == 0 && !said.contains("skipped"), "{folder:?}: {code} {said}");
    }
    // The same Git twice is one, and a long list ends with a number.
    let (_, said) = said_with(&["repo/tools", "repo/tools", "open", "repo/way", "repo/\u{1b}[31m\nodd"], "old");
    assert!(said.matches("/repo/tools/git`").count() == 1 && said.contains("and 1 more"), "{said}");
    let (_, said) = said_with(&[], "old");
    assert!(!said.contains("skipped"), "{said}");
}

/// In a folder such as `/tmp`, anybody may add a `git` where there is none yet, or a link to another program. So no Git is
/// taken right from there. Goodfence itself may lie there: its user has started it by its path.
#[cfg(unix)]
#[test]
fn a_git_right_in_a_folder_where_anybody_adds_names_is_not_used() {
    let mut place = diverged();
    let at = |path: &str| place.root.join(path);
    for folder in ["shared", "shared/sub", "plain"] {
        put_git(&at(folder), "exec /usr/bin/git \"$@\"");
    }
    put_git(&at("old"), OLD_GIT);
    fs::create_dir(at("links")).unwrap();
    symlink(at("plain/git"), at("links/git")).unwrap();
    fs::create_dir(at("away")).unwrap();
    symlink(at("shared/git"), at("away/git")).unwrap();
    let itself = at("shared/goodfence");
    fs::copy(env!("CARGO_BIN_EXE_goodfence"), &itself).unwrap();
    for folder in ["shared", "links"] {
        set_mode(&at(folder), 0o1777);
    }
    let system = std::env::var("PATH").unwrap();
    // The folder on `PATH`, and the one that others can write to if that counts.
    let cases = [("shared", Some("shared")), ("links", Some("links")), ("away", Some("shared")), ("shared/sub", None), ("plain", None)];
    let answers = cases.map(|(first, open)| {
        place.env = vec![("PATH", format!("{}:{}:{system}", place.at(first), place.at("old")))];
        let (code, said) = place.ci();
        let named = open.is_none_or(|open| said.contains(&format!("`{}/git`: others can write to {}", place.at(first), place.at(open))));
        (first, code, named)
    });
    assert_eq!(answers, cases.map(|(first, open)| (first, if open.is_some() { 2 } else { 0 }, true)));
    let out = place.command(itself.to_str().unwrap(), "repo", &["hook", "test", "--host", "codex", "--preview"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
}

/// Each row of the list is a Git that somebody meant, once, with the reason that decided.
#[cfg(unix)]
#[test]
fn the_list_of_skipped_gits_does_not_mislead() {
    let mut place = diverged();
    for folder in ["repo/bin", "open"] {
        put_git(&place.root.join(folder), "exec /usr/bin/git \"$@\"");
    }
    put_git(&place.root.join("old"), OLD_GIT);
    fs::create_dir(place.root.join("repo/links")).unwrap();
    symlink(place.root.join("open/git"), place.root.join("repo/links/git")).unwrap();
    set_mode(&place.root.join("open"), 0o777);
    // An empty entry of `PATH` means the present folder, where this is a file like any other.
    place.write("git", "notes\n");
    let (bin, links, open, old) = (place.at("repo/bin"), place.at("repo/links"), place.at("open"), place.at("old"));
    let system = std::env::var("PATH").unwrap();
    let mut skipped = |path: &str| {
        place.env = vec![("PATH", format!("{path}:{old}:{system}"))];
        let (code, said) = place.ci();
        assert!(code == 2 && said.contains(&format!(" `{old}/git` has no `merge-tree --write-tree`")), "{path:?}: {code} {said}");
        said.trim_end().split_once("; skipped: ").map(|(_, rows)| rows.to_owned())
    };
    assert_eq!(skipped(""), None);
    assert_eq!(skipped(&format!("{bin}:{bin}/../bin")), Some(format!("`{bin}/../bin/git` is reached through this repository")));
    // Refused by its place on `PATH` first, and then by its rights.
    assert_eq!(skipped(&format!("{links}:{open}")), Some(format!("`{open}/git`: world-writable ancestor: {open}")));
    // A long name is cut between two signs. One of these four has its cut within an escape otherwise.
    for pad in ["", "a", "aa", "aaa"] {
        let long = format!("{bin}/{pad}{}", "\u{1b}".repeat(60));
        put_git(Path::new(&long), "exit 1");
        let rows = skipped(&long).unwrap();
        assert!(rows.split_once('…').is_some_and(|(shown, _)| shown.ends_with("\\x1b")), "{rows}");
    }
}

#[cfg(unix)]
const JUDGE: &[&str] = &["check", "--no-cache", "--ci", "--target", "origin/main"];
#[cfg(unix)]
const REVIEW: &[&str] = &["review", "pack", "--root", ".", "--target", "origin/main", "--dry-run"];
#[cfg(unix)]
const TRY_HOOK: &[&str] = &["hook", "test", "--host", "codex", "--preview"];

/// A program for `PATH` that leaves a trace and then does its usual work.
#[cfg(unix)]
fn put_traced(place: &Place, folder: &str, name: &str) {
    let folder = place.root.join(folder);
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join(name), format!("#!/bin/sh\necho >> '{}'\nPATH=/usr/bin:/bin\nexec {name} \"$@\"\n", place.at("ran"))).unwrap();
    set_mode(&folder.join(name), 0o755);
}

/// The folders that give the program: any of these for a command that judges, none for the test of a hook, as in 0.18.0.
#[cfg(unix)]
fn given<'a>(ways: &[&'a str], command: &[&str]) -> Vec<&'a str> {
    if command.starts_with(&["hook", "test"]) { vec![] } else { ways.to_vec() }
}

/// Which of these folders, each alone before the usual `PATH`, gave the program that ran. The command has to succeed anyway.
#[cfg(unix)]
fn taken<'a>(place: &mut Place, folders: &[&'a str], command: &[&str]) -> Vec<&'a str> {
    taken_in(place, "repo", folders, command)
}

/// The same for a command that starts in the folder `dir`.
#[cfg(unix)]
fn taken_in<'a>(place: &mut Place, dir: &str, folders: &[&'a str], command: &[&str]) -> Vec<&'a str> {
    let system = std::env::var("PATH").unwrap();
    folders.iter().copied().filter(|folder| {
        place.env = vec![("PATH", format!("{}:{system}", place.at(folder)))];
        let (code, said) = place.run(dir, command);
        assert_eq!(code, 0, "{dir} {folder} {command:?}: {said}");
        fs::remove_file(place.root.join("ran")).is_ok()
    }).collect()
}

/// Whoever can turn a link that `PATH` names chooses the program behind it.
#[cfg(unix)]
#[test]
fn a_link_that_others_can_turn_leads_to_no_program() {
    let mut place = diverged();
    put_traced(&place, "tools", "git");
    put_traced(&place, "tools", "bash");
    for folder in ["open", "group", "own", "deep/open/sub"] {
        fs::create_dir_all(place.root.join(folder)).unwrap();
    }
    for folder in ["open", "group", "own", "repo", "deep/open/sub"] {
        symlink(place.root.join("tools"), place.root.join(folder).join("way")).unwrap();
    }
    let mut turned = vec!["open/way", "repo/way", "deep/open/sub/way"];
    if share(&place.root.join("group")) {
        turned.push("group/way");
    }
    for (folder, mode) in [("open", 0o777), ("group", 0o775), ("deep/open", 0o777)] {
        set_mode(&place.root.join(folder), mode);
    }
    let shell = [TRY_HOOK, &["--shell", "git-bash"]].concat();
    // It asks Git for this setting, and then has no hook to write.
    place.git(&["config", "core.hooksPath", "hooks"]);
    let attach = ["attach", ".", "--target", "origin/main", "--pre-push"];
    let taken = [JUDGE, REVIEW, TRY_HOOK, &shell, &["doctor"], &attach].map(|command| {
        assert_eq!(taken(&mut place, &["own/way"], command), given(&["own/way"], command), "{command:?}");
        taken(&mut place, &turned, command)
    });
    assert_eq!(taken, [const { Vec::<&str>::new() }; 6], "check --ci, review pack, hook test, the same with bash, doctor, attach");
}

/// One file can serve as several programs and look at the name that it was started by, as mise, rustup and Git itself do.
#[cfg(unix)]
#[test]
fn a_program_is_told_the_name_that_led_to_it() {
    let mut place = diverged();
    let real = Path::new(place.git(&["--exec-path"]).trim()).join("git");
    for folder in ["own", "open"] {
        fs::create_dir(place.root.join(folder)).unwrap();
        fs::copy(&real, place.root.join(folder).join("git-tools")).unwrap();
        symlink("git-tools", place.root.join(folder).join("git")).unwrap();
    }
    set_mode(&place.root.join("open"), 0o777);
    put_git(&place.root.join("old"), OLD_GIT);
    let system = std::env::var("PATH").unwrap();
    // The Git behind it cannot merge. So a good answer comes from the first one, and a skipped one shows.
    let answers = ["own", "open"].map(|folder| {
        place.env = vec![("PATH", format!("{}:{}:{system}", place.at(folder), place.at("old")))];
        let (code, said) = place.ci();
        (code, said.contains(&format!("skipped: `{}/git`", place.at(folder))))
    });
    assert_eq!(answers, [(0, false), (2, true)]);
}

/// As in 0.18.0, no shell comes from `PATH`, whoever can change it.
#[cfg(unix)]
#[test]
fn a_shell_on_path_runs_no_hook_test() {
    let mut place = place();
    for folder in ["own", "open", "shared", "file"] {
        put_traced(&place, folder, "bash");
    }
    for (path, mode) in [("open", 0o777), ("shared", 0o1777), ("file/bash", 0o777)] {
        set_mode(&place.root.join(path), mode);
    }
    let command = [TRY_HOOK, &["--shell", "git-bash"]].concat();
    assert_eq!(taken(&mut place, &["own", "open", "shared", "file"], &command), [""; 0]);
}

/// As in 0.18.0, `hook test` takes Git and the shell from the system alone, whatever stands before it on `PATH` and
/// wherever it runs: also where nobody can tell which project is around, or whether there is one.
#[cfg(unix)]
#[test]
fn a_hook_test_starts_only_programs_of_the_system() {
    let mut place = diverged();
    for tree in ["whole", "lost"] {
        place.git(&["worktree", "add", "-q", "-b", tree, &place.at(tree)]);
    }
    for bare in ["whole.git", "headless.git"] {
        place.git_in("", &["clone", "-q", "--bare", "repo", bare]);
    }
    fs::remove_file(place.root.join("headless.git/HEAD")).unwrap();
    // The pointer of a submodule that is damaged, a head that is no text, and the entry of a work tree that somebody deleted.
    place.write("sub/.git", "damaged\n");
    fs::create_dir_all(place.root.join("repo/odd/.git")).unwrap();
    fs::write(place.root.join("repo/odd/.git/HEAD"), [0xff]).unwrap();
    fs::remove_dir_all(place.root.join("repo/.git/worktrees/lost")).unwrap();
    // For `check`, a clone without old files has a setting that it does not know.
    place.git_in("", &["clone", "-q", "repo", "part"]);
    place.git_in("part", &["config", "core.repositoryformatversion", "1"]);
    place.git_in("part", &["config", "extensions.partialClone", "origin"]);
    fs::create_dir(place.root.join("plain")).unwrap();
    let ways = ["own", "repo/bin", "whole.git/bin", "headless.git/bin"];
    for (folder, name) in ways.iter().flat_map(|folder| ["git", "bash"].map(|name| (folder, name))) {
        put_traced(&place, folder, name);
    }
    let control = place.command(&place.at("own/git"), "plain", &["--version"]).status().unwrap();
    assert!(control.success() && fs::remove_file(place.root.join("ran")).is_ok(), "the program of the user leaves a trace");
    let shell = [TRY_HOOK, &["--shell", "git-bash"]].concat();
    let mut started = Vec::new();
    for dir in ["repo", "plain", "whole", "part", "lost", "repo/sub", "repo/odd", "whole.git", "whole.git/refs", "headless.git"] {
        for command in [TRY_HOOK, &shell] {
            started.extend(taken_in(&mut place, dir, &ways, command).iter().map(|way| format!("in {dir}: {way} {}", command.last().unwrap())));
        }
    }
    assert!(started.is_empty(), "{started:#?}");
}

/// Where the system has no such program, the answer names the one that was meant to be found and what to do.
#[cfg(unix)]
#[test]
fn a_hook_test_says_where_a_program_is_missing() {
    let mut place = place();
    put_traced(&place, "own", "cmd");
    place.env = vec![("PATH", format!("{}:{}", place.at("own"), std::env::var("PATH").unwrap()))];
    let (code, said) = place.run("repo", &[TRY_HOOK, &["--shell", "cmd"]].concat());
    let words = "no trusted `cmd` in the folders of the system such as /usr/bin, and the test of a hook starts no other; install it or put a link to it there";
    assert!(code == 2 && said.contains(words) && !said.contains("repository"), "{code} {said}");
    assert!(!place.root.join("ran").exists(), "the program of the user started");
}

/// The ways to Git that package managers and people make.
#[cfg(unix)]
#[test]
fn the_usual_ways_to_git_stay_open() {
    let mut place = diverged();
    let (root, tools) = (place.root.clone(), place.root.join("tools/git"));
    for folder in ["tools", "shims", "home750/bin", "brew/Cellar/git/2/bin", "nix/store/h-git/bin"] {
        put_traced(&place, folder, "git");
    }
    for folder in ["usr/bin", "etc/alternatives", "brew/bin", "nix/store/h-env/bin", "nix/profiles", "home750/.local"] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    let link = |to: &Path, from: &str| symlink(to, root.join(from)).unwrap();
    link(Path::new("usr/bin"), "bin");
    link(&root.join("etc/alternatives/git"), "usr/bin/git");
    link(&tools, "etc/alternatives/git");
    link(Path::new("../Cellar/git/2/bin/git"), "brew/bin/git");
    link(&root.join("nix/store/h-git/bin/git"), "nix/store/h-env/bin/git");
    link(&root.join("nix/store/h-env"), "nix/profiles/profile-1-link");
    link(Path::new("profile-1-link"), "nix/profiles/profile");
    link(&root.join("nix/profiles/profile"), "home750/.nix-profile");
    link(&root.join("tools"), "home750/.local/bin");
    share(&root.join("nix/store"));
    set_mode(&root.join("nix/store"), 0o1775);
    set_mode(&root.join("home750"), 0o750);
    let ways = vec!["bin", "usr/bin", "brew/bin", "home750/.nix-profile/bin", "shims", "home750/bin", "home750/.local/bin"];
    for command in [JUDGE, REVIEW, TRY_HOOK] {
        assert_eq!(taken(&mut place, &ways, command), given(&ways, command), "{command:?}");
    }
}

/// As in 0.18.0, also where the group has the name of the user and no other member that this computer knows of.
#[cfg(unix)]
#[test]
fn no_git_is_taken_from_where_the_group_of_the_user_may_write() {
    let mut place = diverged();
    let root = place.root.clone();
    for folder in ["beside", "above/bin", "itself", "own"] {
        put_traced(&place, folder, "git");
    }
    for (folder, to) in [("links", "../own/git"), ("sticky", "../own/git")] {
        fs::create_dir(root.join(folder)).unwrap();
        symlink(to, root.join(folder).join("git")).unwrap();
    }
    let (ways, own) = (["beside", "above/bin", "itself", "links", "own"], ["own"]);
    for command in [JUDGE, REVIEW, TRY_HOOK] {
        assert_eq!(taken(&mut place, &ways, command), given(&ways, command), "{command:?}, closed to the group");
    }
    for (path, mode) in [("beside", 0o775), ("above", 0o775), ("itself/git", 0o775), ("links", 0o775), ("sticky", 0o1775)] {
        set_mode(&root.join(path), mode);
    }
    for command in [JUDGE, REVIEW, TRY_HOOK] {
        assert_eq!(taken(&mut place, &[&ways[..], &["sticky"]].concat(), command), given(&own, command), "{command:?}, open to the group");
    }
    put_git(&root.join("old"), OLD_GIT);
    place.env = vec![("PATH", format!("{}:{}:{}", place.at("beside"), place.at("old"), std::env::var("PATH").unwrap()))];
    let (code, said) = place.ci();
    assert!(code == 2 && said.contains(&format!("`{0}/git`: group-writable ancestor: {0}", place.at("beside"))), "{code} {said}");
}

/// As in 0.18.0, the project around a submodule is a place like any other, and so is that of a clone by chance.
#[cfg(unix)]
#[test]
fn a_project_around_the_checkout_is_a_place_like_any_other() {
    let mut place = diverged();
    put_traced(&place, "tools", "git");
    put_traced(&place, "tools", "bash");
    let whole = place.at("repo");
    for project in ["around", "strange"] {
        fs::create_dir(place.root.join(project)).unwrap();
        place.git_in(project, &["init", "-q"]);
    }
    place.git_in("around", &["submodule", "--quiet", "add", &whole, "sub"]);
    place.git_in("strange", &["clone", "-q", &whole, "sub"]);
    for dir in ["around/sub", "strange/sub"] {
        place.git_in(dir, &["fetch", "-q", "origin", "+refs/remotes/origin/main:refs/remotes/origin/main"]);
    }
    place.git_in("around/sub", &["worktree", "add", "-q", "-b", "away", &place.at("away")]);
    fs::create_dir(place.root.join("own")).unwrap();
    for folder in ["own", "around", "strange"] {
        symlink(place.root.join("tools"), place.root.join(folder).join("way")).unwrap();
    }
    let ways = ["own/way", "strange/way", "around/way"];
    let shell = [TRY_HOOK, &["--shell", "git-bash"]].concat();
    for command in [JUDGE, REVIEW, TRY_HOOK, &shell] {
        for dir in ["strange/sub", "around/sub", "away"] {
            assert_eq!(taken_in(&mut place, dir, &ways, command), given(&ways, command), "{dir} {command:?}");
        }
    }
}

/// Between the link that `PATH` names and the program, any other link can be turned as well.
#[cfg(unix)]
#[test]
fn no_link_in_the_middle_of_the_way_can_be_turned_by_others() {
    let mut place = diverged();
    put_traced(&place, "tools", "git");
    let link = |to: &str, from: &str| symlink(place.root.join(to), place.root.join(from)).unwrap();
    for folder in ["open", "group", "shared", "store", "own", "to_open", "to_group", "to_shared", "to_store", "to_own", "to_repo"] {
        fs::create_dir(place.root.join(folder)).unwrap();
    }
    for folder in ["open", "group", "shared", "store", "own"] {
        link("tools/git", &format!("{folder}/git"));
        link("tools", &format!("{folder}/way"));
        link(&format!("{folder}/git"), &format!("to_{folder}/git"));
        link(&format!("{folder}/way"), &format!("to_{folder}/way"));
    }
    link("tools", "repo/way");
    link("repo/way/git", "to_repo/git");
    link("repo/way", "to_repo/way");
    let is_group = ["group", "store"].map(|folder| share(&place.root.join(folder))) == [true; 2];
    for (folder, mode) in [("open", 0o777), ("group", 0o775), ("shared", 0o1777), ("store", 0o1775)] {
        set_mode(&place.root.join(folder), mode);
    }
    // The sticky bit keeps a link of ours, be it to a folder or to a file. A new file beside it is another one, and only
    // the folder on `PATH` and that of the program are searched.
    let mut ways = vec!["to_own", "to_own/way", "to_shared", "to_shared/way", "to_store", "to_store/way"];
    let open = ways.len();
    ways.extend(["to_open", "to_open/way", "to_repo", "to_repo/way", "shared"]);
    if is_group {
        ways.extend(["to_group", "to_group/way", "store"]);
    }
    for command in [JUDGE, REVIEW, TRY_HOOK] {
        assert_eq!(taken(&mut place, &ways, command), given(&ways[..open], command), "{command:?}");
    }
}

/// 0.18.0 gave Git a fixed `PATH` and started it in `/`. So a Git that is a script takes its shell from the system, and a
/// version manager in its place finds no choice of the project in the folder that it starts in.
#[cfg(unix)]
#[test]
fn what_stands_for_git_asks_neither_path_nor_its_folder() {
    let mut place = diverged();
    put_traced(&place, "repo/bin", "bash");
    put_git(&place.root.join("tools"), &format!("pwd >> '{}'\nexec /usr/bin/git \"$@\"", place.at("seen")));
    let script = fs::read_to_string(place.root.join("tools/git")).unwrap().replace("#!/bin/sh", "#!/usr/bin/env bash");
    fs::write(place.root.join("tools/git"), script).unwrap();
    place.env = vec![("PATH", format!("{}:{}:{}", place.at("repo/bin"), place.at("tools"), std::env::var("PATH").unwrap()))];
    let attach = ["attach", ".", "--target", "origin/main", "--pre-push"];
    for command in [JUDGE, REVIEW, TRY_HOOK, &["doctor"], &attach, &["hook", "pre-push", "--head"]] {
        let (code, said) = place.run("repo", command);
        let seen = fs::read_to_string(place.root.join("seen")).unwrap_or_default();
        let is_asked = !given(&["tools"], command).is_empty();
        assert!(code == 0 && seen.is_empty() != is_asked && seen.lines().all(|dir| dir == "/"), "{command:?}: {code} {seen:?} {said}");
        assert!(!place.root.join("ran").exists(), "{command:?} starts the shell of the project");
        let _ = fs::remove_file(place.root.join("seen"));
    }
}

/// In a linked worktree its files, its own Git folder and the shared one count, as in 0.18.0. The main checkout does not.
#[cfg(unix)]
#[test]
fn the_shared_git_folder_chooses_no_git_for_a_linked_worktree() {
    let mut place = diverged();
    put_traced(&place, "tools", "git");
    place.git(&["worktree", "add", "-q", "-b", "other", &place.at("other")]);
    let ways = ["repo/way", "other/way", "repo/.git/way", "repo/.git/worktrees/other/way"];
    for way in ways {
        symlink(place.root.join("tools"), place.root.join(way)).unwrap();
    }
    for command in [JUDGE, REVIEW, TRY_HOOK] {
        assert_eq!(taken_in(&mut place, "other", &ways, command), given(&ways[..1], command), "{command:?}");
    }
}

/// 0.18.0 kept the Git for a lease out of every worktree, and that for a check only out of its own folders. A step up in
/// `PATH` names no folder of the project.
#[cfg(unix)]
#[test]
fn a_lease_keeps_git_out_of_the_other_worktrees_too() {
    let mut place = diverged();
    put_traced(&place, "tools", "git");
    place.git(&["worktree", "add", "-q", "-b", "other", &place.at("other")]);
    symlink(place.root.join("tools"), place.root.join("other/way")).unwrap();
    let base = place.git(&["rev-parse", "origin/main"]);
    fs::write(place.root.join("lease.toml"), format!("schema = 1\nbase = \"{base}\"\nallow_globs = [\"**\"]\n")).unwrap();
    let lease = place.at("lease.toml");
    let with_lease = [JUDGE, &["--lease", &lease]].concat();
    let system = std::env::var("PATH").unwrap();
    let starts = ["other/way", "repo/../tools"].map(|folder| {
        place.env = vec![("PATH", format!("{}:{system}", place.at(folder)))];
        [JUDGE, &with_lease].map(|command| {
            let (code, said) = place.run("repo", command);
            assert_eq!(code, 0, "{folder} {command:?}: {said}");
            let ran = fs::read_to_string(place.root.join("ran")).unwrap();
            fs::remove_file(place.root.join("ran")).unwrap();
            ran.lines().count()
        })
    });
    let [[check, both], [_, open]] = starts;
    assert!(check > 0 && both == check && open == 2 * check, "{starts:?}");
}
