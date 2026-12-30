#![allow(clippy::disallowed_methods)] // Drives the real Git.
//! The settings and the forms of storage that Git knows give the verdict that Git's own view of the files gives.

#[path = "support/git_place.rs"]
mod support;

use std::fs;
use support::{Place, SECRET, SKIP, knows_reftable, place, place_with};

const TURNED: &str = "[core]\n\tautocrlf = true\n";
const KEPT: &str = "[core]\n\tautocrlf = false\n";

#[test]
fn system_file_sets_line_ends() {
    let place = place();
    place.converts(false);
    place.system(TURNED);
    place.converts(true);
}

/// Without a file of the test, the settings that belong to the installed Git count on Windows, where they turn line ends.
#[test]
fn the_settings_of_the_installed_git_count() {
    let mut place = place();
    place.env.clear();
    let turned = place.git(&["config", "--default", "false", "--get", "core.autocrlf"]) == "true";
    place.converts(turned && cfg!(windows));
}

#[test]
fn home_wins_over_system() {
    let place = place();
    place.system(TURNED);
    place.home(KEPT);
    place.converts(false);
    place.system(KEPT);
    place.home(TURNED);
    place.converts(true);
}

#[test]
fn include_if_wins_when_it_matches() {
    let place = place();
    fs::write(place.root.join("home/extra"), TURNED).unwrap();
    for (condition, holds) in [("gitdir:repo/", true), ("gitdir:other/", false), ("onbranch:topic", true), ("onbranch:main", false)] {
        place.home(&format!("{KEPT}[includeIf \"{condition}\"]\n\tpath = extra\n"));
        place.converts(holds);
        // The same in the settings of the repository, which count more than those of the user.
        place.home(if holds { KEPT } else { TURNED });
        let key = format!("includeIf.{condition}.path");
        place.git(&["config", "core.autocrlf", "false"]);
        place.git(&["config", &key, &place.at("home/extra")]);
        place.converts(holds);
        place.git(&["config", "--unset", &key]);
        place.git(&["config", "--unset", "core.autocrlf"]);
    }
}

#[test]
fn environment_wins() {
    let mut place = place();
    place.git(&["config", "core.autocrlf", "false"]);
    let rows = [("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "core.autocrlf"), ("GIT_CONFIG_VALUE_0", "true")];
    place.env.extend(rows.map(|(k, v)| (k, v.to_owned())));
    place.converts(true);
}

#[test]
fn only_line_ends_changed_is_clean() {
    let place = place();
    for settings in ["", KEPT, TURNED, "[core]\n\tautocrlf = input\n"] {
        place.home(settings);
        place.write("tests/test_old.py", &SKIP.replace('\n', "\r\n"));
        let (code, text) = place.live();
        assert_eq!(code, 0, "{settings}: {text}");
    }
}

#[test]
fn new_skip_still_trips() {
    for settings in ["", TURNED] {
        let place = place();
        place.system(settings);
        fs::remove_dir_all(place.root.join("repo/tests")).unwrap();
        place.git(&["checkout", "-q", "--", "tests"]);
        let on_disk = fs::read_to_string(place.root.join("repo/tests/test_old.py")).unwrap();
        assert_eq!(on_disk.contains("\r\n"), !settings.is_empty());
        assert_eq!(place.live().0, 0);
        place.write("tests/test_a.py", &SKIP.replace('\n', if settings.is_empty() { "\n" } else { "\r\n" }));
        place.finds("tests/test_a.py", place.live());
    }
}

#[test]
fn an_ignore_file_of_the_repository_settings_counts_outside_the_checkout_only() {
    let place = place();
    fs::write(place.root.join("ignore"), "test_new.py\n").unwrap();
    place.write("ignore", "test_new.py\n");
    place.write("tests/test_new.py", SKIP);
    place.git(&["config", "core.excludesFile", &place.at("ignore")]);
    assert_eq!(place.git(&["status", "--short", "-uall", "tests"]), "");
    let (code, text) = place.live();
    assert_eq!(code, 0, "{text}");
    // A change of the checkout must not decide which of its files are looked at.
    place.git(&["config", "core.excludesFile", &place.at("repo/ignore")]);
    place.finds("tests/test_new.py", place.live());
    fs::remove_file(place.root.join("repo/tests/test_new.py")).unwrap();
    place.git(&["config", "core.excludesFile", &place.at("ignore")]);
    place.judged("excludesFile");
}

#[test]
fn an_attributes_file_of_the_repository_settings_counts() {
    let place = place();
    fs::write(place.root.join("attributes"), "*.py text\n").unwrap();
    place.converts(false);
    place.git(&["config", "core.attributesFile", &place.at("attributes")]);
    place.converts(true);
    place.judged("attributesFile");
}

#[test]
fn precious_objects_change_no_verdict() {
    let place = place();
    place.git(&["config", "core.repositoryFormatVersion", "1"]);
    place.git(&["config", "extensions.preciousObjects", "true"]);
    place.judged("preciousObjects");
}

/// `actions/checkout` keeps the login in a file beside the checkout, and includes it for this repository only.
#[test]
fn included_settings_count_and_stay_secret() {
    let place = place();
    let login = format!("[http \"https://github.com/\"]\n\textraheader = AUTHORIZATION: basic {SECRET}\n");
    fs::write(place.root.join("login"), &login).unwrap();
    let key = format!("includeIf.gitdir:{}.path", place.at("repo/.git"));
    place.git(&["config", &key, &place.at("login")]);
    place.git(&["config", "include.path", "missing"]);
    // A file next to the settings, with a remote that only this file names.
    place.write(".git/more", "[remote \"up/stream\"]\n\turl = ../none\n[core]\n\tbare = true\n\tworktree = /nowhere\n");
    place.git(&["config", "--add", "include.path", "more"]);
    place.git(&["update-ref", "refs/remotes/up/stream/main", "origin/main"]);
    let (code, text) = place.run("repo", &["check", "--no-cache", "--target", "up/stream/main"]);
    assert_eq!(code, 0, "{text}");
    place.judged("include");
}

#[test]
fn a_broken_include_names_the_file_and_no_value() {
    let place = place();
    place.git(&["config", "include.path", &place.at("login")]);
    for text in [
        format!("[core]\n\tautocrlf = {SECRET}\n"),
        format!("[http\n\textraheader = {SECRET}\n"),
        format!("[core]\n\texcludesFile = ~{SECRET}/x\n"),
        format!("[merge \"{SECRET}\"]\n\tdriver = {SECRET}\n"),
    ] {
        fs::write(place.root.join("login"), &text).unwrap();
        let (code, said) = place.live();
        assert!(code == 2 && (said.contains("login`") || said.contains("`merge.driver`")), "{text}: {code} {said}");
    }
    fs::write(place.root.join("login"), TURNED).unwrap();
    place.git(&["config", "--unset", "include.path"]);
    let key = format!("includeIf.hasconfig:remote.*.url:https://{SECRET}@example.invalid/**.path");
    place.git(&["config", &key, &place.at("login")]);
    let (code, said) = place.live();
    assert!(code == 2 && said.contains("cannot judge the condition `hasconfig:remote.*.url`"), "{code} {said}");
}

#[test]
fn a_lock_of_the_index_is_no_change() {
    let place = place();
    place.write(".git/index.lock", "");
    assert_eq!(place.live().0, 0);
    place.write("tests/test_a.py", SKIP);
    place.finds("tests/test_a.py", place.live());
}

#[test]
fn a_split_index_is_read_as_one() {
    let place = place();
    place.git(&["config", "core.splitIndex", "true"]);
    place.git(&["update-index", "--split-index"]);
    assert_eq!(place.live().0, 0);
    // One entry replaced, one deleted and one added since the shared part was written.
    place.write("docs/deep/notes.md", "y\n");
    place.write("tests/test_b.py", "import os\ndef test_b():\n    assert os.getcwd()\n");
    fs::remove_file(place.root.join("repo/readme")).unwrap();
    place.git(&["-c", "splitIndex.maxPercentChange=100", "add", "-A"]);
    let shared = fs::read_dir(place.root.join("repo/.git")).unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_str().unwrap().starts_with("sharedindex.")).count();
    assert_eq!(shared, 1);
    place.judged("split index");
}

#[test]
fn a_damaged_shared_index_is_named() {
    let place = place();
    place.git(&["update-index", "--split-index"]);
    for entry in fs::read_dir(place.root.join("repo/.git")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.starts_with("sharedindex.") {
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            fs::set_permissions(&path, permissions).unwrap();
            fs::write(&path, "garbage").unwrap();
            let (code, said) = place.live();
            assert!(code == 2 && said.contains(&name) && said.contains("git reset"), "{code} {said}");
        }
    }
}

#[test]
fn a_file_hidden_from_git_counts_from_disk() {
    let place = place();
    place.git(&["update-index", "--skip-worktree", "tests/test_a.py", "docs/deep/notes.md"]);
    fs::remove_file(place.root.join("repo/docs/deep/notes.md")).unwrap();
    assert_eq!(place.git(&["status", "--short"]), "");
    let (code, text) = place.live();
    assert_eq!(code, 0, "{text}");
    // Git says nothing about this edit, and that is why it has to be found.
    place.write("tests/test_a.py", SKIP);
    assert_eq!(place.git(&["status", "--short"]), "");
    place.finds("tests/test_a.py", place.live());
}

#[test]
fn a_sparse_checkout_is_judged_with_what_it_leaves_out() {
    for sparse_index in ["false", "true"] {
        let place = place();
        place.write("left/tests/test_far.py", SKIP);
        place.write("left/.gitignore", "*.tmp.py\n");
        place.commit("left out later");
        place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        place.git(&["config", "index.sparse", sparse_index]);
        place.git(&["sparse-checkout", "set", "tests"]);
        assert!(!place.root.join("repo/left").exists());
        let collapsed = place.git(&["ls-files", "--sparse"]).lines().any(|line| line == "left/");
        assert_eq!(collapsed.to_string(), sparse_index);
        let (code, text) = place.live();
        assert!(code == 0 && !text.contains("left/"), "{text}");
        // Somebody puts one file back by hand. It is the old one, and then it is another one.
        place.write("left/tests/test_far.py", SKIP);
        place.write("left/tests/test_x.tmp.py", SKIP);
        let (code, text) = place.live();
        assert_eq!(code, 0, "{text}");
        place.write("left/tests/test_far.py", &format!("{SKIP}\n@pytest.mark.skip()\ndef test_more():\n    assert True\n"));
        place.finds("left/tests/test_far.py", place.live());
        fs::remove_dir_all(place.root.join("repo/left")).unwrap();
        place.judged("sparse checkout");
    }
}

#[test]
fn refs_in_tables_are_read_as_git_reads_them() {
    if !knows_reftable(&place()) {
        eprintln!("this Git has no reftable");
        return;
    }
    let place = place_with(&["--ref-format=reftable"]);
    place.git(&["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
    place.git(&["worktree", "add", "-q", "../linked", "-b", "linked"]);
    for dir in ["repo", "linked"] {
        for args in [&["check", "--no-cache"][..], &["check", "--no-cache", "--ci", "--target", "origin/HEAD"]] {
            let (code, text) = place.run(dir, args);
            assert_eq!(code, 0, "{dir}: {text}");
        }
    }
    place.write("tests/test_a.py", SKIP);
    place.finds("tests/test_a.py", place.live());
    place.commit("skip");
    place.finds("tests/test_a.py", place.ci());
    // A name that means two things is refused here too.
    place.git(&["branch", "twice"]);
    place.git(&["tag", "twice", "HEAD~1"]);
    let (code, said) = place.run("repo", &["check", "--no-cache", "--target", "twice"]);
    assert!(code == 2 && said.contains("means two things"), "{code} {said}");
}

/// Every refusal says which file or setting it is about and what to do.
#[test]
fn refusals_name_the_file_and_the_way_out() {
    let garbage = |path: &'static str, text: &'static str| move |place: &Place| {
        let path = place.root.join("repo").join(path);
        let _ = fs::remove_file(&path);
        fs::write(path, text).unwrap();
    };
    type Edit = Box<dyn Fn(&Place)>;
    let object = |place: &Place, spec: &str| {
        let id = place.git(&["rev-parse", spec]);
        (format!(".git/objects/{}/{}", &id[..2], &id[2..]), id)
    };
    let cases: Vec<(Edit, &str, &str)> = vec![
        (Box::new(garbage(".git/index", "garbage")), "`.git/index`", "git reset"),
        (Box::new(|p| fs::remove_file(p.root.join("repo/.git/index")).unwrap()), "`.git/index`", "git reset"),
        (Box::new(garbage(".git/config", "[core\n")), "config`", "syntax error"),
        (Box::new(garbage(".git/HEAD", "garbage")), "`HEAD`", "git fsck"),
        (Box::new(garbage(".git/refs/remotes/origin/main", "garbage")), "`refs/remotes/origin/main`", "git fsck"),
        (Box::new(garbage(".git/packed-refs", "garbage")), "`.git/packed-refs`", "git fsck"),
        (Box::new(|p| drop(p.git(&["config", "core.bare", "true"]))), "`core.bare`", "git config core.bare false"),
        (Box::new(|p| drop(p.git(&["config", "extensions.unknown", "true"]))), "`extensions.unknown`", "remove it"),
        (Box::new(|p| p.write(".git/info/exclude", &"x\n".repeat(600_000))), "`.git/info/exclude`", "1 MiB"),
        (Box::new(|p| p.write(".git/objects/info/alternates", "/x\n")), "`.git/objects/info/alternates`", "git repack -ad"),
        (Box::new(move |p| {
            let (path, _) = object(p, "HEAD^{tree}");
            fs::remove_file(p.root.join("repo").join(path)).unwrap();
        }), "the object ", "git fsck"),
        (Box::new(|p| {
            p.git(&["repack", "-adq"]);
            let pack = p.root.join("repo/.git/objects/pack");
            let index = fs::read_dir(pack).unwrap().map(|e| e.unwrap().path()).find(|p| p.extension().is_some_and(|e| e == "idx")).unwrap();
            fs::remove_file(&index).unwrap();
            fs::write(index, "garbage").unwrap();
        }), ".idx`", "git fsck"),
    ];
    for (at, (damage, name, way)) in cases.into_iter().enumerate() {
        let place = place();
        damage(&place);
        let (code, said) = place.live();
        assert!(code == 2 && said.contains(name) && said.contains(way), "case {at}: {code} {said}");
    }
}

/// macOS stores no such name on its disk, and Windows has none.
#[cfg(target_os = "linux")]
#[test]
fn a_branch_with_an_odd_name_gets_the_command_that_helps() {
    use std::os::unix::ffi::OsStrExt;
    let place = place();
    let odd = std::ffi::OsStr::from_bytes(b"caf\xe9");
    assert!(place.command("git", "repo", &["checkout", "-q", "-b"]).arg(odd).status().unwrap().success());
    for (code, said) in [place.live(), place.ci(), place.pre_push()] {
        assert!(code == 2 && said.contains("caf\\xe9") && said.contains("`git branch -m NEW-NAME`") && !said.contains("fsck"), "{code} {said}");
    }
    place.git(&["branch", "-m", "NEW-NAME"]);
    assert_eq!(place.live().0, 0);
    for broken in [&b"ref: refs/heads/caf\xe9 \x01"[..], b"caf\xe9"] {
        fs::write(place.root.join("repo/.git/HEAD"), broken).unwrap();
        let (code, said) = place.live();
        assert!(code == 2 && said.contains("git fsck"), "{code} {said}");
    }
}

#[test]
fn an_id_of_a_file_is_no_target() {
    let place = place();
    let blob = place.git(&["rev-parse", "HEAD:tests/test_a.py"]);
    for spec in [&blob[..], &blob[..9]] {
        let (code, said) = place.run("repo", &["check", "--no-cache", "--ci", "--target", spec]);
        assert!(code == 2 && said.contains("missing target"), "{code} {said}");
    }
}

/// Notes in one clone that show another history there. Neither may hide anything, and every way to ask says the same.
#[test]
fn a_replaced_history_is_refused_with_the_way_out() {
    #[track_caller]
    fn refused(place: &Place, way: &str) {
        for (code, text) in [place.live(), place.ci(), place.pre_push()] {
            assert!(code == 2 && text.contains(way), "{way}: {code} {text}");
        }
    }
    let mut place = place();
    place.write("tests/test_a.py", SKIP);
    place.commit("skip");
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.write("more", "x\n");
    place.commit("more");
    let ids = place.git(&["rev-parse", "HEAD", "HEAD~3"]).replace('\n', " ");
    let (head, start) = ids.split_once(' ').unwrap();
    let grafts = place.root.join("repo/.git/info/grafts");
    let passes = |place: &Place| {
        for (code, text) in [place.live(), place.ci(), place.pre_push()] {
            assert_eq!(code, 0, "{text}");
        }
    };
    passes(&place);

    fs::write(&grafts, format!("{ids}\n")).unwrap();
    assert_eq!(place.git(&["merge-base", "HEAD", "origin/main"]), start, "Git");
    refused(&place, "delete it");
    fs::write(&grafts, "# none\n\n").unwrap();
    passes(&place);

    fs::write(place.root.join("grafts"), format!("{ids}\n")).unwrap();
    let file = place.at("grafts");
    for (name, value) in [("GIT_GRAFT_FILE", file.as_str()), ("GIT_SHALLOW_FILE", &file), ("GIT_REPLACE_REF_BASE", "refs/x/")] {
        place.env.push((name, value.into()));
        refused(&place, &format!("{name} "));
        place.env.pop();
    }
    place.env.extend([("GIT_GRAFT_FILE", String::new()), ("GIT_SHALLOW_FILE", String::new())]);
    passes(&place);
    place.env.truncate(1);

    place.git(&["replace", "--graft", head, start]);
    assert_eq!(place.git(&["merge-base", "HEAD", "origin/main"]), start, "Git");
    refused(&place, "`git replace -d`");
    place.git(&["pack-refs", "--all"]);
    refused(&place, "`git replace -d`");
    place.git(&["replace", "-d", head]);
    passes(&place);
}

#[test]
fn a_replaced_commit_in_tables_is_refused() {
    if !knows_reftable(&place()) {
        return;
    }
    let place = place_with(&["--ref-format=reftable"]);
    place.git(&["replace", "--graft", "HEAD"]);
    for (code, text) in [place.live(), place.ci()] {
        assert!(code == 2 && text.contains("`git replace -d`"), "{code} {text}");
    }
}

/// Ignores the new test only if upper and lower case are not the same.
#[test]
fn the_case_of_names_follows_the_settings_of_the_user() {
    let place = place();
    place.write(".gitignore", "test_n*.py\n!TEST_NEW.PY\n");
    place.commit("rules");
    let _ = place.command("git", "repo", &["config", "--unset", "core.ignorecase"]).status().unwrap();
    place.write("tests/test_new.py", SKIP);
    let seen = || !place.git(&["status", "--porcelain", "-uall"]).is_empty();
    assert!(!seen());
    assert_eq!(place.live().0, 0);
    place.home("[core]\nignorecase = true\n");
    assert!(seen());
    place.finds("tests/test_new.py", place.live());
    // The repository counts more.
    place.git(&["config", "core.ignorecase", "false"]);
    assert!(!seen());
    assert_eq!(place.live().0, 0);
}

/// The usual way to say that no settings of the user count.
#[test]
fn a_device_without_content_is_a_file_without_settings() {
    let mut place = place();
    place.home(TURNED);
    let names = if cfg!(windows) { &["NUL", "nul", "/dev/null"][..] } else { &["/dev/null"] };
    for name in names {
        place.env.retain(|(key, _)| *key != "GIT_CONFIG_GLOBAL");
        place.env.push(("GIT_CONFIG_GLOBAL", (*name).to_owned()));
        place.converts(false);
    }
}

/// Settings beside a program that only starts another Git are a wrong guess. They must neither hide a file nor stop the check.
#[cfg(unix)]
#[test]
fn a_wrong_guess_at_the_settings_of_the_machine_changes_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let mut place = place();
    let program = place.root.join("made/bin/git");
    fs::create_dir_all(program.parent().unwrap()).unwrap();
    fs::create_dir_all(place.root.join("made/etc")).unwrap();
    fs::write(&program, "#!/bin/sh\nexec /usr/bin/git \"$@\"\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["core.ignorecase", "core.filemode"] {
        let _ = place.command("git", "repo", &["config", "--unset", name]).status().unwrap();
    }
    place.env = vec![("PATH", format!("{}:{}", place.at("made/bin"), std::env::var("PATH").unwrap()))];
    fs::write(place.root.join("filter"), "*.py filter=none\n").unwrap();
    fs::write(place.root.join("made/etc/gitattributes"), "*.py filter=none\n").unwrap();
    let rows = format!("[core]\nignorecase = true\nfilemode = false\nattributesFile = {}\n", place.at("filter"));
    let unknown = format!("[includeIf \"hasconfig:remote.*.url:x\"]\npath = {}\n", place.at("more"));
    fs::write(place.root.join("more"), &rows).unwrap();
    let prefix = "[core]\nattributesFile = %(prefix)/etc/attributes\n".to_owned();
    for text in [rows, unknown, prefix, "[core\n".to_owned(), "[core]\nignorecase = perhaps\n".to_owned()] {
        fs::write(place.root.join("made/etc/gitconfig"), text).unwrap();
        let _ = fs::remove_file(place.root.join("repo/tests/test_new.py"));
        let (code, said) = place.live();
        assert_eq!(code, 0, "{said}");
        fs::write(place.root.join("repo/.git/info/exclude"), "TEST_NEW.PY\n").unwrap();
        place.write("tests/test_new.py", SKIP);
        assert!(!place.git(&["status", "--porcelain", "-uall"]).is_empty());
        place.finds("tests/test_new.py", place.live());
    }
    // If the file may name an ignore file that nobody here can tell, Git does not ask the usual one of the user.
    fs::write(place.root.join("repo/.git/info/exclude"), "").unwrap();
    fs::create_dir_all(place.root.join("home/.config/git")).unwrap();
    fs::write(place.root.join("home/.config/git/ignore"), "test_new.py\n").unwrap();
    fs::write(place.root.join("more"), format!("[core]\nexcludesFile = {}\n", place.at("rules"))).unwrap();
    let unknown = format!("[includeIf \"hasconfig:remote.*.url:x\"]\npath = {}\n", place.at("more"));
    for text in ["[core]\nexcludesFile = %(prefix)/etc/rules\n", &unknown] {
        fs::write(place.root.join("made/etc/gitconfig"), text).unwrap();
        place.finds("tests/test_new.py", place.live());
    }
    fs::write(place.root.join("made/etc/gitconfig"), "[core]\nautocrlf = true\nsymlinks = false\n").unwrap();
    assert_eq!(place.live().0, 0, "the usual ignore file of the user");
    // The repository names its own one, and that is no guess.
    fs::write(place.root.join("home/.config/git/ignore"), "").unwrap();
    fs::write(place.root.join("rules"), "test_new.py\n").unwrap();
    fs::write(place.root.join("made/etc/gitconfig"), format!("[core]\nexcludesFile = {}\n", place.at("filter"))).unwrap();
    place.finds("tests/test_new.py", place.live());
    place.git(&["config", "core.excludesFile", &place.at("rules")]);
    assert_eq!(place.live().0, 0, "the ignore file of the repository");
    place.git(&["config", "--unset", "core.excludesFile"]);
    place.converts(false);
}

/// An empty variable is not a missing one: with an empty name, Git reads no settings of the machine.
#[cfg(unix)]
#[test]
fn an_empty_variable_is_not_a_missing_one() {
    use std::os::unix::fs::PermissionsExt;
    let mut place = place();
    // A Git with settings beside it.
    let program = place.root.join("made/bin/git");
    fs::create_dir_all(program.parent().unwrap()).unwrap();
    fs::create_dir_all(place.root.join("made/etc")).unwrap();
    fs::write(&program, "#!/bin/sh\nexec /usr/bin/git \"$@\"\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(place.root.join("rules"), "test_new.py\n").unwrap();
    let rules = format!("[core]\nexcludesFile = {}\n", place.at("rules"));
    fs::write(place.root.join("made/etc/gitconfig"), rules).unwrap();
    place.write("tests/test_new.py", SKIP);
    place.env = vec![("PATH", format!("{}:{}", place.at("made/bin"), std::env::var("PATH").unwrap()))];
    // That this Git reads them is a guess, so they hide nothing. Named, they do.
    let (code, said) = place.live();
    assert!(said.contains("hides nothing here"), "{said}");
    place.finds("tests/test_new.py", (code, said));
    place.home(&format!("[core]\nexcludesFile = {}\n", place.at("rules")));
    assert_eq!(place.live().0, 0, "the settings of the user");
    place.home("");
    place.env.push(("GIT_CONFIG_SYSTEM", place.at("made/etc/gitconfig")));
    assert_eq!(place.live().0, 0, "the settings of the machine");
    place.env.pop();
    place.env.push(("GIT_CONFIG_SYSTEM", String::new()));
    place.finds("tests/test_new.py", place.live());
    place.env.push(("GIT_ALTERNATE_OBJECT_DIRECTORIES", String::new()));
    place.finds("tests/test_new.py", place.live());
}

/// A branch can be another name of another one. Settings for a branch then count for the last one.
#[test]
fn settings_for_a_branch_follow_its_other_names() {
    for tables in [false, true] {
        if tables && !knows_reftable(&place()) {
            return;
        }
        let place = if tables { place_with(&["--ref-format=reftable"]) } else { place() };
        fs::write(place.root.join("rules"), "test_new.py\n").unwrap();
        fs::write(place.root.join("more"), format!("[core]\nexcludesFile = {}\n", place.at("rules"))).unwrap();
        place.home(&format!("[includeIf \"onbranch:other\"]\npath = {}\n", place.at("more")));
        place.git(&["symbolic-ref", "refs/heads/other", "refs/heads/topic"]);
        place.git(&["symbolic-ref", "HEAD", "refs/heads/other"]);
        place.write("tests/test_new.py", SKIP);
        assert!(!place.git(&["status", "--porcelain", "-uall"]).is_empty());
        place.finds("tests/test_new.py", place.live());
    }
}

/// Nobody asks for this branch, so its name matters only to a push, which has to look at every branch.
#[cfg(unix)]
#[test]
fn a_branch_whose_name_is_not_utf8_stops_no_check() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    for form in ["loose", "packed", "tables"] {
        if form == "tables" && !knows_reftable(&place()) {
            continue;
        }
        let place = if form == "tables" { place_with(&["--ref-format=reftable"]) } else { place() };
        let made = place.command("git", "repo", &["update-ref"]).arg(OsStr::from_bytes(b"refs/heads/caf\xe9")).arg("HEAD").status().unwrap();
        assert!(made.success());
        if form == "packed" {
            place.git(&["pack-refs", "--all"]);
        }
        for (code, said) in [place.live(), place.ci()] {
            assert_eq!(code, 0, "{form}: {said}");
        }
        let (code, said) = place.pre_push();
        assert!(code == 0 || said.contains("is not UTF-8; rename it"), "{form}: {said}");
        // Its other spelling is no name for it.
        let (code, _) = place.run("repo", &["check", "--no-cache", "--target", "caf\\xe9"]);
        assert_eq!(code, 2, "{form}");
        place.write("tests/test_a.py", SKIP);
        place.finds("tests/test_a.py", place.live());
        place.commit("skip");
        place.finds("tests/test_a.py", place.ci());
    }
}

/// The name of a work folder has to suit this system and no other one.
#[cfg(unix)]
#[test]
fn a_work_folder_can_have_any_name_that_git_takes() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    for name in [&b"aux"[..], b"a:b", b"progra~1", b"caf\xe9"] {
        let place = place();
        let folder = place.root.join(OsStr::from_bytes(name));
        let made = place.command("git", "repo", &["worktree", "add", "-q", "-b", "other"]).arg(&folder).status().unwrap();
        assert!(made.success());
        place.judged(&format!("beside {}", String::from_utf8_lossy(name)));
        if let Ok(name) = std::str::from_utf8(name) {
            assert_eq!(place.run(name, &["check", "--no-cache", "--ci", "--target", "origin/main"]).0, 0, "in {name}");
        }
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!(place.run("repo", &["check", "--no-cache", "--target", "origin/main"]).0, 1, "without it the skip is still found");
    }
}

/// With an attribute, the checkout gives the tools another text than the one that is judged here.
#[test]
fn a_change_takes_no_setting_of_the_checks_out_of_sight() {
    for (path, rule) in [("Makefile", "filter=x"), ("pyproject.toml", "working-tree-encoding=UTF-16"), (".github/workflows/ci.yml", "filter=lfs")] {
        let place = place();
        place.write(path, "");
        place.commit("a setting");
        place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        place.write(".gitattributes", &format!("{path} text\n*.png filter=lfs\nnotes.toml filter=x\n"));
        place.write("notes.toml", "");
        place.commit("rules for other files");
        assert_eq!(place.ci().0, 0, "{path}");
        place.write(".gitattributes", &format!("{path} {rule}\n"));
        place.commit("a rule");
        for (code, said) in [place.ci(), place.pre_push()] {
            assert!(code == 2 && said.contains(&format!("attribute for `{path}`")), "{path}: {code} {said}");
        }
        // Whoever had it before works on.
        place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        place.write("readme", "y\n");
        place.commit("work");
        assert_eq!(place.ci().0, 0, "{path}: {}", place.ci().1);
    }
}

/// In the work folder, Git takes the CR of a line end away before it measures the line, and in a commit it does not. No
/// reading of a commit may show a rule that this check did not see.
#[test]
fn a_line_that_only_its_end_makes_too_long_hides_no_rule() {
    for path in ["src/a.py", "Makefile"] {
        let place = place();
        place.write(path, "");
        place.commit("a file");
        place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        // `size` is the length without the line end.
        let line = |rule: &str, size: usize| format!("{path:0$}{rule}\r\n", size - rule.len());
        let given = format!("{path} filter=x\n");
        for (text, in_folder, code) in [
            (line("filter=x", 2046), "x", 2),
            (line("filter=x", 2047), "x", 2),
            (line("filter=x", 2048), "unspecified", 0),
            (given.clone() + &line("-filter", 2046), "unset", 0),
            (given.clone() + &line("-filter", 2047), "unset", 2),
            (given.clone() + &line("-filter", 2048), "x", 2),
        ] {
            place.write(".gitattributes", &text);
            place.commit("rules");
            assert_eq!(place.git(&["check-attr", "filter", path]), format!("{path}: filter: {in_folder}"));
            for (found, said) in [place.ci(), place.pre_push()] {
                assert_eq!(found, code, "{path} {in_folder} {}: {said}", text.len());
            }
        }
    }
}

/// The merge gives the rule to a file that this branch does not have, and a system that knows no case gives it to one with
/// another name.
#[test]
fn a_change_takes_no_setting_out_of_sight_through_a_merge_or_another_case() {
    let place = place();
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.git(&["switch", "-q", "-c", "other"]);
    place.write("Makefile", "");
    place.commit("a setting");
    let with_setting = place.git(&["rev-parse", "HEAD"]);
    place.git(&["switch", "-q", "topic"]);
    place.write(".gitattributes", "Makefile filter=x\n");
    place.commit("a rule");
    for (code, said) in [place.ci(), place.pre_push()] {
        assert_eq!(code, 0, "no such file yet: {said}");
    }
    place.git(&["update-ref", "refs/remotes/origin/main", &with_setting]);
    for (code, said) in [place.ci(), place.pre_push()] {
        assert!(code == 2 && said.contains("attribute for `Makefile`"), "{code} {said}");
    }
    place.git(&["switch", "-q", "other"]);
    place.write(".gitattributes", "makefile filter=x\n");
    place.commit("a rule");
    for (fold, expected) in [("false", 0), ("true", 2)] {
        place.git(&["config", "core.ignorecase", fold]);
        for (code, said) in [place.ci(), place.pre_push()] {
            assert_eq!(code, expected, "{fold}: {said}");
        }
    }
}
