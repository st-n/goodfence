#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // Drives the real binary and the real Git.
//! The program judges a repository as Git sees it: where its Git directory is, which settings count, and what a merge gives.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const CONFIG: &str = "schema = 1\nmode = \"team\"\ntarget = \"main\"\n";
const BASELINE: &str = "schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n";
const TEST: &str = "def test_demo():\n    assert True\n";
const SKIP: &str = "import pytest\n@pytest.mark.skip()\ndef test_demo():\n    assert True\n";

struct Place {
    root: PathBuf,
    env: Vec<(String, String)>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// `repo` on the branch `topic`, one commit after `main`, with a clean policy.
fn place() -> Place {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = format!("gf-like-git-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    let root = std::env::temp_dir().canonicalize().unwrap().join(name);
    fs::create_dir_all(root.join("home")).unwrap();
    let place = Place { root, env: Vec::new() };
    place.start("repo");
    place
}

impl Place {
    fn start(&self, repo: &str) {
        fs::create_dir_all(self.root.join(repo)).unwrap();
        self.git(repo, &["init", "-q", "-b", "main"]);
        self.write(repo, ".goodfence/config.toml", CONFIG);
        self.write(repo, ".goodfence/baseline.toml", BASELINE);
        self.write(repo, "tests/test_a.py", TEST);
        self.commit(repo, "start");
        self.git(repo, &["switch", "-qc", "topic"]);
    }

    fn command(&self, program: &str, dir: &str, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        command.args(args).current_dir(self.root.join(dir));
        for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("GIT_") || name.starts_with("XDG_")) {
            command.env_remove(name);
        }
        command.env("HOME", self.root.join("home")).env("GIT_CONFIG_NOSYSTEM", "1");
        command.env("GOODFENCE_NO_LOCAL_METRICS", "1").env("GOODFENCE_STATE_DIR", self.root.join("state"));
        command.envs(self.env.iter().map(|(k, v)| (k, v)));
        command
    }

    /// The address and the mark of each finding of a rule in `repo`.
    fn results(&self, rule: &str) -> Vec<(String, String)> {
        let out = self.command(env!("CARGO_BIN_EXE_goodfence"), "repo", &["check", "--format", "sarif"]).output().unwrap();
        let log: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let found = log["runs"][0]["results"].as_array().unwrap().iter().filter(|row| row["ruleId"] == rule);
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        let row = |row: &serde_json::Value| {
            (text(&row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]), text(&row["partialFingerprints"]["goodfence/v1"]))
        };
        found.map(row).collect()
    }

    fn git(&self, dir: &str, args: &[&str]) -> String {
        let who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "protocol.file.allow=always"];
        let out = self.command("git", dir, &[&who, args].concat()).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
    }

    fn write(&self, dir: &str, path: &str, text: &str) {
        let path = self.root.join(dir).join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn commit(&self, dir: &str, message: &str) {
        self.git(dir, &["add", "-A"]);
        self.git(dir, &["commit", "-qm", message]);
    }

    /// The exit code and everything that the program says.
    fn check(&self, dir: &str, args: &[&str]) -> (i32, String) {
        let args = [&["check", "--no-cache"], args].concat();
        let out = self.command(env!("CARGO_BIN_EXE_goodfence"), dir, &args).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.code().unwrap(), text)
    }

    #[track_caller]
    fn passes(&self, dir: &str) -> String {
        let (code, text) = self.check(dir, &[]);
        assert_eq!(code, 0, "{text}");
        text
    }

    /// Turned line ends are no finding of their own. Beside a looser policy they are one, if Git calls the file changed.
    fn turn_line_ends(&self) {
        self.write("repo", "tests/test_old.py", &SKIP.replace('\n', "\r\n"));
        self.write("repo", ".goodfence/config.toml", &format!("{CONFIG}exclude_dirs = [\"generated\"]\n"));
    }

    /// The check is alive: it finds a new skip in `dir`. The file is as before afterwards.
    #[track_caller]
    fn finds_a_skip(&self, dir: &str) {
        self.write(dir, "tests/test_a.py", SKIP);
        let (code, text) = self.check(dir, &[]);
        self.write(dir, "tests/test_a.py", TEST);
        assert!(code == 1 && text.contains("goodfence-test-skip-added tests/test_a.py"), "{code} {text}");
    }
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn a_missing_neighbour_stops_no_checkout() {
    let place = place();
    for name in ["gone", "moved", "alive"] {
        place.git("repo", &["worktree", "add", "-q", &format!("../{name}"), "-b", name]);
    }
    fs::remove_dir_all(place.root.join("gone")).unwrap();
    fs::rename(place.root.join("moved"), place.root.join("elsewhere")).unwrap();
    for dir in ["repo", "alive"] {
        assert_eq!(place.git(dir, &["status", "--short"]), "");
        place.passes(dir);
        place.finds_a_skip(dir);
    }
    // The checkout itself must still belong to its entry.
    let (code, _) = place.check("elsewhere", &[]);
    assert_eq!(code, 2);
}

#[test]
fn a_checkout_is_found_through_a_link_and_told_what_helps_without_its_git_folder() {
    let place = place();
    let at = |name: &str| place.root.join(name);
    std::os::unix::fs::symlink("repo", at("way")).unwrap();
    place.git("", &["clone", "-q", "-b", "topic", "--separate-git-dir", "admin", "repo", "separate"]);
    place.git("separate", &["branch", "main", "origin/main"]);
    std::os::unix::fs::symlink("admin", at("to-admin")).unwrap();
    place.git("repo", &["worktree", "add", "-q", "../linked", "-b", "linked"]);
    for (dir, pointer) in [
        ("linked", at("way/.git/worktrees/linked")), ("linked", "../way/.git/worktrees/linked".into()), ("separate", at("to-admin")),
    ] {
        place.write(dir, ".git", &format!("gitdir: {}\n", text(&pointer)));
        place.like_git(dir, true);
    }
    fs::rename(at("linked"), at("moved")).unwrap();
    let (code, said) = place.check("moved", &[]);
    assert!(code == 2 && !said.contains("a link") && said.contains("run `git worktree repair` in it"), "{code} {said}");
    place.git("moved", &["worktree", "repair"]);
    place.passes("moved");
    fs::remove_file(at("to-admin")).unwrap();
    std::os::unix::fs::symlink("nowhere", at("to-admin")).unwrap();
    let said = place.like_git("separate", false);
    assert!(said.contains("does not exist") && said.contains("clone again"), "{said}");
}

#[test]
fn the_git_directory_can_have_any_place() {
    let place = place();
    place.git("", &["clone", "-q", "--bare", "repo", "bare.git"]);
    place.git("bare.git", &["worktree", "add", "-q", "../from-bare", "topic"]);
    place.git("", &["clone", "-q", "-b", "topic", "--separate-git-dir", "admin", "repo", "separate"]);
    place.git("separate", &["branch", "main", "origin/main"]);
    place.git("separate", &["worktree", "add", "-q", "../linked-to-separate", "-b", "other"]);
    place.git("repo", &["-c", "worktree.useRelativePaths=true", "worktree", "add", "-q", "../relative", "-b", "relative"]);
    for dir in ["from-bare", "separate", "linked-to-separate", "relative", "repo"] {
        assert_eq!(place.git(dir, &["status", "--short"]), "");
        place.passes(dir);
        place.finds_a_skip(dir);
    }
}

/// `two` below `old`, with the worktree `tree` and the checkout `apart`, whose Git folder is `old/admin`.
fn apart_from_their_git() -> Place {
    let place = place();
    fs::create_dir(place.root.join("old")).unwrap();
    place.git("", &["clone", "-q", "-b", "topic", "repo", "old/two"]);
    place.git("old/two", &["branch", "main", "origin/main"]);
    place.git("old/two", &["worktree", "add", "-q", "../../tree", "-b", "tree"]);
    place.git("", &["clone", "-q", "-b", "topic", "--separate-git-dir", "old/admin", "repo", "apart"]);
    place.git("apart", &["branch", "main", "origin/main"]);
    place
}

impl Place {
    /// Git and both kinds of check agree on `dir`: `true` if they work there. The last word of the check.
    #[track_caller]
    fn like_git(&self, dir: &str, works: bool) -> String {
        let git = self.command("git", dir, &["status", "--short"]).output().unwrap();
        assert_eq!(git.status.success(), works, "{dir}: {}", String::from_utf8_lossy(&git.stderr));
        let mut said = String::new();
        for args in [&["--target", "main"][..], &["--ci", "--target", "main"]] {
            let (code, text) = self.check(dir, args);
            assert_eq!(code, if works { 0 } else { 2 }, "{dir} {args:?}: {text}");
            said = text;
        }
        if works {
            self.finds_a_skip(dir);
        }
        said
    }

    /// Both kinds of check stop at `dir`, whatever Git does there.
    #[track_caller]
    fn refuses(&self, dir: &str, why: &str) {
        for args in [&["--target", "main"][..], &["--ci", "--target", "main"]] {
            let (code, said) = self.check(dir, args);
            assert!(code == 2 && said.contains(why), "{dir}: {code} {said}");
        }
    }

    /// The file `.git` of `dir` names the same folder by the way `to`, in place of `from`.
    fn lead(&self, dir: &str, from: &str, to: &str) {
        let marker = self.root.join(dir).join(".git");
        let old = fs::read_to_string(&marker).unwrap();
        let new = old.replacen(&format!("{}/{from}/", text(&self.root)), &format!("{}/{to}/", text(&self.root)), 1);
        assert_ne!(old, new);
        fs::write(marker, new).unwrap();
    }
}

#[test]
fn each_folder_on_the_way_to_the_git_folder_must_be_there() {
    let place = apart_from_their_git();
    fs::create_dir(place.root.join("here")).unwrap();
    for dir in ["tree", "apart"] {
        place.lead(dir, "old", "here/../old");
        place.like_git(dir, true);
        place.lead(dir, "here/../old", "nothere/../old");
        let said = place.like_git(dir, false);
        assert!(said.contains("nothere/../old") && said.contains("git worktree repair"), "{said}");
    }
    // The way out for a worktree.
    place.git("old/two", &["worktree", "repair", text(&place.root.join("tree"))]);
    place.like_git("tree", true);
}

/// The Git folder of a worktree names the common one in its file `commondir`.
#[test]
fn each_folder_on_the_way_to_the_common_git_folder_must_be_there() {
    let place = apart_from_their_git();
    let git = place.root.join("old/two/.git");
    fs::create_dir_all(place.root.join("far/deep")).unwrap();
    std::os::unix::fs::symlink("../far/deep", place.root.join("old/way")).unwrap();
    // `..` behind a link leaves the folder that it leads to.
    let behind_link = format!("{}/old/way/../two/.git", text(&place.root));
    for (way, works) in [
        ("nothere/../../..", false), (behind_link.as_str(), false), ("../../refs/..", true), (text(&git), true), ("../..", true),
    ] {
        fs::write(git.join("worktrees/tree/commondir"), format!("{way}\n")).unwrap();
        let said = place.like_git("tree", works);
        assert!(works || said.contains(way) && said.contains("write `../..` into"), "{way}: {said}");
    }
}

#[test]
fn the_way_to_the_common_git_folder_can_go_through_a_link_that_nobody_else_can_change() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let place = apart_from_their_git();
    place.git("", &["clone", "-q", "-b", "topic", "repo", "old/copy"]);
    fs::create_dir(place.root.join("open")).unwrap();
    fs::set_permissions(place.root.join("open"), fs::Permissions::from_mode(0o777)).unwrap();
    for (link, to) in [("own", "old/two"), ("deep", "old/two/.git"), ("other", "old/copy"), ("open/link", "old/two")] {
        symlink(place.root.join(to), place.root.join(link)).unwrap();
    }
    let lead = |way: &str| fs::write(place.root.join("old/two/.git/worktrees/tree/commondir"), format!("{}/{way}\n", text(&place.root))).unwrap();
    for way in ["own/.git", "deep/../.git"] {
        lead(way);
        place.like_git("tree", true);
    }
    // Git takes these too.
    for (way, why) in [("other/.git", "`.git`"), ("open/link/.git", "world-writable")] {
        lead(way);
        place.refuses("tree", why);
    }
}

#[test]
fn a_moved_project_is_found_through_a_link_in_its_old_place() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let place = apart_from_their_git();
    let at = |name: &str| place.root.join(name);
    fs::rename(at("old"), at("new")).unwrap();
    symlink(at("new"), at("old")).unwrap();
    for dir in ["tree", "apart"] {
        place.like_git(dir, true);
    }
    // `..` behind a link leaves the folder that it leads to.
    fs::create_dir_all(at("far/deep")).unwrap();
    symlink(at("far/deep"), at("way")).unwrap();
    symlink(at("new"), at("far/project")).unwrap();
    place.lead("apart", "old", "way/../project");
    place.like_git("apart", true);
    place.lead("apart", "way/../project", "way/../new");
    place.like_git("apart", false);
    // Git takes a link that others can replace, and an entry that belongs to another worktree.
    fs::create_dir(at("open")).unwrap();
    fs::set_permissions(at("open"), fs::Permissions::from_mode(0o777)).unwrap();
    symlink(at("new"), at("open/link")).unwrap();
    place.lead("tree", "old", "open/link");
    place.refuses("tree", "world-writable");
    place.lead("tree", "open/link", "old");
    place.like_git("tree", true);
    fs::create_dir(at("other")).unwrap();
    fs::copy(at("tree/.git"), at("other/.git")).unwrap();
    place.refuses("other", "`.git`");
}

/// Only its history is there, so the last commit is judged. The branch and the target are in it.
#[test]
fn a_repository_without_files_is_judged_by_its_last_commit() {
    let place = place();
    place.git("", &["clone", "-q", "--bare", "repo", "good.git"]);
    place.write("repo", "tests/test_a.py", SKIP);
    place.commit("repo", "skip");
    place.git("", &["clone", "-q", "--bare", "repo", "bad.git"]);
    for (dir, expected) in [("good.git", 0), ("bad.git", 1)] {
        let (code, said) = place.check(dir, &["--ci", "--target", "main"]);
        assert_eq!((code, said.contains("goodfence-test-skip-added tests/test_a.py")), (expected, expected == 1), "{dir}: {said}");
    }
}

#[test]
fn a_submodule_is_a_checkout_like_any_other() {
    let place = place();
    place.start("lib");
    place.git("lib", &["switch", "-q", "main"]);
    place.git("repo", &["submodule", "--quiet", "add", "../lib", "old/lib"]);
    place.git("repo", &["-C", "old/lib", "switch", "-qc", "topic"]);
    place.commit("repo", "add a submodule");
    place.passes("repo");
    place.passes("repo/old/lib");
    place.finds_a_skip("repo/old/lib");
    // The folder in `.git/modules` keeps the first name.
    place.git("repo", &["mv", "old/lib", "lib"]);
    place.commit("repo", "move the submodule");
    assert_eq!(place.git("repo", &["status", "--short"]), "");
    place.passes("repo");
    place.finds_a_skip("repo");
    place.passes("repo/lib");
    place.finds_a_skip("repo/lib");
}

/// Writes a file that is ignored if, and only if, the settings under test count.
fn unseen(place: &Place) -> (i32, String) {
    place.write("repo", "tests/test_new.py", SKIP);
    let status = place.git("repo", &["status", "--short", "-uall"]);
    let (code, text) = place.check("repo", &[]);
    assert_eq!(code == 0, status.is_empty(), "Git: {status:?}, {code} {text}");
    (code, text)
}

#[test]
fn conditional_includes_count_when_git_counts_them() {
    let place = place();
    let home = place.root.join("home");
    fs::write(home.join("ignore"), "test_new.py\n").unwrap();
    fs::write(home.join("extra"), "[core]\nexcludesFile = ~/ignore\n").unwrap();
    fs::write(home.join("name"), "[user]\nname = somebody\n").unwrap();
    let with = |condition: &str, file: &str| {
        fs::write(home.join(".gitconfig"), format!("[includeIf \"{condition}\"]\npath = ~/{file}\n")).unwrap();
    };
    let repo = place.root.join("repo");
    for (condition, holds) in [
        (format!("gitdir:{}/", text(&repo)), true),
        ("gitdir:repo/".into(), true),
        ("gitdir:REPO/".into(), false),
        ("gitdir/i:REPO/".into(), true),
        ("gitdir:/work/".into(), false),
        ("onbranch:topic".into(), true),
        ("onbranch:main".into(), false),
    ] {
        with(&condition, "extra");
        assert_eq!(unseen(&place).0, i32::from(!holds), "{condition}");
    }
    // Nobody but Git can judge this one. It matters only if it changes a setting that decides what is checked.
    place.git("repo", &["remote", "add", "origin", "https://example.invalid/x"]);
    fs::remove_file(repo.join("tests/test_new.py")).unwrap();
    with("hasconfig:remote.*.url:https://example.invalid/**", "name");
    let said = place.passes("repo");
    assert!(said.contains("skipped a Git include with the condition `hasconfig:"), "{said}");
    with("hasconfig:remote.*.url:https://example.invalid/**", "extra");
    let (code, said) = place.check("repo", &[]);
    assert!(code == 2 && said.contains("cannot judge the condition") && said.contains("core.excludesfile"), "{code} {said}");
}

#[test]
fn settings_from_the_environment_count_most() {
    let mut place = place();
    let ignore = place.root.join("home/ignore");
    fs::write(&ignore, "test_new.py\n").unwrap();
    assert_eq!(unseen(&place).0, 1);
    let set = |rows: &[(&str, &str)]| rows.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect::<Vec<_>>();
    place.env = set(&[("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", "core.excludesFile"), ("GIT_CONFIG_VALUE_0", text(&ignore))]);
    assert_eq!(unseen(&place).0, 0);
    place.env = set(&[("GIT_CONFIG_PARAMETERS", &format!("'core.excludesfile'='{}'", text(&ignore)))]);
    // `git` itself adds `-c` to this variable, as it does for a hook.
    assert_eq!(unseen(&place).0, 0);
    fs::remove_file(place.root.join("repo/tests/test_new.py")).unwrap();

    // The repository says that nothing is converted, the command says otherwise.
    place.env.clear();
    place.write("repo", "tests/test_old.py", SKIP);
    place.commit("repo", "an old skip");
    place.git("repo", &["branch", "-f", "main"]);
    place.git("repo", &["config", "core.autocrlf", "false"]);
    place.turn_line_ends();
    assert_eq!(place.check("repo", &[]).0, 1);
    place.env = set(&[("GIT_CONFIG_PARAMETERS", "'core.autocrlf'='true'")]);
    assert_eq!(place.git("repo", &["diff", "--name-only", "tests"]), "");
    place.passes("repo");
}

#[test]
fn attributes_of_the_user_count_least() {
    let mut place = place();
    place.write("repo", "tests/test_old.py", SKIP);
    place.commit("repo", "an old skip");
    place.git("repo", &["branch", "-f", "main"]);
    place.turn_line_ends();
    assert_eq!(place.check("repo", &[]).0, 1);
    for (file, setting) in [("home/.config/git/attributes", None), ("home/mine", Some("[core]\nattributesFile = ~/mine\n"))] {
        place.write("", file, "*.py text\n");
        fs::write(place.root.join("home/.gitconfig"), setting.unwrap_or_default()).unwrap();
        assert_eq!(place.git("repo", &["diff", "--name-only", "tests"]), "");
        place.passes("repo");
        // The repository has the last word.
        place.write("repo", ".git/info/attributes", "*.py -text\n");
        assert_eq!(place.git("repo", &["diff", "--name-only", "tests"]), "tests/test_old.py");
        assert_eq!(place.check("repo", &[]).0, 1);
        fs::remove_file(place.root.join("repo/.git/info/attributes")).unwrap();
        fs::remove_file(place.root.join(file)).unwrap();
    }
    place.env.clear();
}

#[test]
fn a_section_with_a_name_is_another_section() {
    let place = place();
    place.write("repo", ".gitignore", "TESTS/\n");
    place.commit("repo", "ignore");
    // On macOS and Windows, `init` turns this on.
    place.git("repo", &["config", "core.ignorecase", "false"]);
    let config = place.root.join("repo/.git/config");
    let plain = fs::read_to_string(&config).unwrap();
    assert_eq!(unseen(&place).0, 1);
    fs::write(&config, plain.clone() + "[core \"x\"]\n\tignorecase = true\n[include \"x\"]\n\tpath = nothing\n").unwrap();
    assert_eq!(unseen(&place).0, 1);
    // `-uall` lists no ignored file in either case, so only this program could tell the two apart.
    fs::write(&config, plain + "[core]\n\tignorecase = true\n").unwrap();
    assert_eq!(unseen(&place).0, 0);
}

#[test]
fn only_the_mark_of_utf8_is_skipped_in_an_ignore_file() {
    let place = place();
    for (mark, code) in [(&b"\xef\xbb\xbf"[..], 0), (b"\xff\xfe", 1), (b"\xfe\xff", 1), (b"", 0)] {
        fs::write(place.root.join("repo/.gitignore"), [mark, b"tests/test_new.py\n"].concat()).unwrap();
        place.git("repo", &["add", ".gitignore"]);
        place.git("repo", &["commit", "-qm", "ignore", "--allow-empty"]);
        assert_eq!(unseen(&place).0, code, "{mark:x?}");
    }
}

#[test]
fn a_branch_can_look_like_a_short_id() {
    let place = place();
    let id = |spec: &str| place.git("repo", &["rev-parse", spec]);
    let (blob, start) = (id("HEAD:tests/test_a.py")[..4].to_owned(), id("HEAD")[..7].to_owned());
    place.git("repo", &["branch", &blob]);
    let (code, said) = place.check("repo", &["--target", &blob]);
    assert_eq!(code, 0, "{said}");
    // This name means one commit as a branch and another one as an ID.
    place.write("repo", "readme", "more\n");
    place.commit("repo", "more");
    place.git("repo", &["branch", &start]);
    assert_eq!(place.check("repo", &["--target", &start]).0, 2);
}

/// `origin/main` and `topic` have moved apart since `start`. Pre-push needs a remote-tracking branch as its target.
fn apart(start: &[(&str, &str)], target: &[(&str, &str)], topic: &[(&str, &str)]) -> Place {
    let place = place();
    place.git("repo", &["remote", "add", "origin", "../none"]);
    let put = |files: &[(&str, &str)], message: &str| {
        for (path, text) in files {
            if text.is_empty() {
                fs::remove_file(place.root.join("repo").join(path)).unwrap();
            } else {
                place.write("repo", path, text);
            }
        }
        place.git("repo", &["add", "-A"]);
        place.git("repo", &["commit", "-qm", message, "--allow-empty"]);
    };
    put(&[(".goodfence/config.toml", &CONFIG.replace("main", "origin/main"))], "target");
    put(start, "start");
    place.git("repo", &["branch", "-f", "main"]);
    put(topic, "topic");
    place.git("repo", &["switch", "-q", "main"]);
    put(target, "target");
    place.git("repo", &["update-ref", "refs/remotes/origin/main", "main"]);
    place.git("repo", &["switch", "-q", "topic"]);
    place
}

impl Place {
    fn pre_push(&self) -> (i32, String) {
        let out = self.command(env!("CARGO_BIN_EXE_goodfence"), "repo", &["hook", "pre-push", "--head"]).output().unwrap();
        (out.status.code().unwrap(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    fn merge_checks(&self) -> [(i32, String); 2] {
        [self.check("repo", &["--ci", "--target", "origin/main"]), self.pre_push()]
    }
}

/// Every file of the repository and of its Git directory, with the time of its last change.
fn state(dir: &Path) -> Vec<(PathBuf, std::time::SystemTime)> {
    let mut rows = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let meta = entry.metadata().unwrap();
        rows.push((entry.path(), meta.modified().unwrap()));
        if meta.is_dir() {
            rows.extend(state(&entry.path()));
        }
    }
    rows.sort();
    rows
}

fn numbered(name: &str) -> String {
    (0..30).map(|i| format!("{name}_{i} = {i}\n")).collect()
}

#[test]
fn pre_push_and_ci_judge_the_merge_that_git_makes() {
    // The target renames a file with an edit and imports it. The topic lets the old name import back.
    let old = numbered("old");
    let place = apart(
        &[("pkg/__init__.py", "#\n"), ("pkg/old.py", &old), ("pkg/other.py", &numbered("other"))],
        &[
            ("pkg/old.py", ""),
            ("pkg/new.py", &old.replace("old_29 = 29", "old_29 = 30")),
            ("pkg/other.py", &("from pkg import new\n".to_owned() + &numbered("other"))),
        ],
        &[("pkg/old.py", &("from pkg import other\n".to_owned() + &old))],
    );
    let tree = place.git("repo", &["merge-tree", "--write-tree", "origin/main", "topic"]);
    assert!(place.git("repo", &["show", &format!("{tree}:pkg/new.py")]).starts_with("from pkg import other"));
    let before = state(&place.root.join("repo"));
    let push = place.pre_push();
    let changed: Vec<_> = state(&place.root.join("repo")).into_iter().filter(|row| !before.contains(row)).collect();
    assert!(changed.is_empty(), "pre-push changed the repository: {changed:?}");
    let ci = place.check("repo", &["--ci", "--target", "origin/main"]);
    assert!(ci.0 == 1 && ci.1.contains("goodfence-cycle-new"), "{ci:?}");
    assert!(push.0 == 1 && push.1.contains("goodfence-cycle-new"), "{push:?}");
}

#[test]
fn attributes_of_this_clone_hide_no_conflict() {
    let place = apart(&[("notes.md", "a\nb\nc\n")], &[("notes.md", "a\nmain\nc\n")], &[("notes.md", "a\ntopic\nc\n")]);
    let ci = |place: &Place| place.merge_checks()[0].clone();
    assert!(ci(&place).0 == 2 && ci(&place).1.contains("prospective merge conflict at notes.md"), "{:?}", ci(&place));
    place.write("repo", ".git/info/attributes", "notes.md merge=union\n");
    let [ci, push] = place.merge_checks();
    assert!(ci.0 == 2 && ci.1.contains("only a `merge` attribute hides"), "{ci:?}");
    // Pre-push checks the topic's own version of a conflicting file, whatever the attributes say.
    assert!(push.0 == 0 && push.1.contains("conflicts with target"), "{push:?}");
}

#[test]
fn merge_settings_of_this_clone_do_not_decide() {
    let old = numbered("old");
    let place = apart(
        &[("a.py", &old)],
        &[("a.py", ""), ("c.py", &old)],
        &[("a.py", &("y = 1\n".to_owned() + &old))],
    );
    let plain = place.merge_checks();
    assert!(plain.iter().all(|c| c.0 == 0), "{plain:?}");
    for (key, value) in [("merge.renames", "false"), ("merge.renameLimit", "0"), ("diff.renames", "false"), ("merge.conflictStyle", "zdiff3")] {
        place.git("repo", &["config", key, value]);
        assert_eq!(place.merge_checks(), plain, "{key}");
    }
}

#[test]
fn several_merge_bases_need_no_dates() {
    let place = apart(
        &[("notes.md", "a\nb\nc\n")],
        &[("tests/test_main.py", SKIP), ("notes.md", "a\nmain\nc\n")],
        &[("tests/test_topic.py", SKIP), ("notes.md", "a\ntopic\nc\n")],
    );
    // Each side merges the other one's commit. All commits have the same date.
    let date = "2026-01-01T00:00:00Z";
    for branch in ["main", "topic"] {
        place.git("repo", &["switch", "-q", branch]);
        place.git("repo", &["branch", "-f", &format!("{branch}-1")]);
    }
    let merge = |branch: &str, other: &str, notes: &str| {
        place.git("repo", &["switch", "-q", branch]);
        let out = place.command("git", "repo", &["-c", "user.name=t", "-c", "user.email=t@example.invalid", "merge", "-q", "--no-commit", other]).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        place.write("repo", "notes.md", notes);
        place.git("repo", &["add", "-A"]);
        let commit = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "merge"];
        let out = place.command("git", "repo", &commit).env("GIT_COMMITTER_DATE", date).env("GIT_AUTHOR_DATE", date).output().unwrap();
        assert!(out.status.success());
    };
    merge("main", "topic-1", "a\nmain\ntopic\nc\n");
    merge("topic", "main-1", "a\ntopic\nmain\nc\n");
    place.git("repo", &["update-ref", "refs/remotes/origin/main", "main"]);
    assert_eq!(place.git("repo", &["merge-base", "--all", "topic", "origin/main"]).lines().count(), 2);
    // Both skips are common history.
    place.passes("repo");
    place.finds_a_skip("repo");
}

/// Both sides added the same file differently, and each kept its own version when it merged the other side.
#[test]
fn a_version_from_one_of_several_merge_bases_is_not_new() {
    const FILE: &str = "tests/test_n.py";
    let versions = [("main", TEST), ("topic", SKIP)];
    let place = apart(&[], &[(FILE, TEST)], &[(FILE, SKIP)]);
    for (branch, _) in versions {
        place.git("repo", &["branch", &format!("{branch}-1"), branch]);
    }
    for ((branch, version), other) in versions.into_iter().zip(["topic-1", "main-1"]) {
        place.git("repo", &["switch", "-q", branch]);
        let who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
        let merge = [&who[..], &["merge", "-q", "--no-commit", other]].concat();
        assert_eq!(place.command("git", "repo", &merge).output().unwrap().status.code(), Some(1));
        place.write("repo", FILE, version);
        place.commit("repo", "merge");
    }
    place.git("repo", &["update-ref", "refs/remotes/origin/main", "main"]);
    assert_eq!(place.git("repo", &["merge-base", "--all", "topic", "origin/main"]).lines().count(), 2);
    place.passes("repo");
    place.finds_a_skip("repo");
}

/// The live check, with uncommitted work or not, and then the same after a merge of the target.
fn before_and_after_the_merge(place: &Place) -> [(i32, String); 2] {
    let live = place.check("repo", &[]);
    [live, place.check("repo", &["--ci", "--target", "origin/main"])]
}

#[test]
fn the_tip_of_the_target_gives_the_rules() {
    const POLICY: &str = ".goodfence/config.toml";
    let config = CONFIG.replace("main", "origin/main");
    let short = config.clone() + "[size]\nwarn_lines = 5\nfail_lines = 10\n";
    let long = numbered("n");
    // New rules, and a new file that breaks them.
    let place = apart(&[], &[(POLICY, &short)], &[("b.py", &long)]);
    let [live, ci] = before_and_after_the_merge(&place);
    assert!(live.0 == 1 && live.1.contains("HARD FAIL goodfence-file-size-limit b.py"), "{live:?}");
    assert!(live.1.contains("the target `origin/main` changed its goodfence policy after your branch began"), "{live:?}");
    assert_eq!(ci.0, 1);
    // The target shortened its old file together with the rules. The branch still has the long one and did not touch it.
    let place = apart(&[("old.py", &long)], &[(POLICY, &short), ("old.py", "x = 1\n")], &[("notes.md", "x\n")]);
    let [live, ci] = before_and_after_the_merge(&place);
    assert!(live.0 == 0 && live.1.contains("WARN goodfence-file-size-warn old.py"), "{live:?}");
    assert_eq!(ci.0, 0, "{ci:?}");
    place.write("repo", "old.py", &(long.clone() + "more = 1\n"));
    assert_eq!(place.check("repo", &[]).0, 1);
    // The branch changes another part of the policy, and that alone.
    let limits = config.clone() + "[size]\nwarn_lines = 5\nfail_lines = 800\n\n\n\n[cycles]\ngate = [\"python\"]\n";
    let (theirs, ours) = (limits.replace("warn_lines = 5", "warn_lines = 4"), limits.replace("[\"python\"]", "[\"python\", \"rust\"]"));
    let place = apart(&[(POLICY, &limits)], &[(POLICY, &theirs)], &[(POLICY, &ours)]);
    let [live, ci] = before_and_after_the_merge(&place);
    assert_eq!((live.0, ci.0), (0, 0), "{live:?} {ci:?}");
    // Both changed the same line: there is no merge.
    let place = apart(&[(POLICY, &limits)], &[(POLICY, &theirs)], &[(POLICY, &limits.replace("= 5", "= 6"))]);
    let [live, ci] = before_and_after_the_merge(&place);
    assert!(live.0 == 2 && live.1.contains("both changed `.goodfence/config.toml`") && ci.0 == 2, "{live:?} {ci:?}");
}

#[test]
fn the_baseline_of_the_target_counts_for_its_own_state_only() {
    const BASE: &str = ".goodfence/baseline.toml";
    let cycle = |a: &str, b: &str| [("pkg/a.py", format!("{a}A = 1\n")), ("pkg/b.py", format!("{b}B = 1\n"))];
    let debt = BASELINE.to_owned() + "[cycles.\"python:pkg\"]\nmodules = 3\nin_cycle = 2\nacyclic = [\"pkg\"]\ncyclic = [\"pkg.a\", \"pkg.b\"]\n";
    let paid = BASELINE.to_owned() + "[cycles.\"python:pkg\"]\nmodules = 3\nin_cycle = 0\nacyclic = [\"pkg\", \"pkg.a\", \"pkg.b\"]\n";
    let old = cycle("from . import b\n", "from . import a\n");
    let new = cycle("", "from . import a\n");
    let place = apart(
        &[("pkg/__init__.py", "#\n"), (old[0].0, &old[0].1), (old[1].0, &old[1].1), (BASE, &debt)],
        &[(new[0].0, &new[0].1), (BASE, &paid)],
        &[("notes.md", "x\n")],
    );
    // The old cycle is still in this branch. The target has solved it, and the merge will.
    let [live, ci] = before_and_after_the_merge(&place);
    assert_eq!((live.0, ci.0), (0, 0), "{live:?} {ci:?}");
    // Another cycle is the work of this branch.
    place.write("repo", "pkg/c.py", "from . import d\n");
    place.write("repo", "pkg/d.py", "from . import c\n");
    let live = place.check("repo", &[]);
    assert!(live.0 == 1 && live.1.contains("goodfence-cycle-new"), "{live:?}");
}

impl Place {
    /// `path` stops the check as long as only this branch has it, and is a visible warning once the target has it too.
    #[track_caller]
    fn names(&self, path: &str, reason: &str) {
        let row = |severity: &str| format!("{severity} goodfence-entry-unreadable {path}:1 ");
        let (code, text) = self.check("repo", &[]);
        let found = text.lines().any(|line| line.starts_with(&row("HARD FAIL")) && line.contains(reason));
        assert!(code == 1 && found, "{code} {text}");
    }

    #[track_caller]
    fn warns(&self, path: &str) {
        let text = self.passes("repo");
        assert!(text.contains(&format!("WARN goodfence-entry-unreadable {path}:1 ")), "{text}");
        self.finds_a_skip("repo");
    }

    fn land(&self) {
        self.git("repo", &["add", "-A"]);
        self.git("repo", &["commit", "-qm", "land", "--allow-empty"]);
        self.git("repo", &["branch", "-f", "main"]);
    }
}

#[test]
fn a_name_that_is_not_utf8_is_named() {
    use std::os::unix::ffi::OsStrExt;
    let place = place();
    let file = place.root.join("repo").join(std::ffi::OsStr::from_bytes(b"caf\xe9.txt"));
    if cfg!(target_os = "macos") {
        // The disk refuses such a name, so it can only come in a commit.
        assert_eq!(fs::write(&file, "x\n").unwrap_err().raw_os_error(), Some(92));
        return;
    }
    fs::write(&file, "x\n").unwrap();
    place.names("caf\\xe9.txt", "not UTF-8");
    place.commit("repo", "add");
    place.names("caf\\xe9.txt", "not UTF-8");
    let ci = |target: &str| place.check("repo", &["--ci", "--target", target]);
    assert!(ci("main").0 == 1 && ci("main").1.contains("goodfence-entry-unreadable"), "{:?}", ci("main"));
    place.land();
    place.warns("caf\\xe9.txt");
    assert!(ci("main").0 == 0 && ci("main").1.contains("WARN goodfence-entry-unreadable"), "{:?}", ci("main"));
    fs::write(&file, "another text\n").unwrap();
    place.names("caf\\xe9.txt", "not UTF-8");
    fs::remove_file(&file).unwrap();
    assert!(!place.passes("repo").contains("unreadable"));
    // Two of them are two findings, each with the address of its own file.
    let other = place.root.join("repo").join(std::ffi::OsStr::from_bytes(b"caf\xe8.txt"));
    let odd = || place.results("goodfence-entry-unreadable").into_iter().map(|(uri, _)| uri).collect::<Vec<_>>();
    for path in [&file, &other] {
        fs::write(path, "x\n").unwrap();
    }
    assert_eq!(odd(), ["caf%E8.txt", "caf%E9.txt"]);
    place.commit("repo", "add both");
    assert_eq!(odd(), ["caf%E8.txt", "caf%E9.txt"]);
    for path in [&file, &other] {
        fs::remove_file(path).unwrap();
    }
    // An ignored one is nobody's concern, and neither is what lies in an odd folder that is ignored.
    place.write("repo", ".gitignore", "*.txt\ntmp*/\n");
    place.land();
    fs::write(&file, "x\n").unwrap();
    fs::create_dir(place.root.join("repo").join(std::ffi::OsStr::from_bytes(b"tmp\xff"))).unwrap();
    assert!(!place.passes("repo").contains("unreadable"));
}

#[test]
fn a_repository_inside_hides_no_files() {
    let place = place();
    place.write("repo", "tests/n/test_n.py", SKIP);
    place.git("repo/tests/n", &["init", "-q"]);
    place.names("tests/n", "a Git repository of its own");
    // As a commit pointer without an entry in `.gitmodules`, it hides them just the same.
    place.commit("repo/tests/n", "inner");
    place.git("repo", &["-c", "advice.addEmbeddedRepo=false", "add", "tests/n"]);
    place.names("tests/n", "no submodule");
    place.git("repo", &["rm", "-qf", "--cached", "tests/n"]);
    place.write("repo", ".git/info/exclude", "/tests/n/\n");
    assert!(!place.passes("repo").contains("unreadable"));
    // Files that Git tracks below such a folder are still checked.
    fs::remove_dir_all(place.root.join("repo/tests/n")).unwrap();
    place.write("repo", ".git/info/exclude", "");
    place.write("repo", "tests/m/test_m.py", TEST);
    place.land();
    place.git("repo/tests/m", &["init", "-q"]);
    place.write("repo", "tests/m/test_m.py", SKIP);
    let (code, text) = place.check("repo", &[]);
    assert!(code == 1 && text.contains("goodfence-test-skip-added tests/m/test_m.py"), "{text}");
    // An empty folder `.git` makes no repository, and another worktree of this one is only mentioned.
    fs::remove_dir_all(place.root.join("repo/tests/m/.git")).unwrap();
    fs::create_dir(place.root.join("repo/tests/m/.git")).unwrap();
    place.write("repo", "tests/m/test_m.py", TEST);
    assert!(!place.passes("repo").contains("unreadable"));
    place.git("repo", &["worktree", "add", "-q", "trees/one", "-b", "one"]);
    place.warns("trees/one");
}

#[test]
fn what_nobody_may_read_is_named() {
    use std::os::unix::fs::PermissionsExt;
    let place = place();
    let mode = |path: &str, mode: u32| {
        fs::set_permissions(place.root.join("repo").join(path), fs::Permissions::from_mode(mode)).unwrap();
    };
    place.write("repo", "a.py", "x = 1\n");
    place.write("repo", "dir/b.py", "x = 1\n");
    mode("a.py", 0o200);
    if fs::read(place.root.join("repo/a.py")).is_ok() {
        return; // The administrator may read everything.
    }
    place.names("a.py", "may not read");
    mode("dir", 0o000);
    place.names("dir", "may not read");
    mode("a.py", 0o644);
    mode("dir", 0o755);
    place.land();
    // An edit could hide behind the rights that were taken away, so the target is no excuse. The rest is still checked.
    mode("a.py", 0o200);
    mode("dir", 0o000);
    place.names("a.py", "may not read");
    place.names("dir", "may not read");
    place.finds_a_skip("repo");
    mode("a.py", 0o600);
    place.write("repo", "a.py", "x = 22\n");
    mode("a.py", 0o200);
    place.names("a.py", "may not read");
    mode("a.py", 0o644);
    mode("dir", 0o755);
}

#[test]
fn a_file_too_large_to_read_is_named() {
    let place = place();
    let sparse = |path: &str| fs::File::create(place.root.join("repo").join(path)).unwrap().set_len((64 << 20) + 1).unwrap();
    // No rule looks into this one, whether it is new, committed or changed.
    sparse("model.bin");
    assert!(!place.passes("repo").contains("unreadable"));
    place.land();
    assert!(!place.passes("repo").contains("unreadable"));
    place.write("repo", "model.bin", "small\n");
    assert!(!place.passes("repo").contains("unreadable"));
    sparse("model.bin");
    sparse("big.py");
    place.names("big.py", "larger than 64 MiB");
    place.land();
    place.warns("big.py");
}

#[test]
fn an_ignore_file_that_is_a_link_gives_no_rules() {
    let place = place();
    place.write("repo", "rules", "test_new.py\n");
    std::os::unix::fs::symlink("rules", place.root.join("repo/.gitignore")).unwrap();
    place.write("repo", "tests/test_new.py", SKIP);
    place.names(".gitignore", "not a regular file");
    let (_, text) = place.check("repo", &[]);
    assert!(text.contains("goodfence-test-skip-added tests/test_new.py"), "{text}");
    place.land();
    place.warns(".gitignore");
}

#[test]
fn a_source_file_taken_out_of_git_is_named() {
    let place = place();
    place.write("repo", "pkg/a.py", "x = 1\n");
    place.write("repo", "always/a.py", "x = 1\n");
    place.write("repo", "notes.txt", "x\n");
    place.write("repo", ".gitignore", "always/\n");
    place.land();
    place.passes("repo");
    place.git("repo", &["rm", "-q", "--cached", "pkg/a.py", "notes.txt"]);
    // Without the ignore line it is an untracked file and is checked like any other.
    assert!(!place.passes("repo").contains("unreadable"));
    place.write("repo", ".gitignore", "always/\npkg/\nnotes.txt\n");
    place.names("pkg/a.py", "taken out of Git");
    let (_, text) = place.check("repo", &[]);
    assert!(!text.contains("notes.txt") && !text.contains("always"), "{text}");
    place.commit("repo", "take out");
    place.names("pkg/a.py", "taken out of Git");
    place.git("repo", &["branch", "-f", "main"]);
    assert!(!place.passes("repo").contains("unreadable"));
}

#[test]
fn changes_in_a_submodule_are_named() {
    let place = place();
    for lib in ["lib", "plain"] {
        place.start(lib);
    }
    place.git("plain", &["rm", "-qr", ".goodfence"]);
    place.git("plain", &["commit", "-qm", "no policy"]);
    place.git("lib", &["submodule", "--quiet", "add", "../plain", "inner"]);
    place.git("lib", &["commit", "-qm", "inner"]);
    place.git("repo", &["submodule", "--quiet", "add", "../lib", "lib"]);
    place.git("repo", &["submodule", "--quiet", "add", "../plain", "plain"]);
    place.git("repo", &["submodule", "--quiet", "update", "--init", "--recursive"]);
    place.land();
    assert!(!place.passes("repo").contains("submodule"));

    place.write("repo", "lib/notes.md", "x\n");
    let text = place.passes("repo");
    assert!(text.contains("WARN goodfence-submodule-dirty lib:1 it has changes"), "{text}");
    // A rule that its own policy can check.
    place.write("repo", "lib/tests/test_a.py", SKIP);
    let (code, text) = place.check("repo", &[]);
    assert!(code == 1 && text.contains("HARD FAIL goodfence-test-skip-added lib/tests/test_a.py:2"), "{text}");
    // Its mark does not depend on a finding in the same file here.
    let inner = || place.results("goodfence-test-skip-added").into_iter().find(|(uri, _)| uri == "lib/tests/test_a.py").unwrap();
    let alone = inner();
    place.write("repo", "tests/test_a.py", SKIP);
    assert_eq!(inner(), alone);
    place.write("repo", "tests/test_a.py", TEST);
    // Committed there, it is the business of that repository.
    place.commit("repo/lib", "work");
    assert!(!place.passes("repo").contains("submodule"));

    for (dir, shown) in [("repo/plain", "plain"), ("repo/lib/inner", "lib/inner")] {
        place.write(dir, "tests/test_a.py", SKIP);
        let text = place.passes("repo");
        assert!(text.contains(&format!("WARN goodfence-submodule-dirty {shown}:1 ")) && text.contains("no goodfence policy"), "{text}");
        place.write(dir, "tests/test_a.py", TEST);
    }
    // A submodule that cannot be read does not stop the work here, but is named.
    fs::write(place.root.join("repo/.git/modules/plain/index"), "garbage").unwrap();
    assert!(place.passes("repo").contains("WARN goodfence-submodule-dirty plain:1 it cannot be checked: cannot read `.git/index`"));
}

/// Git sets the date of a pack to now when it makes a merge that the pack already holds.
#[test]
fn a_merge_that_is_already_packed_is_no_change() {
    let place = apart(&[], &[("b.py", "b = 1\n")], &[("c.py", "c = 1\n")]);
    let tree = place.git("repo", &["merge-tree", "--write-tree", "origin/main", "topic"]);
    let commit = place.git("repo", &["commit-tree", &tree, "-m", "merge"]);
    place.git("repo", &["update-ref", "refs/keep", &commit]);
    place.git("repo", &["repack", "-adq"]);
    for (code, text) in place.merge_checks() {
        assert_eq!(code, 0, "{text}");
    }
    place.write("repo", "tests/test_a.py", SKIP);
    place.commit("repo", "skip");
    for (code, text) in place.merge_checks() {
        assert!(code == 1 && text.contains("goodfence-test-skip-added"), "{code} {text}");
    }
}

#[test]
fn a_partial_clone_says_how_to_complete_it() {
    const HELP: &str = "because this clone is partial: run `git fetch --refetch --no-filter`, or clone without `--filter`";
    let place = apart(
        &[("tests/test_b.py", TEST)],
        &[("tests/test_b.py", "def test_demo():\n    assert 1\n"), ("b.py", "b = 1\n")],
        &[("c.py", "c = 1\n")],
    );
    place.git("repo", &["config", "uploadpack.allowFilter", "true"]);
    place.git("repo", &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    let from = format!("file://{}", text(&place.root.join("repo")));
    for filter in ["blob:none", "tree:0"] {
        for checked_out in ["topic", "main"] {
            let place = Place { root: place.root.join(format!("{}-{checked_out}", &filter[..4])), env: Vec::new() };
            fs::create_dir_all(place.root.join("home")).unwrap();
            let args = ["clone", "-q", "--no-local", "-b", checked_out, "--filter", filter, &from, "repo"];
            place.git(".", &args);
            // Maintenance in the background would only disturb the comparison.
            place.git("repo", &["config", "maintenance.auto", "false"]);
            place.git("repo", &["update-ref", "refs/heads/topic", "origin/topic"]);
            place.git("repo", &["symbolic-ref", "HEAD", "refs/heads/topic"]);
            let all = || {
                let [ci, push] = place.merge_checks();
                [("live", place.check("repo", &[])), ("ci", ci), ("pre-push", push)]
            };
            let before = all();
            let stopped = before.iter().filter(|(_, (code, _))| *code == 2).count();
            assert!(stopped > 0, "{filter} {checked_out}");
            for (name, (code, said)) in before {
                assert!(code != 2 || said.contains(HELP), "{filter} {checked_out} {name}: {said}");
            }
            place.git("repo", &["fetch", "-q", "--refetch", "--no-filter"]);
            place.git("repo", &["reset", "-q"]);
            place.git("repo", &["checkout", "-q", "--", "."]);
            for (name, (code, said)) in all() {
                assert_eq!(code, 0, "{filter} {checked_out} {name}: {said}");
            }
        }
    }
}

/// Its disks find a file by a name in other case, and by a letter with its accent joined or apart. Git then goes on with the
/// name in the index, so an old skip stays old and a new one has the known name.
#[test]
#[cfg(target_os = "macos")]
fn another_form_of_a_name_on_the_disk_is_no_change() {
    let place = place();
    place.write("repo", "tests/test_cafe\u{301}.py", SKIP);
    place.commit("repo", "an old skip");
    place.git("repo", &["branch", "-f", "main"]);
    let named = |name: &str| {
        let (code, text) = place.check("repo", &[]);
        assert!(code == 1 && text.contains(&format!("goodfence-test-skip-added {name}:")), "{code} {text}");
    };
    place.passes("repo");
    place.write("repo", "tests/test_cafe\u{301}.py", &format!("{SKIP}\n\ndef test_more():\n    assert len('a') == 1\n"));
    place.passes("repo");
    place.write("repo", "tests/test_cafe\u{301}.py", &format!("{SKIP}\n{SKIP}").replace("demo", "other"));
    named("tests/test_caf\u{e9}.py");
    place.git("repo", &["checkout", "-q", "."]);

    let rename = |from: &str, to: &str| fs::rename(place.root.join("repo").join(from), place.root.join("repo").join(to)).unwrap();
    rename("tests", "Tests");
    rename("Tests/test_a.py", "Tests/TEST_A.py");
    assert_eq!(place.git("repo", &["status", "--short"]), "");
    place.passes("repo");
    place.write("repo", "Tests/TEST_A.py", SKIP);
    named("tests/test_a.py");
}
