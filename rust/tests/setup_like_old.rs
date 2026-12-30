#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! `goodfence init` sets up every project that the version before it could set up, and still refuses the hostile ones.

#[path = "support/repo.rs"]
mod support;

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::{
    fs,
    path::{Path, PathBuf},
};
use support::{BASELINE, CONFIG, Repo, text};

/// Windows wants to know whether the link leads to a folder.
#[cfg(windows)]
fn symlink(target: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
    use std::os::windows::fs::{symlink_dir, symlink_file};
    if link.as_ref().parent().unwrap().join(&target).is_dir() { symlink_dir(target, link) } else { symlink_file(target, link) }
}

#[cfg(unix)]
fn rights(path: &Path, mode: u32) {
    fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
}

/// The folder of the user hands its rights down, and nobody else may write there.
#[cfg(windows)]
fn rights(_: &Path, _: u32) {}

/// The target of a link from the repository to its neighbour. With a full path, a link is refused on Windows.
fn leading_out(outside: &Path) -> PathBuf {
    if cfg!(windows) { Path::new("..").join(outside.file_name().unwrap()) } else { outside.into() }
}

fn init(repo: &Repo, code: i32) -> String {
    let out = repo.goodfence(&["init"]);
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "{shown}");
    shown
}

fn project() -> Repo {
    let repo = Repo::new();
    repo.git(&["config", "core.symlinks", "true"]);
    repo.write("a.py", "import os\n");
    repo.write("sub/b.py", "import sys\n");
    repo
}

#[test]
fn a_committed_link_to_a_folder_or_written_oddly_is_set_up() {
    let repo = project();
    for (link, target) in [("e", "sub"), ("lib", "sub/"), ("here", "."), ("up", ".."), ("twice", "sub//b.py"), ("back", "sub/../a.py")] {
        symlink(target, repo.root.join(link)).unwrap();
    }
    repo.publish("links");
    init(&repo, 0);
}

#[test]
fn a_link_that_a_change_adds_is_still_judged() {
    let repo = project();
    symlink("sub", repo.root.join("e")).unwrap();
    repo.publish("links");
    assert!(repo.goodfence(&["init", "--apply"]).status.success());
    repo.publish("the policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    let outside = repo.root.parent().unwrap().join("outside.py");
    fs::write(&outside, "import os\n").unwrap();
    fs::remove_file(repo.root.join("a.py")).unwrap();
    symlink(leading_out(&outside), repo.root.join("a.py")).unwrap();
    let out = repo.goodfence(&["check"]);
    let shown = text(&out.stdout) + &text(&out.stderr);
    assert!(!out.status.success() && shown.contains("a.py") && shown.contains("is a link"), "{shown}");
}

#[test]
fn a_link_out_of_the_repository_is_not_read() {
    let repo = project();
    let outside = repo.root.parent().unwrap().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("c.py"), "import re  # noqa\n").unwrap();
    symlink(leading_out(&outside), repo.root.join("e")).unwrap();
    repo.publish("a link out");
    let out = init(&repo, 0);
    assert!(out.contains("2 source files (Python 2)") && out.contains("muted lint warnings       0"), "{out}");
}

#[cfg(windows)]
#[test]
fn a_change_that_another_program_keeps_stops_setup() {
    use std::os::windows::fs::OpenOptionsExt;
    let repo = project();
    repo.publish("code");
    repo.write("a.py", "import re  # noqa\n");
    let kept = fs::File::options().read(true).share_mode(0).open(repo.root.join("a.py")).unwrap();
    let out = init(&repo, 2);
    assert!(out.contains("`a.py` cannot be compared"), "{out}");
    drop(kept);
    repo.commit("the change");
    init(&repo, 0);
}

#[cfg(unix)]
#[test]
fn a_change_that_nobody_may_read_stops_setup() {
    for (closed, open) in [("a.py", 0o644), ("sub", 0o755)] {
        let repo = project();
        repo.publish("code");
        repo.write("a.py", "import re  # noqa\n");
        repo.write("sub/b.py", "import re  # noqa\n");
        let mode = |mode| fs::set_permissions(repo.root.join(closed), PermissionsExt::from_mode(mode)).unwrap();
        mode(0o000);
        let readable = fs::read(repo.root.join("a.py")).is_ok() && fs::read(repo.root.join("sub/b.py")).is_ok();
        let out = repo.goodfence(&["init"]);
        mode(open);
        if readable {
            return; // The administrator may read everything.
        }
        let shown = text(&out.stderr);
        assert!(out.status.code() == Some(2) && shown.contains(&format!("`{closed}` cannot be compared")), "{shown}");
    }
}

#[test]
fn a_filter_on_a_file_that_a_rule_reads_is_refused() {
    let repo = project();
    repo.write(".gitattributes", "*.py filter=other\n");
    repo.publish("attributes");
    let out = init(&repo, 2);
    assert!(out.contains("unsupported filter attribute for `a.py`"), "{out}");
}

#[test]
fn a_merge_attribute_without_a_program_is_set_up() {
    let repo = project();
    repo.write(".gitattributes", "*.lock.yml merge=ours\n");
    repo.write(".github/workflows/a.lock.yml", "on: push\n");
    repo.write("a.lock.yml", "k: 1\n");
    repo.publish("attributes");
    init(&repo, 0);
}

#[test]
fn a_merge_driver_that_runs_a_program_is_refused() {
    for (key, value, named) in [("merge.ours.driver", "touch ran", "merge.driver"), ("merge.default", "ours", "merge.default")] {
        let repo = project();
        repo.write(".gitattributes", "*.lock.yml merge=ours\n");
        repo.write("a.lock.yml", "k: 1\n");
        repo.publish("attributes");
        repo.git(&["config", key, value]);
        let out = init(&repo, 2);
        assert!(out.contains(named), "{out}");
    }
}

#[test]
fn a_lease_names_the_link_that_it_cannot_follow() {
    for target in ["sub/", ".", "..", "sub//b.py", "../../a.py"] {
        let repo = project();
        repo.write(".goodfence/config.toml", CONFIG);
        repo.write(".goodfence/baseline.toml", BASELINE);
        symlink(target, repo.root.join("odd")).unwrap();
        repo.publish("a policy");
        let outside = repo.root.parent().unwrap().join("task");
        fs::create_dir(&outside).unwrap();
        rights(&outside, 0o755);
        let lease = outside.join("lease.toml");
        fs::write(&lease, format!("schema = 1\nbase = \"{}\"\nallow_globs = [\"sub/**\"]\n", repo.head())).unwrap();
        rights(&lease, 0o644);
        let out = repo.goodfence(&["lease-check", "--lease", lease.to_str().unwrap()]);
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.code() == Some(1) && shown.contains("the link `odd` points to"), "{target}: {shown}");
    }
}

const OVER: usize = (64 << 20) + 1;

#[test]
fn a_large_file_that_no_rule_reads_does_not_stop_setup() {
    let repo = project();
    fs::write(repo.root.join("data.bin"), vec![b'x'; OVER]).unwrap();
    repo.publish("data");
    init(&repo, 0);
}

#[test]
fn a_large_file_that_must_be_read_is_named() {
    let repo = project();
    let mut code = b"import os\n".repeat(OVER / 10 + 1);
    code.truncate(OVER);
    fs::write(repo.root.join("huge.py"), code).unwrap();
    repo.publish("huge");
    let out = init(&repo, 2);
    assert!(out.contains("`huge.py` is larger than 64 MiB") && out.contains("remove it from Git"), "{out}");
}

#[test]
fn a_large_lockfile_does_not_stop_setup_before_a_policy_asks_for_it() {
    let repo = project();
    fs::write(repo.root.join("Cargo.lock"), vec![b'#'; OVER]).unwrap();
    repo.publish("lock");
    init(&repo, 0);
}

/// Runs what init prints for a large file, word by word, as a person does in this shell of Windows.
fn follow(repo: &Repo, shown: &str, shell: &str) {
    let git = "git add --renormalize <file>";
    let commands: Vec<&str> = if cfg!(windows) {
        shown.lines().filter(|line| line.starts_with("powershell ") || *line == git).collect()
    } else {
        shown.contains(&format!("`{git}`")).then_some(git).into_iter().collect()
    };
    assert_eq!(commands.len(), if cfg!(windows) { 2 } else { 1 }, "{shown}");
    for command in commands {
        run(repo, shell, &command.replace("<file>", "data.bin"));
    }
}

#[cfg(unix)]
fn run(repo: &Repo, _: &str, command: &str) {
    repo.git(&command.split(' ').skip(1).collect::<Vec<_>>());
}

#[cfg(windows)]
fn run(repo: &Repo, shell: &str, command: &str) {
    use std::os::windows::process::CommandExt;
    let mut start = std::process::Command::new(shell);
    match shell {
        "cmd" => start.args(["/d", "/s", "/c"]).raw_arg(format!("\"{command}\"")),
        _ => start.args(["-NoProfile", "-NonInteractive", "-Command", command]),
    };
    let out = start.current_dir(&repo.root).output().unwrap();
    assert!(out.status.success() && out.stderr.is_empty(), "{command}: {out:?}");
}

#[test]
fn a_changed_large_file_is_seen_when_its_time_is_put_back() {
    let repo = project();
    let path = repo.root.join("data.bin");
    let copy = |time| {
        fs::write(&path, vec![b'x'; OVER]).unwrap();
        fs::OpenOptions::new().write(true).open(&path).unwrap().set_modified(time).unwrap();
    };
    let (second, part) = (std::time::Duration::from_secs(1), std::time::Duration::from_millis(100));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let noted = std::time::UNIX_EPOCH + second * (now - 10) as u32;
    copy(noted);
    repo.publish("data");
    // Windows notes that the date was put back, also before the commit.
    if cfg!(windows) {
        follow(&repo, &init(&repo, 2), "cmd");
    }
    init(&repo, 0);
    let settled = path.metadata().unwrap().modified().unwrap();
    let edit = |byte: &[u8]| {
        let mut file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        std::io::Write::write_all(&mut file, byte).unwrap();
        file.set_modified(settled).unwrap();
    };
    edit(b"y");
    let out = init(&repo, 2);
    assert!(out.contains("not committed") && out.contains("data.bin"), "{out}");
    // Whoever follows the advice sees the edit in Git, and init goes on to refuse it.
    follow(&repo, &out, "cmd");
    assert_eq!(repo.git(&["status", "--porcelain"]), "M  data.bin\n");
    init(&repo, 2);
    // An honest copy has other times too. Git, which mostly knows whole seconds only, does not see one from the noted
    // second, so `git status` and a plain `git add` leave its note as it is.
    repo.git(&["config", "core.trustctime", "false"]);
    for (later, shell) in [(part, "cmd"), (second * 2, "powershell")] {
        copy(noted + later);
        follow(&repo, &init(&repo, 2), shell);
        assert_eq!(repo.git(&["status", "--porcelain"]), "");
        init(&repo, 0);
    }
}

fn large_code(repo: &Repo, path: &str) {
    repo.write(path, &"# large\n".repeat(OVER / 8 + 1));
    repo.publish("large");
}

#[test]
fn a_large_file_in_a_folder_that_is_left_out_does_not_stop_setup() {
    let repo = project();
    large_code(&repo, "node_modules/huge.py");
    init(&repo, 0);
    assert!(repo.goodfence(&["init", "--apply"]).status.success());
    repo.commit("the policy");
    assert_eq!(repo.goodfence(&["check", "--ci", "--target", "origin/main"]).status.code(), Some(0));
}

#[test]
fn a_large_file_of_somebody_else_can_be_left_out_by_hand() {
    let repo = project();
    large_code(&repo, "vendor/huge.py");
    let out = init(&repo, 2);
    assert!(out.contains("`vendor/huge.py` is larger than 64 MiB") && out.contains("its folder in `exclude_dirs`"), "{out}");
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"origin/main\"\nexclude_dirs = [\"vendor\"]\n");
    repo.commit("a policy by hand");
    let out = repo.goodfence(&["check", "--ci", "--target", "origin/main"]);
    assert_eq!(out.status.code(), Some(0), "{}{}", text(&out.stdout), text(&out.stderr));
}

#[test]
fn a_large_attributes_file_is_named() {
    let repo = project();
    large_code(&repo, "sub/.gitattributes");
    let out = init(&repo, 2);
    assert!(out.contains("cannot read `sub/.gitattributes`: make the file smaller than 1 MiB"), "{out}");
}

/// What setup says would block, and how the check in CI then ends.
fn promise_and_check(repo: &Repo) -> (String, Option<i32>) {
    let said = init(repo, 0);
    assert!(repo.goodfence(&["init", "--apply"]).status.success());
    repo.commit("the policy");
    (said, repo.goodfence(&["check", "--ci", "--target", "origin/main"]).status.code())
}

#[test]
fn setup_names_a_new_link_in_place_of_a_file_as_the_check_in_ci_does() {
    let repo = project();
    repo.publish("code");
    repo.git(&["switch", "-q", "-c", "work"]);
    fs::remove_file(repo.root.join("a.py")).unwrap();
    symlink("sub/b.py", repo.root.join("a.py")).unwrap();
    repo.commit("a link");
    let (said, code) = promise_and_check(&repo);
    assert!(said.contains("1 thing(s) would block") && said.contains("a.py:1 goodfence-entry-unreadable") && code == Some(1), "{said}");

    let repo = project();
    symlink("sub/b.py", repo.root.join("c.py")).unwrap();
    repo.publish("an old link");
    repo.git(&["switch", "-q", "-c", "work"]);
    let (said, code) = promise_and_check(&repo);
    assert!(said.contains("What would block today: nothing") && code == Some(0), "{said}");
}

#[test]
fn whoever_ignores_the_policy_learns_two_lines_that_help() {
    for rule in ["config.toml", "*.toml", ".*", ".good*/"] {
        let repo = project();
        repo.write(".gitignore", &format!("{rule}\n"));
        repo.git(&["add", "-f", ".gitignore"]);
        repo.publish("rules");
        let out = init(&repo, 2);
        let lines = ["!/.goodfence/", "!/.goodfence/*"];
        assert!(lines.iter().all(|line| out.contains(&format!("`{line}`"))) && out.contains("end of .gitignore"), "{rule}: {out}");
        repo.write(".gitignore", &format!("{rule}\n{}\n{}\n", lines[0], lines[1]));
        repo.git(&["add", "-f", ".gitignore"]);
        repo.publish("the advice");
        init(&repo, 0);
        assert!(repo.goodfence(&["init", "--apply"]).status.success());
        repo.git(&["add", ".goodfence"]);
        assert!(repo.git(&["ls-files", ".goodfence"]).contains(".goodfence/config.toml"), "{rule}");
    }
}
