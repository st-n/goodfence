#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! What a task lease and a changed lockfile look like in every format, and where the report of a leased task may lie.

#[path = "support/repo.rs"]
mod support;

use serde_json::Value;
use std::{collections::BTreeSet, fs, path::{Path, PathBuf}, process::Output};
use support::{BASELINE, CONFIG, Repo, text};

const LOCK: &str = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n";

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| panic!("{e}: {}", text(bytes)))
}

/// A project with a watched lockfile, on a branch of its own, and a folder outside it.
struct Task {
    repo: Repo,
    outside: PathBuf,
    base: String,
}

fn task() -> Task {
    let repo = Repo::new();
    repo.write("app/a.py", "x = 1\n");
    repo.write("Cargo.lock", LOCK);
    repo.write(".goodfence/config.toml", &format!("{CONFIG}\n[lockfiles.cargo]\nenabled = true\n"));
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("a policy");
    repo.git(&["switch", "-q", "-c", "work"]);
    let outside = repo.root.parent().unwrap().join("task");
    fs::create_dir(&outside).unwrap();
    only_mine(&outside, 0o755);
    let base = repo.head();
    Task { repo, outside, base }
}

/// A lease that others can write is refused, and the umask of whoever runs the tests may allow that.
fn only_mine(path: &Path, mode: u32) {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    #[cfg(windows)]
    let _ = (path, mode);
}

impl Task {
    /// A lease for `app/`, with more lines behind it.
    fn lease(&self, name: &str, more: &str) -> String {
        self.write(name, &format!("schema = 1\nbase = \"{}\"\nallow_globs = [\"app/**\"]\n{more}", self.base))
    }

    /// Writes a file outside the project and gives its path.
    fn write(&self, name: &str, body: &str) -> String {
        let path = self.outside.join(name);
        fs::write(&path, body).unwrap();
        only_mine(&path, 0o644);
        self.at(name)
    }

    fn at(&self, name: &str) -> String {
        self.outside.join(name).to_str().unwrap().into()
    }

    fn lease_check(&self, lease: &str, more: &[&str]) -> Output {
        self.repo.goodfence(&[&["lease-check", "--lease", lease], more].concat())
    }
}

/// Rule and file of every finding, twice the same one too.
fn found(answer: &Value) -> Vec<(String, String)> {
    let of = |row: &Value, key: &str| row[key].as_str().unwrap().to_owned();
    answer["findings"].as_array().unwrap().iter().map(|row| (of(row, "rule"), of(row, "file"))).collect()
}

fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter().map(|(rule, file)| (format!("goodfence-{rule}"), (*file).to_owned())).collect()
}

#[test]
fn a_lockfile_that_is_too_large_is_named_only_where_the_policy_watches_it() {
    let task = task();
    let sparse = |path: &str| {
        fs::create_dir_all(task.repo.root.join(path).parent().unwrap()).unwrap();
        fs::File::create(task.repo.root.join(path)).unwrap().set_len((64 << 20) + 1).unwrap();
    };
    let live = || json(&task.repo.goodfence(&["check", "--json"]).stdout);
    let ci = || json(&task.repo.goodfence(&["check", "--ci", "--target", "origin/main", "--json"]).stdout);
    let push = |code| task.repo.pre_push(&format!("refs/heads/work {} refs/heads/work {}\n", task.repo.head(), "0".repeat(40)), code);
    sparse("vendor/Cargo.lock");
    assert_eq!(live()["ok"], true, "{}", live());
    task.repo.commit("a large lockfile that nobody watches");
    for answer in [live(), ci()] {
        assert!(answer["ok"] == true && !answer.to_string().contains("64 MiB"), "{answer}");
    }
    push(0);

    sparse("Cargo.lock");
    let expected = pairs(&[("lockfile-limit", "Cargo.lock")]);
    assert_eq!(found(&live()), expected, "{}", live());
    task.repo.commit("a large lockfile that the policy watches");
    for answer in [live(), ci()] {
        assert_eq!(found(&answer), expected, "{answer}");
    }
    let shown = push(1);
    assert!(shown.contains("goodfence-lockfile-limit") && !shown.contains("missing"), "{shown}");
}

#[test]
fn a_changed_lockfile_is_the_same_finding_in_every_format() {
    let task = task();
    for (lock, rules) in [
        (LOCK.to_owned() + "\n[[package]]\nname = \"new\"\nversion = \"1.0.0\"\n", &["goodfence-lockfile-package-added"][..]),
        (LOCK.replace("0.1.0", "0.2.0"), &["goodfence-lockfile-version-changed"]),
        (LOCK.replace("version = 4", "version = 5"), &["goodfence-lockfile-unsupported-version"]),
        (LOCK.replace("name", "nome"), &["goodfence-lockfile-malformed"]),
    ] {
        task.repo.write("Cargo.lock", &lock);
        let run = |args: &[&str]| {
            let out = task.repo.goodfence(&[&["check"], args].concat());
            assert_eq!(out.status.code(), Some(1), "{args:?} {rules:?}: {}{}", text(&out.stdout), text(&out.stderr));
            out.stdout
        };
        let answer = json(&run(&["--json"]));
        assert_eq!(found(&answer).iter().map(|(rule, _)| rule.as_str()).collect::<Vec<_>>(), rules);
        let log = json(&run(&["--format", "sarif"]));
        let results = log["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.iter().map(|row| row["ruleId"].as_str().unwrap()).collect::<Vec<_>>(), rules);
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "Cargo.lock");
        assert!(text(&run(&[])).contains(&format!("HARD FAIL {} Cargo.lock:1 ", rules[0])));
        assert!(run(&["--json", "--output", "../report"]).is_empty());
        assert_eq!(json(&fs::read(task.repo.root.join("../report")).unwrap()), answer);
    }
}

#[test]
fn lease_check_names_every_rule_that_a_change_breaks() {
    let task = task();
    let lease = task.lease("lease.toml", "deny_globs = [\"app/secret.py\"]\nforbid_new_files = true\nmax_touched_files = 1\n");
    let clean = task.lease_check(&lease, &["--json"]);
    let answer = json(&clean.stdout);
    assert_eq!(clean.status.code(), Some(0), "{answer}");
    assert_eq!(answer, serde_json::json!({
        "ok": true, "mode": "lease", "base": task.base, "touched_files": 0, "hard_fail": 0, "warn": 0, "findings": []
    }));

    task.repo.write("app/secret.py", "x = 1\n");
    task.repo.write("Cargo.lock", "");
    let out = task.lease_check(&lease, &["--json"]);
    let answer = json(&out.stdout);
    assert_eq!(out.status.code(), Some(1));
    // A file that is new and outside is two findings, because each needs an answer of its own.
    let expected = [("lease-out-of-scope", "Cargo.lock"), ("lease-out-of-scope", "app/secret.py"), ("lease-new-file-forbidden", "app/secret.py"), ("lease-max-files-exceeded", ".")];
    assert_eq!(found(&answer), pairs(&expected));
    assert!(answer["hard_fail"] == 4 && answer["touched_files"] == 2);
    let table = task.lease_check(&lease, &[]);
    assert_eq!(table.status.code(), Some(1));
    assert_eq!(text(&table.stdout).lines().count(), 6, "{}", text(&table.stdout));
    assert!(text(&table.stdout).starts_with(&format!("goodfence lease-check: FAIL (base={}, touched_files=2, hard_fail=4, warn=0)\n", task.base)));
}

#[test]
fn a_lease_that_cannot_be_used_is_a_finding_with_the_reason() {
    let task = task();
    let inside = task.repo.root.join("lease.toml").to_str().unwrap().to_owned();
    fs::copy(task.lease("whole.toml", ""), &inside).unwrap();
    let write = |name: &str, body: &str| task.write(name, body);
    let with = |line: &str| format!("schema = 1\nbase = \"HEAD\"\nallow_globs = [\"app/**\"]\n{line}\n");
    let mut seen = BTreeSet::new();
    for (lease, reason) in [
        (task.at("nowhere.toml"), "missing"),
        (write("a", "schema = "), "invalid-toml"),
        (write("b", "schema = 2\n"), "invalid-schema"),
        (write("c", &with("unknown = true")), "unknown-key"),
        (write("d", &with("max_touched_files = 0")), "invalid-value"),
        (write("e", &with("deny_globs = [\"../x\"]")), "invalid-selector"),
        (write("f", &with("").replace("HEAD", "HEAD~1")), "invalid-base"),
        (write("g", &with("").replace("HEAD", "nothing")), "invalid-base"),
        (write("h", &" ".repeat(70_000)), "oversize"),
        (inside, "in-repository"),
        (task.at("../task/whole.toml"), "unsafe-ancestor"),
    ] {
        let out = task.lease_check(&lease, &["--json"]);
        let answer = json(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "{reason}: {answer}");
        assert_eq!(found(&answer), pairs(&[("lease-invalid", ".")]), "{reason}");
        assert_eq!(answer["findings"][0]["actual"], reason, "{answer}");
        assert!(answer["base"].is_null() && answer["touched_files"].is_null(), "{answer}");
        // Programs that ask with `--format json` can tell a fault from an answer.
        let native = task.lease_check(&lease, &["--format", "json"]);
        assert!(native.status.code() == Some(2) && native.stdout.is_empty(), "{reason}");
        seen.insert(reason);
    }
    assert_eq!(seen.len(), 10);
    let whole = task.at("whole.toml");
    for usage in [&["--json", "--format", "json"][..], &["--jso"], &["--lease", &whole], &["--root", ""]] {
        let out = task.lease_check(&whole, usage);
        assert!(out.status.code() == Some(2) && out.stdout.is_empty(), "{usage:?}");
    }
    // Only a second lease could mean another permission. To ask for the same form twice changes no answer.
    let [once, twice] = [&["--json"][..], &["--json", "--json"]].map(|args| task.lease_check(&whole, args));
    assert!(!once.stdout.is_empty() && (once.status.code(), once.stdout) == (twice.status.code(), twice.stdout));
}

#[test]
fn a_worktree_that_is_registered_and_gone_makes_every_lease_invalid() {
    let task = task();
    let lease = task.lease("lease.toml", "");
    let other = task.at("other");
    task.repo.git(&["worktree", "add", "-q", &other]);
    assert_eq!(task.lease_check(&lease, &["--json"]).status.code(), Some(0));
    fs::rename(&other, task.at("moved")).unwrap();
    let out = task.lease_check(&lease, &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let finding = &json(&out.stdout)["findings"][0];
    assert_eq!(finding["actual"], "unsafe-administration");
    assert!(finding["detail"].as_str().unwrap().contains("git worktree prune"), "{finding}");
    task.repo.git(&["worktree", "prune"]);
    assert_eq!(task.lease_check(&lease, &["--json"]).status.code(), Some(0));
}

#[cfg(target_os = "linux")]
#[test]
fn an_answer_that_cannot_be_printed_is_none() {
    let task = task();
    let lease = task.lease("lease.toml", "");
    for more in [&[][..], &["--json"], &["--format", "json"]] {
        let mut check = std::process::Command::new(env!("CARGO_BIN_EXE_goodfence"));
        check.current_dir(&task.repo.root).args([&["lease-check", "--lease", &lease], more].concat());
        let status = check.stdout(fs::OpenOptions::new().write(true).open("/dev/full").unwrap()).status().unwrap();
        assert_eq!(status.code(), Some(2), "{more:?}");
    }
}

#[test]
fn a_check_with_a_lease_adds_what_lies_outside_it() {
    let task = task();
    let lease = task.lease("lease.toml", "");
    let check = |more: &[&str]| task.repo.goodfence(&[&["check", "--lease", &lease], more].concat());
    let clean = json(&check(&["--json"]).stdout);
    assert!(clean["ok"] == true && clean["lease"] == serde_json::json!({ "base": task.base, "touched_files": 0 }), "{clean}");

    task.repo.write("Cargo.lock", &LOCK.replace("0.1.0", "0.2.0"));
    task.repo.write("other/b.py", "x = 1\n");
    let expected = pairs(&[("lease-out-of-scope", "Cargo.lock"), ("lease-out-of-scope", "other/b.py"), ("lockfile-version-changed", "Cargo.lock")]);
    let live = check(&["--json"]);
    assert_eq!((live.status.code(), found(&json(&live.stdout))), (Some(1), expected.clone()));
    let log = json(&check(&["--format", "sarif"]).stdout);
    assert_eq!(log["runs"][0]["results"].as_array().unwrap().len(), 3, "{log}");
    task.repo.commit("work");
    let ci = json(&check(&["--ci", "--target", "origin/main", "--json"]).stdout);
    assert!(found(&ci) == expected && ci["lease"]["touched_files"] == 2, "{ci}");

    // A lease with another beginning allows another change than the one that CI judges.
    let late = task.write("late.toml", "schema = 1\nbase = \"HEAD\"\nallow_globs = [\"**\"]\n");
    let answer = json(&task.repo.goodfence(&["check", "--ci", "--target", "origin/main", "--json", "--lease", &late]).stdout);
    assert_eq!(found(&answer), pairs(&[("lease-invalid", "."), ("lockfile-version-changed", "Cargo.lock")]));
    assert!(answer["lease"] == serde_json::json!({ "base": null, "touched_files": null }) && answer["findings"][0]["actual"] == "base-mismatch", "{answer}");
}

#[test]
fn ci_judges_the_merge_and_not_the_work_of_others() {
    let task = task();
    task.repo.write("app/a.py", "x = 2\n");
    task.repo.commit("work");
    task.repo.git(&["switch", "-q", "main"]);
    task.repo.write("other/theirs.py", "x = 1\n");
    task.repo.publish("work of others");
    let lease = task.write("lease.toml", &format!("schema = 1\nbase = \"{}\"\nallow_globs = [\"app/**\"]\n", task.repo.head()));
    task.repo.git(&["switch", "-q", "work"]);
    let out = task.repo.goodfence(&["check", "--ci", "--target", "origin/main", "--json", "--lease", &lease]);
    let answer = json(&out.stdout);
    assert!(out.status.code() == Some(0) && answer["lease"]["touched_files"] == 1, "{answer}");
}

#[test]
fn the_report_of_a_lease_lies_outside_the_project_and_not_over_the_lease() {
    let task = task();
    let lease = task.lease("lease.toml", "");
    let before = fs::read(&lease).unwrap();
    let other = task.at("other");
    task.repo.git(&["worktree", "add", "-q", &other]);
    let check = |lease: &str, output: &str, more: &[&str]| task.repo.goodfence(&[&["check", "--json", "--lease", lease, "--output", output], more].concat());
    let inside = task.repo.root.join("report").to_str().unwrap().to_owned();
    let missing = task.at("none.toml");
    for (lease, output, more) in [
        (&lease, &lease, &["--as-of", "bad"][..]),
        (&lease, &lease, &["--nonsense"]),
        (&lease, &inside, &[]),
        (&lease, &task.at("other/report"), &[]),
        (&lease, &task.at("no/folder/report"), &[]),
        (&missing, &task.at("report"), &[]),
    ] {
        let out = check(lease, output, more);
        assert_eq!(out.status.code(), Some(2), "{output}");
        assert!(json(&out.stdout)["error"].as_str().unwrap().starts_with("cannot verify lease or report destination"), "{}", text(&out.stdout));
        assert!(output == lease || !Path::new(output).exists(), "{output}");
    }
    assert_eq!(fs::read(&lease).unwrap(), before);

    let report = task.at("report");
    let shown = task.repo.goodfence(&["check", "--json", "--lease", &lease]).stdout;
    let written = check(&lease, &report, &[]);
    assert!(written.status.code() == Some(0) && written.stdout.is_empty(), "{}", text(&written.stderr));
    assert_eq!(fs::read(&report).unwrap(), shown);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, symlink};
        assert_eq!(fs::metadata(&report).unwrap().mode() & 0o777, 0o600);
        only_mine(Path::new(&report), 0o666);
        assert_eq!(check(&lease, &report, &[]).status.code(), Some(2), "a file that everybody can write");
        for link in ["to-lease", "to-project"] {
            symlink(if link == "to-lease" { lease.as_str() } else { inside.as_str() }, task.at(link)).unwrap();
            let out = check(&lease, &task.at(link), &[]);
            assert_eq!(out.status.code(), Some(2), "{link}");
            assert!(text(&out.stdout).contains(&format!("{link}` is a link")), "{}", text(&out.stdout));
        }
        assert!(fs::read(&lease).unwrap() == before && !Path::new(&inside).exists());
    }
}

/// Whoever names a file or a work folder cannot write to the terminal of whoever runs the check.
#[cfg(unix)]
#[test]
fn a_name_reaches_no_terminal_with_its_control_characters() {
    let task = task();
    let lease = task.lease("l.toml", "");
    let ask = || {
        let out = task.lease_check(&lease, &["--format", "json"]);
        let said = text(&out.stdout) + &text(&out.stderr);
        assert!(!said.trim_end().contains(char::is_control), "{said:?}");
        (out.status.code(), said)
    };
    let name = "b\u{9b}31m.py";
    task.repo.write(name, "x = 1\n");
    let (code, said) = ask();
    // It is still the same name for a program.
    assert!(code == Some(1) && json(said.as_bytes())["denied"][0] == name && said.is_ascii(), "{said}");
    task.repo.git(&["worktree", "add", "-q", "../gone"]);
    fs::remove_dir_all(task.repo.root.join("../gone")).unwrap();
    let unknown = task.lease_check(&lease, &["--bad\u{1b}[31m\u{9b}32m"]);
    assert_eq!(text(&unknown.stderr), "goodfence lease-check: unknown or incomplete argument `--bad\\x1b[31m\\x9b32m`\n");
    let entries = task.repo.root.join(".git/worktrees");
    fs::rename(entries.join("gone"), entries.join("gone\u{1b}[31m")).unwrap();
    let (code, said) = ask();
    assert!(code == Some(2) && said.contains("`gone\\x1b[31m` is gone"), "{code:?} {said}");
}

/// The remembered hashes only save time. Without them the answer is the same, but what lies in their place is not passed over.
#[cfg(unix)]
#[test]
fn a_lease_folder_that_takes_no_file_changes_no_answer() {
    let task = task();
    only_mine(&task.outside, 0o700);
    let lease = task.lease("lease.toml", "");
    task.repo.write("app/a.py", "x = 2\n");
    let expected = task.lease_check(&lease, &["--no-cache", "--json"]);
    assert_eq!(expected.status.code(), Some(0), "{}", text(&expected.stdout));
    let same = |out: &Output, when: &str| {
        assert_eq!((out.status.code(), json(&out.stdout)), (Some(0), json(&expected.stdout)), "{when}: {}", text(&out.stderr));
    };
    let listed = || fs::read_dir(&task.outside).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect::<Vec<_>>();
    let in_mode = |mode| {
        only_mine(&task.outside, mode);
        let out = task.lease_check(&lease, &["--json"]);
        only_mine(&task.outside, 0o700);
        out
    };

    same(&in_mode(0o500), "a folder that is read-only");
    assert_eq!(listed(), ["lease.toml"]);
    // As on a full disk: the file can be created, but it takes no byte.
    let full = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$0\" lease-check --root \"$1\" --lease \"$2\" --json", env!("CARGO_BIN_EXE_goodfence")])
        .arg(&task.repo.root).arg(&lease).output().unwrap();
    same(&full, "a disk that is full");
    assert_eq!(listed(), ["lease.toml"]);

    same(&in_mode(0o700), "a folder that takes the file");
    let name = listed().into_iter().find(|name| name.starts_with(".gf-witness-")).unwrap();
    let place = task.outside.join(&name);
    task.repo.write("app/a.py", "x = 3\n");
    same(&in_mode(0o500), "older hashes in a folder that is read-only");

    let refused = |out: &Output, when: &str| {
        assert_eq!((out.status.code(), found(&json(&out.stdout))), (Some(1), pairs(&[("lease-invalid", ".")])), "{when}");
    };
    only_mine(&place, 0o644);
    refused(&in_mode(0o500), "a file that others can read");
    fs::remove_file(&place).unwrap();
    std::os::unix::fs::symlink(&lease, &place).unwrap();
    refused(&in_mode(0o500), "a link");
    fs::remove_file(&place).unwrap();
    fs::create_dir(&place).unwrap();
    refused(&in_mode(0o500), "a folder, read-only");
    refused(&in_mode(0o700), "a folder");
    fs::remove_dir(&place).unwrap();
    let body = fs::read(&lease).unwrap();
    fs::write(&place, &body).unwrap();
    only_mine(&place, 0o600);
    refused(&task.lease_check(place.to_str().unwrap(), &["--json"]), "the lease itself");
    assert_eq!(fs::read(&place).unwrap(), body);
}
