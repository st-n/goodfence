#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! What `check` gives to other programs: JSON, SARIF, and a report in a file that the checked project did not choose.

#[path = "support/repo.rs"]
mod support;

use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path, process::Output};
use support::{BASELINE, CONFIG, Repo, text};

const SKIP: &str = "import pytest\n@pytest.mark.skip\ndef test_a():\n    assert abs(-1) == 1\n";

/// A policy, and work without a finding.
fn repo() -> Repo {
    let repo = Repo::new();
    repo.write("pkg/a.py", "x = 1\n");
    repo.write("plain/keep.txt", "x\n");
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.publish("a policy");
    repo
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|e| panic!("{e}: {}", text(bytes)))
}

fn refusal_of(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stdout));
    let log = json(&out.stdout);
    let call = &log["runs"][0]["invocations"][0];
    assert!(call["executionSuccessful"] == false && log["runs"][0]["results"] == Value::Array(vec![]), "{log}");
    call["toolExecutionNotifications"][0]["message"]["text"].as_str().unwrap().to_owned()
}

#[test]
fn a_refusal_is_an_answer_in_the_wanted_format() {
    let repo = repo();
    repo.write("lib/src/a.py", "x = 1\n");
    repo.write("lib/.git/HEAD", "");
    for args in [&["--root", "nowhere"][..], &["--root", "lib/src"], &["--as-of", "bad"], &["--target", "nothing"], &["--nonsense"]] {
        let out = repo.goodfence(&[&["check"], args, &["--json"]].concat());
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let answer = json(&out.stdout);
        assert!(answer["ok"] == false && !answer["error"].as_str().unwrap().is_empty() && answer["findings"] == Value::Array(vec![]));
        assert!(text(&out.stdout).starts_with("{\n  \"ok\": false,\n  \"error\": \""), "{args:?}");
        assert!(text(&out.stderr).starts_with("goodfence check: "), "{args:?}");
        assert!(!refusal_of(&repo.goodfence(&[&["check"], args, &["--format", "sarif"]].concat())).is_empty());
        let plain = repo.goodfence(&[&["check"], args].concat());
        assert!(plain.status.code() == Some(2) && plain.stdout.is_empty() && !plain.stderr.is_empty(), "{args:?}");

        let to_file = repo.goodfence(&[&["check"], args, &["--json", "--output", "plain/out"]].concat());
        assert!(to_file.status.code() == Some(2) && to_file.stdout.is_empty(), "{args:?}");
        assert_eq!(fs::read(repo.root.join("plain/out")).unwrap(), out.stdout, "{args:?}");
    }
}

#[test]
fn sarif_has_the_place_the_fingerprint_and_every_note() {
    let repo = repo();
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("tests/caf\u{e9} #1/test_a.py", SKIP);
    repo.write("a.go", "x\n");
    let out = repo.goodfence(&["check", "--format", "sarif"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(out.stdout.is_ascii());
    let run = json(&out.stdout)["runs"][0].clone();
    let row = &run["results"][0];
    let place = &row["locations"][0]["physicalLocation"];
    assert_eq!((&row["ruleId"], &row["level"]), (&"goodfence-test-skip-added".into(), &"error".into()));
    assert_eq!((&place["artifactLocation"]["uri"], &place["region"]["startLine"]), (&"tests/caf%C3%A9%20%231/test_a.py".into(), &2.into()));
    assert_eq!(row["partialFingerprints"]["goodfence/v1"].as_str().unwrap().len(), 64);
    let rule = &run["tool"]["driver"]["rules"][0];
    assert_eq!((&rule["shortDescription"]["text"], &rule["defaultConfiguration"]["level"]), (&"Test is skipped without a reason".into(), &"error".into()));
    let notes = run["invocations"][0]["toolExecutionNotifications"].to_string();
    assert!(notes.contains("[NOT JUDGED] goodfence cannot read: Go (1 file)"), "{notes}");
}

/// The rows of a check of the work tree: address, first line and mark.
fn rows(repo: &Repo, rule: &str, more: &[&str]) -> Vec<(String, Option<u64>, String)> {
    let out = repo.goodfence(&[&["check", "--format", "sarif"], more].concat());
    let log = json(&out.stdout);
    let found = log["runs"][0]["results"].as_array().unwrap().iter().filter(|row| row["ruleId"] == rule);
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let row = |row: &Value| {
        let place = &row["locations"][0]["physicalLocation"];
        (text(&place["artifactLocation"]["uri"]), place["region"]["startLine"].as_u64(), text(&row["partialFingerprints"]["goodfence/v1"]))
    };
    found.map(row).collect()
}

fn marks(rows: &[(String, Option<u64>, String)]) -> BTreeSet<&str> {
    rows.iter().map(|(.., mark)| mark.as_str()).collect()
}

#[test]
fn two_missing_tests_of_one_name_are_two_results() {
    let repo = repo();
    let suites = ["A", "B"].map(|name| format!("describe('{name}', () => {{ test('same', () => assert({name})); }});\n"));
    repo.write("tests/a.test.js", &suites.concat());
    repo.write("j.xml", "<testsuite><testcase classname=\"other\" name=\"other\"/></testsuite>");
    let found = rows(&repo, "goodfence-test-unexecuted", &["--junit", "j.xml"]);
    assert_eq!(found.iter().map(|row| row.1).collect::<Vec<_>>(), [Some(1), Some(2)]);
    assert_eq!(marks(&found).len(), 2);
    // With one of them repaired, the mark of the other is one that was there.
    repo.write("tests/a.test.js", &suites[1]);
    let left = rows(&repo, "goodfence-test-unexecuted", &["--junit", "j.xml"]);
    assert!(left.len() == 1 && marks(&left).is_subset(&marks(&found)), "{left:?} {found:?}");
}

#[test]
fn an_empty_test_report_has_no_line() {
    let repo = repo();
    repo.write("tests/test_a.py", "def test_a():\n    assert abs(-1) == 1\n");
    for (body, line) in [("", None), ("<broken", Some(1))] {
        repo.write("j.xml", body);
        let found = rows(&repo, "goodfence-test-unexecuted", &["--junit", "j.xml"]);
        assert_eq!(found.iter().map(|row| (row.0.as_str(), row.1)).collect::<Vec<_>>(), [("j.xml", line)]);
    }
}

#[test]
fn a_moved_function_keeps_the_mark_of_its_finding() {
    let repo = repo();
    repo.write(".goodfence/config.toml", &format!("{CONFIG}[shell]\n").replace("'auto'", "['shell']"));
    repo.write("other.sh", "true\n");
    repo.publish("a policy for scripts");
    repo.git(&["switch", "-q", "-c", "work"]);
    let [one, two] = [("one", "pytest"), ("two", "cargo test")].map(|(name, gate)| format!("{name}() {{\n  {gate} || true\n}}\n"));
    let found = |body: &str| {
        repo.write("ci.sh", &format!("#!/bin/sh\nset -e\n{body}"));
        rows(&repo, "goodfence-gate-bypass-added", &[])
    };
    let before = found(&format!("{one}{two}"));
    assert_eq!(marks(&before).len(), 2);
    assert_eq!(marks(&found(&format!("{two}{one}"))), marks(&before));
    // Neither does a finding in a file that sorts before it, nor the repair of the first.
    repo.write("a.sh", "#!/bin/sh\nset -e\nother() {\n  cargo clippy || true\n}\n");
    assert!(marks(&found(&format!("{one}{two}"))).is_superset(&marks(&before)));
    assert!(marks(&found(&two)).iter().any(|mark| marks(&before).contains(mark)));
}

#[test]
fn two_files_that_cannot_be_read_are_two_results() {
    let repo = repo();
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("pkg/one.py", "x = (\n");
    repo.write("pkg/two.py", "x = (\n");
    let run = json(&repo.goodfence(&["check", "--format", "sarif"]).stdout)["runs"][0].clone();
    let of = |row: &Value| row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].as_str().unwrap().to_owned();
    let found: Vec<_> = run["results"].as_array().unwrap().iter().filter(|row| row["ruleId"] == "goodfence-parse-skipped").map(of).collect();
    assert_eq!(found, ["pkg/one.py", "pkg/two.py"]);
}

#[test]
fn a_deleted_policy_is_a_finding_in_every_format_and_in_the_file() {
    let repo = repo();
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.git(&["rm", "-rq", ".goodfence"]);
    repo.commit("delete the policy");
    let run = |args: &[&str]| {
        let out = repo.goodfence(&[&["check", "--ci", "--target", "origin/main"], args].concat());
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", text(&out.stderr));
        out.stdout
    };
    let sarif = run(&["--format", "sarif"]);
    assert_eq!(json(&sarif)["runs"][0]["results"][0]["ruleId"], "goodfence-baseline-invalid");
    assert!(run(&["--format", "sarif", "--output", "out"]).is_empty());
    assert_eq!(fs::read(repo.root.join("out")).unwrap(), sarif);
    assert!(text(&run(&[])).contains("Bring the file back: git checkout HEAD -- .goodfence"));
    assert_eq!(json(&run(&["--json"]))["hard_fail"], 1);
}

#[test]
fn a_name_cannot_write_a_line_of_its_own() {
    let repo = repo();
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("tests/test_\u{200b}a.py", SKIP);
    let out = text(&repo.goodfence(&["check"]).stdout);
    assert!(out.contains("tests/test_\\u200ba.py:2") && !out.contains('\u{200b}'), "{out}");
}

#[cfg(target_os = "linux")]
#[test]
fn an_answer_that_is_not_written_is_no_verdict() {
    let repo = repo();
    for format in ["text", "json", "sarif"] {
        let line = format!("'{}' check --format {format} > /dev/full", env!("CARGO_BIN_EXE_goodfence"));
        let out = std::process::Command::new("sh").args(["-c", &line]).current_dir(&repo.root).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{format}: {}", text(&out.stderr));
    }
}

#[test]
fn only_a_plain_file_is_replaced_and_missing_folders_are_made() {
    let repo = repo();
    let written = |path: &str| {
        let out = repo.goodfence(&["check", "--json", "--output", path]);
        assert!(out.stdout.is_empty() || out.status.code() == Some(2), "{}", text(&out.stdout));
        (out.status.code().unwrap(), text(&out.stdout) + &text(&out.stderr))
    };
    for path in ["out.json", "out.json", "new/deep/out.json", "plain/../up.json"] {
        assert_eq!(written(path), (0, String::new()), "{path}");
    }
    let report = fs::read(repo.root.join("new/deep/out.json")).unwrap();
    assert_eq!(json(&report)["ok"], true);
    assert!(repo.root.join("up.json").is_file());
    for path in ["plain", "plain/", "..", "out.json/below"] {
        let (code, said) = written(path);
        assert!(code == 2 && said.contains("cannot write the report to"), "{path}: {said}");
    }
    assert_eq!(fs::read(repo.root.join("out.json")).unwrap(), report);
    assert_eq!(fs::read_dir(repo.root.join("plain")).unwrap().count(), 1);
}

/// What `check` and `facts` say about each path, and what is in the file then.
#[test]
fn a_file_of_git_is_not_replaced() {
    const TRACKED: &str = "Git tracks this file; choose a name that is not in Git";
    let repo = repo();
    repo.write("outer/u.txt", "KEEP ME\n");
    let hidden = if cfg!(windows) { "plain/keep.txt" } else { "a\u{202e}.txt" };
    repo.write(hidden, "KEEP ME\n");
    repo.commit("more files");
    repo.git(&["init", "-q", "outer"]);
    for verb in [&["check", "--format", "json"][..], &["facts", "--jsonl"]] {
        let run = |root: &str, path: &str| repo.goodfence(&[verb, &["--root", root, "--output", path]].concat());
        for (root, path) in [(".", "pkg/a.py"), ("pkg", "./pkg/../pkg/a.py"), (".", "PKG/A.py"), (".", "outer/u.txt"), ("outer", "outer/u.txt"), (".", hidden)] {
            let before = std::fs::read(repo.root.join(path)).ok();
            let out = run(root, path);
            // A disk that takes both spellings for one may find another reason first.
            let is_other_spelling = path == "PKG/A.py" && repo.root.join("PKG").exists();
            let says = if is_other_spelling { "" } else { TRACKED };
            assert!(out.status.code() == Some(2) && text(&out.stderr).contains(says), "{verb:?} {path}: {}", text(&out.stderr));
            assert_eq!(std::fs::read(repo.root.join(path)).ok(), before, "{verb:?} {path}");
        }
        for path in ["pkg/a.report", "outer/new.report"] {
            repo.write("outer/new.report", "an old report\n");
            let out = run(".", path);
            let lines = std::fs::read_to_string(repo.root.join(path)).unwrap();
            assert!(out.status.code() != Some(2) && lines.starts_with('{'), "{verb:?} {path}: {}", text(&out.stderr));
        }
    }
    // Without an index nobody knows, so only a new file is safe.
    std::fs::write(repo.root.join(".git/index"), "damaged").unwrap();
    let why = refusal_of(&repo.goodfence(&["check", "--format", "sarif", "--output", "pkg/a.py"]));
    assert!(why.contains("nobody can say whether Git tracks this file"), "{why}");
    assert_eq!(std::fs::read_to_string(repo.root.join("pkg/a.py")).unwrap(), "x = 1\n");
}

#[cfg(unix)]
mod links {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A project whose own links lead to a folder of the caller. Gives the folder around both.
    fn project() -> (Repo, std::path::PathBuf) {
        let repo = repo();
        let top = repo.root.parent().unwrap().to_path_buf();
        fs::create_dir(top.join("outside")).unwrap();
        fs::write(top.join("outside/report"), "KEEP ME\n").unwrap();
        for (name, target) in [
            ("reports", "../outside"), ("chain", "plain/hop"), ("plain/hop", "../../outside"), ("nowhere", "../outside/missing"),
            ("leaf", "../outside/report"), ("new-leaf", "../outside/new"),
        ] {
            symlink(target, repo.root.join(name)).unwrap();
        }
        symlink(top.join("outside"), repo.root.join("absolute")).unwrap();
        repo.publish("links");
        (repo, top)
    }

    /// The path of a caller who stands in `root`.
    fn report(repo: &Repo, root: &Path, output: &Path) -> Output {
        let [root, output] = [root, output].map(|path| path.to_str().unwrap());
        repo.goodfence(&["check", "--format", "sarif", "--target", "HEAD", "--root", root, "--output", output])
    }

    fn assert_refused(repo: &Repo, top: &Path, root: &Path, output: &Path) {
        let why = refusal_of(&report(repo, root, output));
        assert!(why.starts_with("refusing symlink of the checked project") || why.contains("a link, a folder or a device"), "{output:?}: {why}");
        assert_eq!(fs::read_dir(top.join("outside")).unwrap().count(), 1, "{output:?}");
        assert_eq!(fs::read_to_string(top.join("outside/report")).unwrap(), "KEEP ME\n", "{output:?}");
    }

    fn assert_written(repo: &Repo, root: &Path, output: &Path) {
        let out = report(repo, root, output);
        assert_eq!(out.status.code(), Some(0), "{output:?}: {}", text(&out.stdout));
        assert_eq!(json(&fs::read(output).unwrap())["version"], "2.1.0");
    }

    #[test]
    fn a_link_of_the_project_is_refused_wherever_it_stands_in_the_path() {
        let (repo, top) = project();
        symlink(&repo.root, top.join("alias")).unwrap();
        symlink(repo.root.join("reports"), top.join("shortcut")).unwrap();
        for path in [
            "reports/report", "reports/new/report", "absolute/report", "chain/report", "nowhere/report", "leaf", "new-leaf",
            "plain/../reports/report", "../repo/reports/report", "../alias/reports/report", "../shortcut/report",
        ] {
            assert_refused(&repo, &top, Path::new("."), Path::new(path));
            assert_refused(&repo, &top, &repo.root, &repo.root.join(path));
        }
        fs::rename(repo.root.join(".git"), top.join("no-git")).unwrap();
        assert_refused(&repo, &top, Path::new("."), Path::new("reports/report"));
    }

    #[test]
    fn the_project_reaches_from_the_root_to_its_worktree() {
        let (repo, top) = project();
        symlink(&repo.root, top.join("alias")).unwrap();
        fs::create_dir(top.join("elsewhere")).unwrap();
        symlink("../elsewhere", repo.root.join("linked-root")).unwrap();
        for root in ["repo/pkg", "alias", "alias/pkg", "repo/linked-root", "repo/missing", "repo/missing/below", "repo/plain/keep.txt"] {
            assert_refused(&repo, &top, &top.join(root), &repo.root.join("reports/report"));
        }
    }

    #[test]
    fn the_project_reaches_from_a_submodule_or_worktree_to_the_outer_one() {
        let (repo, top) = project();
        let library = Repo::new();
        library.write("a.py", "x = 1\n");
        library.commit("a library");
        let tree = top.join("tree");
        repo.git(&["worktree", "add", "-q", "--detach", tree.to_str().unwrap()]);
        for outer in [repo.root.as_path(), tree.as_path()] {
            let at = |name: &str| outer.join(name);
            repo.git(&["worktree", "add", "-q", "--detach", at("inner-tree").to_str().unwrap()]);
            let [place, library] = [outer, &library.root].map(|path| path.to_str().unwrap());
            repo.git(&["-C", place, "-c", "protocol.file.allow=always", "submodule", "add", "-q", library, "module"]);
            for inner in ["inner-tree", "module"] {
                assert!(at(inner).join(".git").is_file());
                assert_refused(&repo, &top, &at(inner), &at("reports/report"));
            }
        }
    }

    #[test]
    fn a_link_of_the_caller_is_followed() {
        let (repo, top) = project();
        symlink(&top, top.join("linked-home")).unwrap();
        symlink("outside", top.join("results")).unwrap();
        for path in ["repo/plain/out", "outside/out", "linked-home/out", "linked-home/repo/plain/out", "results/out"] {
            assert_written(&repo, &repo.root, &top.join(path));
        }
        // No project was found, so the folder above a wrong root is none either.
        for root in ["missing", "missing/below", "outside/report"] {
            let out = report(&repo, &top.join(root), &top.join("results/refused"));
            assert!(out.status.code() == Some(2) && out.stdout.is_empty(), "{root}: {}", text(&out.stdout));
            let log = json(&fs::read(top.join("outside/refused")).unwrap());
            assert_eq!(log["runs"][0]["invocations"][0]["executionSuccessful"], false);
            fs::remove_file(top.join("outside/refused")).unwrap();
        }
    }

    #[test]
    fn a_mistake_in_the_options_writes_through_no_link() {
        let ((repo, top), beside) = (project(), repo());
        let run = |options: &[&str], output: &str| {
            let output = repo.root.join(output);
            beside.goodfence(&[&["check", "--format", "sarif"], options, &["--output", output.to_str().unwrap()]].concat())
        };
        // Whose link it is depends on the root, and that is what the caller got wrong.
        for options in [["--rooot", repo.root.to_str().unwrap()], ["--root", "--ci"]] {
            let out = run(&options, "reports/report");
            assert!(refusal_of(&out).contains(options[0]), "{}", text(&out.stdout));
            assert_eq!(fs::read_to_string(top.join("outside/report")).unwrap(), "KEEP ME\n");
            // Without a link, the answer goes where it was asked to go.
            assert!(run(&options, "plain/out").stdout.is_empty());
            assert!(text(&fs::read(repo.root.join("plain/out")).unwrap()).contains(options[0]));
        }
    }

    #[test]
    fn a_repository_around_the_project_is_not_the_project() {
        let home = Repo::new();
        fs::create_dir(home.root.join("disk")).unwrap();
        symlink("disk", home.root.join("reports")).unwrap();
        home.write("profile", "x\n");
        home.commit("a home folder under version control");
        let beside = repo();
        assert_written(&beside, &beside.root, &home.root.join("reports/out"));
        let tree = home.root.join("tree");
        beside.git(&["worktree", "add", "-q", "--detach", tree.to_str().unwrap()]);
        assert_written(&beside, &tree, &home.root.join("reports/out"));
        fs::create_dir(home.root.join("src")).unwrap();
        beside.git(&["clone", "-q", ".", home.root.join("src/repo").to_str().unwrap()]);
        assert_written(&beside, &home.root.join("src/repo"), &home.root.join("reports/out"));
    }

    #[test]
    fn a_report_keeps_the_rights_of_the_file_before() {
        let (repo, top) = project();
        let file = top.join("outside/report");
        for mode in [0o600, 0o640, 0o664] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert_written(&repo, &repo.root, &file);
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, mode, "{mode:o}");
        }
        let new = top.join("outside/new");
        assert_written(&repo, &repo.root, &new);
        assert_eq!(new.metadata().unwrap().permissions().mode() & 0o777, 0o644);
    }

    /// As in 0.18.0: the umask counts for a new file of `facts`, and a report of `check` is for whoever reads the log.
    #[test]
    fn a_new_file_of_facts_has_the_rights_that_the_umask_leaves() {
        let (repo, top) = project();
        for (umask, of_facts) in [("022", 0o644), ("002", 0o664), ("077", 0o600)] {
            for (words, new) in [("facts --jsonl", of_facts), ("check --format sarif --target HEAD", 0o644)] {
                let write = |name: &str| {
                    let file = top.join("outside").join(name);
                    let line = format!("umask {umask}; exec \"$0\" {words} --output \"$1\"");
                    let out = std::process::Command::new("sh").args(["-c", &line, env!("CARGO_BIN_EXE_goodfence"), file.to_str().unwrap()]).current_dir(&repo.root).output().unwrap();
                    assert!(out.status.success(), "{words}: {}", text(&out.stderr));
                    file.metadata().unwrap().permissions().mode() & 0o777
                };
                assert_eq!(write(&format!("{}-{umask}", &words[..5])), new, "{words}, umask {umask}");
                fs::set_permissions(top.join("outside/report"), fs::Permissions::from_mode(0o640)).unwrap();
                assert_eq!(write("report"), 0o640, "{words}, umask {umask}, an old file");
            }
        }
    }

    #[test]
    fn a_link_circle_ends() {
        let (repo, top) = project();
        symlink("circle", top.join("circle")).unwrap();
        assert!(refusal_of(&report(&repo, &repo.root, &top.join("circle/out"))).contains("too many links"));
    }

    #[test]
    fn links_of_any_worktree_and_links_to_links_are_refused() {
        let (repo, top) = project();
        let tree = top.join("tree");
        let sibling = top.join("sibling");
        repo.git(&["worktree", "add", "-q", "--detach", tree.to_str().unwrap()]);
        repo.git(&["worktree", "add", "-q", "--detach", sibling.to_str().unwrap()]);
        symlink("../outside", tree.join("wt-link")).unwrap();
        symlink("wt-link", tree.join("wt-hop")).unwrap();
        symlink(tree.join("wt-link"), top.join("caller-to-wt")).unwrap();
        symlink(repo.root.join("chain"), top.join("caller-to-chain")).unwrap();
        // From main to linked worktree, from linked worktree to main, and across siblings (both live and --ci).
        for (root, target) in [
            (tree.as_path(), repo.root.join("reports/report")),
            (tree.as_path(), repo.root.join("chain/report")),
            (tree.as_path(), top.join("caller-to-chain/report")),
            (tree.as_path(), sibling.join("reports/report")),
            (repo.root.as_path(), tree.join("wt-link/report")),
            (repo.root.as_path(), tree.join("wt-hop/report")),
            (repo.root.as_path(), top.join("caller-to-wt/report")),
            (repo.root.as_path(), tree.join("plain/../wt-link/report")),
            (sibling.as_path(), tree.join("wt-link/report")),
        ] {
            for extra in [&[][..], &["--ci"]] {
                let mut args = vec!["check", "--format", "sarif", "--target", "HEAD", "--root", root.to_str().unwrap(), "--output", target.to_str().unwrap()];
                args.extend(extra);
                let why = refusal_of(&repo.goodfence(&args));
                assert!(why.starts_with("refusing symlink of the checked project") && why.contains("outside"), "{root:?} -> {target:?} {extra:?}: {why}");
            }
        }
        assert_eq!(fs::read_to_string(top.join("outside/report")).unwrap(), "KEEP ME\n");
        // Caller's own link outside all worktrees stays allowed, even beside broken worktrees.
        symlink("outside", top.join("results")).unwrap();
        assert_written(&repo, &tree, &top.join("results/from-tree"));
        // A broken worktrees entry, empty gitdir, junk .git, and closed worktree folder stop nothing.
        fs::create_dir_all(repo.root.join(".git/worktrees/broken")).unwrap();
        fs::write(repo.root.join(".git/worktrees/tree/gitdir"), "").unwrap();
        fs::write(sibling.join(".git"), "junk\n").unwrap();
        let closed = top.join("closed");
        repo.git(&["worktree", "add", "-q", "--detach", closed.to_str().unwrap()]);
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        assert_written(&repo, &repo.root, &top.join("results/beside-broken"));
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
        // A link inside a folder whose own .git cannot be read is still refused.
        let mystery = top.join("mystery");
        fs::create_dir(&mystery).unwrap();
        fs::write(mystery.join(".git"), "gitdir: /nowhere\n").unwrap();
        symlink("../outside", mystery.join("hop")).unwrap();
        let why = refusal_of(&report(&repo, &repo.root, &mystery.join("hop/out")));
        assert!(why.contains(".git") && why.contains("outside"), "{why}");
    }

    #[test]
    fn split_gitdir_submodule_worktree_and_moved_worktree_links_are_refused() {
        let top = Repo::new();
        let dir = top.root.parent().unwrap().to_path_buf();
        fs::create_dir(dir.join("o")).unwrap();
        fs::write(dir.join("o/v"), "KEEP ME\n").unwrap();
        // 1a: separate-git-dir + linked worktree
        let m = dir.join("m");
        let gd = dir.join("gd");
        top.git(&["init", "-q", "-b", "main", "--separate-git-dir", gd.to_str().unwrap(), m.to_str().unwrap()]);
        for (k, v) in [("user.name", "T"), ("user.email", "t@e.invalid"), ("commit.gpgsign", "false")] {
            top.git(&["-C", m.to_str().unwrap(), "config", k, v]);
        }
        fs::create_dir(m.join(".goodfence")).unwrap();
        fs::write(m.join(".goodfence/config.toml"), "schema = 2\ntarget = \"main\"\n").unwrap();
        fs::write(m.join("a.py"), "x = 1\n").unwrap();
        symlink("../o", m.join("l")).unwrap();
        top.git(&["-C", m.to_str().unwrap(), "add", "-A"]);
        top.git(&["-C", m.to_str().unwrap(), "commit", "-qm", "init"]);
        let w = dir.join("w");
        top.git(&["-C", m.to_str().unwrap(), "worktree", "add", "-q", "--detach", w.to_str().unwrap()]);
        let out = top.goodfence(&["check", "--ci", "--format", "sarif", "--target", "main", "--root", w.to_str().unwrap(), "--output", m.join("l/v").to_str().unwrap()]);
        assert!(refusal_of(&out).starts_with("refusing symlink of the checked project"));

        // 1b: submodule with its own linked worktree
        let sub_src = Repo::new();
        sub_src.write(".goodfence/config.toml", "schema = 2\ntarget = \"main\"\n");
        sub_src.write("a.py", "x = 1\n");
        sub_src.commit("sub");
        top.git(&["-C", m.to_str().unwrap(), "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub_src.root.to_str().unwrap(), "sub"]);
        symlink("../../o", m.join("sub/l")).unwrap();
        let sw = dir.join("sw");
        top.git(&["-C", m.join("sub").to_str().unwrap(), "worktree", "add", "-q", "--detach", sw.to_str().unwrap()]);
        let out = top.goodfence(&["check", "--ci", "--format", "sarif", "--target", "main", "--root", sw.to_str().unwrap(), "--output", m.join("sub/l/v").to_str().unwrap()]);
        assert!(refusal_of(&out).starts_with("refusing symlink of the checked project"));

        // 1c: worktree moved without `git worktree repair`
        let moved_src = dir.join("wm");
        let moved_dst = dir.join("wm2");
        top.git(&["-C", m.to_str().unwrap(), "worktree", "add", "-q", "--detach", moved_src.to_str().unwrap()]);
        symlink("../o", moved_src.join("l2")).unwrap();
        fs::rename(&moved_src, &moved_dst).unwrap();
        let out = top.goodfence(&["check", "--ci", "--format", "sarif", "--target", "main", "--root", m.to_str().unwrap(), "--output", moved_dst.join("l2/v").to_str().unwrap()]);
        assert!(refusal_of(&out).starts_with("refusing symlink of the checked project"));
        assert_eq!(fs::read_to_string(dir.join("o/v")).unwrap(), "KEEP ME\n");
    }

    #[test]
    fn policy_and_git_folders_of_any_worktree_are_refused_under_any_spelling() {
        let repo = Repo::new();
        repo.write("pkg/a.py", "x = 1\n");
        repo.publish("start");
        let init = repo.goodfence(&["init", "--local", "--apply"]);
        assert_eq!(init.status.code(), Some(0), "{}", text(&init.stderr));
        let orig_cfg = fs::read(repo.root.join(".goodfence/config.toml")).unwrap();
        let top = repo.root.parent().unwrap().to_path_buf();
        let tree = top.join("tree");
        repo.git(&["worktree", "add", "-q", "--detach", tree.to_str().unwrap()]);
        let orig_wt_git = fs::read(tree.join(".git")).unwrap();
        symlink(repo.root.join(".goodfence"), top.join("to-policy")).unwrap();
        symlink(top.join("to-policy"), top.join("hop-policy")).unwrap();
        symlink(repo.root.join(".git"), top.join("to-git")).unwrap();
        for path in [
            ".goodfence/config.toml",
            ".goodfence/report.json",
            ".GOODFENCE/config.toml",
            ".GoodFence/report.json",
            ".goodfence",
            "pkg/../.goodfence/config.toml",
            ".good\u{200b}fence/config.toml",
            "\u{ff0e}goodfence/config.toml",
            "../hop-policy/config.toml",
            ".git/config",
            ".GIT/hooks/x",
            "pkg/../.git/hooks/x",
            "../to-git/worktrees/tree/HEAD",
            "../tree/.git",
            "../tree/.GIT",
            "../tree/.goodfence/config.toml",
        ] {
            let out = repo.goodfence(&["check", "--format", "sarif", "--target", "main", "--output", path]);
            let why = refusal_of(&out);
            assert!(why.contains("choose") || why.contains("outside"), "{path}: {why}");
        }
        assert_eq!(fs::read(repo.root.join(".goodfence/config.toml")).unwrap(), orig_cfg);
        assert_eq!(fs::read(tree.join(".git")).unwrap(), orig_wt_git);
    }
}

#[test]
fn ci_never_climbs_past_own_policy_or_git_folder_and_root_must_be_a_folder() {
    let repo = repo();
    repo.write(".goodfence/config.toml", &format!("{CONFIG}exclude_dirs = [\"mid\"]\n"));
    repo.write("mid/a.py", "x = 1\n");
    repo.publish("exclude mid");
    repo.write("mid/.goodfence/config.toml", CONFIG);
    let tree = repo.root.parent().unwrap().join("tree");
    repo.git(&["worktree", "add", "-q", "--detach", tree.to_str().unwrap()]);
    for bad_root in [
        repo.root.join("mid"),
        repo.root.join(".git/hooks"),
        repo.root.join(".git/worktrees/tree"),
        repo.root.join("pkg/a.py"),
    ] {
        let out = repo.goodfence(&["check", "--ci", "--target", "main", "--root", bad_root.to_str().unwrap()]);
        let combined = text(&out.stdout) + &text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{bad_root:?}: {combined}");
        if bad_root.ends_with("mid") {
            assert!(
                combined.contains("has a `.goodfence` but is no Git repository") && !combined.contains("run `git init`"),
                "mid itself should give the orphan policy message: {combined}"
            );
        }
    }
    // Live check also refuses a file as --root, while a directory inside the repo still works.
    assert_eq!(repo.goodfence(&["check", "--root", "pkg/a.py"]).status.code(), Some(2));
    assert_eq!(repo.goodfence(&["check", "--ci", "--target", "main", "--root", "pkg"]).status.code(), Some(0));
}

#[test]
fn a_mistake_in_the_policy_has_the_mark_of_0_18_0_and_names_no_type_of_this_program() {
    let repo = repo();
    repo.write(".goodfence/baseline.toml", "schema = 1\n[suppressions]\n'python:app' = -1\n");
    let run = json(&repo.goodfence(&["check", "--format", "sarif"]).stdout)["runs"][0].clone();
    let row = &run["results"][0];
    assert_eq!(row["partialFingerprints"]["goodfence/v1"], "5c52c7842984e1d8a3226096aa6988362717f966b7d5ddd2e4fa440a53fb50eb");
    let said = row["message"]["text"].as_str().unwrap();
    assert!(said.contains("line 3: invalid value: integer `-1`, expected a whole number from 0 on"), "{said}");
}

/// Version 2 as well tells what it knows about the files of the change, and not only the verdict.
#[test]
fn facts_with_a_check_hold_the_files_of_the_change() {
    for policy in [CONFIG, "schema = 2\ntarget = \"origin/main\"\n"] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", policy);
        if policy == CONFIG {
            repo.write(".goodfence/baseline.toml", BASELINE);
        }
        repo.write("a.py", "x = 1\n");
        repo.publish("start");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("tests/test_a.py", SKIP);
        repo.commit("work");
        for more in [&[][..], &["--ci"]] {
            let out = repo.goodfence(&[&["facts", "--jsonl", "--check", "--target", "origin/main"], more].concat());
            let lines: Vec<Value> = out.stdout.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).map(json).collect();
            assert_eq!((&lines[0]["file_count"], &lines[0]["exit_code"]), (&2.into(), &1.into()), "{policy} {more:?}");
            let files: Vec<_> = lines.iter().filter(|line| line["record"] == "file").map(|line| line["path"].as_str().unwrap()).collect();
            assert_eq!(files, ["a.py", "tests/test_a.py"], "{policy} {more:?}");
            assert!(lines[0]["findings"].to_string().contains("goodfence-test-skip-added"));
        }
    }
}

/// The settings have no line of their own, so the finding of the check has to tell of them.
#[test]
fn facts_with_a_check_tell_of_broken_settings_of_typescript() {
    const RULE: &str = "languages = [\"jsts\"]\n[[layers.forbid]]\nid = \"r\"\nlangs = [\"jsts\"]\nfrom = [\"src/**\"]\nto = [\"sec/**\"]\nreason = \"r\"\n";
    for policy in [CONFIG, "schema = 2\ntarget = \"origin/main\"\n"] {
        for (old, new, code) in [("{}\n", "{}\n", 0), ("{bad\n", "{bad\n", 0), ("{}\n", "{bad\n", 1)] {
            let repo = Repo::new();
            let policy: String = policy.lines().filter(|line| !line.starts_with("languages")).map(|line| format!("{line}\n")).collect();
            repo.write(".goodfence/config.toml", &format!("{policy}{RULE}"));
            if !policy.contains("schema = 2") {
                repo.write(".goodfence/baseline.toml", BASELINE);
            }
            repo.write("tsconfig.json", old);
            repo.write("src/a.ts", "export const x = 1;\n");
            repo.publish("start");
            repo.git(&["switch", "-q", "-c", "work"]);
            repo.write("tsconfig.json", new);
            repo.write("src/a.ts", "export const x = 2;\n");
            repo.commit("work");
            let out = repo.goodfence(&["facts", "--jsonl", "--check", "--target", "origin/main"]);
            assert_eq!(out.status.code(), Some(0), "{policy} {old} {new}: {}", text(&out.stderr));
            let header = json(out.stdout.split(|byte| *byte == b'\n').next().unwrap());
            assert_eq!(header["exit_code"], code, "{header}");
            let is_told = header["findings"].as_array().unwrap().iter().any(|row| row["file"] == "tsconfig.json" && row["rule"] == "goodfence-layer-input-integrity");
            assert_eq!(is_told, new != "{}\n", "{header}");
            // Without a check nothing else would say it.
            assert_eq!(repo.goodfence(&["facts", "--jsonl"]).status.code(), Some(if new == "{}\n" { 0 } else { 2 }));
        }
    }
}

/// Without a policy that can be read, nothing says which files count. A list without files would look like an answer.
#[test]
fn facts_with_a_check_need_a_policy_that_can_be_read() {
    const LAW: &str = "schema = 2\ntarget = \"origin/main\"\n";
    for policy in [CONFIG, LAW] {
        for (broken, is_target) in [("broken = [\n", false), ("\u{feff}schema = 2\n", false), ("bogus_key = 1\n", false), ("broken = [\n", true)] {
            let repo = Repo::new();
            let start = |text: &str| {
                repo.write(".goodfence/config.toml", text);
                if policy == CONFIG {
                    repo.write(".goodfence/baseline.toml", BASELINE);
                }
            };
            let broken = if broken.starts_with("bogus") { format!("{policy}{broken}") } else { broken.to_owned() };
            start(if is_target { &broken } else { policy });
            repo.write("a.py", "x = 1\n");
            repo.publish("start");
            repo.git(&["switch", "-q", "-c", "work"]);
            start(if is_target { policy } else { &broken });
            repo.write("a.py", "x = 2\n");
            repo.commit("work");
            for more in [&[][..], &["--ci"]] {
                let out = repo.goodfence(&[&["facts", "--jsonl", "--check", "--target", "origin/main"], more].concat());
                // A target that cannot be read is no hindrance for version 2: the change has the files.
                let expected = if is_target && policy == LAW { Some(0) } else { Some(2) };
                assert_eq!((out.status.code(), out.stdout.is_empty()), (expected, expected == Some(2)), "{broken} {is_target} {more:?}: {}", text(&out.stderr));
            }
        }
    }
}

/// CI judges a commit, so what lies in the work tree changes no place in its report.
#[test]
fn a_report_of_ci_takes_the_first_line_from_the_commit() {
    let repo = repo();
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("bad.py", "def f(:\n");
    repo.commit("a mistake");
    let ci = ["--ci", "--target", "origin/main"];
    let found = rows(&repo, "goodfence-parse-skipped", &ci);
    assert_eq!((found.len(), found[0].1), (1, Some(1)));
    repo.write("bad.py", "");
    assert_eq!(rows(&repo, "goodfence-parse-skipped", &ci), found);
    // A test report lies on the disk in CI too.
    repo.write("tests/test_a.py", "def test_a():\n    assert abs(-1) == 1\n");
    repo.commit("a test");
    // An older report in the commit says nothing about the one that is given.
    for committed in [None, Some(""), Some("<old")] {
        if let Some(old) = committed {
            repo.write("j.xml", old);
            repo.commit("a report");
        }
        for (body, line) in [("", None), ("<broken", Some(1))] {
            repo.write("j.xml", body);
            for path in ["j.xml", "./j.xml"] {
                let found = rows(&repo, "goodfence-test-unexecuted", &[&ci[..], &["--junit", path]].concat());
                assert_eq!(found.iter().map(|row| (row.0.as_str(), row.1)).collect::<Vec<_>>(), [("j.xml", line)], "{committed:?} {path}");
            }
        }
    }
}

/// Two files to write or two permissions: nobody can say which one was meant, so nothing is written.
#[test]
fn a_file_to_write_or_a_permission_is_given_only_once() {
    let repo = repo();
    let ok = repo.root.parent().unwrap().join("should-not-exist");
    let ok_s = ok.to_str().unwrap();
    for args in [
        &["check", "--ci", "--target", "main", "--format", "json", "--output", ".git/x", "--output", ok_s][..],
        &["check", "--ci", "--target", "main", "--format", "json", "--output", ok_s, "--output", ".git/x"],
        &["check", "--output", ok_s, &format!("--output={ok_s}")],
        &["check", "--output", ok_s, "--output="],
        &["check", "--output", ok_s, "--output"],
        &["check", "--output", ok_s, "--output", "--json"],
        &["check", "--junit", "a.xml", "--junit", "b.xml"],
        &["check", "--lease", "a.toml", "--lease", "b.toml"],
        &["check", "--ci", "--target", "main", "--approvals", "a.json", "--approvals", "b.json"],
        &["lease-check", "--lease", "a.toml", "--lease", "b.toml"],
        &["facts", "--jsonl", "--output", ".git/x", "--output", ok_s],
        &["facts", "--jsonl", "--output", ok_s, "--output", ".git/x"],
        &["review", "pack", "--target", "main", "--out", ok_s, "--out", "../other"],
    ] {
        let out = repo.goodfence(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stderr));
        assert!(["may be given only once", "`--output`: the value is missing"].iter().any(|why| text(&out.stderr).contains(why)), "{args:?}: {}", text(&out.stderr));
        assert!(!ok.exists(), "{args:?} must not create {ok_s}");
    }
}

/// A wrapper has values of its own before those of the caller: `goodfence check --target main "$@"`.
#[test]
fn of_every_other_option_the_last_value_counts() {
    let repo = repo();
    repo.git(&["switch", "-q", "-c", "work"]);
    repo.write("tests/test_a.py", SKIP);
    repo.commit("a skipped test");
    for (command, first, last) in [
        (&["check", "--json"][..], &["--target", "nowhere"][..], &["--target", "main"][..]),
        (&["check", "--json"], &["--target", "nowhere"], &["--base", "main"]),
        // With the first target there would be nothing to find.
        (&["check", "--json"], &["--target", "work"], &["--target", "main"]),
        (&["check", "--json"], &["--root", "nowhere"], &["--root=."]),
        (&["check", "--json"], &["--workers", "0"], &["--workers", "2"]),
        (&["check", "--json"], &["--as-of", "2020-01-01"], &["--as-of", "2026-01-01"]),
        (&["check"], &["--format", "sarif"], &["--format", "json"]),
        (&["report", "--json"], &["--root", "nowhere"], &["--root", "."]),
        (&["facts", "--jsonl"], &["--tree", "nowhere"], &["--tree", "HEAD"]),
        (&["facts", "--jsonl"], &["--detector", "goodfence/2"], &["--detector", "goodfence/2"]),
        (&["impact"], &["--root", "nowhere"], &["--root", "."]),
        (&["init"], &["--root", "nowhere"], &["--root", "."]),
        (&["migrate"], &["--root", "nowhere"], &["--root", "."]),
        (&["doctor"], &["--repo", "nowhere"], &["--repo", "."]),
        (&["bug-report"], &["--command", "check"], &["--command", "report"]),
        (&["bug-report"], &["--exit-code", "1"], &["--exit-code", "2"]),
        (&["review", "pack", "--dry-run"], &["--target", "nowhere"], &["--target", "main"]),
        (&["unity-import"], &["--root", "nowhere"], &["--root", "."]),
        (&["cpp-import", "--unreal"], &["--root", "nowhere"], &["--root", "."]),
        (&["hook", "stop-config"], &["--host", "codex"], &["--host", "claude-code"]),
        (&["lease-check", "--lease", "none.toml"], &["--format", "text"], &["--format", "json"]),
    ] {
        let [once, twice] = [&[command, last].concat()[..], &[command, first, last].concat()].map(|args| repo.goodfence(args));
        let seen = |out: &Output| (out.status.code(), text(&out.stdout), text(&out.stderr));
        assert_eq!(seen(&twice), seen(&once), "{command:?} {first:?} {last:?}");
        assert!(!text(&twice.stderr).contains("only once"), "{command:?} {first:?} {last:?}");
    }
    let hidden = repo.goodfence(&["check", "--target", "work", "--target", "main"]);
    assert_eq!(hidden.status.code(), Some(1), "{}{}", text(&hidden.stdout), text(&hidden.stderr));
    // Equals-attached `--root=D` works on `impact` too.
    let eq = format!("--root={}", repo.root.display());
    let out = repo.goodfence(&["impact", &eq]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

#[test]
fn csharp_warns_once_per_file_and_new_unexplained_namespace() {
    let policy = "[[layers.forbid]]\nid='guard'\nlangs=['csharp']\nfrom=['app/**']\nto=['secret/**']\nreason='Keep it out.'\n";
    for schema in [1, 2] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &format!("{}{policy}", CONFIG.replace("schema=1", &format!("schema={schema}"))));
        if schema == 1 {
            repo.write(".goodfence/baseline.toml", BASELINE);
        }
        repo.write("app/C.cs", "using OldVendor.Api;\nclass C {}\n");
        repo.publish("base");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("app/C.cs", "// shifted\nusing UnknownVendor.Magic;\nusing global::UnknownVendor.Magic;\nusing OldVendor.Api;\nclass C { int value; }\n");
        for mode in [&[][..], &["--ci"]] {
            if !mode.is_empty() {
                repo.commit("add namespace");
            }
            let check = |args: &[&str]| repo.goodfence(&[&["check", "--target", "origin/main"], mode, args].concat());
            let plain = check(&[]);
            let shown = text(&plain.stdout);
            assert_eq!(plain.status.code(), Some(0), "{shown}");
            let out = check(&["--json"]);
            let answer = json(&out.stdout);
            assert_eq!(out.status.code(), Some(0), "{answer}");
            assert_eq!(answer["warn"], 1, "{answer}");
            let rule = "goodfence-csharp-using-unexplained";
            let row = &answer["findings"][0];
            assert_eq!((&row["rule"], &row["severity"], &row["symbol"]), (&rule.into(), &"WARN".into(), &"UnknownVendor.Magic".into()));
            assert!(shown.contains(&format!("WARN {rule} app/C.cs:2 UnknownVendor.Magic")), "{shown}");
            let out = check(&["--format", "sarif"]);
            assert_eq!(out.status.code(), Some(0));
            let log = json(&out.stdout);
            let row = &log["runs"][0]["results"][0];
            assert_eq!((&row["ruleId"], &row["level"]), (&rule.into(), &"warning".into()));
            assert_eq!(row["locations"][0]["physicalLocation"]["region"]["startLine"], 2);
        }
    }
}

#[test]
fn csharp_using_warning_respects_project_and_layer_evidence() {
    let packages = "<ItemGroup><PackageReference Include=\"Newtonsoft.Json\" /></ItemGroup>";
    let policy = "[[layers.forbid]]\nid='guard'\nlangs=['csharp']\nfrom=['app/**']\nto=['secret/**']\nreason='Keep it out.'\n";
    for (using, project_items, extra, destination, stop) in [
        ("Newtonsoft.Json", packages, ("note.txt", ""), "", ""),
        ("Newtonsoft.Json", "", ("Directory.Packages.props", packages), "", ""),
        ("System.Text", "", ("note.txt", ""), "", ""),
        ("Vendor.Sdk", "", ("note.txt", ""), "", ""),
        ("Local.Models", "", ("app/Models.cs", "namespace Local.Models; class Model {}"), "", ""),
        ("App.Daata", "", ("note.txt", ""), "", "goodfence-layer-unresolved"),
        ("Serilog", "", ("note.txt", ""), "to_external=['ns:Serilog']", "goodfence-layer-forbidden"),
    ] {
        let repo = Repo::new();
        let policy = if destination.is_empty() { policy.to_owned() } else { policy.replace("to=['secret/**']", destination) };
        repo.write(".goodfence/config.toml", &format!("{}{policy}[layers.csharp]\nexternal_namespaces=['Vendor']\n", CONFIG.replace("schema=1", "schema=2")));
        repo.write("app/Client.csproj", &format!("<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><RootNamespace>App</RootNamespace></PropertyGroup>{project_items}</Project>"));
        repo.write(extra.0, extra.1);
        repo.publish("base");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("app/C.cs", &format!("using {using};\nclass C {{}}\n"));
        repo.commit("add import");
        for mode in [&[][..], &["--ci"]] {
            let out = repo.goodfence(&[&["check", "--target", "origin/main", "--json"], mode].concat());
            let answer = json(&out.stdout);
            assert_eq!(out.status.code(), Some(i32::from(!stop.is_empty())), "{using}: {answer}");
            assert_eq!(answer["warn"], 0, "{using}: {answer}");
            assert!(stop.is_empty() || answer["findings"].as_array().unwrap().iter().any(|row| row["rule"] == stop && row["severity"] == "HARD FAIL"), "{using}: {answer}");
        }
    }
}

#[test]
fn csharp_without_layer_rules_does_not_parse_for_using_warnings() {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", &CONFIG.replace("schema=1", "schema=2"));
    repo.write("app/Base.cs", "class Base {}\n");
    repo.publish("base");
    repo.git(&["switch", "-q", "-c", "work"]);
    let nested = format!("using UnknownVendor.Magic;\n{}class Deep {{}}\n{}", "#if X\n".repeat(600), "#endif\n".repeat(600));
    repo.write("app/Deep.cs", &nested);
    repo.commit("deep conditionals without csharp layer rules");
    for mode in [&[][..], &["--ci"]] {
        let out = repo.goodfence(&[&["check", "--target", "origin/main", "--json"], mode].concat());
        let answer = json(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "{mode:?}: {answer}");
        assert!(
            !answer["findings"].as_array().unwrap().iter().any(|row| row["rule"] == "goodfence-csharp-using-unexplained"),
            "{mode:?}: {answer}"
        );
    }
}

#[test]
fn csharp_using_warning_names_remedy_and_supports_cpm_scopes_and_edited_renames() {
    let policy = "[[layers.forbid]]\nid='guard'\nlangs=['csharp']\nfrom=['app/**']\nto=['secret/**']\nreason='Keep it out.'\n";
    let cfg = format!("{}{policy}", CONFIG.replace("schema=1", "schema=2"));

    // 1. Warning text and JSON detail name `[layers.csharp] external_namespaces`.
    {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &cfg);
        repo.write("app/Client.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"AWSSDK.S3\" Version=\"3.7.400\" /></ItemGroup></Project>");
        repo.write("app/C.cs", "class C {}\n");
        repo.publish("base");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("app/C.cs", "using Amazon.S3;\nclass C {}\n");
        let plain = repo.goodfence(&["check", "--target", "origin/main"]);
        let shown = text(&plain.stdout);
        assert_eq!(plain.status.code(), Some(0), "{shown}");
        assert!(shown.contains("[layers.csharp] external_namespaces"), "plain missing remedy: {shown}");
        let out = repo.goodfence(&["check", "--target", "origin/main", "--json"]);
        let answer = json(&out.stdout);
        assert_eq!(answer["warn"], 1, "{answer}");
        assert!(answer["findings"][0]["detail"].as_str().unwrap().contains("[layers.csharp] external_namespaces"), "json missing remedy: {answer}");
    }

    // 2. Central Package Management `<PackageVersion>` and `<GlobalPackageReference>` in Directory.Packages.props.
    for (tag, using) in [
        ("<PackageVersion Include=\"Newtonsoft.Json\" Version=\"13.0.3\" />", "Newtonsoft.Json"),
        ("<GlobalPackageReference Include=\"Dapper\" Version=\"2.1.35\" />", "Dapper"),
    ] {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &cfg);
        repo.write("app/Client.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>");
        repo.write("Directory.Packages.props", &format!("<Project><ItemGroup>{tag}</ItemGroup></Project>"));
        repo.publish("base");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("app/C.cs", &format!("using {using};\nclass C {{}}\n"));
        repo.commit("add cpm using");
        for mode in [&[][..], &["--ci"]] {
            let out = repo.goodfence(&[&["check", "--target", "origin/main", "--json"], mode].concat());
            let answer = json(&out.stdout);
            assert_eq!((out.status.code(), answer["warn"].as_u64()), (Some(0), Some(0)), "{tag} {mode:?}: {answer}");
        }
    }

    // 3. Scope key: a nested `using Scoped;` binding Outer.Scoped must not hide a new top-level `using Scoped;`.
    {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &cfg);
        repo.write("app/Scoped.cs", "namespace Outer.Scoped { public class S {} }\n");
        repo.write("app/C.cs", "namespace Outer {\n    using Scoped;\n    using Legacy.Mystery;\n    class C {}\n}\n");
        repo.publish("base");
        repo.git(&["switch", "-q", "-c", "work"]);
        repo.write("app/C.cs", "using Scoped;\n// shifted\nnamespace Outer {\n    using Scoped;\n    using Legacy.Mystery;\n    class C {}\n}\n");
        repo.commit("add top-level Scoped");
        for mode in [&[][..], &["--ci"]] {
            let out = repo.goodfence(&[&["check", "--target", "origin/main", "--json"], mode].concat());
            let answer = json(&out.stdout);
            assert_eq!((out.status.code(), answer["warn"].as_u64()), (Some(0), Some(1)), "scope {mode:?}: {answer}");
            let row = &answer["findings"][0];
            assert_eq!((&row["symbol"], &row["line"]), (&"Scoped".into(), &1.into()), "scope {mode:?}: {answer}");
        }
    }

    // 4. Edited rename: renaming a C# file and appending a comment must not re-warn on old usings,
    // while newly added usings in the renamed file still warn and copies still warn.
    {
        let repo = Repo::new();
        repo.write(".goodfence/config.toml", &cfg);
        let original = "using Missing.Space;\nnamespace App;\npublic class Runner {\n    public int Run() => 1;\n}\n";
        repo.write("app/Old.cs", original);
        repo.publish("base");
        repo.git(&["switch", "-q", "-c", "work"]);
        fs::remove_file(repo.root.join("app/Old.cs")).unwrap();
        repo.write("app/New.cs", &format!("{original}// comment edit\n"));
        repo.commit("rename with comment");
        for mode in [&[][..], &["--ci"]] {
            let out = repo.goodfence(&[&["check", "--target", "origin/main", "--json"], mode].concat());
            let answer = json(&out.stdout);
            assert_eq!((out.status.code(), answer["warn"].as_u64()), (Some(0), Some(0)), "rename+comment {mode:?}: {answer}");
        }
        // Adding a new unexplained using in the renamed file warns only on the new one.
        repo.write("app/New.cs", &format!("using BrandNew.Space;\n{original}// comment edit\n"));
        let out = repo.goodfence(&["check", "--target", "origin/main", "--json"]);
        let answer = json(&out.stdout);
        assert_eq!(answer["warn"], 1, "rename+new: {answer}");
        assert_eq!(answer["findings"][0]["symbol"], "BrandNew.Space", "rename+new: {answer}");
    }
}
