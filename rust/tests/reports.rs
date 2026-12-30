#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! `goodfence report` and `goodfence bug-report`.

#[path = "support/repo.rs"]
mod support;

use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::Path, process::Output};
use support::{BASELINE, CONFIG, Repo, text};

fn answer(out: &Output, code: i32) -> String {
    assert_eq!(out.status.code(), Some(code), "{}{}", text(&out.stdout), text(&out.stderr));
    text(&out.stdout)
}

/// The report between the first line, which names its digest, and the link.
fn bundle(out: &Output) -> Value {
    serde_json::from_str(answer(out, 0).lines().nth(1).unwrap()).unwrap()
}

/// Names in the recorded answers of 0.18.0, and those that were decided since.
fn recorded_rules() -> BTreeSet<String> {
    let mut rules = BTreeSet::new();
    for entry in fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/golden/cases")).unwrap() {
        for line in fs::read_to_string(entry.unwrap().path()).unwrap().lines() {
            let rest = ["HARD FAIL ", "WARN ", "NOTICE "].iter().find_map(|severity| line.strip_prefix(severity));
            rules.extend(rest.and_then(|rest| rest.split(' ').next()).filter(|name| name.starts_with("goodfence-")).map(str::to_owned));
        }
    }
    rules
}

#[test]
fn bug_report_takes_every_recorded_rule_as_it_is_printed_and_in_the_short_form() {
    let repo = Repo::new();
    let rules = recorded_rules();
    assert!(rules.len() > 45, "{rules:?}");
    for some in rules.iter().collect::<Vec<_>>().chunks(20) {
        let ask = |cut: &str| {
            let names: Vec<String> = some.iter().map(|name| format!("--rule={}", name.strip_prefix(cut).unwrap_or(name))).collect();
            bundle(&repo.goodfence(&[&["bug-report"][..], &names.iter().map(String::as_str).collect::<Vec<_>>()].concat()))
        };
        assert_eq!(ask("")["rules"], json!(some));
        assert_eq!(ask("goodfence-")["rules"], json!(some));
    }
}

#[test]
fn bug_report_holds_closed_values_and_no_name_of_the_project() {
    let repo = Repo::new();
    repo.write("secret-project.py", "x = 1\n");
    let args = ["bug-report", "--command", "check", "--exit-code", "1", "--rule", "goodfence-clone-new", "--repro", "secret-project.py"];
    let out = repo.goodfence(&args);
    let report = bundle(&out);
    let keys: BTreeSet<&str> = report.as_object().unwrap().keys().map(String::as_str).collect();
    let all = ["arch", "command", "engine", "error_class", "exit_code", "frames", "os", "os_major", "python", "repro_sha256", "rules", "schema", "version"];
    assert_eq!(keys, BTreeSet::from(all));
    assert_eq!((&report["schema"], &report["command"], &report["exit_code"]), (&json!("goodfence-bug/1"), &json!("check"), &json!(1)));
    assert_eq!(report["repro_sha256"], "9e26bf369911c45c243c684147b23fc9e1dcfcf257d299a1c632016a6fcd33f4");
    let said = answer(&out, 0);
    assert!(!said.contains("secret-project") && said.contains("https://github.com/st-n/goodfence/issues/new?title=bug-report%3A%20check%20exit%201%20other&body="));
    assert!(said.contains("sent nothing"));
    assert_eq!(bundle(&repo.goodfence(&["bug-report", "--command", "my-private-tool"]))["command"], "other");
}

#[test]
fn bug_report_says_why_it_refuses() {
    let repo = Repo::new();
    for (args, why) in [
        (&["--rule", "clone-old"][..], "is no rule"),
        (&["--rule"], "the value is missing"),
        (&["--exit-code", "256"], "0 to 255"),
        (&["--repro", "nowhere"], "no regular file"),
        (&["--repro", "."], "`--repro`"),
        (&["--crash"], "no crash report"),
        (&["--crash", "--rule", "clone-new"], "not allowed with argument"),
        (&["--nonsense"], "unrecognized arguments"),
    ] {
        let out = repo.goodfence(&[&["bug-report"], args].concat());
        assert!(answer(&out, 2).is_empty() && text(&out.stderr).contains(why), "{args:?}: {}", text(&out.stderr));
    }
}

#[cfg(unix)]
#[test]
fn a_saved_crash_is_shown_only_from_a_private_file_with_closed_values() {
    use std::os::unix::fs::PermissionsExt;
    let repo = Repo::new();
    let state = repo.root.parent().unwrap().join("state");
    let folder = state.join("bug-report");
    let file = folder.join("crash.json");
    fs::create_dir_all(&folder).unwrap();
    let allow = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    allow(&state, 0o700);
    allow(&folder, 0o700);
    // As 0.18.0 left it, with the short name of a rule.
    let saved = json!({"schema": "goodfence-bug/1", "version": "0.18.0", "engine": "python", "os": "linux", "os_major": "7", "arch": "x86_64",
        "python": "3.14.0", "command": "check", "exit_code": 2, "rules": ["clone-new"], "error_class": "ValueError",
        "frames": ["external", "goodfence.cli:<module>:12"], "repro_sha256": null});
    let show = |value: &Value, mode| {
        fs::write(&file, value.to_string()).unwrap();
        allow(&file, mode);
        repo.goodfence(&["bug-report", "--crash"])
    };
    let mut named = saved.clone();
    named["rules"] = json!(["goodfence-clone-new"]);
    assert_eq!(bundle(&show(&saved, 0o600)), named);
    answer(&show(&saved, 0o644), 2);
    for (key, value) in [
        ("frames", json!(["/srv/x/secret.py:1"])), ("rules", json!(["made-up"])), ("extra", json!(1)), ("exit_code", json!("2")),
        ("command", json!("my-tool")), ("os", json!("Linux at home")), ("repro_sha256", json!("abc")), ("error_class", json!("a b")),
    ] {
        let mut edited = saved.clone();
        edited[key] = value;
        let out = show(&edited, 0o600);
        assert!(answer(&out, 2).is_empty() && text(&out.stderr).contains("is no report of goodfence"), "{key}: {}", text(&out.stderr));
    }
}

const RULES: &str = "[[layers.forbid]]\nid='core'\nlangs=['python']\nfrom=['core/**', 'gone/**']\nto=['app/**']\nwaivable=true\nreason='Core stands alone.'\n";

/// Three forbidden imports: one that the baseline permits, one with a waiver, one that is open.
fn layered() -> Repo {
    let repo = Repo::new();
    let edge = |source: &str| format!("[\"core\",\"python\",\"core/{source}.py\",\"path\",\"app/x.py\"]");
    repo.write("app/__init__.py", "");
    repo.write("app/x.py", "a = 1\n");
    repo.write("core/__init__.py", "");
    for name in ["known", "waived", "open"] {
        repo.write(&format!("core/{name}.py"), "import app.x\n");
    }
    repo.write(".goodfence/config.toml", &format!("{CONFIG}{RULES}"));
    let row = |source: &str| format!("[[layer_edge]]\nrule='core'\nlang='python'\nsource='core/{source}.py'\nkind='path'\ntarget='app/x.py'\n");
    repo.write(".goodfence/baseline.toml", &format!("{BASELINE}{}{}", row("known"), row("deleted")));
    let waiver = format!("schema=1\n[[waiver]]\nid='W'\nrule='goodfence-layer-forbidden'\nsymbol='{}'\nreason='Soon.'\nexpires='2099-01-01'\n", edge("waived"));
    repo.write(".goodfence/waivers.toml", &waiver);
    repo.publish("a policy");
    repo
}

/// The same files under a policy without a layer rule.
fn plain() -> Repo {
    let repo = layered();
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    fs::remove_file(repo.root.join(".goodfence/waivers.toml")).unwrap();
    repo
}

#[test]
fn report_says_for_each_edge_what_permits_it() {
    let repo = layered();
    let report: Value = serde_json::from_str(&answer(&repo.goodfence(&["report", "--json"]), 0)).unwrap();
    let layers = &report["layers"];
    assert_eq!((&layers["status"], &report["files_by_lang"]), (&json!("complete"), &json!({"python": 6})));
    let rule = &layers["rules"][0];
    let coverage: Vec<_> = rule["edges"].as_array().unwrap().iter().map(|edge| (edge["key"][2].as_str().unwrap(), edge["coverage"].as_str().unwrap())).collect();
    assert_eq!(coverage, [("core/known.py", "baseline"), ("core/open.py", "new"), ("core/waived.py", "waiver")]);
    assert_eq!(rule["edges"][0]["sites"][0]["line"], 1);
    assert_eq!((&rule["stale_keys"][0][2], &rule["unmatched_selectors"]), (&json!("core/deleted.py"), &json!(["gone/**"])));

    let said = answer(&repo.goodfence(&["report"]), 0);
    for line in ["  Files scanned (6): python=6", "      from selector gone/** matched no files", "      to selector app/** matched files",
        "      stale [\"core\",\"python\",\"core/deleted.py\",\"path\",\"app/x.py\"]", "        core/open.py:1 at offset 0 (py-import, python-import-name)"] {
        assert!(said.lines().any(|l| l == line), "{line}\n{said}");
    }

    // What it prints is what the policy needs: the open edge and the one that is permitted already, not the waived one.
    let rows = answer(&repo.goodfence(&["report", "--layer-baseline"]), 0);
    let sources: Vec<_> = rows.lines().filter(|line| line.starts_with("source")).collect();
    assert_eq!(sources, ["source = \"core/known.py\"", "source = \"core/open.py\""]);
    repo.write(".goodfence/baseline.toml", &format!("{BASELINE}{rows}"));
    let report: Value = serde_json::from_str(&answer(&repo.goodfence(&["report", "--json"]), 0)).unwrap();
    assert!(report["layers"]["rules"][0]["edges"].as_array().unwrap().iter().all(|edge| edge["coverage"] != "new"));
}

/// Version 2 stores no exception. What an older policy left in the folder permits nothing.
#[test]
fn a_report_under_version_2_knows_no_stored_exception() {
    let repo = layered();
    let config = CONFIG.replace("schema=1", "schema=2");
    repo.write(".goodfence/config.toml", &format!("{config}{}", RULES.replace("waivable=true\n", "")));
    let report: Value = serde_json::from_str(&answer(&repo.goodfence(&["report", "--json"]), 0)).unwrap();
    let rule = &report["layers"]["rules"][0];
    let edges: Vec<_> = rule["edges"].as_array().unwrap().iter().map(|edge| edge["coverage"].as_str().unwrap()).collect();
    assert_eq!((edges, &rule["stale_keys"]), (vec!["new"; 3], &json!([])), "{rule}");
    let rows = repo.goodfence(&["report", "--layer-baseline"]);
    assert!(answer(&rows, 2).is_empty() && text(&rows.stderr).contains("version 2 has no rows"), "{}", text(&rows.stderr));
}

#[test]
fn report_counts_what_each_rule_looked_at() {
    let repo = layered();
    repo.write("core/known.py", "import app.x\nimport os\nfrom . import nothing\n");
    let report: Value = serde_json::from_str(&answer(&repo.goodfence(&["report", "--json"]), 0)).unwrap();
    let rule = &report["layers"]["rules"][0];
    let counts = ["source_count", "reference_count", "unresolved_reference_count"].map(|key| rule[key].as_u64());
    assert_eq!(counts, [Some(4), Some(5), Some(0)], "{rule}");
    assert!(rule["owners_seen"].as_array().unwrap().contains(&json!(["external", "os"])), "{rule}");
}

#[test]
fn a_report_about_unreadable_input_exits_1_and_exports_nothing() {
    let repo = layered();
    repo.write("core/broken.py", "import (\n");
    let report: Value = serde_json::from_str(&answer(&repo.goodfence(&["report", "--json"]), 1)).unwrap();
    assert_eq!(report["layers"]["status"], "invalid");
    assert_eq!(report["layers"]["integrity"][0]["file"], "core/broken.py");
    assert_eq!(report["layers"]["rules"][0]["stale_keys"], json!([]));
    let out = repo.goodfence(&["report", "--layer-baseline"]);
    assert!(answer(&out, 1).is_empty() && text(&out.stderr).contains("core/broken.py"));
}

#[test]
fn a_report_that_is_refused_says_so_in_json_too() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.publish("code");
    for (args, why) in [
        (&["--nonsense"][..], "unrecognized arguments"),
        (&["--langs", "python"], "`languages`"),
        (&["--root", "nowhere"], ""),
        (&["--root"], "the value is missing"),
    ] {
        let refusal: Value = serde_json::from_str(&answer(&repo.goodfence(&[&["report"], args, &["--json"]].concat()), 2)).unwrap();
        assert!(refusal["ok"] == false && refusal["error"].as_str().unwrap().contains(why), "{refusal}");
        assert!(answer(&repo.goodfence(&[&["report"], args].concat()), 2).is_empty());
    }
    assert!(text(&repo.goodfence(&["report", "--json", "--layer-baseline"]).stderr).contains("not allowed with argument"));
}

#[cfg(unix)]
mod missing {
    use super::*;
    use std::{ffi::OsStr, os::unix::{ffi::OsStrExt, fs::PermissionsExt}};

    /// Asks for all three forms of the report. Each has to end with 2, to print no numbers and to name `file`.
    fn refused(repo: &Repo, file: &str) {
        for form in [&["report"][..], &["report", "--json"], &["report", "--layer-baseline"]] {
            let out = repo.goodfence(form);
            let said = answer(&out, 2);
            assert!(!said.contains("total_files") && !said.contains("Files scanned") && !said.contains("[[layer_edge]]"), "{form:?}: {said}");
            assert!(text(&out.stderr).contains(file), "{form:?}: {}", text(&out.stderr));
        }
    }

    fn close(repo: &Repo, path: &str, mode: u32) {
        fs::set_permissions(repo.root.join(path), fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn there_is_no_report_without_a_file_or_a_folder_that_cannot_be_read() {
        for repo in [layered(), plain()] {
            repo.write("core/deep/new.py", "import app.x\n");
            for (path, open) in [("core/deep/new.py", 0o644), ("core/deep", 0o755), ("core/open.py", 0o644)] {
                close(&repo, path, 0);
                refused(&repo, path);
                close(&repo, path, open);
            }
            answer(&repo.goodfence(&["report"]), 0);
            // macOS stores no name that is not UTF-8, so no work tree there can hold such a file.
            let odd = fs::write(repo.root.join(OsStr::from_bytes(b"core/caf\xe9.py")), "import app.x\n");
            assert_eq!(odd.is_ok(), cfg!(not(target_os = "macos")), "{odd:?}");
            if odd.is_ok() {
                refused(&repo, "is not UTF-8");
            }
        }
    }

    #[test]
    fn a_file_that_the_policy_leaves_out_and_another_repository_are_not_missing() {
        let repo = layered();
        repo.write(".goodfence/config.toml", &format!("{CONFIG}exclude_dirs=['.git', 'private']\n{RULES}"));
        repo.write("private/a.py", "x = 1\n");
        repo.write("other/a.py", "x = 1\n");
        repo.git(&["init", "-q", "other"]);
        close(&repo, "private", 0);
        assert!(answer(&repo.goodfence(&["report"]), 0).contains("Files scanned (6)"));
        close(&repo, "private", 0o755);
    }
}

#[test]
fn a_report_names_what_it_read_only_in_part_and_what_it_did_not_look_at() {
    let repo = plain();
    let whole: Value = serde_json::from_str(&answer(&repo.goodfence(&["report", "--json"]), 0)).unwrap();
    assert_eq!(whole.get("read_in_part"), None);
    assert_eq!(whole.get("notices"), None);
    repo.write("core/broken.py", "import (\n");
    repo.write("tool.lua", "print(1)\n");
    repo.write(".goodfence/config.toml", "schema = 2\ntarget = \"origin/main\"\nlanguages = [\"python\"]\n");
    repo.write("b.rs", "fn main() {}\n");
    #[cfg(unix)]
    std::os::unix::fs::symlink("missing.py", repo.root.join("sym_\u{e9}.py")).unwrap();
    let out = repo.goodfence(&["report", "--json"]);
    assert!(out.stdout.is_ascii());
    let report: Value = serde_json::from_str(&answer(&out, 0)).unwrap();
    assert_eq!(report["read_in_part"][0]["file"], "core/broken.py");
    assert!(text(&out.stderr).contains("Lua (1 file)"), "{}", text(&out.stderr));
    let notices: Vec<&str> = report["notices"].as_array().unwrap().iter().map(|n| n.as_str().unwrap()).collect();
    assert!(notices.iter().any(|n| n.contains("Lua (1 file)")), "{notices:?}");
    assert!(notices.iter().any(|n| n.contains("Rust (1 file)")), "{notices:?}");
    #[cfg(unix)]
    assert!(notices.iter().any(|n| n.contains("sym_\u{e9}.py")), "{notices:?}");
    let said = answer(&repo.goodfence(&["report"]), 0);
    assert!(said.contains("Read only in part") && said.contains("    - core/broken.py:1: parsing skipped"), "{said}");
}

#[test]
fn a_variable_with_a_word_of_every_report_stops_no_report_but_a_secret_does() {
    let repo = Repo::new();
    let args = ["bug-report", "--command", "check", "--rule", "goodfence-clone-new", "--repro", "a.py"];
    repo.write("a.py", "x = 1\n");
    for word in ["goodfence", "goodfence-bug/1", " goodfence ", "goodfence-clone-new"] {
        bundle(&repo.goodfence_with(&args, "VIRTUAL_ENV_PROMPT", word));
    }
    let digest = bundle(&repo.goodfence(&args))["repro_sha256"].as_str().unwrap()[..20].to_owned();
    assert!(answer(&repo.goodfence_with(&args, "TOKEN", &digest), 2).is_empty());
}

/// A crash that is kept has to stay until somebody has seen it.
#[cfg(target_os = "linux")]
#[test]
fn output_that_nobody_can_take_does_not_replace_the_report_of_a_crash() {
    let repo = Repo::new();
    // Without a commit, no crash is kept at all.
    repo.write("a.py", "x = 1\n");
    repo.commit("code");
    let file = repo.root.parent().unwrap().join("state/bug-report/crash.json");
    for args in [&["--help"][..], &["report", "--help"], &["--version"]] {
        let full = fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_goodfence"));
        command.args(args).current_dir(&repo.root).env("GOODFENCE_STATE_DIR", repo.root.parent().unwrap().join("state"));
        assert!(!command.stdout(full).stderr(std::process::Stdio::null()).status().unwrap().success());
        assert!(!file.exists(), "{args:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn help_that_nobody_can_take_is_a_failure_and_no_crash() {
    for command in ["report", "bug-report"] {
        let full = fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
        let out = std::process::Command::new(std::env::var("GOODFENCE_TEST_BIN").unwrap_or(env!("CARGO_BIN_EXE_goodfence").into()))
            .args([command, "--help"]).stdout(full).stderr(std::process::Stdio::piped()).output().unwrap();
        assert!(out.status.code() == Some(2) && !text(&out.stderr).contains("panicked"), "{:?}", text(&out.stderr));
    }
}

#[test]
fn a_repository_without_a_commit_has_a_report_and_no_check() {
    let repo = Repo::new();
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write(".gitignore", "made/\n");
    repo.write("made/a.py", "x = 1\n");
    repo.write("a.py", "x = 1\n");
    // First without an index, then with one.
    for _ in 0..2 {
        assert!(answer(&repo.goodfence(&["report"]), 0).contains("Files scanned (1): python=1"));
        let out = repo.goodfence(&["check", "--target", "HEAD"]);
        assert!(answer(&out, 2).is_empty() && text(&out.stderr).contains("there is no commit yet"), "{}", text(&out.stderr));
        repo.git(&["add", "-A"]);
    }
}

fn run_in(dir: &Path, state: &Path, args: &[&str]) -> Output {
    let bin = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
    std::process::Command::new(bin)
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GOODFENCE_STATE_DIR", state)
        .output()
        .unwrap()
}

#[test]
fn report_finds_project_from_subfolder_and_parent_dir_root_works() {
    let repo = layered();
    repo.write(".goodfence/config.toml", &format!("{CONFIG}exclude_dirs = [\".git\", \"gen\"]\n{RULES}"));
    repo.write("gen/ignored.py", "x = 1\n");
    repo.publish("with excluded dir");
    let state = repo.root.parent().unwrap().join("state");
    let top_report = answer(&repo.goodfence(&["report", "--json"]), 0);
    let sub_report = answer(&run_in(&repo.root.join("gen"), &state, &["report", "--json"]), 0);
    assert_eq!(sub_report, top_report);
    assert!(!sub_report.contains("gen/ignored.py"));
    assert!(sub_report.contains("\"layers\""));

    let top_check = answer(&repo.goodfence(&["check"]), 0);
    let top_facts = answer(&repo.goodfence(&["facts", "--jsonl"]), 0);
    assert_eq!(answer(&run_in(&repo.root.join("gen"), &state, &["report", "--json", "--root", ".."]), 0), top_report);
    assert_eq!(answer(&run_in(&repo.root.join("gen"), &state, &["check", "--root", ".."]), 0), top_check);
    assert_eq!(answer(&run_in(&repo.root.join("gen"), &state, &["facts", "--jsonl", "--root", ".."]), 0), top_facts);

    // A folder with a policy and no repository of its own is no part of the one around it. A report needs none, a check does.
    repo.write("copy/.goodfence/config.toml", CONFIG);
    repo.write("copy/own.py", "import os  # noqa: F401\n");
    let own = answer(&run_in(&repo.root.join("copy"), &state, &["report", "--json"]), 0);
    assert!(own.contains("own.py") && !own.contains("\"layers\"") && own != top_report, "{own}");
    let out = run_in(&repo.root.join("copy"), &state, &["check"]);
    assert_eq!(out.status.code(), Some(2), "{}{}", text(&out.stdout), text(&out.stderr));

    #[cfg(unix)]
    {
        let other = repo.root.parent().unwrap().join("other/sub");
        fs::create_dir_all(&other).unwrap();
        std::os::unix::fs::symlink(&other, repo.root.join("link")).unwrap();
        let out = run_in(&repo.root, &state, &["check", "--root", "link/.."]);
        assert_eq!(out.status.code(), Some(2), "{}{}", text(&out.stdout), text(&out.stderr));
    }
}

#[test]
fn bug_report_takes_codes_printed_by_commands() {
    let repo = Repo::new();
    repo.write("a.py", "x = 1\n");
    repo.commit("code");
    let err_out = repo.goodfence(&["check"]);
    assert_eq!(err_out.status.code(), Some(2));
    let stderr = text(&err_out.stderr);
    let code = stderr.split("goodfence check: ").nth(1).and_then(|s| s.split(':').next()).unwrap();
    assert_eq!(code, "goodfence-target-missing", "{stderr}");
    for name in [code, "target-missing", "goodfence-unsupported-native", "unsupported-native", "goodfence-target-invalid", "goodfence-approval", "approval"] {
        let rep = bundle(&repo.goodfence(&["bug-report", "--rule", name]));
        let want = if name.starts_with("goodfence-") { name.to_owned() } else { format!("goodfence-{name}") };
        assert_eq!(rep["rules"], json!([want]), "{name}");
    }
    let src = Repo::new();
    src.write("a.py", "x = 1\n");
    src.publish("first");
    src.write("b.py", "y = 2\n");
    src.commit("second");
    let shallow = src.root.parent().unwrap().join("shallow-bug");
    src.git(&["clone", "-q", "--depth=1", &format!("file://{}", src.root.display()), shallow.to_str().unwrap()]);
    let git_shallow = |args: &[&str]| {
        assert!(std::process::Command::new("git").args(args).current_dir(&shallow).status().unwrap().success());
    };
    git_shallow(&["symbolic-ref", "--delete", "refs/remotes/origin/HEAD"]);
    git_shallow(&["update-ref", "-d", "refs/remotes/origin/main"]);
    let state = src.root.parent().unwrap().join("state");
    let shallow_err = run_in(&shallow, &state, &["check"]);
    assert_eq!(shallow_err.status.code(), Some(2));
    let shallow_msg = text(&shallow_err.stderr);
    let shallow_code = shallow_msg.split("goodfence check: ").nth(1).and_then(|s| s.split(':').next()).unwrap();
    assert_eq!(shallow_code, "goodfence-object-missing", "{shallow_msg}");
    for name in [shallow_code, "object-missing"] {
        let rep = bundle(&repo.goodfence(&["bug-report", "--rule", name]));
        assert_eq!(rep["rules"], json!(["goodfence-object-missing"]), "{name}");
    }
    for bad in ["made-up", "goodfence-Target-Missing", "src/secret.py"] {
        let out = repo.goodfence(&["bug-report", "--rule", bad]);
        assert!(answer(&out, 2).is_empty() && text(&out.stderr).contains("is no rule"), "{bad}: {}", text(&out.stderr));
    }
}
