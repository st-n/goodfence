#![forbid(unsafe_code)]
//! A config file that takes over from a watched table, through the shipped CLI and real Git repositories.
#[path = "../src/supervisor/process.rs"]
mod process;

use serde_json::Value;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

const POLICY: [(&str, &str); 2] = [
    (".goodfence/config.toml", "schema = 1\nmode = \"team\"\ntarget = \"main\"\nlanguages = [\"wgsl\"]\n"),
    (".goodfence/baseline.toml", "schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n"),
];

struct Repo(PathBuf);

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
        let _ = fs::remove_dir_all(self.state());
    }
}

impl Repo {
    /// State of the Stop hook, which must not lie in the repository.
    fn state(&self) -> PathBuf {
        let mut path = self.0.clone().into_os_string();
        path.push("-state");
        path.into()
    }

    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("gf-takeover-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let repo = Self(path);
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    fn run(&self, exe: &str, args: &[&str]) -> Output {
        self.run_with(exe, args, "")
    }

    fn run_with(&self, exe: &str, args: &[&str], stdin: &str) -> Output {
        let state = self.state();
        process::command(exe)
            .args(args)
            .current_dir(&self.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.0.join("no-config"))
            .env("GOODFENCE_STATE_DIR", &state)
            .env("XDG_STATE_HOME", &state)
            .env("XDG_CACHE_HOME", &state)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child.stdin.take().unwrap().write_all(stdin.as_bytes())?;
                child.wait_with_output()
            })
            .unwrap()
    }

    fn git(&self, args: &[&str]) {
        let out = self.run("git", args);
        assert!(out.status.success(), "{args:?} {}", String::from_utf8_lossy(&out.stderr));
    }

    fn write(&self, rel: &str, content: &Value) {
        let path = self.0.join(rel);
        let _ = fs::remove_file(&path);
        if content.is_null() {
            return;
        }
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        if let Value::String(text) = content {
            fs::write(&path, text).unwrap();
        } else {
            let _ = fs::remove_dir_all(&path); // `.cargo` can be a link too.
            symlink(content["link"].as_str().unwrap(), &path);
        }
    }

    fn write_all(&self, files: &Value) {
        for (rel, content) in files.as_object().unwrap() {
            self.write(rel, content);
        }
    }

    fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&["-c", "user.name=f", "-c", "user.email=f@example.invalid", "commit", "-q", "--allow-empty", "-m", "c"]);
    }

    /// The verdict of `check` and the files that take over.
    fn check(&self, mode: &[&str]) -> (&'static str, Vec<String>) {
        let args = [&["check", "--json", "--target", "main"], mode].concat();
        let out = self.run(env!("CARGO_BIN_EXE_goodfence"), &args);
        let doc: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
        let findings = doc["findings"].as_array().unwrap();
        assert_eq!(out.status.code(), Some(i32::from(!findings.is_empty())), "{doc}");
        let mut files: Vec<String> = findings
            .iter()
            .filter(|f| f["symbol"] == "config-takeover")
            .map(|f| f["file"].as_str().unwrap().to_owned())
            .collect();
        files.dedup();
        // An uncommitted change is compared with the commit under it, and Python is not switched on. A line says so.
        let general = ["[NOT COMPARED] ", "[NOT JUDGED] "];
        let about_files = |n: &&Value| !general.iter().any(|line| n.as_str().unwrap().starts_with(line));
        let notices = doc["notices"].as_array().unwrap().iter().filter(about_files).count();
        let verdict = match (findings.is_empty(), notices == 0) {
            (false, _) => "block",
            (true, false) => "notice",
            _ => "pass",
        };
        (verdict, files)
    }
}

#[cfg(unix)]
fn symlink(target: &str, path: &Path) {
    std::os::unix::fs::symlink(target, path).unwrap();
}

#[cfg(windows)]
fn symlink(target: &str, path: &Path) {
    std::os::windows::fs::symlink_file(target, path).unwrap();
}

/// Compare every shared case, uncommitted and committed, with what the case expects.
#[cfg(unix)]
#[test]
fn every_case_through_git() {
    let data: Value =
        serde_json::from_slice(include_bytes!("../../tests/parity/contract_vectors.json")).unwrap();
    let (base, cases) = (&data["takeover"]["base"], data["takeover"]["cases"].as_array().unwrap());
    let one = |case: &Value| {
        let name = case[0].as_str().unwrap();
        let repo = Repo::new(name);
        for (rel, text) in POLICY {
            repo.write(rel, &text.into());
        }
        repo.write_all(base);
        repo.write_all(&case[1]);
        repo.commit();
        repo.git(&["checkout", "-q", "-b", "topic"]);
        repo.write_all(&case[2]);
        let live = repo.check(&[]);
        repo.commit();
        let expected: Vec<&str> = case[4].as_array().unwrap().iter().map(|h| h.as_str().unwrap()).collect();
        // Python lets changed settings through if nothing else changes with them. A move changes none.
        let moved = matches!(name, "move-table-equal" | "coverage-move-equal");
        let wanted = if case[3] == "notice" && !moved { "block" } else { case[3].as_str().unwrap() };
        for (mode, (verdict, files)) in [("live", live), ("--ci", repo.check(&["--ci"]))] {
            assert_eq!(verdict, wanted, "{name} {mode}");
            if verdict == "block" {
                assert_eq!(files, expected, "{name} {mode}");
            }
        }
    };
    std::thread::scope(|scope| {
        for part in cases.chunks(cases.len().div_ceil(4)) {
            scope.spawn(move || part.iter().for_each(one));
        }
    });
}

/// The change that brings goodfence into a repository is judged against the tree before it.
#[test]
fn first_policy_change_sees_the_folders_of_the_target() {
    for (rel, expected) in [("src/ruff.toml", vec!["src/ruff.toml"]), ("new/ruff.toml", vec![])] {
        let repo = Repo::new(&format!("first-{}", rel.replace('/', "-")));
        repo.write("pyproject.toml", &"[tool.ruff]\nline-length = 80\n".into());
        repo.write("src/a.py", &"x = 1\n".into());
        repo.commit();
        repo.git(&["checkout", "-q", "-b", "topic"]);
        for (path, text) in POLICY {
            repo.write(path, &text.into());
        }
        repo.write(rel, &"".into());
        repo.write("src/a.py", &"x = 2\n".into());
        repo.commit();
        assert_eq!(repo.check(&["--ci"]).1, expected, "{rel}");
    }
}

/// Someone who sees only the text must learn the table, the file, the reason and the way out.
#[test]
fn text_of_check_and_stop_explains_the_finding() {
    let ruff = "[tool.ruff]\nline-length = 80\n";
    for (name, rel, before, after, reason) in [
        ("new", "ruff.toml", Value::Null, "".into(), "ruff reads ruff.toml, which goes before [tool.ruff] in pyproject.toml"),
        ("gone", "ruff.toml", "".into(), Value::Null, "ruff no longer reads ruff.toml, which goes before [tool.ruff] in pyproject.toml"),
        (
            "cargo",
            ".cargo/config.toml",
            Value::Null,
            "build.warnings = \"allow\"\n".into(),
            "cargo reads .cargo/config.toml, which goes before [lints] in Cargo.toml",
        ),
    ] {
        let repo = Repo::new(&format!("text-{name}"));
        for (path, text) in POLICY {
            repo.write(path, &text.into());
        }
        repo.write("pyproject.toml", &ruff.into());
        repo.write("Cargo.toml", &"[lints.rust]\ndead_code = \"deny\"\n".into());
        repo.write(rel, &before);
        repo.commit();
        repo.git(&["checkout", "-q", "-b", "topic"]);
        repo.write(rel, &after);
        let text = |mode: &[&str]| {
            let out = repo.run(env!("CARGO_BIN_EXE_goodfence"), &[&["check", "--target", "main"], mode].concat());
            String::from_utf8(out.stdout).unwrap()
        };
        let alone = text(&[]);
        repo.write("a.py", &"x = 1\n".into());
        let input = r#"{"session_id":"s","stop_hook_active":false}"#;
        let stop = repo.run_with(env!("CARGO_BIN_EXE_goodfence"), &["hook", "stop", "--host", "codex"], input);
        let stop = String::from_utf8(stop.stdout).unwrap();
        let live = text(&[]);
        repo.commit();
        // A weaker setting that is merged alone would let the code after it through.
        for shown in [alone, live, text(&["--ci"]), stop] {
            for part in ["goodfence-policy-mixed", reason, "an owner looks at them"] {
                assert!(shown.contains(part), "{part:?} is missing in: {shown}");
            }
        }
    }
}

/// A table that moves to its own file with the same settings passes together with code, and one notice says so.
#[test]
fn moved_table_with_equal_settings_passes_with_one_notice() {
    let repo = Repo::new("moved");
    for (path, text) in POLICY {
        repo.write(path, &text.into());
    }
    repo.write("pyproject.toml", &"[project]\nname = \"p\"\n[tool.ruff.lint]\nselect = [\"F\"]\n".into());
    repo.write("src/deep/a.py", &"x = 1\n".into());
    repo.commit();
    repo.git(&["checkout", "-q", "-b", "topic"]);
    repo.write("pyproject.toml", &"[project]\nname = \"p\"\n".into());
    repo.write("ruff.toml", &"# why\nlint = { select = ['F'] }\n".into());
    repo.write("src/deep/a.py", &"x = 2\n".into());
    repo.commit();
    let out = repo.run(env!("CARGO_BIN_EXE_goodfence"), &["check", "--ci", "--target", "main"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{text}");
    let notice = "[OWNER REVIEW REQUIRED] [tool.ruff] moved from pyproject.toml to ruff.toml; with the same settings\n";
    assert_eq!(text.matches("OWNER REVIEW").count(), 1, "{text}");
    assert!(text.contains(notice), "{text}");
}

/// The answer to a change of `files` on a branch, under a policy of version 2.
fn answer(name: &str, before: &[(&str, &str)], after: &[(&str, &str)]) -> (Option<i32>, String) {
    let repo = Repo::new(name);
    repo.write(POLICY[0].0, &"schema = 2\nlanguages = [\"wgsl\"]\n".into());
    before.iter().for_each(|(path, text)| repo.write(path, &(*text).into()));
    repo.commit();
    repo.git(&["checkout", "-q", "-b", "topic"]);
    after.iter().for_each(|(path, text)| repo.write(path, &(*text).into()));
    repo.commit();
    let out = repo.run(env!("CARGO_BIN_EXE_goodfence"), &["check", "--ci", "--target", "main"]);
    (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

#[test]
fn a_broken_file_beside_a_table_can_be_repaired_and_a_loosening_is_still_found() {
    const TABLE: (&str, &str) = ("pyproject.toml", "[tool.ruff]\nline-length = 9\n");
    const LINTS: (&str, &str) = ("Cargo.toml", "[package]\nname = \"a\"\n[lints.rust]\ndead_code = \"deny\"\n");
    const CARGO: &str = ".cargo/config.toml";
    for (name, beside, path, broken, after, code) in [
        ("ruff-repaired", TABLE, "ruff.toml", "line-length = \n", "line-length = 9\n", 0),
        ("ruff-broken", TABLE, "ruff.toml", "line-length = 9\n", "line-length = \n", 1),
        ("ruff-other", TABLE, "ruff.toml", "a = \nline-length = 9\n", "line-length = 99\n", 0),
        ("cargo-repaired", LINTS, CARGO, "[build\n", "[term]\nquiet = true\n", 0),
        ("cargo-loosened", LINTS, CARGO, "[build\n", "[build]\nrustflags = [\"-A\", \"dead_code\"]\n", 1),
        ("cargo-broken", LINTS, CARGO, "[term]\nquiet = true\n", "[term\n", 1),
    ] {
        let (exit, text) = answer(name, &[beside, (path, broken)], &[(path, after)]);
        assert_eq!(exit, Some(code), "{name}: {text}");
    }
}

/// What the tool finds by its name is watched later too, and so is what such a file only names or leads to.
#[test]
fn settings_that_moved_are_watched_where_they_are_now() {
    let table = [("pyproject.toml", "[project]\nname = \"p\"\n[tool.ruff.lint]\nselect = [\"F\"]\n")];
    let bare = ("pyproject.toml", "[project]\nname = \"p\"\n");
    let own = ("ruff.toml", "[lint]\nselect = [\"F\"]\n");
    let (exit, text) = answer("moved-own", &table, &[bare, own]);
    assert!(exit == Some(0) && text.contains("to ruff.toml; with the same settings\n"), "{text}");
    let (exit, text) = answer("moved-named", &table, &[bare, ("ruff.toml", "extend = \"conf/a.toml\"\n"), ("conf/a.toml", own.1)]);
    assert!(exit == Some(0) && text.contains("to conf/a.toml; with the same settings\n"), "{text}");
    for (name, before, code) in [("later-own", vec![bare, own], 1), ("later-named", vec![bare, ("ruff.toml", "extend = \"r.toml\"\n"), ("r.toml", own.1)], 1)] {
        let last = before.last().unwrap().0;
        let (exit, text) = answer(name, &before, &[(last, "[lint]\nselect = []\n")]);
        assert_eq!(exit, Some(code), "{name}: {text}");
    }
}
