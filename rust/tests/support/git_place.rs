//! A repository with the settings of the machine and of the user in files of the test, and the three ways to ask for a
//! verdict. Runs on every system.
#![allow(dead_code, clippy::disallowed_methods)] // Each test program uses its own part, and drives the real Git.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

pub const CONFIG: &str = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n";
pub const BASELINE: &str = "schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n";
pub const TEST: &str = "def test_demo():\n    assert True\n";
pub const SKIP: &str = "import pytest\n@pytest.mark.skip()\ndef test_demo():\n    assert True\n";
pub const SECRET: &str = "hunter2";

pub struct Place {
    pub root: PathBuf,
    pub env: Vec<(&'static str, String)>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// `repo` on the branch `topic`, one commit after `origin/main`, with a clean policy and an old skip.
pub fn place_with(init: &[&str]) -> Place {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let name = format!("gf-git-settings-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    let root = std::env::temp_dir().canonicalize().unwrap().join(name);
    // Git for Windows does not take the long form of a path everywhere.
    let root = PathBuf::from(root.to_str().unwrap().trim_start_matches(r"\\?\"));
    fs::create_dir_all(root.join("home")).unwrap();
    fs::create_dir_all(root.join("repo")).unwrap();
    fs::write(root.join("system"), "").unwrap();
    let mut place = Place { root, env: Vec::new() };
    place.env.push(("GIT_CONFIG_SYSTEM", place.at("system")));
    place.git(&[&["init", "-q", "-b", "main"], init].concat());
    place.git(&["remote", "add", "origin", "../none"]);
    place.write(".goodfence/config.toml", CONFIG);
    place.write(".goodfence/baseline.toml", BASELINE);
    place.write("tests/test_a.py", TEST);
    place.write("tests/test_old.py", SKIP);
    place.write("docs/deep/notes.md", "x\n");
    place.commit("start");
    place.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    place.git(&["switch", "-qc", "topic"]);
    place.write("readme", "x\n");
    place.commit("topic");
    place
}

pub fn place() -> Place {
    place_with(&[])
}

/// A child writes the program. If this process did, whatever another test starts at that moment would hold the file open
/// for writing too, and nobody could start it.
pub fn write_exec(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let write = r#"printf %s "$2" > "$1" && chmod 755 "$1""#;
    assert!(Command::new("/bin/sh").args(["-c", write, "sh"]).arg(path).arg(body).status().unwrap().success());
}

impl Place {
    /// With `/`, as Git writes a path in its settings on every system.
    pub fn at(&self, path: &str) -> String {
        self.root.join(path).to_str().unwrap().replace('\\', "/")
    }

    pub fn command(&self, program: &str, dir: &str, args: &[&str]) -> Command {
        let mut command = Command::new(program);
        command.args(args).current_dir(self.root.join(dir));
        for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("GIT_") || name.starts_with("XDG_")) {
            command.env_remove(name);
        }
        command.env("HOME", self.root.join("home")).env("USERPROFILE", self.root.join("home"));
        command.env("GOODFENCE_NO_LOCAL_METRICS", "1").env("GOODFENCE_STATE_DIR", self.root.join("state"));
        command.envs(self.env.iter().map(|(k, v)| (k, v)));
        command
    }

    pub fn git_in(&self, dir: &str, args: &[&str]) -> String {
        let who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "protocol.file.allow=always"];
        let out = self.command("git", dir, &[&who, args].concat()).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
    }

    pub fn git(&self, args: &[&str]) -> String {
        self.git_in("repo", args)
    }

    pub fn write(&self, path: &str, text: &str) {
        let path = self.root.join("repo").join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    pub fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", message]);
    }

    pub fn run(&self, dir: &str, args: &[&str]) -> (i32, String) {
        let out = self.command(env!("CARGO_BIN_EXE_goodfence"), dir, args).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(!text.contains(SECRET), "a login is in the output: {text}");
        (out.status.code().unwrap(), text)
    }

    pub fn live(&self) -> (i32, String) {
        self.run("repo", &["check", "--no-cache"])
    }

    pub fn ci(&self) -> (i32, String) {
        self.run("repo", &["check", "--no-cache", "--ci", "--target", "origin/main"])
    }

    pub fn pre_push(&self) -> (i32, String) {
        self.run("repo", &["hook", "pre-push", "--head"])
    }

    /// All three ways to ask pass, and all three find a new skip.
    #[track_caller]
    pub fn judged(&self, state: &str) {
        for (code, text) in [self.live(), self.ci(), self.pre_push()] {
            assert_eq!(code, 0, "{state}: {text}");
        }
        self.write("tests/test_a.py", SKIP);
        self.finds("tests/test_a.py", self.live());
        self.commit("skip");
        self.finds("tests/test_a.py", self.ci());
        let (code, text) = self.pre_push();
        assert!(code == 1 && text.contains("goodfence-test-skip-added"), "{state}: {code} {text}");
    }

    #[track_caller]
    pub fn finds(&self, path: &str, (code, text): (i32, String)) {
        assert!(code == 1 && text.contains(&format!("goodfence-test-skip-added {path}")), "{path}: {code} {text}");
    }

    /// Turns the line ends of a file and loosens the policy. The check blocks if, and only if, Git calls the file changed.
    #[track_caller]
    pub fn converts(&self, expected: bool) {
        // The looser policy stands alone, so that only the line ends can make it a mixed change.
        self.git(&["update-ref", "refs/remotes/origin/main", "topic"]);
        self.write("tests/test_old.py", &SKIP.replace('\n', "\r\n"));
        self.write(".goodfence/config.toml", &format!("{CONFIG}exclude_dirs = [\"generated\"]\n"));
        assert_eq!(self.git(&["diff", "--name-only", "tests"]).is_empty(), expected, "Git");
        let (code, text) = self.live();
        assert_eq!(code == 0, expected, "{text}");
        self.write("tests/test_old.py", SKIP);
        self.write(".goodfence/config.toml", CONFIG);
        self.git(&["update-ref", "refs/remotes/origin/main", "topic~1"]);
    }

    pub fn system(&self, text: &str) {
        fs::write(self.root.join("system"), text).unwrap();
    }

    pub fn home(&self, text: &str) {
        fs::write(self.root.join("home/.gitconfig"), text).unwrap();
    }
}

/// Whether the installed Git can store refs in tables. It came with version 2.45.
pub fn knows_reftable(place: &Place) -> bool {
    place.command("git", "", &["init", "-q", "--ref-format=reftable", "probe"]).output().unwrap().status.success()
}
