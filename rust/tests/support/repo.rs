//! A repository with a server branch, driven by the real binary and Git. Shared by the tests of the first day.
#![allow(dead_code)] // Each test program uses its own part.

use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_goodfence");
pub const CONFIG: &str = "schema=1\nmode='team'\ntarget='origin/main'\nlanguages='auto'\n";
pub const BASELINE: &str = "schema=1\ndetector='goodfence/2'\n";
/// The YAML reader of the gate refuses merge keys, and so does GitHub.
pub const ANCHORS: &str = "on: push\njobs:\n  a: &a\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n  b:\n    <<: *a\n";

static NEXT: AtomicU32 = AtomicU32::new(0);

pub struct Repo {
    temp: PathBuf,
    pub root: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp);
    }
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into()
}

/// `n` different lines, so that Git can tell how much of a file stayed the same.
pub fn lines(n: usize) -> String {
    (0..n).map(|i| format!("v{i} = {i}\n")).collect()
}

impl Repo {
    /// A policy of version 1 for this clone alone, with the note of a release that it was accepted.
    pub fn older(&self) -> String {
        let config = "schema = 1\nmode = \"local\" # mine\ntarget = \"main\"\nlanguages = \"auto\"\n";
        self.write(".goodfence/config.toml", config);
        self.write(".goodfence/baseline.toml", BASELINE);
        let row = |name: &str| {
            let path = self.root.join(".goodfence").join(name);
            if !path.exists() {
                return format!("\".goodfence/{name}\": {{\"mode\": null, \"present\": false, \"sha256\": null}}");
            }
            let digest: String = Sha256::digest(fs::read(&path).unwrap()).iter().map(|byte| format!("{byte:02x}")).collect();
            format!("\".goodfence/{name}\": {{\"mode\": \"100644\", \"present\": true, \"sha256\": \"{digest}\"}}")
        };
        let rows = ["baseline.toml", "config.toml", "variants.toml", "waivers.toml"].map(row).join(", ");
        self.write(".git/goodfence-policy-pin.json", &format!("{{\"files\": {{{rows}}}, \"schema\": 1}}"));
        config.to_owned()
    }

    pub fn new() -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let temp = std::env::temp_dir().join(format!("gf-first-day-{}-{id}", std::process::id()));
        fs::create_dir_all(temp.join("repo")).unwrap();
        // Without a short name such as `RUNNER~1`. Git for Windows does not take the long form of a path everywhere.
        let temp = fs::canonicalize(temp).unwrap();
        let temp = PathBuf::from(temp.to_str().unwrap().trim_start_matches(r"\\?\"));
        let repo = Self { root: temp.join("repo"), temp };
        repo.git(&["init", "-q", "-b", "main"]);
        for (key, value) in [("user.name", "Fixture"), ("user.email", "fixture@example.invalid"), ("core.autocrlf", "false"), ("commit.gpgsign", "false"), ("remote.origin.url", "../origin.git"), ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")] {
            repo.git(&["config", key, value]);
        }
        repo
    }
    fn command(&self, exe: &str, cwd: &Path) -> Command {
        // Another program shows that a test fails without its change.
        let other = std::env::var("GOODFENCE_TEST_BIN").ok().filter(|_| exe == BIN);
        let mut command = Command::new(other.as_deref().unwrap_or(exe));
        command
            .current_dir(cwd)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.temp.join("none"))
            .env("XDG_CONFIG_HOME", self.temp.join("settings"))
            .env("GOODFENCE_STATE_DIR", self.temp.join("state"))
            .env_remove("CI");
        command
    }
    pub fn git(&self, args: &[&str]) -> String {
        let out = self.command("git", &self.root).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", text(&out.stderr));
        text(&out.stdout)
    }
    /// The name of the last commit.
    pub fn head(&self) -> String {
        self.git(&["rev-parse", "HEAD"]).trim().to_owned()
    }
    pub fn write(&self, path: &str, body: &str) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
    pub fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
    }
    /// Commit on `main`, as if it had been merged and fetched.
    pub fn merge(&self, message: &str) {
        self.git(&["switch", "-q", "main"]);
        self.publish(message);
        self.git(&["switch", "-q", "-C", "work"]);
    }
    /// Commit, and let the branch of the server be here too.
    pub fn publish(&self, message: &str) {
        self.commit(message);
        self.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    }
    /// A second clone that checks files out under another Git setting.
    pub fn clone_with(&self, setting: &str) -> Self {
        let temp = self.temp.join("clone");
        fs::create_dir_all(&temp).unwrap();
        let clone = Self { root: temp.join("repo"), temp };
        self.git(&["clone", "-q", "-c", setting, self.root.to_str().unwrap(), clone.root.to_str().unwrap()]);
        clone
    }
    pub fn goodfence(&self, args: &[&str]) -> Output {
        self.command(BIN, &self.root).args(args).output().unwrap()
    }
    pub fn goodfence_with(&self, args: &[&str], key: &str, value: &str) -> Output {
        self.command(BIN, &self.root).args(args).env(key, value).output().unwrap()
    }
    /// The Stop hook as Claude Code starts it.
    pub fn stop(&self) -> Output {
        let mut hook = self.command(BIN, &self.root);
        hook.args(["hook", "stop", "--host", "claude-code"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = hook.spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"{\"session_id\":\"s\"}").unwrap();
        child.wait_with_output().unwrap()
    }
    /// What Git tells the hook when `branches` are pushed to a server that does not have them yet.
    pub fn push(&self, branches: &[&str], code: i32) -> String {
        let zero = "0".repeat(40);
        let input: String = branches.iter().map(|b| format!("refs/heads/{b} {} refs/heads/{b} {zero}\n", self.git(&["rev-parse", b]).trim())).collect();
        self.pre_push(&input, code)
    }
    /// The hook with the lines that Git writes to it.
    pub fn pre_push(&self, input: &str, code: i32) -> String {
        let out = self.pushed(input);
        let shown = text(&out.stdout) + &text(&out.stderr);
        assert_eq!(out.status.code(), Some(code), "push {input}: {shown}");
        shown
    }
    pub fn pushed(&self, input: &str) -> Output {
        self.pushed_to("origin", "../origin.git", input)
    }
    pub fn pushed_to(&self, server: &str, url: &str, input: &str) -> Output {
        let mut hook = self.command(BIN, &self.root);
        hook.args(["hook", "pre-push"]).args([server, url].iter().filter(|word| !word.is_empty())).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = hook.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }
    /// The same change must get the same answer from the local check, from CI and before a push.
    pub fn check(&self, code: i32) -> String {
        let live = self.goodfence(&["check"]);
        let from = self.git(&["branch", "--show-current"]);
        self.git(&["switch", "-q", "-c", &format!("change-{}", NEXT.fetch_add(1, Ordering::Relaxed))]);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", "change"]);
        let ci = self.goodfence(&["check", "--ci", "--target", "origin/main"]);
        let push = self.goodfence(&["hook", "pre-push", "--head"]);
        for (name, out) in [("check", &live), ("check --ci", &ci), ("pre-push", &push)] {
            assert_eq!(out.status.code(), Some(code), "{name}: {}{}", text(&out.stdout), text(&out.stderr));
        }
        self.git(&["switch", "-q", from.trim()]);
        text(&live.stdout)
    }
}
