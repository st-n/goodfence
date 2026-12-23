#![cfg(unix)]
//! What Claude Code and Codex read from the real program. Claude Code takes exit 2 with a blank stdout and
//! `no such file` or `can't open` on stderr for a missing script, and lets the agent stop. Codex lets it stop when
//! stderr is blank. No finding, path or system error may produce either answer.

use std::fs;
use std::io::{Read, Write, pipe};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(repo: &Path, args: &[&str]) {
    let done = Command::new("git")
        .arg("-C").arg(repo)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output().expect("git");
    assert!(done.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
}

fn write(repo: &Path, rel: &str, text: &str) {
    let path = repo.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
}

/// `(exit code, stdout, stderr)`. `hung_up` closes the host's end of stdout before the program starts.
fn stop(scratch: &Path, repo: &Path, host: Option<&str>, session: &str, hung_up: bool) -> (Option<i32>, String, String) {
    let (mut reader, writer) = pipe().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_goodfence"));
    cmd.args(["hook", "stop"]);
    if let Some(host) = host {
        cmd.args(["--host", host]);
    }
    cmd.arg("--root").arg(repo).current_dir(scratch)
        .env("GOODFENCE_STATE_DIR", scratch.join("state")).env("GOODFENCE_NO_LOCAL_METRICS", "1")
        .stdin(Stdio::piped()).stdout(writer).stderr(Stdio::piped());
    let mut out = String::new();
    let reader = if hung_up { drop(reader); None } else { Some(&mut reader) };
    let mut child = cmd.spawn().unwrap();
    drop(cmd); // Its copy of the writer would keep the pipe open.
    write!(child.stdin.take().unwrap(), r#"{{"session_id":"{session}","stop_hook_active":false}}"#).unwrap();
    if let Some(reader) = reader {
        reader.read_to_string(&mut out).unwrap();
    }
    let done = child.wait_with_output().unwrap();
    (done.status.code(), out, String::from_utf8(done.stderr).unwrap())
}

fn assert_holds((code, out, err): &(Option<i32>, String, String), what: &str) {
    let all = format!("{what}: exit {code:?}, stdout {out:?}, stderr {err:?}");
    if *code == Some(0) {
        let record: serde_json::Value = serde_json::from_str(out).expect(&all);
        let blocks = record["decision"] == "block" && record["reason"].as_str().is_some_and(|r| !r.trim().is_empty());
        assert!(blocks || record["continue"] == false, "{all}");
        return;
    }
    let low = err.to_lowercase();
    let missing_script = out.trim().is_empty() && ["no such file", "can't open"].iter().any(|words| low.contains(words));
    assert!(*code == Some(2) && !err.trim().is_empty() && !missing_script, "{all}");
}

#[test]
fn no_finding_path_or_system_error_releases_the_agent() {
    let scratch = Scratch(std::env::temp_dir().join(format!("gf-stop-wire-{}", std::process::id())));
    let repo = scratch.0.join("repo");
    write(&repo, ".goodfence/config.toml", "schema = 1\nmode = \"team\"\ntarget = \"main\"\n");
    write(&repo, ".goodfence/baseline.toml", "schema = 1\ndetector = \"goodfence/2\"\n");
    write(&repo, ".goodfence/variants.toml", "schema = 1\n");
    write(&repo, ".goodfence/waivers.toml", "schema = 1\n");
    let (rel, body) = ("no such file/read.test.js", "test(\"can't open a locked file\", () => {\n  expect(1).toBe(1);\n});\n");
    write(&repo, rel, body);
    fs::set_permissions(&repo, fs::Permissions::from_mode(0o755)).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    fs::set_permissions(repo.join(".git"), fs::Permissions::from_mode(0o755)).unwrap();
    git(&repo, &["add", "-A", "-f"]);
    git(&repo, &["commit", "-qm", "base"]);
    write(&repo, rel, &body.replacen("test(", "test.skip(", 1));

    for (kind, root) in [("finding", repo.clone()), ("system error", scratch.0.join("absent"))] {
        for host in [Some("claude-code"), Some("codex"), None] {
            for hung_up in [false, true] {
                let what = format!("{kind}, host {host:?}, hung up {hung_up}");
                let answer = stop(&scratch.0, &root, host, &format!("{}-{hung_up}", host.unwrap_or("direct")), hung_up);
                assert_holds(&answer, &what);
                let told = answer.1.clone() + &answer.2;
                assert_eq!(told.to_lowercase().contains("no such file"), !hung_up, "{what}: {told}");
                assert_eq!(answer.0, Some(if host.is_some() && !hung_up { 0 } else { 2 }), "{what}");
            }
        }
    }
}
