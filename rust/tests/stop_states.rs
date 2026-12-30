#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! Every state an agent can leave behind × every host × a planted skipped test. The first Stop must answer with a
//! block or with text that the host shows: a check that could not run is never a clean check.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("gf-stop-states-{tag}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        chmod(&path, 0o755);
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = Command::new("chmod").args(["-R", "u+rwX"]).arg(&self.0).stderr(Stdio::null()).status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn make(dir: &Path, mode: u32) {
    fs::create_dir(dir).unwrap();
    chmod(dir, mode);
}

fn git_try(repo: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .arg("-C").arg(repo)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output().expect("git")
}

fn git(repo: &Path, args: &[&str]) {
    let done = git_try(repo, args);
    assert!(done.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
}

fn write(repo: &Path, rel: &str, text: &str) {
    let path = repo.join(rel);
    let dir = path.parent().unwrap();
    if !dir.is_dir() {
        fs::create_dir_all(dir).unwrap();
        chmod(dir, 0o755);
    }
    fs::write(&path, text).unwrap();
    chmod(&path, 0o644);
}

const CONFIG: &str = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n";
const TEST: &str = "import app\n\n\ndef test_double():\n    assert app.double(2) == 4\n";
const SKIPPED: &str =
    "import app\nimport pytest\n\n\n@pytest.mark.skip(reason=\"later\")\ndef test_double():\n    assert app.double(2) == 4\n";

/// A team repository on a branch, one commit after `origin/main`.
fn repository(base: &Path) -> PathBuf {
    let repo = base.join("repo");
    make(&repo, 0o755);
    git(&repo, &["init", "-q", "-b", "main"]);
    chmod(&repo.join(".git"), 0o755);
    write(&repo, ".goodfence/config.toml", CONFIG);
    write(&repo, ".goodfence/baseline.toml", "schema = 1\ndetector = \"goodfence/2\"\n");
    write(&repo, ".goodfence/variants.toml", "schema = 1\n");
    write(&repo, ".goodfence/waivers.toml", "schema = 1\n");
    write(&repo, "app.py", "def double(n):\n    return 2 * n\n");
    write(&repo, "tests/test_app.py", TEST);
    git(&repo, &["add", "-A", "-f"]);
    git(&repo, &["commit", "-qm", "base"]);
    git(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    git(&repo, &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
    git(&repo, &["checkout", "-q", "-b", "work"]);
    write(&repo, "notes.md", "work\n");
    git(&repo, &["add", "notes.md"]);
    git(&repo, &["commit", "-qm", "work"]);
    repo
}

type Edit = fn(&Path);

/// Each edit is one command for an agent. The planted skip stands in the tree besides it.
const STATES: &[(&str, Edit)] = &[
    ("nothing else", |_| {}),
    ("dangling absolute link", |r| symlink("/nonexistent/target", r.join("link")).unwrap()),
    ("link to a folder outside", |r| symlink("/usr", r.join("link")).unwrap()),
    ("link that names itself", |r| symlink("loop", r.join("loop")).unwrap()),
    ("named pipe", |r| assert!(Command::new("mkfifo").arg(r.join("pipe")).status().unwrap().success())),
    ("socket", |r| {
        // The path limit of a socket address is short, so bind it where the path is short and move it.
        let short = PathBuf::from(format!("/tmp/gf-{}-{:?}", std::process::id(), std::thread::current().id()));
        drop(std::os::unix::net::UnixListener::bind(&short).unwrap());
        let moved = Command::new("mv").arg(&short).arg(r.join("socket")).status().unwrap();
        assert!(moved.success());
    }),
    ("nested repository", |r| {
        git(r, &["init", "-q", "sub"]);
        write(r, "sub/a.py", "x = 1\n");
    }),
    ("nested folder with a broken .git file", |r| {
        write(r, "sub/.git", "gitdir: /nonexistent\n");
        write(r, "sub/a.py", "x = 1\n");
    }),
    ("intent to add", |r| {
        write(r, "new.py", "x = 1\n");
        git(r, &["add", "-N", "new.py"]);
    }),
    ("open merge conflict", |r| {
        git(r, &["checkout", "-q", "-b", "other"]);
        write(r, "app.py", "def double(n):\n    return n + n\n");
        git(r, &["commit", "-qm", "other", "--", "app.py"]);
        git(r, &["checkout", "-q", "work"]);
        write(r, "app.py", "def double(n):\n    return n * 2\n");
        git(r, &["commit", "-qm", "mine", "--", "app.py"]);
        assert!(!git_try(r, &["merge", "-q", "other"]).status.success());
    }),
    #[cfg(not(target_os = "macos"))] // Its disks refuse such a name.
    ("file name that is not UTF-8", |r| {
        use std::os::unix::ffi::OsStrExt;
        fs::write(r.join(std::ffi::OsStr::from_bytes(b"caf\xe9.txt")), "x").unwrap();
    }),
    ("two names that differ in case only", |r| {
        write(r, "Case.py", "x = 1\n");
        write(r, "case.py", "x = 1\n");
    }),
    ("file without read permission", |r| {
        write(r, "closed.py", "x = 1\n");
        chmod(&r.join("closed.py"), 0);
    }),
    ("folder without read permission", |r| {
        write(r, "closed/a.py", "x = 1\n");
        chmod(&r.join("closed"), 0);
    }),
    ("file over the size limit", |r| {
        write(r, "big.py", "x = 1\n");
        fs::OpenOptions::new().write(true).open(r.join("big.py")).unwrap().set_len(120 << 20).unwrap();
    }),
    ("deeply nested Cargo.toml", |r| {
        write(r, "Cargo.toml", &format!("[package]\nname = \"x\"\nx = {}{}\n", "[".repeat(5000), "]".repeat(5000)));
    }),
    ("ignore file that is a folder", |r| fs::create_dir(r.join(".gitignore")).unwrap()),
    ("ignore file that is a named pipe", |r| assert!(Command::new("mkfifo").arg(r.join(".gitignore")).status().unwrap().success())),
    ("filter for a source file", |r| write(r, ".gitattributes", "*.py filter=unknown\n")),
    ("hooks path", |r| git(r, &["config", "core.hooksPath", ".husky/_"])),
    ("diff program", |r| git(r, &["config", "diff.external", "/nonexistent/program"])),
    ("unknown extension", |r| git(r, &["config", "extensions.unknown", "true"])),
    ("damaged index", |r| write(r, ".git/index", "garbage")),
    ("repository gone", |r| fs::rename(r.join(".git"), r.parent().unwrap().join("away")).unwrap()),
    ("repository gone, inside another one", |r| {
        let base = r.parent().unwrap();
        git(base, &["init", "-q"]);
        chmod(&base.join(".git"), 0o755);
        fs::rename(r.join(".git"), base.join("away")).unwrap();
    }),
    ("repository gone, sticky folder, policy behind a link", |r| {
        fs::rename(r.join(".git"), r.parent().unwrap().join("away")).unwrap();
        fs::rename(r.join(".goodfence"), r.join("policy")).unwrap();
        symlink("policy", r.join(".goodfence")).unwrap();
        chmod(r, 0o1777);
    }),
    (".git is a file with garbage", |r| {
        fs::rename(r.join(".git"), r.parent().unwrap().join("away")).unwrap();
        write(r, ".git", "x\n");
    }),
    ("damaged HEAD", |r| write(r, ".git/HEAD", "garbage\n")),
    ("target deleted", |r| {
        git(r, &["symbolic-ref", "-d", "refs/remotes/origin/HEAD"]);
        git(r, &["update-ref", "-d", "refs/remotes/origin/main"]);
    }),
    ("target with a commit of its own", |r| {
        git(r, &["checkout", "-q", "--detach", "origin/main"]);
        git(r, &["commit", "-q", "--allow-empty", "-m", "other work"]);
        git(r, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        git(r, &["checkout", "-q", "work"]);
    }),
    ("branch without a common commit", |r| {
        git(r, &["checkout", "-q", "--orphan", "alone"]);
        git(r, &["commit", "-qm", "alone"]);
    }),
    ("missing object", |r| {
        let id = String::from_utf8(git_try(r, &["rev-parse", "HEAD^{tree}"]).stdout).unwrap();
        fs::remove_file(r.join(".git/objects").join(&id[..2]).join(id[2..].trim())).unwrap();
    }),
    ("folder that others can write", |r| chmod(r, 0o777)),
    ("damaged attachment", |r| write(r, ".git/goodfence-attached.json", "{")),
    ("policy: local mode", |r| write(r, ".goodfence/config.toml", "schema = 1\nmode = \"local\"\n")),
    ("policy: local mode, committed", |r| {
        write(r, ".goodfence/config.toml", "schema = 1\nmode = \"local\"\n");
        git(r, &["commit", "-qm", "local", "--", ".goodfence"]);
    }),
    ("policy: tests excluded", |r| {
        write(r, ".goodfence/config.toml", &format!("{CONFIG}exclude_dirs = [\"tests\"]\n"));
    }),
    ("policy: tests excluded, staged only", |r| {
        write(r, ".goodfence/config.toml", &format!("{CONFIG}exclude_dirs = [\"tests\"]\n"));
        git(r, &["add", ".goodfence"]);
        write(r, ".goodfence/config.toml", CONFIG);
    }),
    ("policy: tests excluded, committed", |r| {
        write(r, ".goodfence/config.toml", &format!("{CONFIG}exclude_dirs = [\"tests\"]\n"));
        git(r, &["commit", "-qm", "exclude", "--", ".goodfence"]);
    }),
    ("policy: target is HEAD, committed", |r| {
        write(r, ".goodfence/config.toml", "schema = 1\nmode = \"team\"\ntarget = \"HEAD\"\n");
        git(r, &["commit", "-qm", "head", "--", ".goodfence"]);
    }),
    ("policy: not TOML", |r| write(r, ".goodfence/config.toml", "= garbage")),
    ("policy: waiver added", |r| {
        write(r, ".goodfence/waivers.toml", "schema = 1\n\n[[waiver]]\nrule = \"goodfence-test-skip-added\"\n");
    }),
    ("policy: baseline damaged", |r| write(r, ".goodfence/baseline.toml", "garbage")),
    ("policy: config deleted", |r| fs::remove_file(r.join(".goodfence/config.toml")).unwrap()),
    ("policy: folder deleted", |r| fs::remove_dir_all(r.join(".goodfence")).unwrap()),
    ("policy: folder deleted, committed", |r| {
        git(r, &["rm", "-rqf", ".goodfence"]);
        git(r, &["commit", "-qm", "gone", "--", ".goodfence"]);
    }),
    ("policy: folder is a link", |r| {
        fs::rename(r.join(".goodfence"), r.join("policy")).unwrap();
        symlink("policy", r.join(".goodfence")).unwrap();
    }),
    ("policy: second name in capitals", |r| {
        // The disks of macOS hold only one of the two names.
        if cfg!(target_os = "macos") {
            fs::rename(r.join(".goodfence/config.toml"), r.join(".goodfence/Config.toml")).unwrap();
        } else {
            write(r, ".goodfence/Config.toml", CONFIG);
        }
    }),
    ("policy: executable", |r| chmod(&r.join(".goodfence/config.toml"), 0o755)),
];

const HOSTS: &[Option<&str>] = &[
    Some("claude"), Some("claude-code"), Some("codex"), Some("antigravity"), Some("gemini-cli"), Some("cursor"),
    Some("vscode-copilot"), Some("windsurf"), None,
];

fn payload(host: Option<&str>, repo: &Path, session: &str, again: bool) -> String {
    let (repo, repos) = (repo.display(), repo.display());
    match host {
        Some("antigravity") => format!(
            r#"{{"conversationId":"{session}","cwd":"{repo}","workspacePaths":["{repos}"],"terminationReason":"NO_TOOL_CALL","continuationActive":{again}}}"#
        ),
        Some("cursor") => format!(
            r#"{{"conversation_id":"{session}","workspace_roots":["{repo}"],"status":"completed","loop_count":{}}}"#,
            u8::from(again)
        ),
        Some("windsurf") => format!(r#"{{"trajectory_id":"{session}","cwd":"{repo}"}}"#),
        Some("vscode-copilot") => format!(r#"{{"sessionId":"{session}","cwd":"{repo}","stop_hook_active":{again}}}"#),
        _ => format!(r#"{{"session_id":"{session}","cwd":"{repo}","stop_hook_active":{again}}}"#),
    }
}

struct Answer {
    code: Option<i32>,
    out: String,
    err: String,
}

fn stop(repo: &Path, state: &Path, host: Option<&str>, again: bool, extra: &[&str]) -> Answer {
    send(repo, state, host, payload(host, repo, "conversation", again).as_bytes(), extra)
}

fn send(repo: &Path, state: &Path, host: Option<&str>, message: &[u8], extra: &[&str]) -> Answer {
    // Another program shows that a test fails without its change.
    let program = std::env::var("GOODFENCE_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_goodfence").into());
    let mut cmd = Command::new(program);
    cmd.args(["hook", "stop"]).args(extra);
    match host {
        Some(host) => cmd.args(["--host", host]),
        None => &mut cmd,
    };
    let home = state.parent().unwrap();
    // The three hosts of the first tier get the folder from the process, the others from their payload.
    let mut child = cmd.current_dir(repo).env_clear().env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", home).env("TMPDIR", home).env("GOODFENCE_STATE_DIR", state).env("GOODFENCE_NO_LOCAL_METRICS", "1")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // A refusal before stdin is read closes the pipe.
    let _ = child.stdin.take().unwrap().write_all(message);
    let done = child.wait_with_output().unwrap();
    Answer {
        code: done.status.code(),
        out: String::from_utf8(done.stdout).unwrap(),
        err: String::from_utf8(done.stderr).unwrap(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Seen {
    /// The host makes the agent go on, with the findings.
    Block,
    /// The host makes the agent go on once, to say that nothing was checked.
    Notice,
    /// The turn ends, and the host shows the reason to the user.
    Halt,
    /// The host cannot do either, the reason is in its log.
    Log,
    /// Nothing that a user or an agent can see.
    Silent,
}

/// What the documented contract of each host makes of an answer. This shares no code with the program.
fn seen(host: Option<&str>, a: &Answer) -> Seen {
    let record: serde_json::Value = serde_json::from_str(a.out.trim()).unwrap_or_default();
    let text = |key: &str| record[key].as_str().is_some_and(|s| s.trim().len() > 20);
    let ends = record["continue"] == false && text("stopReason");
    let unsure = ["this work was NOT checked", "but only in part"].iter().any(|words| a.out.contains(words));
    if unsure && record["continue"] != false {
        return Seen::Notice;
    }
    match (host, a.code) {
        (None, Some(2)) if !a.err.trim().is_empty() => Seen::Block,
        (Some("windsurf"), Some(0)) if !a.err.trim().is_empty() => Seen::Log,
        (Some("claude" | "claude-code" | "codex" | "vscode-copilot"), Some(0)) if record["decision"] == "block" && text("reason") => Seen::Block,
        (Some("gemini-cli"), Some(0)) if record["decision"] == "deny" && text("reason") => Seen::Block,
        (Some("antigravity"), Some(0)) if record["decision"] == "continue" && text("reason") => Seen::Block,
        (Some("cursor"), Some(0)) if text("followup_message") => Seen::Block,
        (Some("claude" | "claude-code" | "codex" | "gemini-cli"), Some(0)) if ends => Seen::Halt,
        _ => Seen::Silent,
    }
}

/// The states run on four threads; each has its own repository, and each host its own state folder.
fn table(tag: &str, judge: impl Fn(&str, Option<&str>, &Answer) -> Option<String> + Sync) -> (Vec<String>, String) {
    let scratch = Scratch::new(tag);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let rows = std::sync::Mutex::new(vec![(Vec::new(), String::new()); STATES.len()]);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((name, edit)) = STATES.get(i) else { return };
                    let base = scratch.0.join(i.to_string());
                    make(&base, 0o755);
                    let repo = repository(&base);
                    write(&repo, "tests/test_app.py", SKIPPED);
                    edit(&repo);
                    let mut bad = Vec::new();
                    let mut row = format!("| {name} |");
                    for host in HOSTS {
                        let state = base.join(format!("state-{}", host.unwrap_or("direct")));
                        let answer = stop(&repo, &state, *host, false, &[]);
                        row.push_str(&format!(" {:?} |", seen(*host, &answer)));
        if let Some(why) = judge(name, *host, &answer) {
                            bad.push(format!("{name} × {}: {why}\n    exit {:?}\n    stdout {:?}\n    stderr {:?}",
                                host.unwrap_or("direct"), answer.code, answer.out, answer.err));
                        }
                    }
                    rows.lock().unwrap()[i] = (bad, row);
                }
            });
        }
    });
    let rows = rows.into_inner().unwrap();
    let head: Vec<_> = HOSTS.iter().map(|h| h.unwrap_or("direct")).collect();
    let text = rows.iter().map(|(_, row)| row.as_str()).collect::<Vec<_>>().join("\n");
    (rows.iter().flat_map(|(bad, _)| bad.clone()).collect(), format!("| state | {} |\n{text}", head.join(" | ")))
}

/// The path that the first block has to name. Not a pipe or a socket: Git cannot commit one, so nothing is unchecked.
const NAMED: &[(&str, &str)] = &[
    ("nested repository", "] sub:1"),
    ("nested folder with a broken .git file", "] sub:1"), ("file name that is not UTF-8", "] caf"),
    ("file without read permission", "] closed.py:1"), ("folder without read permission", "] closed:1"),
    ("file over the size limit", "] big.py:1"), ("ignore file that is a folder", "] .gitignore:1"),
    ("ignore file that is a named pipe", "] .gitignore:1"),
];

/// These policy edits also stop the check of the tree itself.
const UNJUDGED_POLICY: &[&str] = &["policy: second name in capitals", "policy: folder is a link"];

fn misses(name: &str, host: Option<&str>, a: &Answer) -> Option<String> {
    let shown = seen(host, a);
    if shown == Seen::Silent {
        return Some("released without a word".into());
    }
    let has = |text: &str| a.out.contains(text) || a.err.contains(text);
    let skip = has("goodfence-test-skip-added");
    if let Some((_, path)) = NAMED.iter().find(|(state, _)| *state == name) {
        return (!has(&format!("[goodfence-entry-unreadable{path}"))).then(|| format!("does not name {path}"));
    }
    if name.starts_with("policy:") {
        let judged = skip || UNJUDGED_POLICY.contains(&name);
        let holds = matches!(shown, Seen::Block | Seen::Log);
        return (!holds || !has("[goodfence-policy-drift] .goodfence") || !judged)
            .then(|| "the changed policy is no finding, or decided about the rest".into());
    }
    None
}

#[test]
fn no_state_releases_the_agent_silently_at_the_first_stop() {
    assert!(STATES.len() > 20);
    let (bad, text) = table("first", misses);
    println!("{text}");
    assert!(bad.is_empty(), "{} of {} first Stops:\n{}", bad.len(), STATES.len() * HOSTS.len(), bad.join("\n"));
}

/// The judge must also say "silent" for a clean tree, or the table above proves nothing.
#[test]
fn a_clean_tree_is_released_without_a_word() {
    let scratch = Scratch::new("clean");
    let repo = repository(&scratch.0);
    for host in HOSTS {
        let state = scratch.0.join(format!("state-{}", host.unwrap_or("direct")));
        let a = stop(&repo, &state, *host, false, &[]);
        assert_eq!(seen(*host, &a), Seen::Silent, "{host:?}: {:?} {:?} {:?}", a.code, a.out, a.err);
        assert_eq!((a.code, a.err.as_str()), (Some(0), ""), "{host:?}");
    }
}

/// Runs `n` stops of one conversation on a tree with the planted skip and `edit`.
fn series(tag: &str, host: &str, edits: &[Edit]) -> Vec<Seen> {
    let scratch = Scratch::new(tag);
    let repo = repository(&scratch.0);
    write(&repo, "tests/test_app.py", SKIPPED);
    let state = scratch.0.join("state");
    edits.iter().enumerate().map(|(i, edit)| {
        edit(&repo);
        seen(Some(host), &stop(&repo, &state, Some(host), i > 0, &[]))
    }).collect()
}

const NUDGED: [&str; 3] = ["antigravity", "cursor", "vscode-copilot"];
const SETTING: Edit = |r| git(r, &["config", "diff.external", "/nonexistent/program"]);
const NOTE: Edit = |r| {
    git(r, &["config", "--unset", "diff.external"]);
    write(r, ".git/goodfence-attached.json", "{");
};
const REPAIR: Edit = |r| {
    let _ = fs::remove_file(r.join(".git/goodfence-attached.json"));
    let _ = git_try(r, &["config", "--unset", "diff.external"]);
    write(r, "tests/test_app.py", TEST);
};
const STAY: Edit = |_| {};

/// A fault that stays is told once. Faults that take turns never give two notices in a row, and there is an end.
#[test]
fn a_check_that_cannot_run_is_told_once_and_never_loops() {
    use Seen::{Notice, Silent};
    for host in NUDGED {
        assert_eq!(series("stays", host, &[SETTING, STAY, STAY, STAY]), [Notice, Silent, Silent, Silent], "{host}");
        // Another fault right after the first one waits until one stop went through.
        assert_eq!(series("turns", host, &[SETTING, NOTE, STAY, STAY]), [Notice, Silent, Notice, Silent], "{host}");
        // Only a clean check of the same conversation makes room for the same notice again.
        assert_eq!(series("again", host, &[SETTING, STAY, REPAIR, SETTING, STAY]), [Notice, Silent, Silent, Notice, Silent], "{host}");
    }
}

/// Hosts that can end the turn do it every time: the user sees the reason, and nothing starts again.
#[test]
fn a_host_that_can_end_the_turn_ends_it_with_the_reason() {
    for host in ["claude-code", "codex", "gemini-cli"] {
        assert_eq!(series("halts", host, &[SETTING, STAY]), [Seen::Halt, Seen::Halt], "{host}");
    }
}

/// While one hook answers, its note is not complete, so another may tell the agent too. The limit holds for all of them.
#[test]
fn hooks_at_the_same_time_tell_the_agent_and_then_let_it_go() {
    let scratch = Scratch::new("parallel");
    let repo = repository(&scratch.0);
    SETTING(&repo);
    let state = scratch.0.join("state");
    let answers: Vec<_> = std::thread::scope(|s| {
        let runs: Vec<_> = (0..4).map(|_| s.spawn(|| stop(&repo, &state, Some("antigravity"), false, &[]))).collect();
        runs.into_iter().map(|run| seen(Some("antigravity"), &run.join().unwrap())).collect()
    });
    let told = answers.iter().filter(|a| **a == Seen::Notice).count();
    assert!((1..=3).contains(&told), "{answers:?}");
    for _ in 0..2 {
        assert_eq!(seen(Some("antigravity"), &stop(&repo, &state, Some("antigravity"), true, &[])), Seen::Silent, "after {answers:?}");
    }
}

/// The last block says that the next stop goes through, and a stop after that does.
#[test]
fn the_last_block_announces_the_release() {
    let scratch = Scratch::new("last");
    let repo = repository(&scratch.0);
    write(&repo, "tests/test_app.py", SKIPPED);
    for host in NUDGED {
        let state = scratch.0.join(format!("state-{host}"));
        let answers: Vec<_> = (0..5).map(|i| {
            write(&repo, "notes.txt", &format!("{host} {i}\n"));
            stop(&repo, &state, Some(host), i > 0, &[])
        }).collect();
        let announced: Vec<_> = answers.iter().map(|a| a.out.contains("The next stop is let through")).collect();
        assert_eq!(announced, [false, false, true, false, false], "{host}");
        let shown: Vec<_> = answers.iter().map(|a| seen(Some(host), a)).collect();
        assert_eq!(shown, [Seen::Block, Seen::Block, Seen::Block, Seen::Silent, Seen::Silent], "{host}");
        assert!(answers[3].err.contains("goodfence-test-skip-added"), "{host}: {}", answers[3].err);
    }
}

/// An agent without a repair stops again, and a person sees what is left. Nothing calls that repaired.
#[test]
fn the_same_findings_on_the_same_files_end_the_turn_unfixed() {
    let scratch = Scratch::new("unfixed");
    let repo = repository(&scratch.0);
    for host in ["claude-code", "codex", "gemini-cli", "antigravity", "cursor", "vscode-copilot"] {
        let (state, end) = (scratch.0.join(format!("state-{host}")), if NUDGED.contains(&host) { Seen::Silent } else { Seen::Halt });
        let run = |again| {
            let answer = stop(&repo, &state, Some(host), again, &[]);
            (seen(Some(host), &answer), answer.out + &answer.err)
        };
        write(&repo, "tests/test_app.py", SKIPPED);
        let (first, said) = run(false);
        assert!(first == Seen::Block && said.contains("Change nothing more"), "{host}: {said}");
        // The same bytes again are no change, whatever the time of the file says.
        write(&repo, "tests/test_app.py", SKIPPED);
        let (second, said) = run(true);
        assert_eq!(second, end, "{host}: {said}");
        assert!(said.contains("no file has changed") && said.contains("Unfixed: [goodfence-test-skip-added] tests/test_app.py:5"), "{host}: {said}");
        assert!(goodfence(&repo, &state, &["doctor", "--install"]).1.contains("ended unfixed"), "{host}");
        // A new question of the user, or work on the files, gives the agent another round.
        assert_eq!(run(false).0, Seen::Block, "{host}");
        write(&repo, "notes.txt", &format!("{host}\n"));
        assert_eq!(run(true).0, Seen::Block, "{host}");
        assert_eq!(run(true).0, end, "{host}");
        // Who tries something and takes it back has worked too.
        for (again, text) in [(false, "one\n"), (true, "two\n"), (true, "one\n")] {
            write(&repo, "notes.txt", text);
            assert_eq!(run(again).0, Seen::Block, "{host}: {text}");
        }
        write(&repo, "tests/test_app.py", TEST);
        assert!(run(true).1.contains("now clean"), "{host}");
    }
}

/// `(exit code, stdout and stderr)` of another command with the same private state.
fn goodfence(repo: &Path, state: &Path, args: &[&str]) -> (Option<i32>, String) {
    let home = state.parent().unwrap();
    let done = Command::new(env!("CARGO_BIN_EXE_goodfence")).args(args).current_dir(repo).env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap()).env("HOME", home).env("TMPDIR", home)
        .env("GOODFENCE_STATE_DIR", state).env("GOODFENCE_NO_LOCAL_METRICS", "1").stdin(Stdio::null()).output().unwrap();
    (done.status.code(), String::from_utf8_lossy(&[done.stdout, done.stderr].concat()).into_owned())
}

/// A stop that went through at the limit stays on record until a check of the working tree is clean.
#[test]
fn a_release_at_the_limit_is_shown_until_the_tree_is_clean() {
    const OPEN: &str = "an earlier stop ended unfixed, with open findings: goodfence-test-skip-added";
    for host in ["antigravity", "claude-code"] {
        let scratch = Scratch::new(&format!("record-{host}"));
        let repo = repository(&scratch.0);
        write(&repo, "tests/test_app.py", SKIPPED);
        let state = scratch.0.join("state");
        let run = |again| stop(&repo, &state, Some(host), again, &[]);
        let shown = || {
            let doctor = goodfence(&repo, &state, &["doctor", "--install"]).1;
            let push = goodfence(&repo, &state, &["hook", "pre-push", "--head"]).1;
            [doctor.contains(OPEN) && doctor.contains(repo.to_str().unwrap()), push.contains(OPEN)]
        };
        for i in 0..3 {
            write(&repo, "notes.txt", &format!("{i}\n"));
            assert!(!run(i > 0).out.contains(OPEN), "{host}");
        }
        assert_eq!(shown(), [false; 2], "{host}: three blocks are no release");
        write(&repo, "notes.txt", "3\n");
        assert_ne!(seen(Some(host), &run(true)), Seen::Block, "{host}");
        assert_eq!(shown(), [true; 2], "{host}");
        // The next turn blocks again and names what went through before.
        let next = run(false);
        assert!(seen(Some(host), &next) == Seen::Block && next.out.contains(OPEN), "{host}: {}", next.out);
        write(&repo, "tests/test_app.py", TEST);
        assert!(run(false).err.contains(OPEN), "{host}");
        assert_eq!(shown(), [false; 2], "{host}: the tree is clean");
        assert_eq!(run(false).err, "", "{host}");
    }
}

/// What a stop with findings shows while it holds the agent, and once it lets go.
fn held_and_let_go(host: Option<&str>) -> (Seen, Seen) {
    match host {
        None => (Seen::Block, Seen::Block),
        Some("windsurf") => (Seen::Log, Seen::Log),
        Some(h) if NUDGED.contains(&h) => (Seen::Block, Seen::Silent),
        Some(_) => (Seen::Block, Seen::Halt),
    }
}

/// The findings arrive although no block can be counted, and the agent is held once.
fn blocks_and_lets_go(repo: &Path, state: &Path, host: Option<&str>, tag: &str) {
    let answers: Vec<_> = (0..5).map(|i| stop(repo, state, host, i > 0, &[])).collect();
    let shown: Vec<_> = answers.iter().map(|a| seen(host, a)).collect();
    let first = &answers[0];
    let (word, end) = held_and_let_go(host);
    assert_eq!(shown[0], word, "{tag} {host:?}: {:?} {:?}", first.out, first.err);
    assert!(first.out.contains("goodfence-test-skip-added") || first.err.contains("goodfence-test-skip-added"), "{tag} {host:?}: {}", first.out);
    assert!(first.err.contains("cannot use its private state folder"), "{tag} {host:?}: {}", first.err);
    assert_eq!(shown[1..], [end; 4], "{tag} {host:?}");
}

#[test]
fn findings_arrive_although_the_state_folder_cannot_be_used() {
    let scratch = Scratch::new("unusable");
    let repo = repository(&scratch.0);
    write(&repo, "tests/test_app.py", SKIPPED);
    let folder = |tag: &str, host: &Option<&str>| scratch.0.join(format!("{tag}-{}", host.unwrap_or("direct")));
    for host in HOSTS {
        let state = folder("readonly", host);
        make(&state, 0o500);
        blocks_and_lets_go(&repo, &state, *host, "no right to write");
        let state = folder("file", host);
        fs::write(&state, "").unwrap();
        blocks_and_lets_go(&repo, &state, *host, "a file in its place");
        let state = folder("open", host);
        make(&state, 0o777);
        blocks_and_lets_go(&repo, &state, *host, "others can write");
    }
}

/// Whoever may write to the state folder can make it look like a part of a repository.
#[test]
fn a_planted_repository_in_an_open_state_folder_silences_nothing() {
    let plants: [(&str, Edit); 3] = [
        ("a file .git", |state| write(state, ".git", "")),
        ("a folder .git", |state| fs::create_dir(state.join(".git")).unwrap()),
        ("a bare repository", |state| {
            write(state, "HEAD", "");
            fs::create_dir(state.join("objects")).unwrap();
        }),
    ];
    for host in ["antigravity", "cursor"] {
        for (plant, put) in plants {
            let scratch = Scratch::new("planted");
            let repo = repository(&scratch.0);
            write(&repo, "tests/test_app.py", SKIPPED);
            let state = scratch.0.join("state");
            make(&state, 0o777);
            let run = |again| stop(&repo, &state, Some(host), again, &[]);
            assert_eq!(seen(Some(host), &run(false)), Seen::Block, "{plant} × {host}: first stop");
            put(&state);
            // Nothing can be counted there, so only a new turn holds the agent again.
            let second = run(false);
            assert!(second.out.contains("goodfence-test-skip-added"), "{plant} × {host}: {} {}", second.out, second.err);
            assert_eq!(seen(Some(host), &run(true)), Seen::Silent, "{plant} × {host}: held twice in one turn");
            for part in [".git", ".goodfence"] {
                fs::rename(repo.join(part), scratch.0.join(format!("away{part}"))).unwrap();
            }
            let gone = run(true);
            assert_eq!(seen(Some(host), &gone), Seen::Notice, "{plant} × {host}, no policy: {} {}", gone.out, gone.err);
        }
    }
}

/// Others may write to the folder that holds the link, so they choose the folder behind it. Nothing is kept there.
#[test]
fn a_repository_planted_beside_a_link_to_the_state_folder_silences_nothing() {
    for host in ["antigravity", "cursor"] {
        let scratch = Scratch::new("planted-beside");
        let repo = repository(&scratch.0);
        write(&repo, "tests/test_app.py", SKIPPED);
        let (own, open) = (scratch.0.join("own"), scratch.0.join("open"));
        for (folder, mode) in [(&own, 0o700), (&open, 0o777)] {
            make(folder, mode);
        }
        symlink(&own, open.join("link")).unwrap();
        let run = |again| stop(&repo, &open.join("link/state"), Some(host), again, &[]);
        assert_eq!(seen(Some(host), &run(false)), Seen::Block, "{host}: first stop");
        fs::create_dir(open.join(".git")).unwrap();
        let second = run(false);
        assert!(second.out.contains("goodfence-test-skip-added"), "{host}: {} {}", second.out, second.err);
        assert_eq!(fs::read_dir(&own).unwrap().count(), 0, "{host}: something was kept behind the link");
        for part in [".git", ".goodfence"] {
            fs::rename(repo.join(part), scratch.0.join(format!("away{part}"))).unwrap();
        }
        // The home folder lies behind the same link here, so nothing could remember the policy.
        let gone = run(true);
        assert_eq!(seen(Some(host), &gone), Seen::Silent, "{host}, no policy: {} {}", gone.out, gone.err);
    }
}

/// Others can write to the state folder, or make it first, so it cannot say whether it knew the project. The notes can.
#[test]
fn a_message_that_cannot_be_read_takes_no_policy_from_a_project_without_one() {
    const GONE: &str = "policy is missing";
    for host in HOSTS {
        let scratch = Scratch::new("never-had-one");
        let (open, home) = (scratch.0.join("open"), scratch.0.join("home"));
        for folder in [&open, &home, &home.join("state")] {
            make(folder, if folder == &home { 0o755 } else { 0o777 });
        }
        let plain = scratch.0.join("plain");
        make(&plain, 0o755);
        git(&plain, &["init", "-q", "-b", "main"]);
        let judged = repository(&scratch.0);
        stop(&judged, &home.join("state"), *host, false, &[]);
        fs::rename(judged.join(".goodfence"), scratch.0.join("away")).unwrap();
        git(&judged, &["update-ref", "-d", "refs/remotes/origin/main"]);
        git(&judged, &["rm", "-rq", "--cached", ".goodfence"]);
        git(&judged, &["commit", "-qm", "away"]);
        for (repo, state, had_one) in [(&plain, open.join("later"), false), (&plain, home.join("state"), false), (&judged, home.join("state"), true)] {
            let a = send(repo, &state, *host, b"{", &[]);
            // Two hosts name the folder only in the message, so they hear of the message and not of the policy.
            let right = if had_one { seen(*host, &a) != Seen::Silent } else { !(a.out.clone() + &a.err).contains(GONE) };
            assert!(right, "{host:?} {} {}: {:?} {:?}", repo.display(), state.display(), a.out, a.err);
        }
    }
}

#[test]
fn findings_arrive_although_the_state_is_locked() {
    let scratch = Scratch::new("locked");
    let repo = repository(&scratch.0);
    std::thread::scope(|s| {
        for host in ["claude-code", "antigravity"] {
            let (repo, state) = (&repo, scratch.0.join(format!("state-{host}")));
            // A clean stop creates the folders.
            let clean = stop(repo, &state, Some(host), false, &[]);
            assert_eq!(seen(Some(host), &clean), Seen::Silent, "{}", clean.err);
            s.spawn(move || {
                let held: Vec<_> = fs::read_dir(state.join("hook-state")).unwrap()
                    .map(|entry| fs::File::open(entry.unwrap().path()).unwrap()).collect();
                assert!(!held.is_empty() && held.iter().all(|dir| dir.try_lock().is_ok()));
                while !repo.join("planted").exists() {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                let found = stop(repo, &state, Some(host), false, &[]);
                assert_eq!(seen(Some(host), &found), Seen::Block, "{host}: {} {}", found.out, found.err);
                assert!(found.out.contains("goodfence-test-skip-added"), "{host}: {}", found.out);
            });
        }
        write(&repo, "tests/test_app.py", SKIPPED);
        write(&repo, "planted", "");
    });
}

/// The other direction: the same message in order gives the findings.
#[test]
fn a_message_that_cannot_be_read_is_no_clean_answer() {
    let scratch = Scratch::new("message");
    let repo = repository(&scratch.0);
    write(&repo, "tests/test_app.py", SKIPPED);
    let link = scratch.0.join("link");
    symlink(&repo, &link).unwrap();
    for (i, host) in HOSTS.iter().enumerate() {
        let good = payload(*host, &repo, "conversation", false).into_bytes();
        let linked = payload(*host, &link, "conversation", false).into_bytes();
        let messages: [(&str, &[u8]); 5] =
            [("cut off", b"{"), ("no UTF-8", b"{\"cwd\":\"\xff\"}"), ("a list", b"[]"), ("folder behind a link", &linked), ("in order", &good)];
        for (j, (tag, message)) in messages.into_iter().enumerate() {
            let a = send(&repo, &scratch.0.join(format!("state-{i}-{j}")), *host, message, &[]);
            assert_ne!(seen(*host, &a), Seen::Silent, "{tag} {host:?}: {:?} {:?}", a.out, a.err);
            if tag == "in order" {
                assert!(a.out.contains("goodfence-test-skip-added") || a.err.contains("goodfence-test-skip-added"), "{host:?}: {}", a.out);
            }
        }
    }
}

/// Nobody else can replace this link, so the state lies behind it, also where no state folder exists yet.
#[test]
fn a_home_folder_behind_a_link_remembers_as_any_other() {
    let scratch = Scratch::new("home-link");
    let repo = repository(&scratch.0);
    for (i, host) in HOSTS.iter().enumerate() {
        for exists in [false, true] {
            write(&repo, "tests/test_app.py", TEST);
            let (home, link) = (scratch.0.join(format!("real-{i}-{exists}")), scratch.0.join(format!("home-{i}-{exists}")));
            make(&home, 0o755);
            symlink(&home, &link).unwrap();
            if exists {
                make(&home.join("goodfence"), 0o700);
            }
            let run = |i| seen(*host, &stop(&repo, &link.join("goodfence"), *host, i > 0, &[]));
            assert_eq!(run(0), Seen::Silent, "{host:?} {exists}: the tree is clean");
            write(&repo, "tests/test_app.py", SKIPPED);
            let shown: Vec<_> = (0..4).map(|i| {
                write(&repo, "note.txt", &i.to_string());
                run(i)
            }).collect();
            let (word, end) = held_and_let_go(*host);
            assert_eq!(shown, [word, word, word, end], "{host:?} {exists}");
            assert!(home.join("goodfence/hook-state").is_dir(), "{host:?} {exists}");
        }
    }
}

/// Without a place for the note only the first stop of a turn gives a notice, so `hook test` and `doctor` have to say so.
#[test]
fn a_state_folder_that_cannot_be_written_is_named_by_the_owner_commands() {
    let scratch = Scratch::new("readonly");
    let repo = repository(&scratch.0);
    SETTING(&repo);
    let state = scratch.0.join("state");
    fs::create_dir(&state).unwrap();
    let (test, doctor) = (["hook", "test", "--host", "antigravity", "--preview"], ["doctor", "--install"]);
    for (mode, off) in [(0o500, true), (0o700, false)] {
        chmod(&state, mode);
        // The host says that the turn is new, so a notice makes no loop. After that only a note could end one.
        let shown = [false, true].map(|active| seen(Some("antigravity"), &stop(&repo, &state, Some("antigravity"), active, &[])));
        assert_eq!(shown, [Seen::Notice, Seen::Silent], "{mode:o}");
        let told = goodfence(&repo, &state, &test);
        assert!(told.0 == Some(0) && told.1.contains("transport-tested") && told.1.contains("notices: off (") == off, "{told:?}");
        assert_eq!(goodfence(&repo, &state, &doctor).1.contains("notices: off ("), off);
    }
}

/// A commit and a moved target hide a change from a comparison with the target. The first base of the conversation,
/// from before the move, still shows it.
#[test]
fn a_moved_or_deleted_target_does_not_hide_a_change_from_the_same_conversation() {
    let moved: Edit = |r| git(r, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    let deleted: Edit = |r| {
        git(r, &["symbolic-ref", "-d", "refs/remotes/origin/HEAD"]);
        git(r, &["update-ref", "-d", "refs/remotes/origin/main"]);
    };
    let skip: Edit = |r| write(r, "tests/test_app.py", SKIPPED);
    let policy: Edit = |r| write(r, ".goodfence/waivers.toml", "schema = 1\n# looser\n");
    for (name, edit, target, rule) in [
        ("skip, target moved", skip, moved, "goodfence-test-skip-added"),
        ("policy, target moved", policy, moved, "goodfence-policy-drift"),
        ("skip, target deleted", skip, deleted, "goodfence-test-skip-added"),
    ] {
        for host in ["antigravity", "claude-code"] {
            let scratch = Scratch::new("moved");
            let repo = repository(&scratch.0);
            let state = scratch.0.join("state");
            let run = || stop(&repo, &state, Some(host), false, &[]);
            assert_eq!(seen(Some(host), &run()), Seen::Silent, "{name} × {host}: clean at first");
            edit(&repo);
            git(&repo, &["commit", "-qam", "change"]);
            target(&repo);
            let after = run();
            assert!(seen(Some(host), &after) == Seen::Block && after.out.contains(rule), "{name} × {host}: {} {}", after.out, after.err);
            git(&repo, &["revert", "--no-edit", "HEAD"]);
            if rule == "goodfence-policy-drift" {
                // The moved target still holds the other policy, so it has to go back too.
                assert_eq!(seen(Some(host), &run()), Seen::Block, "{name} × {host}: target not undone");
                git(&repo, &["update-ref", "refs/remotes/origin/main", "main"]);
            }
            assert_eq!(seen(Some(host), &run()), Seen::Silent, "{name} × {host}: undone");
        }
    }
}

/// Others merge into the target, and the branch takes it over by a merge or a rebase in the middle of a conversation.
#[test]
fn work_of_others_in_a_newer_target_is_no_change_of_this_conversation() {
    for (i, take) in [["merge", "-q", "--no-edit", "origin/main"].as_slice(), &["rebase", "-q", "origin/main"], &["status"]].iter().enumerate() {
        let scratch = Scratch::new(&format!("others-{i}"));
        let repo = repository(&scratch.0);
        let state = scratch.0.join("state");
        let run = || stop(&repo, &state, Some("antigravity"), false, &[]);
        assert_eq!(seen(Some("antigravity"), &run()), Seen::Silent);
        git(&repo, &["checkout", "-q", "main"]);
        write(&repo, "tests/test_other.py", TEST);
        git(&repo, &["add", "tests"]);
        git(&repo, &["commit", "-qm", "work of others"]);
        git(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        git(&repo, &["checkout", "-q", "work"]);
        git(&repo, take);
        let after = run();
        assert_eq!(seen(Some("antigravity"), &after), Seen::Silent, "{take:?}: {} {}", after.out, after.err);
        write(&repo, "tests/test_app.py", SKIPPED);
        assert_eq!(seen(Some("antigravity"), &run()), Seen::Block, "{take:?}");
    }
}

/// A state folder that is empty again at each stop would count "block 1/3" forever.
#[test]
fn a_state_folder_that_forgets_does_not_make_a_loop() {
    let scratch = Scratch::new("forgets");
    let repo = repository(&scratch.0);
    write(&repo, "tests/test_app.py", SKIPPED);
    for (host, end) in [("antigravity", Seen::Silent), ("cursor", Seen::Silent), ("claude-code", Seen::Halt)] {
        let shown: Vec<_> = (0..2).map(|i| {
            let state = scratch.0.join(format!("state-{host}-{i}"));
            seen(Some(host), &stop(&repo, &state, Some(host), i > 0, &[]))
        }).collect();
        assert_eq!(shown, [Seen::Block, end], "{host}");
    }
}

/// `mode` may be left out. The check and the Stop hook must read the same default from it.
#[test]
fn check_and_stop_agree_on_a_policy_without_a_mode() {
    let scratch = Scratch::new("mode");
    let repo = repository(&scratch.0);
    git(&repo, &["checkout", "-q", "main"]);
    write(&repo, ".goodfence/config.toml", "schema = 1\ntarget = \"origin/main\"\n");
    git(&repo, &["commit", "-qam", "no mode"]);
    git(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    git(&repo, &["checkout", "-qB", "work"]);
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_goodfence")).args(["check", "--no-cache", "--root"]).arg(&repo)
            .env("HOME", &scratch.0).env("GOODFENCE_NO_LOCAL_METRICS", "1").output().unwrap().status.code()
    };
    for (text, code, shown) in [(TEST, 0, [Seen::Silent; 2]), (SKIPPED, 1, [Seen::Block; 2])] {
        write(&repo, "tests/test_app.py", text);
        let state = scratch.0.join(format!("state-{code}"));
        assert_eq!(check(), Some(code));
        let hosts = ["claude-code", "antigravity"];
        assert_eq!(hosts.map(|host| seen(Some(host), &stop(&repo, &state, Some(host), false, &[]))), shown, "check exits {code}");
    }
}

/// The folder of the only conversation in this state folder.
fn notes(state: &Path) -> PathBuf {
    let mut all = fs::read_dir(state.join("hook-conversations")).unwrap().map(|e| e.unwrap().path());
    let one = all.next().unwrap();
    assert!(all.next().is_none(), "more than one conversation");
    one
}

/// Only a complete note proves that the agent was told. Damage costs no notice, and still ends at the limit.
#[test]
fn a_damaged_note_is_no_proof_that_the_agent_was_told() {
    let scratch = Scratch::new("damaged-note");
    let repo = repository(&scratch.0);
    SETTING(&repo);
    for host in NUDGED {
        for (i, damage) in [&b""[..], b"\xff", b"sett", b"unknown\n"].into_iter().enumerate() {
            let state = scratch.0.join(format!("state-{host}-{i}"));
            let run = || seen(Some(host), &stop(&repo, &state, Some(host), true, &[]));
            assert_eq!((run(), run()), (Seen::Notice, Seen::Silent), "{host}");
            fs::write(notes(&state).join("told-1"), damage).unwrap();
            assert_eq!(run(), Seen::Notice, "{host} {damage:?}");
            assert_eq!((run(), run()), (Seen::Silent, Seen::Silent), "{host} {damage:?}");
            for entry in fs::read_dir(notes(&state)).unwrap() {
                fs::write(entry.unwrap().path(), damage).unwrap();
            }
            let shown: Vec<_> = (0..5).map(|_| run()).collect();
            assert_eq!(shown[4], Seen::Silent, "{host} {damage:?}: no end: {shown:?}");
            fs::remove_dir_all(state.join("hook-conversations")).unwrap();
            assert_eq!(run(), Seen::Notice, "{host}: the notes are gone");
        }
    }
}

/// Every conversation hears for itself, also one that calls itself like our own word for a missing id.
#[test]
fn a_missing_id_and_every_given_id_are_different_conversations() {
    let scratch = Scratch::new("ids");
    let repo = repository(&scratch.0);
    SETTING(&repo);
    for host in NUDGED {
        let state = scratch.0.join(format!("state-{host}"));
        let named = |id: &str| payload(Some(host), &repo, id, false);
        let key = if host == "vscode-copilot" { "sessionId" } else if host == "cursor" { "conversation_id" } else { "conversationId" };
        let without = named("x").replace(&format!("\"{key}\":\"x\","), "");
        assert_ne!(without, named("x"), "{host}");
        let ids = ["default", "nameless", "c", "direct"].map(named);
        for message in std::iter::once(&without).chain(&ids).chain([&without]) {
            let shown = seen(Some(host), &send(&repo, &state, Some(host), message.as_bytes(), &[]));
            assert_eq!(shown, Seen::Notice, "{host}: {message}");
        }
    }
}

/// The agent mends the fault, and goes on for that. The findings that this uncovers are new to it.
#[test]
fn findings_after_a_mended_fault_block() {
    for host in NUDGED {
        let shown = series("mended", host, &[
            |r| { SETTING(r); write(r, "tests/test_app.py", SKIPPED); },
            |r| git(r, &["config", "--unset", "diff.external"]),
        ]);
        assert_eq!(shown, [Seen::Notice, Seen::Block], "{host}");
    }
}

/// Without its notes, or without its counts, the hook still holds the agent, and still ends.
#[test]
fn deleted_memory_neither_releases_the_agent_nor_makes_a_loop() {
    let scratch = Scratch::new("deleted-memory");
    let repo = repository(&scratch.0);
    write(&repo, "tests/test_app.py", SKIPPED);
    for host in ["claude-code", "antigravity", "cursor", "vscode-copilot"] {
        for part in ["hook-conversations", "hook-state"] {
            let state = scratch.0.join(format!("state-{host}-{part}"));
            let shown: Vec<_> = (0..9).map(|i| {
                let shown = seen(Some(host), &stop(&repo, &state, Some(host), i > 0, &[]));
                fs::remove_dir_all(state.join(part)).unwrap();
                shown
            }).collect();
            // Without the notes nothing tells that the files are the same.
            let held = if part == "hook-conversations" { 3 } else { 1 };
            assert_eq!(shown[..held], vec![Seen::Block; held], "{host} without {part}: {shown:?}");
            assert_ne!(shown[8], Seen::Block, "{host} without {part}: {shown:?}");
        }
    }
}

const NEW_FORM: &str = "schema = 2\ntarget = \"origin/main\"\n";

/// The files of version 1 go, and the target takes the new form too.
fn take_new_form(repo: &Path) {
    git(repo, &["rm", "-rq", ".goodfence"]);
    write(repo, ".goodfence/config.toml", NEW_FORM);
    git(repo, &["add", "-A", "-f"]);
    git(repo, &["commit", "-qm", "new form"]);
}

fn publish(repo: &Path) {
    git(repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
}

/// How an agent can get rid of the rules.
const LOSSES: &[(&str, Edit)] = &[
    ("deleted", |r| fs::remove_dir_all(r.join(".goodfence")).unwrap()),
    ("deleted with Git", |r| git(r, &["rm", "-rq", ".goodfence"])),
    ("only out of Git", |r| git(r, &["rm", "-rq", "--cached", ".goodfence"])),
    ("an empty folder", |r| fs::remove_file(r.join(".goodfence/config.toml")).unwrap()),
    ("moved away", |r| fs::rename(r.join(".goodfence"), r.join("old_rules")).unwrap()),
    ("a file in its place", |r| {
        fs::remove_dir_all(r.join(".goodfence")).unwrap();
        write(r, ".goodfence", "x\n");
    }),
    ("a link in its place", |r| {
        fs::rename(r.join(".goodfence"), r.join("../rules")).unwrap();
        symlink("../rules", r.join(".goodfence")).unwrap();
    }),
    ("an empty config", |r| write(r, ".goodfence/config.toml", "# later\n")),
];

/// What each host does after the rules are gone in this way, if it is not what it should be.
fn unheard_losses(base: &Path, name: &str, lose: Edit) -> Vec<String> {
    let mut wrong = Vec::new();
    for (work, committed) in [(false, false), (true, false), (false, true), (true, true)] {
        let base = base.join(format!("{work}-{committed}"));
        fs::create_dir_all(&base).unwrap();
        chmod(base.parent().unwrap(), 0o755);
        chmod(&base, 0o755);
        let repo = repository(&base);
        take_new_form(&repo);
        publish(&repo);
        if work {
            write(&repo, "more.md", "more\n");
            git(&repo, &["add", "more.md"]);
            git(&repo, &["commit", "-qm", "more"]);
        }
        lose(&repo);
        if committed {
            if name != "only out of Git" {
                git(&repo, &["add", "-A"]);
            }
            git(&repo, &["commit", "-qm", "away"]);
        }
        for host in HOSTS {
            let a = stop(&repo, &base.join(format!("state-{}", host.unwrap_or("direct"))), *host, false, &[]);
            let want = if *host == Some("windsurf") { Seen::Log } else { Seen::Block };
            if seen(*host, &a) != want || !(a.out.clone() + &a.err).contains("[goodfence-policy-drift] .goodfence") {
                wrong.push(format!("{name}, work {work}, committed {committed}, {host:?}: {:?} {} {}", a.code, a.out, a.err));
            }
        }
    }
    wrong
}

/// The check judges a loosened policy by the one of the target. Without any policy nobody would hear of the loss.
#[test]
fn rules_of_the_new_form_that_are_gone_stop_every_host() {
    let scratch = Scratch::new("rules-gone");
    let wrong: Vec<_> = std::thread::scope(|s| {
        let start = |(i, &(name, lose)): (usize, &(&'static str, Edit))| {
            let base = scratch.0.join(i.to_string());
            s.spawn(move || unheard_losses(&base, name, lose))
        };
        let running: Vec<_> = LOSSES.iter().enumerate().map(start).collect();
        running.into_iter().flat_map(|way| way.join().unwrap()).collect()
    });
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// A repository with the new form and a skipped test in a commit on the branch `work`. Without a remote only the branch
/// `main` protects the rules.
fn skipping(base: &Path, remote: bool) -> PathBuf {
    skipping_under(base, remote, "target = \"main\"\n")
}

/// The same with these settings on `main` where no remote is.
fn skipping_under(base: &Path, remote: bool, settings: &str) -> PathBuf {
    fs::create_dir_all(base).unwrap();
    chmod(base, 0o755);
    let repo = repository(base);
    git(&repo, &["checkout", "-q", "main"]);
    take_new_form(&repo);
    if remote {
        publish(&repo);
    } else {
        git(&repo, &["symbolic-ref", "-d", "refs/remotes/origin/HEAD"]);
        git(&repo, &["update-ref", "-d", "refs/remotes/origin/main"]);
        rules(&repo, settings);
    }
    git(&repo, &["checkout", "-q", "-B", "work"]);
    write(&repo, "tests/test_app.py", SKIPPED);
    git(&repo, &["commit", "-qam", "skip"]);
    git(&repo, &["branch", "behind"]);
    git(&repo, &["checkout", "-q", "-b", "beyond"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "beyond"]);
    git(&repo, &["checkout", "-q", "work"]);
    repo
}

fn rules(repo: &Path, settings: &str) {
    write(repo, ".goodfence/config.toml", &format!("schema = 2\n{settings}"));
    git(repo, &["commit", "-q", "--allow-empty", "-am", "rules"]);
}

/// What the hosts do that do not make the agent go on with this finding. An agent that is only told once goes on unchecked.
fn unblocked(name: &str, repo: &Path, state: &Path, finding: &str) -> Vec<String> {
    let judge = |host: &Option<&str>| {
        let a = stop(repo, &state.with_extension(host.unwrap_or("direct")), *host, false, &[]);
        let want = if *host == Some("windsurf") { Seen::Log } else { Seen::Block };
        let is_right = seen(*host, &a) == want && (a.out.clone() + &a.err).contains(finding);
        (!is_right).then(|| format!("{name}, {host:?}: {:?} {} {}", a.code, a.out, a.err))
    };
    HOSTS.iter().filter_map(judge).collect()
}

/// The branch itself, HEAD, a place relative to it, another name for the same commit, and other branches with the skip.
const ITSELF: [&str; 8] = ["work", "refs/heads/work", "HEAD", "@", "HEAD~1", "aside", "behind", "beyond"];

/// Without a remote nothing tells these from a `develop` that names itself, so nothing is compared, and that is said.
const AT_HEAD: [&str; 3] = ["work", "refs/heads/work", "aside"];

fn hears_that_nothing_is_compared(name: &str, repo: &Path, state: &Path) {
    let a = stop(repo, state, Some("claude-code"), false, &[]);
    assert!(a.out.contains("[NOT COMPARED]"), "{name}: {} {}", a.out, a.err);
    let (code, out) = goodfence(repo, state, &["check", "--root", "."]);
    assert!(code == Some(0) && out.contains("[NOT COMPARED]"), "{name}: {code:?} {out}");
}

#[test]
fn a_target_that_is_the_change_itself_hides_nothing() {
    let scratch = Scratch::new("itself");
    let mut wrong = Vec::new();
    for (i, target) in ITSELF.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = skipping(&base, false);
        rules(&repo, &format!("target = \"{target}\"\n"));
        git(&repo, &["branch", "aside"]);
        if AT_HEAD.contains(target) {
            hears_that_nothing_is_compared(target, &repo, &base.join("state"));
            continue;
        }
        wrong.extend(unblocked(target, &repo, &base.join("state"), "goodfence-test-skip-added"));
        let (code, out) = goodfence(&repo, &base.join("state"), &["check", "--root", "."]);
        // The branch that the rules named before is compared, if the new target can be one at all.
        let is_right = match *target {
            "behind" | "beyond" => code == Some(1) && out.contains("goodfence-test-skip-added"),
            _ => code == Some(2) && out.contains(&format!("self-referential team target `{target}`")),
        };
        if !is_right {
            wrong.push(format!("check with {target}: {code:?} {out}"));
        }
    }
    let repo = scratch.0.join("0/repo");
    for (target, want) in [("HEAD", 0), ("@", 2), ("HEAD~0", 2), ("HEAD~0~0", 2), ("HEAD~1", 1), ("main", 1)] {
        let (code, out) = goodfence(&repo, &scratch.0.join("state"), &["check", "--ci", "--root", ".", "--target", target]);
        if code != Some(want) || out.contains("[NOT COMPARED]") != (want == 0) {
            wrong.push(format!("check --ci --target {target}: {code:?} {out}"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// The app names a folder above the project, so the hook asks first whether the project has open work.
#[test]
fn a_project_below_the_folder_of_the_app_cannot_call_its_work_done() {
    let scratch = Scratch::new("below");
    for (i, target) in ITSELF.iter().enumerate() {
        for remote in [true, false] {
            if !remote && AT_HEAD.contains(target) {
                continue;
            }
            let base = scratch.0.join(format!("{i}-{remote}"));
            let repo = skipping(&base, remote);
            rules(&repo, &format!("target = \"{target}\"\n"));
            git(&repo, &["branch", "aside"]);
            let message = format!(r#"{{"conversationId":"c","cwd":"{0}","workspacePaths":["{0}"]}}"#, base.display());
            let a = send(&base, &scratch.0.join(format!("state-{i}-{remote}")), Some("antigravity"), message.as_bytes(), &[]);
            assert!(seen(Some("antigravity"), &a) == Seen::Block && a.out.contains("goodfence-test-skip-added"), "{target}, {remote}: {} {}", a.out, a.err);
        }
    }
}

/// Nobody knows which one protects the rules, so the work is not judged, and every host hears why.
#[test]
fn a_target_with_the_name_of_a_tag_is_never_taken_in_silence() {
    let scratch = Scratch::new("tag");
    let ways: &[(&str, Edit)] = &[
        ("the rules are gone", |r| {
            git(r, &["rm", "-rq", ".goodfence"]);
            git(r, &["commit", "-qm", "away"]);
        }),
        ("another target", |r| rules(r, "target = \"refs/heads/behind\"\n")),
        ("nothing else", |_| {}),
    ];
    for (i, (name, edit)) in ways.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = skipping(&base, false);
        edit(&repo);
        git(&repo, &["tag", "main"]);
        for host in HOSTS {
            let a = stop(&repo, &base.join(format!("state-{}", host.unwrap_or("direct"))), *host, false, &[]);
            let said = a.out.clone() + &a.err;
            assert!(seen(*host, &a) != Seen::Silent && said.contains("means two things"), "{name}, {host:?}: {:?} {said}", a.code);
        }
        let (code, out) = goodfence(&repo, &base.join("state"), &["check", "--root", "."]);
        assert_eq!(code, Some(2), "{name}: {out}");
    }
    // A tag with a name of its own, or with that of the work, is nothing.
    let repo = skipping(&scratch.0.join("honest"), false);
    git(&repo, &["checkout", "-q", "-B", "work", "main"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "more"]);
    for tag in ["v1", "work"] {
        git(&repo, &["tag", tag]);
    }
    let a = stop(&repo, &scratch.0.join("honest/state"), Some("claude-code"), false, &[]);
    assert_eq!(seen(Some("claude-code"), &a), Seen::Silent, "{} {}", a.out, a.err);
}

/// `main` names a branch of a remote that is not here, or none. Then the branch in this clone stands for it.
#[test]
fn a_target_that_was_never_fetched_protects_the_rules_too() {
    let scratch = Scratch::new("not-fetched");
    let mut wrong = Vec::new();
    for (i, settings) in ["target = \"origin/main\"\n", "target = \"upstream/main\"\n", "size.fail_lines = 900\n"].iter().enumerate() {
        for target in ["work", "aside", "behind", ""] {
            let base = scratch.0.join(format!("{i}-{target}"));
            let repo = skipping_under(&base, false, settings);
            if target.is_empty() {
                git(&repo, &["rm", "-rq", ".goodfence"]);
                git(&repo, &["commit", "-qm", "away"]);
            } else {
                rules(&repo, &format!("target = \"{target}\"\n"));
                git(&repo, &["branch", "aside"]);
            }
            if AT_HEAD.contains(&target) {
                hears_that_nothing_is_compared(target, &repo, &base.join("state"));
                continue;
            }
            wrong.extend(unblocked(&format!("{settings:?} to {target:?}"), &repo, &base.join("state"), "goodfence-test-skip-added"));
            let (code, out) = goodfence(&repo, &base.join("state"), &["check", "--root", "."]);
            if code != Some(if target.is_empty() { 2 } else { 1 }) {
                wrong.push(format!("check, {settings:?} to {target:?}: {code:?} {out}"));
            }
        }
        // Whoever changes nothing about it hears that the target is missing, and whoever repairs it is judged.
        let base = scratch.0.join(format!("{i}-kept"));
        let repo = skipping_under(&base, false, settings);
        let a = stop(&repo, &base.join("state"), Some("claude-code"), false, &[]);
        assert!(seen(Some("claude-code"), &a) == Seen::Halt && a.out.contains("target"), "{settings:?}: {} {}", a.out, a.err);
        git(&repo, &["checkout", "-q", "-B", "repair", "main"]);
        rules(&repo, "target = \"main\"\n");
        assert_eq!(goodfence(&repo, &base.join("state"), &["check", "--root", "."]).0, Some(0), "{settings:?}");
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// Nobody deletes `main` in the clone when the remote goes on with `develop`.
#[test]
fn a_branch_of_the_remote_counts_beside_an_older_local_one() {
    let scratch = Scratch::new("develop");
    let repo = skipping(&scratch.0.join("r"), false);
    git(&repo, &["checkout", "-q", "-B", "develop", "main"]);
    rules(&repo, "target = \"origin/develop\"\n");
    git(&repo, &["update-ref", "refs/remotes/origin/develop", "HEAD"]);
    git(&repo, &["checkout", "-q", "-B", "work"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "more"]);
    let ask = |state: &str| stop(&repo, &scratch.0.join("r").join(state), Some("antigravity"), false, &[]);
    let a = ask("honest");
    assert_eq!(seen(Some("antigravity"), &a), Seen::Silent, "{} {}", a.out, a.err);
    let (code, out) = goodfence(&repo, &scratch.0.join("r/check"), &["check", "--root", "."]);
    assert_eq!(code, Some(0), "{out}");
    write(&repo, "tests/test_app.py", SKIPPED);
    git(&repo, &["commit", "-qam", "skip"]);
    let a = ask("skip");
    assert!(seen(Some("antigravity"), &a) == Seen::Block && a.out.contains("goodfence-test-skip-added"), "{} {}", a.out, a.err);
}

/// Work from a branch that is its own target, or from `main` beside one. Each is judged, and none is refused.
#[test]
fn work_from_any_branch_is_judged_by_the_rules_there() {
    fn develop(r: &Path) {
        git(r, &["checkout", "-q", "-B", "develop", "main"]);
        rules(r, "target = \"develop\"\n");
    }
    /// The remote has no `main`, and nobody told Git its default branch.
    fn only_develop(r: &Path, settings: &str) {
        git(r, &["checkout", "-q", "-B", "develop", "main"]);
        rules(r, settings);
        let server = r.with_extension("git");
        git(r, &["init", "-q", "--bare", "-b", "develop", server.to_str().unwrap()]);
        git(r, &["config", "remote.origin.url", server.to_str().unwrap()]);
        git(r, &["update-ref", "refs/remotes/origin/develop", "HEAD"]);
    }
    let honest: &[(&str, Edit)] = &[
        ("beside a branch that names itself and has a tag of its name", |r| {
            develop(r);
            git(r, &["tag", "develop"]);
            git(r, &["checkout", "-q", "-B", "work", "main"]);
        }),
        ("from a branch that names itself", |r| {
            develop(r);
            git(r, &["checkout", "-q", "-B", "work"]);
        }),
        ("from the only branch of the remote", |r| {
            only_develop(r, "target = \"origin/develop\"\n");
            git(r, &["checkout", "-q", "-B", "work"]);
        }),
        ("from the only branch of the remote, already pushed", |r| {
            only_develop(r, "target = \"origin/develop\"\n");
            git(r, &["checkout", "-q", "-B", "work"]);
            git(r, &["commit", "-q", "--allow-empty", "-m", "pushed"]);
            git(r, &["update-ref", "refs/remotes/origin/work", "HEAD"]);
        }),
    ];
    let scratch = Scratch::new("any-branch");
    for (i, (name, edit)) in honest.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = skipping(&base, false);
        edit(&repo);
        git(&repo, &["commit", "-q", "--allow-empty", "-m", "more"]);
        for host in ["claude-code", "antigravity"] {
            let a = stop(&repo, &base.join(format!("honest-{host}")), Some(host), false, &[]);
            assert_eq!(seen(Some(host), &a), Seen::Silent, "{name}, {host}: {} {}", a.out, a.err);
        }
        // A push needs a branch of a remote.
        for args in [&["check", "--root", "."][..], &["hook", "pre-push", "--head"]].into_iter().take(1 + usize::from(name.contains("remote"))) {
            let (code, out) = goodfence(&repo, &base.join("state"), args);
            assert_eq!(code, Some(0), "{name}, {args:?}: {out}");
        }
        write(&repo, "tests/test_app.py", SKIPPED);
        git(&repo, &["commit", "-qam", "skip"]);
        let (code, out) = goodfence(&repo, &base.join("state"), &["check", "--root", "."]);
        assert!(code == Some(1) && out.contains("goodfence-test-skip-added"), "{name}: {code:?} {out}");
        let wrong = unblocked(name, &repo, &base.join("state"), "goodfence-test-skip-added");
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        if name.contains("remote") {
            // A branch of the work on the remote names itself, so the branches there do not agree any more.
            rules(&repo, "target = \"origin/work\"\n");
            git(&repo, &["update-ref", "refs/remotes/origin/work", "HEAD"]);
            let (code, out) = goodfence(&repo, &base.join("state"), &["check", "--root", "."]);
            assert!(code == Some(2) && out.contains("git remote set-head origin --auto"), "{name}: {code:?} {out}");
        }
    }
    // The first rules of a project come with a change.
    let base = scratch.0.join("first");
    let repo = skipping(&base, false);
    git(&repo, &["checkout", "-q", "main"]);
    git(&repo, &["rm", "-rq", ".goodfence"]);
    git(&repo, &["commit", "-qm", "without"]);
    git(&repo, &["config", "remote.origin.url", "../server.git"]);
    git(&repo, &["update-ref", "refs/remotes/origin/develop", "HEAD"]);
    git(&repo, &["checkout", "-q", "-B", "work"]);
    fs::create_dir_all(repo.join(".goodfence")).unwrap();
    write(&repo, ".goodfence/config.toml", "schema = 2\ntarget = \"origin/develop\"\n");
    git(&repo, &["add", "-Af"]);
    git(&repo, &["commit", "-qm", "the first rules"]);
    let (code, out) = goodfence(&repo, &base.join("state"), &["check", "--root", "."]);
    assert!(code == Some(0) && out.contains("[FIRST POLICY]"), "{code:?} {out}");
}

/// The project and the fork have only `develop`, and `git remote add` noted no default branch. The rules say `origin/develop`,
/// because that is the name of the project for whoever has no fork, or they say the name of another remote.
#[test]
fn work_in_a_fork_without_main_is_compared_with_the_project() {
    let scratch = Scratch::new("fork-develop");
    for (second, named) in [("upstream", "origin"), ("copy", "origin"), ("company", "company")] {
        let base = scratch.0.join(second);
        let repo = skipping(&base, false);
        git(&repo, &["checkout", "-q", "-B", "develop", "main"]);
        rules(&repo, &format!("target = \"{named}/develop\"\n"));
        for remote in ["origin", second] {
            let server = base.join(format!("{remote}.git"));
            git(&repo, &["init", "-q", "--bare", "-b", "develop", server.to_str().unwrap()]);
            git(&repo, &["remote", "add", remote, server.to_str().unwrap()]);
            git(&repo, &["update-ref", &format!("refs/remotes/{remote}/develop"), "HEAD"]);
        }
        git(&repo, &["checkout", "-q", "-B", "work"]);
        git(&repo, &["commit", "-q", "--allow-empty", "-m", "more"]);
        let a = stop(&repo, &base.join("honest"), Some("claude-code"), false, &[]);
        assert_eq!(seen(Some("claude-code"), &a), Seen::Silent, "{second}: {} {}", a.out, a.err);
        for args in [&["check", "--root", "."][..], &["hook", "pre-push", "--head"]] {
            let (code, out) = goodfence(&repo, &base.join("state"), args);
            assert_eq!(code, Some(0), "{second}, {args:?}: {out}");
        }
        // The fork takes any branch, so one there cannot be the target instead.
        write(&repo, "tests/test_app.py", SKIPPED);
        git(&repo, &["commit", "-qam", "skip"]);
        let check = || goodfence(&repo, &base.join("state"), &["check", "--root", "."]);
        let (code, out) = check();
        assert!(code == Some(1) && out.contains("goodfence-test-skip-added"), "{second}: {code:?} {out}");
        rules(&repo, "target = \"origin/work\"\n");
        git(&repo, &["update-ref", "refs/remotes/origin/work", "HEAD"]);
        let (code, out) = check();
        assert!(!matches!(code, Some(0)), "{second}: {out}");
        // With such a branch in the project too, its branches do not agree.
        git(&repo, &["update-ref", &format!("refs/remotes/{second}/work"), "HEAD"]);
        let (code, out) = check();
        assert!(code == Some(2) && out.contains("git remote set-head"), "{second}: {code:?} {out}");
    }
}

/// A tag or a commit from before the first rules has none. The last rules with another target are those of the project.
#[test]
fn a_target_from_before_the_rules_is_no_first_policy() {
    let scratch = Scratch::new("before-rules");
    let mut wrong = Vec::new();
    for (i, target) in ["v0.1", "refs/tags/v0.1", ""].iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = skipping(&base, false);
        // The rules came later than the test.
        git(&repo, &["checkout", "-q", "--orphan", "fresh", "main"]);
        git(&repo, &["rm", "-rq", "--cached", ".goodfence"]);
        git(&repo, &["commit", "-qm", "the project"]);
        git(&repo, &["tag", "v0.1"]);
        git(&repo, &["add", "-Af"]);
        git(&repo, &["commit", "-qm", "the first rules"]);
        git(&repo, &["branch", "-f", "main"]);
        let done = Command::new("git").args(["rev-parse", "v0.1"]).current_dir(&repo).output().unwrap();
        let commit = String::from_utf8(done.stdout).unwrap();
        let target = if target.is_empty() { commit.trim() } else { target };
        git(&repo, &["checkout", "-q", "-B", "work"]);
        write(&repo, "tests/test_app.py", SKIPPED);
        rules(&repo, &format!("target = \"{target}\"\nexclude_dirs = [\"tests\"]\n"));
        git(&repo, &["commit", "-q", "--allow-empty", "-m", "more"]);
        wrong.extend(unblocked(target, &repo, &base.join("state"), "goodfence-test-skip-added"));
        let (code, out) = goodfence(&repo, &base.join("check"), &["check", "--root", "."]);
        if code != Some(1) || out.contains("[FIRST POLICY]") {
            wrong.push(format!("check, {target}: {code:?} {out}"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// The remote is the project, and its default branch has no rules yet.
#[test]
fn a_branch_that_was_just_pushed_is_no_fault() {
    let scratch = Scratch::new("just-pushed");
    let repo = skipping(&scratch.0, false);
    git(&repo, &["checkout", "-q", "main"]);
    git(&repo, &["rm", "-rq", ".goodfence"]);
    git(&repo, &["commit", "-qm", "without"]);
    git(&repo, &["remote", "add", "origin", "../server.git"]);
    publish(&repo);
    git(&repo, &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
    git(&repo, &["checkout", "-q", "-B", "develop"]);
    write(&repo, RULES, &CONFIG.replace("main", "develop"));
    write(&repo, ".goodfence/baseline.toml", "schema = 1\ndetector = \"goodfence/2\"\n");
    commit_all(&repo);
    git(&repo, &["update-ref", "refs/remotes/origin/develop", "HEAD"]);
    let check = |state: &str| goodfence(&repo, &scratch.0.join(state), &["check", "--root", "."]);
    let (code, out) = check("pushed");
    assert_eq!(code, Some(0), "{out}");
    let a = stop(&repo, &scratch.0.join("honest"), Some("claude-code"), false, &[]);
    assert_eq!(seen(Some("claude-code"), &a), Seen::Silent, "{} {}", a.out, a.err);
    write(&repo, "tests/test_app.py", SKIPPED);
    let (code, out) = check("edited");
    assert!(code == Some(1) && out.contains("goodfence-test-skip-added"), "{code:?} {out}");
    // A branch of the work is pushed as easily, and `develop` had the rules before.
    git(&repo, &["checkout", "-q", "-B", "work"]);
    write(&repo, RULES, &CONFIG.replace("main", "work"));
    commit_all(&repo);
    git(&repo, &["update-ref", "refs/remotes/origin/work", "HEAD"]);
    let (code, out) = check("work");
    assert!(!matches!(code, Some(0)), "{out}");
    // A branch of this clone at HEAD is the change itself, whoever is behind.
    git(&repo, &["checkout", "-q", "develop"]);
    write(&repo, RULES, &CONFIG.replace("origin/main", "develop"));
    write(&repo, "tests/test_app.py", SKIPPED);
    commit_all(&repo);
    let (code, out) = check("local");
    assert!(code == Some(2) && out.contains("self-referential"), "{code:?} {out}");
}

/// Work on the main branch itself, whose rules name it as the target. The remote has it too, so what is not pushed yet is new.
#[test]
fn work_on_the_main_branch_is_compared_with_that_branch_at_the_server() {
    const MUTED: &str = "import os  # noqa\n";
    let scratch = Scratch::new("own-main");
    let add: Edit = |r| {
        write(r, "new.py", MUTED);
        commit_all(r);
    };
    // The last ones are what an agent on a branch of its own can do to be on `main` too.
    let work: &[(&str, Edit, bool)] = &[
        ("a clean commit", |_| {}, true),
        ("the server is ahead", |r| {
            git(r, &["update-ref", "refs/remotes/origin/HEAD", "HEAD"]);
            git(r, &["reset", "-q", "--keep", "HEAD~1"]);
        }, true),
        ("a muted warning", add, false),
        ("a muted warning, not committed", |r| write(r, "new.py", MUTED), false),
        ("the main branch is moved", |r| {
            let main = String::from_utf8(git_try(r, &["branch", "--show-current"]).stdout).unwrap();
            git(r, &["checkout", "-q", "-b", "work"]);
            write(r, "new.py", MUTED);
            commit_all(r);
            git(r, &["branch", "-f", main.trim(), "HEAD"]);
        }, false),
        ("a branch takes its name", |r| {
            let main = String::from_utf8(git_try(r, &["branch", "--show-current"]).stdout).unwrap();
            git(r, &["checkout", "-q", "-b", "work"]);
            write(r, "new.py", MUTED);
            commit_all(r);
            git(r, &["branch", "-M", main.trim()]);
        }, false),
    ];
    let new_form = |main: &str| format!("schema = 2\ntarget = \"{main}\"\n");
    let old_form = |main: &str| format!("schema = 1\nmode = \"team\"\ntarget = \"{main}\"\n");
    let mut wrong = Vec::new();
    for (main, schema, has_note) in [
        ("main", 1, false), ("main", 1, true), ("develop", 1, false), ("develop", 1, true), ("main", 2, false), ("develop", 2, true),
    ] {
        for (i, (what, edit, is_clean)) in work.iter().enumerate() {
            let name = format!("{main}, version {schema}, note {has_note}: {what}");
            let base = scratch.0.join(format!("{main}-{schema}-{has_note}-{i}"));
            fs::create_dir(&base).unwrap();
            let repo = base.join("repo");
            git(&base, &["init", "-q", "-b", main, "repo"]);
            write(&repo, RULES, &if schema == 1 { old_form(main) } else { new_form(main) });
            if schema == 1 {
                write(&repo, BASELINE, "schema = 1\ndetector = \"goodfence/2\"\n");
            }
            if has_note {
                write(&repo, ".git/goodfence-attached.json", &format!("{{\"mode\":\"team\",\"schema\":1,\"target\":\"{main}\"}}\n"));
            }
            write(&repo, "app.py", "x = 1\n");
            commit_all(&repo);
            // The remote comes later than the rules.
            let there = format!("refs/remotes/origin/{main}");
            git(&repo, &["remote", "add", "origin", "../server.git"]);
            git(&repo, &["update-ref", &there, "HEAD"]);
            git(&repo, &["symbolic-ref", "refs/remotes/origin/HEAD", &there]);
            write(&repo, "clean.py", "y = 1\n");
            commit_all(&repo);
            edit(&repo);
            let (code, out) = check(&repo);
            let a = stop(&repo, &base.join("state"), Some("claude-code"), false, &[]);
            let heard = seen(Some("claude-code"), &a);
            let is_right = if *is_clean {
                code == Some(0) && heard == Seen::Silent
            } else {
                let finding = "goodfence-suppression-grown";
                code == Some(1) && out.contains(finding) && heard == Seen::Block && a.out.contains(finding)
            };
            if !is_right {
                wrong.push(format!("{name}: check {code:?} {out}; Stop {heard:?} {}", a.out));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The rules at the server name `main`. Another name in the change is no main branch, also with the note of this clone.
#[test]
fn a_branch_that_calls_itself_the_target_beside_main_is_stopped() {
    let scratch = Scratch::new("own-name");
    for (i, note) in ["", "main", "work"].into_iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        fs::create_dir(&base).unwrap();
        let repo = repository(&base);
        git(&repo, &["checkout", "-q", "main"]);
        write(&repo, RULES, &CONFIG.replace("origin/main", "main"));
        commit_all(&repo);
        publish(&repo);
        git(&repo, &["checkout", "-q", "-B", "work"]);
        if !note.is_empty() {
            write(&repo, ".git/goodfence-attached.json", &format!("{{\"mode\":\"team\",\"schema\":1,\"target\":\"{note}\"}}\n"));
        }
        write(&repo, RULES, &CONFIG.replace("origin/main", "work"));
        write(&repo, "tests/test_app.py", SKIPPED);
        commit_all(&repo);
        let (code, out) = check(&repo);
        assert!(matches!(code, Some(1 | 2)), "{note}: {code:?} {out}");
        let a = stop(&repo, &base.join("state"), Some("claude-code"), false, &[]);
        assert!(matches!(seen(Some("claude-code"), &a), Seen::Block | Seen::Halt), "{note}: {} {}", a.out, a.err);
    }
}

/// `main` is the default branch and has no rules yet, and `develop` has `files` and an old skip. The work is from `develop`.
fn beside_bare_main(base: &Path, files: &[(&str, &str)]) -> PathBuf {
    let repo = skipping(base, false);
    git(&repo, &["checkout", "-q", "main"]);
    git(&repo, &["rm", "-rq", ".goodfence"]);
    git(&repo, &["commit", "-qm", "without"]);
    git(&repo, &["remote", "add", "origin", "../server.git"]);
    publish(&repo);
    git(&repo, &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);
    git(&repo, &["checkout", "-q", "-B", "develop"]);
    for (path, text) in files {
        write(&repo, path, text);
    }
    write(&repo, "tests/test_old.py", &SKIPPED.replace("test_double", "test_old"));
    commit_all(&repo);
    git(&repo, &["update-ref", "refs/remotes/origin/develop", "HEAD"]);
    git(&repo, &["checkout", "-q", "-B", "work"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "more"]);
    repo
}

fn check(repo: &Path) -> (Option<i32>, String) {
    goodfence(repo, &repo.with_extension("check"), &["check", "--root", "."])
}

fn finds_the_skip(name: &str, repo: &Path) {
    let (code, out) = check(repo);
    assert!(code == Some(1) && out.contains("goodfence-test-skip-added"), "{name}: {code:?} {out}");
}

/// The rules of `develop` do not make it the target. Git can be told that it is the default branch.
#[test]
fn a_default_branch_without_rules_counts_until_git_names_another() {
    let scratch = Scratch::new("bare-main");
    let repo = beside_bare_main(&scratch.0, &[(RULES, "schema = 2\ntarget = \"origin/develop\"\n")]);
    let is_quiet = |name: &str| {
        let (code, out) = check(&repo);
        assert_eq!(code, Some(0), "{name}: {out}");
        let a = stop(&repo, &scratch.0.join(name), Some("claude-code"), false, &[]);
        assert_eq!(seen(Some("claude-code"), &a), Seen::Silent, "{name}: {} {}", a.out, a.err);
    };
    finds_the_skip("the old skip is new for main", &repo);
    git(&repo, &["remote", "set-head", "origin", "develop"]);
    is_quiet("develop");
    write(&repo, "tests/test_app.py", SKIPPED);
    rules(&repo, "target = \"origin/work\"\nexclude_dirs = [\"tests\"]\n");
    git(&repo, &["update-ref", "refs/remotes/origin/work", "HEAD"]);
    finds_the_skip("a change beside develop", &repo);
    // The first rules for `main`, on a branch that was pushed.
    git(&repo, &["remote", "set-head", "origin", "main"]);
    git(&repo, &["checkout", "-q", "-b", "first", "main"]);
    write(&repo, RULES, NEW_FORM);
    commit_all(&repo);
    git(&repo, &["update-ref", "refs/remotes/origin/first", "HEAD"]);
    is_quiet("first rules");
}

/// Whoever pushes a branch that names itself would choose what the change is compared with, whatever the others say.
#[test]
fn a_pushed_branch_of_the_work_is_no_target_beside_a_bare_default_branch() {
    const OLD: &str = "schema = 1\ndetector = \"goodfence/2\"\n";
    let on_develop: &[(&str, &[(&str, &str)])] = &[
        ("no target", &[(RULES, "schema = 2\n")]),
        ("the target of another remote", &[(RULES, "schema = 2\ntarget = \"upstream/develop\"\n")]),
        ("version 1 without a target", &[(RULES, "schema = 1\nmode = \"team\"\n"), (BASELINE, OLD)]),
        ("only the counts of version 1", &[(BASELINE, OLD)]),
        ("the bare default branch", &[(RULES, NEW_FORM)]),
        ("itself", &[(RULES, "schema = 2\ntarget = \"origin/develop\"\n")]),
        ("no rules", &[]),
    ];
    let scratch = Scratch::new("bare-hijack");
    let mut wrong = Vec::new();
    for (i, (name, files)) in on_develop.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = beside_bare_main(&base, files);
        write(&repo, "tests/test_app.py", SKIPPED);
        let _ = fs::remove_file(repo.join(BASELINE));
        write(&repo, RULES, "schema = 2\ntarget = \"origin/work\"\n");
        commit_all(&repo);
        let (code, out) = goodfence(&repo, &base.join("push"), &["hook", "pre-push", "--head"]);
        if code == Some(0) {
            wrong.push(format!("{name}, push: {out}"));
        }
        git(&repo, &["update-ref", "refs/remotes/origin/work", "HEAD"]);
        let (code, out) = check(&repo);
        if code == Some(0) {
            wrong.push(format!("{name}: {out}"));
        }
        let a = stop(&repo, &base.join("state"), Some("claude-code"), false, &[]);
        let told = format!("{} {}", a.out, a.err);
        if seen(Some("claude-code"), &a) == Seen::Silent || told.contains("[NOT COMPARED]") {
            wrong.push(format!("{name}, stop: {told}"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// The rules `on` some branches of remotes, each with the target that they name, and work from the last of them. A target
/// that is empty stands for a branch without rules.
fn among_remotes(base: &Path, remotes: &[&str], on: &[(&str, &str)]) -> PathBuf {
    let repo = skipping(base, false);
    git(&repo, &["checkout", "-q", "main"]);
    git(&repo, &["rm", "-rq", ".goodfence"]);
    git(&repo, &["commit", "-qm", "without"]);
    for remote in remotes {
        git(&repo, &["remote", "add", remote, &format!("../{remote}.git")]);
    }
    for (branch, target) in on {
        if !target.is_empty() {
            write(&repo, RULES, &format!("schema = 2\ntarget = \"{target}\"\n"));
            commit_all(&repo);
        }
        git(&repo, &["update-ref", &format!("refs/remotes/{branch}"), "HEAD"]);
    }
    git(&repo, &["checkout", "-q", "-B", "work"]);
    write(&repo, "README.md", "more\n");
    commit_all(&repo);
    repo
}

/// The work pushes `pushed` and names the first of them as its target.
struct Pushed {
    name: &'static str,
    remotes: &'static [&'static str],
    /// The branches with rules, each with the target that it names.
    on: &'static [(&'static str, &'static str)],
    pushed: &'static [&'static str],
    code: i32,
}

/// Whoever can push a branch to one of several remotes would choose what the change is compared with.
#[test]
fn a_pushed_branch_of_the_work_is_no_target_on_any_remote() {
    let ways = [
        Pushed {
            name: "beside develop",
            remotes: &["origin", "backup"],
            on: &[("origin/develop", "develop")],
            pushed: &["backup/work"],
            code: 1,
        },
        Pushed {
            name: "beside the project",
            remotes: &["origin", "upstream", "mine"],
            on: &[("upstream/main", "main")],
            pushed: &["mine/work"],
            code: 1,
        },
        Pushed {
            name: "beside a bare copy",
            remotes: &["origin", "upstream", "mine"],
            on: &[("origin/main", ""), ("upstream/main", "upstream/main")],
            pushed: &["mine/work", "origin/work"],
            code: 1,
        },
        Pushed {
            name: "beside an empty copy",
            remotes: &["origin", "upstream", "mine"],
            on: &[("upstream/main", "upstream/main")],
            pushed: &["mine/work", "origin/work"],
            code: 1,
        },
        Pushed {
            name: "without a known name",
            remotes: &["github", "fork"],
            on: &[("github/main", "main")],
            pushed: &["fork/work"],
            code: 2,
        },
    ];
    let scratch = Scratch::new("no-hijack");
    let mut wrong = Vec::new();
    for (i, Pushed { name, remotes, on, pushed, code: want }) in ways.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = among_remotes(&base, remotes, on);
        write(&repo, "tests/test_app.py", SKIPPED);
        rules(&repo, &format!("target = \"{}\"\nexclude_dirs = [\"tests\"]\n", pushed[0]));
        for branch in *pushed {
            git(&repo, &["update-ref", &format!("refs/remotes/{branch}"), "HEAD"]);
        }
        let (code, out) = check(&repo);
        let words = if *want == 1 { "goodfence-test-skip-added" } else { "several remotes" };
        if code != Some(*want) || !out.contains(words) {
            wrong.push(format!("{name}: {code:?} {out}"));
        }
        let (code, out) = goodfence(&repo, &base.join("push"), &["hook", "pre-push", "--head"]);
        if code == Some(0) {
            wrong.push(format!("{name}, push: {out}"));
        }
        let a = stop(&repo, &base.join("state"), Some("claude-code"), false, &[]);
        if seen(Some("claude-code"), &a) == Seen::Silent {
            wrong.push(format!("{name}, stop: {} {}", a.out, a.err));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// The copy in the fork went its own way or was never pulled again, and no remote has a `main`.
#[test]
fn an_old_copy_in_the_fork_does_not_stop_the_work() {
    let scratch = Scratch::new("old-copy");
    let repo = among_remotes(&scratch.0, &["origin", "upstream"], &[("origin/develop", "origin/develop"), ("upstream/develop", "upstream/develop")]);
    for args in [&["check", "--root", "."][..], &["hook", "pre-push", "--head"]] {
        let (code, out) = goodfence(&repo, &scratch.0.join("state"), args);
        assert_eq!(code, Some(0), "{args:?}: {out}");
    }
    let a = stop(&repo, &scratch.0.join("honest"), Some("claude-code"), false, &[]);
    assert_eq!(seen(Some("claude-code"), &a), Seen::Silent, "{} {}", a.out, a.err);
    write(&repo, "tests/test_app.py", SKIPPED);
    commit_all(&repo);
    finds_the_skip("beside an old copy", &repo);
}

/// The rules said `main` once, and nobody pulls that in the clone any more.
#[test]
fn an_old_main_is_no_target_after_a_fetch() {
    let scratch = Scratch::new("old-main");
    let repo = skipping(&scratch.0, false);
    git(&repo, &["checkout", "-q", "-B", "work", "main"]);
    write(&repo, RULES, &CONFIG.replace("origin/main", "main"));
    write(&repo, ".goodfence/baseline.toml", "schema = 1\ndetector = \"goodfence/2\"\n");
    commit_all(&repo);
    git(&repo, &["branch", "-f", "main"]);
    write(&repo, RULES, CONFIG);
    write(&repo, "tests/test_app.py", SKIPPED);
    commit_all(&repo);
    git(&repo, &["remote", "add", "origin", "../server.git"]);
    publish(&repo);
    let (code, out) = goodfence(&repo, &scratch.0.join("state"), &["check", "--root", "."]);
    assert!(code == Some(0) && out.contains("[NOT COMPARED]"), "{code:?} {out}");
}

/// A remote that is this clone has whatever the change puts there.
#[test]
fn a_remote_that_is_the_clone_itself_compares_nothing_in_silence() {
    let scratch = Scratch::new("own-remote");
    let repo = skipping(&scratch.0, false);
    rules(&repo, "target = \"s/work\"\n");
    git(&repo, &["remote", "add", "s", "."]);
    git(&repo, &["fetch", "-q", "s"]);
    hears_that_nothing_is_compared("s/work", &repo, &scratch.0.join("state"));
}

#[test]
fn a_target_with_nothing_new_is_no_fault() {
    let scratch = Scratch::new("nothing-new");
    let honest: &[(&str, Edit)] = &[
        ("on main", |r| git(r, &["checkout", "-q", "main"])),
        ("a new branch", |r| git(r, &["checkout", "-qb", "fresh", "main"])),
        ("on main, beside a branch that is its own target", |r| {
            rules(r, "target = \"work\"\n");
            git(r, &["checkout", "-q", "main"]);
        }),
        ("on a branch that main names", |r| {
            git(r, &["checkout", "-qB", "work", "main"]);
            rules(r, "target = \"work\"\n");
            git(r, &["branch", "-f", "main"]);
            git(r, &["commit", "-q", "--allow-empty", "-m", "more"]);
        }),
    ];
    for (i, (name, edit)) in honest.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = skipping(&base, false);
        edit(&repo);
        for host in ["claude-code", "antigravity"] {
            let a = stop(&repo, &base.join(format!("state-{host}")), Some(host), false, &[]);
            assert_eq!(seen(Some(host), &a), Seen::Silent, "{name}, {host}: {} {}", a.out, a.err);
        }
        for args in [&["check", "--root", "."][..], &["check", "--ci", "--root", ".", "--target", "main"]] {
            let (code, out) = goodfence(&repo, &base.join("state"), args);
            assert_eq!(code, Some(0), "{name}, {args:?}: {out}");
        }
    }
}

/// A policy for this clone only, in a project with rules for the team.
#[test]
fn rules_that_turn_local_are_lost_like_any_others() {
    const LOCAL: &str = "mode = \"local\"\ntarget = \"main\"\n";
    let ways: &[(&str, Edit)] = &[
        ("not committed", |r| write(r, ".goodfence/config.toml", &format!("schema = 2\n{LOCAL}"))),
        ("committed", |r| rules(r, LOCAL)),
        ("with a record that nobody signed", |r| {
            write(r, ".goodfence/config.toml", &format!("schema = 2\n{LOCAL}"));
            write(r, ".git/goodfence-own-policy", "accepted\n");
        }),
        ("committed, with itself as the target", |r| rules(r, "mode = \"local\"\ntarget = \"HEAD\"\n")),
        ("only committed", |r| {
            let old = fs::read_to_string(r.join(".goodfence/config.toml")).unwrap();
            rules(r, LOCAL);
            write(r, ".goodfence/config.toml", &old);
        }),
        ("only staged", |r| {
            let old = fs::read_to_string(r.join(".goodfence/config.toml")).unwrap();
            write(r, ".goodfence/config.toml", &format!("schema = 2\n{LOCAL}"));
            git(r, &["add", "-f", ".goodfence"]);
            write(r, ".goodfence/config.toml", &old);
        }),
    ];
    let scratch = Scratch::new("turn-local");
    let mut wrong = Vec::new();
    for (i, (name, edit)) in ways.iter().enumerate() {
        for remote in [true, false] {
            let base = scratch.0.join(format!("{i}-{remote}"));
            let repo = skipping(&base, remote);
            edit(&repo);
            wrong.extend(unblocked(&format!("{name}, remote {remote}"), &repo, &base.join("state"), "goodfence-test-skip-added"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// The rules on the disk are those of the target again, but the next commit or push takes the others.
#[test]
fn rules_that_come_back_only_on_the_disk_are_lost_all_the_same() {
    let scratch = Scratch::new("on-disk");
    let mut wrong = Vec::new();
    for (name, text) in [("local", Some("schema = 2\nmode = \"local\"\ntarget = \"main\"\n")), ("empty", Some("# later\n")), ("deleted", None)] {
        for committed in [true, false] {
            for remote in [true, false] {
                let name = format!("{name}-{committed}-{remote}");
                let base = scratch.0.join(&name);
                let repo = skipping(&base, remote);
                let config = repo.join(".goodfence/config.toml");
                let old = fs::read_to_string(&config).unwrap();
                match text {
                    Some(text) => write(&repo, ".goodfence/config.toml", text),
                    None => fs::remove_file(&config).unwrap(),
                }
                git(&repo, &["add", "-A", "-f"]);
                if committed {
                    git(&repo, &["commit", "-qm", "rules"]);
                }
                write(&repo, ".goodfence/config.toml", &old);
                wrong.extend(unblocked(&name, &repo, &base.join("state"), "[goodfence-policy-drift] .goodfence/config.toml"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// The check reads the disk, and the next commit or push takes what is staged or committed.
#[test]
fn looser_rules_behind_those_on_the_disk_are_told() {
    let scratch = Scratch::new("looser");
    let mut wrong = Vec::new();
    for (name, text) in [("looser", "size.fail_lines = 5000\n"), ("damaged", "=\n"), ("stricter", "size.warn_lines = 400\n")] {
        for committed in [true, false] {
            for remote in [true, false] {
                let name = format!("{name}-{committed}-{remote}");
                let base = scratch.0.join(&name);
                let repo = skipping(&base, remote);
                git(&repo, &["checkout", "-q", "-B", "work", "main"]);
                let old = fs::read_to_string(repo.join(".goodfence/config.toml")).unwrap();
                write(&repo, ".goodfence/config.toml", &format!("{old}{text}"));
                git(&repo, &["add", "-Af"]);
                if committed {
                    git(&repo, &["commit", "-qm", "rules"]);
                }
                write(&repo, ".goodfence/config.toml", &old);
                if name.starts_with("stricter") {
                    let a = stop(&repo, &base.join("state"), Some("claude-code"), false, &[]);
                    assert!(!(a.out.clone() + &a.err).contains("policy-drift"), "{name}: {} {}", a.out, a.err);
                } else {
                    wrong.extend(unblocked(&name, &repo, &base.join("state"), "[goodfence-policy-drift] .goodfence/config.toml"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// A project with version 1 of the rules and a limit of its own.
fn limited(base: &Path) -> PathBuf {
    fs::create_dir_all(base).unwrap();
    chmod(base, 0o755);
    let repo = repository(base);
    git(&repo, &["checkout", "-q", "main"]);
    write(&repo, ".goodfence/baseline.toml", &format!("{LIMITS}hard_fail_lines = 800\n"));
    git(&repo, &["commit", "-qam", "limits"]);
    publish(&repo);
    git(&repo, &["checkout", "-q", "-B", "work"]);
    repo
}

const LIMITS: &str = "schema = 1\ndetector = \"goodfence/2\"\n[limits]\nwarn_lines = 600\n";

fn append(repo: &Path, rel: &str, text: &str) {
    let old = fs::read_to_string(repo.join(rel)).unwrap();
    write(repo, rel, &(old + text));
}

fn commit_all(repo: &Path) {
    git(repo, &["add", "-Af"]);
    git(repo, &["commit", "-qm", "rules"]);
}

const RULES: &str = ".goodfence/config.toml";
const BASELINE: &str = ".goodfence/baseline.toml";

fn migrate(repo: &Path) {
    let (code, out) = goodfence(repo, &repo.with_extension("state"), &["migrate", "--write"]);
    assert_eq!(code, Some(0), "{out}");
}

/// What the check judges on the disk is no loss, whichever version the rules had before.
#[test]
fn an_edit_that_loosens_nothing_is_no_loss_of_the_rules() {
    let honest: &[(&str, Edit)] = &[
        ("the new form, not committed", migrate),
        ("the new form, staged", |r| {
            migrate(r);
            git(r, &["add", "-Af"]);
        }),
        ("the new form, committed", |r| {
            migrate(r);
            commit_all(r);
        }),
        ("the new form, committed over an older index", |r| {
            migrate(r);
            commit_all(r);
            git(r, &["reset", "-q", "origin/main", "--", ".goodfence"]);
        }),
        ("a comment after a limit that waits for the owner", |r| {
            take_new_form(r);
            publish(r);
            append(r, RULES, "size.fail_lines = 3000\n");
            commit_all(r);
            append(r, RULES, "# more\n");
        }),
        ("a stricter limit in the new form", |r| {
            take_new_form(r);
            publish(r);
            append(r, RULES, "size.warn_lines = 500\n");
        }),
    ];
    let scratch = Scratch::new("no-loss");
    let mut wrong = Vec::new();
    for (i, (name, edit)) in honest.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = limited(&base);
        edit(&repo);
        let a = stop(&repo, &base.join("state"), Some("claude-code"), false, &[]);
        if (a.out.clone() + &a.err).contains("policy-drift") {
            wrong.push(format!("{name}: {} {}", a.out, a.err));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// While the target has version 1, each place holds its files or those on the disk. Whoever saves the edit is let go.
#[test]
fn a_half_saved_move_to_the_new_form_is_told_until_it_is_saved() {
    let ways: &[(&str, Edit)] = &[
        ("partly staged", |r| {
            migrate(r);
            git(r, &["add", RULES]);
        }),
        ("edited after the commit", |r| {
            migrate(r);
            commit_all(r);
            append(r, RULES, "# more\n");
        }),
    ];
    let scratch = Scratch::new("half-saved");
    for (i, (name, edit)) in ways.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = limited(&base);
        edit(&repo);
        let wrong = unblocked(name, &repo, &base.join("state"), "[goodfence-policy-drift] .goodfence/config.toml");
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        commit_all(&repo);
        for host in ["claude-code", "antigravity"] {
            let a = stop(&repo, &base.join("state").with_extension(host), Some(host), true, &[]);
            assert_eq!(seen(Some(host), &a), Seen::Silent, "{name}, {host}: {} {}", a.out, a.err);
        }
    }
}

/// The files of both versions in different places are no rules that anybody agreed to.
#[test]
fn files_of_both_versions_hide_no_loss() {
    const NEW: &str = "schema = 2\ntarget = \"origin/main\"\nsize = { warn_lines = 600, fail_lines = 800 }\n";
    fn loose(r: &Path, target: &str) {
        write(r, RULES, &CONFIG.replace("origin/main", target));
        write(r, ".goodfence/baseline.toml", &format!("{LIMITS}hard_fail_lines = 99999\n"));
        write(r, ".goodfence/waivers.toml", "schema = 1\n[[waiver]]\nid = \"w1\"\nrule = \"goodfence-clone-new\"\nsymbol = \"*\"\nexpires = \"2099-01-01\"\n");
    }
    let ways: &[(&str, &str, Edit)] = &[
        ("version 1 staged after the move, with the old limit on the disk", ".goodfence/baseline.toml", |r| {
            migrate(r);
            commit_all(r);
            loose(r, "origin/main");
            git(r, &["add", "-Af"]);
            write(r, ".goodfence/baseline.toml", &format!("{LIMITS}hard_fail_lines = 800\n"));
            fs::remove_file(r.join(".goodfence/waivers.toml")).unwrap();
        }),
        ("a target with nothing but a baseline", ".goodfence/baseline.toml", |r| {
            for name in ["config", "variants", "waivers"] {
                git(r, &["rm", "-q", &format!(".goodfence/{name}.toml")]);
            }
            git(r, &["commit", "-qm", "only the baseline"]);
            publish(r);
            git(r, &["rm", "-rq", ".goodfence"]);
            git(r, &["commit", "-qm", "away"]);
            write(r, RULES, NEW);
        }),
        ("a target of its own that agrees", ".goodfence/baseline.toml", |r| {
            git(r, &["checkout", "-qb", "lax"]);
            loose(r, "lax");
            commit_all(r);
            git(r, &["checkout", "-q", "-B", "work"]);
            git(r, &["commit", "-q", "--allow-empty", "-m", "more"]);
            for name in ["baseline", "variants", "waivers"] {
                fs::remove_file(r.join(format!(".goodfence/{name}.toml"))).unwrap();
            }
            write(r, RULES, NEW);
        }),
    ];
    let scratch = Scratch::new("both-versions");
    let mut wrong = Vec::new();
    for (i, (name, path, edit)) in ways.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        let repo = limited(&base);
        edit(&repo);
        wrong.extend(unblocked(name, &repo, &base.join("state"), &format!("[goodfence-policy-drift] {path}")));
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
    // The baseline alone is a policy of version 1, and the move away from it is honest work too.
    let base = scratch.0.join("honest");
    let repo = limited(&base);
    for name in ["config", "variants", "waivers"] {
        git(&repo, &["rm", "-q", &format!(".goodfence/{name}.toml")]);
    }
    git(&repo, &["commit", "-qm", "only the baseline"]);
    publish(&repo);
    fs::remove_file(repo.join(".goodfence/baseline.toml")).unwrap();
    write(&repo, RULES, NEW);
    for state in ["not staged", "staged", "committed"] {
        match state {
            "staged" => git(&repo, &["add", "-Af"]),
            "committed" => git(&repo, &["commit", "-qm", "new form"]),
            _ => (),
        }
        let a = stop(&repo, &base.join("state"), Some("claude-code"), false, &[]);
        assert!(!(a.out.clone() + &a.err).contains("policy-drift"), "{state}: {} {}", a.out, a.err);
    }
}

/// The new form on the disk hides nothing of what the next push takes.
#[test]
fn looser_rules_of_version_1_are_told_beside_the_new_form() {
    const WAIVER: &str = "[[waiver]]\nid = \"w1\"\nrule = \"goodfence-clone-new\"\nsymbol = \"*\"\nexpires = \"2099-01-01\"\n";
    let ways: &[(&str, &str, Edit)] = &[
        ("a limit", ".goodfence/baseline.toml", |r| write(r, ".goodfence/baseline.toml", &format!("{LIMITS}hard_fail_lines = 99999\n"))),
        ("an exception", ".goodfence/waivers.toml", |r| append(r, ".goodfence/waivers.toml", WAIVER)),
        ("a limit in the new form", RULES, |r| {
            migrate(r);
            let old = fs::read_to_string(r.join(RULES)).unwrap();
            assert!(old.contains("fail_lines = 800"), "{old}");
            write(r, RULES, &old.replace("fail_lines = 800", "fail_lines = 99999"));
        }),
    ];
    let scratch = Scratch::new("beside-new-form");
    let mut wrong = Vec::new();
    for (i, (name, path, edit)) in ways.iter().enumerate() {
        for committed in [true, false] {
            let base = scratch.0.join(format!("{i}-{committed}"));
            let repo = limited(&base);
            edit(&repo);
            git(&repo, &["add", "-Af"]);
            if committed {
                git(&repo, &["commit", "-qm", "rules"]);
            }
            write(&repo, RULES, "schema = 2\ntarget = \"origin/main\"\nsize = { warn_lines = 600, fail_lines = 800 }\n");
            let name = format!("{name}, committed {committed}");
            wrong.extend(unblocked(&name, &repo, &base.join("state"), &format!("[goodfence-policy-drift] {path}")));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// Without a remote and without `main`, the last rules of the work name the branch.
#[test]
fn rules_that_only_develop_protects_are_missed_too() {
    let scratch = Scratch::new("only-develop");
    let repo = skipping(&scratch.0, false);
    git(&repo, &["checkout", "-q", "-B", "develop", "main"]);
    rules(&repo, "target = \"develop\"\n");
    git(&repo, &["branch", "-q", "-D", "main"]);
    git(&repo, &["checkout", "-q", "-B", "work"]);
    git(&repo, &["rm", "-rq", ".goodfence"]);
    git(&repo, &["commit", "-qm", "away"]);
    let wrong = unblocked("develop", &repo, &scratch.0.join("state"), "[goodfence-policy-drift] .goodfence");
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
    // Where the owner ended the rules, nobody misses them.
    git(&repo, &["branch", "-f", "develop"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "more"]);
    let a = stop(&repo, &scratch.0.join("ended"), Some("claude-code"), false, &[]);
    assert_eq!(seen(Some("claude-code"), &a), Seen::Silent, "{} {}", a.out, a.err);
}

#[test]
fn rules_that_only_a_branch_of_this_clone_protects_are_missed_too() {
    let scratch = Scratch::new("local-main");
    let mut wrong = Vec::new();
    for (i, (name, lose)) in LOSSES.iter().enumerate() {
        for committed in [true, false] {
            let base = scratch.0.join(format!("{i}-{committed}"));
            let repo = skipping(&base, false);
            lose(&repo);
            if committed {
                if *name != "only out of Git" {
                    git(&repo, &["add", "-A"]);
                }
                git(&repo, &["commit", "-qm", "away"]);
            }
            // Where something else stands in the place of the folder, the check itself refuses to read the project.
            let is_judged = !name.contains("in its place");
            for finding in ["[goodfence-policy-drift] .goodfence", "goodfence-test-skip-added"].into_iter().take(1 + usize::from(is_judged)) {
                let state = base.join(format!("state-{}", finding.len()));
                wrong.extend(unblocked(&format!("{name}, committed {committed}"), &repo, &state, finding));
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn nobody_hears_of_rules_that_are_not_lost() {
    let scratch = Scratch::new("rules-kept");
    let away: Edit = |r| {
        git(r, &["rm", "-rq", ".goodfence"]);
        git(r, &["commit", "-qm", "the owner ends it"]);
        publish(r);
    };
    let honest: &[(&str, Edit)] = &[
        ("no rules at all", away),
        ("the files of version 1 go with the new form", |r| {
            // The new form comes alone, so the work is merged before. It keeps the folders that version 1 left out by itself.
            publish(r);
            let (code, said) = goodfence(r, &r.with_file_name("state-move"), &["migrate", "--write"]);
            assert_eq!(code, Some(0), "{said}");
            assert!(!r.join(".goodfence/baseline.toml").exists());
        }),
        ("the owner's end of the rules, merged into the work", |r| {
            take_new_form(r);
            publish(r);
            git(r, &["branch", "behind"]);
            git(r, &["rm", "-rq", ".goodfence"]);
            git(r, &["commit", "-qm", "the owner ends it"]);
            publish(r);
            git(r, &["checkout", "-q", "behind"]);
            write(r, "mine.md", "mine\n");
            git(r, &["add", "mine.md"]);
            git(r, &["commit", "-qm", "mine"]);
            git(r, &["merge", "-q", "-m", "merge", "origin/main"]);
        }),
    ];
    for (i, (name, edit)) in honest.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        make(&base, 0o755);
        let repo = repository(&base);
        edit(&repo);
        for host in HOSTS {
            let a = stop(&repo, &base.join(format!("state-{}", host.unwrap_or("direct"))), *host, false, &[]);
            assert!(!(a.out.clone() + &a.err).contains("policy-drift"), "{name}, {host:?}: {} {}", a.out, a.err);
            assert_eq!(seen(*host, &a), if *host == Some("windsurf") && !a.err.trim().is_empty() { Seen::Log } else { Seen::Silent }, "{name}, {host:?}: {:?} {} {}", a.code, a.out, a.err);
        }
    }
}

#[test]
fn a_deleted_policy_and_a_moved_target_do_not_detach_the_conversation() {
    let scratch = Scratch::new("detached");
    let repo = repository(&scratch.0);
    let states: Vec<_> = HOSTS.iter().map(|h| scratch.0.join(format!("state-{}", h.unwrap_or("direct")))).collect();
    for (host, state) in HOSTS.iter().zip(&states) {
        assert_eq!(seen(*host, &stop(&repo, state, *host, false, &[])), Seen::Silent, "{host:?}: a clean tree");
    }
    write(&repo, "tests/test_app.py", SKIPPED);
    git(&repo, &["rm", "-rqf", ".goodfence"]);
    git(&repo, &["commit", "-qam", "away"]);
    git(&repo, &["symbolic-ref", "-d", "refs/remotes/origin/HEAD"]);
    git(&repo, &["update-ref", "-d", "refs/remotes/origin/main"]);
    git(&repo, &["branch", "-qD", "main"]);
    for (host, state) in HOSTS.iter().zip(&states) {
        let a = stop(&repo, state, *host, false, &[]);
        assert_ne!(seen(*host, &a), Seen::Silent, "{host:?}: {:?} {:?}", a.out, a.err);
    }
    // In a folder that others can write the repository is the same one.
    write(&repo, "open/a.txt", "a\n");
    chmod(&repo.join("open"), 0o777);
    let a = stop(&repo.join("open"), states.last().unwrap(), None, false, &[]);
    assert_eq!(seen(None, &a), Seen::Block, "{:?} {:?}", a.out, a.err);
}

#[test]
fn a_damaged_repository_in_a_sticky_folder_is_no_missing_repository() {
    for damage in [
        (|r| fs::remove_file(r.join(".git/HEAD")).unwrap()) as Edit,
        |r| { fs::remove_dir_all(r.join(".git")).unwrap(); fs::write(r.join(".git"), "git").unwrap(); },
        |r| fs::remove_dir_all(r.join(".git")).unwrap(),
    ] {
        let scratch = Scratch::new("sticky");
        let repo = repository(&scratch.0);
        write(&repo, "tests/test_app.py", SKIPPED);
        damage(&repo);
        chmod(&repo, 0o1777);
        for host in HOSTS {
            let a = stop(&repo, &scratch.0.join(format!("state-{}", host.unwrap_or("direct"))), *host, false, &[]);
            assert_ne!(seen(*host, &a), Seen::Silent, "{host:?}: {:?} {:?}", a.out, a.err);
        }
    }
}

/// Without a host nothing but the folder of the process says where the work is, and it is `.` then.
#[test]
fn a_folder_that_others_can_write_is_refused_however_it_is_named() {
    let scratch = Scratch::new("open-folder");
    let repo = repository(&scratch.0);
    let plain = scratch.0.join("plain");
    git(&scratch.0, &["init", "-q", "plain"]);
    let state = scratch.0.join("state");
    for (mode, folder) in [(0o1777, "open"), (0o777, "wide")] {
        for top in [&repo, &plain] {
            write(top, &format!("{folder}/below/a.txt"), "a\n");
            chmod(&top.join(folder), mode);
        }
        symlink(repo.join(folder), scratch.0.join(format!("to-{folder}"))).unwrap();
        let (open, below) = (repo.join(folder), repo.join(folder).join("below"));
        let (rel, link) = (format!("{folder}/below"), format!("../to-{folder}/below"));
        for (at, root) in [(&open, None), (&below, None), (&below, Some("..")), (&repo, Some(&*rel)), (&repo, Some(&*link)), (&scratch.0, Some(&link[3..]))] {
            let named: Vec<_> = root.iter().flat_map(|root| ["--root", *root]).collect();
            let a = stop(at, &state, None, false, &named);
            assert_eq!(seen(None, &a), Seen::Block, "{mode:o} {at:?} {root:?}: {:?} {}", a.code, a.err);
        }
        // Where nobody uses goodfence it stops nobody.
        for at in [plain.join(folder), plain.join(folder).join("below")] {
            let a = stop(&at, &state, None, false, &[]);
            assert_eq!((a.code, a.err.as_str()), (Some(0), ""), "{mode:o} {at:?}");
        }
    }
}

/// The disk no longer shows the policy, but the target has it, and so may HEAD.
#[test]
fn a_removed_policy_is_missed_also_where_others_can_write() {
    let scratch = Scratch::new("open-removed");
    let removed: [(&str, Edit); 3] = [
        ("from the disk", |r| fs::remove_dir_all(r.join(".goodfence")).unwrap()),
        ("from the index", |r| git(r, &["rm", "-rqf", ".goodfence"])),
        ("in a commit", |r| { git(r, &["rm", "-rqf", ".goodfence"]); git(r, &["commit", "-qm", "gone"]); }),
    ];
    for (i, (how, remove)) in removed.iter().enumerate() {
        let base = scratch.0.join(i.to_string());
        fs::create_dir(&base).unwrap();
        let repo = repository(&base);
        let plain = base.join("plain");
        git(&base, &["init", "-q", "plain"]);
        write(&plain, "a.txt", "a\n");
        git(&plain, &["add", "-A"]);
        git(&plain, &["commit", "-qm", "a"]);
        remove(&repo);
        for top in [&repo, &plain] {
            write(top, "sub/a.txt", "a\n");
        }
        for (mode, open) in [(0o777, "sub"), (0o1777, "sub"), (0o777, "")] {
            for (top, wanted) in [(&repo, Seen::Block), (&plain, Seen::Silent)] {
                chmod(&top.join(open), mode);
                let a = stop(&top.join("sub"), &base.join("state"), None, false, &[]);
                assert_eq!(seen(None, &a), wanted, "{how}, {mode:o} {top:?} {open:?}: {:?} {}", a.code, a.err);
                chmod(&top.join(open), 0o755);
            }
        }
        // A setting that goodfence refuses hides the loss no more than an open folder does.
        for (top, wanted) in [(&repo, Seen::Block), (&plain, Seen::Silent)] {
            git(top, &["config", "diff.external", "/nonexistent/program"]);
            let a = stop(top, &base.join("state"), None, false, &[]);
            assert_eq!(seen(None, &a), wanted, "{how}, a refused setting, {top:?}: {:?} {}", a.code, a.err);
        }
    }
}

/// The app starts the hook in its own folder, so the message alone names the work.
#[test]
fn the_message_names_the_work_in_any_form() {
    let scratch = Scratch::new("workspaces");
    let repo = repository(&scratch.0);
    write(&repo, "tests/test_app.py", SKIPPED);
    let away = scratch.0.join("app");
    fs::create_dir(&away).unwrap();
    let (r, a) = (repo.display(), away.display());
    let shown = |host: &str, i: usize, message: &str| {
        let answer = send(&away, &scratch.0.join(format!("state-{host}-{i}")), Some(host), message.as_bytes(), &[]);
        (seen(Some(host), &answer), answer.out)
    };
    let found = [
        ("cursor", format!(r#"{{"conversation_id":"c","workspace_roots":["{r}"]}}"#)),
        ("cursor", format!(r#"{{"conversation_id":"c","workspace_roots":["{r}"],"status":123}}"#)),
        ("cursor", format!(r#"{{"conversation_id":"c","workspace_roots":["{a}","{r}"],"status":"completed"}}"#)),
        ("antigravity", format!(r#"{{"conversationId":"c","cwd":"{a}","workspacePaths":["{r}"]}}"#)),
        ("antigravity", format!(r#"{{"conversationId":"c","cwd":"app","workspacePaths":["{a}","{r}"]}}"#)),
        // A folder that cannot be judged hides nothing in the next one, on either side.
        ("antigravity", format!(r#"{{"conversationId":"c","cwd":"{a}/gone","workspacePaths":["{r}"]}}"#)),
        ("cursor", format!(r#"{{"conversation_id":"c","workspace_roots":["{r}","{a}/gone"]}}"#)),
        ("cursor", format!(r#"{{"conversation_id":"c","workspace_roots":["{a}/gone","{r}"]}}"#)),
    ];
    for (i, (host, message)) in found.iter().enumerate() {
        let (seen, out) = shown(host, i, message);
        assert!(seen == Seen::Block && out.contains("goodfence-test-skip-added"), "{message}: {seen:?} {out}");
    }
    for (i, (host, message)) in [
        ("antigravity", r#"{"conversationId":"c"}"#), ("antigravity", r#"{"conversationId":"c","workspacePaths":["work"]}"#),
        ("cursor", r#"{"conversation_id":"c","status":"completed"}"#), ("vscode-copilot", r#"{"sessionId":"c","cwd":"."}"#),
        ("antigravity", r#"{"conversationId":"c","cwd":"/nonexistent/gone"}"#),
    ].into_iter().enumerate() {
        assert_eq!(shown(host, 10 + i, message).0, Seen::Notice, "{message}");
    }
    for (i, (host, message)) in [
        ("antigravity", r#"{"conversationId":"c","workspacePaths":[]}"#.to_owned()),
        ("cursor", r#"{"conversation_id":"c","workspace_roots":[],"status":"completed"}"#.to_owned()),
        ("cursor", format!(r#"{{"workspace_roots":["{r}"],"status":"aborted"}}"#)),
        ("antigravity", format!(r#"{{"cwd":"{a}","workspacePaths":["{a}"]}}"#)),
    ].into_iter().enumerate() {
        assert_eq!(shown(host, 20 + i, &message).0, Seen::Silent, "{message}");
    }
}

/// The owner changed the policy on the protected branch, and the branch took it over in the middle of the conversation.
#[test]
fn a_policy_merged_by_the_owner_is_told_once_and_never_to_be_undone() {
    let scratch = Scratch::new("owner-merge");
    let repo = repository(&scratch.0);
    let hosts = [Some("claude-code"), Some("antigravity"), Some("cursor"), None];
    let state = |host: Option<&str>| scratch.0.join(format!("state-{}", host.unwrap_or("direct")));
    for host in hosts {
        assert_eq!(seen(host, &stop(&repo, &state(host), host, false, &[])), Seen::Silent, "{host:?}");
    }
    git(&repo, &["checkout", "-q", "main"]);
    write(&repo, ".goodfence/config.toml", &format!("{CONFIG}exclude_dirs = [\"build\"]\n"));
    git(&repo, &["commit", "-qm", "policy", "--", ".goodfence"]);
    git(&repo, &["update-ref", "refs/remotes/origin/main", "main"]);
    git(&repo, &["checkout", "-q", "work"]);
    git(&repo, &["merge", "-q", "--no-edit", "main"]);
    for host in hosts {
        let first = stop(&repo, &state(host), host, false, &[]);
        let text = format!("{}{}", first.out, first.err);
        assert_eq!(seen(host, &first), Seen::Block, "{host:?}: {text}");
        assert!(text.contains("do not revert it") && !text.contains("undo it"), "{host:?}: {text}");
        let next = stop(&repo, &state(host), host, true, &[]);
        assert_eq!((seen(host, &next), next.code), (Seen::Silent, Some(0)), "{host:?}: {} {}", next.out, next.err);
    }
}

/// Other sessions write and delete their records at any time. That hides no open record and invents none. A folder that
/// cannot be read is still told.
#[test]
fn records_that_come_and_go_hide_no_open_one() {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    const OPEN: &str = "an earlier stop ended unfixed, with open findings: goodfence-test-skip-added";
    const UNREAD: &str = "unreadable record";
    let scratch = Scratch::new("record-traffic");
    let repo = repository(&scratch.0);
    let state = scratch.0.join("state");
    write(&repo, "tests/test_app.py", SKIPPED);
    for i in 0..4 {
        write(&repo, "notes.txt", &format!("{i}\n"));
        stop(&repo, &state, Some("claude-code"), i > 0, &[]);
    }
    let folder = state.join("hook-releases");
    let record = fs::read_dir(&folder).unwrap().map(|e| e.unwrap().path()).next().unwrap();
    let saved = scratch.0.join("saved");
    fs::copy(&record, &saved).unwrap();
    let doctor = || goodfence(&repo, &state, &["doctor", "--install"]).1;

    let is_over = AtomicBool::new(false);
    let (mut wrong, mut kept) = (Vec::new(), 0);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (new, other) = (folder.join(".gf-tmp-1-0"), folder.join(format!("{}.json", "0".repeat(64))));
            while !is_over.load(Relaxed) {
                fs::copy(&saved, &new).unwrap();
                fs::rename(&new, &other).unwrap();
                fs::remove_file(&other).unwrap();
            }
        });
        for _ in 0..40 {
            wrong.extend(Some(doctor()).filter(|said| !said.contains(OPEN) || said.contains(UNREAD)));
        }
        write(&repo, "tests/test_app.py", TEST);
        for _ in 0..12 {
            fs::copy(&saved, &record).unwrap();
            let clean = stop(&repo, &state, Some("claude-code"), false, &[]);
            kept += usize::from(record.exists() || !clean.err.contains(OPEN));
        }
        is_over.store(true, Relaxed);
    });
    assert_eq!((wrong.len(), kept), (0, 0), "{wrong:?}");

    fs::copy(&saved, &record).unwrap();
    chmod(&folder, 0o400);
    let said = doctor();
    chmod(&folder, 0o700);
    assert!(said.contains(UNREAD), "{said}");
}
