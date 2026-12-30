#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // Drives the real binary and Git.
//! A Stop hook whose program dies, hangs or gets no resources. Every host has to hear of it, once. And a push whose check
//! is broken off.

use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const ENDS_THE_TURN: [&str; 4] = ["claude", "claude-code", "codex", "gemini-cli"];
const NUDGED: [&str; 3] = ["antigravity", "cursor", "vscode-copilot"];
/// A host or a shell may have these ignored when it starts the hook.
const OF_THE_TERMINAL: [libc::c_int; 4] = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];

struct Scratch(PathBuf);

impl Scratch {
    /// A repository with goodfence whose test was switched off, and nothing committed besides.
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("gf-stop-faults-{tag}-{}", std::process::id()));
        for dir in ["", "repo", "repo/.goodfence", "repo/tests"] {
            fs::create_dir_all(base.join(dir)).unwrap();
            fs::set_permissions(base.join(dir), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let this = Self(base);
        this.write(".goodfence/config.toml", "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n");
        this.write(".goodfence/baseline.toml", "schema = 1\ndetector = \"goodfence/2\"\n");
        this.write(".goodfence/variants.toml", "schema = 1\n");
        this.write(".goodfence/waivers.toml", "schema = 1\n");
        this.write("tests/test_app.py", "def test_double():\n    assert 2 * 2 == 4\n");
        this.git(&["init", "-q", "-b", "main"]);
        fs::set_permissions(this.repo().join(".git"), fs::Permissions::from_mode(0o755)).unwrap();
        this.git(&["add", "-A", "-f"]);
        this.git(&["commit", "-qm", "base"]);
        this.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
        this
    }

    fn plant(&self) {
        self.write("tests/test_app.py", "import pytest\n\n\n@pytest.mark.skip(reason=\"later\")\ndef test_double():\n    assert 2 * 2 == 4\n");
    }

    fn repo(&self) -> PathBuf {
        self.0.join("repo")
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.repo().join(rel);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn git(&self, args: &[&str]) {
        let done = Command::new("git").arg("-C").arg(self.repo())
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]).args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", "/dev/null").status().unwrap();
        assert!(done.success(), "git {args:?}");
    }

    /// The hook of `host` (`""` for none) with its own state folder, before its payload is sent.
    fn hook(&self, host: &str, deadline_ms: u32) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_goodfence"));
        cmd.args(["hook", "stop", "--deadline-ms", &deadline_ms.to_string()]);
        if !host.is_empty() {
            cmd.args(["--host", host]);
        }
        cmd.current_dir(self.repo()).env_clear().env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.0).env("TMPDIR", &self.0).env("GOODFENCE_NO_LOCAL_METRICS", "1")
            .env("GOODFENCE_STATE_DIR", self.0.join(format!("state-{host}")))
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // The hook keeps ignoring what was ignored at its start, and a shell in the background starts the tests that way.
        before_exec(&mut cmd, || {
            for signal in OF_THE_TERMINAL {
                // SAFETY: a plain system call.
                unsafe { libc::signal(signal, libc::SIG_DFL) };
            }
        });
        cmd
    }

    fn payload(&self) -> String {
        let repo = self.repo();
        let repo = repo.display();
        // The fields of all hosts together. Each reads its own.
        format!(
            r#"{{"conversationId":"c","conversation_id":"c","session_id":"c","sessionId":"c","trajectory_id":"c","cwd":"{repo}","workspacePaths":["{repo}"],"workspace_roots":["{repo}"],"terminationReason":"NO_TOOL_CALL","status":"completed"}}"#
        )
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Answer {
    code: Option<i32>,
    out: String,
    err: String,
    took: Duration,
}

fn finish(mut child: Child, since: Instant) -> Answer {
    let (mut out, mut err) = (String::new(), String::new());
    child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    Answer { code: child.wait().unwrap().code(), out, err, took: since.elapsed() }
}

fn run(scratch: &Scratch, mut cmd: Command) -> Answer {
    let since = Instant::now();
    let mut child = cmd.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(scratch.payload().as_bytes());
    finish(child, since)
}

/// `None` if a user or an agent learns that nothing was checked.
fn hidden(host: &str, a: &Answer) -> Option<String> {
    let record: Value = serde_json::from_str(a.out.trim()).unwrap_or_default();
    let shown = if ENDS_THE_TURN.contains(&host) {
        a.code == Some(0) && record["continue"] == false && record["stopReason"].as_str().is_some_and(|s| s.len() > 20)
    } else if NUDGED.contains(&host) {
        a.code == Some(0) && a.out.contains("this work was NOT checked") && record.is_object()
    } else if host == "windsurf" {
        a.code == Some(0) && a.out == "{}\n" && a.err.len() > 40
    } else {
        a.code == Some(2) && a.err.len() > 40
    };
    (!shown).then(|| format!("{host:?}: exit {:?} stdout {:?} stderr {:?} after {:?}", a.code, a.out, a.err, a.took))
}

fn hosts() -> impl Iterator<Item = &'static str> {
    ENDS_THE_TURN.into_iter().chain(NUDGED).chain(["windsurf", ""])
}

fn assert_all_told(hidden: Vec<String>) {
    assert!(hidden.is_empty(), "{} silent:\n{}", hidden.len(), hidden.join("\n"));
}

#[cfg(target_os = "linux")]
fn send(child: &Child, signal: i32) {
    let pid = i32::try_from(child.id()).unwrap();
    // SAFETY: the child is not reaped yet, so the number is still its own.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
}

/// The hook waits for its message for two seconds.
#[test]
fn a_host_that_never_sends_its_message_hears_that_nothing_was_checked() {
    let scratch = Scratch::new("quiet");
    let started: Vec<_> = hosts().map(|host| (host, Instant::now(), scratch.hook(host, 10_000).spawn().unwrap())).collect();
    let bad = started.into_iter().filter_map(|(host, since, mut child)| {
        let _open = child.stdin.take();
        hidden(host, &finish(child, since))
    });
    assert_all_told(bad.collect());
}

/// Whether the program has replaced the default action of the last signal, so that none comes too early.
#[cfg(target_os = "linux")]
fn ready(child: &Child) -> bool {
    let status = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap_or_default();
    let caught = status.lines().find_map(|l| l.strip_prefix("SigCgt:")).and_then(|m| u64::from_str_radix(m.trim(), 16).ok());
    caught.is_some_and(|mask| mask & (1 << 63) != 0)
}

#[cfg(target_os = "linux")]
#[test]
fn a_fatal_signal_still_gives_every_host_an_answer() {
    let scratch = Scratch::new("signal");
    let signals = [
        libc::SIGABRT, libc::SIGXCPU, libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTERM, libc::SIGHUP,
        libc::SIGINT, libc::SIGQUIT, libc::SIGUSR1, libc::SIGUSR2, libc::SIGPROF, libc::SIGSYS, libc::SIGPWR, 40,
    ];
    let mut bad = Vec::new();
    for signal in signals {
        for host in hosts() {
            let _ = fs::remove_dir_all(scratch.0.join(format!("state-{host}")));
            let since = Instant::now();
            // Without its payload the hook waits, so it is alive when the signal comes.
            let child = scratch.hook(host, 5_000).spawn().unwrap();
            while !ready(&child) && since.elapsed() < Duration::from_millis(500) {
                std::thread::sleep(Duration::from_millis(2));
            }
            std::thread::sleep(Duration::from_millis(20));
            send(&child, signal);
            bad.extend(hidden(host, &finish(child, since)).map(|why| format!("signal {signal} {why}")));
        }
    }
    assert_all_told(bad);
}

#[cfg(target_os = "linux")]
fn wait_until_ready(child: &Child) {
    let since = Instant::now();
    while !ready(child) && since.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// `nohup`, a shell in the background or the host itself decided that these signals do not matter.
#[cfg(target_os = "linux")]
#[test]
fn a_signal_that_was_ignored_at_the_start_does_not_end_the_hook() {
    let scratch = Scratch::new("ignored");
    scratch.plant();
    for host in ["claude-code", "antigravity"] {
        let mut cmd = scratch.hook(host, 10_000);
        before_exec(&mut cmd, || {
            for signal in OF_THE_TERMINAL {
                // SAFETY: a plain system call.
                unsafe { libc::signal(signal, libc::SIG_IGN) };
            }
        });
        let mut child = cmd.spawn().unwrap();
        wait_until_ready(&child);
        for signal in OF_THE_TERMINAL {
            send(&child, signal);
        }
        child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
        let answer = finish(child, Instant::now());
        assert!(answer.out.contains("goodfence-test-skip-added"), "{host}: {:?} {} {}", answer.code, answer.out, answer.err);
    }
}

/// Before the message is there, nothing says which conversation it is, so nothing says that it was told.
#[cfg(target_os = "linux")]
#[test]
fn a_hook_that_is_ended_before_its_message_never_claims_that_the_agent_knows() {
    let scratch = Scratch::new("early");
    let mut bad = Vec::new();
    for host in NUDGED {
        let state = scratch.0.join(format!("state-{host}"));
        for mode in [0o500, 0o700] {
            fs::create_dir_all(&state).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(mode)).unwrap();
            for round in 0..2 {
                let since = Instant::now();
                let child = scratch.hook(host, 5_000).spawn().unwrap();
                wait_until_ready(&child);
                std::thread::sleep(Duration::from_millis(100));
                send(&child, libc::SIGTERM);
                bad.extend(hidden(host, &finish(child, since)).map(|why| format!("{mode:o} round {round} {why}")));
            }
        }
    }
    assert_all_told(bad);
}

/// Waits until the program asks whether stdout has room, and not with the question at `before`. Returns where this one
/// lies: the first argument of `poll`. The last word asks from a stack of its own.
#[cfg(target_os = "linux")]
fn next_question(child: &Child, before: u64) -> u64 {
    use std::os::unix::fs::FileExt;
    let (since, of_child) = (Instant::now(), |name: &str| format!("/proc/{}/{name}", child.id()));
    while since.elapsed() < Duration::from_secs(5) {
        let call = fs::read_to_string(of_child("syscall")).unwrap_or_default();
        let at = call.split(' ').nth(1).and_then(|at| u64::from_str_radix(at.trim_start_matches("0x"), 16).ok()).unwrap_or(before);
        let mut asked = [0; 6];
        let is_read = at != before && fs::File::open(of_child("mem")).and_then(|mem| mem.read_exact_at(&mut asked, at)).is_ok();
        if is_read && asked[..4] == 1_i32.to_ne_bytes() && asked[4..] == libc::POLLOUT.to_ne_bytes() {
            return at;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    panic!("the program does not ask whether stdout has room");
}

/// The regular answer is ready, but the host has not read the pipe empty yet when it ends the hook.
#[cfg(target_os = "linux")]
#[test]
fn a_signal_while_the_answer_waits_for_its_reader_costs_no_answer() {
    let scratch = Scratch::new("waiting");
    scratch.git(&["config", "diff.external", "more"]);
    let mut bad = Vec::new();
    for signal in [libc::SIGTERM, libc::SIGINT] {
        for host in ENDS_THE_TURN.into_iter().chain(NUDGED) {
            let _ = fs::remove_dir_all(scratch.0.join(format!("state-{host}")));
            let (mut reader, writer) = full_pipe();
            let since = Instant::now();
            let mut child = scratch.hook(host, 5_000).stdout(writer).spawn().unwrap();
            wait_until_ready(&child);
            child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
            let regular = next_question(&child, 0);
            send(&child, signal);
            next_question(&child, regular);
            let mut all = Vec::new();
            reader.read_to_end(&mut all).unwrap();
            let done = child.wait_with_output().unwrap();
            let answer = Answer {
                code: done.status.code(), out: String::from_utf8(all[65_536..].to_vec()).unwrap(),
                err: String::from_utf8(done.stderr).unwrap(), took: since.elapsed(),
            };
            bad.extend(hidden(host, &answer).map(|why| format!("signal {signal} {why}")));
        }
    }
    assert_all_told(bad);
}

/// The answer is out and only the log is left, so a signal must not change what the exit code says about it.
#[cfg(target_os = "linux")]
#[test]
fn a_signal_after_the_answer_does_not_take_it_back() {
    let scratch = Scratch::new("after");
    scratch.git(&["config", "diff.external", "more"]);
    for host in ["claude-code", "antigravity"] {
        let (_reader, writer) = full_pipe();
        let mut child = scratch.hook(host, 5_000).stderr(writer).spawn().unwrap();
        child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
        let mut out = vec![0; 4096];
        let n = child.stdout.as_mut().unwrap().read(&mut out).unwrap();
        send(&child, libc::SIGTERM);
        let mut rest = String::new();
        child.stdout.take().unwrap().read_to_string(&mut rest).unwrap();
        assert!(serde_json::from_slice::<Value>(&out[..n]).is_ok() && rest.is_empty(), "{host}: {rest}");
        assert_eq!(child.wait().unwrap().code(), Some(0), "{host}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn arguments_that_are_not_utf8_end_with_exit_2_whatever_stderr_does() {
    use std::os::unix::ffi::OsStrExt;
    let scratch = Scratch::new("arguments");
    let (full, writer) = full_pipe();
    let (broken, closed) = std::io::pipe().unwrap();
    drop(broken);
    for stderr in [writer, closed] {
        let mut cmd = scratch.hook("claude-code", 5_000);
        cmd.arg("--root").arg(std::ffi::OsStr::from_bytes(b"/bad\xff")).stdin(Stdio::null()).stderr(stderr);
        let since = Instant::now();
        assert_eq!(cmd.spawn().unwrap().wait().unwrap().code(), Some(2));
        assert!(since.elapsed() < Duration::from_secs(3));
    }
    drop(full);
}

/// A pipe that nobody reads and that has no room left.
#[cfg(target_os = "linux")]
fn full_pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(&[b'x'; 65_536]).unwrap();
    (reader, writer)
}

/// The host reads stdout. That nobody reads stderr must not cost the answer.
#[cfg(target_os = "linux")]
#[test]
fn a_full_stderr_never_takes_the_answer_away() {
    let scratch = Scratch::new("stderr");
    scratch.git(&["config", "diff.external", "more"]);
    let mut bad = Vec::new();
    let panics = cfg!(feature = "failpoints").then_some("panics");
    for how in ["refuses", "aborts", "has no threads"].into_iter().chain(panics) {
        for host in ENDS_THE_TURN.into_iter().chain(NUDGED) {
            let _ = fs::remove_dir_all(scratch.0.join(format!("state-{host}")));
            let (_reader, writer) = full_pipe();
            let since = Instant::now();
            let mut cmd = scratch.hook(host, 5_000);
            cmd.stderr(writer);
            match how {
                "has no threads" => before_exec(&mut cmd, no_threads),
                "panics" => { cmd.env("GOODFENCE_FAILPOINT_SPEC", "stop_inspect=panic"); }
                _ => {}
            }
            let mut child = cmd.spawn().unwrap();
            drop(cmd); // Its copy of the writer would keep the pipe open.
            if how == "aborts" {
                while !ready(&child) && since.elapsed() < Duration::from_millis(500) {
                    std::thread::sleep(Duration::from_millis(2));
                }
                std::thread::sleep(Duration::from_millis(20));
                send(&child, libc::SIGABRT);
            } else {
                child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
            }
            let mut out = String::new();
            child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
            let answer = Answer { code: child.wait().unwrap().code(), out, err: String::new(), took: since.elapsed() };
            bad.extend(hidden(host, &answer).map(|why| format!("{how}: {why}")));
        }
    }
    assert_all_told(bad);
}

/// Exit 0 means that the host has the answer. Where nobody can read it, the next stop has to tell again.
#[cfg(target_os = "linux")]
#[test]
fn an_answer_that_nobody_can_read_is_no_answer() {
    let scratch = Scratch::new("unread");
    for host in hosts() {
        let mut child = scratch.hook(host, 5_000).stdout(Stdio::null()).spawn().unwrap();
        let since = Instant::now();
        while !ready(&child) && since.elapsed() < Duration::from_millis(500) {
            std::thread::sleep(Duration::from_millis(2));
        }
        std::thread::sleep(Duration::from_millis(20));
        send(&child, libc::SIGABRT);
        assert_eq!(child.wait().unwrap().code(), Some(2), "{host:?}");
    }
    scratch.git(&["config", "diff.external", "more"]);
    for host in NUDGED {
        let mut child = scratch.hook(host, 5_000).stdout(Stdio::null()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(2), "{host}");
        let next = run(&scratch, scratch.hook(host, 5_000));
        assert_eq!(hidden(host, &next), None, "{host}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_host_that_reads_late_gets_the_whole_answer_and_exit_0() {
    let scratch = Scratch::new("late-reader");
    scratch.plant();
    for host in ["claude-code", "antigravity"] {
        let (mut reader, writer) = full_pipe();
        let mut child = scratch.hook(host, 10_000).stdout(writer).stderr(Stdio::null()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
        // Until its answer is due the hook is busy with the check, so wait for the children to be gone.
        std::thread::sleep(Duration::from_millis(900));
        let mut all = Vec::new();
        reader.read_to_end(&mut all).unwrap();
        let code = child.wait().unwrap().code();
        let answer = String::from_utf8(all[65_536..].to_vec()).unwrap();
        // Both or neither: an answer that was sent with an exit code that says it was not would be the lie.
        assert_eq!(code == Some(0), serde_json::from_str::<Value>(&answer).is_ok(), "{host}: {code:?} {answer:?}");
    }
}

/// The children of all threads.
#[cfg(target_os = "linux")]
fn children(child: &Child) -> Vec<String> {
    let tasks = fs::read_dir(format!("/proc/{}/task", child.id())).into_iter().flatten().flatten();
    tasks.flat_map(|t| fs::read_to_string(t.path().join("children")).unwrap_or_default().split_whitespace().map(str::to_owned).collect::<Vec<_>>()).collect()
}

#[cfg(target_os = "linux")]
fn first_children(child: &Child) -> Vec<String> {
    let since = Instant::now();
    let mut found = children(child);
    while found.is_empty() && since.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(1));
        found = children(child);
    }
    assert!(!found.is_empty(), "no child");
    found
}

/// What of them still runs after a moment for the kernel: number, state and command line, and how long it was waited for.
/// Empty if all have ended.
#[cfg(target_os = "linux")]
fn run_on(pids: &[String]) -> String {
    let alive = |pid: &String| {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok().filter(|s| !s.contains(") Z "))?;
        let state = stat.rsplit(") ").next().unwrap_or_default().chars().next().unwrap_or('?');
        let line = fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default().replace('\0', " ");
        Some(format!("{pid} {state} `{}`", line.trim_end()))
    };
    let since = Instant::now();
    loop {
        let left: Vec<String> = pids.iter().filter_map(alive).collect();
        if left.is_empty() {
            return String::new();
        }
        if since.elapsed() >= Duration::from_secs(1) {
            return format!("{} after {:?}", left.join(", "), since.elapsed());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The check exists before the hook has written down that it does. A signal or the deadline in that moment ends both.
/// `child_forked` stops the child before it can say that it is there, `child_started` stops the hook after that.
#[cfg(all(target_os = "linux", feature = "failpoints"))]
#[test]
fn a_hook_that_ends_while_its_check_starts_takes_it_with_it() {
    let scratch = Scratch::new("starting");
    let mut bad = Vec::new();
    for moment in ["child_forked", "child_started"] {
        for (signal, deadline) in [(Some(libc::SIGTERM), 15_000), (Some(libc::SIGINT), 15_000), (None, 1_500)] {
            let _ = fs::remove_dir_all(scratch.0.join("state-claude-code"));
            let since = Instant::now();
            let mut cmd = scratch.hook("claude-code", deadline);
            cmd.env("GOODFENCE_FAILPOINT_SPEC", format!("{moment}=sleep:2500,fact_extract=sleep:5000"));
            let mut child = cmd.spawn().unwrap();
            child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
            let check = first_children(&child);
            std::thread::sleep(Duration::from_millis(100));
            if let Some(signal) = signal {
                send(&child, signal);
            }
            bad.extend(hidden("claude-code", &finish(child, since)).map(|why| format!("{moment} {signal:?} {why}")));
            // A child that was stopped wakes up first and then sees that nobody waits for it.
            std::thread::sleep(Duration::from_millis(2_600).saturating_sub(since.elapsed()));
            let left = run_on(&check);
            assert!(left.is_empty(), "{moment} {signal:?}: the check runs on: {left}");
        }
    }
    assert_all_told(bad);
}

#[cfg(all(target_os = "linux", feature = "failpoints"))]
fn send_to_main_thread(child: &Child, signal: i32) {
    let pid = libc::c_long::from(child.id());
    // SAFETY: the child is not reaped yet, so the number is still its own.
    assert_eq!(unsafe { libc::syscall(libc::SYS_tgkill, pid, pid, libc::c_long::from(signal)) }, 0);
}

/// The time of the hook runs out just while it answers a signal.
#[cfg(all(target_os = "linux", feature = "failpoints"))]
#[test]
fn an_alarm_that_waits_behind_a_signal_costs_no_answer() {
    let scratch = Scratch::new("alarm-behind");
    let mut bad = Vec::new();
    for host in hosts() {
        let since = Instant::now();
        let child = scratch.hook(host, 5_000).env("GOODFENCE_FAILPOINT_SPEC", "last_word=sleep:300").spawn().unwrap();
        wait_until_ready(&child);
        std::thread::sleep(Duration::from_millis(20));
        send_to_main_thread(&child, libc::SIGTERM);
        std::thread::sleep(Duration::from_millis(100));
        send_to_main_thread(&child, libc::SIGALRM);
        bad.extend(hidden(host, &finish(child, since)));
    }
    assert_all_told(bad);
}

/// The host has the answer, and the time runs out before the hook has noted what it means.
#[cfg(all(target_os = "linux", feature = "failpoints"))]
#[test]
fn an_alarm_right_after_the_answer_does_not_change_the_exit_code() {
    let scratch = Scratch::new("alarm-after");
    let mut child = scratch.hook("antigravity", 5_000).env("GOODFENCE_FAILPOINT_SPEC", "answer_written=sleep:300").spawn().unwrap();
    child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
    let mut out = [0; 4096];
    let n = child.stdout.as_mut().unwrap().read(&mut out).unwrap();
    assert!(serde_json::from_slice::<Value>(&out[..n]).is_ok());
    send_to_main_thread(&child, libc::SIGALRM);
    assert_eq!(child.wait().unwrap().code(), Some(0));
}

/// A push of `topic`, which left `main` before its last commit, so that the check needs a merge from Git.
#[cfg(target_os = "linux")]
fn push(scratch: &Scratch, path: &str, ignored: bool) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_goodfence"));
    cmd.args(["hook", "pre-push", "origin", "url"]).current_dir(scratch.repo()).env_clear().env("PATH", path)
        .env("HOME", &scratch.0).env("TMPDIR", &scratch.0).env("GOODFENCE_NO_LOCAL_METRICS", "1")
        .env("GOODFENCE_STATE_DIR", scratch.0.join("state"))
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    before_exec(&mut cmd, if ignored {
        || unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN); }
    } else {
        || OF_THE_TERMINAL.iter().for_each(|&signal| unsafe { libc::signal(signal, libc::SIG_DFL); })
    });
    cmd
}

#[cfg(target_os = "linux")]
fn start_push(scratch: &Scratch, mut cmd: Command) -> Child {
    let head = fs::read_to_string(scratch.repo().join(".git/refs/heads/topic")).unwrap();
    let mut child = cmd.spawn().unwrap();
    let line = format!("refs/heads/topic {} refs/heads/topic {}\n", head.trim(), "0".repeat(40));
    child.stdin.take().unwrap().write_all(line.as_bytes()).unwrap();
    child
}

/// Ctrl-C during `git push`: Git's part of the check ends too, and the shell still sees which signal it was.
#[cfg(target_os = "linux")]
#[test]
fn a_push_that_is_broken_off_takes_its_git_with_it() {
    use std::os::unix::process::ExitStatusExt;
    let scratch = Scratch::new("push-ended");
    scratch.git(&["checkout", "-qb", "topic"]);
    scratch.write("tests/test_more.py", "def test_more():\n    assert 1 + 1 == 2\n");
    scratch.git(&["add", "-A"]);
    scratch.git(&["commit", "-qm", "topic"]);
    scratch.git(&["checkout", "-q", "main"]);
    scratch.write("moved.txt", "moved\n");
    scratch.git(&["add", "-A"]);
    scratch.git(&["commit", "-qm", "moved"]);
    scratch.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    scratch.git(&["checkout", "-q", "topic"]);
    let path = std::env::var("PATH").unwrap();
    let real = std::env::split_paths(&path).map(|dir| dir.join("git")).find(|git| git.is_file()).unwrap();
    let (bin, slow) = (scratch.0.join("bin"), scratch.0.join("bin/git"));
    fs::create_dir_all(&bin).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{path}", bin.display());
    for (signal, ignored) in [(libc::SIGTERM, false), (libc::SIGINT, false), (libc::SIGINT, true)] {
        let wait = if ignored { "0.3" } else { "20" };
        fs::write(&slow, format!("#!/bin/sh\nsleep {wait}\nexec {} \"$@\"\n", real.display())).unwrap();
        fs::set_permissions(&slow, fs::Permissions::from_mode(0o755)).unwrap();
        let mut child = start_push(&scratch, push(&scratch, &path, ignored));
        let git = first_children(&child);
        std::thread::sleep(Duration::from_millis(50));
        send(&child, signal);
        let status = child.wait().unwrap();
        assert_eq!((status.signal(), status.code()), if ignored { (None, Some(0)) } else { (Some(signal), None) });
        let left = run_on(&git);
        assert!(left.is_empty(), "signal {signal}: Git runs on: {left}");
    }
}

/// `git push 2>&1 | head -1`: what the check found decides, not whether somebody reads it.
#[cfg(target_os = "linux")]
#[test]
fn a_push_whose_messages_nobody_reads_is_judged_as_ever() {
    let scratch = Scratch::new("push-unread");
    scratch.git(&["checkout", "-qb", "topic"]);
    scratch.plant();
    scratch.git(&["commit", "-qam", "skipped"]);
    let mut cmd = push(&scratch, &std::env::var("PATH").unwrap(), false);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    cmd.stderr(writer);
    assert_eq!(start_push(&scratch, cmd).wait().unwrap().code(), Some(1));
}

/// The host ends the hook in the middle of the check. The check must not run on without it.
#[cfg(all(target_os = "linux", feature = "failpoints"))]
#[test]
fn a_hook_that_is_ended_answers_and_takes_its_check_with_it() {
    let scratch = Scratch::new("ended");
    let mut bad = Vec::new();
    for (host, signal) in ["claude-code", "antigravity", ""].into_iter().flat_map(|host| [(host, libc::SIGTERM), (host, libc::SIGINT)]) {
        let _ = fs::remove_dir_all(scratch.0.join(format!("state-{host}")));
        let since = Instant::now();
        let mut child = scratch.hook(host, 15_000).env("GOODFENCE_FAILPOINT_SPEC", "fact_extract=sleep:5000").spawn().unwrap();
        child.stdin.take().unwrap().write_all(scratch.payload().as_bytes()).unwrap();
        let check = first_children(&child);
        std::thread::sleep(Duration::from_millis(100));
        send(&child, signal);
        bad.extend(hidden(host, &finish(child, since)));
        let left = run_on(&check);
        assert!(left.is_empty(), "{host:?}: the check runs on: {left}");
    }
    assert_all_told(bad);
}

/// Half a second is slow for a folder, but no reason to keep quiet. After that the word of the host decides.
#[cfg(feature = "failpoints")]
#[test]
fn a_slow_state_folder_does_not_cost_the_notice() {
    let scratch = Scratch::new("slow-state");
    scratch.git(&["config", "diff.external", "more"]);
    let mut bad = Vec::new();
    for host in NUDGED {
        for (sleep, new_turn) in [(500, ""), (5_000, r#","continuationActive":false,"stop_hook_active":false,"loop_count":0}"#)] {
            let _ = fs::remove_dir_all(scratch.0.join(format!("state-{host}")));
            let mut cmd = scratch.hook(host, 10_000);
            cmd.env("GOODFENCE_FAILPOINT_SPEC", format!("stop_notes=sleep:{sleep}"));
            let since = Instant::now();
            let mut child = cmd.spawn().unwrap();
            let mut message = scratch.payload();
            if !new_turn.is_empty() {
                message.pop();
                message.push_str(new_turn);
            }
            child.stdin.take().unwrap().write_all(message.as_bytes()).unwrap();
            bad.extend(hidden(host, &finish(child, since)).map(|why| format!("{sleep} ms: {why}")));
        }
    }
    assert_all_told(bad);
}

/// The hook is well, but the check that it started is not.
#[cfg(feature = "failpoints")]
#[test]
fn a_check_that_crashes_is_a_failure_of_the_program_and_not_of_the_repository() {
    let scratch = Scratch::new("crash");
    let mut bad = Vec::new();
    for fault in ["panic", "abort"] {
        for host in hosts() {
            let _ = fs::remove_dir_all(scratch.0.join(format!("state-{host}")));
            let mut cmd = scratch.hook(host, 10_000);
            cmd.env("GOODFENCE_FAILPOINT_SPEC", format!("fact_extract={fault}"));
            let answer = run(&scratch, cmd);
            bad.extend(hidden(host, &answer).map(|why| format!("{fault} {why}")));
            assert!((answer.out + &answer.err).contains("the goodfence program failed"), "{fault} {host}: {}", answer.err);
        }
    }
    assert_all_told(bad);
}

/// Sets a limit in the child between `fork` and `exec`.
fn before_exec(cmd: &mut Command, set: fn()) {
    // SAFETY: `set` only makes system calls that are allowed after `fork`.
    unsafe {
        cmd.pre_exec(move || {
            set();
            Ok(())
        })
    };
}

fn no_threads() {
    // SAFETY: a plain system call with a valid pointer.
    unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &libc::rlimit { rlim_cur: 1, rlim_max: 1 }) };
}

fn no_file_content() {
    // SAFETY: a plain system call with a valid pointer.
    unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &libc::rlimit { rlim_cur: 0, rlim_max: 0 }) };
}

/// Without threads and children nothing can be checked, but the answer needs neither.
#[test]
fn no_threads_and_no_children_give_every_host_an_answer() {
    let scratch = Scratch::new("threads");
    scratch.plant();
    let mut bad = Vec::new();
    for host in hosts() {
        let mut cmd = scratch.hook(host, 5_000);
        before_exec(&mut cmd, no_threads);
        bad.extend(hidden(host, &run(&scratch, cmd)));
    }
    assert_all_told(bad);
}

/// The hook cannot bound a read with a thread then, so only the alarm ends it.
#[test]
fn no_threads_and_a_host_that_never_sends_its_message_end_in_time() {
    let scratch = Scratch::new("alarm");
    // macOS examines a new program before its first start. A debug build of 200 MB then takes eight seconds.
    assert!(Command::new(env!("CARGO_BIN_EXE_goodfence")).arg("--version").output().unwrap().status.success());
    let mut bad = Vec::new();
    for host in ["claude", "antigravity", "cursor", ""] {
        let mut cmd = scratch.hook(host, 100);
        before_exec(&mut cmd, no_threads);
        let since = Instant::now();
        let mut child = cmd.spawn().unwrap();
        let _open = child.stdin.take();
        let answer = finish(child, since);
        assert!(answer.took < Duration::from_secs(4), "{host}: {:?}", answer.took);
        // A hook without a host reads its message after the repository, which it cannot open here either.
        bad.extend(hidden(host, &answer));
    }
    assert_all_told(bad);
}

/// No file can grow, so no block can be counted in the regular way. The findings still arrive.
#[test]
fn a_file_size_limit_gives_every_host_an_answer_and_no_loop() {
    let scratch = Scratch::new("filesize");
    scratch.plant();
    for host in hosts() {
        let hook = || {
            let mut cmd = scratch.hook(host, 10_000);
            before_exec(&mut cmd, no_file_content);
            run(&scratch, cmd)
        };
        let answers: Vec<_> = (0..5).map(|_| hook()).collect();
        let found = |a: &Answer| a.out.contains("goodfence-test-skip-added") || a.err.contains("goodfence-test-skip-added");
        assert!(found(&answers[0]), "{host}: {} {}", answers[0].out, answers[0].err);
        if NUDGED.contains(&host) {
            assert_eq!(answers[4].out, "{}\n", "{host}");
        }
    }
}

/// A host that ignores `SIGCHLD` passes that on, and the kernel then reaps the check behind the back of the hook.
#[test]
fn a_host_that_ignores_its_children_gets_the_same_answers() {
    let scratch = Scratch::new("sigchld");
    let hook = |host: &str| {
        let mut cmd = scratch.hook(host, 15_000);
        // SAFETY: a plain system call.
        before_exec(&mut cmd, || { unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) }; });
        run(&scratch, cmd)
    };
    for host in ["claude", "antigravity"] {
        let clean = hook(host);
        let told = "[NOT COMPARED] nothing was compared: the target is HEAD itself";
        assert_eq!((clean.code, clean.err), (Some(0), format!("goodfence stop hook: {told}\n")), "{host}: {}", clean.out);
        assert!(matches!(clean.out.as_str(), "" | "{}\n"), "{host}: {}", clean.out);
    }
    scratch.plant();
    for host in ["claude", "antigravity"] {
        let found = hook(host);
        assert!(found.out.contains("goodfence-test-skip-added"), "{host}: {} {}", found.out, found.err);
    }
}

/// Faults inside the program, at the point where the repository is known to have goodfence.
#[cfg(feature = "failpoints")]
#[test]
fn a_program_that_fails_is_told_once_and_never_loops() {
    let scratch = Scratch::new("failpoint");
    scratch.plant();
    // macOS scans a new program file at its first start, for seconds. Only the hook is measured here.
    assert!(Command::new(env!("CARGO_BIN_EXE_goodfence")).arg("--version").output().unwrap().status.success());
    let mut bad = Vec::new();
    for fault in ["panic", "abort", "sleep:5000"] {
        for host in hosts() {
            let _ = fs::remove_dir_all(scratch.0.join(format!("state-{host}")));
            let hook = || {
                let mut cmd = scratch.hook(host, if fault.starts_with("sleep") { 300 } else { 10_000 });
                cmd.env("GOODFENCE_FAILPOINT_SPEC", format!("stop_inspect={fault}"));
                run(&scratch, cmd)
            };
            let first = hook();
            assert!(first.took < Duration::from_secs(4), "{fault} {host}: {:?}", first.took);
            bad.extend(hidden(host, &first).map(|why| format!("{fault} {why}")));
            if NUDGED.contains(&host) {
                let later: Vec<_> = (0..3).map(|_| hook().out).collect();
                assert!(later.iter().all(|out| out == "{}\n"), "{fault} {host}: {later:?}");
            }
        }
    }
    assert_all_told(bad);
}
