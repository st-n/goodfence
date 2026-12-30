#![forbid(unsafe_code)]

use super::{TempDirGuard, fn_runner, init_team_repo, verdict_raw};
use crate::stop::adapter::{
    MIN_HOST_STOP_TIMEOUT_S, antigravity_transport_with_io_and_state, format_halt_json, parse_antigravity_payload,
    stop_config, stop_transport_with_io_and_state, write_halt_record, write_halt_to_stdout,
};
use crate::stop::{ANTIGRAVITY_ALLOW, AntigravityStop, Work};
use crate::stop::{StopArgs, supervise_stop};
use crate::supervisor::{
    ChildSpec, MAX_CHILD_STDERR_BYTES, MAX_CHILD_STDOUT_BYTES, run_child_with_deadline, verified_current_exe,
};
#[cfg(unix)]
use crate::supervisor::spawn_isolated_exec;
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Stdio;
use std::thread;
use std::time::{Duration, Instant};

struct FailingWriter {
    mode: &'static str,
    writes: Vec<Vec<u8>>,
    flushed: usize,
}

impl FailingWriter {
    fn new(mode: &'static str) -> Self {
        Self { mode, writes: Vec::new(), flushed: 0 }
    }
}

impl Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.mode {
            "broken_pipe" => Err(io::Error::new(io::ErrorKind::BrokenPipe, "EPIPE")),
            "closed" => Err(io::Error::from_raw_os_error(9)),
            "short" => {
                let n = buf.len().min(8);
                self.writes.push(buf[..n].to_vec());
                Ok(n)
            }
            "flush_err" | "ok" => {
                self.writes.push(buf.to_vec());
                Ok(buf.len())
            }
            _ => unreachable!(),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushed += 1;
        if self.mode == "flush_err" {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush EPIPE"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn qa_m5_2_mock_writer_partial_epipe_closed_and_flush_failure_always_exit_two() {
    let tmp = TempDirGuard::new("m52mock");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
    let err_runner = fn_runner(|_, _, _, _| {
        Err(crate::types::FenceError::new(
            crate::types::ErrorKind::IoRefusal,
            "goodfence-infra",
            "synthetic infra failure",
        ))
    });

    for mode in ["broken_pipe", "closed", "short", "flush_err"] {
        let mut w = FailingWriter::new(mode);
        let rc = stop_transport_with_io_and_state("codex", &args, &err_runner, Some(b"{}"), Some(&state_base), &mut w)
            .unwrap();
        assert_eq!(rc, 2, "QA-M5-2 violation: mode `{mode}` exited {rc} instead of 2");
        if mode == "short" {
            assert_eq!(w.writes.len(), 1, "short write must abort after single write");
            assert_eq!(w.flushed, 0);
        }
    }

    let block_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some("goodfence-test-skip-added"))));
    for host in ["claude-code", "codex"] {
        for (mode, want) in [("broken_pipe", 2), ("closed", 2), ("short", 2), ("flush_err", 2), ("ok", 0)] {
            let mut w = FailingWriter::new(mode);
            let sess = format!(r#"{{"session_id":"{host}-{mode}"}}"#);
            let rc = stop_transport_with_io_and_state(host, &args, &block_runner, Some(sess.as_bytes()), Some(&state_base), &mut w);
            assert_eq!(rc.unwrap(), want, "a block on {host} with `{mode}` stdout");
        }
    }

    let mut clean = FailingWriter::new("ok");
    let rc = stop_transport_with_io_and_state("codex", &args, &err_runner, Some(b"{}"), Some(&state_base), &mut clean)
        .unwrap();
    assert_eq!(rc, 0);
    assert_eq!(clean.writes.len(), 1);
    assert_eq!(clean.flushed, 1);
    let parsed: Value = serde_json::from_slice(&clean.writes[0]).unwrap();
    let reason = format!("Owner required: {}", crate::stop::Cause::Repository.halt("synthetic infra failure"));
    assert_eq!(parsed, json!({"continue": false, "stopReason": reason}));
}

#[test]
fn qa_m6_3_host_stop_config_emits_absolute_native_binary_and_timeout_ge_30s() {
    let exe = verified_current_exe().expect("verified_current_exe");
    let exe_str = exe.to_str().unwrap();

    for host in ["claude-code", "codex"] {
        let raw = stop_config(host).expect("stop_config");
        let parsed: Value = serde_json::from_str(&raw).expect("valid JSON");
        let hook = &parsed["hooks"]["Stop"][0]["hooks"][0];
        assert_eq!(hook["type"].as_str(), Some("command"));
        let timeout = hook["timeout"].as_u64().expect("integer timeout");
        assert!(timeout >= 30 && timeout >= MIN_HOST_STOP_TIMEOUT_S, "timeout {timeout} < 30");
        let cmd = hook["command"].as_str().expect("command string");
        let exe_str = exe_str.strip_prefix(r"\\?\").unwrap_or(exe_str);
        assert!(cmd.contains(exe_str), "command missing absolute native binary path: {cmd}");
        assert!(cmd.ends_with(&format!(" hook stop --host {host}")), "bad command suffix: {cmd}");
    }

    assert!(stop_config("unknown-host").is_err());
    assert!(stop_config("").is_err());
}

#[test]
fn t4_non_ascii_emoji_and_injection_causes_stay_within_4096_bytes_and_valid_ascii_json() {
    let tmp = TempDirGuard::new("t4_halt");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };

    let cases = [
        format!("checker error: {}", "あ".repeat(700)),
        "🔥".repeat(500),
        format!(
            "checker error: \"quoted\" \\ \n\r\t\x00\u{202E}{}{}",
            "あ".repeat(700),
            "🔥".repeat(500)
        ),
    ];

    for cause in &cases {
        let payload = format_halt_json(cause).expect("format_halt_json must succeed on long non-ASCII cause");
        assert!(payload.len() <= 4096, "halt JSON exceeded 4096 bytes: {}", payload.len());
        assert!(payload.is_ascii(), "halt JSON must be pure ASCII");
        assert!(payload.ends_with('\n'));
        let parsed: Value = serde_json::from_str(&payload).expect("valid 2-key JSON");
        let obj = parsed.as_object().expect("JSON object");
        assert_eq!(obj.len(), 2);
        assert_eq!(obj.get("continue"), Some(&Value::Bool(false)));
        assert!(obj.get("stopReason").and_then(Value::as_str).is_some_and(|s| s.starts_with("Owner required: ")));

        let msg = cause.clone();
        let runner = fn_runner(move |_, _, _, _| {
            Err(crate::types::FenceError::new(
                crate::types::ErrorKind::IoRefusal,
                "goodfence-checker-error",
                msg.clone(),
            ))
        });
        let mut out = Vec::new();
        let rc = stop_transport_with_io_and_state(
            "claude-code",
            &args,
            &runner,
            Some(b"{}"),
            Some(&state_base),
            &mut out,
        )
        .unwrap();
        assert_eq!(rc, 0, "claude-code transport MUST emit halt JSON and exit 0");
        assert!(out.len() <= 4096 && out.is_ascii());
        let v: Value = serde_json::from_slice(&out).expect("valid transport halt JSON");
        assert_eq!(v.as_object().map(|m| m.len()), Some(2));
        assert_eq!(v["continue"], Value::Bool(false));
    }
}

/// Child probe entrypoint invoked as a real OS subprocess by `qa_m5_2_live_os_probes`.
#[test]
fn qa_m5_2_child_probe_entrypoint() {
    let Ok(mode) = std::env::var("GF_T_QA_M5_2_PROBE") else {
        return;
    };
    if mode == "wait_stdin_then_halt" {
        // Signal parent that libtest preamble is finished, then wait for parent to close stdout read end.
        let _ = io::stderr().write_all(b"READY\n");
        let _ = io::stderr().flush();
        let mut sink = Vec::new();
        let _ = io::stdin().read_to_end(&mut sink);
    }
    let code = if write_halt_to_stdout("live probe cause").is_ok() { 0 } else { 2 };
    std::process::exit(code);
}

#[cfg(unix)]
fn finish_probe(guard: &mut crate::sys::proc::ChildGuard) -> std::process::ExitStatus {
    let until = Instant::now() + Duration::from_secs(5);
    while !guard.has_exited().unwrap() {
        assert!(Instant::now() < until, "probe stalled");
        thread::sleep(Duration::from_millis(5));
    }
    guard.finish().unwrap()
}

#[cfg(unix)]
#[test]
fn qa_m5_2_live_os_probes_closed_stdout_real_epipe_and_dev_full_all_exit_two() {
    let exe = verified_current_exe().expect("verified_current_exe");
    let cwd = std::env::temp_dir();
    let probe_args = vec![
        "--exact".to_owned(),
        "stop::ng_t_tests::test_adapter_and_swarm::qa_m5_2_child_probe_entrypoint".to_owned(),
        "--nocapture".to_owned(),
    ];

    let tmp = TempDirGuard::new("m52live");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
    let err_runner = fn_runner(|_, _, _, _| {
        Err(crate::types::FenceError::new(
            crate::types::ErrorKind::IoRefusal,
            "goodfence-infra",
            "live probe cause",
        ))
    });

    // 1. Control twin: real subprocess with open stdout pipe -> MUST exit 0 with valid ASCII halt JSON.
    {
        let (mut stdout, sender) = io::pipe().unwrap();
        let mut guard = spawn_isolated_exec(
            &exe,
            &probe_args,
            &cwd,
            &[("GF_T_QA_M5_2_PROBE".to_owned(), "halt".to_owned())],
            Stdio::null(),
            sender.into(),
            Stdio::null(),
        )
        .unwrap();
        let mut out = Vec::new();
        stdout.read_to_end(&mut out).unwrap();
        let status = finish_probe(&mut guard);
        assert_eq!(status.code(), Some(0), "clean control twin must exit 0");
        let out_str = String::from_utf8(out).expect("UTF-8 stdout");
        // Under `RUST_TEST_THREADS=1` libtest prints `test <name> ... ` without a newline before the child's own
        // output, so the record is not at the start of a line. Take the JSON object from its first brace to the end of it.
        let from_brace = &out_str[out_str.find('{').expect("halt JSON object")..];
        let halt_line = from_brace.lines().next().expect("halt JSON line");
        let v: Value = serde_json::from_str(halt_line).expect("clean halt JSON");
        assert_eq!(v["continue"], Value::Bool(false));
        assert_eq!(v["stopReason"], Value::String("Owner required: live probe cause".to_owned()));
    }

    // 2. Live OS Probe A: real kernel `/dev/full` (ENOSPC) through `stop_transport_with_io_and_state` -> MUST exit 2!
    if PathBuf::from("/dev/full").exists() {
        let mut dev_full = std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap();
        let rc = stop_transport_with_io_and_state(
            "codex",
            &args,
            &err_runner,
            Some(b"{}"),
            Some(&state_base),
            &mut dev_full,
        )
        .unwrap();
        assert_eq!(rc, 2, "QA-M5-2 /dev/full ENOSPC probe MUST exit 2, got {rc}");
    }

    // 3. Live OS Probe B: real kernel `EBADF` (non-writable OS fd) -> MUST exit 2!
    {
        let mut ro_fd = std::fs::File::open("/dev/null").unwrap();
        let rc = stop_transport_with_io_and_state(
            "claude-code",
            &args,
            &err_runner,
            Some(b"{}"),
            Some(&state_base),
            &mut ro_fd,
        )
        .unwrap();
        assert_eq!(rc, 2, "QA-M5-2 EBADF closed/read-only stdout probe MUST exit 2, got {rc}");
    }

    // 4. Live OS Probe C: real kernel `EPIPE` in a live child subprocess writing directly to OS stdout fd 1!
    {
        let (stdin, input) = io::pipe().unwrap();
        let (output, stdout) = io::pipe().unwrap();
        let (mut child_err, stderr) = io::pipe().unwrap();
        let mut guard = spawn_isolated_exec(
            &exe,
            &probe_args,
            &cwd,
            &[("GF_T_QA_M5_2_PROBE".to_owned(), "wait_stdin_then_halt".to_owned())],
            stdin.into(),
            stdout.into(),
            stderr.into(),
        )
        .unwrap();
        let mut ready = [0u8; 6];
        child_err.read_exact(&mut ready).expect("child READY signal");
        assert_eq!(&ready, b"READY\n");
        // Drop stdout read end FIRST so child's write(1, ...) hits real kernel EPIPE.
        drop(output);
        // Release child by closing stdin write end.
        drop(input);
        let status = finish_probe(&mut guard);
        assert_eq!(status.code(), Some(2), "QA-M5-2 real kernel EPIPE subprocess MUST exit 2, got {status:?}");
    }

    // 5. Live OS Probe D: real closed fd 1 (`exec 1>&-`) on subprocess -> MUST exit 2 (never 0)!
    {
        let mut sh_args = vec![
            "-c".to_owned(),
            "exec 1>&-; exec \"$@\"".to_owned(),
            "probe".to_owned(),
            exe.to_string_lossy().into_owned(),
        ];
        sh_args.extend(probe_args.iter().cloned());
        let mut guard = spawn_isolated_exec(
            &PathBuf::from("/bin/sh"),
            &sh_args,
            &cwd,
            &[("GF_T_QA_M5_2_PROBE".to_owned(), "halt".to_owned())],
            Stdio::null(),
            Stdio::piped(),
            Stdio::null(),
        )
        .unwrap();
        let status = finish_probe(&mut guard);
        assert_eq!(status.code(), Some(2), "QA-M5-2 closed stdout fd 1 MUST exit 2, got {status:?}");
    }
}

/// Real OS worker subprocess entrypoint for 16-way concurrent Stop swarm & same-`session_id` race (`T5`, `QA-M3-1`).
#[test]
fn t5_swarm_worker_entrypoint() {
    let Ok(repo_str) = std::env::var("GF_T_SWARM_REPO") else {
        return;
    };
    let session_id = std::env::var("GF_T_SWARM_SESSION").unwrap();
    let mode = std::env::var("GF_T_SWARM_MODE").unwrap();
    let host = std::env::var("GF_T_SWARM_HOST").unwrap_or_else(|_| "codex".to_owned());
    let receipt_path = PathBuf::from(std::env::var("GF_T_SWARM_RECEIPT").unwrap());

    let args = StopArgs { root: PathBuf::from(&repo_str), host: None, deadline_ms: 15_000 };
    let payload = format!(r#"{{"session_id":"{session_id}"}}"#);

    // Spawn a REAL isolated supervised child process via `run_child_with_deadline` so every swarm worker
    // exercises process-group supervision, real OS child PID linkage, and strict JSON envelope validation!
    let want_block = mode == "block";
    let runner = fn_runner(|_, expected_mode, deadline, workers| {
        assert_eq!(workers, 2, "swarm worker must cap Rayon workers at 2");
        let body = if want_block {
            json!({
                "ok": false,
                "mode": expected_mode,
                "hard_fail": 1,
                "findings": [{
                    "severity": "HARD FAIL",
                    "rule": "goodfence-policy-drift",
                    "file": "code.py",
                    "line": 1,
                    "symbol": "x",
                    "expected": "clean",
                    "actual": "violation",
                    "detail": ""
                }]
            })
        } else {
            json!({
                "ok": true,
                "mode": expected_mode,
                "hard_fail": 0,
                "findings": []
            })
        };
        let json_str = serde_json::to_string(&body).unwrap();
        let exit_rc = if want_block { 1 } else { 0 };
        let spec = ChildSpec {
            exe: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), format!("printf '%s' \"$1\"; exit {exit_rc}"), "chk".to_owned(), json_str],
            cwd: std::env::temp_dir(),
            env_overrides: vec![("RAYON_NUM_THREADS".to_owned(), workers.to_string())],
            stdout_limit: MAX_CHILD_STDOUT_BYTES,
            stderr_limit: MAX_CHILD_STDERR_BYTES,
        };
        run_child_with_deadline(&spec, deadline)
    });

    let outcome = supervise_stop(&args, &runner, Some(payload.as_bytes()));
    let mut transport_stdout = Vec::new();
    let final_exit = if outcome.exit_code() == 2
        && let Some(cause) = outcome.halt_cause()
    {
        if write_halt_record(&mut transport_stdout, cause).is_ok() { 0 } else { 2 }
    } else {
        outcome.exit_code()
    };

    let receipt = json!({
        "worker_pid": std::process::id(),
        "child_pid": outcome.child_pid,
        "gate_exit": outcome.exit_code(),
        "transport_exit": final_exit,
        "halt_cause": outcome.halt_cause(),
        "report_digest": outcome.report_digest,
        "session_id": outcome.session_id,
        "identical_blocks": outcome.block_counts.map(|c| c.identical_blocks),
        "total_blocks": outcome.block_counts.map(|c| c.total_blocks),
        "transport_stdout": String::from_utf8_lossy(&transport_stdout),
        "host": host,
    });
    std::fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    std::process::exit(0);
}

#[cfg(unix)]
#[test]
fn t5_qa_m3_1_sixteen_way_concurrent_stop_swarm_same_and_disjoint_sessions() {
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("swarm16");
    let repo = init_team_repo(&tmp.path);
    let state_root = tmp.path.join("private_state");
    let receipts_dir = tmp.path.join("receipts");
    std::fs::create_dir_all(&receipts_dir).unwrap();
    let exe = verified_current_exe().expect("verified_current_exe");

    let launch_wave = |tag: &'static str, jobs: Vec<(String, &'static str, &'static str)>| -> Vec<Value> {
        let mut handles = Vec::new();
        for (i, (sess, mode, host)) in jobs.into_iter().enumerate() {
            let exe = exe.clone();
            let repo = repo.clone();
            let state_root = state_root.clone();
            let receipt = receipts_dir.join(format!("{tag}_{i}.json"));
            handles.push(thread::spawn(move || {
                let spec = ChildSpec {
                    exe,
                    args: vec![
                        "--exact".to_owned(),
                        "stop::ng_t_tests::test_adapter_and_swarm::t5_swarm_worker_entrypoint".to_owned(),
                        "--nocapture".to_owned(),
                    ],
                    cwd: std::env::temp_dir(),
                    env_overrides: vec![
                        ("GOODFENCE_STATE_DIR".to_owned(), state_root.to_string_lossy().into_owned()),
                        // Widen the interval where a concurrent directory scan can observe a temporary sibling.
                        ("GOODFENCE_FAILPOINT_SPEC".to_owned(), "atomic_write_before_rename=sleep:1".to_owned()),
                        ("GF_T_SWARM_REPO".to_owned(), repo.to_string_lossy().into_owned()),
                        ("GF_T_SWARM_SESSION".to_owned(), sess),
                        ("GF_T_SWARM_MODE".to_owned(), mode.to_owned()),
                        ("GF_T_SWARM_HOST".to_owned(), host.to_owned()),
                        ("GF_T_SWARM_RECEIPT".to_owned(), receipt.to_string_lossy().into_owned()),
                    ],
                    stdout_limit: MAX_CHILD_STDOUT_BYTES,
                    stderr_limit: MAX_CHILD_STDERR_BYTES,
                };
                let raw = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(20))
                    .expect("swarm worker spawn");
                assert_eq!(
                    raw.exit_code,
                    Some(0),
                    "swarm worker {tag}_{i} failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&raw.stdout),
                    String::from_utf8_lossy(&raw.stderr)
                );
                let bytes = std::fs::read(&receipt).expect("read swarm receipt");
                serde_json::from_slice::<Value>(&bytes).expect("parse receipt JSON")
            }));
        }
        handles.into_iter().map(|h| h.join().expect("join swarm thread")).collect()
    };

    // Wave A: 16 concurrent Stop processes sharing ONE `session_id` (QA-M3-1 same-session race!).
    let same_jobs: Vec<_> = (0..16)
        .map(|i| ("shared-race-session".to_owned(), "block", if i % 2 == 0 { "codex" } else { "claude-code" }))
        .collect();
    let same_receipts = launch_wave("same", same_jobs);
    assert_eq!(same_receipts.len(), 16);

    let mut seen_totals = BTreeSet::new();
    let mut child_pids = BTreeSet::new();
    let mut correction_blocks = 0usize;
    let mut halts = 0usize;

    for r in &same_receipts {
        assert_eq!(r["gate_exit"].as_i64(), Some(2), "gate must always exit 2: {r}");
        let cpid = r["child_pid"].as_u64().expect("exact child PID linkage");
        assert!(cpid > 0);
        child_pids.insert(cpid);
        assert_eq!(r["report_digest"].as_str().map(str::len), Some(64));
        let total = r["total_blocks"].as_u64().expect("recorded total_blocks");
        seen_totals.insert(total);
        if total <= 3 {
            assert_eq!(r["transport_exit"].as_i64(), Some(2));
            assert_eq!(r["transport_stdout"].as_str(), Some(""));
            correction_blocks += 1;
        } else {
            assert_eq!(r["transport_exit"].as_i64(), Some(0));
            let halt: Value = serde_json::from_str(r["transport_stdout"].as_str().unwrap()).unwrap();
            assert_eq!(halt["continue"], Value::Bool(false));
            assert!(halt["stopReason"].as_str().unwrap().starts_with("Owner required: "));
            halts += 1;
        }
    }
    // Every integer 1..=16 must appear ONCE — proves strict atomic serialization with ZERO lost updates!
    let expected_totals: BTreeSet<u64> = (1..=16).collect();
    assert_eq!(seen_totals, expected_totals, "lost or duplicated increment in 16-way same-session race!");
    assert_eq!(correction_blocks, 3);
    assert_eq!(halts, 13);
    assert_eq!(child_pids.len(), 16, "expected 16 distinct supervised checker child PIDs");

    // Verify private state dir permissions (0700) and session file permissions (0600) + final total == 16.
    let hook_state_dir = state_root.join("hook-state");
    assert_eq!(std::fs::metadata(&state_root).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(&hook_state_dir).unwrap().permissions().mode() & 0o777, 0o700);
    let repo_state_dir = std::fs::read_dir(&hook_state_dir).unwrap().next().unwrap().unwrap().path();
    assert_eq!(std::fs::metadata(&repo_state_dir).unwrap().permissions().mode() & 0o777, 0o700);
    let shared_file = repo_state_dir.join(crate::stop::SessionStore::session_file_name("shared-race-session"));
    assert_eq!(std::fs::metadata(&shared_file).unwrap().permissions().mode() & 0o777, 0o600);
    let final_state: Value = serde_json::from_slice(&std::fs::read(&shared_file).unwrap()).unwrap();
    assert_eq!(final_state["total_blocks"].as_u64(), Some(16));

    // Wave B: 16 concurrent Stop processes with 16 disjoint `session_id`s (8 clean + 8 blocked).
    let disjoint_jobs: Vec<_> = (0..16)
        .map(|i| {
            (
                format!("disjoint-sess-{i}"),
                if i % 2 == 0 { "clean" } else { "block" },
                if i % 2 == 0 { "claude-code" } else { "codex" },
            )
        })
        .collect();
    let disjoint_receipts = launch_wave("disjoint", disjoint_jobs);
    assert_eq!(disjoint_receipts.len(), 16);

    let mut disjoint_pids = BTreeSet::new();
    for (i, r) in disjoint_receipts.iter().enumerate() {
        let cpid = r["child_pid"].as_u64().expect("exact child PID linkage");
        assert!(cpid > 0);
        disjoint_pids.insert(cpid);
        assert_eq!(r["report_digest"].as_str().map(str::len), Some(64));
        let sess_name = format!("disjoint-sess-{i}");
        let sfile = repo_state_dir.join(crate::stop::SessionStore::session_file_name(&sess_name));
        if i % 2 == 0 {
            assert_eq!(r["gate_exit"].as_i64(), Some(0));
            assert_eq!(r["transport_exit"].as_i64(), Some(0));
            assert!(!sfile.try_exists().unwrap(), "unexpected state for {sess_name}: {r}");
        } else {
            let metadata = std::fs::metadata(&sfile).unwrap_or_else(|e| panic!("{sess_name}: {e}, receipt {r}"));
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            let st: Value = serde_json::from_slice(&std::fs::read(&sfile).unwrap()).unwrap();
            assert_eq!(r["gate_exit"].as_i64(), Some(2));
            assert_eq!(r["transport_exit"].as_i64(), Some(2));
            assert_eq!(st["total_blocks"].as_u64(), Some(1));
        }
    }
    assert_eq!(disjoint_pids.len(), 16, "expected 16 distinct supervised checker child PIDs");
}

#[cfg(all(feature = "failpoints", target_os = "linux"))]
#[test]
fn stop_timeout_kills_registered_tree_before_exit() {
    use std::fs;
    let marker = "GF_T_INSPECTION_TREE";
    if let Some(dir) = std::env::var_os(marker) {
        let root = PathBuf::from(dir);
        let cwd = root.clone();
        crate::failpoints::install("stop_inspect", Box::new(move |_| {
            let _tree = spawn_isolated_exec(
                "/bin/sh".as_ref(), &["-c".into(), "sleep 8 & echo $$ $! > pids; wait".into()],
                &cwd, &[], Stdio::null(), Stdio::null(), Stdio::null(),
            ).unwrap();
            thread::sleep(Duration::from_secs(4));
        }));
        let args = StopArgs { root, host: None, deadline_ms: 500 };
        std::process::exit(crate::stop::run_hook_stop(&args).unwrap());
    }
    let tmp = TempDirGuard::new("timeout-tree");
    let spec = ChildSpec {
        exe: verified_current_exe().unwrap(),
        args: vec!["--exact".into(), thread::current().name().unwrap().into(), "--nocapture".into()],
        cwd: tmp.path.clone(),
        env_overrides: vec![(marker.into(), tmp.path.display().to_string())],
        stdout_limit: 8192,
        stderr_limit: 8192,
    };
    let raw = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(3)).unwrap();
    assert_eq!(raw.exit_code, Some(2), "{raw:?}");
    let pids = fs::read_to_string(tmp.path.join("pids")).unwrap();
    let mut procs: Vec<_> = pids.split_whitespace().map(|p| PathBuf::from("/proc").join(p)).collect();
    assert_eq!(procs.len(), 2);
    let until = Instant::now() + Duration::from_secs(1);
    while !procs.is_empty() && Instant::now() < until {
        procs.retain(|path| path.exists());
        thread::sleep(Duration::from_millis(10));
    }
    assert!(procs.is_empty(), "surviving processes {procs:?}");
}

#[cfg(windows)]
#[test]
fn windows_stop_config_quotes_plain_paths_and_rejects_shell_characters() {
    use crate::stop::adapter::stop_config_for_exe;
    let tmp = TempDirGuard::new("winexe");
    // TEMP can use an 8.3 alias. Expect the resolved directory and the exact copied filename.
    let canonical = tmp.path.canonicalize().unwrap();
    let root = canonical.to_str().unwrap();
    let root = root.strip_prefix(r"\\?\").unwrap_or(root);
    assert!(root.as_bytes().get(1) == Some(&b':'), "expected a local drive");
    let exe = verified_current_exe().unwrap();
    for name in ["tool.exe", "Tool (x86)-1_2.exe", "José café O'Neil.exe", "A&B + [#] ~ @.exe"] {
        let path = tmp.path.join(name);
        std::fs::copy(&exe, &path).unwrap();
        let raw = stop_config_for_exe("codex", &path).unwrap();
        let hook: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(hook["hooks"]["Stop"][0]["hooks"][0]["command"],
            format!("\"{root}\\{name}\" hook stop --host codex"));
    }
    for ch in "%!$`^;".chars() {
        let path = tmp.path.join(format!("tool{ch}.exe"));
        std::fs::copy(&exe, &path).unwrap();
        assert!(stop_config_for_exe("codex", &path).is_err());
    }
}

#[test]
fn windows_hook_quotes_for_the_selected_launcher() {
    use crate::stop::adapter::windows_exe;
    let rich = r"C:\José café\O'Neil + @ & # ~ [工具]\gf.exe";
    for path in [r"C:\bin\gf.exe", r"D:/Program Files (x86)/GF_0-1.exe", rich, "C:/Jose\u{301}/gf.exe"] {
        for spelling in [path.to_owned(), format!(r"\\?\{path}")] {
            assert_eq!(windows_exe(&spelling, "cmd").unwrap(), format!("\"{path}\""));
            for shell in ["powershell", "pwsh"] {
                assert_eq!(windows_exe(&spelling, shell).unwrap(), format!("& '{}'", path.replace('\'', "''")));
            }
        }
    }
    assert_eq!(windows_exe(r"C:\bin\gf.exe", "git-bash").unwrap(), "C:/bin/gf.exe");
    assert_eq!(windows_exe(rich, "git-bash").unwrap(), r#"'C:/José café/O'"'"'Neil + @ & # ~ [工具]/gf.exe'"#);
    for shell in ["sh", "unknown"] {
        assert_eq!(windows_exe(rich, shell).unwrap_err().code, "goodfence-hook-shell");
    }
}

#[test]
fn windows_hooks_reject_expansion_injection_and_ambiguous_paths() {
    use crate::stop::adapter::windows_exe;
    for shell in ["cmd", "powershell", "pwsh", "git-bash"] {
        for ch in "%!$`^|<>\"?*;=:\n\r\t\0\u{85}\u{2028}\u{202e}‘’“”".chars() {
            assert!(windows_exe(&format!(r"C:\bin\bad{ch}.exe"), shell).is_err(), "{shell} {ch:?}");
        }
        for path in [
            r"\\?\UNC\host\gf.exe", r"\\.\pipe\gf.exe", r"C:relative.exe", r"C:\..\gf.exe",
            r"C:\bin.\gf.exe", r"C:\bin \gf.exe", r"C:\bin\gf.exe:stream",
            r#"C:\foo" & calc & "bar.exe"#, r"C:\%TEMP%\gf.exe", r"C:\$(calc)\gf.exe",
        ] {
            assert!(windows_exe(path, shell).is_err(), "{shell} {path}");
        }
    }
}

#[test]
fn session_retry_is_limited_to_pre_write_enumeration() {
    use crate::stop::gate::update_session;
    use crate::types::{ErrorKind, FenceError};
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    let now = Instant::now();
    let later = now + Duration::from_secs(1);
    let attempt = |code, deadline| {
        let calls = Cell::new(0);
        let result = update_session(deadline, || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                return Err(FenceError::new(ErrorKind::ConcurrentChurn, code, "test"));
            }
            Ok(())
        });
        (result.is_ok(), calls.get())
    };
    assert_eq!(attempt("goodfence-enum-stat", later), (true, 2));
    assert_eq!(attempt("goodfence-enum-stat", now), (false, 1));
    assert_eq!(attempt("goodfence-atomic-rename", later), (false, 1));
    assert_eq!(attempt("goodfence-private-churn", later), (false, 1));
}

#[test]
fn antigravity_payload_contract_termination_workspace_and_session() {
    #[cfg(windows)]
    let (ws_a, ws_b, ws_c, repo_abs) = (r"C:\ws\a", r"C:\ws\b", r"C:\ws\c", r"C:\repo");
    #[cfg(not(windows))]
    let (ws_a, ws_b, ws_c, repo_abs) = ("/ws/a", "/ws/b", "/ws/c", "/repo");
    for reason in ["USER_CANCELED", "ERROR", "MAX_INVOCATIONS", "MAX_FORCED_INVOCATIONS", "MAX_TOKEN_BUDGET_EXCEEDED"] {
        let raw = serde_json::json!({"conversationId": "c", "cwd": repo_abs, "terminationReason": reason}).to_string();
        assert_eq!(parse_antigravity_payload(raw.as_bytes()).unwrap(), AntigravityStop::Allow, "{reason}");
    }
    let folders = |paths: &[&str]| Work::Folders(paths.iter().map(PathBuf::from).collect());
    let gate = |raw: &[u8]| match parse_antigravity_payload(raw).unwrap() {
        AntigravityStop::Gate { work, payload } => (work, String::from_utf8(payload).unwrap()),
        AntigravityStop::Allow => panic!("expected a gate"),
    };
    let full = serde_json::json!({
        "conversationId": "conv-1",
        "cwd": ws_a,
        "workspacePaths": [ws_b],
        "terminationReason": "NO_TOOL_CALL",
        "continuationActive": false,
        "fullyIdle": true,
    }).to_string();
    let new_turn = r#"{"session_id":"conv-1","stop_hook_active":false}"#.to_owned();
    assert_eq!(gate(full.as_bytes()), (folders(&[ws_a, ws_b]), new_turn));
    // `continuationActive` is forwarded as `stop_hook_active`; absent stays absent (no new turn, as for Claude/Codex).
    // A reason that is new or damaged does not switch the check off.
    for raw in [&br#"{"terminationReason":null}"#[..], br#"{"terminationReason":7}"#, br#"{"terminationReason":"DONE"}"#, br#"{"terminationReason":"MAX_"}"#] {
        assert_eq!(gate(raw).1, "{}");
    }
    assert_eq!(gate(br#"{"continuationActive":true}"#).1, r#"{"stop_hook_active":true}"#);
    assert_eq!(gate(br#"{"conversationId":"conv-1"}"#).1, r#"{"session_id":"conv-1"}"#);
    let ws_bc = serde_json::json!({"workspacePaths": [ws_b, ws_c]}).to_string();
    assert_eq!(gate(ws_bc.as_bytes()).0, folders(&[ws_b, ws_c]));
    let rel_cwd = serde_json::json!({"cwd": "rel", "workspacePaths": [ws_b]}).to_string();
    assert_eq!(gate(rel_cwd.as_bytes()).0, folders(&[ws_b]));
    // An app without a folder says so. A path that nobody can find is something else.
    assert_eq!(gate(br#"{"workspacePaths":[]}"#), (Work::NoFolderOpen, "{}".to_owned()));
    assert_eq!(gate(br#"{"cwd":"","workspacePaths":[]}"#), (Work::Unnamed, "{}".to_owned()));
    assert_eq!(gate(br#"{"conversationId":"  "}"#), (Work::Unnamed, "{}".to_owned()));
    assert_eq!(gate("{\"conversationId\":\"\u{1F600}\"}".as_bytes()).1, "{\"session_id\":\"\u{1F600}\"}");
    assert_eq!(gate(b""), (Work::Unnamed, "{}".to_owned()));
    let utf16: Vec<u8> = "\u{FEFF}{\"cwd\":\"/ws\"}".encode_utf16().flat_map(u16::to_le_bytes).collect();
    for bad in [
        &b"{"[..], b"[]", br#"{"a":1,"a":2}"#, br#"{"stop_hook_active":1}"#, b"\xff", br#"{"continuationActive":"no"}"#,
        br#"{"continuationActive":null,"terminationReason":"ERROR"}"#, br#"{"conversationId":"\ud800"}"#, &utf16,
    ] {
        assert!(parse_antigravity_payload(bad).is_err(), "{bad:?}");
    }
    assert!(parse_antigravity_payload(&vec![b' '; crate::stop::MAX_HOOK_PAYLOAD_BYTES + 1]).is_err());
}

#[test]
fn antigravity_transport_records_clean_block_cap_halt_and_workspace() {
    let tmp = TempDirGuard::new("agy");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let outside = tmp.path.join("outside");
    std::fs::create_dir(&outside).unwrap();
    // Antigravity runs the hook from the directory of hooks.json: the process root is not the workspace.
    let args = StopArgs { root: outside, host: Some("antigravity".into()), deadline_ms: 5_000 };
    let rule = std::sync::Mutex::new(None::<&str>);
    let runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, *rule.lock().unwrap())));
    let repo_json = serde_json::to_string(&repo).unwrap();
    let payload = format!(r#"{{"conversationId":"agy-1","cwd":{repo_json},"terminationReason":"NO_TOOL_CALL"}}"#);
    let run = |raw: &str, explicit: bool| {
        let mut out = Vec::new();
        let rc = antigravity_transport_with_io_and_state(&args, explicit, &runner, raw.as_bytes(), Some(&state_base), &mut out);
        (rc, String::from_utf8(out).unwrap())
    };
    let reason = |(rc, out): (i32, String)| {
        let record: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(rc, 0);
        assert!(out.is_ascii() && out.ends_with("}\n") && out.matches('\n').count() == 1);
        assert_eq!(record.as_object().unwrap().len(), 2);
        assert_eq!(record["decision"], "continue");
        record["reason"].as_str().unwrap().to_owned()
    };

    assert_eq!(run(&payload, false), (0, ANTIGRAVITY_ALLOW.to_owned()));
    *rule.lock().unwrap() = Some("goodfence-clone-new");
    for n in 1..=3 {
        let text = reason(run(&payload, false));
        assert!(text.contains(&format!("(block {n}/3, total {n}/6)")) && text.contains("[goodfence-clone-new] code.py:1"));
    }
    // The 4th identical block is a terminal halt: Antigravity is allowed to stop (`{}`), never blocked again.
    let continued = payload.replace(r#""terminationReason""#, r#""continuationActive":true,"terminationReason""#);
    assert_eq!(run(&continued, false), (0, ANTIGRAVITY_ALLOW.to_owned()));
    // Turn 2 on the same conversation (`continuationActive: false`) is checked and blocked again.
    let next_turn = continued.replace("true", "false");
    assert!(reason(run(&next_turn, false)).contains("(block 1/3, total 1/6)"));
    assert!(reason(run(&continued, false)).contains("(block 2/3, total 2/6)"));
    let other = payload.replace("agy-1", "agy-2");
    assert!(reason(run(&other, false)).contains("(block 1/3, total 1/6)"), "conversations are isolated");
    // An explicit --root wins over the payload; `/` is outside any repository.
    assert_eq!(run(&other, true), (0, ANTIGRAVITY_ALLOW.to_owned()));
    // A non-NO_TOOL_CALL termination is never blocked.
    assert_eq!(run(&other.replace("NO_TOOL_CALL", "USER_CANCELED"), false), (0, ANTIGRAVITY_ALLOW.to_owned()));
    // A payload or a repository that cannot be judged tells the agent once, then the stop is allowed.
    assert!(reason(run("{", false)).contains("was NOT checked: goodfence cannot read the message of the agent app"));
    assert_eq!(run("{", false), (0, ANTIGRAVITY_ALLOW.to_owned()));
    assert_eq!(run(&other.replace(r#""conversationId""#, r#""continuationActive":1,"conversationId""#), false),
               (0, ANTIGRAVITY_ALLOW.to_owned()));
    let failing = fn_runner(|_, _, _, _| {
        Err(crate::types::FenceError::new(crate::types::ErrorKind::IoRefusal, "goodfence-infra", "synthetic infra failure"))
    });
    let fail = || {
        let mut out = Vec::new();
        let rc = antigravity_transport_with_io_and_state(&args, false, &failing, other.as_bytes(), Some(&state_base), &mut out);
        (rc, String::from_utf8(out).unwrap())
    };
    assert!(reason(fail()).contains("was NOT checked"));
    assert_eq!(fail(), (0, ANTIGRAVITY_ALLOW.to_owned()));
    // A record that cannot be delivered is a refusal; a short write continues until the record is complete.
    for mode in ["broken_pipe", "closed", "flush_err"] {
        let mut w = FailingWriter::new(mode);
        assert_eq!(antigravity_transport_with_io_and_state(&args, false, &runner, other.as_bytes(), Some(&state_base), &mut w), 2, "{mode}");
    }
    let mut w = FailingWriter::new("short");
    let fresh = other.replace("agy-2", "agy-3");
    assert_eq!(antigravity_transport_with_io_and_state(&args, false, &runner, fresh.as_bytes(), Some(&state_base), &mut w), 0);
    assert!(w.writes.len() > 1 && w.writes.iter().all(|chunk| chunk.len() <= 8));
    let whole: Value = serde_json::from_slice(&w.writes.concat()).unwrap();
    assert_eq!(whole["decision"], "continue");
}

#[test]
fn antigravity_host_api_routes_through_the_adapter() {
    let tmp = TempDirGuard::new("agy_api");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let outside = tmp.path.join("outside");
    std::fs::create_dir(&outside).unwrap();
    let runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some("goodfence-clone-new"))));
    let repo_json = serde_json::to_string(&repo).unwrap();
    let payload = format!(r#"{{"conversationId":"api","cwd":{repo_json}}}"#);
    let run = |root: PathBuf| {
        let args = StopArgs { root, host: Some("antigravity".into()), deadline_ms: 5_000 };
        let mut out = Vec::new();
        let rc = stop_transport_with_io_and_state("antigravity", &args, &runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap();
        (rc, String::from_utf8(out).unwrap())
    };
    // No root (Python's `repo=None`): the payload's cwd is the workspace and the record is Antigravity's.
    let (rc, out) = run(PathBuf::new());
    assert_eq!(rc, 0);
    assert!(out.starts_with(r#"{"decision":"continue","reason":"#), "{out}");
    // An explicit root wins: `outside` is outside any repository, so the stop is allowed.
    assert_eq!(run(outside), (0, ANTIGRAVITY_ALLOW.to_owned()));
}

#[test]
fn antigravity_stdin_and_gate_share_one_deadline() {
    let tmp = TempDirGuard::new("agy_deadline");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let args = StopArgs { root: PathBuf::new(), host: Some("antigravity".into()), deadline_ms: 1_500 };
    let seen = std::sync::Mutex::new(None::<Instant>);
    let runner = fn_runner(|_, mode, deadline, _| {
        *seen.lock().unwrap() = Some(deadline);
        Ok(verdict_raw(mode, None))
    });
    let payload = serde_json::json!({"cwd": repo}).to_string();
    let start = Instant::now();
    let stdin_deadline = std::cell::Cell::new(None);
    let wire = crate::hosts::WireProtocol::AgyContinue;
    let record = crate::stop::adapter::json_protocol_reply(wire, &args, false, Some(&state_base), |deadline| {
        stdin_deadline.set(Some(deadline));
        thread::sleep(Duration::from_millis(300)); // a slow host pipe spends the shared budget
        Ok(payload.into_bytes())
    }, |gate_args, raw: Vec<u8>, deadline| {
        assert_eq!(Some(deadline), stdin_deadline.get(), "the gate gets the very deadline the stdin read had");
        crate::stop::gate::supervise_stop_by(gate_args, &runner, Some(&raw), Some(&state_base), deadline)
    }).unwrap().record;
    assert_eq!(record, ANTIGRAVITY_ALLOW);
    let budget = start + Duration::from_millis(1_500 + 100); // 100 ms of slack, well under the 300 ms stdin wait
    assert!(stdin_deadline.get().unwrap() <= budget);
    assert!(seen.lock().unwrap().expect("checker ran") <= budget, "stdin + checker exceed one --deadline-ms budget");
}

#[test]
fn antigravity_record_is_at_most_4096_bytes_and_cut_at_a_character() {
    let summary: String = (0..40).map(|i| format!("  - [goodfence-clone-new] f{i}.py:1 {}\u{1F600}\n", "\u{e9}".repeat(40))).collect();
    let mut outcome = crate::stop::StopOutcome::new(crate::stop::Verdict::Findings);
    outcome.stderr_summary = summary.clone();
    let args = StopArgs { root: PathBuf::new(), host: Some("antigravity".into()), deadline_ms: 5_000 };
    let wire = crate::hosts::WireProtocol::AgyContinue;
    let record = crate::stop::adapter::json_protocol_reply(wire, &args, false, None, |_| Ok(b"{}".to_vec()), |_, _, _| outcome.clone()).unwrap().record;
    assert!(record.len() <= 4096 && record.len() > 4000 && record.is_ascii() && record.ends_with("}\n"), "{}", record.len());
    let parsed: Value = serde_json::from_str(&record).unwrap();
    let reason = parsed["reason"].as_str().unwrap();
    // The repository stands on a line of its own after the first one.
    let (first, rest) = reason.split_once("\n  in the repository ").unwrap();
    let shown = format!("{first}\n{}", rest.split_once('\n').unwrap().1);
    assert!(summary.starts_with(&shown) && shown.len() > 100 && shown.len() < summary.len());
}

#[test]
fn antigravity_stop_config_is_a_named_flat_stop_hook() {
    let doc: Value = serde_json::from_str(&stop_config("antigravity").unwrap()).unwrap();
    let handlers = doc["goodfence-stop"]["Stop"].as_array().unwrap();
    assert_eq!(doc.as_object().unwrap().len(), 1);
    assert_eq!(handlers.len(), 1);
    assert_eq!(handlers[0]["type"], "command");
    assert_eq!(handlers[0]["timeout"], MIN_HOST_STOP_TIMEOUT_S);
    assert!(handlers[0]["command"].as_str().unwrap().ends_with(" hook stop --host antigravity"));
}
