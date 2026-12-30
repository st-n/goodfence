#![forbid(unsafe_code)]

use super::{TempDirGuard, verdict_raw};
#[cfg(unix)]
use super::{fn_runner, init_team_repo};
#[cfg(unix)]
use crate::stop::adapter::stop_config_for_exe;
#[cfg(unix)]
use crate::stop::{StopArgs, supervise_stop_with_state_base};
use crate::supervisor::{
    ChildRawOutput, STOP_RAYON_WORKERS, parse_strict_json, verdict::{build_checker_spec, validate_checker_output},
};
#[cfg(unix)]
use crate::supervisor::{
    ChildSpec, MAX_CHILD_STDERR_BYTES, MAX_CHILD_STDOUT_BYTES, run_child_with_deadline, verify_exe_path,
};
use serde_json::json;
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[test]
fn checker_spec_caps_rayon_workers_and_verifies_current_exe() {
    let tmp = TempDirGuard::new("spec");
    let spec = build_checker_spec(&tmp.path, 16).expect("build_checker_spec");
    assert!(spec.exe.is_absolute());
    assert!(spec.exe.is_file());
    assert!(spec.args.windows(2).any(|w| w == ["--workers", &STOP_RAYON_WORKERS.to_string()]));
    assert!(
        spec.env_overrides
            .iter()
            .any(|(k, v)| k == "RAYON_NUM_THREADS" && v == &STOP_RAYON_WORKERS.to_string())
    );
    assert!(
        spec.env_overrides
            .iter()
            .any(|(k, v)| k == "GOODFENCE_NO_LOCAL_METRICS" && v == "1")
    );
}

/// Whether the work meets its limit once. A busy computer can hold a program back for seconds, so one late round says
/// nothing. Code that is slow itself is late in every round.
#[cfg(unix)]
fn is_once_on_time(mut work: impl FnMut() -> bool) -> bool {
    (0..12).any(|round| {
        std::thread::sleep(Duration::from_millis(100) * round);
        work()
    })
}

#[cfg(unix)]
#[test]
fn timeout_kills_process_tree_and_reaps_within_deadline_zero_orphan_survivors() {
    let tmp = TempDirGuard::new("killtree");
    let marker = tmp.path.join("orphan_marker");
    let grand_pid_file = tmp.path.join("grand.pid");
    let script = format!(
        "(sleep 1.2; touch '{}') &\necho $! > '{}'\nsleep 15\n",
        marker.display(),
        grand_pid_file.display()
    );
    let spec = ChildSpec {
        exe: PathBuf::from("/bin/sh"),
        args: vec!["-c".to_owned(), script],
        cwd: tmp.path.clone(),
        env_overrides: vec![],
        stdout_limit: MAX_CHILD_STDOUT_BYTES,
        stderr_limit: MAX_CHILD_STDERR_BYTES,
    };

    let deadline_dur = Duration::from_secs(1);
    let is_on_time = is_once_on_time(|| {
        let _ = std::fs::remove_file(&marker);
        let start = Instant::now();
        let raw = run_child_with_deadline(&spec, start + deadline_dur).expect("run_child_with_deadline");
        let elapsed = start.elapsed();

        assert!(raw.timed_out, "expected child to time out");
        if elapsed > deadline_dur + Duration::from_millis(150) {
            return false;
        }
        assert!(raw.child_pid > 0);
        // Validate that checker output rejects timeout with fail-closed error.
        let err = validate_checker_output(&raw, "team").unwrap_err();
        assert!(err.message.contains("timed out"), "unexpected error: {}", err.message);

        // Wait past grandchild's 1.2 s timer and verify zero orphan survivors!
        std::thread::sleep(Duration::from_millis(700));
        assert!(!marker.exists(), "orphan grandchild survived kill-tree and wrote marker!");

        if let Ok(pid_str) = std::fs::read_to_string(&grand_pid_file)
            && let Ok(gpid) = pid_str.trim().parse::<u32>()
        {
            assert!(
                !PathBuf::from(format!("/proc/{gpid}")).exists(),
                "grandchild pid {gpid} still alive in /proc"
            );
        }
        true
    });
    assert!(is_on_time, "reap exceeded 1 s deadline every time");

    // Also verify end-to-end Stop gate exits 2 on timeout. If the child ends too late, the Stop itself names the deadline.
    let repo = init_team_repo(&tmp.path);
    // A busy computer may need a second before the child has started.
    let args = StopArgs { root: repo, host: None, deadline_ms: 3_000 };
    let runner = fn_runner(|_, _, dl, _| run_child_with_deadline(&spec, dl));
    // Each round is a conversation of its own, which has heard nothing yet.
    let mut rounds = 0;
    let is_named = is_once_on_time(|| {
        rounds += 1;
        let state_dir = tmp.path.join(format!("state_timeout{rounds}"));
        let outcome = supervise_stop_with_state_base(&args, &runner, Some(b"{}"), Some(&state_dir));
        assert_eq!(outcome.exit_code(), 2);
        outcome.halt_cause().is_some_and(|s| s.contains("timed out"))
    });
    assert!(is_named, "no Stop said that the child timed out");
}

#[test]
fn strict_envelope_and_findings_validation_mc4_parity() {
    // Clean verdict with WARN passes.
    let warn_row = json!({
        "severity": "WARN",
        "rule": "goodfence-file-size-limit",
        "file": "code.py",
        "line": 1,
        "symbol": "code.py",
        "expected": "small",
        "actual": "large",
        "detail": ""
    });
    let valid_raw = ChildRawOutput {
        child_pid: 99,
        exit_code: Some(0),
        signal: None,
        stdout: serde_json::to_vec(&json!({
            "ok": true,
            "mode": "team",
            "hard_fail": 0,
            "warn": 1,
            "findings": [warn_row]
        }))
        .unwrap(),
        stderr: vec![],
        timed_out: false,
        stdout_overflow: false,
        elapsed: Duration::from_millis(2),
    };
    let verdict = validate_checker_output(&valid_raw, "team").expect("valid clean verdict with WARN");
    assert!(verdict.ok);
    assert_eq!(verdict.warn_count, 1);

    // Every single MC-4 mutation MUST fail closed.
    let bad_payloads: Vec<(&str, i32, String)> = vec![
        ("duplicate_key", 0, r#"{"ok":true,"ok":false,"mode":"team","hard_fail":0,"findings":[]}"#.into()),
        ("missing_mode", 0, r#"{"ok":true,"hard_fail":0,"findings":[]}"#.into()),
        ("missing_hard_fail", 0, r#"{"ok":true,"mode":"team","findings":[]}"#.into()),
        ("wrong_mode", 0, r#"{"ok":true,"mode":"local","hard_fail":0,"findings":[]}"#.into()),
        ("lease_mode", 0, r#"{"ok":true,"mode":"lease","hard_fail":0,"findings":[]}"#.into()),
        ("bool_hard_fail", 0, r#"{"ok":true,"mode":"team","hard_fail":false,"findings":[]}"#.into()),
        ("float_hard_fail", 0, r#"{"ok":true,"mode":"team","hard_fail":0.0,"findings":[]}"#.into()),
        ("error_key_present", 0, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[],"error":"boom"}"#.into()),
        ("short_finding", 0, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[{"severity":"WARN","rule":"r"}]}"#.into()),
        ("line_zero", 0, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[{"severity":"WARN","rule":"r","file":"a.py","line":0,"symbol":"s","expected":"e","actual":"a","detail":""}]}"#.into()),
        ("line_bool", 0, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[{"severity":"WARN","rule":"r","file":"a.py","line":true,"symbol":"s","expected":"e","actual":"a","detail":""}]}"#.into()),
        ("empty_file", 0, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[{"severity":"WARN","rule":"r","file":" ","line":1,"symbol":"s","expected":"e","actual":"a","detail":""}]}"#.into()),
        ("bad_severity", 0, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[{"severity":"INFO","rule":"r","file":"a.py","line":1,"symbol":"s","expected":"e","actual":"a","detail":""}]}"#.into()),
        ("non_waivable_as_warn", 0, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[{"severity":"WARN","rule":"goodfence-policy-mixed","file":"a.py","line":1,"symbol":"s","expected":"e","actual":"a","detail":""}]}"#.into()),
        ("exit0_ok_false", 0, r#"{"ok":false,"mode":"team","hard_fail":0,"findings":[]}"#.into()),
        ("exit1_ok_true", 1, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[]}"#.into()),
        ("exit2_error", 2, r#"{"ok":true,"mode":"team","hard_fail":0,"findings":[]}"#.into()),
        ("malformed_json", 0, "{not json".into()),
    ];

    for (name, rc, body) in bad_payloads {
        let raw = ChildRawOutput {
            child_pid: 100,
            exit_code: Some(rc),
            signal: None,
            stdout: body.into_bytes(),
            stderr: vec![],
            timed_out: false,
            stdout_overflow: false,
            elapsed: Duration::from_millis(1),
        };
        assert!(
            validate_checker_output(&raw, "team").is_err(),
            "expected MC-4 rejection for case `{name}`"
        );
    }

    // Signal / OOM / crash (exit_code = None, signal = Some(9)) MUST fail closed.
    let oom = ChildRawOutput {
        child_pid: 101,
        exit_code: None,
        signal: Some(9),
        stdout: vec![],
        stderr: vec![],
        timed_out: false,
        stdout_overflow: false,
        elapsed: Duration::from_millis(1),
    };
    assert!(validate_checker_output(&oom, "team").is_err());

    // Strict JSON rejects nested duplicate keys.
    assert!(parse_strict_json(br#"{"a":{"k":1,"k":2}}"#).is_err());

    // Valid HARD FAIL verdict produces stable 16-char findings digest & 64-char SHA-256 report digest.
    let hard = validate_checker_output(&verdict_raw("team", Some("goodfence-clone-new")), "team").unwrap();
    assert!(!hard.ok);
    assert_eq!(hard.hard_fails.len(), 1);
    assert_eq!(hard.findings_digest.as_deref().map(str::len), Some(16));
    assert_eq!(hard.report_digest.len(), 64);
}

#[cfg(unix)]
#[test]
fn t2_setsid_descendant_holding_stdout_open_times_out_within_deadline() {
    let tmp = TempDirGuard::new("t2_setsid");
    // The supervisor kills the parent's group on exit. Wait for the child to leave
    // that group before replying, so it keeps stdout open (with stderr redirected
    // into stdout, so the stderr check cannot mask a broken stdout timeout).
    let script = r#"
        pipe(my $r, my $w) or die $!;
        defined(my $pid = fork) or die $!;
        if (!$pid) {
            close $r;
            my $sid = setsid();
            defined($sid) && $sid >= 0 or die $!;
            syswrite($w, "1") == 1 or die $!;
            close $w;
            open(STDERR, ">&", \*STDOUT) or die $!;
            exec "sleep", "1.6" or die $!;
        }
        close $w;
        sysread($r, my $ready, 1) == 1 or die "child did not detach";
        print '{"ok":true}';
    "#;
    let spec = ChildSpec {
        exe: PathBuf::from("perl"),
        args: vec!["-MPOSIX=setsid".to_owned(), "-e".to_owned(), script.to_owned()],
        cwd: tmp.path.clone(),
        env_overrides: vec![],
        stdout_limit: MAX_CHILD_STDOUT_BYTES,
        stderr_limit: MAX_CHILD_STDERR_BYTES,
    };

    let is_on_time = is_once_on_time(|| {
        let start = Instant::now();
        let raw = run_child_with_deadline(&spec, start + Duration::from_millis(300)).expect("run_child_with_deadline");
        let elapsed = start.elapsed();
        assert!(raw.timed_out, "setsid descendant holding stdout open MUST mark timed_out = true");
        assert!(validate_checker_output(&raw, "team").is_err(), "timed_out child must fail closed");
        elapsed < Duration::from_millis(700)
    });
    assert!(is_on_time, "setsid descendant hung past 300 ms deadline every time");

    // End-to-end Stop gate with 300 ms deadline MUST complete < 700 ms and exit 2.
    let repo = init_team_repo(&tmp.path);
    // Each round is a conversation of its own, which has heard nothing yet.
    let mut rounds = 0;
    let args = StopArgs { root: repo, host: None, deadline_ms: 300 };
    let runner = fn_runner(|_, _, dl, _| run_child_with_deadline(&spec, dl));
    let is_on_time = is_once_on_time(|| {
        rounds += 1;
        let state_base = tmp.path.join(format!("state{rounds}"));
        let gate_start = Instant::now();
        let outcome = supervise_stop_with_state_base(&args, &runner, Some(b"{}"), Some(&state_base));
        let gate_elapsed = gate_start.elapsed();
        assert_eq!(outcome.exit_code(), 2, "Stop gate MUST exit 2 on setsid timeout");
        gate_elapsed < Duration::from_millis(700)
    });
    assert!(is_on_time, "Stop gate hung past 300 ms deadline every time");
}

#[cfg(unix)]
#[test]
fn t5_p6_exe_inside_non_sticky_world_writable_dir_rejected_by_verify_and_stop_config() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("t5_p6");

    // Control twin: 0755 dir + 0755 exe succeeds.
    let safe_dir = tmp.path.join("safe_dir");
    std::fs::create_dir(&safe_dir).unwrap();
    std::fs::set_permissions(&safe_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let safe_exe = safe_dir.join("goodfence");
    std::fs::write(&safe_exe, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&safe_exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(verify_exe_path(&safe_exe, false).is_ok());
    assert!(stop_config_for_exe("codex", &safe_exe).is_ok());

    // Strict group-write rejects 0775 exe even inside safe 0755 dir.
    let grp_exe = safe_dir.join("goodfence_grp");
    std::fs::write(&grp_exe, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&grp_exe, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(verify_exe_path(&grp_exe, true).is_err(), "strict_group_write must reject 0775 exe");

    // World-writable 0777 exe inside safe 0755 dir is always rejected.
    let world_exe = safe_dir.join("goodfence_world");
    std::fs::write(&world_exe, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&world_exe, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(verify_exe_path(&world_exe, false).is_err());
    assert!(stop_config_for_exe("codex", &world_exe).is_err());

    // P6: 0775 exe inside non-sticky 0777 dir MUST be rejected by BOTH verify_exe_path AND stop_config_for_exe!
    let world_dir = tmp.path.join("world_dir");
    std::fs::create_dir(&world_dir).unwrap();
    std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let p6_exe = world_dir.join("goodfence");
    std::fs::write(&p6_exe, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&p6_exe, std::fs::Permissions::from_mode(0o775)).unwrap();

    assert!(verify_exe_path(&p6_exe, false).is_err(), "P6: verify_exe_path MUST reject exe in 0777 dir");
    assert!(stop_config_for_exe("codex", &p6_exe).is_err(), "P6: stop_config_for_exe(codex) MUST reject");
    assert!(stop_config_for_exe("claude-code", &p6_exe).is_err(), "P6: stop_config_for_exe(claude-code) MUST reject");

    std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(unix)]
#[test]
fn sticky_ceiling_ignores_its_marker_but_blocks_enclosing_repo() {
    use crate::stop::authority::discover_git_toplevel;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("sticky");
    let ceiling = tmp.path.join("shared");
    let probe = ceiling.join("subdir");
    fs::create_dir_all(&probe).unwrap();
    fs::write(ceiling.join(".git"), "planted").unwrap();
    fs::set_permissions(&ceiling, fs::Permissions::from_mode(0o1777)).unwrap();
    assert_eq!(discover_git_toplevel(&probe).unwrap(), None);

    let repo = init_team_repo(&tmp.path);
    fs::rename(&ceiling, repo.join("shared")).unwrap();
    let runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some("goodfence-clone-new"))));
    let stop = |root| {
        let args = StopArgs { root, host: None, deadline_ms: 5000 };
        supervise_stop_with_state_base(&args, &runner, Some(b"{}"), Some(&tmp.path.join("state")))
    };
    assert_eq!(stop(repo.clone()).exit_code(), 2);
    let inner = repo.join("shared/subdir");
    let result = stop(inner.clone());
    assert_eq!(result.exit_code(), 2);
    assert!(result.child_pid.is_none());
    assert!(discover_git_toplevel(&inner).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn drop_guard_reaps_leader_and_kills_grandchild() {
    use std::process::Stdio;

    let mut guard = crate::supervisor::spawn_isolated_exec(
        "/bin/sh".as_ref(), &["-c".into(), "sleep 3 & echo $!; wait".into()],
        &std::env::temp_dir(), &[], Stdio::null(), Stdio::piped(), Stdio::null(),
    ).unwrap();
    let grandchild = read_grandchild(&mut guard);
    let child = guard.pid();
    drop(guard);
    assert_gone(grandchild);
    assert_gone(child);
}

#[cfg(target_os = "linux")]
fn read_grandchild(guard: &mut crate::sys::proc::ChildGuard) -> u32 {
    use std::io::{BufRead, BufReader};
    let mut line = String::new();
    BufReader::new(guard.child_mut().stdout.take().unwrap()).read_line(&mut line).unwrap();
    let pid = line.trim().parse().unwrap();
    assert!(PathBuf::from(format!("/proc/{pid}")).exists());
    pid
}

#[cfg(target_os = "linux")]
fn assert_gone(pid: u32) {
    let path = PathBuf::from(format!("/proc/{pid}"));
    let until = Instant::now() + Duration::from_secs(1);
    while path.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!path.exists(), "pid {pid} survived");
}

#[cfg(target_os = "linux")]
#[test]
fn deadline_latch_blocks_spawns_and_kills_registered_groups() {
    use crate::supervisor::{block_new_spawns, kill_registered_trees, spawn_isolated_exec};
    use std::process::Stdio;

    // The latch is deliberately irreversible. Exercise it in its own process.
    let tmp = TempDirGuard::new("registry");
    if std::env::var_os("GF_TEST_DEADLINE_PROCESS").is_none() {
        let spec = ChildSpec {
            exe: std::env::current_exe().unwrap(),
            args: vec!["--exact".into(), std::thread::current().name().unwrap().into(), "--nocapture".into()],
            cwd: tmp.path.clone(),
            env_overrides: vec![("GF_TEST_DEADLINE_PROCESS".into(), "1".into())],
            stdout_limit: MAX_CHILD_STDOUT_BYTES,
            stderr_limit: MAX_CHILD_STDERR_BYTES,
        };
        let result = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!(result.exit_code, Some(0), "{}", String::from_utf8_lossy(&result.stderr));
        assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
        return;
    }
    let spawn = || spawn_isolated_exec(
        "/bin/sh".as_ref(), &["-c".into(), "sleep 3 & echo $!; wait".into()],
        &tmp.path, &[], Stdio::null(), Stdio::piped(), Stdio::null(),
    );
    let mut groups = [spawn().unwrap(), spawn().unwrap()];
    let grandchildren = groups.each_mut().map(read_grandchild);
    block_new_spawns();
    assert_eq!(spawn().err().unwrap().code, "goodfence-spawn-blocked");
    kill_registered_trees();
    for pid in grandchildren { assert_gone(pid); }
    for group in &mut groups {
        assert!(group.has_exited().unwrap());
        assert!(!group.finish().unwrap().success());
    }
    assert!(spawn().is_err());
}
