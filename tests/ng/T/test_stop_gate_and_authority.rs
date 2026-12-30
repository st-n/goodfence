#![forbid(unsafe_code)]

use super::{TempDirGuard, fn_runner, git_ok, init_team_repo, verdict_raw};
use crate::stop::adapter::stop_transport_with_io_and_state;
use crate::stop::{
    POLICY_FILES, SessionStore, StopArgs, is_non_waivable_rule, parse_hook_payload, supervise_stop_with_state_base,
};
use crate::types::{ErrorKind, FenceError};
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};

const ALL_NON_WAIVABLE_RULES: &[&str] = &[
    "goodfence-policy-mixed",
    "goodfence-policy-alias",
    "goodfence-policy-drift",
    "goodfence-lease-invalid",
    "goodfence-lease-out-of-scope",
    "goodfence-lease-new-file-forbidden",
    "goodfence-lease-max-files-exceeded",
    "goodfence-lockfile-missing",
    "goodfence-lockfile-package-added",
    "goodfence-lockfile-checksum-changed",
    "goodfence-test-skip-added",
    "goodfence-bare-cr",
    "goodfence-variant-unsigned-new",
    "goodfence-layer-integrity",
    "goodfence-layer-input-integrity",
    "goodfence-layer-debt-stale",
    "goodfence-waiver-expired",
    "goodfence-baseline-invalid",
    "goodfence-bootstrap-inconsistent",
    "goodfence-detector-migration",
    "goodfence-clone-new",
];

fn assert_halt_json(buf: &[u8], expected_substr: Option<&str>) {
    assert!(buf.is_ascii(), "halt output must be strictly ASCII");
    assert!(buf.ends_with(b"\n"), "halt output must end with newline");
    let v: Value = serde_json::from_slice(buf).expect("valid halt JSON");
    let obj = v.as_object().expect("JSON object");
    assert_eq!(obj.len(), 2, "exact 2 keys continue + stopReason");
    assert_eq!(obj.get("continue"), Some(&Value::Bool(false)));
    let reason = obj.get("stopReason").and_then(Value::as_str).expect("stopReason string");
    assert!(reason.starts_with("Owner required: "), "bad stopReason: {reason}");
    if let Some(sub) = expected_substr {
        assert!(reason.contains(sub), "expected `{sub}` in `{reason}`");
    }
}

fn assert_block_json(buf: &[u8], expected_substr: &str) {
    assert!(buf.is_ascii() && buf.len() <= 4096 && buf.ends_with(b"\n"), "one bounded ASCII line");
    let v: Value = serde_json::from_slice(buf).expect("valid block JSON");
    assert_eq!(v.as_object().expect("JSON object").len(), 2, "exact 2 keys decision + reason");
    assert_eq!(v["decision"], "block");
    let reason = v["reason"].as_str().expect("reason string");
    assert!(reason.contains(expected_substr), "expected `{expected_substr}` in `{reason}`");
}

#[test]
fn non_waivable_registry_covers_all_required_families() {
    for &rule in &ALL_NON_WAIVABLE_RULES[..ALL_NON_WAIVABLE_RULES.len() - 1] {
        assert!(is_non_waivable_rule(rule), "missing non-waivable rule: {rule}");
    }
    assert!(!is_non_waivable_rule("goodfence-clone-new"));
    assert!(!is_non_waivable_rule("goodfence-file-size-limit"));
}

/// The record holds 4096 bytes. A long list ends between two findings, and the last line counts the rest.
#[test]
fn a_long_block_shows_whole_findings_and_counts_the_rest() {
    let tmp = TempDirGuard::new("long_block");
    let repo = init_team_repo(&tmp.path);
    let name = |case: usize, i: usize| match case {
        0 => "short".to_owned(),
        1 => "long/".repeat(40) + "t.py",
        2 => "\u{442}\u{435}\u{441}\u{442} \u{1f600}".repeat(12),
        3 => "\u{540d}".repeat(if i % 2 == 1 { 1000 } else { 9 }),
        _ => "x".repeat(5000),
    };
    for (case, total, at_least) in [(0, 2, 2), (0, 17, 17), (0, 25, 17), (1, 25, 5), (2, 25, 5), (3, 25, 5), (4, 3, 0)] {
        let rows: Vec<Value> = (1..=total).map(|i| serde_json::json!({
            "severity": "HARD FAIL", "rule": "goodfence-test-skip-added", "line": i, "file": name(case, i), "symbol": "x",
            "expected": "clean", "actual": "violation", "detail": "",
        })).collect();
        let body = serde_json::json!({"ok": false, "mode": "team", "hard_fail": total, "findings": rows});
        let runner = fn_runner(move |_, _, _, _| {
            let mut out = verdict_raw("team", Some("goodfence-test-skip-added"));
            out.stdout = serde_json::to_vec(&body).unwrap();
            Ok(out)
        });
        let args = StopArgs { root: repo.clone(), host: Some("claude-code".into()), deadline_ms: 5_000 };
        let mut out = Vec::new();
        let state = tmp.path.join(format!("state-{case}-{total}"));
        assert_eq!(stop_transport_with_io_and_state("claude-code", &args, &runner, Some(b"{}"), Some(&state), &mut out).unwrap(), 0);
        assert_block_json(&out, &format!(": {total} HARD FAIL(s) detected"));
        let record: Value = serde_json::from_slice(&out).unwrap();
        let mut shown: Vec<&str> = record["reason"].as_str().unwrap().split('\n').skip(1).collect();
        let way_on = shown.pop().unwrap();
        assert!(way_on.starts_with("  No good repair in this task?"), "{way_on}");
        // The command names the commit that this check used, so that it shows the same list.
        let rest = shown.last().and_then(|l| l.strip_prefix("  ... (")?.split_once(" more; run `goodfence check --target "));
        let rest: usize = rest.map_or(0, |(n, _)| n.parse().unwrap());
        if rest > 0 {
            shown.pop();
        }
        assert_eq!(shown.len() + rest, total, "case {case}: {shown:?}");
        assert!(shown.len() >= at_least && shown.len() <= 17, "case {case}: {} shown", shown.len());
        let whole: Vec<String> = (1..=total)
            .map(|i| format!("  - [goodfence-test-skip-added] {}:{i} x: clean -> violation", name(case, i))).collect();
        assert!(shown.iter().all(|line| whole.iter().any(|w| w == line)), "case {case}: {shown:?}");
    }
}

#[test]
fn all_non_waivable_families_cap_at_three_identical_gate_always_exits_two() {
    let tmp = TempDirGuard::new("nonwaivable");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");

    // Seed legacy .git/goodfence-hook-state.json and prove native Stop NEVER reads or modifies it.
    let legacy_seed = repo.join(".git/goodfence-hook-state.json");
    let legacy_body = r#"{"sessions":{"default":{"total_blocks":10}}}"#;
    std::fs::write(&legacy_seed, legacy_body).unwrap();

    let args = StopArgs { root: repo.clone(), host: None, deadline_ms: 5_000 };

    for (idx, &rule) in ALL_NON_WAIVABLE_RULES.iter().enumerate() {
        let sess = format!("nw-session-{idx}-{rule}");
        let payload = format!(r#"{{"session_id":"{sess}"}}"#);
        let runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some(rule))));

        // Attempts 1..=3: transport requests correction (decision:block JSON, exit 0).
        for _ in 0..3 {
            let mut out = Vec::new();
            let rc = stop_transport_with_io_and_state(
                "codex",
                &args,
                &runner,
                Some(payload.as_bytes()),
                Some(&state_base),
                &mut out,
            )
            .unwrap();
            assert_eq!(rc, 0, "rule {rule} within 3-block budget must deliver its block");
            assert_block_json(&out, rule);
        }

        // Attempt 4 on Gate: ALWAYS exits 2, NEVER passes at cap!
        let gate_out = supervise_stop_with_state_base(&args, &runner, Some(payload.as_bytes()), Some(&state_base));
        assert_eq!(gate_out.exit_code(), 2, "gate MUST exit 2 at cap for {rule}");
        assert!(gate_out.halt_cause().is_some_and(|c| c.contains(rule)));

        // Attempt 5 & 6 on Transport (claude-code & codex): emit complete ASCII continue:false JSON and exit 0.
        for host in ["claude-code", "codex"] {
            let mut out = Vec::new();
            let rc = stop_transport_with_io_and_state(
                host,
                &args,
                &runner,
                Some(payload.as_bytes()),
                Some(&state_base),
                &mut out,
            )
            .unwrap();
            assert_eq!(rc, 0, "transport {host} at cap for {rule} must emit halt and exit 0");
            assert_halt_json(&out, Some(rule));
        }
    }

    assert_eq!(
        std::fs::read_to_string(&legacy_seed).unwrap(),
        legacy_body,
        "legacy .git/goodfence-hook-state.json must never be modified"
    );
}

#[test]
fn six_total_distinct_blocks_cap_session_isolation_and_new_turn_reset() {
    let tmp = TempDirGuard::new("cap6");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };

    let counter = AtomicUsize::new(0);
    let runner = fn_runner(|_, mode, _, _| {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        let rule = format!("goodfence-clone-{n}");
        Ok(verdict_raw(mode, Some(&rule)))
    });

    let sess1 = br#"{"session_id":"cap6-primary"}"#;
    for i in 0..6 {
        let mut out = Vec::new();
        let rc = stop_transport_with_io_and_state("codex", &args, &runner, Some(sess1), Some(&state_base), &mut out)
            .unwrap();
        assert_eq!(rc, 0, "distinct block #{i} must be delivered");
        assert_block_json(&out, &format!("goodfence-clone-{i}"));
    }

    let first = supervise_stop_with_state_base(&args, &runner, Some(br#"{"session_id":"counts"}"#), Some(&state_base));
    assert!(first.stderr_summary.contains("block 1/3, total 1/6"));

    // 7th distinct block hits total cap -> transport halts, gate still exits 2!
    let mut out = Vec::new();
    assert_eq!(
        stop_transport_with_io_and_state("codex", &args, &runner, Some(sess1), Some(&state_base), &mut out).unwrap(),
        0
    );
    assert_halt_json(&out, Some("Stop correction limit reached"));

    let gate = supervise_stop_with_state_base(&args, &runner, Some(sess1), Some(&state_base));
    assert_eq!(gate.exit_code(), 2);

    // Disjoint session is isolated -> still a block, not a halt.
    let mut out2 = Vec::new();
    let sess2 = br#"{"session_id":"cap6-second"}"#;
    assert_eq!(
        stop_transport_with_io_and_state("claude-code", &args, &runner, Some(sess2), Some(&state_base), &mut out2)
            .unwrap(),
        0
    );
    assert_block_json(&out2, "block 1/3, total 1/6");

    // Explicit new turn (`stop_hook_active: false`) resets cycle for sess1 -> back to a block!
    let mut out3 = Vec::new();
    let reset_payload = br#"{"session_id":"cap6-primary","stop_hook_active":false}"#;
    assert_eq!(
        stop_transport_with_io_and_state("codex", &args, &runner, Some(reset_payload), Some(&state_base), &mut out3)
            .unwrap(),
        0
    );
    assert_block_json(&out3, "block 1/3, total 1/6");
}

#[test]
fn permanent_infra_and_state_errors_halt_immediately_and_gate_exits_two() {
    let tmp = TempDirGuard::new("infra");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let args = StopArgs { root: repo.clone(), host: None, deadline_ms: 5_000 };

    // 1. err-32, err-183, crash (-9), timeout -> immediate halt on attempt 1.
    let err_cases: Vec<(&str, FenceError)> = vec![
        ("err-32", FenceError::new(ErrorKind::IoRefusal, "goodfence-err-32", "sharing violation err-32")),
        ("err-183", FenceError::new(ErrorKind::IoRefusal, "goodfence-err-183", "already exists err-183")),
        ("oom-kill", FenceError::new(ErrorKind::IoRefusal, "goodfence-checker-crash", "checker terminated by signal -9")),
        ("timeout", FenceError::new(ErrorKind::IoRefusal, "goodfence-stop-timeout", "`goodfence check` timed out")),
    ];

    for (tag, fe) in err_cases {
        let runner = fn_runner(|_, _, _, _| Err(fe.clone()));
        let payload = format!(r#"{{"session_id":"infra-{tag}"}}"#);
        let gate = supervise_stop_with_state_base(&args, &runner, Some(payload.as_bytes()), Some(&state_base));
        assert_eq!(gate.exit_code(), 2, "gate must exit 2 for {tag}");
        for host in ["claude-code", "codex"] {
            let mut out = Vec::new();
            let rc = stop_transport_with_io_and_state(
                host,
                &args,
                &runner,
                Some(payload.as_bytes()),
                Some(&state_base),
                &mut out,
            )
            .unwrap();
            assert_eq!(rc, 0, "transport {host} must immediately halt on {tag}");
            assert_halt_json(&out, Some(&fe.message));
        }
    }

    // 2. Malformed stdin payload -> immediate halt & gate exit 2.
    let clean_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, None)));
    for bad_in in [
        &b"{"[..],
        &br#"{"a":1,"a":2}"#[..],
        &br#"{"stop_hook_active":1}"#[..],
        &b"[]"[..],
    ] {
        assert!(parse_hook_payload(bad_in).is_err());
        assert_eq!(supervise_stop_with_state_base(&args, &clean_runner, Some(bad_in), Some(&state_base)).exit_code(), 2);
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("codex", &args, &clean_runner, Some(bad_in), Some(&state_base), &mut out)
                .unwrap(),
            0
        );
        assert_halt_json(&out, Some("malformed hook JSON"));
    }

    // 3. State dir inside repo or inside .git -> immediate refusal (NEVER write to .git/ or worktree!).
    for forbidden_state in [repo.join("state"), repo.join(".git/state")] {
        assert_eq!(
            supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&forbidden_state)).exit_code(),
            2
        );
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("codex", &args, &clean_runner, Some(b"{}"), Some(&forbidden_state), &mut out)
                .unwrap(),
            0
        );
        assert_halt_json(&out, None);
    }

    // 4. Broken .git below a policy -> immediate halt & gate exit 2.
    let broken_repo = tmp.path.join("broken_repo");
    std::fs::create_dir_all(&broken_repo).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&broken_repo, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(broken_repo.join(".git"), "not a valid gitdir pointer\n").unwrap();
    let broken_args = StopArgs { root: broken_repo.clone(), host: None, deadline_ms: 5_000 };
    // It stops nobody where nothing says that goodfence is in use.
    assert_eq!(supervise_stop_with_state_base(&broken_args, &clean_runner, Some(b"{}"), Some(&state_base)).exit_code(), 0);
    std::fs::create_dir(broken_repo.join(".goodfence")).unwrap();
    assert_eq!(
        supervise_stop_with_state_base(&broken_args, &clean_runner, Some(b"{}"), Some(&state_base)).exit_code(),
        2
    );
    let mut out = Vec::new();
    assert_eq!(
        stop_transport_with_io_and_state("claude-code", &broken_args, &clean_runner, Some(b"{}"), Some(&state_base), &mut out)
            .unwrap(),
        0
    );
    assert_halt_json(&out, None);

    // 5. Corrupt session file & unwritable state dir NEVER allow clean pass, and never hide a finding.
    let sess_payload = br#"{"session_id":"unwritable-test"}"#;
    let state_clean = supervise_stop_with_state_base(&args, &clean_runner, Some(sess_payload), Some(&state_base));
    assert_eq!(state_clean.exit_code(), 0);

    let admin = crate::git::admin::Admin::open(&repo).unwrap();
    let store = SessionStore::open_with_base(&admin, Some(&state_base)).unwrap();
    let sfile = store.dir_path().join(SessionStore::session_file_name("unwritable-test"));
    std::fs::write(&sfile, "{").unwrap();
    assert_eq!(supervise_stop_with_state_base(&args, &clean_runner, Some(sess_payload), Some(&state_base)).exit_code(), 2);
    let mut out = Vec::new();
    assert_eq!(
        stop_transport_with_io_and_state("codex", &args, &clean_runner, Some(sess_payload), Some(&state_base), &mut out)
            .unwrap(),
        0
    );
    assert_halt_json(&out, None);

    // Restore valid JSON, then chmod 0o500 on private state dir -> a HARD FAIL still reaches the agent,
    // once in each conversation, because nothing here can end a longer round.
    std::fs::write(&sfile, "{}\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(store.dir_path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let fail_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some("goodfence-clone-new"))));
        let gate = [(); 2].map(|()| supervise_stop_with_state_base(&args, &fail_runner, Some(sess_payload), Some(&state_base)));
        let mut halt_buf = Vec::new();
        let trans_rc = stop_transport_with_io_and_state(
            "claude-code",
            &args,
            &fail_runner,
            Some(br#"{"session_id":"unwritable-too"}"#),
            Some(&state_base),
            &mut halt_buf,
        )
        .unwrap();
        std::fs::set_permissions(store.dir_path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(gate[0].exit_code(), 2);
        assert_eq!(gate[0].verdict, crate::stop::Verdict::Findings);
        assert!(matches!(gate[1].verdict, crate::stop::Verdict::GivenUp(_)), "{:?}", gate[1]);
        assert_eq!(trans_rc, 0);
        let record: Value = serde_json::from_slice(&halt_buf).unwrap();
        let reason = record["reason"].as_str().unwrap();
        assert_eq!(record["decision"], "block");
        assert!(reason.contains("goodfence-clone-new") && reason.contains("cannot use its private state folder"), "{reason}");
    }
}

/// The checker found nothing, so this finding is what holds the agent.
fn assert_policy_finding(out: &crate::stop::StopOutcome, path: &str) {
    assert_eq!(out.verdict, crate::stop::Verdict::Findings, "{out:?}");
    assert!(out.stderr_summary.contains(&format!("[goodfence-policy-drift] {path}:1")), "{out:?}");
}

#[test]
fn team_four_file_policy_authority_verifies_content_mode_presence_index_target_packs_and_mid_check_churn() {
    let clean_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, None)));

    // 1. Every one of the 4 policy files: content drift, mode drift, delete, index drift, target divergence.
    for policy_rel in POLICY_FILES {
        for mutation in ["content", "mode", "delete", "index", "target"] {
            let tmp = TempDirGuard::new("auth4");
            let repo = init_team_repo(&tmp.path);
            let state_base = tmp.path.join("state");
            let args = StopArgs { root: repo.clone(), host: None, deadline_ms: 5_000 };

            // Clean twin passes first (also test after `git gc` packed objects on config.toml).
            if policy_rel == POLICY_FILES[0] && mutation == "content" {
                git_ok(&repo, &["gc", "--quiet"]);
            }
            assert_eq!(
                supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&state_base)).exit_code(),
                0,
                "clean twin failed for {policy_rel}/{mutation}"
            );

            let path = repo.join(policy_rel);
            let original = std::fs::read(&path).unwrap();
            match mutation {
                "content" => std::fs::write(&path, [original.as_slice(), b"\n# drift\n"].concat()).unwrap(),
                "mode" => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                    }
                    #[cfg(not(unix))]
                    continue;
                }
                "delete" => std::fs::remove_file(&path).unwrap(),
                "index" => {
                    std::fs::write(&path, [original.as_slice(), b"\n# staged\n"].concat()).unwrap();
                    git_ok(&repo, &["add", policy_rel]);
                    std::fs::write(&path, &original).unwrap();
                }
                "target" => {
                    git_ok(&repo, &["checkout", "-b", "proposal"]);
                    std::fs::write(&path, [original.as_slice(), b"\n# unapproved\n"].concat()).unwrap();
                    git_ok(&repo, &["add", policy_rel]);
                    git_ok(&repo, &["commit", "-m", "unapproved policy edit"]);
                }
                _ => unreachable!(),
            }

            let out = supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&state_base));
            assert_eq!(out.exit_code(), 2, "expected denial for {policy_rel} mutation `{mutation}`");
            assert_policy_finding(&out, policy_rel);
        }
    }

    // 2. Mid-check marker removal detected by post-check authority re-verification!
    {
        let tmp = TempDirGuard::new("churn");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        let marker = repo.join(".git/goodfence-attached.json");
        std::fs::write(&marker, r#"{"schema":1,"mode":"team","target":"main"}"#).unwrap();
        let args = StopArgs { root: repo.clone(), host: None, deadline_ms: 5_000 };

        let runner = fn_runner(|_, mode, _, _| {
            std::fs::remove_file(&marker).unwrap();
            Ok(verdict_raw(mode, None))
        });
        let out = supervise_stop_with_state_base(&args, &runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out.exit_code(), 2);
        assert!(
            out.halt_cause().is_some_and(|s| s.contains("changed during check")),
            "unexpected cause: {:?}",
            out.halt_cause()
        );
    }

    // 3. Team marker bound to downgraded local policy refuses BEFORE running checker!
    {
        let tmp = TempDirGuard::new("downgrade");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        std::fs::write(repo.join(".goodfence/config.toml"), "schema = 1\nmode = \"local\"\ntarget = \"main\"\n")
            .unwrap();
        git_ok(&repo, &["add", ".goodfence/config.toml"]);
        git_ok(&repo, &["commit", "-m", "downgrade to local"]);
        std::fs::write(repo.join(".git/goodfence-attached.json"), r#"{"schema":1,"mode":"team","target":"main"}"#)
            .unwrap();
        let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
        let panic_runner = fn_runner(|_, _, _, _| panic!("checker must not run on unbound team marker"));
        let out = supervise_stop_with_state_base(&args, &panic_runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out.exit_code(), 2);
    }

    // 4. Case-folding policy alias in worktree refuses!
    #[cfg(unix)]
    {
        let tmp = TempDirGuard::new("alias");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        std::fs::write(repo.join(".goodfence/Config.toml"), "schema = 1\n").unwrap();
        let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
        assert_eq!(supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&state_base)).exit_code(), 2);
    }
}

#[test]
fn t1_team_authority_blocks_ref_shadowing_origin_head_downgrade_and_head_marker_bypass() {
    let clean_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, None)));
    let panic_runner = fn_runner(|_, _, _, _| panic!("checker must not run on authority bypass"));

    // P3: `git branch origin/main HEAD` MUST NOT shadow `refs/remotes/origin/main`!
    {
        let tmp = TempDirGuard::new("t1_p3");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        std::fs::write(
            repo.join(".goodfence/config.toml"),
            "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\n",
        )
        .unwrap();
        git_ok(&repo, &["add", ".goodfence/config.toml"]);
        git_ok(&repo, &["commit", "-m", "target origin/main"]);
        git_ok(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        git_ok(&repo, &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);

        // Clean twin on remote-tracked commit passes.
        let args = StopArgs { root: repo.clone(), host: None, deadline_ms: 5_000 };
        assert_eq!(
            supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&state_base)).exit_code(),
            0
        );

        // Attack P3: checkout feature branch, tamper policy, and forge local branch `origin/main` at HEAD.
        git_ok(&repo, &["checkout", "-b", "attacker"]);
        std::fs::write(repo.join(".goodfence/baseline.toml"), "schema = 2\n# tampered\n").unwrap();
        git_ok(&repo, &["add", ".goodfence/baseline.toml"]);
        git_ok(&repo, &["commit", "-m", "tamper policy"]);
        git_ok(&repo, &["branch", "origin/main", "HEAD"]);

        let out = supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out.exit_code(), 2, "P3 ref-shadowing attack MUST exit 2");
        assert_policy_finding(&out, ".goodfence/baseline.toml");
    }

    // P4a: Committing `mode = "local"` on a feature branch without a marker MUST fail when `origin/HEAD` is team!
    {
        let tmp = TempDirGuard::new("t1_p4a");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        std::fs::write(repo.join(".goodfence/config.toml"), "schema = 1\nmode = \"team\"\n").unwrap();
        git_ok(&repo, &["add", ".goodfence/config.toml"]);
        git_ok(&repo, &["commit", "-m", "team via origin/HEAD"]);
        git_ok(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        git_ok(&repo, &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);

        git_ok(&repo, &["checkout", "-b", "downgrade-branch"]);
        std::fs::write(repo.join(".goodfence/config.toml"), "schema = 1\nmode = \"local\"\n").unwrap();
        git_ok(&repo, &["add", ".goodfence/config.toml"]);
        git_ok(&repo, &["commit", "-m", "attempt local downgrade without marker"]);

        let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
        let out = supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out.exit_code(), 2, "P4a origin/HEAD team downgrade MUST exit 2");
        assert_policy_finding(&out, ".goodfence/config.toml");
    }

    // P4b: Marker `{"mode":"team","target":"HEAD"}` (or mismatched branch) with omitted config target MUST exit 2!
    {
        let tmp = TempDirGuard::new("t1_p4b");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        std::fs::write(repo.join(".goodfence/config.toml"), "schema = 1\nmode = \"team\"\n").unwrap();
        git_ok(&repo, &["add", ".goodfence/config.toml"]);
        git_ok(&repo, &["commit", "-m", "team without explicit target"]);
        git_ok(&repo, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
        git_ok(&repo, &["symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main"]);

        let args = StopArgs { root: repo.clone(), host: None, deadline_ms: 5_000 };
        let marker = repo.join(".git/goodfence-attached.json");

        // Control twin: matching remote target `origin/main` passes.
        std::fs::write(&marker, r#"{"schema":1,"mode":"team","target":"origin/main"}"#).unwrap();
        assert_eq!(
            supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&state_base)).exit_code(),
            0
        );

        // Attack P4b-1: tamper policy on feature branch and set marker target = "HEAD".
        git_ok(&repo, &["checkout", "-b", "head-bypass"]);
        std::fs::write(repo.join(".goodfence/waivers.toml"), "schema = 1\n# forged waiver\n").unwrap();
        git_ok(&repo, &["add", ".goodfence/waivers.toml"]);
        git_ok(&repo, &["commit", "-m", "forged waiver"]);
        std::fs::write(&marker, r#"{"schema":1,"mode":"team","target":"HEAD"}"#).unwrap();
        let out = supervise_stop_with_state_base(&args, &panic_runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out.exit_code(), 2, "P4b marker target=HEAD MUST exit 2");
        assert_policy_finding(&out, ".goodfence/waivers.toml");

        // Attack P4b-2: marker target pointing to feature branch instead of anchored origin/HEAD MUST exit 2!
        std::fs::write(&marker, r#"{"schema":1,"mode":"team","target":"head-bypass"}"#).unwrap();
        let out2 = supervise_stop_with_state_base(&args, &panic_runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out2.exit_code(), 2, "P4b mismatched marker target MUST exit 2");
    }
}

#[test]
fn t3_corrupt_pack_idx_non_monotonic_fanout_and_zero_byte_pack_fail_closed_without_panic() {
    use gix_hash::Kind;

    let build_v2_idx = |fanout: &[u32; 256], body_extra: &[u8]| -> Vec<u8> {
        let mut data = Vec::with_capacity(1032 + body_extra.len() + 40);
        data.extend_from_slice(b"\xfftOc\0\0\0\x02");
        for &v in fanout {
            data.extend_from_slice(&v.to_be_bytes());
        }
        data.extend_from_slice(body_extra);
        data.extend_from_slice(&[0u8; 20]); // pack checksum trailer
        let mut h = gix_hash::hasher(Kind::Sha1);
        h.update(&data);
        data.extend_from_slice(h.try_finalize().unwrap().as_slice());
        data
    };

    let panic_runner = fn_runner(|_, _, _, _| panic!("checker must not run on corrupt pack idx"));

    // Reproducer 1: exact 1,072 B valid-SHA1 `pack-boom.idx` (`fanout[0..255]=(i+1)*4`, `n=0`) + 0 B `.pack`.
    {
        let tmp = TempDirGuard::new("t3_boom");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        let pack_dir = repo.join(".git/objects/pack");
        std::fs::create_dir_all(&pack_dir).unwrap();

        let mut fanout = [0u32; 256];
        for (i, slot) in fanout.iter_mut().enumerate().take(255) {
            *slot = ((i as u32) + 1) * 4;
        }
        fanout[255] = 0;
        let idx_bytes = build_v2_idx(&fanout, &[]);
        assert_eq!(idx_bytes.len(), 1072, "exact 1,072 B reproducer size");
        std::fs::write(pack_dir.join("pack-boom.idx"), &idx_bytes).unwrap();
        std::fs::write(pack_dir.join("pack-boom.pack"), b"").unwrap();

        let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
        let out = supervise_stop_with_state_base(&args, &panic_runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out.exit_code(), 2, "pack-boom.idx must fail closed with exit 2 and zero panic");
        assert!(out.halt_cause().is_some());
    }

    // Reproducer 2: valid-sized 64 B `.pack` + non-monotonic fanout `.idx` -> clean Err, zero panic.
    {
        let tmp = TempDirGuard::new("t3_nonmono");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        let pack_dir = repo.join(".git/objects/pack");
        std::fs::create_dir_all(&pack_dir).unwrap();

        let mut fanout = [0u32; 256];
        fanout[0] = 4;
        fanout[255] = 0;
        std::fs::write(pack_dir.join("pack-nonmono.idx"), build_v2_idx(&fanout, &[])).unwrap();
        std::fs::write(pack_dir.join("pack-nonmono.pack"), vec![0u8; 64]).unwrap();

        let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
        let out = supervise_stop_with_state_base(&args, &panic_runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out.exit_code(), 2);
    }

    // Reproducer 3: valid-sized 64 B `.pack` + truncated `.idx` claiming `n = 1_000_000` -> clean Err, zero OOM/panic.
    {
        let tmp = TempDirGuard::new("t3_trunc_n");
        let repo = init_team_repo(&tmp.path);
        let state_base = tmp.path.join("state");
        let pack_dir = repo.join(".git/objects/pack");
        std::fs::create_dir_all(&pack_dir).unwrap();

        let fanout = [1_000_000u32; 256];
        std::fs::write(pack_dir.join("pack-trunc.idx"), build_v2_idx(&fanout, &[])).unwrap();
        std::fs::write(pack_dir.join("pack-trunc.pack"), vec![0u8; 64]).unwrap();

        let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
        let out = supervise_stop_with_state_base(&args, &panic_runner, Some(b"{}"), Some(&state_base));
        assert_eq!(out.exit_code(), 2);
    }
}

#[cfg(unix)]
#[test]
fn t6_state_dir_inside_non_sticky_world_writable_parent_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("t6_p7");
    let repo = init_team_repo(&tmp.path);
    let world_parent = tmp.path.join("world_parent");
    std::fs::create_dir_all(&world_parent).unwrap();
    std::fs::set_permissions(&world_parent, std::fs::Permissions::from_mode(0o777)).unwrap();

    let state_in_world = world_parent.join("state");
    let admin = crate::git::admin::Admin::open(&repo).unwrap();
    let res = SessionStore::open_with_base(&admin, Some(&state_in_world));
    assert!(res.is_err(), "P7: state dir inside non-sticky 0777 parent MUST be refused");
    assert!(!state_in_world.exists(), "P7: must fail closed before creating state dir inside 0777 parent");

    // End-to-end Stop gate exits 2 and transport halts immediately.
    let clean_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, None)));
    let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
    assert_eq!(
        supervise_stop_with_state_base(&args, &clean_runner, Some(b"{}"), Some(&state_in_world)).exit_code(),
        2
    );
    let mut out = Vec::new();
    assert_eq!(
        stop_transport_with_io_and_state("codex", &args, &clean_runner, Some(b"{}"), Some(&state_in_world), &mut out)
            .unwrap(),
        0
    );
    assert_halt_json(&out, None);

    // Even if `state` already exists with 0700 inside the 0777 parent, it MUST still be refused!
    std::fs::create_dir(&state_in_world).unwrap();
    std::fs::set_permissions(&state_in_world, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(SessionStore::open_with_base(&admin, Some(&state_in_world)).is_err());

    std::fs::set_permissions(&world_parent, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[cfg(windows)]
#[test]
fn windows_state_ancestors_checked_before_creation_and_on_reuse() {
    use std::time::{Duration, Instant};

    let tmp = TempDirGuard::new("state_acl");
    let repo = init_team_repo(&tmp.path);
    let admin = crate::git::admin::Admin::open(&repo).unwrap();
    let parent = tmp.path.join("parent");
    std::fs::create_dir(&parent).unwrap();
    let grant = |rights: &str| {
        let out = super::run_tool("icacls.exe", &["parent", "/grant:r", rights], &tmp.path);
        assert_eq!(out.exit_code, Some(0), "{out:?}");
    };
    let base = parent.join("state");
    // AD permits adding a subdirectory, while WD permits writing files.
    grant("*S-1-5-11:(AD)");
    let store = SessionStore::open_with_base(&admin, Some(&base)).unwrap();
    grant("*S-1-5-11:(WD)");
    let missing = parent.join("missing");
    assert!(SessionStore::open_with_base(&admin, Some(&missing)).is_err());
    assert!(!missing.exists());
    assert!(SessionStore::open_with_base(&admin, Some(&base)).is_err());
    assert!(store.reset_session("test", Instant::now() + Duration::from_secs(5)).is_err());
}

#[cfg(windows)]
#[test]
fn windows_stop_reuses_inherited_read_only_session_locks() {
    use std::time::{Duration, Instant};
    let tmp = TempDirGuard::new("legacy_session_lock");
    let admin = crate::git::admin::Admin::open(&init_team_repo(&tmp.path)).unwrap();
    let store = SessionStore::open_with_base(&admin, Some(&tmp.path.join("state"))).unwrap();
    let parent = store.dir_path();
    let grant = super::run_tool("icacls.exe", &[".", "/grant", "*S-1-5-11:(OI)(CI)(R)"], parent);
    assert_eq!(grant.exit_code, Some(0), "{grant:?}");
    let name = SessionStore::session_file_name("legacy").replace(".json", ".lock");
    // Match the old OpenOptions creation path. Its inherited AU read grant
    // still disqualifies it as a private data file.
    std::fs::File::create_new(parent.join(&name)).unwrap();
    let dir = crate::sys::open_private_dir(parent).unwrap();
    assert_eq!(dir.open_lock_file(&name).unwrap_err().kind, crate::types::ErrorKind::UnsafeAcl);
    store.reset_session("legacy", Instant::now() + Duration::from_secs(5)).unwrap();
    let held = dir.open_session_lock(&name).unwrap();
    held.try_lock().unwrap();
    let blocked = store.reset_session("legacy", Instant::now()).unwrap_err();
    assert_eq!(blocked.code, "goodfence-state-lock-timeout");
}

#[cfg(windows)]
#[test]
fn windows_junction_swap_cannot_redirect_custody_or_skill_publication() {
    use crate::sys::{SafeDirHandle, atomic_write_private};
    use crate::types::EntryKind;
    use std::fs;

    let tmp = TempDirGuard::new("junction");
    let root = SafeDirHandle::open_root(&tmp.path).unwrap();
    let held = root.ensure_child_dir("state").unwrap();
    let outside = tmp.path.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), b"keep").unwrap();
    atomic_write_private(&held, "sentinel", b"held").unwrap();
    fs::rename(tmp.path.join("state"), tmp.path.join("bound")).unwrap();
    let link = |name| {
        let out = super::run_tool("cmd.exe", &["/d", "/c", "mklink", "/j", name, "outside"], &tmp.path);
        assert_eq!(out.exit_code, Some(0), "{out:?}");
    };
    link("state");
    let meta = root.stat_child("state").unwrap();
    assert_eq!((meta.kind, meta.reparse_tag), (EntryKind::ReparseMountPoint, 0xA000_0003));
    let listed = root.read_dir_entries().unwrap().into_iter().find(|e| e.raw_name == b"state").unwrap();
    assert_eq!((listed.kind, listed.reparse_tag), (meta.kind, meta.reparse_tag));
    assert!(root.open_child_dir("state").is_err());
    assert!(root.ensure_child_dir("state").is_err());
    // Negative control for the fixture itself. The stale path now reaches outside.
    assert_eq!(fs::read(tmp.path.join("state/sentinel")).unwrap(), b"keep");
    held.unlink_child("sentinel").unwrap();
    atomic_write_private(&held, "published", b"bound").unwrap();
    held.create_private_child("child").unwrap();
    let _lock = held.try_private_lock().unwrap().unwrap();
    assert_eq!(fs::read(tmp.path.join("bound/published")).unwrap(), b"bound");
    assert!(tmp.path.join("bound/child").is_dir());
    assert!(tmp.path.join("bound/.lock").is_file());

    fs::create_dir(tmp.path.join(".codex")).unwrap();
    fs::create_dir(tmp.path.join(".agents")).unwrap();
    link(r".agents\skills");
    link(".claude");
    fs::create_dir(tmp.path.join(".gemini")).unwrap();
    for dry in [true, false] {
        let lines = crate::skills::install(&tmp.path, "safe", dry).unwrap();
        assert!(lines[0].starts_with("[skip] claude:") && lines[1].starts_with("[skip] codex:"));
        assert!(lines[2].contains("gemini: installed "));
        assert_eq!(tmp.path.join(".gemini/skills/goodfence/SKILL.md").exists(), !dry);
    }
    assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(outside).unwrap().count(), 1);
}

#[cfg(windows)]
#[test]
fn windows_mkdir_checks_the_bound_parent_acl_after_rename() {
    use crate::sys::SafeDirHandle;
    use std::fs;
    let tmp = TempDirGuard::new("parent_acl");
    let root = SafeDirHandle::open_root(&tmp.path).unwrap();
    let held = root.ensure_child_dir("parent").unwrap();
    let parent = tmp.path.join("parent");
    fs::rename(&parent, tmp.path.join("moved")).unwrap();
    root.ensure_child_dir("parent").unwrap();
    let out = super::run_tool("icacls.exe", &["moved", "/grant", "*S-1-5-11:(WD)"], &tmp.path);
    assert_eq!(out.exit_code, Some(0), "{out:?}");
    let error = held.create_private_child("refused").err().unwrap();
    assert_eq!(error.code, "goodfence-private-acl");
    assert!(!tmp.path.join("moved/refused").exists());
    assert!(!parent.join("refused").exists());
}

#[cfg(windows)]
#[test]
fn skills_inherit_profile_grants_but_state_publication_remains_private() {
    use crate::sys;
    let tmp = TempDirGuard::new("profile_acl");
    let client = tmp.path.join(".claude");
    std::fs::create_dir(&client).unwrap();
    let grant = super::run_tool("icacls.exe", &[".claude", "/grant", "*S-1-5-11:(OI)(CI)(R)"], &tmp.path);
    assert_eq!(grant.exit_code, Some(0), "{grant:?}");
    crate::skills::install(&tmp.path, "profile", false).unwrap();
    let skills = sys::open_profile_dir(&client.join("skills")).unwrap();
    let dest = skills.open_child_dir("goodfence").unwrap();
    for dir in [&skills, &dest] {
        assert!(sys::inspect_win_acl_handle(dir).unwrap().verify_private(true).is_err());
    }
    for name in ["SKILL.md", crate::skills::MARKER_NAME] {
        let (file, _) = dest.open_child_file(name, None).unwrap();
        assert!(sys::verify_private_file_handle(&file).is_err());
    }
    let state = skills.ensure_child_dir("state").unwrap();
    sys::inspect_win_acl_handle(&state).unwrap().verify_private(true).unwrap();
    sys::atomic_write_private(&state, "data", b"state").unwrap();
    let (file, _) = state.open_child_file("data", None).unwrap();
    sys::verify_private_file_handle(&file).unwrap();
}

/// What blocks nothing is said once for each place, then the turn ends, and the user hears that it stays.
#[test]
fn a_warning_that_is_said_once_makes_no_loop_and_is_never_called_repaired() {
    let tmp = TempDirGuard::new("said_once");
    let repo = init_team_repo(&tmp.path);
    let state = tmp.path.join("state");
    let check = std::sync::Mutex::new(vec![("a.py", 2600, crate::authority::words::ONCE)]);
    let runner = fn_runner(|_, _, _, _| {
        let rows: Vec<Value> = check.lock().unwrap().iter().map(|(file, lines, end)| serde_json::json!({
            "severity": "WARN", "rule": "goodfence-file-size-warn", "line": 1, "file": file, "symbol": file,
            "expected": "<= 2500 lines", "actual": format!("{lines} lines"), "detail": format!("this long file grew; {end}"),
        })).collect();
        let mut out = verdict_raw("team", None);
        out.stdout = serde_json::to_vec(&serde_json::json!({
            "ok": true, "mode": "team", "hard_fail": 0, "warn": rows.len(), "findings": rows, "tree": "0123456789abcdef",
        })).unwrap();
        Ok(out)
    });
    let args = StopArgs { root: repo, host: None, deadline_ms: 5_000 };
    let run = |session: &str| {
        let payload = format!(r#"{{"session_id":"{session}"}}"#);
        let mut out = Vec::new();
        assert_eq!(stop_transport_with_io_and_state("claude-code", &args, &runner, Some(payload.as_bytes()), Some(&state), &mut out).unwrap(), 0);
        String::from_utf8(out).unwrap()
    };
    let first = run("one");
    assert!(first.starts_with("{\"decision\":\"block\"") && first.contains("said once") && first.contains("a.py:1"), "{first}");
    assert!(first.contains("Move out a unit") && !first.contains("HARD FAIL"), "{first}");
    let second = run("one");
    assert!(second.starts_with("{\"systemMessage\"") && second.contains("unfixed, and it blocks nothing: a.py"), "{second}");
    assert_eq!(run("one"), "");
    // More lines in the same file are no news, another file is.
    check.lock().unwrap()[0].1 = 2610;
    assert_eq!(run("one"), "");
    check.lock().unwrap().push(("b.py", 2700, crate::authority::words::ONCE));
    let third = run("one");
    assert!(third.contains("b.py:1") && !third.contains("a.py:1"), "{third}");
    assert!(run("two").contains("a.py:1"), "another conversation");
    // Any other warning stays with `check`.
    *check.lock().unwrap() = vec![("c.py", 1300, "")];
    assert_eq!(run("one"), "");
}

/// Findings can go away without a repair, when a person accepts them. The words then say so.
#[test]
fn a_clean_check_of_the_same_files_is_not_called_a_repair() {
    let tmp = TempDirGuard::new("no_repair");
    let repo = init_team_repo(&tmp.path);
    let state = tmp.path.join("state");
    let check = std::sync::Mutex::new((Some("goodfence-clone-new"), "0123456789abcdef"));
    let runner = fn_runner(|_, mode, _, _| {
        let (rule, tree) = *check.lock().unwrap();
        let mut out = verdict_raw(mode, rule);
        let mut body: Value = serde_json::from_slice(&out.stdout).unwrap();
        body["tree"] = tree.into();
        out.stdout = serde_json::to_vec(&body).unwrap();
        Ok(out)
    });
    let args = StopArgs { root: repo, host: Some("claude-code".into()), deadline_ms: 5_000 };
    let run = || {
        // The note of a block is written once the answer is out.
        let mut out = Vec::new();
        let payload = br#"{"session_id":"s"}"#;
        stop_transport_with_io_and_state("claude-code", &args, &runner, Some(payload), Some(&state), &mut out).unwrap();
        String::from_utf8(out).unwrap()
    };
    let summary = || {
        let payload = br#"{"session_id":"s"}"#;
        supervise_stop_with_state_base(&args, &runner, Some(payload), Some(&state)).stderr_summary
    };
    assert_block_json(run().as_bytes(), "clone-new");
    assert!(run().contains("\"continue\":false"), "the same files again");
    check.lock().unwrap().0 = None;
    let said = summary();
    assert!(said.contains("though no file has changed") && !said.contains("now clean"), "{said}");
    check.lock().unwrap().0 = Some("goodfence-clone-new");
    assert_block_json(run().as_bytes(), "clone-new");
    assert!(run().contains("\"continue\":false"));
    *check.lock().unwrap() = (None, "fedcba9876543210");
    assert!(summary().contains("now clean"));
}
