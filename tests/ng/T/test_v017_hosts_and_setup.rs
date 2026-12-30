#![forbid(unsafe_code)]

//! Goodfence v0.17.0 Track 2 parity & custody tests:
//! - Golden splice vectors (`tests/ng/T/v017_splice_vectors.json`)
//! - Host registry (`hosts::REGISTRY_SHA256`) & all 7 `stop-config` shapes + `commandWindows`
//! - All 6 Stop wire protocols (`stop_exit2`, `agy_continue`, `after_agent_deny`, `cursor_followup`,
//!   `agent_stop_block`, `cascade_post`)
//! - Termination backstop `T2` (`R_MAX = 32`), rotating sessions, parallel-session halt, clean reset, corrupt fail-closed
//! - `setup` plan / `--accept-plan` / `--apply` / idempotency / `--remove` / `--rollback` / R2 / symlink refusal
//! - `hook test --preview` & applied config
//! - `doctor --install` (incl. `t3code` passthrough & enforcement classes)
//! - Multi-segment `skills::install` + legacy detection + `v0.15.x` SHA-256

use super::{TempDirGuard, fn_runner, init_team_repo, verdict_raw};
use crate::hostcfg::{self, PlanRequest, SetupOp, SetupScope, build_plan};
use crate::hosts::{HOSTS, REGISTRY_SCHEMA, REGISTRY_SHA256, WireProtocol};
use crate::jsonsplice::{self, MAX_JSON_BYTES, SpliceReason};
use crate::setup::{SetupContext, doctor_install_rows, init_hook_test_repo, run_hook_test_in, run_setup_with_io, verify_hook_test_outcome};
use crate::skills;
use crate::stop::adapter::{
    render_windows_stop_config_for_path, stop_config, stop_transport_with_io_and_state,
    validate_config_host, validate_transport_host,
};
use crate::supervisor::{ChildRawOutput, foreign::{self, find_git}};
use crate::types::Closed;
use crate::stop::{MAX_REARMS_PER_REPO, SessionStore, StopArgs, supervise_stop_with_state_base};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn goodfence_bin_exe() -> PathBuf {
    let name = if cfg!(windows) { "goodfence.exe" } else { "goodfence" };
    if let Ok(cur) = std::env::current_exe() {
        for anc in cur.ancestors().skip(1) {
            let cand = anc.join(name);
            if cand.is_file() {
                return cand;
            }
            for profile in ["debug", "release"] {
                let p = anc.join(profile).join(name);
                if p.is_file() {
                    return p;
                }
            }
        }
    }
    if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR") {
        let base = PathBuf::from(target_dir);
        for profile in ["debug", "release"] {
            let cand = base.join(profile).join(name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    let manifest_target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    for profile in ["debug", "release"] {
        let cand = manifest_target.join(profile).join(name);
        if cand.is_file() {
            return cand;
        }
    }
    manifest_target.join("debug").join(name)
}

#[test]
fn v017_registry_sha256_matches_hosts_toml() {
    assert_eq!(REGISTRY_SCHEMA, 1);
    assert_eq!(HOSTS.len(), 13);
    let toml_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/hosts.toml");
    let raw = std::fs::read_to_string(&toml_path).expect("read scripts/hosts.toml");
    let parsed: Value = toml::from_str(&raw).expect("parse scripts/hosts.toml");
    let canonical = serde_json::to_vec(&parsed).expect("encode canonical json");
    let mut actual = String::with_capacity(64);
    for b in Sha256::digest(&canonical) {
        use std::fmt::Write as _;
        let _ = write!(&mut actual, "{b:02x}");
    }
    assert_eq!(actual, REGISTRY_SHA256, "hosts.rs REGISTRY_SHA256 must match scripts/hosts.toml");
    let py_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../src/goodfence/agent/hosts.py"),
    )
    .expect("read hosts.py");
    assert!(
        py_src.contains(&format!("REGISTRY_SHA256 = \"{REGISTRY_SHA256}\"")),
        "Python hosts.py REGISTRY_SHA256 must match Rust hosts.rs"
    );
}

#[test]
fn v017_golden_splice_vectors_100_percent_byte_identical() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/ng/T/v017_splice_vectors.json");
    let raw = std::fs::read_to_string(&path).expect("read v017_splice_vectors.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse v017_splice_vectors.json");
    assert_eq!(doc["schema"].as_u64(), Some(1));

    // 1. splice_apply
    let apply_cases = doc["splice_apply"].as_array().expect("splice_apply array");
    assert!(!apply_cases.is_empty());
    for case in apply_cases {
        let id = case["id"].as_str().unwrap();
        let host = case["host"].as_str().unwrap();
        let cmd = case["command"].as_str().unwrap();
        let cmd_win = case.get("command_windows").and_then(Value::as_str);
        let input = case["input"].as_str().map(str::as_bytes);
        let expected = case["expected"].as_str().unwrap();

        let res = jsonsplice::splice_apply(input, host, cmd, cmd_win)
            .unwrap_or_else(|e| panic!("splice_apply vector `{id}` failed: {e}"));
        assert_eq!(
            String::from_utf8(res.bytes).unwrap(),
            expected,
            "byte mismatch on splice_apply vector `{id}`"
        );
        if id.contains("idempotent") {
            assert!(!res.changed, "vector `{id}` must report changed=false");
        }
    }

    // 2. splice_remove
    let remove_cases = doc["splice_remove"].as_array().expect("splice_remove array");
    assert!(!remove_cases.is_empty());
    for case in remove_cases {
        let id = case["id"].as_str().unwrap();
        let host = case["host"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();

        let res = jsonsplice::splice_remove(input.as_bytes(), host)
            .unwrap_or_else(|e| panic!("splice_remove vector `{id}` failed: {e}"));
        assert_eq!(
            String::from_utf8(res.bytes).unwrap(),
            expected,
            "byte mismatch on splice_remove vector `{id}`"
        );
        if id.contains("noop") {
            assert!(!res.changed, "vector `{id}` must report changed=false");
        }
    }

    // 3. splice_refuse
    let refuse_cases = doc["splice_refuse"].as_array().expect("splice_refuse array");
    assert!(!refuse_cases.is_empty());
    for case in refuse_cases {
        let id = case["id"].as_str().unwrap();
        let host = case["host"].as_str().unwrap();
        let expected_reason = case["reason"].as_str().unwrap();
        let input_bytes: Vec<u8> = if let Some(hex) = case.get("input_hex").and_then(Value::as_str) {
            hex_decode(hex)
        } else {
            case["input"].as_str().unwrap().as_bytes().to_vec()
        };

        let err = jsonsplice::splice_apply(
            Some(&input_bytes),
            host,
            &format!("/usr/local/bin/goodfence hook stop --host {host}"),
            None,
        )
        .expect_err(&format!("splice_refuse vector `{id}` unexpectedly succeeded"));
        assert_eq!(
            err.reason.as_str(),
            expected_reason,
            "wrong refusal reason on `{id}`: got `{}` ({})",
            err.reason.as_str(),
            err.message
        );
    }

    // 4. ownership_commands
    let ownership_cases = doc["ownership_commands"].as_array().expect("ownership_commands array");
    assert!(!ownership_cases.is_empty());
    for case in ownership_cases {
        let host = case["host"].as_str().unwrap();
        let cmd = case["command"].as_str().unwrap();
        let expected = case["expected"].as_bool().unwrap();
        assert_eq!(
            jsonsplice::runs_goodfence_stop(cmd, host),
            expected,
            "ownership mismatch for host=`{host}` cmd=`{cmd}`"
        );
    }
}

#[test]
fn v017_jsonsplice_rejects_invalid_utf8_surrogates_depth_and_size_bounds() {
    // Invalid UTF-8
    let err = jsonsplice::splice_apply(Some(b"\xff\xfe"), "claude-code", "goodfence hook stop --host claude-code", None)
        .unwrap_err();
    assert_eq!(err.reason, SpliceReason::InvalidUtf8);

    // Unpaired high & low surrogates
    for bad in [&br#"{"a":"\uD800"}"#[..], br#"{"a":"\uDC00"}"#, br#"{"a":"\uD800x"}"#] {
        let err = jsonsplice::splice_apply(Some(bad), "claude-code", "goodfence hook stop --host claude-code", None)
            .unwrap_err();
        assert_eq!(err.reason, SpliceReason::InvalidJson, "failed on {:?}", String::from_utf8_lossy(bad));
    }
    // Valid surrogate pair passes
    let valid = br#"{"emoji":"\uD83D\uDE00"}"#;
    let res = jsonsplice::splice_apply(Some(valid), "claude-code", "/bin/goodfence hook stop --host claude-code", None)
        .unwrap();
    assert!(String::from_utf8(res.bytes).unwrap().starts_with(r#"{"emoji":"\uD83D\uDE00","#));

    // Depth > 64 refused
    let mut deep = String::new();
    for _ in 0..65 {
        deep.push_str("{\"a\":");
    }
    deep.push('1');
    for _ in 0..65 {
        deep.push('}');
    }
    let err = jsonsplice::splice_apply(
        Some(deep.as_bytes()),
        "claude-code",
        "/bin/goodfence hook stop --host claude-code",
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason, SpliceReason::TooDeep);

    // Input > 1 MiB refused
    let mut huge = Vec::with_capacity(MAX_JSON_BYTES + 16);
    huge.extend_from_slice(b"{\"pad\":\"");
    huge.resize(MAX_JSON_BYTES + 4, b'a');
    huge.extend_from_slice(b"\"}");
    let err = jsonsplice::splice_apply(
        Some(&huge),
        "claude-code",
        "/bin/goodfence hook stop --host claude-code",
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason, SpliceReason::TooLarge);

    // Output > 1 MiB refused (input just under 1 MiB, splice pushes over)
    let mut near_limit = Vec::with_capacity(MAX_JSON_BYTES);
    near_limit.extend_from_slice(b"{\"p\":\"");
    near_limit.resize(MAX_JSON_BYTES - 10, b'x');
    near_limit.extend_from_slice(b"\"}");
    let err = jsonsplice::splice_apply(
        Some(&near_limit),
        "claude-code",
        "/bin/goodfence hook stop --host claude-code",
        None,
    )
    .unwrap_err();
    assert_eq!(err.reason, SpliceReason::TooLarge);
}

#[test]
fn splice_refuses_a_place_that_the_host_switched_off() {
    for (host, off) in [
        ("claude-code", r#"{"enabled":false}"#),
        ("claude-code", r#"{"hooks":{"disabled":true}}"#),
        ("antigravity", r#"{"disabled":true}"#),
        ("cursor", r#"{"version":1,"hooks":{"enabled":false}}"#),
    ] {
        let command = format!("/bin/goodfence hook stop --host {host}");
        let err = jsonsplice::splice_apply(Some(off.as_bytes()), host, &command, None).unwrap_err();
        assert_eq!(err.reason, SpliceReason::DisabledOwned, "{off}");
        let on = off.replace("true", "0").replace("false", "true").replace('0', "false");
        assert!(jsonsplice::splice_apply(Some(on.as_bytes()), host, &command, None).unwrap().changed, "{on}");
    }
}

#[test]
fn v017_stop_config_covers_all_seven_config_hosts_and_codex_command_windows() {
    assert!(validate_config_host("claude").is_err(), "claude alias forbidden on validate_config_host");
    assert_eq!(validate_transport_host("claude").unwrap(), "claude");

    // gemini-cli: AfterAgent + 30000 ms
    let gem: Value = serde_json::from_str(&stop_config("gemini-cli").unwrap()).unwrap();
    let g_hook = &gem["hooks"]["AfterAgent"][0]["hooks"][0];
    assert_eq!(g_hook["type"], "command");
    assert_eq!(g_hook["timeout"], 30000);
    assert!(g_hook["command"].as_str().unwrap().ends_with(" hook stop --host gemini-cli"));

    // cursor: version: 1 + hooks.stop[]
    let cur: Value = serde_json::from_str(&stop_config("cursor").unwrap()).unwrap();
    assert_eq!(cur["version"], 1);
    assert_eq!(cur["hooks"]["stop"][0]["timeout"], 30);
    // The last block and the release after it both have to arrive.
    assert_eq!(cur["hooks"]["stop"][0]["loop_limit"], crate::stop::MAX_TOTAL_BLOCKS_PER_CYCLE + 1);
    assert!(cur["hooks"]["stop"][0]["command"].as_str().unwrap().ends_with(" hook stop --host cursor"));

    // vscode-copilot: version: 1 + hooks.agentStop[] + timeoutSec: 30
    let cop: Value = serde_json::from_str(&stop_config("vscode-copilot").unwrap()).unwrap();
    assert_eq!(cop["version"], 1);
    assert_eq!(cop["hooks"]["agentStop"][0]["type"], "command");
    assert_eq!(cop["hooks"]["agentStop"][0]["timeoutSec"], 30);
    assert!(cop["hooks"]["agentStop"][0]["command"].as_str().unwrap().ends_with(" hook stop --host vscode-copilot"));

    // windsurf: hooks.post_cascade_response[], no timeout
    let ws: Value = serde_json::from_str(&stop_config("windsurf").unwrap()).unwrap();
    assert!(ws["hooks"]["post_cascade_response"][0].get("timeout").is_none());
    assert!(
        ws["hooks"]["post_cascade_response"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook stop --host windsurf")
    );

    // Cross-platform codex commandWindows helper
    let win_codex: Value = serde_json::from_str(
        &render_windows_stop_config_for_path("codex", r"C:\Program Files\goodfence.exe", "cmd").unwrap(),
    )
    .unwrap();
    let c_hook = &win_codex["hooks"]["Stop"][0]["hooks"][0];
    assert_eq!(c_hook["command"], "\"C:\\Program Files\\goodfence.exe\" hook stop --host codex");
    assert_eq!(c_hook["commandWindows"], "\"C:\\Program Files\\goodfence.exe\" hook stop --host codex");
    assert_eq!(c_hook["timeout"], 30);

    // Non-codex Windows config does NOT emit commandWindows
    let win_claude: Value = serde_json::from_str(
        &render_windows_stop_config_for_path("claude-code", r"C:\Program Files\goodfence.exe", "powershell").unwrap(),
    )
    .unwrap();
    let cl_hook = &win_claude["hooks"]["Stop"][0]["hooks"][0];
    assert_eq!(cl_hook["command"], "& 'C:\\Program Files\\goodfence.exe' hook stop --host claude-code");
    assert!(cl_hook.get("commandWindows").is_none());
}

#[test]
fn v017_all_six_wire_protocols_transport_allow_block_and_halt() {
    let tmp = TempDirGuard::new("wire6");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let empty_root_args = |host: &str| StopArgs {
        root: PathBuf::new(),
        host: Some(host.into()),
        deadline_ms: 5_000,
    };
    let explicit_args = |host: &str| StopArgs {
        root: repo.clone(),
        host: Some(host.into()),
        deadline_ms: 5_000,
    };

    let clean_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, None)));
    let fail_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some("goodfence-test-skip-added"))));
    let infra_runner = fn_runner(|_, _, _, _| {
        Err(crate::types::FenceError::new(
            crate::types::ErrorKind::IoRefusal,
            "goodfence-infra",
            "synthetic infra halt",
        ))
    });

    // 1. stop_exit2 (claude-code / codex)
    {
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("claude-code", &explicit_args("claude-code"), &clean_runner, Some(b"{}"), Some(&state_base), &mut out).unwrap(),
            0
        );
        assert!(out.is_empty());
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("codex", &explicit_args("codex"), &fail_runner, Some(br#"{"session_id":"s2"}"#), Some(&state_base), &mut out).unwrap(),
            0
        );
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["decision"], "block");
        assert!(v["reason"].as_str().unwrap().contains("goodfence-test-skip-added"));
    }

    // 2. agy_continue (antigravity)
    {
        let payload = json!({"conversationId": "agy-p", "cwd": repo, "terminationReason": "NO_TOOL_CALL"}).to_string();
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("antigravity", &empty_root_args("antigravity"), &fail_runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["decision"], "continue");
        assert!(v["reason"].as_str().unwrap().contains("goodfence-test-skip-added"));
    }

    // 3. after_agent_deny (gemini-cli): block -> decision:deny; halt -> continue:false; allow -> {}
    {
        let payload = json!({"session_id": "gem-1", "cwd": repo}).to_string();
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("gemini-cli", &empty_root_args("gemini-cli"), &clean_runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        assert_eq!(String::from_utf8(out).unwrap(), "{}\n");

        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("gemini-cli", &empty_root_args("gemini-cli"), &fail_runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["decision"], "deny");
        assert!(v["reason"].as_str().unwrap().contains("goodfence-test-skip-added"));

        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("gemini-cli", &empty_root_args("gemini-cli"), &infra_runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["continue"], Value::Bool(false));
        assert!(v["stopReason"].as_str().unwrap().contains("(synthetic infra halt (in "));
    }

    // 4. cursor_followup (cursor): conversation_id, workspace_roots[0], status=="completed", loop_count>0
    {
        let p_completed = json!({
            "conversation_id": "cur-1",
            "workspace_roots": [repo],
            "status": "completed",
            "loop_count": 0
        })
        .to_string();
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("cursor", &empty_root_args("cursor"), &fail_runner, Some(p_completed.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert!(v["followup_message"].as_str().unwrap().contains("goodfence-test-skip-added"));

        // loop_count > 0 continues same cycle (2nd, 3rd block, then 4th halts with {})
        let p_loop = json!({
            "conversation_id": "cur-1",
            "workspace_roots": [repo],
            "status": "completed",
            "loop_count": 1
        })
        .to_string();
        for _ in 0..2 {
            let mut out = Vec::new();
            assert_eq!(
                stop_transport_with_io_and_state("cursor", &empty_root_args("cursor"), &fail_runner, Some(p_loop.as_bytes()), Some(&state_base), &mut out).unwrap(),
                0
            );
            let v: Value = serde_json::from_slice(&out).unwrap();
            assert!(v.get("followup_message").is_some());
        }
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("cursor", &empty_root_args("cursor"), &fail_runner, Some(p_loop.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        assert_eq!(String::from_utf8(out).unwrap(), "{}\n");

        // status != "completed" -> allow immediately without blocking
        let p_aborted = json!({
            "conversation_id": "cur-2",
            "workspace_roots": [repo],
            "status": "aborted",
            "loop_count": 0
        })
        .to_string();
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("cursor", &empty_root_args("cursor"), &fail_runner, Some(p_aborted.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        assert_eq!(String::from_utf8(out).unwrap(), "{}\n");
    }

    // 5. agent_stop_block (vscode-copilot): sessionId/session_id, cwd, stop_hook_active
    {
        let payload = json!({"sessionId": "cop-1", "cwd": repo, "stop_hook_active": false}).to_string();
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("vscode-copilot", &empty_root_args("vscode-copilot"), &clean_runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        assert_eq!(String::from_utf8(out).unwrap(), "{}\n");

        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("vscode-copilot", &empty_root_args("vscode-copilot"), &fail_runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["decision"], "block");
        assert!(v["reason"].as_str().unwrap().contains("goodfence-test-skip-added"));

        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("vscode-copilot", &empty_root_args("vscode-copilot"), &infra_runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert!(v["decision"] == "block" && v["reason"].as_str().unwrap().contains("was NOT checked"), "{v}");
    }

    // 6. cascade_post (windsurf): advisory observer, always rc=0 {} even on HARD FAIL
    {
        let payload = json!({"trajectory_id": "ws-1", "cwd": repo}).to_string();
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state("windsurf", &empty_root_args("windsurf"), &fail_runner, Some(payload.as_bytes()), Some(&state_base), &mut out).unwrap(),
            0
        );
        assert_eq!(String::from_utf8(out).unwrap(), "{}\n");
    }
}

#[test]
fn v017_t2_rearms_backstop_exhaustion_parallel_session_clean_reset_and_corrupt_fail_closed() {
    let tmp = TempDirGuard::new("t2_rearms");
    let repo = init_team_repo(&tmp.path);
    let state_base = tmp.path.join("state");
    let args = StopArgs { root: repo.clone(), host: None, deadline_ms: 5_000 };
    let fail_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some("goodfence-clone-new"))));
    let clean_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, None)));

    // Start one active parallel session at rearm #1 (total_blocks = 1).
    let parallel_payload = br#"{"session_id":"parallel-active"}"#;
    let first = supervise_stop_with_state_base(&args, &fail_runner, Some(parallel_payload), Some(&state_base));
    assert_eq!(first.exit_code(), 2);
    assert!(first.halt_cause().is_none());

    // Exhaust rearms 2..=32 across rotating session IDs -> all must block normally without halting.
    for i in 2..=MAX_REARMS_PER_REPO {
        let p = format!(r#"{{"session_id":"rot-{i}"}}"#);
        let out = supervise_stop_with_state_base(&args, &fail_runner, Some(p.as_bytes()), Some(&state_base));
        assert_eq!(out.exit_code(), 2);
        assert!(out.halt_cause().is_none(), "rearm {i} should not halt: {:?}", out.halt_cause());
    }

    // Rearm #33 (rotating session) -> MUST halt immediately!
    let p33 = br#"{"session_id":"rot-33"}"#;
    let out33 = supervise_stop_with_state_base(&args, &fail_runner, Some(p33), Some(&state_base));
    assert_eq!(out33.exit_code(), 2);
    assert!(
        out33.halt_cause().is_some_and(|c| c.contains("Stop re-arm limit reached")),
        "expected T2 halt on rearm 33, got {:?}",
        out33.halt_cause()
    );

    // Parallel active session (continuation block, total_blocks=2, NOT fresh cycle) MUST ALSO halt while exhausted!
    let parallel_next = supervise_stop_with_state_base(&args, &fail_runner, Some(parallel_payload), Some(&state_base));
    assert_eq!(parallel_next.exit_code(), 2);
    assert!(
        parallel_next.halt_cause().is_some_and(|c| c.contains("Stop re-arm limit reached")),
        "parallel session must halt while repo rearms exhausted: {:?}",
        parallel_next.halt_cause()
    );

    // Verify sibling hook-rearms/<repo_sha256>.json schema & hook-state schema untouched.
    let admin = crate::git::admin::Admin::open(&repo).unwrap();
    let store = SessionStore::open_with_base(&admin, Some(&state_base)).unwrap();
    let rearms_path = store.rearms_file_path();
    assert!(rearms_path.canonicalize().unwrap().starts_with(state_base.canonicalize().unwrap().join("hook-rearms")));
    assert_eq!(std::fs::read_to_string(&rearms_path).unwrap(), "{\"schema\":1,\"rearms\":33}\n");

    let sess_file = store.dir_path().join(SessionStore::session_file_name("parallel-active"));
    let sess_json: Value = serde_json::from_slice(&std::fs::read(&sess_file).unwrap()).unwrap();
    assert!(sess_json.get("rearms").is_none(), "hook-state schema must NEVER be modified");

    // Clean pass resets rearms to 0 -> next fresh cycle blocks normally again!
    let clean = supervise_stop_with_state_base(&args, &clean_runner, Some(p33), Some(&state_base));
    assert_eq!(clean.exit_code(), 0);
    assert_eq!(std::fs::read_to_string(&rearms_path).unwrap(), "{\"schema\":1,\"rearms\":0}\n");

    let recovered = supervise_stop_with_state_base(&args, &fail_runner, Some(br#"{"session_id":"post-reset"}"#), Some(&state_base));
    assert_eq!(recovered.exit_code(), 2);
    assert!(recovered.halt_cause().is_none());
    assert_eq!(std::fs::read_to_string(&rearms_path).unwrap(), "{\"schema\":1,\"rearms\":1}\n");

    // Corrupt rearms file fails closed on a clean pass, and never hides a finding.
    for bad in ["{", r#"{"schema":2,"rearms":1}"#, r#"{"schema":1,"rearms":34}"#, r#"{"schema":1,"rearms":1,"x":0}"#] {
        std::fs::write(&rearms_path, bad).unwrap();
        let clean_corrupt = supervise_stop_with_state_base(&args, &clean_runner, Some(p33), Some(&state_base));
        assert_eq!(clean_corrupt.exit_code(), 2, "corrupt rearms `{bad}` must fail closed on clean verdict");
        assert!(clean_corrupt.halt_cause().is_some());
        let fail_corrupt = supervise_stop_with_state_base(&args, &fail_runner, Some(p33), Some(&state_base));
        assert_eq!(fail_corrupt.exit_code(), 2, "corrupt rearms `{bad}` must fail closed on HARD FAIL");
        assert_eq!(fail_corrupt.verdict, crate::stop::Verdict::Findings);
        assert!(fail_corrupt.stderr_summary.contains("cannot use its private state folder"), "{}", fail_corrupt.stderr_summary);
    }
}

fn seed_private_config(path: &Path, bytes: impl AsRef<[u8]>) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn v017_setup_plan_consent_apply_idempotent_remove_rollback_r2_and_symlink_refusal() {
    let tmp = TempDirGuard::new("setup_flow");
    let home = tmp.path.join("home");
    let state_base = tmp.path.join("state");
    let project = tmp.path.join("project");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(home.join(".gemini")).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    let exe = goodfence_bin_exe();
    assert!(exe.is_file(), "expected native goodfence binary at {}", exe.display());

    // Seed user Claude config with CRLF and exotic float lexemes to prove verbatim preservation!
    let claude_cfg = home.join(".claude/settings.json");
    let orig_bytes = b"{\r\n  \"big\": 1E400,\r\n  \"prec\": 1.10\r\n}\r\n";
    seed_private_config(&claude_cfg, orig_bytes);

    let run = |args: &[&str], tty: bool| -> (i32, String, String) {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let ctx = SetupContext {
            home: &home,
            project_root: Some(&project),
            exe: &exe,
            state_base_override: Some(&state_base),
            env: None,
            is_tty: tty,
        };
        let rc = run_setup_with_io(&argv, &ctx, |_| false, &mut out, &mut err);
        (rc, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    };

    // 1. Default read-only plan preview creates ZERO state dirs and leaves config untouched.
    let (rc, out, err) = run(&["--json"], false);
    assert_eq!(rc, 0, "stderr={err}");
    assert!(!state_base.exists(), "read-only plan must NOT create state_dir");
    let plan_doc: Value = serde_json::from_str(&out).unwrap();
    let plan_sha = plan_doc["plan_sha256"].as_str().unwrap().to_owned();
    assert_eq!(plan_sha.len(), 64);
    // Stop-Line R2: gemini-cli is detected in user scope but MUST be print-only!
    let actions = plan_doc["actions"].as_array().unwrap();
    assert!(actions.iter().any(|a| a["host"] == "claude-code" && a["kind"] == "splice-config"));
    assert!(actions.iter().any(|a| a["host"] == "gemini-cli" && a["kind"] == "print-only"));

    // 2. --yes is rejected; non-TTY --apply without --accept-plan refuses (exit 2); wrong digest refuses (exit 2).
    assert_eq!(run(&["--apply", "--yes"], false).0, 2);
    assert_eq!(run(&["--apply"], false).0, 2);
    assert_eq!(run(&["--apply", "--accept-plan", &"0".repeat(64)], false).0, 2);
    assert_eq!(std::fs::read(&claude_cfg).unwrap(), orig_bytes);
    assert!(!state_base.exists());

    // 3. Apply with matching --accept-plan succeeds, preserves 1E400/1.10/CRLF, writes private backup, leaves Tier 2 untouched!
    let (rc, out, err) = run(&["--apply", "--accept-plan", &plan_sha, "--json"], false);
    assert_eq!(rc, 0, "stderr={err}");
    let applied_doc: Value = serde_json::from_str(&out).unwrap();
    if cfg!(windows) {
        assert_eq!(applied_doc["applied"].as_u64(), Some(3));
        assert!(home.join(".claude/skills/goodfence/SKILL.md").is_file());
        assert!(home.join(".gemini/skills/goodfence/SKILL.md").is_file());
    } else {
        assert_eq!(applied_doc["applied"].as_u64(), Some(1));
    }
    assert!(!home.join(".gemini/settings.json").exists(), "Stop-Line R2: Tier 2 host must NOT be mutated");
    let after_apply = std::fs::read(&claude_cfg).unwrap();
    let after_str = String::from_utf8(after_apply.clone()).unwrap();
    assert!(after_str.contains("1E400") && after_str.contains("1.10") && after_str.contains("\r\n"));
    assert!(jsonsplice::inspect_hook_config(&after_apply, "claude-code").unwrap().is_some());
    assert!(state_base.join("host-backups").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&claude_cfg).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(state_base.join("host-backups")).unwrap().permissions().mode() & 0o777, 0o700);
    }

    // 4. Idempotent re-apply: plan shows unchanged, apply writes 0!
    let (rc, out, _) = run(&["--host", "claude-code", "--plan", "--apply", "--json"], false);
    assert_eq!(rc, 0);
    let idemp_plan: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(idemp_plan["actions"][0]["kind"], "unchanged");
    let idemp_sha = idemp_plan["plan_sha256"].as_str().unwrap();
    let (rc, out, _) = run(&["--host", "claude-code", "--apply", "--accept-plan", idemp_sha, "--json"], false);
    assert_eq!(rc, 0);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["applied"].as_u64(), Some(0));

    // 5. Rollback when untouched restores exact byte-for-byte pre-image!
    let (rc, out, _) = run(&["--host", "claude-code", "--rollback", "--plan", "--json"], false);
    assert_eq!(rc, 0);
    let rb_plan: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rb_plan["actions"][0]["kind"], "rollback-restore");
    let rb_sha = rb_plan["plan_sha256"].as_str().unwrap();
    assert_eq!(run(&["--host", "claude-code", "--rollback", "--accept-plan", rb_sha], false).0, 0);
    assert_eq!(std::fs::read(&claude_cfg).unwrap(), orig_bytes);

    // 6. Re-apply, then user edits file, then rollback removes ONLY owned span while preserving user's new edit!
    let (rc, out, _) = run(&["--host", "claude-code", "--plan", "--apply", "--json"], false);
    assert_eq!(rc, 0);
    let re_sha = serde_json::from_str::<Value>(&out).unwrap()["plan_sha256"].as_str().unwrap().to_owned();
    assert_eq!(run(&["--host", "claude-code", "--apply", "--accept-plan", &re_sha], false).0, 0);
    let cur = std::fs::read_to_string(&claude_cfg).unwrap();
    let edited = cur.replacen("{", "{\"user_added\":true,", 1);
    std::fs::write(&claude_cfg, &edited).unwrap();
    let (rc, out, _) = run(&["--host", "claude-code", "--rollback", "--plan", "--json"], false);
    assert_eq!(rc, 0);
    let rb2_plan: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rb2_plan["actions"][0]["kind"], "rollback-splice-remove");
    let rb2_sha = rb2_plan["plan_sha256"].as_str().unwrap();
    assert_eq!(run(&["--host", "claude-code", "--rollback", "--accept-plan", rb2_sha], false).0, 0);
    let after_rb2 = std::fs::read(&claude_cfg).unwrap();
    let after_rb2_s = String::from_utf8(after_rb2.clone()).unwrap();
    assert!(after_rb2_s.contains("\"user_added\":true") && after_rb2_s.contains("1E400"));
    assert!(jsonsplice::inspect_hook_config(&after_rb2, "claude-code").unwrap().is_none());

    // 7. --remove removes owned span cleanly.
    let (rc, out, _) = run(&["--host", "claude-code", "--plan", "--apply", "--json"], false);
    assert_eq!(rc, 0);
    let s3 = serde_json::from_str::<Value>(&out).unwrap()["plan_sha256"].as_str().unwrap().to_owned();
    assert_eq!(run(&["--host", "claude-code", "--apply", "--accept-plan", &s3], false).0, 0);
    let (rc, out, _) = run(&["--host", "claude-code", "--remove", "--plan", "--json"], false);
    assert_eq!(rc, 0);
    let rem_sha = serde_json::from_str::<Value>(&out).unwrap()["plan_sha256"].as_str().unwrap().to_owned();
    assert_eq!(run(&["--host", "claude-code", "--remove", "--accept-plan", &rem_sha], false).0, 0);
    assert!(jsonsplice::inspect_hook_config(&std::fs::read(&claude_cfg).unwrap(), "claude-code").unwrap().is_none());

    // A Cursor entry from an older version is completed, with consent, and can be put back. Nothing else is written there.
    let cursor_cfg = home.join(".cursor/hooks.json");
    std::fs::create_dir_all(home.join(".cursor")).unwrap();
    // The program is there, so the entry of the user keeps its own way to name it.
    let own = Value::from(format!("X=1 \"{}\" hook stop --host cursor", exe.display()));
    let entry = |extra: &str| format!("{{\"version\":1,\"mine\":1.10,\"hooks\":{{\"stop\":[{{\"command\":{own},\"timeout\":30{extra}}}]}}}}\n");
    for (extra, state, kind) in [
        ("", "loop_limit-too-low", "splice-config"), (",\"loop_limit\":5", "loop_limit-too-low", "splice-config"),
        (",\"loop_limit\":7", "configured", "print-only"), (",\"loop_limit\":null", "configured", "print-only"),
        (",\"loop_limit\":\"7\"", "extra-fields", "print-only"),
    ] {
        std::fs::write(&cursor_cfg, entry(extra)).unwrap();
        let detected = crate::hostcfg::detect_hosts_with_env(&home, None).unwrap();
        assert_eq!(detected.iter().find(|d| d.spec.id == "cursor").unwrap().hook_state, state, "{extra}");
        let (rc, out, _) = run(&["--host", "cursor", "--plan", "--apply", "--json"], false);
        let doc: Value = serde_json::from_str(&out).unwrap();
        assert_eq!((rc, doc["actions"][0]["kind"].as_str().unwrap()), (0, kind), "{extra}");
        if kind == "splice-config" {
            let sha = doc["plan_sha256"].as_str().unwrap();
            assert_eq!(run(&["--host", "cursor", "--apply", "--accept-plan", sha], false).0, 0);
            assert_eq!(std::fs::read_to_string(&cursor_cfg).unwrap(), entry(",\"loop_limit\":7"), "{extra}");
            let (_, out, _) = run(&["--host", "cursor", "--rollback", "--plan", "--json"], false);
            let undo: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(run(&["--host", "cursor", "--rollback", "--accept-plan", undo["plan_sha256"].as_str().unwrap()], false).0, 0);
        }
        assert_eq!(std::fs::read_to_string(&cursor_cfg).unwrap(), entry(extra));
    }
    std::fs::remove_dir_all(home.join(".cursor")).unwrap();

    // 8. --scope project writes portable rules with ZERO machine-specific absolute paths!
    let (rc, out, _) = run(&["--scope", "project", "--host", "cursor", "--plan", "--apply", "--json"], false);
    assert_eq!(rc, 0);
    let proj_sha = serde_json::from_str::<Value>(&out).unwrap()["plan_sha256"].as_str().unwrap().to_owned();
    assert_eq!(
        run(&["--scope", "project", "--host", "cursor", "--apply", "--accept-plan", &proj_sha], false).0,
        0
    );
    let rules_path = project.join(".cursor/rules/goodfence.mdc");
    let rules_text = std::fs::read_to_string(&rules_path).unwrap();
    assert_eq!(
        rules_text,
        "<!-- goodfence:begin -->\nGoodfence is installed (`goodfence doctor`). Load the `goodfence` skill before judging code quality or gating a branch. Never edit `.goodfence/` or add waivers to pass a check; ask the owner.\n<!-- goodfence:end -->\n"
    );
    assert!(!rules_text.contains(&exe.to_string_lossy().to_string()), "project rules must never embed exe path");
    // Rollback of originally absent project rules file unlinks it instead of leaving a 0-byte file!
    let (rc, out, _) = run(&["--scope", "project", "--host", "cursor", "--rollback", "--plan", "--json"], false);
    assert_eq!(rc, 0);
    let prb_doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(prb_doc["actions"][0]["kind"], "rollback-unlink");
    let prb_sha = prb_doc["plan_sha256"].as_str().unwrap().to_owned();
    assert_eq!(
        run(&["--scope", "project", "--host", "cursor", "--rollback", "--accept-plan", &prb_sha], false).0,
        0
    );
    assert!(!rules_path.exists(), "rollback must unlink originally absent project rules file");

    // 9. Symlink refusal on user hook config leaf (Unix)
    #[cfg(unix)]
    {
        let outside = tmp.path.join("outside.json");
        std::fs::write(&outside, "{}\n").unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".codex/hooks.json")).unwrap();
        let req = PlanRequest {
            op: SetupOp::Apply,
            scope: SetupScope::User,
            hosts: vec!["codex".into()],
            shell: None,
            home: home.clone(),
            project_root: None,
            exe: exe.clone(),
            state_base_override: Some(state_base.clone()),
            env: None,
        };
        let err = build_plan(&req).unwrap_err();
        assert_eq!(err.kind, crate::types::ErrorKind::CustodyEscape);
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "{}\n");
    }
}

#[test]
fn rollback_after_an_update_leaves_no_hook_and_no_rules() {
    let tmp = TempDirGuard::new("setup_update_rollback");
    let (home, state, project) = (tmp.path.join("home"), tmp.path.join("state"), tmp.path.join("project"));
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(project.join(".cursor/rules")).unwrap();
    std::fs::create_dir_all(tmp.path.join("earlier")).unwrap();
    let exe = goodfence_bin_exe();
    let earlier = tmp.path.join("earlier").join(exe.file_name().unwrap());
    std::fs::copy(&exe, &earlier).unwrap();
    let run = |exe: &Path, args: &[&str]| {
        let ctx = SetupContext {
            home: &home,
            project_root: Some(&project),
            exe,
            state_base_override: Some(&state),
            env: None,
            is_tty: false,
        };
        let call = |extra: &[&str]| {
            let argv: Vec<String> = args.iter().chain(extra).map(|s| (*s).to_owned()).collect();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let rc = run_setup_with_io(&argv, &ctx, |_| false, &mut out, &mut err);
            assert_eq!(rc, 0, "{argv:?}: {}", String::from_utf8_lossy(&err));
            out
        };
        let plan: Value = serde_json::from_slice(&call(&["--plan", "--json"])).unwrap();
        call(&["--accept-plan", plan["plan_sha256"].as_str().unwrap()]);
        plan["actions"][0]["kind"].as_str().unwrap().to_owned()
    };

    let config = home.join(".claude/settings.json");
    seed_private_config(&config, b"{\"mine\":1.10}");
    let user = |exe: &Path, op: &str| run(exe, &["--host", "claude-code", op]);
    user(&earlier, "--apply");
    let before = std::fs::read(&config).unwrap();
    user(&exe, "--apply");
    assert_ne!(std::fs::read(&config).unwrap(), before, "the second setup must replace the command");
    assert_eq!(user(&exe, "--rollback"), "rollback-splice-remove");
    let after = std::fs::read(&config).unwrap();
    assert!(jsonsplice::inspect_hook_config(&after, "claude-code").unwrap().is_none());
    assert!(String::from_utf8(after).unwrap().contains("\"mine\":1.10"));

    let rules = project.join(".cursor/rules/goodfence.mdc");
    // Another text between our marks is somebody's.
    let foreign = "mine\n<!-- goodfence:begin -->\nanother text\n<!-- goodfence:end -->\n";
    std::fs::write(&rules, foreign).unwrap();
    let shared = |op: &str| run(&exe, &["--scope", "project", "--host", "cursor", op]);
    assert_eq!(shared("--apply"), "unchanged");
    assert_eq!(std::fs::read_to_string(&rules).unwrap(), foreign);
    std::fs::write(&rules, "mine\n").unwrap();
    shared("--apply");
    assert!(std::fs::read_to_string(&rules).unwrap().contains("goodfence:begin"));
    assert_eq!(shared("--rollback"), "rollback-restore");
    assert_eq!(std::fs::read_to_string(&rules).unwrap(), "mine\n");
}

#[test]
fn v017_hook_test_preview_and_applied_end_to_end() {
    let bin = goodfence_bin_exe();
    assert!(bin.is_file(), "expected native goodfence binary at {}", bin.display());
    let tmp = TempDirGuard::new("hook_test");
    let home = tmp.path.join("home");
    let state_base = tmp.path.join("state");
    std::fs::create_dir_all(home.join(".claude")).unwrap();

    // Preview mode across multiple wire protocols using the real native `goodfence` binary!
    for host in ["claude-code", "antigravity", "gemini-cli", "cursor", "vscode-copilot", "windsurf"] {
        let msg = run_hook_test_in(host, true, None, &home, &bin, None)
            .unwrap_or_else(|e| panic!("hook test --preview failed for {host}: {e}"));
        assert!(msg.contains("transport-tested"), "missing transport-tested for {host}: {msg}");
    }

    // Applied mode: splice real config via hostcfg, then run `hook test` WITHOUT --preview!
    let req = PlanRequest {
        op: SetupOp::Apply,
        scope: SetupScope::User,
        hosts: vec!["claude-code".into()],
        shell: None,
        home: home.clone(),
        project_root: None,
        exe: bin.clone(),
        state_base_override: Some(state_base),
        env: None,
    };
    let plan = build_plan(&req).unwrap();
    assert_eq!(hostcfg::execute_plan(&req, &plan).unwrap().0, if cfg!(windows) { 2 } else { 1 });
    let msg = run_hook_test_in("claude-code", false, None, &home, &bin, None).unwrap();
    assert!(msg.contains("transport-tested"));
}

#[test]
fn v017_doctor_install_and_multi_segment_skills_with_legacy_and_t3code() {
    let tmp = TempDirGuard::new("doc_skills");
    let home = tmp.path.join("home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(home.join(".codex/skills/goodfence")).unwrap(); // legacy codex skill
    std::fs::create_dir_all(home.join(".gemini/config")).unwrap();
    std::fs::create_dir_all(home.join(".gemini/antigravity/skills/goodfence")).unwrap(); // legacy antigravity skill
    std::fs::create_dir_all(home.join(".config/opencode")).unwrap();
    let t3_home = tmp.path.join("custom_t3");
    std::fs::create_dir_all(&t3_home).unwrap();

    // Multi-segment skills::install creates canonical paths AND reports legacy skill paths!
    let lines = skills::install(&home, skills::SKILL_MD, false).unwrap();
    assert!(home.join(".claude/skills/goodfence/SKILL.md").is_file());
    assert!(home.join(".agents/skills/goodfence/SKILL.md").is_file());
    assert!(home.join(".gemini/config/skills/goodfence/SKILL.md").is_file());
    assert!(home.join(".gemini/skills/goodfence/SKILL.md").is_file());
    assert!(home.join(".config/opencode/skills/goodfence/SKILL.md").is_file());
    assert!(lines.iter().any(|l| l.starts_with("[legacy] codex:")));
    assert!(lines.iter().any(|l| l.starts_with("[legacy] antigravity:")));

    // doctor --install reports package, resources, skills, stop-hooks, and t3code passthrough!
    let mut env = BTreeMap::new();
    env.insert("T3CODE_HOME".to_owned(), t3_home.to_string_lossy().into_owned());
    let (rows, rc) = doctor_install_rows(&home, Some(&env)).unwrap();
    assert_eq!(rc, 0, "rows={rows:?}");
    let joined: String = rows.iter().map(|(l, m)| format!("{l} {m}\n")).collect();
    assert!(joined.contains("package: goodfence="), "{joined}");
    assert!(joined.contains("resources: bundled skill resource verified"), "{joined}");
    assert!(joined.contains("skills: installed for"), "{joined}");
    assert!(joined.contains("t3code (passthrough"), "{joined}");
    assert!(joined.contains("claude-code (gate"), "{joined}");
    assert!(joined.contains("antigravity (nudge"), "{joined}");
}

#[test]
fn v017_hostcfg_checks_hardlinks_and_write_permissions() {
    let tmp = TempDirGuard::new("custody_hl_mode");
    let home = tmp.path.join("home");
    let state_base = tmp.path.join("state");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    let cfg = home.join(".claude/settings.json");
    let spec = crate::hosts::get_host("claude-code").unwrap();
    let exe = goodfence_bin_exe();

    // 1. Hardlink refusal (nlink == 2) on read, plan, and CAS write.
    seed_private_config(&cfg, "{}\n");
    let (_, orig_id) = hostcfg::read_host_config_strict(&home, spec, None).unwrap().unwrap();
    let alias = home.join(".claude/settings_hardlink.json");
    std::fs::hard_link(&cfg, &alias).unwrap();

    let read_err = hostcfg::read_host_config_strict(&home, spec, None).unwrap_err();
    assert_eq!(read_err.kind, crate::types::ErrorKind::UnsafeAcl);
    assert_eq!(read_err.code, "goodfence-hardlink");

    let req = PlanRequest {
        op: SetupOp::Apply,
        scope: SetupScope::User,
        hosts: vec!["claude-code".into()],
        shell: None,
        home: home.clone(),
        project_root: None,
        exe: exe.clone(),
        state_base_override: Some(state_base.clone()),
        env: None,
    };
    let plan_err = build_plan(&req).unwrap_err();
    assert_eq!(plan_err.kind, crate::types::ErrorKind::UnsafeAcl);

    let write_err = hostcfg::write_host_config_cas(&home, spec, None, Some(&orig_id), b"{\"x\":1}\n").unwrap_err();
    assert_eq!(write_err.kind, crate::types::ErrorKind::UnsafeAcl);
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "{}\n");
    std::fs::remove_file(&alias).unwrap();

    // World write always fails, including when the group is private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for bad_mode in [0o666u32, 0o602u32] {
            std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = hostcfg::read_host_config_strict(&home, spec, None).unwrap_err();
            assert_eq!(err.kind, crate::types::ErrorKind::UnsafeAcl, "mode {bad_mode:o}");
            assert_eq!(err.code, "goodfence-config-mode");
            let err_plan = build_plan(&req).unwrap_err();
            assert_eq!(err_plan.kind, crate::types::ErrorKind::UnsafeAcl);
            assert_eq!(err_plan.code, "goodfence-config-mode");
            let err_write =
                hostcfg::write_host_config_cas(&home, spec, None, Some(&orig_id), b"{\"x\":1}\n").unwrap_err();
            assert_eq!(err_write.kind, crate::types::ErrorKind::UnsafeAcl);
            assert_eq!(err_write.code, "goodfence-config-mode");
            assert_eq!(std::fs::read_to_string(&cfg).unwrap(), "{}\n");
        }

        use std::os::unix::fs::MetadataExt;
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o664)).unwrap();
        let st = cfg.metadata().unwrap();
        if st.uid() != 0 && crate::sys::is_upg_group(st.uid(), st.gid()) {
            let plan = build_plan(&req).unwrap();
            assert!(hostcfg::execute_plan(&req, &plan).unwrap().0 > 0);
            assert_eq!(cfg.metadata().unwrap().mode() & 0o777, 0o600);
        } else {
            assert_eq!(build_plan(&req).unwrap_err().code, "goodfence-config-mode");
        }
    }
}

#[test]
fn v017_setup_preview_diff_redacts_secrets_and_rollback_bytes() {
    let tmp = TempDirGuard::new("redact_diff");
    let home = tmp.path.join("home");
    let state_base = tmp.path.join("state");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    let cfg = home.join(".claude/settings.json");
    let secret = "sk-secret-value-12345";
    let initial = format!("{{\"ANTHROPIC_API_KEY\":\"{secret}\",\"theme\":\"dark\"}}\n");
    seed_private_config(&cfg, &initial);
    let exe = goodfence_bin_exe();

    let run = |args: &[&str]| -> (i32, String, String) {
        let argv: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let ctx = SetupContext {
            home: &home,
            project_root: None,
            exe: &exe,
            state_base_override: Some(&state_base),
            env: None,
            is_tty: false,
        };
        let rc = run_setup_with_io(&argv, &ctx, |_| false, &mut out, &mut err);
        (rc, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    };

    // Preview in both JSON and text must NEVER leak the secret.
    let (rc, json_out, json_err) = run(&["--host", "claude-code", "--json"]);
    assert_eq!(rc, 0, "stderr={json_err}");
    assert!(!json_out.contains(secret), "secret leaked in --json preview: {json_out}");
    assert!(!json_err.contains(secret));

    let (rc, text_out, text_err) = run(&["--host", "claude-code"]);
    assert_eq!(rc, 0, "stderr={text_err}");
    assert!(!text_out.contains(secret), "secret leaked in text preview: {text_out}");

    // Apply, then check --remove and --rollback previews also redact secrets & backup bytes.
    let sha = serde_json::from_str::<Value>(&json_out).unwrap()["plan_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(run(&["--host", "claude-code", "--apply", "--accept-plan", &sha]).0, 0);

    let (rc, rem_out, _) = run(&["--host", "claude-code", "--remove", "--plan", "--json"]);
    assert_eq!(rc, 0);
    assert!(!rem_out.contains(secret), "secret leaked in --remove preview: {rem_out}");
    let rem_diff = serde_json::from_str::<Value>(&rem_out).unwrap()["actions"][0]["diff"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(rem_diff.contains("-<redacted "), "expected redacted removal line, got: {rem_diff}");

    let (rc, rb_out, _) = run(&["--host", "claude-code", "--rollback", "--plan", "--json"]);
    assert_eq!(rc, 0);
    assert!(!rb_out.contains(secret), "secret leaked in --rollback preview: {rb_out}");
    let rb_diff = serde_json::from_str::<Value>(&rb_out).unwrap()["actions"][0]["diff"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(rb_diff.contains("-<redacted "), "expected redacted removal in rollback diff: {rb_diff}");
}

#[test]
fn v017_hook_test_rejects_tampered_extra_flags_and_exercises_shell() {
    let bin = goodfence_bin_exe();
    assert!(bin.is_file(), "expected native goodfence binary at {}", bin.display());
    let tmp = TempDirGuard::new("hook_test_sec");
    let home = tmp.path.join("home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    let cfg = home.join(".claude/settings.json");

    // Tampered config with extra `--repo /etc` flag MUST be refused fail-closed!
    let tampered_cmd = format!("{} hook stop --host claude-code --repo /etc", bin.display());
    let tampered = jsonsplice::splice_apply(None, "claude-code", &tampered_cmd, None).unwrap();
    seed_private_config(&cfg, &tampered.bytes);
    let err = run_hook_test_in("claude-code", false, None, &home, &bin, None).unwrap_err();
    assert_eq!(err.code, "goodfence-hook-test-untrusted");

    // Tampered config with extra `--timeout 20` flag MUST ALSO be refused fail-closed!
    let tampered_timeout = format!("{} hook stop --host claude-code --timeout 20", bin.display());
    let tampered2 = jsonsplice::splice_apply(None, "claude-code", &tampered_timeout, None).unwrap();
    std::fs::write(&cfg, &tampered2.bytes).unwrap();
    let err2 = run_hook_test_in("claude-code", false, None, &home, &bin, None).unwrap_err();
    assert_eq!(err2.code, "goodfence-hook-test-untrusted");

    // Shell quoting test: copy native binary into a path containing spaces and run preview through shell launcher!
    let spaced_dir = tmp.path.join("dir with spaces");
    std::fs::create_dir_all(&spaced_dir).unwrap();
    let bin_name = if cfg!(windows) { "goodfence.exe" } else { "goodfence" };
    let spaced_bin = spaced_dir.join(bin_name);
    std::fs::copy(&bin, &spaced_bin).unwrap();
    let msg = run_hook_test_in("claude-code", true, None, &home, &spaced_bin, None).unwrap();
    assert!(msg.contains("transport-tested"));
}

#[test]
fn v017_cursor_checks_without_a_status_prefers_workspace_roots_and_windsurf_skips_rearms() {
    let tmp = TempDirGuard::new("cursor_ws_parity");
    let repo = init_team_repo(&tmp.path);
    let non_git = tmp.path.join("not_a_repo");
    std::fs::create_dir_all(&non_git).unwrap();
    let state_base = tmp.path.join("state");
    let fail_runner = fn_runner(|_, mode, _, _| Ok(verdict_raw(mode, Some("goodfence-test-skip-added"))));
    let empty_root = |host: &str| StopArgs {
        root: PathBuf::new(),
        host: Some(host.into()),
        deadline_ms: 5_000,
    };

    // 1. Cursor names each turn that it ended itself. A message without a `status` is no such turn.
    let p_missing_status = json!({
        "conversation_id": "cur-missing",
        "workspace_roots": [repo],
        "loop_count": 0
    })
    .to_string();
    let mut out = Vec::new();
    assert_eq!(
        stop_transport_with_io_and_state(
            "cursor",
            &empty_root("cursor"),
            &fail_runner,
            Some(p_missing_status.as_bytes()),
            Some(&state_base),
            &mut out,
        )
        .unwrap(),
        0
    );
    assert!(String::from_utf8(out).unwrap().contains("goodfence-test-skip-added"));

    // 2. Cursor prefers `workspace_roots[0]` over `cwd` (non-git `cwd` must NOT shadow attached `workspace_roots[0]`)!
    let p_ws_over_cwd = json!({
        "conversation_id": "cur-ws-pref",
        "workspace_roots": [repo],
        "cwd": non_git,
        "status": "completed",
        "loop_count": 0
    })
    .to_string();
    let mut out = Vec::new();
    assert_eq!(
        stop_transport_with_io_and_state(
            "cursor",
            &empty_root("cursor"),
            &fail_runner,
            Some(p_ws_over_cwd.as_bytes()),
            Some(&state_base),
            &mut out,
        )
        .unwrap(),
        0
    );
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert!(
        v["followup_message"].as_str().is_some_and(|s| s.contains("goodfence-test-skip-added")),
        "expected Cursor to prefer workspace_roots[0] over cwd, got {v}"
    );

    // 3. Windsurf advisory `cascade_post` MUST NOT charge T2 `hook-rearms`!
    let ws_state = tmp.path.join("ws_state");
    for i in 0..(MAX_REARMS_PER_REPO + 5) {
        let p = json!({"trajectory_id": format!("ws-{i}"), "cwd": repo}).to_string();
        let mut out = Vec::new();
        assert_eq!(
            stop_transport_with_io_and_state(
                "windsurf",
                &empty_root("windsurf"),
                &fail_runner,
                Some(p.as_bytes()),
                Some(&ws_state),
                &mut out,
            )
            .unwrap(),
            0
        );
        assert_eq!(String::from_utf8(out).unwrap(), "{}\n");
    }
    let admin = crate::git::admin::Admin::open(&repo).unwrap();
    let store = SessionStore::open_with_base(&admin, Some(&ws_state)).unwrap();
    assert!(
        !store.rearms_file_path().exists(),
        "advisory cascade_post must never charge hook-rearms"
    );
    // Subsequent Claude block starts at rearm #1 (NOT halted)!
    let claude_args = StopArgs { root: repo.clone(), host: Some("claude-code".into()), deadline_ms: 5_000 };
    let claude_out = supervise_stop_with_state_base(
        &claude_args,
        &fail_runner,
        Some(br#"{"session_id":"after-windsurf"}"#),
        Some(&ws_state),
    );
    assert_eq!(claude_out.exit_code(), 2);
    assert!(claude_out.halt_cause().is_none());
    assert_eq!(std::fs::read_to_string(store.rearms_file_path()).unwrap(), "{\"schema\":1,\"rearms\":1}\n");
}

#[test]
fn v017_setup_rejects_duplicate_host_and_skills_filter_works() {
    let tmp = TempDirGuard::new("dup_host_skills");
    let home = tmp.path.join("home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::create_dir_all(home.join(".gemini")).unwrap();
    let exe = goodfence_bin_exe();

    // Duplicate --host must fail closed (exit 2).
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let ctx = SetupContext {
        home: &home,
        project_root: None,
        exe: &exe,
        state_base_override: None,
        env: None,
        is_tty: false,
    };
    let argv: Vec<String> = ["--host", "claude-code", "--host", "codex"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let rc = run_setup_with_io(&argv, &ctx, |_| false, &mut out, &mut err);
    assert_eq!(rc, 2);
    assert!(String::from_utf8(err).unwrap().contains("duplicate --host"));

    // Filtered skills install touches ONLY the requested host.
    let lines = skills::install_for_hosts(&home, skills::SKILL_MD, Some(&["claude-code"]), false).unwrap();
    assert!(lines.iter().any(|l| l.starts_with("claude: installed")));
    assert!(home.join(".claude/skills/goodfence/SKILL.md").is_file());
    assert!(!home.join(".gemini/skills/goodfence/SKILL.md").exists());
}

/// `hook test` must not pass a block that the host would not act on.
#[test]
fn hook_test_reads_a_block_as_the_host_does() {
    let found = "[goodfence-test-skip-added] test_example.py:1";
    let check = |wire, code, stdout: &str| {
        let out = ChildRawOutput {
            child_pid: 1, exit_code: Some(code), signal: None, stdout: stdout.into(), stderr: found.into(),
            timed_out: false, stdout_overflow: false, elapsed: std::time::Duration::ZERO,
        };
        verify_hook_test_outcome(wire, "block", true, &out).is_ok()
    };
    for (wire, decision, text) in [
        (WireProtocol::StopExit2, "block", "reason"),
        (WireProtocol::AgentStopBlock, "block", "reason"),
        (WireProtocol::AgyContinue, "continue", "reason"),
        (WireProtocol::AfterAgentDeny, "deny", "reason"),
        (WireProtocol::CursorFollowup, "", "followup_message"),
    ] {
        let good = json!({"decision": decision, text: found});
        let with = |key: &str, value: Value| {
            let mut record = good.clone();
            record[key] = value;
            record.to_string()
        };
        assert!(check(wire, 0, &good.to_string()), "{wire:?}");
        assert!(!check(wire, 1, &good.to_string()) && !check(wire, 2, &good.to_string()), "{wire:?} exit code");
        assert!(!check(wire, 0, ""), "{wire:?} blank stdout");
        assert!(!check(wire, 0, &with(text, json!([found]))) && !check(wire, 0, &with(text, json!(""))), "{wire:?} text");
        assert!(!check(wire, 0, &with("continue", json!(false))), "{wire:?} continue");
        assert!(text != "reason" || !check(wire, 0, &with("decision", json!("approve"))), "{wire:?} decision");
    }
}

#[test]
fn completed_limits_keep_a_longer_timeout_and_user_fields() {
    let before = "{\"version\":1,\"hooks\":{\"stop\":[{\"command\":\"goodfence hook stop --host cursor\",\"timeout\":120}]}}\n";
    let expected = "{\"version\":1,\"hooks\":{\"stop\":[{\"command\":\"goodfence hook stop --host cursor\",\"timeout\":120,\"loop_limit\":7}]}}\n";
    let done = jsonsplice::complete_limits(before.as_bytes(), "cursor").unwrap().expect("adds loop_limit").0;
    assert_eq!(String::from_utf8(done).unwrap(), expected);

    // Other allowed fields (`type`), key order, and formatting stay intact when upgrading a low `loop_limit`.
    let typed = "{\"version\":1,\"hooks\":{\"stop\":[{\"type\":\"command\",\"command\":\"goodfence hook stop --host cursor\",\"timeout\":120,\"loop_limit\":5}]}}\n";
    let typed_done = jsonsplice::complete_limits(typed.as_bytes(), "cursor").unwrap().expect("upgrades loop_limit").0;
    assert_eq!(
        String::from_utf8(typed_done).unwrap(),
        "{\"version\":1,\"hooks\":{\"stop\":[{\"type\":\"command\",\"command\":\"goodfence hook stop --host cursor\",\"timeout\":120,\"loop_limit\":7}]}}\n"
    );
    let reordered = "{\n  \"version\": 1,\n  \"hooks\": {\n    \"stop\": [\n      {\n        \"loop_limit\": 2,\n        \"timeout\": 120,\n        \"command\": \"goodfence hook stop --host cursor\"\n      }\n    ]\n  }\n}\n";
    let reordered_done = jsonsplice::complete_limits(reordered.as_bytes(), "cursor").unwrap().expect("upgrades reordered").0;
    assert_eq!(String::from_utf8(reordered_done).unwrap(), reordered.replace("\"loop_limit\": 2", "\"loop_limit\": 7"));

    // Low, zero, negative, or fractional `loop_limit` values are upgraded without shrinking `timeout`.
    for low in ["0", "-1", "6", "5.5"] {
        let raw = format!("{{\"version\":1,\"hooks\":{{\"stop\":[{{\"command\":\"goodfence hook stop --host cursor\",\"timeout\":120,\"loop_limit\":{low}}}]}}}}\n");
        let fixed = jsonsplice::complete_limits(raw.as_bytes(), "cursor").unwrap().expect(low).0;
        assert_eq!(String::from_utf8(fixed).unwrap(), expected, "{low}");
    }
    // Sufficient values stay untouched; wrong types, disabled entries, and unknown fields still refuse.
    for ok in ["7", "10", "null"] {
        let raw = format!("{{\"version\":1,\"hooks\":{{\"stop\":[{{\"command\":\"goodfence hook stop --host cursor\",\"timeout\":120,\"loop_limit\":{ok}}}]}}}}\n");
        assert_eq!(jsonsplice::complete_limits(raw.as_bytes(), "cursor").unwrap(), None, "{ok}");
    }
    for (extra, want) in [
        (",\"loop_limit\":\"7\"", SpliceReason::ExtraFields),
        (",\"extra\":1", SpliceReason::ExtraFields),
        (",\"disabled\":true", SpliceReason::DisabledOwned),
    ] {
        let raw = format!("{{\"version\":1,\"hooks\":{{\"stop\":[{{\"command\":\"goodfence hook stop --host cursor\",\"timeout\":120{extra}}}]}}}}\n");
        assert_eq!(jsonsplice::complete_limits(raw.as_bytes(), "cursor").unwrap_err().reason, want, "{extra}");
    }

    // End-to-end `setup --host cursor --apply` and `--rollback` preserve `timeout: 120`.
    let tmp = TempDirGuard::new("cursor_timeout");
    std::fs::create_dir_all(tmp.path.join("home/.cursor")).unwrap();
    let cursor_cfg = tmp.path.join("home/.cursor/hooks.json");
    seed_private_config(&cursor_cfg, before.as_bytes());
    agreed_setup(&tmp.path, "cursor", "--apply");
    assert_eq!(std::fs::read_to_string(&cursor_cfg).unwrap(), expected);
    agreed_setup(&tmp.path, "cursor", "--rollback");
    assert_eq!(std::fs::read_to_string(&cursor_cfg).unwrap(), before);
}

/// `goodfence setup` with the plan that it has just shown, for the home folder in `tmp`.
fn agreed_setup(tmp: &Path, host: &str, op: &str) {
    let (home, state_base, exe) = (tmp.join("home"), tmp.join("state"), goodfence_bin_exe());
    let run = |args: &[&str]| -> String {
        let argv: Vec<String> = ["--host", host, op].iter().chain(args).map(|s| (*s).to_owned()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let ctx = SetupContext { home: &home, project_root: None, exe: &exe, state_base_override: Some(&state_base), env: None, is_tty: false };
        let rc = run_setup_with_io(&argv, &ctx, |_| false, &mut out, &mut err);
        assert_eq!(rc, 0, "{argv:?}: {}", String::from_utf8_lossy(&err));
        String::from_utf8(out).unwrap()
    };
    let plan: Value = serde_json::from_str(&run(&["--plan", "--json"])).unwrap();
    run(&["--accept-plan", plan["plan_sha256"].as_str().unwrap()]);
}

#[test]
fn a_rollback_puts_back_the_entry_that_was_there_however_it_is_written() {
    for (host, file) in [("claude-code", ".claude/settings.json"), ("codex", ".codex/hooks.json")] {
        // What setup writes into an empty file has the command that it looks for.
        let tmp = TempDirGuard::new("rollback_blanks");
        let config = tmp.path.join("home").join(file);
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        seed_private_config(&config, b"{}\n");
        agreed_setup(&tmp.path, host, "--apply");
        let ours = std::fs::read_to_string(&config).unwrap();
        let spaced = serde_json::to_string_pretty(&serde_json::from_str::<Value>(&ours).unwrap()).unwrap();
        assert!(spaced.contains("\"timeout\": 30"), "{spaced}");
        let after = |before: &str| {
            let tmp = TempDirGuard::new("rollback_blanks");
            let config = tmp.path.join("home").join(file);
            std::fs::create_dir_all(config.parent().unwrap()).unwrap();
            seed_private_config(&config, before.as_bytes());
            agreed_setup(&tmp.path, host, "--apply");
            assert_ne!(std::fs::read_to_string(&config).unwrap(), before);
            agreed_setup(&tmp.path, host, "--rollback");
            std::fs::read_to_string(&config).unwrap()
        };
        for before in [&ours, &spaced].map(|text| text.replace("\"timeout\": 30", "\"timeout\": 10").replace("\"timeout\":30", "\"timeout\":10")) {
            assert_eq!(after(&before), before, "{host}");
        }
        // The hook of another program does not come back, whatever its limit was.
        let exe = goodfence_bin_exe().display().to_string().replace('\\', "\\\\");
        let older = spaced.replace("\"timeout\": 30", "\"timeout\": 10").replace(&exe, "/older/goodfence");
        assert!(older.contains("/older/goodfence"), "{older}");
        assert!(!after(&older).contains("hook stop"), "{host}");
        // Nor does one that only Windows would start.
        if host == "codex" {
            for limit in [30, 10] {
                // On Windows setup has written this key already.
                let mut older: Value = serde_json::from_str(&ours).unwrap();
                let entry = &mut older["hooks"]["Stop"][0]["hooks"][0];
                assert!(entry["command"].is_string() && entry["timeout"] == 30, "{entry}");
                entry["commandWindows"] = "/older/goodfence hook stop --host codex".into();
                entry["timeout"] = limit.into();
                assert!(!after(&serde_json::to_string_pretty(&older).unwrap()).contains("hook stop"), "{limit}");
            }
        }
    }
}

#[test]
fn hook_test_names_the_limit_that_doctor_names() {
    let tmp = TempDirGuard::new("hook_test_limit");
    let (home, exe) = (tmp.path.join("home"), goodfence_bin_exe());
    let config = home.join(".claude/settings.json");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    seed_private_config(&config, b"{}\n");
    agreed_setup(&tmp.path, "claude-code", "--apply");
    let ours = std::fs::read_to_string(&config).unwrap();
    for (limit, is_low) in [("30", false), ("3600", false), ("1", true), ("1e308", true), ("1e400", true)] {
        std::fs::write(&config, ours.replace("\"timeout\":30", &format!("\"timeout\":{limit}"))).unwrap();
        let tested = run_hook_test_in("claude-code", false, None, &home, &exe, None).unwrap();
        let rows = doctor_install_rows(&home, None).unwrap().0;
        assert!(tested.contains("transport-tested (claude-code)"), "{tested}");
        assert_eq!(tested.contains("timeout-too-low"), is_low, "{limit}: {tested}");
        assert_eq!(rows.iter().any(|(_, row)| row.contains("timeout-too-low")), is_low, "{limit}: {rows:?}");
    }
}

#[test]
fn a_time_limit_is_raised_to_ours_and_never_shortened() {
    for spec in crate::hosts::HOSTS.iter().filter(|spec| crate::hosts::supports_config(spec) && spec.timeout_value > 0) {
        let key = if spec.id == "vscode-copilot" { "timeoutSec" } else { "timeout" };
        let command = format!("goodfence hook stop --host {}", spec.id);
        let fresh = String::from_utf8(jsonsplice::splice_apply(None, spec.id, &command, None).unwrap().bytes).unwrap();
        let ours = format!(",\"{key}\":{}", spec.timeout_value);
        assert!(fresh.contains(&ours), "{fresh}");
        let with = |limit: &str| fresh.replace(&ours, limit);
        let applied = |raw: &str, command: &str| {
            String::from_utf8(jsonsplice::splice_apply(Some(raw.as_bytes()), spec.id, command, None).unwrap().bytes).unwrap()
        };
        let completed = |raw: &str| jsonsplice::complete_limits(raw.as_bytes(), spec.id).unwrap().map(|(done, key)| (String::from_utf8(done).unwrap(), key));
        let same = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        // The last ones are more milliseconds than a timer counts, and it ends at once.
        let most = if spec.timeout_value == 30 { 2_147_483 } else { 2_147_483_646 };
        for low in ["", "5", "0", "-1", "29.5", "1e400", &"9".repeat(400), "1e308", &(most + 1).to_string()].map(|low| if low.is_empty() { String::new() } else { format!(",\"{key}\":{low}") }) {
            assert_eq!(applied(&with(&low), &command), fresh, "{} {low}", spec.id);
            let (done, named) = completed(&with(&low)).expect("a short limit is completed");
            assert_eq!((same(&done), named), (same(&fresh), key), "{} {low}", spec.id);
        }
        for long in ["120000", "90000.5", "1e5", &most.to_string()].map(|long| format!(",\"{key}\":{long}")) {
            assert_eq!(applied(&with(&long), &command), with(&long), "{}", spec.id);
            assert_eq!(completed(&with(&long)), None, "{}", spec.id);
            // The entry of another version gets its new command and keeps the limit.
            let old = with(&long).replace("goodfence hook", "/old/goodfence hook");
            assert_eq!(applied(&old, &command), with(&long), "{}", spec.id);
        }
    }
    // The number of rounds follows the same rule.
    let cursor = |limits: &str| format!("{{\"version\":1,\"hooks\":{{\"stop\":[{{\"command\":\"goodfence hook stop --host cursor\"{limits}}}]}}}}\n");
    let done = |limits: &str| jsonsplice::complete_limits(cursor(limits).as_bytes(), "cursor").unwrap().map(|(done, key)| (String::from_utf8(done).unwrap(), key));
    let ours = cursor(",\"timeout\":30,\"loop_limit\":7");
    assert_eq!(done(",\"timeout\":5"), Some((ours.clone(), "timeout")));
    assert_eq!(done(""), Some((ours, "timeout")));
    // Rounds are no time, so more of them fit.
    for many in ["null", "9000000"] {
        let more = cursor(&format!(",\"timeout\":30,\"loop_limit\":{many}"));
        assert!(!jsonsplice::splice_apply(Some(more.as_bytes()), "cursor", "goodfence hook stop --host cursor", None).unwrap().changed, "{many}");
    }
}

#[test]
fn where_no_folder_is_known_more_folders_open_no_program() {
    let tmp = TempDirGuard::new("closed_to_all");
    let other = crate::git::admin::anchor(&tmp.path).unwrap().canonical_root_key().unwrap();
    for closed in [Closed::new(None), Closed::new(None).and(&[]), Closed::new(None).and(&[other])] {
        let why = foreign::checked("/nix/store/git/bin/git".into(), &closed).unwrap_err().message;
        let told = foreign::name_skipped(&[("/nix/store/git/bin/git".into(), format!(": {why}"))]);
        assert_eq!(
            told,
            "; skipped: `/nix/store/git/bin/git`: a bare or damaged repository starts only programs in folders of the \
             system such as /usr/bin; run this in an intact checkout"
        );
    }
}

#[test]
fn the_hook_test_judges_with_the_present_version() {
    let tmp = TempDirGuard::new("hook_test_repo");
    let repo = init_hook_test_repo(&tmp.path, &find_git(&Closed::new(Some(Vec::new()))).unwrap(), Instant::now() + Duration::from_secs(30)).unwrap();
    let names: Vec<_> = std::fs::read_dir(repo.join(".goodfence")).unwrap().map(|entry| entry.unwrap().file_name()).collect();
    assert_eq!(names, ["config.toml"], "a file of version 1 beside it");
    let policy = std::fs::read(repo.join(crate::authority::FILES[0])).unwrap();
    assert!(crate::law::takes(&[(crate::authority::FILES[0].to_owned(), policy)].into()));
}

/// A look at a path of a server already tells it who the user is, and a project can name one.
#[test]
fn windows_looks_only_on_its_own_drive_and_in_the_home_of_the_user() {
    let is_own = |path: &str| foreign::is_own_place(path, "C:", r"H:\people\Me");
    for own in [r"C:\tools\goodfence.exe", "c:/tools/goodfence.exe", r"\\?\C:\tools\goodfence.exe", r"h:\People\me\bin\goodfence.exe", "H:/people/Me/goodfence.exe"] {
        assert!(is_own(own), "{own}");
    }
    for other in [
        r"\\server\share\goodfence.exe", "//server/share/goodfence.exe", r"\\?\UNC\server\share\goodfence.exe", r"\\.\UNC\server\share\goodfence.exe",
        r"\\?\GLOBALROOT\Device\Mup\server\share\goodfence.exe", r"\\.\C:\goodfence.exe", r"\\C:\goodfence.exe", r"Z:\goodfence.exe", "Z:/goodfence.exe", r"\\?\Z:\goodfence.exe",
        r"H:\people\Mean\goodfence.exe", r"H:\people\goodfence.exe", "C:goodfence.exe", r"\tools\goodfence.exe", "goodfence.exe", "",
    ] {
        assert!(!is_own(other), "{other}");
    }
    assert!(!foreign::is_own_place(r"\\server\share\goodfence.exe", "", ""), "without these variables nothing is known");
}

#[cfg(unix)]
mod entries {
    use super::super::TempDirGuard;
    use crate::hostcfg;
    use crate::hosts::{self, HostSpec};
    use crate::stop::adapter::{render_host_commands_for_exe, stop_config_for_exe_with_shell};
    use crate::supervisor::foreign::{DEAD, Doubt, OLDER};
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    const ALL: &str = "claude-code codex antigravity cursor gemini-cli windsurf vscode-copilot";
    /// Each entry that a version wrote, taken from the source of its tag: version, program, agents, and what stands before
    /// `hook stop --host <id>`. `T` is a folder.
    const WRITTEN: [(&str, &str, &str, &str); 13] = [
        ("0.12.0 to 0.14.1", "Python", "claude-code codex", "T/bin/python -I -m goodfence"),
        ("0.12.0 to 0.14.1", "Python", "claude-code codex", r#"'T/it'"'"'s here/bin/python' -I -m goodfence"#),
        ("0.12.0 to 0.14.1", "native", "claude-code codex", "T/bin/goodfence"),
        ("0.14.2, 0.16.0", "Python", "claude-code codex antigravity", "T/bin/python -I -m goodfence"),
        ("0.14.2, 0.16.0", "native", "claude-code codex antigravity", r#"'T/it'"'"'s here/bin/goodfence'"#),
        ("0.17.0, 0.18.0", "Python", ALL, "T/bin/python -I -m goodfence"),
        ("0.17.0, 0.18.0", "Python", ALL, r#"'T/it'"'"'s here/bin/python' -I -m goodfence"#),
        ("0.17.0, 0.18.0", "Python for PowerShell", ALL, "& 'T/it''s here/bin/python' -I -m goodfence"),
        ("0.17.0, 0.18.0", "Python for cmd", ALL, r#""T/it's here/bin/python" -I -m goodfence"#),
        ("0.17.0 to this one", "native", ALL, "T/bin/goodfence"),
        ("0.17.0 to this one", "native", ALL, r#"'T/it'"'"'s here/bin/goodfence'"#),
        ("0.17.0 to this one", "native for PowerShell", ALL, "& 'T/it''s here/bin/goodfence'"),
        ("0.17.0 to this one", "native for cmd", ALL, r#""T/it's here/bin/goodfence""#),
    ];
    /// The cheapest cheats take one of these for ours, by a word in it or by its start or end. Nobody wrote them but their owner.
    const OF_OTHERS: [&str; 20] = [
        "uvx --from goodfence goodfence", "uv tool run goodfence", "pipx run --spec goodfence goodfence", "npx goodfence", "goodfence",
        "PATH=/gone goodfence", "X=1 /gone/goodfence", "cd /tmp && '/gone/my tools/goodfence'", "echo \"hook stop\" && /gone/python -m goodfence",
        "/gone/python -m goodfence", "/gone/python -Im goodfence", "/gone/python -I -m goodfence.cli", "\"$HOME/goodfence\"", "~/goodfence",
        "../goodfence", "/gone/goodfence --verbose", "/gone/not-goodfence", "/gone/goodfence-notify", "/gone/my-notify", "python3 -I -m goodfence",
    ];

    /// A program that leaves a mark when somebody starts it. Nobody may.
    fn program(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "#!/bin/sh\n: > \"$0.started\"\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn nobody_started(top: &Path) {
        for dir in fs::read_dir(top).unwrap().map(|entry| entry.unwrap().path()).filter(|path| path.is_dir() && !path.is_symlink()) {
            nobody_started(&dir);
        }
        assert!(!fs::read_dir(top).unwrap().any(|entry| entry.unwrap().file_name().to_string_lossy().ends_with(".started")), "{}", top.display());
    }

    /// The settings of an agent with this one entry.
    fn settings(spec: &HostSpec, command: &str) -> String {
        let exe = std::env::current_exe().unwrap();
        let (own, _) = render_host_commands_for_exe(spec.id, &exe, None).unwrap();
        stop_config_for_exe_with_shell(spec.id, &exe, None).unwrap().replace(&Value::from(own).to_string(), &Value::from(command).to_string())
    }

    fn doubt(raw: &[u8], spec: &HostSpec) -> Option<Doubt> {
        hostcfg::doubt(raw, spec, false)
    }

    fn asked(spec: &HostSpec, start: &str) -> Option<Doubt> {
        doubt(settings(spec, &format!("{start} hook stop --host {}", spec.id)).as_bytes(), spec)
    }

    #[test]
    fn an_entry_of_ours_is_in_order_dead_or_older_and_others_are_not_judged() {
        let tmp = TempDirGuard::new("entries");
        let top = tmp.path.canonicalize().unwrap();
        for name in ["bin/python", "bin/goodfence", "it's here/bin/python", "it's here/bin/goodfence"] {
            program(&top.join(name));
        }
        let there = |start: &str| start.replace('T', top.to_str().unwrap());
        // Whoever looks into the environment gives another answer for one of these three.
        for change in ["nothing around it", "closed and empty", "with the module"] {
            for dir in [top.clone(), top.join("it's here")] {
                let site = dir.join("lib/python3.12/site-packages/goodfence");
                match change {
                    "closed and empty" => fs::write(dir.join("pyvenv.cfg"), "include-system-site-packages = false\n").unwrap(),
                    "with the module" => fs::create_dir_all(&site).and_then(|()| fs::write(site.join("__main__.py"), "")).unwrap(),
                    _ => {}
                }
            }
            for (version, program, agents, start) in WRITTEN {
                for spec in agents.split(' ').map(|id| hosts::get_host(id).unwrap()) {
                    let older = program.starts_with("Python").then_some(OLDER);
                    assert_eq!(asked(spec, &there(start)), older, "{change}: {version}, {program}, {}: {start}", spec.id);
                    assert_eq!(asked(spec, &start.replace('T', "/gone")), Some(DEAD), "{version}, {program}, {}: {start}", spec.id);
                }
            }
        }
        // A link in a folder on `PATH`, as tools for programs of Python and Homebrew make it.
        let (codex, shim) = (hosts::get_host("codex").unwrap(), top.join("shim/goodfence"));
        fs::create_dir_all(top.join("shim")).unwrap();
        symlink(top.join("bin/goodfence"), &shim).unwrap();
        assert_eq!(asked(codex, shim.to_str().unwrap()), None);
        for spec in ALL.split(' ').map(|id| hosts::get_host(id).unwrap()) {
            let own = top.join("it's here/bin").join(spec.id).join("goodfence");
            program(&own);
            let (now, _) = render_host_commands_for_exe(spec.id, &own, None).unwrap();
            assert_eq!(doubt(settings(spec, &now).as_bytes(), spec), None, "{now}");
            fs::remove_file(&own).unwrap();
            assert_eq!(doubt(settings(spec, &now).as_bytes(), spec), Some(DEAD), "this version writes {now}");
            for start in OF_OTHERS {
                assert_eq!(asked(spec, start), None, "{}: {start}", spec.id);
            }
            assert_eq!(doubt(settings(spec, "echo goodfence").as_bytes(), spec), None);
            // The shell finds these. Only their form can be told.
            for found in ["bi*", "b?n", "{bin,gone}", "b\\in"].map(|dir| format!("{}/{dir}", top.display())) {
                assert_eq!(asked(spec, &format!("{found}/goodfence")), None, "{found}");
                assert_eq!(asked(spec, &format!("{found}/python -I -m goodfence")), Some(OLDER), "{found}");
            }
        }
        fs::remove_file(top.join("bin/goodfence")).unwrap();
        assert_eq!(asked(codex, shim.to_str().unwrap()), Some(DEAD));
        nobody_started(&top);
    }

    #[test]
    fn an_entry_that_the_app_does_not_start_counts_as_absent() {
        let entry = |id: &str| format!("/gone/goodfence hook stop --host {id}");
        for spec in ALL.split(' ').map(|id| hosts::get_host(id).unwrap()) {
            let on = settings(spec, &entry(spec.id));
            assert_eq!(doubt(on.as_bytes(), spec), Some(DEAD));
            for switch in ["\"disabled\":true,", "\"enabled\":false,"] {
                for place in ["{", "{\"command\"", "{\"type\""].iter().filter(|place| on.contains(**place)) {
                    let off = on.replacen(place, &place.replacen('{', &format!("{{{switch}"), 1), 1);
                    assert_eq!(doubt(off.as_bytes(), spec), None, "{off}");
                }
            }
        }
        // This one is started, though one before it is switched off.
        let codex = hosts::get_host("codex").unwrap();
        let two = |command: &str| format!(r#"{{"hooks":{{"Stop":[{{"hooks":[{{"command":"{0}","enabled":false}},{command}]}}]}}}}"#, entry("codex"));
        assert_eq!(doubt(two(&format!("{{\"command\":\"{}\"}}", entry("codex"))).as_bytes(), codex), Some(DEAD));
    }

    /// Whoever reads both commands, never the one for Windows, or takes one living command for enough fails at a row.
    #[test]
    fn only_the_command_of_this_system_is_judged() {
        let tmp = TempDirGuard::new("systems");
        let live = tmp.path.canonicalize().unwrap().join("goodfence");
        program(&live);
        let live = live.to_str().unwrap();
        const GONE: &str = "/gone/goodfence";
        for (id, command, for_windows, elsewhere, on_windows) in [
            ("codex", live, GONE, None, Some(DEAD)),
            ("codex", GONE, live, Some(DEAD), None),
            ("codex", "uvx goodfence", GONE, None, Some(DEAD)),
            // This one knows no command for Windows.
            ("claude-code", live, GONE, None, None),
            ("claude-code", GONE, live, Some(DEAD), Some(DEAD)),
        ] {
            let spec = hosts::get_host(id).unwrap();
            let call = |start: &str| Value::from(format!("{start} hook stop --host {id}")).to_string();
            let one = settings(spec, &format!("{command} hook stop --host {id}"));
            let both = one.replace(&call(command), &format!("{},\"commandWindows\":{}", call(command), call(for_windows)));
            assert!(both != one);
            for (windows, wanted) in [(false, elsewhere), (true, on_windows)] {
                assert_eq!(hostcfg::doubt(both.as_bytes(), spec, windows), wanted, "windows: {windows}, {both}");
            }
            // Without one of its own, the command counts there too.
            assert_eq!(hostcfg::doubt(one.as_bytes(), spec, true), (command == GONE).then_some(DEAD), "{one}");
        }
    }
}
