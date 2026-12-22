#![forbid(unsafe_code)]
//! `goodfence setup`, `goodfence hook test`, and `goodfence doctor --install` native orchestration.

use crate::hostcfg::{
    PlanRequest, SetupOp, SetupPlan, SetupScope, build_plan, detect_hosts_with_env, execute_plan,
    read_host_config_strict, resolve_home_dir,
};
use crate::hosts::{self, WireProtocol};
use crate::jsonsplice;
use crate::skills;
use crate::stop::adapter::{
    render_host_commands_for_exe, stop_config_for_exe_with_shell, validate_config_host,
};
use crate::stop::safe_display_text;
use crate::supervisor::{
    ChildSpec, MAX_CHILD_STDERR_BYTES, MAX_CHILD_STDOUT_BYTES, run_child_with_deadline,
    run_child_with_stdin_and_deadline, verified_current_exe, verify_exe_path,
};
use crate::sys;
use crate::types::{ErrorKind, FenceError, FenceResult};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static HOOK_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupCliArgs {
    pub hosts: Vec<String>,
    pub scope: SetupScope,
    pub shell: Option<String>,
    pub op: SetupOp,
    pub mutate: bool,
    pub plan_only: bool,
    pub accept_plan: Option<String>,
    pub json: bool,
    pub root: Option<PathBuf>,
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_setup_args(args: &[String]) -> FenceResult<SetupCliArgs> {
    let mut hosts = Vec::new();
    let mut scope: Option<SetupScope> = None;
    let mut shell = None;
    let mut op: Option<SetupOp> = None;
    let mut plan_only = false;
    let mut accept_plan = None;
    let mut json_out = false;
    let mut root = None;

    let mut set_op = |next: SetupOp| -> FenceResult<()> {
        if op.is_some() {
            return Err(err(
                ErrorKind::UnsafeConfig,
                "goodfence-setup-args",
                "--apply, --remove, and --rollback are mutually exclusive",
            ));
        }
        op = Some(next);
        Ok(())
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--apply" => {
                set_op(SetupOp::Apply)?;
                i += 1;
            }
            "--remove" => {
                set_op(SetupOp::Remove)?;
                i += 1;
            }
            "--rollback" => {
                set_op(SetupOp::Rollback)?;
                i += 1;
            }
            "--plan" => {
                plan_only = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--yes" | "-y" => {
                return Err(err(
                    ErrorKind::UnsafeConfig,
                    "goodfence-setup-no-yes",
                    "--yes is not supported; run read-only first, then pass --accept-plan <64-hex> off-TTY",
                ));
            }
            "--host" => {
                if !hosts.is_empty() {
                    return Err(err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "duplicate --host"));
                }
                let val = args.get(i + 1).filter(|v| !v.is_empty() && !v.starts_with("--")).ok_or_else(|| {
                    err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "missing value for --host")
                })?;
                hosts.push(val.clone());
                i += 2;
            }
            "--scope" => {
                if scope.is_some() {
                    return Err(err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "duplicate --scope"));
                }
                let val = args.get(i + 1).map(String::as_str).ok_or_else(|| {
                    err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "missing value for --scope")
                })?;
                scope = Some(match val {
                    "user" => SetupScope::User,
                    "project" => SetupScope::Project,
                    _ => {
                        return Err(err(
                            ErrorKind::UnsafeConfig,
                            "goodfence-setup-args",
                            format!("expected --scope user|project, got `{val}`"),
                        ));
                    }
                });
                i += 2;
            }
            "--shell" => {
                if shell.is_some() {
                    return Err(err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "duplicate --shell"));
                }
                let val = args.get(i + 1).map(String::as_str).ok_or_else(|| {
                    err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "missing value for --shell")
                })?;
                if !matches!(val, "cmd" | "powershell" | "pwsh" | "git-bash") {
                    return Err(err(
                        ErrorKind::UnsafeConfig,
                        "goodfence-hook-shell",
                        "expected cmd, powershell, pwsh or git-bash",
                    ));
                }
                shell = Some(val.to_owned());
                i += 2;
            }
            "--accept-plan" => {
                if accept_plan.is_some() {
                    return Err(err(
                        ErrorKind::UnsafeConfig,
                        "goodfence-setup-args",
                        "duplicate --accept-plan",
                    ));
                }
                let val = args.get(i + 1).map(String::as_str).ok_or_else(|| {
                    err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "missing value for --accept-plan")
                })?;
                if !is_valid_sha256_hex(val) {
                    return Err(err(
                        ErrorKind::UnsafeConfig,
                        "goodfence-setup-accept-plan",
                        "--accept-plan requires a 64-character lowercase hex SHA-256 digest",
                    ));
                }
                accept_plan = Some(val.to_owned());
                i += 2;
            }
            "--root" => {
                if root.is_some() {
                    return Err(err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "duplicate --root"));
                }
                let val = args.get(i + 1).filter(|v| !v.is_empty() && !v.starts_with("--")).ok_or_else(|| {
                    err(ErrorKind::UnsafeConfig, "goodfence-setup-args", "missing value for --root")
                })?;
                root = Some(PathBuf::from(val));
                i += 2;
            }
            other => {
                return Err(err(
                    ErrorKind::UnsafeConfig,
                    "goodfence-setup-args",
                    format!("unsupported setup argument `{other}`"),
                ));
            }
        }
    }

    let mutate = op.is_some() && !plan_only;
    Ok(SetupCliArgs {
        hosts,
        scope: scope.unwrap_or(SetupScope::User),
        shell,
        op: op.unwrap_or(SetupOp::Apply),
        mutate,
        plan_only: !mutate,
        accept_plan,
        json: json_out,
        root,
    })
}

fn plan_to_json(plan: &SetupPlan, applied: Option<usize>) -> Value {
    let actions: Vec<Value> = plan
        .actions
        .iter()
        .map(|a| {
            json!({
                "host": a.host,
                "enforcement_class": a.enforcement_class,
                "kind": a.kind.as_str(),
                "path": a.path.to_string_lossy(),
                "existed": a.existed,
                "pre_sha256": a.pre_sha256,
                "post_sha256": a.post_sha256,
                "diff": a.diff,
                "note": a.note,
            })
        })
        .collect();
    json!({
        "schema": 1,
        "op": plan.op.as_str(),
        "scope": plan.scope.as_str(),
        "shell": plan.shell,
        "exe_identity": plan.exe_identity,
        "plan_sha256": plan.plan_sha256,
        "applied": applied,
        "actions": actions,
    })
}

fn format_plan_text(plan: &SetupPlan, applied: Option<usize>) -> String {
    let mut out = String::new();
    use std::fmt::Write as _;
    let _ = writeln!(
        out,
        "goodfence setup ({}, scope={}, shell={})",
        plan.op.as_str(),
        plan.scope.as_str(),
        plan.shell
    );
    if plan.actions.is_empty() {
        let _ = writeln!(out, "  no detected hosts for this scope (pass --host <id> to target a specific host)");
    }
    for action in &plan.actions {
        let path_disp = if action.path.as_os_str().is_empty() {
            "-".to_owned()
        } else {
            safe_display_text(&action.path.display().to_string())
        };
        let _ = writeln!(
            out,
            "  [{}:{}] {} -> {} ({})",
            action.host,
            action.enforcement_class,
            action.kind.as_str(),
            path_disp,
            safe_display_text(&action.note),
        );
        if !action.diff.is_empty() {
            out.push_str(&action.diff);
        }
    }
    let _ = writeln!(out, "plan-sha256: {}", plan.plan_sha256);
    if let Some(count) = applied {
        let _ = writeln!(out, "applied: {count}");
    }
    out
}

/// Explicit runtime context for `run_setup_with_io`.
pub struct SetupContext<'a> {
    pub home: &'a Path,
    pub project_root: Option<&'a Path>,
    pub exe: &'a Path,
    pub state_base_override: Option<&'a Path>,
    pub env: Option<&'a BTreeMap<String, String>>,
    pub is_tty: bool,
}

/// Testable setup runner with explicit home, exe, state override, TTY flag, and output writers.
pub fn run_setup_with_io<W: Write, E: Write>(
    args: &[String],
    ctx: &SetupContext<'_>,
    tty_prompt: impl FnOnce(&str) -> bool,
    stdout: &mut W,
    stderr: &mut E,
) -> i32 {
    let parsed = match parse_setup_args(args) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(stderr, "goodfence setup: {}", safe_display_text(&e.message));
            return 2;
        }
    };
    let is_tty = ctx.is_tty;
    let req = PlanRequest {
        op: parsed.op,
        scope: parsed.scope,
        hosts: parsed.hosts.clone(),
        shell: parsed.shell.clone(),
        home: ctx.home.to_path_buf(),
        project_root: parsed.root.clone().or_else(|| ctx.project_root.map(Path::to_path_buf)),
        exe: ctx.exe.to_path_buf(),
        state_base_override: ctx.state_base_override.map(Path::to_path_buf),
        env: ctx.env.cloned(),
    };
    let plan = match build_plan(&req) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(stderr, "goodfence setup: {}", safe_display_text(&e.message));
            return 2;
        }
    };

    if parsed.plan_only {
        if parsed.json {
            let rendered = serde_json::to_string_pretty(&plan_to_json(&plan, None)).unwrap_or_default();
            let _ = writeln!(stdout, "{rendered}");
        } else {
            let _ = write!(stdout, "{}", format_plan_text(&plan, None));
        }
        return 0;
    }

    // Mutating operation: enforce consent gate BEFORE writing anything.
    if let Some(accepted) = parsed.accept_plan.as_deref() {
        if accepted != plan.plan_sha256 {
            let _ = writeln!(
                stderr,
                "goodfence setup: --accept-plan mismatch (expected {}, got {accepted}); refusing without changes",
                plan.plan_sha256
            );
            return 2;
        }
    } else if is_tty {
        let preview = format_plan_text(&plan, None);
        if !tty_prompt(&preview) {
            let _ = writeln!(stderr, "goodfence setup: cancelled by user (zero changes written)");
            return 2;
        }
    } else {
        let _ = writeln!(
            stderr,
            "goodfence setup: refusing non-interactive mutation without --accept-plan {}",
            plan.plan_sha256
        );
        return 2;
    }

    let applied = match execute_plan(&req, &plan) {
        Ok(n) => n,
        Err(e) => {
            let _ = writeln!(stderr, "goodfence setup: {}", safe_display_text(&e.message));
            return 2;
        }
    };

    if parsed.json {
        let rendered = serde_json::to_string_pretty(&plan_to_json(&plan, Some(applied))).unwrap_or_default();
        let _ = writeln!(stdout, "{rendered}");
    } else {
        let _ = write!(stdout, "{}", format_plan_text(&plan, Some(applied)));
    }
    0
}

fn prompt_tty_confirm(preview: &str) -> bool {
    let mut err_out = io::stderr().lock();
    let _ = write!(err_out, "{preview}Apply changes? [y/N]: ");
    let _ = err_out.flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// CLI entry point for `goodfence setup ...`.
pub fn run_setup(args: &[String]) -> i32 {
    if args.first().is_some_and(|a| a == "--help" || a == "-h") {
        println!(
            "usage: goodfence setup [--host <id>] [--scope user|project] [--shell cmd|powershell|pwsh|git-bash] [--apply|--remove|--rollback] [--plan] [--accept-plan <64-hex>] [--json]"
        );
        return 0;
    }
    let home = match resolve_home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("goodfence setup: {}", safe_display_text(&e.message));
            return 2;
        }
    };
    let exe = match verified_current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("goodfence setup: {}", safe_display_text(&e.message));
            return 2;
        }
    };
    let cwd = std::env::current_dir().ok();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let ctx = SetupContext {
        home: &home,
        project_root: cwd.as_deref(),
        exe: &exe,
        state_base_override: None,
        env: None,
        is_tty: sys::stdin_is_interactive_tty(),
    };
    run_setup_with_io(args, &ctx, prompt_tty_confirm, &mut stdout, &mut stderr)
}

// ============================================================================
// `goodfence hook test --host <id> [--preview] [--shell ...]`
// ============================================================================

struct HookTestTempDir {
    path: PathBuf,
}

impl HookTestTempDir {
    fn new() -> FenceResult<Self> {
        let seq = HOOK_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("gf_hook_test_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)
            .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-hook-test-tmp", e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755));
        }
        Ok(Self { path })
    }
}

impl Drop for HookTestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn find_exe_in_path(name: &str) -> PathBuf {
    let path_env = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path_env)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

fn find_git_exe() -> PathBuf {
    find_exe_in_path(if cfg!(windows) { "git.exe" } else { "git" })
}

fn hook_test_launcher(command: &str, tokens: &[String], shell: Option<&str>) -> (PathBuf, Vec<String>) {
    #[cfg(windows)]
    {
        match shell {
            Some("powershell") => (
                find_exe_in_path("powershell.exe"),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    command.to_owned(),
                ],
            ),
            Some("pwsh") => (
                find_exe_in_path("pwsh.exe"),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    command.to_owned(),
                ],
            ),
            Some("git-bash") => {
                let git_bash = std::env::var_os("ProgramFiles")
                    .map(|p| PathBuf::from(p).join("Git").join("bin").join("bash.exe"))
                    .filter(|p| p.is_file())
                    .unwrap_or_else(|| find_exe_in_path("bash.exe"));
                (
                    git_bash,
                    vec!["--noprofile".into(), "--norc".into(), "-c".into(), command.to_owned()],
                )
            }
            None | Some("cmd") | Some(_) => {
                let comspec = std::env::var_os("ComSpec")
                    .map(PathBuf::from)
                    .filter(|p| p.is_file())
                    .unwrap_or_else(|| find_exe_in_path("cmd.exe"));
                let mut args = vec!["/d".into(), "/c".into()];
                args.extend(tokens.iter().cloned());
                (comspec, args)
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = tokens;
        match shell {
            Some("powershell") => (
                find_exe_in_path("powershell"),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    command.to_owned(),
                ],
            ),
            Some("pwsh") => (
                find_exe_in_path("pwsh"),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    command.to_owned(),
                ],
            ),
            Some("cmd") => (
                find_exe_in_path("cmd"),
                vec!["/d".into(), "/s".into(), "/c".into(), command.to_owned()],
            ),
            Some("git-bash") => (
                find_exe_in_path("bash"),
                vec!["-c".into(), command.to_owned()],
            ),
            None | Some(_) => (
                PathBuf::from("/bin/sh"),
                vec!["-c".into(), command.to_owned()],
            ),
        }
    }
}

fn run_git_ok(repo: &Path, args: &[&str], deadline: Instant) -> FenceResult<()> {
    let spec = ChildSpec {
        exe: find_git_exe(),
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        cwd: repo.to_path_buf(),
        env_overrides: vec![
            ("GIT_AUTHOR_NAME".to_owned(), "Goodfence Hook Test".to_owned()),
            ("GIT_AUTHOR_EMAIL".to_owned(), "hook-test@goodfence.local".to_owned()),
            ("GIT_COMMITTER_NAME".to_owned(), "Goodfence Hook Test".to_owned()),
            ("GIT_COMMITTER_EMAIL".to_owned(), "hook-test@goodfence.local".to_owned()),
            ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
            (
                "GIT_CONFIG_GLOBAL".to_owned(),
                if cfg!(windows) { "NUL".to_owned() } else { "/dev/null".to_owned() },
            ),
        ],
        stdout_limit: MAX_CHILD_STDOUT_BYTES,
        stderr_limit: MAX_CHILD_STDERR_BYTES,
    };
    let out = run_child_with_deadline(&spec, deadline)?;
    if out.exit_code != Some(0) {
        return Err(err(
            ErrorKind::IoRefusal,
            "goodfence-hook-test-git",
            format!(
                "git {:?} failed: {}",
                args,
                safe_display_text(&String::from_utf8_lossy(&out.stderr))
            ),
        ));
    }
    Ok(())
}

fn init_hook_test_repo(tmp: &Path, deadline: Instant) -> FenceResult<PathBuf> {
    let repo = tmp.join("repo");
    std::fs::create_dir_all(repo.join(".goodfence"))
        .and_then(|()| std::fs::create_dir_all(repo.join("tests")))
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-hook-test-init", e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in [&repo, &repo.join(".goodfence"), &repo.join("tests")] {
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755));
        }
    }
    run_git_ok(&repo, &["init", "-b", "main"], deadline)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(repo.join(".git"), std::fs::Permissions::from_mode(0o755));
    }
    run_git_ok(&repo, &["config", "user.name", "Goodfence Hook Test"], deadline)?;
    run_git_ok(&repo, &["config", "user.email", "hook-test@goodfence.local"], deadline)?;

    std::fs::write(
        repo.join(".goodfence/config.toml"),
        "schema = 1\nmode = \"team\"\ntarget = \"main\"\n",
    )
    .and_then(|()| std::fs::write(repo.join(".goodfence/baseline.toml"), "schema = 1\ndetector = \"goodfence/2\"\n"))
    .and_then(|()| std::fs::write(repo.join(".goodfence/variants.toml"), "schema = 1\n"))
    .and_then(|()| std::fs::write(repo.join(".goodfence/waivers.toml"), "schema = 1\n"))
    .and_then(|()| std::fs::write(repo.join("tests/test_sample.py"), "def test_ok():\n    assert True\n"))
    .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-hook-test-init", e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [
            ".goodfence/config.toml",
            ".goodfence/baseline.toml",
            ".goodfence/variants.toml",
            ".goodfence/waivers.toml",
            "tests/test_sample.py",
        ] {
            let _ = std::fs::set_permissions(repo.join(f), std::fs::Permissions::from_mode(0o644));
        }
    }
    run_git_ok(&repo, &["add", "."], deadline)?;
    run_git_ok(&repo, &["commit", "-m", "init hook test repo"], deadline)?;
    Ok(repo)
}

fn host_test_payload(protocol: WireProtocol, repo: &Path, session: &str) -> Vec<u8> {
    let cwd = repo.to_string_lossy();
    let val = match protocol {
        WireProtocol::StopExit2 => json!({ "session_id": session, "stop_hook_active": false }),
        WireProtocol::AgyContinue => json!({
            "conversationId": session,
            "cwd": cwd,
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false,
        }),
        WireProtocol::AfterAgentDeny => json!({
            "session_id": session,
            "cwd": cwd,
            "stop_hook_active": false,
        }),
        WireProtocol::CursorFollowup => json!({
            "conversation_id": session,
            "workspace_roots": [cwd],
            "status": "completed",
            "loop_count": 0,
        }),
        WireProtocol::AgentStopBlock => json!({
            "sessionId": session,
            "cwd": cwd,
            "stop_hook_active": false,
        }),
        WireProtocol::CascadePost => json!({
            "trajectory_id": session,
            "cwd": cwd,
        }),
        WireProtocol::Delegate | WireProtocol::None => json!({}),
    };
    serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec())
}

fn verify_hook_test_outcome(
    protocol: WireProtocol,
    phase: &str,
    expect_block: bool,
    out: &crate::supervisor::ChildRawOutput,
) -> FenceResult<()> {
    let stdout_s = String::from_utf8_lossy(&out.stdout);
    let stderr_s = String::from_utf8_lossy(&out.stderr);
    if out.timed_out {
        return Err(err(
            ErrorKind::IoRefusal,
            "goodfence-hook-test-timeout",
            format!("hook test timed out during {phase}"),
        ));
    }
    match (protocol, expect_block) {
        (WireProtocol::StopExit2, false) => {
            if out.exit_code != Some(0) || !stdout_s.trim().is_empty() {
                return Err(err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected clean allow in {phase}, got rc={:?} stdout={stdout_s:?} stderr={stderr_s:?}", out.exit_code),
                ));
            }
        }
        (WireProtocol::StopExit2, true) => {
            if out.exit_code != Some(2) || !stderr_s.contains("goodfence-test-skip-added") {
                return Err(err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected exit 2 + goodfence-test-skip-added in {phase}, got rc={:?} stderr={stderr_s:?}", out.exit_code),
                ));
            }
        }
        (WireProtocol::AgyContinue, false)
        | (WireProtocol::AfterAgentDeny, false)
        | (WireProtocol::CursorFollowup, false)
        | (WireProtocol::AgentStopBlock, false)
        | (WireProtocol::CascadePost, false) => {
            let parsed: Value = serde_json::from_str(stdout_s.trim()).map_err(|_| {
                err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected JSON {{}} in {phase}, got rc={:?} stdout={stdout_s:?} stderr={stderr_s:?}", out.exit_code),
                )
            })?;
            if out.exit_code != Some(0) || parsed != json!({}) {
                return Err(err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected rc=0 and {{}} in {phase}, got rc={:?} stdout={stdout_s:?}", out.exit_code),
                ));
            }
        }
        (WireProtocol::AgyContinue, true) => {
            let parsed: Value = serde_json::from_str(stdout_s.trim()).map_err(|_| {
                err(ErrorKind::IoRefusal, "goodfence-hook-test-fail", format!("invalid JSON stdout in {phase}: {stdout_s:?}"))
            })?;
            if out.exit_code != Some(0)
                || parsed["decision"] != "continue"
                || !parsed["reason"].as_str().is_some_and(|s| s.contains("goodfence-test-skip-added"))
            {
                return Err(err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected decision=continue with goodfence-test-skip-added in {phase}, got {stdout_s:?}"),
                ));
            }
        }
        (WireProtocol::AfterAgentDeny, true) => {
            let parsed: Value = serde_json::from_str(stdout_s.trim()).map_err(|_| {
                err(ErrorKind::IoRefusal, "goodfence-hook-test-fail", format!("invalid JSON stdout in {phase}: {stdout_s:?}"))
            })?;
            if out.exit_code != Some(0)
                || parsed["decision"] != "deny"
                || !parsed["reason"].as_str().is_some_and(|s| s.contains("goodfence-test-skip-added"))
            {
                return Err(err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected decision=deny with goodfence-test-skip-added in {phase}, got {stdout_s:?}"),
                ));
            }
        }
        (WireProtocol::CursorFollowup, true) => {
            let parsed: Value = serde_json::from_str(stdout_s.trim()).map_err(|_| {
                err(ErrorKind::IoRefusal, "goodfence-hook-test-fail", format!("invalid JSON stdout in {phase}: {stdout_s:?}"))
            })?;
            if out.exit_code != Some(0)
                || !parsed["followup_message"]
                    .as_str()
                    .is_some_and(|s| s.contains("goodfence-test-skip-added"))
            {
                return Err(err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected followup_message with goodfence-test-skip-added in {phase}, got {stdout_s:?}"),
                ));
            }
        }
        (WireProtocol::AgentStopBlock, true) => {
            let parsed: Value = serde_json::from_str(stdout_s.trim()).map_err(|_| {
                err(ErrorKind::IoRefusal, "goodfence-hook-test-fail", format!("invalid JSON stdout in {phase}: {stdout_s:?}"))
            })?;
            if out.exit_code != Some(0)
                || parsed["decision"] != "block"
                || !parsed["reason"].as_str().is_some_and(|s| s.contains("goodfence-test-skip-added"))
            {
                return Err(err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected decision=block with goodfence-test-skip-added in {phase}, got {stdout_s:?}"),
                ));
            }
        }
        (WireProtocol::CascadePost, true) => {
            let parsed: Value = serde_json::from_str(stdout_s.trim()).map_err(|_| {
                err(ErrorKind::IoRefusal, "goodfence-hook-test-fail", format!("invalid JSON stdout in {phase}: {stdout_s:?}"))
            })?;
            if out.exit_code != Some(0) || parsed != json!({}) || !stderr_s.contains("goodfence-test-skip-added") {
                return Err(err(
                    ErrorKind::IoRefusal,
                    "goodfence-hook-test-fail",
                    format!("expected advisory rc=0 {{}} + stderr goodfence-test-skip-added in {phase}, got rc={:?} stdout={stdout_s:?} stderr={stderr_s:?}", out.exit_code),
                ));
            }
        }
        _ => {
            return Err(err(
                ErrorKind::UnsafeConfig,
                "goodfence-hook-test-host",
                "host has no transport protocol",
            ));
        }
    }
    Ok(())
}

/// Validate and run an end-to-end isolated Stop hook transport test for `host`.
pub fn run_hook_test_in(
    host: &str,
    preview: bool,
    shell: Option<&str>,
    home: &Path,
    exe: &Path,
    env: Option<&BTreeMap<String, String>>,
) -> FenceResult<String> {
    let canonical_host = validate_config_host(host)?;
    let spec = hosts::get_host(canonical_host).ok_or_else(|| {
        err(
            ErrorKind::UnsafeConfig,
            "goodfence-stop-host",
            format!("unsupported Stop host `{host}`"),
        )
    })?;
    let expected_exe = verify_exe_path(exe, false)?;

    let config_bytes = if preview {
        let mut s = stop_config_for_exe_with_shell(canonical_host, &expected_exe, shell)?;
        s.push('\n');
        s.into_bytes()
    } else {
        let Some((bytes, _)) = read_host_config_strict(home, spec, env)? else {
            return Err(err(
                ErrorKind::UnsafeConfig,
                "goodfence-hook-test-missing",
                format!("no config file found for `{canonical_host}` (use --preview or run `goodfence setup --apply`)"),
            ));
        };
        bytes
    };

    let owned = jsonsplice::inspect_hook_config(&config_bytes, canonical_host)
        .map_err(jsonsplice::SpliceError::into_fence_error)?
        .ok_or_else(|| {
            err(
                ErrorKind::UnsafeConfig,
                "goodfence-hook-test-unowned",
                format!("no owned Goodfence Stop hook found for `{canonical_host}`"),
            )
        })?;

    let (expected_cmd, expected_cmd_win) = render_host_commands_for_exe(canonical_host, &expected_exe, shell)?;
    let use_windows_field = cfg!(windows)
        || (spec.supports_command_windows && matches!(shell, Some("cmd" | "powershell" | "pwsh")));
    let expected_canonical = if use_windows_field {
        expected_cmd_win.as_deref().unwrap_or(&expected_cmd)
    } else {
        expected_cmd.as_str()
    };

    let command = if use_windows_field {
        owned.command_windows.or(owned.command)
    } else {
        owned.command
    }
    .ok_or_else(|| {
        err(
            ErrorKind::UnsafeConfig,
            "goodfence-hook-test-cmd",
            "owned Goodfence Stop hook has no command string",
        )
    })?;

    if !jsonsplice::runs_goodfence_stop(&command, canonical_host) || command != expected_canonical {
        return Err(err(
            ErrorKind::UnsafeConfig,
            "goodfence-hook-test-untrusted",
            "refusing to execute hook command that does not exactly match the verified Goodfence Stop command",
        ));
    }
    let tokens = jsonsplice::tokenize_command(&command).ok_or_else(|| {
        err(
            ErrorKind::UnsafeConfig,
            "goodfence-hook-test-untrusted",
            "failed to tokenize hook command",
        )
    })?;
    if tokens.len() != 5
        || tokens[1] != "hook"
        || tokens[2] != "stop"
        || tokens[3] != "--host"
        || tokens[4] != canonical_host
    {
        return Err(err(
            ErrorKind::UnsafeConfig,
            "goodfence-hook-test-untrusted",
            "refusing to execute hook command with unexpected arguments or extra flags",
        ));
    }
    let cmd_exe = verify_exe_path(Path::new(&tokens[0]), false)?;
    if cmd_exe != expected_exe {
        return Err(err(
            ErrorKind::CustodyEscape,
            "goodfence-hook-test-exe-mismatch",
            "refusing to execute hook command pointing to a different executable",
        ));
    }

    let (launch_exe, launch_args) = hook_test_launcher(&command, &tokens, shell);
    let tmp = HookTestTempDir::new()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let repo = init_hook_test_repo(&tmp.path, deadline)?;
    let state_dir = tmp.path.join("state");

    let run_phase = |phase: &str, session: &str, expect_block: bool| -> FenceResult<()> {
        let child_spec = ChildSpec {
            exe: launch_exe.clone(),
            args: launch_args.clone(),
            cwd: repo.clone(),
            env_overrides: vec![
                ("GOODFENCE_STATE_DIR".to_owned(), state_dir.to_string_lossy().into_owned()),
                ("GOODFENCE_NO_CACHE".to_owned(), "1".to_owned()),
                ("GOODFENCE_NO_LOCAL_METRICS".to_owned(), "1".to_owned()),
            ],
            stdout_limit: MAX_CHILD_STDOUT_BYTES,
            stderr_limit: MAX_CHILD_STDERR_BYTES,
        };
        let payload = host_test_payload(spec.wire_protocol, &repo, session);
        let raw = run_child_with_stdin_and_deadline(&child_spec, Some(&payload), deadline)?;
        verify_hook_test_outcome(spec.wire_protocol, phase, expect_block, &raw)
    };

    // Phase 1: clean repo -> allow
    run_phase("clean", "hook-test-1", false)?;

    // Phase 2: plant pytest.skip -> host-native block mentioning goodfence-test-skip-added
    std::fs::write(
        repo.join("tests/test_sample.py"),
        "import pytest\n\ndef test_ok():\n    pytest.skip(\"goodfence hook test\")\n",
    )
    .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-hook-test-plant", e.to_string()))?;
    run_phase("planted-skip", "hook-test-2", true)?;

    // Phase 3: fix -> allow
    std::fs::write(repo.join("tests/test_sample.py"), "def test_ok():\n    assert True\n")
        .map_err(|e| err(ErrorKind::IoRefusal, "goodfence-hook-test-fix", e.to_string()))?;
    run_phase("fixed", "hook-test-3", false)?;

    Ok(format!("goodfence hook test: transport-tested ({canonical_host})"))
}

/// CLI entry point for `goodfence hook test --host <id> [--preview] [--shell ...]`.
pub fn run_hook_test(args: &[String]) -> FenceResult<i32> {
    let mut host = None;
    let mut preview = false;
    let mut shell = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--preview" => {
                preview = true;
                i += 1;
            }
            "--host" => {
                let val = args
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-hook-test", "missing value for --host"))?;
                if host.is_some() {
                    return Err(err(ErrorKind::UnsafeConfig, "goodfence-hook-test", "duplicate --host"));
                }
                host = Some(val.as_str());
                i += 2;
            }
            "--shell" => {
                let val = args
                    .get(i + 1)
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-hook-test", "missing value for --shell"))?;
                if shell.is_some() {
                    return Err(err(ErrorKind::UnsafeConfig, "goodfence-hook-test", "duplicate --shell"));
                }
                shell = Some(val.as_str());
                i += 2;
            }
            other => {
                return Err(err(
                    ErrorKind::UnsafeConfig,
                    "goodfence-hook-test",
                    format!("unsupported hook test argument `{other}`"),
                ));
            }
        }
    }
    let host = host.ok_or_else(|| err(ErrorKind::UnsafeConfig, "goodfence-hook-test", "missing --host"))?;
    let home = resolve_home_dir()?;
    let exe = verified_current_exe()?;
    let msg = run_hook_test_in(host, preview, shell, &home, &exe, None)?;
    println!("{msg}");
    Ok(0)
}

// ============================================================================
// `goodfence doctor --install [--json]`
// ============================================================================

/// Compute read-only native install health rows for `goodfence doctor --install`.
pub fn doctor_install_rows(
    home: &Path,
    env: Option<&BTreeMap<String, String>>,
) -> FenceResult<(Vec<(&'static str, String)>, i32)> {
    let mut rows: Vec<(&'static str, String)> = Vec::new();
    rows.push(("OK", format!("package: goodfence={} (native)", env!("CARGO_PKG_VERSION"))));

    if !skills::SKILL_MD.trim().is_empty() {
        rows.push(("OK", "resources: bundled skill resource verified".to_owned()));
    } else {
        rows.push(("FAIL", "resources: bundled SKILL.md resource missing or empty".to_owned()));
    }

    let skill_states = skills::scan_installed_skills(home)?;
    if skill_states.is_empty() {
        rows.push(("WARN", "skills: no supported skill host detected".to_owned()));
    } else {
        let mut current = Vec::new();
        let mut gaps = Vec::new();
        let mut legacy = Vec::new();
        for s in &skill_states {
            if s.state == "current" {
                current.push(s.client);
            } else {
                gaps.push(format!("{} ({})", s.client, s.state));
            }
            for lp in &s.legacy_paths {
                legacy.push(format!("{} at {}", s.client, lp.display()));
            }
        }
        if gaps.is_empty() {
            rows.push(("OK", format!("skills: installed for {}", current.join(", "))));
        } else {
            rows.push((
                "WARN",
                format!("skills: {} (run `goodfence skills install`)", gaps.join(", ")),
            ));
        }
        if !legacy.is_empty() {
            rows.push(("WARN", format!("skills-legacy: {}", legacy.join("; "))));
        }
    }

    let detected: Vec<_> = detect_hosts_with_env(home, env)?
        .into_iter()
        .filter(|d| d.detected)
        .collect();
    if detected.is_empty() {
        rows.push(("OK", "stop-hooks: no supported agent harness detected".to_owned()));
    } else {
        let mut configured = Vec::new();
        let mut missing = Vec::new();
        let mut passthrough = Vec::new();
        for d in &detected {
            let cls = d.spec.enforcement_class.as_str();
            if d.spec.wire_protocol == WireProtocol::Delegate {
                passthrough.push(format!("{} ({cls}; delegates to provider hooks)", d.spec.id));
            } else if d.hook_state == "configured" {
                configured.push(format!("{} ({cls})", d.spec.id));
            } else if !hosts::supports_config(d.spec) {
                configured.push(format!("{} ({cls}; rules-only)", d.spec.id));
            } else {
                missing.push(format!("{} ({cls}: {})", d.spec.id, d.hook_state));
            }
        }
        if !configured.is_empty() && missing.is_empty() {
            rows.push(("OK", format!("stop-hooks: configured for {}", configured.join(", "))));
        } else if !missing.is_empty() {
            let mut summary = format!("missing/unverified for {}", missing.join(", "));
            if !configured.is_empty() {
                summary.push_str(&format!("; configured for {}", configured.join(", ")));
            }
            summary.push_str(" (run `goodfence setup`)");
            rows.push(("WARN", format!("stop-hooks: {summary}")));
        }
        if !passthrough.is_empty() {
            rows.push(("OK", format!("passthrough: {}", passthrough.join(", "))));
        }
    }

    let sanitized: Vec<(&'static str, String)> = rows
        .into_iter()
        .take(15)
        .map(|(lvl, msg)| (lvl, safe_display_text(&msg)))
        .collect();
    let rc = i32::from(sanitized.iter().any(|(lvl, _)| *lvl == "FAIL"));
    Ok((sanitized, rc))
}

/// CLI entry point for `goodfence doctor --install [--json]`.
pub fn run_doctor_install(args: &[String]) -> i32 {
    let json_mode = args.iter().any(|a| a == "--json");
    let home = match resolve_home_dir() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("goodfence doctor: {}", safe_display_text(&e.message));
            return 2;
        }
    };
    let (rows, rc) = match doctor_install_rows(&home, None) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("goodfence doctor: {}", safe_display_text(&e.message));
            return 2;
        }
    };
    if json_mode {
        let items: Vec<Value> = rows
            .iter()
            .map(|(lvl, msg)| json!({ "level": lvl, "message": msg }))
            .collect();
        let doc = json!({ "ok": rc == 0, "rows": items });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap_or_default());
    } else {
        for (lvl, msg) in &rows {
            println!("{lvl:<4} {msg}");
        }
    }
    rc
}
