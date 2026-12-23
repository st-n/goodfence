#![forbid(unsafe_code)]

use crate::lease::{LeaseCheckArgs, run_lease_check};
use crate::{check, graph::invalid, stop, types::FenceResult};
use crate::prepush;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn cache_veto() -> bool {
    std::env::var_os("CI").is_some_and(|v| !v.is_empty())
        || std::env::var_os("GOODFENCE_NO_CACHE").is_some_and(|v| v == "1")
}

pub fn dispatch(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("goodfence {VERSION} (native)");
        return 0;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("goodfence {VERSION}");
        return 0;
    }
    if args[0] == "hook" && args.get(1).is_some_and(|sub| sub == "pre-push") {
        return dispatch_pre_push(&args[2..], Instant::now() + Duration::from_secs(120));
    }
    if args[0] == "impact" && crate::impact::cli::is_admin(&args[1..]) {
        return crate::impact::cli::run(&args[1..]);
    }
    if args[0] == "upgrade" {
        return crate::upgrade::run(&args[1..], VERSION);
    }
    if args[0] == "setup" {
        return crate::setup::run_setup(&args[1..]);
    }
    if args[0] == "doctor"
        && matches!(
            args.get(1..).map(|rest| rest.iter().map(String::as_str).collect::<Vec<_>>()),
            Some(ref r) if r.as_slice() == ["--install"] || r.as_slice() == ["--install", "--json"] || r.as_slice() == ["--json", "--install"]
        )
    {
        return crate::setup::run_doctor_install(&args[1..]);
    }
    if args[0] == "lease-check" {
        return dispatch_lease_check(&args[1..]);
    }
    if matches!(args[0].as_str(), "check" | "facts" | "rekey" | "hook") {
        let result = if args[0] == "hook" {
            dispatch_hook(&args[1..])
        } else {
            let no_cache = matches!(args[0].as_str(), "check" | "facts") && cache_veto();
            check::dispatch_with_cache_policy(args, no_cache)
        };
        return result.unwrap_or_else(|err| {
            if args[0] == "check" && err.code == "goodfence-policy-deleted" {
                let outcome = check::commit::blocked("goodfence-baseline-invalid", &err.message, "deleted policy");
                if args.iter().any(|a| a == "--json") || args.windows(2).any(|p| p == ["--format", "json"]) {
                    let Ok(json) = serde_json::to_string_pretty(&outcome) else { return 2 };
                    println!("{json}");
                } else {
                    println!("goodfence check: FAIL (hard_fail=1, warn=0, waived=0)");
                    println!("HARD FAIL goodfence-baseline-invalid {}:1 deleted policy", err.message);
                }
                return 1;
            }
            let message = format!("goodfence {}: {}", args[0], stop::safe_display_text(&err.to_string()));
            if args[0] == "hook" {
                stop::adapter::diagnostic(message);
            } else {
                eprintln!("{message}");
            }
            2
        });
    }
    if args[0] == "skills" && cfg!(windows) && let Some(code) = crate::skills::run(&args[1..]) {
        return code;
    }
    // One stable line for every command the native binary does not implement (Python or WSL has them).
    eprintln!(
        "goodfence-unsupported-native: {}; Linux/macOS: uv tool install goodfence; Windows: run goodfence inside WSL",
        stop::safe_display_text(&args[0])
    );
    2
}

fn dispatch_hook(args: &[String]) -> FenceResult<i32> {
    let mut it = args.iter().map(String::as_str);
    let command = it
        .next()
        .ok_or_else(|| invalid("expected stop, stop-config, or test"))?;
    if command == "test" {
        return crate::setup::run_hook_test(&args[1..]);
    }
    let mut no_cache = cache_veto();
    let mut aliases = Vec::new();
    let mut shell = None;
    let mut opts = stop::StopArgs {
        root: ".".into(),
        host: None,
        deadline_ms: 0,
    };
    while let Some(flag) = it.next() {
        if command == "stop" && flag == "--no-cache" {
            no_cache = true;
            continue;
        }
        if command == "stop" && flag.contains('=') {
            aliases.push(flag);
            continue;
        }
        let value = it
            .next()
            .ok_or_else(|| invalid(format!("missing value for {flag}")))?;
        if value.is_empty() || value.starts_with("--") {
            return Err(invalid(format!("missing value for {flag}")));
        }
        match flag {
            "--shell" if command == "stop-config" && shell.is_none() => shell = Some(value),
            "--host" if opts.host.is_none() => {
                opts.host = Some(if command == "stop" {
                    stop::adapter::validate_transport_host(value)?.into()
                } else {
                    stop::adapter::validate_config_host(value)?.into()
                });
            }
            _ if command == "stop" => aliases.extend([flag, value]),
            _ => return Err(invalid(format!("unsupported hook argument {flag}"))),
        }
    }
    match command {
        "stop" => {
            let parsed = crate::verbs::stop_aliases::parse_stop_aliases(aliases.into_iter())
                .map_err(|err| invalid(err.to_string()))?;
            if let Some(root) = parsed.root {
                opts.root = root;
            }
            opts.deadline_ms = parsed.deadline_ms.unwrap_or_default();
            stop::run_hook_stop_from_cli(&opts, parsed.root_explicit, no_cache)
        }
        "stop-config" => {
            let host = opts
                .host
                .as_deref()
                .ok_or_else(|| invalid("missing --host"))?;
            if let Some(shell) = shell {
                println!(
                    "{}",
                    stop::adapter::stop_config_for_exe_with_shell(
                        host,
                        &crate::supervisor::verified_current_exe()?,
                        Some(shell)
                    )?
                );
                return Ok(0);
            }
            println!("{}", stop::stop_config(host)?);
            Ok(0)
        }
        _ => Err(invalid("expected stop, stop-config, or test")),
    }
}

fn dispatch_lease_check(args: &[String]) -> i32 {
    let mut root = PathBuf::from(".");
    let mut lease_file = PathBuf::new();
    let mut json = false;
    let mut verify_hash = false;
    let mut strict_host = false;
    let mut no_cache = cache_veto();
    let mut snapshot_handle = None;
    let mut snapshot_manifest = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--lease" if i + 1 < args.len() => {
                lease_file = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--format" if i + 1 < args.len() => {
                json = args[i + 1] == "json";
                i += 2;
            }
            "--verify-hash" => {
                verify_hash = true;
                i += 1;
            }
            "--strict-host" => {
                strict_host = true;
                i += 1;
            }
            "--no-cache" => {
                no_cache = true;
                i += 1;
            }
            "--snapshot-handle" if i + 1 < args.len() => {
                snapshot_handle = Some(args[i + 1].clone());
                i += 2;
            }
            "--snapshot-manifest" if i + 1 < args.len() => {
                snapshot_manifest = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("goodfence lease-check: unknown or incomplete argument `{other}`");
                return 2;
            }
        }
    }
    if lease_file.as_os_str().is_empty() {
        eprintln!("goodfence lease-check: missing required --lease <file>");
        return 2;
    }
    let req = LeaseCheckArgs {
        root,
        lease_file,
        json,
        verify_hash,
        strict_host,
        no_cache,
        snapshot_handle,
        snapshot_manifest,
    };
    match run_lease_check(&req) {
        Ok(out) => {
            if json {
                match serde_json::to_string(&out) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("goodfence lease-check: json encode error: {e}");
                        return 2;
                    }
                }
            } else {
                println!(
                    "lease-check: ok={} touched={} denied={}",
                    out.ok,
                    out.touched.len(),
                    out.denied.len()
                );
            }
            i32::from(out.exit_code)
        }
        Err(err) => {
            eprintln!("goodfence lease-check: {err}");
            2
        }
    }
}

fn evaluate_push(args: &[String], deadline: Instant) -> FenceResult<i32> {
    let Some(push) = prepush::prepare(args, deadline)? else {
        return Ok(0);
    };
    let mut code = 0;
    for job in &push.jobs {
        let result = check::commit::evaluate_commit(&push.admin, &push.db, job, deadline)?;
        if !result.ok {
            code = 1;
            let rules: std::collections::BTreeSet<_> = result.findings.iter()
                .filter(|f| f.hard()).map(|f| f.rule.as_str()).collect();
            eprintln!("goodfence pre-push: rc=1 ({} refs) {}", job.refs.len(),
                rules.into_iter().collect::<Vec<_>>().join(" "));
        }
    }
    prepush::remaining(deadline)?;
    Ok(code)
}

/// The clock also bounds a stalled stdin or a long scanner invocation.
/// No child processes or writes survive a timeout in this read-only command.
pub(crate) fn dispatch_pre_push(args: &[String], deadline: Instant) -> i32 {
    let (send, recv) = std::sync::mpsc::channel();
    let args = args.to_owned();
    std::thread::spawn(move || {
        let _ = send.send(evaluate_push(&args, deadline));
    });
    let reason = match recv.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(rc)) if Instant::now() < deadline => return rc,
        Ok(Err(e)) if matches!(e.code, "goodfence-pre-push" | crate::authority::NEWER) => e.message,
        _ if Instant::now() >= deadline => "deadline exceeded".into(),
        _ => "invalid repository, object or policy".into(),
    };
    eprintln!("goodfence pre-push: rc=2 {reason}");
    2
}
