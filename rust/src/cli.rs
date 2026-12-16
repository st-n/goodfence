#![forbid(unsafe_code)]

use crate::lease::{LeaseCheckArgs, run_lease_check};
use crate::{check, graph::invalid, stop, types::FenceResult};
use std::path::PathBuf;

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
            let message = format!("goodfence {}: {}", args[0], stop::safe_display_text(&err.to_string()));
            if args[0] == "hook" {
                stop::adapter::diagnostic(message);
            } else {
                eprintln!("{message}");
            }
            2
        });
    }
    #[cfg(windows)]
    {
        eprintln!(
            "goodfence: command `{}` is not yet supported natively on Windows",
            args[0]
        );
        2
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "goodfence-native: command `{}` is not ported (use pinned Python CLI)",
            args[0]
        );
        2
    }
}

fn dispatch_hook(args: &[String]) -> FenceResult<i32> {
    let mut it = args.iter().map(String::as_str);
    let command = it
        .next()
        .ok_or_else(|| invalid("expected stop or stop-config"))?;
    let mut no_cache = cache_veto();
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
        let value = it
            .next()
            .ok_or_else(|| invalid(format!("missing value for {flag}")))?;
        if value.is_empty() || value.starts_with("--") {
            return Err(invalid(format!("missing value for {flag}")));
        }
        match flag {
            "--host" if opts.host.is_none() => {
                opts.host = Some(stop::adapter::validate_config_host(value)?.into());
            }
            "--root" if command == "stop" => opts.root = value.into(),
            "--deadline-ms" if command == "stop" => {
                opts.deadline_ms = value.parse().map_err(|_| invalid("invalid deadline"))?;
            }
            _ => return Err(invalid(format!("unsupported hook argument {flag}"))),
        }
    }
    match command {
        "stop" => stop::run_with_cache_policy(&opts, no_cache),
        "stop-config" => {
            let host = opts
                .host
                .as_deref()
                .ok_or_else(|| invalid("missing --host"))?;
            println!("{}", stop::stop_config(host)?);
            Ok(0)
        }
        _ => Err(invalid("expected stop or stop-config")),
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
