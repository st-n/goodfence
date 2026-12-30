//! `goodfence lease-check`: its options and its answer.
use super::{LeaseCheckArgs, LeaseCheckOutput, output, run_lease_check};
use crate::{check, graph::ascii, stop::safe_display_text};
use std::path::PathBuf;

pub(crate) fn run(args: &[String], mut no_cache: bool) -> i32 {
    let mut root = PathBuf::from(".");
    let mut lease_file = None;
    let mut json = false;
    let mut format = None;
    let mut verify_hash = false;
    let mut strict_host = false;
    let mut snapshot_handle = None;
    let mut snapshot_manifest = None;
    let args: Vec<String> = check::split_options(args).map(str::to_owned).collect();
    let mut i = 0;
    while i < args.len() {
        let has_value = args.get(i + 1).is_some_and(|value| !value.is_empty());
        match args[i].as_str() {
            "--root" if has_value => {
                root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--lease" if has_value => {
                if let Err(err) = check::options::once(&mut lease_file, &args[i], PathBuf::from(&args[i + 1])) {
                    eprintln!("goodfence lease-check: {}", safe_display_text(&err.message));
                    return 2;
                }
                i += 2;
            }
            "--format" if args.get(i + 1).is_some_and(|v| matches!(v.as_str(), "json" | "text")) => {
                format = Some(args[i + 1].as_str());
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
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
                eprintln!("goodfence lease-check: unknown or incomplete argument `{}`", safe_display_text(other));
                return 2;
            }
        }
    }
    let Some(lease_file) = lease_file else {
        eprintln!("goodfence lease-check: missing required --lease <file>");
        return 2;
    };
    if json && format.is_some() {
        eprintln!("goodfence lease-check: `--json`: not allowed with argument `--format`");
        return 2;
    }
    let req = LeaseCheckArgs {
        root,
        lease_file,
        json: json || format == Some("json"),
        verify_hash,
        strict_host,
        no_cache,
        snapshot_handle,
        snapshot_manifest,
    };
    let answer = run_lease_check(&req);
    // `--format json` is for programs that know this one: it tells a fault from an answer, and names the evidence.
    let (printed, code) = if format == Some("json") {
        match answer {
            Ok(out) => (serde_json::to_string(&out).map(|line| ascii(&line) + "\n"), out.exit_code),
            Err(err) => {
                eprintln!("goodfence lease-check: {}", safe_display_text(&err.to_string()));
                return 2;
            }
        }
    } else {
        let out = answer.unwrap_or_else(|err| LeaseCheckOutput::unusable(&err));
        (if json { output::json(&out) } else { Ok(output::text(&out)) }, out.exit_code)
    };
    let text = match printed {
        Ok(text) => text,
        Err(e) => {
            eprintln!("goodfence lease-check: cannot print the answer: {e}");
            return 2;
        }
    };
    crate::check::render::print_or("lease-check", text.as_bytes(), i32::from(code))
}
