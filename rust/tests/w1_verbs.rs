#![forbid(unsafe_code)]

use goodfence_native::supervisor::{ChildSpec, run_child_with_deadline};
use goodfence_native::verbs::stop_aliases::{
    DEFAULT_TIMEOUT_S, MS_PER_SECOND, StopAliasArgs, StopAliasError, parse_stop_aliases,
    parse_timeout_seconds, seconds_to_ms,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "gf-w1-verbs-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp root");
        #[cfg(unix)]
        let resolved = fs::canonicalize(&dir).expect("canonicalize temp root");
        #[cfg(not(unix))]
        let resolved = dir;
        Self(resolved)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn stop_aliases_positive_and_negative_controls() {
    assert_eq!(DEFAULT_TIMEOUT_S, 20);
    assert_eq!(MS_PER_SECOND, 1_000);
    assert_eq!(seconds_to_ms(1), Ok(1_000));
    assert_eq!(seconds_to_ms(u64::MAX / 1_000), Ok((u64::MAX / 1_000) * 1_000));
    assert_eq!(seconds_to_ms(0), Err(StopAliasError::TimeoutZero));
    assert_eq!(
        seconds_to_ms((u64::MAX / 1_000) + 1),
        Err(StopAliasError::TimeoutOverflow)
    );

    assert_eq!(parse_timeout_seconds("1"), Ok(1_000));
    assert_eq!(parse_timeout_seconds("20"), Ok(20_000));
    assert_eq!(
        parse_timeout_seconds(&format!("{}", u64::MAX / 1_000)),
        Ok((u64::MAX / 1_000) * 1_000)
    );
    assert_eq!(parse_timeout_seconds("0"), Err(StopAliasError::TimeoutZero));
    assert_eq!(parse_timeout_seconds("000"), Err(StopAliasError::TimeoutZero));
    assert_eq!(
        parse_timeout_seconds(&format!("{}", (u64::MAX / 1_000) + 1)),
        Err(StopAliasError::TimeoutOverflow)
    );
    assert_eq!(
        parse_timeout_seconds("99999999999999999999999999"),
        Err(StopAliasError::TimeoutOverflow)
    );
    for invalid in [
        "-1", "-0", "+5", "NaN", "nan", "inf", "-inf", "1.5", "20.0", "1e3", " 5", "5 ", "abc",
    ] {
        assert_eq!(
            parse_timeout_seconds(invalid),
            Err(StopAliasError::InvalidTimeout(invalid.to_owned())),
            "input={invalid:?}"
        );
    }
    assert_eq!(
        parse_timeout_seconds(""),
        Err(StopAliasError::EmptyValue("--timeout"))
    );

    let parse = |args: &[&str]| parse_stop_aliases(args.iter().copied());
    assert_eq!(
        parse(&["--repo", "/tmp/work", "--timeout", "15"]),
        Ok(StopAliasArgs {
            root: Some(PathBuf::from("/tmp/work")),
            deadline_ms: Some(15_000),
            root_explicit: true,
        })
    );
    assert_eq!(
        parse(&["--repo=/tmp/work", "--timeout=45"]),
        Ok(StopAliasArgs {
            root: Some(PathBuf::from("/tmp/work")),
            deadline_ms: Some(45_000),
            root_explicit: true,
        })
    );
    assert_eq!(
        parse(&["--root", "/tmp/work", "--deadline-ms", "0"]),
        Ok(StopAliasArgs {
            root: Some(PathBuf::from("/tmp/work")),
            deadline_ms: Some(0),
            root_explicit: true,
        })
    );

    assert_eq!(
        parse(&["--repo"]),
        Err(StopAliasError::MissingValue("--repo"))
    );
    assert_eq!(
        parse(&["--repo", "--timeout"]),
        Err(StopAliasError::MissingValue("--repo"))
    );
    assert_eq!(
        parse(&["--repo="]),
        Err(StopAliasError::EmptyValue("--repo"))
    );
    assert_eq!(
        parse(&["--repo", "/a", "--repo", "/b"]),
        Err(StopAliasError::DuplicateFlag("--repo"))
    );
    assert_eq!(
        parse(&["--repo", "/a", "--root", "/b"]),
        Err(StopAliasError::ConflictingFlags("cannot combine --repo and --root"))
    );
    assert_eq!(
        parse(&["--timeout", "5", "--timeout", "6"]),
        Err(StopAliasError::DuplicateFlag("--timeout"))
    );
    assert_eq!(
        parse(&["--timeout", "5", "--deadline-ms", "5000"]),
        Err(StopAliasError::ConflictingFlags(
            "cannot combine --timeout and --deadline-ms"
        ))
    );
    assert_eq!(
        parse(&["--bogus"]),
        Err(StopAliasError::UnknownFlag("--bogus".to_owned()))
    );
}

fn hook_cli(cwd: &Path, args: &[&str]) -> (i32, Vec<u8>, String) {
    let spec = ChildSpec {
        exe: env!("CARGO_BIN_EXE_goodfence").into(),
        cwd: cwd.to_owned(),
        args: std::iter::once("hook")
            .chain(args.iter().copied())
            .map(str::to_owned)
            .collect(),
        env_overrides: vec![],
        stdout_limit: 4096,
        stderr_limit: 4096,
    };
    let out = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).unwrap();
    (out.exit_code.unwrap(), out.stdout, String::from_utf8(out.stderr).unwrap())
}

#[test]
fn stop_cli_aliases_select_the_same_root_and_keep_host_options() {
    let temp = TempRoot::new("stop-cli");
    let run = |args: &[&str]| hook_cli(temp.path(), args);
    let clean = run(&["stop", "--root", ".", "--deadline-ms", "5000"]);
    assert_eq!(clean, (0, vec![], String::new()));
    assert_eq!(run(&["stop", "--repo", ".", "--no-cache", "--timeout", "5"]), clean);
    let missing = run(&["stop", "--root", "missing", "--host", "codex"]);
    assert_eq!(missing.0, 0);
    let halt: serde_json::Value = serde_json::from_slice(&missing.1).unwrap();
    assert_eq!(halt["continue"], false);
    assert_eq!(run(&["stop", "--timeout=5", "--host", "codex", "--repo=missing"]), missing);
}

#[test]
fn stop_cli_refuses_conflicts_and_bad_values_before_host_delivery() {
    let temp = TempRoot::new("stop-refusals");
    for (args, diagnostic) in [
        (&["stop", "--repo", ".", "--root", "."][..], "cannot combine"),
        (&["stop", "--timeout", "5", "--deadline-ms", "5000"], "cannot combine"),
        (&["stop", "--timeout=5", "--timeout", "5"], "duplicate"),
        (&["stop", "--repo", "--no-cache"], "missing value"),
        (&["stop", "--host", "codex", "--timeout", "0"], "greater than zero"),
        (&["stop", "--timeout=18446744073709552"], "overflows"),
        (&["stop-config", "--host", "codex", "--repo", "."], "unsupported"),
        (&["stop", "--help"], "unsupported hook argument --help"),
        (&["stop", "--help=1"], "unsupported stop argument --help"),
        (&["stop-config", "--help"], "unsupported hook argument --help"),
        (&["unknown", "--help"], "expected stop, stop-config, or test"),
    ] {
        let (code, stdout, stderr) = hook_cli(temp.path(), args);
        assert_eq!(code, 2, "{args:?}");
        assert!(stdout.is_empty() && stderr.contains(diagnostic), "{args:?}: {stderr}");
    }
}
