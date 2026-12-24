#![forbid(unsafe_code)]

//! Wave 2 Lane T integration & security tests (`T3`, `T5`, `QA-M3-1`, `QA-M5-2`, `QA-M6-3`).

mod test_adapter_and_swarm;
// The mixed-writer kill bar drives the Python engine (dir-FD `flock`) and shares a `!Send` Windows
// `SafeDirHandle` across threads, so it is Unix-only.
#[cfg(unix)]
mod test_impact_mixed;
mod test_stop_gate_and_authority;
mod test_stable_exe;
mod test_stop_pairing;
mod test_supervisor;
mod test_v017_hosts_and_setup;

use crate::stop::CheckerRunner;
use crate::supervisor::{
    ChildRawOutput, ChildSpec, MAX_CHILD_STDERR_BYTES, MAX_CHILD_STDOUT_BYTES, SupervisedCheckResult,
    run_child_with_deadline, validate_checker_output,
};
use crate::types::FenceResult;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct TempDirGuard {
    pub path: PathBuf,
}

impl TempDirGuard {
    pub fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("gf_ng_t_{tag}_{}_{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        }
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o755));
            if let Ok(entries) = std::fs::read_dir(&self.path) {
                for ent in entries.flatten() {
                    let _ = std::fs::set_permissions(ent.path(), std::fs::Permissions::from_mode(0o755));
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub(super) fn run_tool(exe: &str, args: &[&str], cwd: &Path) -> ChildRawOutput {
    let resolved = if Path::new(exe).is_absolute() {
        PathBuf::from(exe)
    } else {
        let path_env = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path_env)
            .map(|d| d.join(exe))
            .find(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from(exe))
    };
    let spec = ChildSpec {
        exe: resolved,
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        cwd: cwd.to_path_buf(),
        env_overrides: vec![
            ("GIT_AUTHOR_NAME".to_owned(), "Goodfence Test".to_owned()),
            ("GIT_AUTHOR_EMAIL".to_owned(), "test@goodfence.local".to_owned()),
            ("GIT_COMMITTER_NAME".to_owned(), "Goodfence Test".to_owned()),
            ("GIT_COMMITTER_EMAIL".to_owned(), "test@goodfence.local".to_owned()),
            ("GIT_CONFIG_NOSYSTEM".to_owned(), "1".to_owned()),
            ("GIT_CONFIG_GLOBAL".to_owned(), "/dev/null".to_owned()),
        ],
        stdout_limit: MAX_CHILD_STDOUT_BYTES,
        stderr_limit: MAX_CHILD_STDERR_BYTES,
    };
    run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(15)).expect("spawn helper tool")
}

pub(super) fn git_ok(repo: &Path, args: &[&str]) {
    let out = run_tool("git", args, repo);
    assert_eq!(
        out.exit_code,
        Some(0),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

pub(super) fn init_team_repo(dir: &Path) -> PathBuf {
    let repo = dir.join("repo");
    std::fs::create_dir_all(repo.join(".goodfence")).expect("create .goodfence");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&repo, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(repo.join(".goodfence"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    git_ok(&repo, &["init", "-b", "main"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(repo.join(".git"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    git_ok(&repo, &["config", "user.name", "Goodfence Test"]);
    git_ok(&repo, &["config", "user.email", "test@goodfence.local"]);

    std::fs::write(repo.join(".goodfence/config.toml"), "schema = 1\nmode = \"team\"\ntarget = \"main\"\n").unwrap();
    std::fs::write(repo.join(".goodfence/baseline.toml"), "schema = 2\n").unwrap();
    std::fs::write(repo.join(".goodfence/variants.toml"), "schema = 1\n").unwrap();
    std::fs::write(repo.join(".goodfence/waivers.toml"), "schema = 1\n").unwrap();
    std::fs::write(repo.join("code.py"), "x = 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in [
            ".goodfence/config.toml",
            ".goodfence/baseline.toml",
            ".goodfence/variants.toml",
            ".goodfence/waivers.toml",
            "code.py",
        ] {
            std::fs::set_permissions(repo.join(f), std::fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
    git_ok(&repo, &["add", "."]);
    git_ok(&repo, &["commit", "-m", "team policy"]);
    repo
}

pub(super) fn verdict_raw(mode: &str, rule: Option<&str>) -> ChildRawOutput {
    let findings = match rule {
        Some(r) => vec![json!({
            "severity": "HARD FAIL",
            "rule": r,
            "file": "code.py",
            "line": 1,
            "symbol": "x",
            "expected": "clean",
            "actual": "violation",
            "detail": ""
        })],
        None => vec![],
    };
    let ok = findings.is_empty();
    let body = json!({
        "ok": ok,
        "mode": mode,
        "hard_fail": findings.len(),
        "findings": findings,
    });
    ChildRawOutput {
        child_pid: 4242,
        exit_code: Some(if ok { 0 } else { 1 }),
        signal: None,
        stdout: serde_json::to_vec(&body).unwrap(),
        stderr: Vec::new(),
        timed_out: false,
        stdout_overflow: false,
        elapsed: Duration::from_millis(5),
    }
}

pub(super) struct FnRunner<F>(F);

pub(super) fn fn_runner<F>(f: F) -> FnRunner<F>
where
    F: Fn(&Path, &str, Instant, usize) -> FenceResult<ChildRawOutput>,
{
    FnRunner(f)
}

impl<F> CheckerRunner for FnRunner<F>
where
    F: Fn(&Path, &str, Instant, usize) -> FenceResult<ChildRawOutput>,
{
    fn run_check(
        &self,
        root: &Path,
        expected_mode: &str,
        deadline: Instant,
        workers: usize,
    ) -> FenceResult<SupervisedCheckResult> {
        let raw = (self.0)(root, expected_mode, deadline, workers)?;
        let verdict = validate_checker_output(&raw, expected_mode)?;
        Ok(SupervisedCheckResult {
            child_pid: raw.child_pid,
            elapsed: raw.elapsed,
            verdict,
        })
    }
}

#[test]
fn static_safety_invariants_for_supervisor_and_stop() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sup_src = std::fs::read_to_string(manifest_dir.join("src/supervisor/process.rs")).unwrap();
    assert!(sup_src.contains("#![forbid(unsafe_code)]"));
    assert_eq!(
        sup_src.matches("#[allow(clippy::disallowed_methods)]").count(),
        1,
        "supervisor must have strictly ONE #[allow(clippy::disallowed_methods)] helper"
    );
    assert_eq!(sup_src.matches("Command::new").count(), 1);

    for rel in ["src/supervisor/mod.rs", "src/supervisor/runtime.rs", "src/supervisor/contract.rs",
                "src/stop/mod.rs", "src/stop/adapter.rs", "src/stop/authority.rs", "src/stop/state.rs"] {
        let src = std::fs::read_to_string(manifest_dir.join(rel)).unwrap();
        assert!(src.contains("#![forbid(unsafe_code)]"), "missing forbid(unsafe_code) in {rel}");
        assert!(!src.contains("Command::new"), "Command::new forbidden in {rel}");
        assert!(!src.contains("disallowed_methods"), "disallowed_methods forbidden in {rel}");
    }
}
