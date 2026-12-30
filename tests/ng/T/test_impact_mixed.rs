#![forbid(unsafe_code)]

//! Mixed Python + Rust writers (`P3.1` kill bar): 1,000 attempts per store lose no reported success.

use super::{TempDirGuard, init_team_repo};
use crate::git::admin::Admin;
use crate::impact::{counts, state::{self, Recorded}};
use crate::stop::SessionStore;
use crate::sys::WriteBudget;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

const RULE: &str = "goodfence-suppression-grown";
const PY_PROCS: usize = 2;
const PY_EACH: usize = 250;
const RS_THREADS: usize = 4;
const RS_EACH: usize = 125;

#[allow(clippy::disallowed_methods)] // The kill bar drives a real second engine.
fn python_run(script: &str, args: &[&Path], env: &Path) -> std::process::Child {
    let py = std::env::var("GOODFENCE_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../src");
    Command::new(py)
        .arg("-B").arg("-c").arg(format!("import sys; sys.path.insert(0, {:?})\n{script}", src.to_str().unwrap()))
        .args(args).env("GOODFENCE_STATE_DIR", env).env_remove("CI").env_remove("GOODFENCE_NO_LOCAL_METRICS")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().expect("python3 is required for the mixed-writer kill bar")
}

/// Workers import first, print `ready`, and start only on `go`, so both engines really overlap.
struct Worker(std::process::Child, std::io::BufReader<std::process::ChildStdout>);

impl Worker {
    fn ready(mut child: std::process::Child) -> Self {
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        std::io::BufRead::read_line(&mut out, &mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        Self(child, out)
    }
    fn go(&mut self) { std::io::Write::write_all(self.0.stdin.as_mut().unwrap(), b"go\n").unwrap(); }
    fn finish(mut self) -> usize {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut self.1, &mut line).unwrap();
        assert!(self.0.wait().unwrap().success(), "python worker failed");
        line.trim().parse().unwrap()
    }
}

fn private_dir(path: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path).unwrap();
}

#[test]
fn counts_json_loses_no_reported_success_across_engines() {
    let tmp = TempDirGuard::new("mixed_counts");
    let (base, root) = (tmp.path.join("state").join("goodfence"), tmp.path.join("root"));
    private_dir(&root);
    let dir = state::open_state_in(&base, None, true).unwrap();
    crate::sys::atomic_write_private(&dir, state::ENABLED, b"1\n").unwrap();
    let now = counts::current_month();
    // Python never waits for a held lock: it says so and leaves the count out. So this caller asks again.
    let script = r#"
import sys, os
from pathlib import Path
from goodfence import impact
ok = 0
print("ready", flush=True); sys.stdin.readline()
while ok < int(sys.argv[2]):
    try:
        impact._bump(Path(sys.argv[1]), "python", "goodfence-suppression-grown", "blocked")
        ok += 1
    except TimeoutError:
        pass
print(ok)
"#;
    let gate = Arc::new(Barrier::new(RS_THREADS + 1));
    let each = PY_EACH.to_string();
    let mut pys: Vec<_> = (0..PY_PROCS).map(|_| Worker::ready(python_run(script, &[&root, Path::new(&each)], &base))).collect();
    let rust: Vec<_> = (0..RS_THREADS).map(|_| {
        let (gate, base, root) = (gate.clone(), base.clone(), root.clone());
        std::thread::spawn(move || {
            gate.wait();
            let bump = || {
                let until = WriteBudget::Until(Instant::now() + Duration::from_secs(1));
                state::bump_in_with(&base, &root, "python", RULE, "blocked", now, until)
            };
            // Behind a thousand others a writer may run out of time, but then it says so.
            let count = || loop {
                match bump() {
                    Err(e) if e.code == "goodfence-state-lock-timeout" => {}
                    answer => break assert_eq!(answer.unwrap(), Recorded::Counted),
                }
            };
            (0..RS_EACH).map(|_| count()).count()
        })
    }).collect();
    gate.wait();
    pys.iter_mut().for_each(Worker::go);
    let rust_ok: usize = rust.into_iter().map(|t| t.join().unwrap()).sum();
    let py_ok: usize = pys.into_iter().map(Worker::finish).sum();
    assert_eq!((rust_ok, py_ok), (RS_THREADS * RS_EACH, PY_PROCS * PY_EACH), "every writer must get its turn");
    let text = std::fs::read(base.join("impact").join(state::COUNTS)).unwrap();
    let table = counts::parse(Some(&text)).expect("counts.json must stay canonical");
    let total: u64 = table.values().sum();
    assert_eq!(total as usize, rust_ok + py_ok, "a reported success was lost (rust={rust_ok}, python={py_ok})");
    assert_eq!(table.len(), 1);
    // And Python itself accepts the bytes Rust and Python wrote together.
    let check = python_run("from goodfence import impact\nprint('ready', flush=True); sys.stdin.readline()\nprint(len(impact.parse_counts(open(sys.argv[1]).read())))",
                           &[&base.join("impact").join(state::COUNTS)], &base);
    let mut check = Worker::ready(check);
    check.go();
    assert_eq!(check.finish(), 1);
}

#[test]
fn stop_session_state_loses_no_reported_success_across_engines() {
    let tmp = TempDirGuard::new("mixed_session");
    let repo = init_team_repo(&tmp.path);
    let base = tmp.path.join("state");
    let admin = Admin::open(&repo).unwrap();
    let store = Arc::new(SessionStore::open_with_base(&admin, Some(&base)).unwrap());
    let canonical: PathBuf = std::fs::canonicalize(&repo).unwrap();
    let script = r#"
import sys, time
from pathlib import Path
from goodfence.agent import hook
repo = Path(sys.argv[1])
target = hook._resolve_hook_state_target(repo)
print("ready", flush=True); sys.stdin.readline()
for _ in range(int(sys.argv[2])):
    hook._record_block_counts(target, "sess", "d", reset_cycle=False, deadline=time.monotonic() + 120, repo=repo, seed=None)
print(int(sys.argv[2]))
"#;
    let each = PY_EACH.to_string();
    let gate = Arc::new(Barrier::new(RS_THREADS + 1));
    let mut pys: Vec<_> = (0..PY_PROCS).map(|_| Worker::ready(python_run(script, &[&canonical, Path::new(&each)], &base))).collect();
    let rust: Vec<_> = (0..RS_THREADS).map(|_| {
        let (gate, store) = (gate.clone(), store.clone());
        std::thread::spawn(move || {
            gate.wait();
            (0..RS_EACH).filter(|_| {
                let deadline = Instant::now() + Duration::from_secs(120);
                crate::stop::gate::update_session(deadline, || store.record_block("sess", "d", false, (u64::MAX, u64::MAX), deadline, None)).is_ok()
            }).count()
        })
    }).collect();
    gate.wait();
    pys.iter_mut().for_each(Worker::go);
    let rust_ok: usize = rust.into_iter().map(|t| t.join().unwrap()).sum();
    let py_ok: usize = pys.into_iter().map(Worker::finish).sum();
    assert_eq!((rust_ok, py_ok), (RS_THREADS * RS_EACH, PY_PROCS * PY_EACH), "blocking writers must all succeed");
    let name = SessionStore::session_file_name("sess");
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(store.dir_path().join(name)).unwrap()).unwrap();
    assert_eq!(doc["total_blocks"], rust_ok + py_ok);
    assert_eq!(doc["block:d"], rust_ok + py_ok);
}
