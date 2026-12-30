//! Whole-class guard: every golden repository tree must return identical bytes without a cache,
//! with a fresh cache, with a filled cache, and after checking the other side of the comparison.
//! [`changes_a_cache_may_miss`] adds changes that keep the text of a file, which no golden tree has.

use crate::case::{self, Case, Commit, Entry, Mark, Place, Run, Tree};
use crate::repo::{self, Built};
use crate::{Scratch, TURN, engine, folder, leave_out_terminal, read, storable};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const WORKERS: usize = 8;

/// One commit and a change after it that is not committed, with the exit code of `check`. The text of a file stays, but its path,
/// its mode or its reader is another one.
fn changes_a_cache_may_miss() -> Vec<Case> {
    let tree = |files: &[(&str, &'static str, &[u8])]| -> Tree {
        files.iter().map(|&(path, mode, data)| (path.to_owned(), Entry { mode, data: data.to_vec() })).collect()
    };
    let case = |title: &str, policy: &str, before: Tree, after: Tree, code: i32| {
        let with_policy = |mut files: Tree| {
            files.insert(".goodfence/config.toml".into(), Entry { mode: "100644", data: policy.into() });
            files
        };
        let (answer, refs) = (vec![format!("exit {code}")], ["refs/heads/main", "refs/remotes/origin/main"]);
        Case {
            file: "cache.rs".into(),
            title: title.into(),
            sha256: false,
            place: Place::Usual,
            commits: vec![Commit { parents: vec![], refs: refs.map(str::to_owned).into(), tree: with_policy(before) }],
            head: "commit 1".into(),
            symbolic: vec![],
            index: None,
            worktree: with_policy(after),
            config: vec![],
            inside_git: Tree::new(),
            outside: Tree::new(),
            runs: vec![Run { args: vec!["check".into()], label: "same".into(), mark: Mark::Same, decided: false, answer, line: 0 }],
        }
    };
    const FILE: &str = "100644";
    let policy = "schema = 2\ntarget = \"origin/main\"\nsize.warn_lines = 1200\nsize.fail_lines = 2500\n";
    let ts = b"test('x', () => { expect(1).toBe(1); });\n";
    let swift = b"func testSomething() {\n    XCTAssertTrue(true)\n}\n";

    let layers = "[[layers.forbid]]\nid = \"no-vendor\"\nlangs = [\"rust\"]\nfrom = [\"src/**\"]\nto = [\"vendor/**\"]\nreason = \"r\"\n";
    let manifest = b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nfoo = \"0.1\"\n";
    let settings = b"[source.crates-io]\nreplace-with = \"vendored\"\n";
    let krate = tree(&[("Cargo.toml", FILE, manifest), ("src/lib.rs", FILE, b"pub fn ok() {}\n"), ("src/fake.rs", FILE, settings)]);
    let mut includes = krate.clone();
    includes.extend(tree(&[(".cargo/config.toml", FILE, b"include = [\"../src/fake.rs\"]\n")]));

    let cs = "using Xunit;\npublic class T {\n    [Fact]\n    public void A() { Assert.Equal(2, 1 + 1); }\n}\n";
    let utf16: Vec<u8> = "\u{feff}".encode_utf16().chain(cs.encode_utf16()).flat_map(u16::to_le_bytes).collect();
    let shared = ("shared/T.cs", FILE, &utf16[..]);

    let old = "schema = 1\nmode = \"team\"\ntarget = \"origin/main\"\nlanguages = [\"python\"]\n";
    let baseline = b"schema = 1\ndetector = \"goodfence/2\"\n\n[limits]\nwarn_lines = 1200\nhard_fail_lines = 2500\n\n[tests.\"python:tests\"]\nactive_tests = 0\nassert_calls = 0\n";
    let skipped = b"import pytest\n\n@pytest.mark.skip(reason=\"preexisting\")\ndef test_a():\n    assert 1 == 1\n";
    let with_mode = |mode| tree(&[(".goodfence/baseline.toml", FILE, baseline), ("tests/test_a.py", mode, skipped)]);
    // The target does not have the file. The cache knows it from another commit, at the old path. It is staged, because
    // the cache names a file that Git stores in another way than one that only the disk has.
    let mut moved = case("a new test of TypeScript moves", policy, Tree::new(), tree(&[("e2e/a.ts", FILE, ts)]), 1);
    let mut old_path = moved.commits[0].tree.clone();
    old_path.extend(tree(&[("src/a.ts", FILE, ts)]));
    moved.index = Some(moved.worktree.clone());
    moved.commits.push(Commit { parents: vec![1], refs: vec!["refs/heads/old".into()], tree: old_path });
    vec![
        moved,
        case(
            "a test of Swift is copied",
            policy,
            tree(&[("Sources/A.swift", FILE, swift)]),
            tree(&[("Sources/A.swift", FILE, swift), ("AppTests/A.swift", FILE, swift)]),
            1,
        ),
        case("settings of Cargo include a source file", &format!("{policy}{layers}"), krate, includes, 1),
        case(
            "a test in UTF-16 stands behind a link",
            policy,
            tree(&[("tests/a/T.cs", FILE, cs.as_bytes()), shared]),
            tree(&[("tests/a", "120000", b"../shared"), shared]),
            0,
        ),
        case("a test with an old skip becomes executable", old, with_mode(FILE), with_mode("100755"), 0),
    ]
}

#[derive(PartialEq, Eq)]
struct RawAnswer {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    output: Option<Vec<u8>>,
}

struct TempState(PathBuf);

impl TempState {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("golden-cache-parity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp state dir");
        Self(dir)
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn live_check_args(built: &Built, raw_args: &[String]) -> Option<Vec<String>> {
    if raw_args.first().map(String::as_str) != Some("check") {
        return None;
    }
    let args: Vec<String> = raw_args
        .iter()
        .filter(|arg| !matches!(arg.as_str(), "--ci" | "--no-cache"))
        .map(|arg| built.fill(arg))
        .collect();
    Some(args)
}

fn run_raw(built: &Built, state_dir: &Path, engine: &[String], args: &[String]) -> RawAnswer {
    let path = args
        .iter()
        .position(|arg| arg == "--output")
        .and_then(|i| args.get(i + 1))
        .map(|p| built.top.join("repo").join(p));
    let before = path.as_ref().and_then(|p| fs::read(p).ok());
    let full_args: Vec<String> = engine[1..].iter().chain(args.iter()).cloned().collect();
    let out = repo::start_with_state(&engine[0], full_args, &built.top, state_dir, b"");
    let output = path.as_ref().and_then(|p| fs::read(p).ok()).filter(|now| before.as_ref() != Some(now));
    if let (Some(p), Some(_)) = (&path, &output) {
        match before {
            Some(bytes) => fs::write(p, bytes).expect("restore output file"),
            None => fs::remove_file(p).expect("remove output file"),
        }
    }
    RawAnswer { code: out.exit_code, stdout: out.stdout, stderr: out.stderr, output }
}

fn clear_facts_cache(state_dir: &Path) {
    let dir = state_dir.join("facts-cache");
    if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
}

fn has_facts_idx(state_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(state_dir.join("facts-cache")) else { return false };
    entries.flatten().any(|e| e.path().join("facts.idx").is_file())
}

fn head_index(case: &Case) -> Option<usize> {
    if case.commits.is_empty() {
        return None;
    }
    match case.head.strip_prefix("commit ") {
        Some(n) => n.parse::<usize>().ok().map(|n| n - 1),
        None => case.commits.iter().position(|c| c.refs.iter().any(|r| r == &case.head)),
    }
}

fn other_index(case: &Case, head: usize) -> usize {
    let preferred = ["refs/remotes/origin/main", "origin/main", "main"];
    for target in preferred {
        if let Some(i) = case.commits.iter().enumerate().position(|(i, c)| i != head && c.refs.iter().any(|r| r == target)) {
            return i;
        }
    }
    (0..case.commits.len()).find(|&i| i != head).unwrap_or(head)
}

fn move_worktree_entries(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create folder");
    for entry in fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        fs::rename(entry.path(), to.join(name)).expect("move worktree entry");
    }
}

fn clear_worktree_entries(repo_dir: &Path) {
    for entry in fs::read_dir(repo_dir).expect("read repo dir") {
        let entry = entry.expect("dir entry");
        if entry.file_name() == ".git" {
            continue;
        }
        let path = entry.path();
        if entry.file_type().expect("file type").is_dir() {
            fs::remove_dir_all(path).expect("remove dir");
        } else {
            fs::remove_file(path).expect("remove file");
        }
    }
}

fn warm_other_side(case: &Case, built: &Built, state_dir: &Path, engine: &[String]) -> bool {
    if case.place != Place::Usual || !case.inside_git.is_empty() {
        return false;
    }
    let Some(head) = head_index(case) else { return false };
    let other = other_index(case, head);
    if other == head && case.index.is_none() && case.worktree == case.commits[head].tree {
        return false;
    }
    let Some(other_id) = built.ids.get(other) else { return false };
    let repo_dir = built.top.join("repo");
    let git_dir = repo_dir.join(".git");
    let saved_wt = built.top.join("saved-wt");
    let saved_head = fs::read(git_dir.join("HEAD")).expect("read HEAD");
    let saved_index = fs::read(git_dir.join("index")).ok();

    move_worktree_entries(&repo_dir, &saved_wt);
    fs::write(git_dir.join("HEAD"), format!("{other_id}\n")).expect("write other HEAD");
    repo::write_tree(&repo_dir, &case.commits[other].tree);
    repo::git(&built.top, &["read-tree", "HEAD"], b"");

    let report_args: Vec<String> = engine[1..].iter().cloned().chain(["report".into()]).collect();
    let _ = repo::start_with_state(&engine[0], report_args, &built.top, state_dir, b"");

    clear_worktree_entries(&repo_dir);
    move_worktree_entries(&saved_wt, &repo_dir);
    let _ = fs::remove_dir_all(&saved_wt);
    fs::write(git_dir.join("HEAD"), saved_head).expect("restore HEAD");
    if let Some(index) = saved_index {
        fs::write(git_dir.join("index"), index).expect("restore index");
    }
    true
}

fn describe_diff(case: &Case, args: &[String], phase: &str, want: &RawAnswer, got: &RawAnswer) -> String {
    format!(
        "{} ({}) `goodfence {}` differed in `{phase}`:\n  no-cache: exit={:?} stdout={}B stderr={}B out={}B\n  {phase}:  exit={:?} stdout={}B stderr={}B out={}B\n  no-cache stdout: {}\n  {phase} stdout:  {}\n  no-cache stderr: {}\n  {phase} stderr:  {}\n",
        case.file,
        case.title,
        args.join(" "),
        want.code,
        want.stdout.len(),
        want.stderr.len(),
        want.output.as_ref().map_or(0, Vec::len),
        got.code,
        got.stdout.len(),
        got.stderr.len(),
        got.output.as_ref().map_or(0, Vec::len),
        String::from_utf8_lossy(&want.stdout),
        String::from_utf8_lossy(&got.stdout),
        String::from_utf8_lossy(&want.stderr),
        String::from_utf8_lossy(&got.stderr),
    )
}

fn has_cacheable_source(case: &Case) -> bool {
    let trees = case.commits.iter().map(|c| &c.tree).chain([&case.worktree]).chain(case.index.iter());
    trees.flat_map(|t| t.keys()).any(|p| goodfence_native::resolvers::classify_source(p).is_some())
}

fn check_case(case: &Case, folder: PathBuf, state_dir: PathBuf, engine: &[String]) -> (usize, usize, usize, Vec<String>) {
    let built = Built::new_with_state(case, folder, state_dir.clone());
    let built_at = Instant::now();
    let mut commands = Vec::new();
    let mut seen = BTreeSet::new();
    for run in &case.runs {
        if let Some(args) = live_check_args(&built, &run.args)
            && seen.insert(args.clone())
        {
            commands.push(args);
        }
    }
    if commands.is_empty() {
        return (0, 0, 0, Vec::new());
    }
    let mut baselines = Vec::with_capacity(commands.len());
    let mut cached = 0usize;
    let mut other_cached = 0usize;
    let mut diffs = Vec::new();
    for args in &commands {
        let mut nocache = args.clone();
        nocache.push("--no-cache".into());
        let base = run_raw(&built, &state_dir, engine, &nocache);
        // A fault inside one check gives the same wrong answer in every phase.
        let code = format!("exit {}", base.code.unwrap_or(-1));
        if let Some(run) = case.runs.iter().find(|run| run.args == *args && run.mark == Mark::Same)
            && !run.answer[0].starts_with(&code)
        {
            diffs.push(format!("{} ({}): {code} without a cache, recorded is {}\n", case.file, case.title, run.answer[0]));
        }

        // Ensure git object mtime/ctime strictly precede any facts.idx written below.
        if let Some(wait) = Duration::from_millis(5).checked_sub(built_at.elapsed()) {
            std::thread::sleep(wait);
        }
        clear_facts_cache(&state_dir);
        let fresh = run_raw(&built, &state_dir, engine, args);
        if fresh != base {
            diffs.push(describe_diff(case, args, "fresh-cache", &base, &fresh));
        }
        if has_facts_idx(&state_dir) {
            cached += 1;
            let filled = run_raw(&built, &state_dir, engine, args);
            if filled != base {
                diffs.push(describe_diff(case, args, "filled-cache", &base, &filled));
            }
        }
        baselines.push(base);
    }

    clear_facts_cache(&state_dir);
    if cached > 0 && warm_other_side(case, &built, &state_dir, engine) {
        if has_facts_idx(&state_dir) {
            other_cached += 1;
        }
        for (args, base) in commands.iter().zip(&baselines) {
            let after_other = run_raw(&built, &state_dir, engine, args);
            if after_other != *base {
                diffs.push(describe_diff(case, args, "after-other-side", base, &after_other));
            }
        }
    }
    (commands.len(), cached, other_cached, diffs)
}

#[test]
fn golden_cache_parity() {
    let _turn = TURN.lock();
    for name in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY"] {
        assert!(std::env::var_os(name).is_none(), "unset {name} for this test");
    }
    let start = Instant::now();
    let engine = engine();
    let shared = case::read_shared(&folder().join("shared.txt"));
    let only = std::env::var("GOLDEN_ONLY").unwrap_or_default();
    let mut cases = read("cases", |file, text| case::read_cases(file, text, &shared));
    cases.extend(changes_a_cache_may_miss());
    leave_out_terminal(std::env::consts::OS, &mut cases);
    cases.retain(|case| {
        storable(std::env::consts::OS, &case.trees())
            && has_cacheable_source(case)
            && case.runs.iter().any(|run| run.args.first().map(String::as_str) == Some("check"))
            && (only.is_empty() || case.file.contains(&only) || case.title.contains(&only))
    });
    assert!(!cases.is_empty(), "no golden cases selected");

    let scratch = Scratch::new("cache-parity");
    let states = TempState::new();
    let next = AtomicUsize::new(0);
    let total_runs = AtomicUsize::new(0);
    let total_cached = AtomicUsize::new(0);
    let total_other_cached = AtomicUsize::new(0);
    let failures = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..WORKERS {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(case) = cases.get(i) else { break };
                    let repo_dir = scratch.0.join(i.to_string());
                    // Leave state_dir absent so goodfence creates it with 0700 private permissions.
                    let state_dir = states.0.join(i.to_string());
                    let (runs, cached, other_cached, diffs) = check_case(case, repo_dir.clone(), state_dir.clone(), &engine);
                    total_runs.fetch_add(runs, Ordering::Relaxed);
                    total_cached.fetch_add(cached, Ordering::Relaxed);
                    total_other_cached.fetch_add(other_cached, Ordering::Relaxed);
                    let _ = fs::remove_dir_all(&repo_dir);
                    let _ = fs::remove_dir_all(&state_dir);
                    if !diffs.is_empty() {
                        failures.lock().expect("no panic").extend(diffs);
                    }
                }
            });
        }
    });
    let elapsed = start.elapsed();
    let failures = failures.into_inner().expect("no panic");
    let runs = total_runs.load(Ordering::Relaxed);
    let cached = total_cached.load(Ordering::Relaxed);
    let other_cached = total_other_cached.load(Ordering::Relaxed);
    println!(
        "golden cache parity: {} cases, {runs} checks ({cached} filled-cache, {other_cached} other-side-cached) in {:.1}s ({} mismatches)",
        cases.len(),
        elapsed.as_secs_f32(),
        failures.len()
    );
    assert!(cached > 0, "no facts.idx cache was populated");
    assert!(
        failures.is_empty(),
        "{} cache parity mismatches (showing up to 10):\n{}",
        failures.len(),
        failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
    );
}
