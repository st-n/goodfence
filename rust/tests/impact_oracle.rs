//! Hand-counted observations from histories with an independent clock.
//! Each row is [episodes, open, repaired, removed, approved, expired, evicted, runs].

use goodfence_native::{
    authority::{Finding, Outcome},
    check::report::{Channel, Report},
    impact::{
        self,
        episodes::{self, End, Episode, Found, Run, Seen},
    },
    supervisor::{
        run_child_with_deadline, run_child_with_stdin_and_deadline, ChildRawOutput, ChildSpec,
    },
    sys,
};
use serde_json::Value;
use std::{
    fs,
    path::PathBuf,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Counts = [u32; 8];

const LEFT_OUT: [&str; 2] = [
    "temp_repository_is_left_out",
    "repository_below_cargo_target_is_left_out",
];
const STORIES: &[(&str, Counts)] = &[
    // Ten sightings of one finding.
    ("ten_runs_one_episode", [1, 1, 0, 0, 0, 0, 0, 10]),
    // One run sees one finding of each of two rules.
    ("two_findings_two_episodes", [2, 2, 0, 0, 0, 0, 0, 2]),
    // One run sees the same rule, file and symbol at three different lines.
    ("three_skips_with_one_symbol", [3, 3, 0, 0, 0, 0, 0, 3]),
    // Stop finds it on day one; check sees a different, clean file on day three.
    (
        "clean_check_closes_what_stop_opened",
        [1, 0, 1, 0, 0, 0, 0, 1],
    ),
    // A complete run reports the same finding even after an edit to the file.
    ("finding_stays_after_edit", [1, 1, 0, 0, 0, 0, 0, 2]),
    // The finding is still present when a person accepts it.
    ("accepted_is_not_repaired", [1, 0, 0, 0, 1, 0, 0, 2]),
    // The same cut evaluation sees one new finding and omits the prior one.
    ("cut_run_closes_nothing", [2, 2, 0, 0, 0, 0, 0, 2]),
    // A second branch reproduces the same rule, file, symbol and ordinal.
    ("same_finding_on_two_branches", [1, 1, 0, 0, 0, 0, 0, 2]),
    // A clean run has a different branch and no first-parent lineage.
    (
        "clean_check_on_another_branch_closes_nothing",
        [1, 1, 0, 0, 0, 0, 0, 1],
    ),
    // A clean run on another branch has the original head as its first parent.
    ("first_parent_lineage_can_close", [1, 0, 1, 0, 0, 0, 0, 1]),
    ("file_deleted_is_removed", [1, 0, 0, 1, 0, 0, 0, 1]),
    // Rename the affected file and report the same finding at the new path.
    ("skip_moved_to_another_file", [2, 1, 0, 1, 0, 0, 0, 2]),
    (
        "file_restored_to_target_is_removed",
        [1, 0, 0, 1, 0, 0, 0, 1],
    ),
    ("policy_loosened_is_not_repaired", [1, 0, 0, 1, 0, 0, 0, 1]),
    // Reproduce the finding the day after the repair; retain both sightings.
    ("back_after_repair", [1, 1, 0, 0, 0, 0, 0, 2]),
    ("still_open_before_fourteen_days", [1, 1, 0, 0, 0, 0, 0, 1]),
    ("expired_after_14_days", [1, 0, 0, 0, 0, 1, 0, 1]),
    // Fill all 512 open slots before adding one new finding on the next day.
    ("full_table", [513, 512, 0, 0, 0, 0, 1, 513]),
    ("old_consent_records_no_episode", [0, 0, 0, 0, 0, 0, 0, 0]),
    ("counts_switched_off", [0, 0, 0, 0, 0, 0, 0, 0]),
    // Reset discards the episode with its salt.
    ("reset_deletes_salt", [0, 0, 0, 0, 0, 0, 0, 0]),
    // One recorded episode, with no clear-text private identifier in state.
    ("no_name_on_disk", [1, 1, 0, 0, 0, 0, 0, 1]),
    ("temp_repository_is_left_out", [0, 0, 0, 0, 0, 0, 0, 0]),
    (
        "repository_below_cargo_target_is_left_out",
        [0, 0, 0, 0, 0, 0, 0, 0],
    ),
    // Two programs observe one identity with consent on and both writes admitted.
    ("two_programs_at_once", [1, 1, 0, 0, 0, 0, 0, 2]),
    // Open at Dec 31 23:59 UTC and repair at Jan 1 00:01 UTC.
    ("repair_crosses_month_boundary", [1, 0, 1, 0, 0, 0, 0, 1]),
    // Both complete evaluations report the same findings; the second uses cache.
    ("cached_run_preserves_findings", [2, 2, 0, 0, 0, 0, 0, 4]),
    // Both disappear after editing; only one was seen on a push to the target.
    (
        "target_push_changes_headline_only",
        [2, 0, 2, 0, 0, 0, 0, 3],
    ),
];

// Expected report values beyond the episode rows.
const REPORT_NUMBERS: &[(&str, u32)] = &[
    ("clean_check_closes_what_stop_opened.median_runs", 1),
    (
        "clean_check_closes_what_stop_opened.median_seconds",
        172_800,
    ),
    ("repair_crosses_month_boundary.median_seconds", 120),
    ("target_push_changes_headline_only.before_main", 1),
    // One of each end plus one open episode. Only repaired, removed and expired
    // belong to the rate denominator.
    ("repair_rate.numerator", 1),
    ("repair_rate.denominator", 3),
];

const BROKEN_LEDGER: &str = "A corrupt ledger has no trustworthy total. Reading it must \
    surface the fault. Recording must leave the corrupt bytes and the check's answer intact.";

const CONFIG: &str = "schema=1\nmode='team'\ntarget='origin/main'\nlanguages='auto'\n";
const BASELINE: &str = "schema=1\ndetector='goodfence/2'\n";
const DAY: i64 = 86_400;
const DECEMBER_END: i64 = 1_798_761_540; // 2026-12-31 23:59:00 UTC
const A: &str = "tests/fixture_private_alpha.py";
const B: &str = "tests/fixture_private_beta.py";
const RULE: &str = "goodfence-test-skip-added";
const OTHER: &str = "goodfence-test-gutted";
const SYMBOL: &str = "fixture_private_symbol";
const BRANCH: &str = "fixture-private-branch";
const TARGET: &str = "def test_ok():\n    assert abs(-1) == 1\n";
const SKIPPED: &str = "import pytest\n@pytest.mark.skip\ndef test_ok():\n    assert abs(-1) == 1\n";
const FIXED: &str = "def test_ok():\n    assert abs(-2) == 2\n";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn child(exe: PathBuf, cwd: PathBuf, args: &[&str], env: &[(&str, &str)]) -> ChildSpec {
    ChildSpec {
        exe,
        args: args.iter().map(|arg| (*arg).into()).collect(),
        cwd,
        env_overrides: env
            .iter()
            .map(|(key, value)| ((*key).into(), (*value).into()))
            .collect(),
        stdout_limit: 1 << 20,
        stderr_limit: 1 << 20,
    }
}

fn subprocess(story: &str, env: &[(&str, &str)]) -> ChildSpec {
    let mut spec = child(
        std::env::current_exe().unwrap(),
        std::env::current_dir().unwrap(),
        &["--exact", "impact_histories", "--nocapture"],
        env,
    );
    spec.env_overrides
        .push(("GF_IMPACT_ORACLE_STORY".into(), story.into()));
    spec
}

fn run(spec: &ChildSpec) -> ChildRawOutput {
    run_child_with_deadline(spec, Instant::now() + Duration::from_secs(8)).unwrap()
}

#[test]
fn impact_histories() {
    if let Ok(story) = std::env::var("GF_IMPACT_ORACLE_STORY") {
        if story == "record_sighting" {
            if let Ok(side) = std::env::var("GF_IMPACT_ORACLE_RACE_SIDE") {
                let [here, peer] = if side == "left" {
                    ["left", "right"]
                } else {
                    ["right", "left"]
                };
                fs::write(state().join(here), b"ready").unwrap();
                let deadline = Instant::now() + Duration::from_secs(3);
                while !state().join(peer).is_file() {
                    assert!(Instant::now() < deadline, "second writer did not arrive");
                    thread::park_timeout(Duration::from_millis(1));
                }
            }
            let root = PathBuf::from(std::env::var_os("GF_IMPACT_ORACLE_REPO").unwrap());
            let commit = std::env::var("GF_IMPACT_ORACLE_COMMIT").unwrap();
            let run = Run {
                seen: Seen::Stop,
                commit,
                base: None,
                complete: true,
                found: vec![found(A, 2)],
            };
            impact::observe(&root, run, Instant::now() + Duration::from_secs(1));
        } else {
            replay(&story);
        }
        return;
    }
    let persistent = std::env::var_os("GF_IMPACT_ORACLE_PERSISTENT_STATE");
    let parent = persistent
        .as_ref()
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .canonicalize()
        .unwrap();
    let scratch = parent.join(format!("gf-impact-oracle-{}", std::process::id()));
    let _ = sys::create_private_dir(&scratch).unwrap();
    let mut failures = Vec::new();
    for (story, _) in STORIES.iter().copied().chain([
        ("broken_ledger", [0; 8]),
        ("repair_rate", [0; 8]),
        ("stop_and_check_callers", [0; 8]),
        ("target_push_caller", [0; 8]),
    ]) {
        // Every other story has a temporary repository, which counts nothing when the state is permanent.
        if persistent.is_some() && !LEFT_OUT.contains(&story) {
            continue;
        }
        let state = scratch.join(story);
        let out = run(&subprocess(
            story,
            &[
                ("GOODFENCE_STATE_DIR", state.to_str().unwrap()),
                ("CI", ""),
                ("GOODFENCE_NO_LOCAL_METRICS", ""),
                ("GOODFENCE_HOOK_TEST", ""),
                ("PYTEST_CURRENT_TEST", ""),
                ("GIT_CONFIG_NOSYSTEM", "1"),
                (
                    "GIT_CONFIG_GLOBAL",
                    state.join("no-git-config").to_str().unwrap(),
                ),
                ("XDG_CONFIG_HOME", state.join("config").to_str().unwrap()),
            ],
        ));
        if out.exit_code != Some(0) {
            failures.push(format!(
                "{story}\n{}{}",
                text(&out.stdout),
                text(&out.stderr)
            ));
        } else {
            println!("{story} ok");
            for note in text(&out.stdout)
                .lines()
                .filter(|line| line.starts_with("Coverage:"))
            {
                println!("{note}");
            }
        }
    }
    fs::remove_dir_all(scratch).unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn found(file: &str, line: u64) -> Found {
    Found {
        rule: RULE.into(),
        file: file.into(),
        symbol: SYMBOL.into(),
        line,
        hard: true,
        approved: false,
    }
}

struct Repo {
    root: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.root.parent().unwrap());
    }
}

fn text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

impl Repo {
    fn git(&self, args: &[&str]) -> String {
        let spec = child("git".into(), self.root.clone(), args, &[]);
        let out = run(&spec);
        assert_eq!(
            out.exit_code,
            Some(0),
            "git {args:?}: {}",
            text(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn head(&self) -> String {
        self.git(&["rev-parse", "HEAD"]).trim().into()
    }

    fn write(&self, path: &str, body: &str) {
        let path = self.root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn commit(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", message]);
    }
}

fn fixture() -> Repo {
    let temp = std::env::temp_dir().join(format!("gf-impact-repo-{}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    let repo = Repo {
        root: temp.join("repo"),
    };
    fs::create_dir(&repo.root).unwrap();
    repo.git(&["init", "-q", "-b", "main"]);
    for (key, value) in [
        ("user.name", "Fixture"),
        ("user.email", "fixture@example.invalid"),
        ("commit.gpgsign", "false"),
        ("core.autocrlf", "false"),
        ("core.hooksPath", "/dev/null"),
        ("remote.origin.url", "../origin.git"),
        ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"),
    ] {
        repo.git(&["config", key, value]);
    }
    repo.write(".goodfence/config.toml", CONFIG);
    repo.write(".goodfence/baseline.toml", BASELINE);
    repo.write(A, TARGET);
    repo.write(B, TARGET);
    repo.commit("target policy and tests");
    repo.git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    repo.git(&["switch", "-qc", BRANCH]);
    repo.write(A, SKIPPED);
    repo
}

fn state() -> PathBuf {
    PathBuf::from(std::env::var_os("GOODFENCE_STATE_DIR").unwrap()).join("impact")
}

fn consent(version: &[u8]) {
    let dir = sys::create_private_dir(&state()).unwrap();
    sys::atomic_write_private(&dir, "enabled", version).unwrap();
}

fn cli_spec(repo: &Repo, args: &[&str], env: &[(&str, &str)]) -> ChildSpec {
    let binary = std::env::var_os("GOODFENCE_TEST_BIN")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_goodfence").into());
    child(binary.into(), repo.root.clone(), args, env)
}

fn cli(repo: &Repo, args: &[&str], expected_exit: i32) -> ChildRawOutput {
    let out = run(&cli_spec(repo, args, &[]));
    assert_eq!(
        out.exit_code,
        Some(expected_exit),
        "{args:?}\n{}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    out
}

fn report(repo: &Repo) -> Value {
    serde_json::from_slice(&cli(repo, &["impact", "--json"], 0).stdout).unwrap()
}

fn compare(story: &str, all: &[Episode]) {
    let mut actual = [0; 8];
    for ep in all {
        actual[0] += 1;
        actual[match ep.end {
            End::Open => 1,
            End::Repaired => 2,
            End::Removed => 3,
            End::Approved => 4,
            End::Expired => 5,
            End::Evicted => 6,
        }] += 1;
        actual[7] += ep.runs;
    }
    let expected = STORIES.iter().find(|(name, _)| *name == story).unwrap().1;
    assert_eq!(
        actual, expected,
        "[episodes, open, repaired, removed, approved, expired, evicted, runs]"
    );
}

fn number(story: &str, label: &str) -> u32 {
    REPORT_NUMBERS
        .iter()
        .find(|(key, _)| *key == format!("{story}.{label}"))
        .unwrap()
        .1
}

fn record(repo: &Repo, seen: Seen, complete: bool, found: Vec<Found>) {
    let run = Run {
        seen,
        complete,
        found,
        commit: repo.head(),
        base: Some(repo.git(&["rev-parse", "origin/main"]).trim().into()),
    };
    impact::observe(&repo.root, run, Instant::now() + Duration::from_secs(1));
}

// The report adapter takes a fixed clock. It also exercises which information
// a caller actually supplies, including the target needed to tell a repair.
fn clocked(repo: &Repo, channel: Channel, timestamp: i64, complete: bool, findings: &[Found]) {
    let findings = findings
        .iter()
        .map(|f| Finding {
            severity: "HARD FAIL".into(),
            rule: f.rule.clone(),
            file: f.file.clone(),
            line: u32::try_from(f.line).unwrap(),
            symbol: f.symbol.clone(),
            expected: String::new(),
            actual: String::new(),
            detail: String::new(),
            anchor: "unused-finding-id".into(),
            words: String::new(),
            subject: vec![],
            amount: 1,
        })
        .collect::<Vec<_>>();
    let result = Outcome {
        ok: findings.is_empty(),
        mode: "team".into(),
        policy_digest: String::new(),
        hard_fail: findings.len(),
        warn: 0,
        waived: vec![],
        notices: vec![],
        advisory: vec![],
        findings,
        approved: vec![],
        for_ci: vec![],
        is_short: false,
        is_older: false,
        files_by_lang: Default::default(),
        unresolved_edges: Default::default(),
        tree: String::new(),
    };
    let report = Report {
        result: Ok(result),
        root: repo.root.clone(),
        ci: false,
        lease: None,
        channel,
        base: Some(repo.git(&["rev-parse", "origin/main"]).trim().into()),
        empty: None,
        complete,
        approved: vec![],
    };
    episodes::observe(&repo.root, &report, &repo.head(), timestamp).unwrap();
}

fn concurrent(repo: &Repo) {
    let head = repo.head();
    let spec = |side| {
        subprocess(
            "record_sighting",
            &[
                ("GF_IMPACT_ORACLE_REPO", repo.root.to_str().unwrap()),
                ("GF_IMPACT_ORACLE_COMMIT", &head),
                ("GF_IMPACT_ORACLE_RACE_SIDE", side),
            ],
        )
    };
    let [left, right] = [spec("left"), spec("right")];
    let output = thread::scope(|scope| {
        let left = scope.spawn(|| run(&left));
        let right = run(&right);
        [left.join().unwrap(), right]
    });
    for out in &output {
        assert_eq!(
            out.exit_code,
            Some(0),
            "{}{}",
            text(&out.stdout),
            text(&out.stderr)
        );
    }
    assert_ne!(output[0].child_pid, output[1].child_pid);
}

fn cached(repo: &Repo) {
    repo.write(B, SKIPPED);
    let args = [
        "check",
        "--target",
        "origin/main",
        "--workers",
        "1",
        "--json",
    ];
    let cold = cli(repo, &args, 1);
    let cache_dir = state().parent().unwrap().join("facts-cache");
    let caches: Vec<_> = fs::read_dir(cache_dir)
        .unwrap()
        .map(|dir| dir.unwrap().path().join("facts.idx"))
        .collect();
    assert_eq!(caches.len(), 1);
    let before = fs::read(&caches[0]).unwrap();
    assert!(!before.is_empty());
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(unix)]
    let inode = fs::metadata(&caches[0]).unwrap().ino();
    let warm = cli(repo, &args, 1);
    assert_eq!(cold.stdout, warm.stdout, "the warm verdict differs");
    assert_eq!(cold.stderr, warm.stderr, "the warm diagnostics differ");
    assert_eq!(
        fs::read(&caches[0]).unwrap(),
        before,
        "the warm run changed the cache index"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&caches[0]).unwrap().ino(),
        inode,
        "the warm run rewrote the cache index"
    );
}

fn clocks(repo: &Repo, story: &str) -> i64 {
    let (start, end) = if story == "repair_crosses_month_boundary" {
        (
            DECEMBER_END,
            1_798_761_660, // 2027-01-01 00:01:00 UTC
        )
    } else {
        let end = now();
        (end - 2 * DAY, end)
    };
    clocked(repo, Channel::Stop, start, true, &[found(A, 2)]);
    repo.write(A, FIXED);
    clocked(repo, Channel::Check, end, true, &[]);
    compare(story, &episodes::episodes(&repo.root, end).unwrap());
    let reported = report(repo);
    let hooks = reported["hooks"].as_array().unwrap();
    let row = &hooks[0];
    assert_eq!(
        row["median_seconds"],
        number(story, "median_seconds"),
        "{}",
        cli(repo, &["impact"], 0).stdout.escape_ascii()
    );
    if story == "clean_check_closes_what_stop_opened" {
        assert_eq!(row["median_runs"], number(story, "median_runs"));
    }
    end
}

fn repair_rate(repo: &Repo, story: &str) {
    let sight = |next| record(repo, Seen::Stop, true, next);
    let old = "tests/stale.py";
    repo.write(old, SKIPPED);
    clocked(
        repo,
        Channel::Stop,
        now() - 15 * DAY,
        true,
        &[found(old, 2)],
    );
    for path in [B, "tests/approved.py", "tests/open.py"] {
        repo.write(path, SKIPPED);
    }
    let [a, b, approved, open] =
        [A, B, "tests/approved.py", "tests/open.py"].map(|path| found(path, 2));
    sight(vec![a, b, approved.clone(), open.clone()]);
    repo.write(A, FIXED);
    fs::remove_file(repo.root.join(B)).unwrap();
    sight(vec![
        Found {
            approved: true,
            hard: false,
            ..approved
        },
        open,
    ]);
    let row = &report(repo)["hooks"][0];
    assert_eq!(
        row["rate"],
        100 * number(story, "numerator") / number(story, "denominator"),
        "{row}"
    );
}

fn replay(story: &str) {
    let repo = fixture();
    consent(if story == "old_consent_records_no_episode" {
        b"1\n"
    } else {
        b"2\n"
    });
    let sight = |seen, next| record(&repo, seen, true, next);
    let stop = |next| sight(Seen::Stop, next);
    let check = |next| sight(Seen::Check, next);
    let a = || found(A, 2);
    let mut at = None;
    match story {
        "ten_runs_one_episode" => {
            let start = now();
            for offset in 0..10 {
                clocked(
                    &repo,
                    Channel::Check,
                    start + offset,
                    true,
                    &[found(A, 2 + offset as u64)],
                );
            }
            at = Some(start + 9);
        }
        "two_findings_two_episodes" => stop(vec![
            a(),
            Found {
                rule: OTHER.into(),
                ..a()
            },
        ]),
        "three_skips_with_one_symbol" => stop(vec![found(A, 8), a(), found(A, 5)]),
        "clean_check_closes_what_stop_opened" | "repair_crosses_month_boundary" => {
            at = Some(clocks(&repo, story))
        }
        "finding_stays_after_edit" => {
            stop(vec![a()]);
            repo.write(A, &format!("{SKIPPED}\n# another edit\n"));
            check(vec![found(A, 3)]);
        }
        "accepted_is_not_repaired" => {
            stop(vec![a()]);
            check(vec![Found {
                approved: true,
                ..a()
            }]);
        }
        "cut_run_closes_nothing" => {
            stop(vec![a()]);
            repo.write(A, FIXED);
            repo.write(B, SKIPPED);
            record(&repo, Seen::Check, false, vec![found(B, 2)]);
        }
        "same_finding_on_two_branches" => {
            stop(vec![a()]);
            repo.git(&["switch", "-qc", "other"]);
            check(vec![a()]);
        }
        "clean_check_on_another_branch_closes_nothing" => {
            repo.commit("finding on the first branch");
            stop(vec![a()]);
            repo.git(&["switch", "-qc", "other", "origin/main"]);
            repo.write(A, FIXED);
            repo.commit("clean work on the second branch");
            check(vec![]);
        }
        "first_parent_lineage_can_close" => {
            repo.commit("finding committed");
            stop(vec![a()]);
            repo.git(&["switch", "-qc", "other"]);
            repo.write(A, FIXED);
            repo.commit("finding repaired");
            check(vec![]);
        }
        "file_deleted_is_removed" => {
            stop(vec![a()]);
            fs::remove_file(repo.root.join(A)).unwrap();
            check(vec![]);
        }
        "skip_moved_to_another_file" => {
            stop(vec![a()]);
            let renamed = "tests/fixture_private_renamed.py";
            repo.git(&["mv", "--", A, renamed]);
            check(vec![found(renamed, 2)]);
        }
        "file_restored_to_target_is_removed"
        | "policy_loosened_is_not_repaired"
        | "back_after_repair" => {
            stop(vec![a()]);
            match story {
                "file_restored_to_target_is_removed" => repo.write(A, TARGET),
                "policy_loosened_is_not_repaired" => repo.write(
                    ".goodfence/config.toml",
                    &CONFIG.replace("'auto'", "['rust']"),
                ),
                _ => repo.write(A, FIXED),
            }
            check(vec![]);
            if story == "back_after_repair" {
                let all = episodes::episodes(&repo.root, now()).unwrap();
                assert_eq!(all[0].end, End::Repaired);
                repo.write(A, SKIPPED);
                stop(vec![a()]);
            }
        }
        "still_open_before_fourteen_days" | "expired_after_14_days" => {
            let start = now() - 14 * DAY;
            clocked(&repo, Channel::Stop, start, true, &[a()]);
            at = Some(start + 14 * DAY - i64::from(story == "still_open_before_fourteen_days"));
        }
        "full_table" => {
            let start = now();
            let many: Vec<_> = (1..=512)
                .map(|line| Found {
                    symbol: format!("test_{line}"),
                    ..found(A, line)
                })
                .collect();
            // An incomplete evaluation may add findings without closing absent ones.
            for batch in many.chunks(64) {
                clocked(&repo, Channel::Stop, start, false, batch);
            }
            repo.write(B, SKIPPED);
            clocked(&repo, Channel::Stop, start + DAY, false, &[found(B, 1)]);
            at = Some(start + DAY);
        }
        "old_consent_records_no_episode" => {
            cli(&repo, &["check", "--workers", "1", "--json"], 1);
            assert!(report(&repo)["note"]
                .as_str()
                .unwrap()
                .contains("Only the monthly counts"));
        }
        "counts_switched_off" => {
            cli(&repo, &["impact", "--disable-local"], 0);
            stop(vec![a()]);
        }
        "reset_deletes_salt" => {
            stop(vec![a()]);
            let salt = state().join("salt");
            let before = fs::read(&salt).unwrap();
            let before_anchor = episodes::episodes(&repo.root, now()).unwrap()[0].anchor;
            cli(&repo, &["impact", "--reset-local"], 0);
            assert!(!salt.exists());
            compare(story, &episodes::episodes(&repo.root, now()).unwrap());
            stop(vec![a()]);
            assert_ne!(fs::read(&salt).unwrap(), before);
            assert_ne!(
                episodes::episodes(&repo.root, now()).unwrap()[0].anchor,
                before_anchor
            );
            return;
        }
        "no_name_on_disk" => {
            clocked(&repo, Channel::Stop, now(), true, &[a()]);
            let names = [
                A,
                SYMBOL,
                BRANCH,
                "unused-finding-id",
                repo.root.to_str().unwrap(),
                &repo.head(),
            ];
            for item in fs::read_dir(state()).unwrap() {
                let data = fs::read(item.unwrap().path()).unwrap();
                for name in names {
                    assert!(
                        !data.windows(name.len()).any(|part| part == name.as_bytes()),
                        "{name} in state"
                    );
                }
            }
        }
        "temp_repository_is_left_out" | "repository_below_cargo_target_is_left_out" => {
            let cargo = story == "repository_below_cargo_target_is_left_out";
            let tagged = repo.root.parent().unwrap().join("CACHEDIR.TAG");
            if cargo {
                fs::write(&tagged, b"test cache").unwrap();
            }
            let persistent = std::env::var_os("GF_IMPACT_ORACLE_PERSISTENT_STATE").is_some();
            if persistent && cargo {
                let observer_tmp = repo.root.parent().unwrap().join("observer-tmp");
                fs::create_dir(&observer_tmp).unwrap();
                let observe = || {
                    let result = run(&subprocess(
                        "record_sighting",
                        &[
                            ("GF_IMPACT_ORACLE_REPO", repo.root.to_str().unwrap()),
                            ("GF_IMPACT_ORACLE_COMMIT", &repo.head()),
                            ("TMPDIR", observer_tmp.to_str().unwrap()),
                        ],
                    ));
                    assert_eq!(
                        result.exit_code,
                        Some(0),
                        "{}{}",
                        text(&result.stdout),
                        text(&result.stderr)
                    );
                    episodes::episodes(&repo.root, now()).unwrap()
                };
                compare(story, &observe());
                fs::remove_file(tagged).unwrap();
                assert_eq!(observe().len(), 1, "the untagged control must record");
                return;
            }
            stop(vec![a()]);
            if !persistent {
                println!("Coverage: {story} tested the temporary-state exemption. The exclusion requires a non-temporary state directory.");
                let all = episodes::episodes(&repo.root, now()).unwrap();
                assert_eq!((all.len(), all[0].end, all[0].runs), (1, End::Open, 1));
                return;
            }
        }
        "two_programs_at_once" => concurrent(&repo),
        "cached_run_preserves_findings" => cached(&repo),
        "target_push_changes_headline_only" => {
            repo.write(B, SKIPPED);
            repo.commit("both findings committed");
            stop(vec![a(), found(B, 2)]);
            record(&repo, Seen::Target, false, vec![a()]);
            repo.write(A, FIXED);
            repo.write(B, FIXED);
            check(vec![]);
            let shown = report(&repo);
            let headline = shown["repaired_before_main"].as_u64().unwrap()
                + shown["removed_before_main"].as_u64().unwrap();
            assert_eq!(headline, u64::from(number(story, "before_main")), "{shown}");
        }
        "broken_ledger" => {
            stop(vec![a()]);
            let ledger = state().join("episodes.json");
            let broken = b"{broken";
            fs::write(&ledger, broken).unwrap();
            let out = cli(&repo, &["impact"], 2);
            assert!(!out.stderr.is_empty(), "{BROKEN_LEDGER}");
            let args = ["check", "--workers", "1", "--json", "--no-cache"];
            let disabled = run(&cli_spec(
                &repo,
                &args,
                &[("GOODFENCE_NO_LOCAL_METRICS", "1")],
            ));
            let active = cli(&repo, &args, 1);
            assert_eq!(
                (active.exit_code, active.stdout, active.stderr),
                (disabled.exit_code, disabled.stdout, disabled.stderr),
                "{BROKEN_LEDGER}"
            );
            assert_eq!(fs::read(ledger).unwrap(), broken, "{BROKEN_LEDGER}");
            return;
        }
        "repair_rate" => return repair_rate(&repo, story),
        "target_push_caller" => {
            repo.commit("one finding in the proposed target update");
            let old = repo.git(&["rev-parse", "origin/main"]);
            let input = format!(
                "refs/heads/{BRANCH} {} refs/heads/main {}\n",
                repo.head(),
                old.trim()
            );
            let hook = cli_spec(&repo, &["hook", "pre-push", "origin", "../origin.git"], &[]);
            let out = run_child_with_stdin_and_deadline(
                &hook,
                Some(input.as_bytes()),
                Instant::now() + Duration::from_secs(8),
            )
            .unwrap();
            assert_eq!(
                out.exit_code,
                Some(1),
                "{}{}",
                text(&out.stdout),
                text(&out.stderr)
            );
            let all = episodes::episodes(&repo.root, now()).unwrap();
            assert_eq!(all.len(), 1);
            assert!(all[0].seen.contains(&Seen::Target), "{all:?}");
            return;
        }
        "stop_and_check_callers" => {
            let hook = cli_spec(&repo, &["hook", "stop", "--host", "claude-code"], &[]);
            let out = run_child_with_stdin_and_deadline(
                &hook,
                Some(br#"{"session_id":"impact-oracle"}"#),
                Instant::now() + Duration::from_secs(8),
            )
            .unwrap();
            assert_eq!(out.exit_code, Some(0), "{}", text(&out.stderr));
            assert!(text(&out.stdout).contains(RULE), "{}", text(&out.stdout));
            let open = episodes::episodes(&repo.root, now()).unwrap();
            assert_eq!(
                open.len(),
                1,
                "Stop denied the finding and should have recorded it"
            );
            assert!(open[0].seen.contains(&Seen::Stop));
            repo.write(A, FIXED);
            cli(&repo, &["check", "--workers", "1", "--json"], 0);
            compare(
                "clean_check_closes_what_stop_opened",
                &episodes::episodes(&repo.root, now()).unwrap(),
            );
            return;
        }

        _ => unreachable!("{story}"),
    }
    let all = episodes::episodes(&repo.root, at.unwrap_or_else(now)).unwrap();
    compare(story, &all);
    if story == "two_findings_two_episodes" {
        let mut rules: Vec<_> = all.iter().map(|episode| episode.rule.as_str()).collect();
        rules.sort_unstable();
        assert_eq!(rules, [OTHER, RULE]);
        let shown = report(&repo);
        let rows = shown["hooks"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for (row, rule) in rows.iter().zip(rules) {
            assert_eq!(row["rule"], rule);
            assert_eq!(row["episodes"], 1);
            assert_eq!(row["open"], 1);
        }
    }
}
