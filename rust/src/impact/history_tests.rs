//! A repository with a fixed clock, and what became of its findings.
use super::{
    episodes::{End, Episode, Found, Run, Seen, history_in, record},
    ledger::{FORGET, LEDGER, LEFT_OUT_MAX, OPEN_MAX, SALT},
    report::Summary,
    state::{self, Consent, ENABLED, Recorded},
};
use crate::authority::Outcome;
use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

const SKIP: &str = "goodfence-test-skip-added";
const START: i64 = 1_798_000_000;
const DAY: i64 = 86_400;
static NEXT: AtomicU32 = AtomicU32::new(0);

struct World {
    top: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.top);
    }
}

fn skip(file: &str, line: u64) -> Found {
    Found { rule: SKIP.into(), file: file.into(), symbol: "*".into(), line, hard: true, approved: false }
}

impl World {
    /// A repository with `tests/a.py` and `tests/b.py` on `main`, and the branch `work` checked out.
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let top = std::env::temp_dir().join(format!("gf-history-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(top.join("repo/tests")).unwrap();
        let world = Self { top };
        world.git(&["init", "-q", "-b", "main"]);
        world.write("tests/a.py", "one\n");
        world.write("tests/b.py", "two\n");
        world.commit();
        world.git(&["checkout", "-q", "-b", "work"]);
        world.allow(Consent::EPISODES);
        world
    }
    fn base(&self) -> PathBuf {
        self.top.join("state/goodfence")
    }
    fn repo(&self) -> PathBuf {
        self.top.join("repo")
    }
    fn file(&self, name: &str) -> PathBuf {
        self.base().join("impact").join(name)
    }
    fn allow(&self, consent: &[u8]) {
        let dir = state::open_state_in(&self.base(), None, true).unwrap();
        crate::sys::atomic_write_private(&dir, ENABLED, consent).unwrap();
    }
    fn write(&self, path: &str, text: &str) {
        std::fs::write(self.repo().join(path), text).unwrap();
    }
    #[allow(clippy::disallowed_methods)] // Only Git makes a repository as Git makes it.
    fn git_in(&self, folder: &Path, args: &[&str]) -> String {
        let done = Command::new("git").arg("-C").arg(folder).args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"]).args(args).output().unwrap();
        assert!(done.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&done.stderr));
        String::from_utf8(done.stdout).unwrap().trim().to_owned()
    }
    fn git(&self, args: &[&str]) -> String {
        self.git_in(&self.repo(), args)
    }
    fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", "x"]);
    }
    fn run(&self, seen: Seen, found: &[Found]) -> Run {
        Run { seen, commit: self.git(&["rev-parse", "HEAD"]), base: Some(self.git(&["rev-parse", "main"])), complete: true, found: found.to_vec() }
    }
    fn record(&self, run: &Run, now: i64) -> Recorded {
        record(&self.base(), &self.repo(), run, now, Instant::now() + Duration::from_secs(20)).unwrap()
    }
    fn check(&self, found: &[Found], now: i64) {
        self.record(&self.run(Seen::Check, found), now);
    }
    fn episodes(&self, now: i64) -> Vec<Episode> {
        let (mut all, _) = history_in(&self.base(), Some(&self.repo()), now).unwrap();
        all.sort_by_key(|e| (e.first, e.anchor));
        all
    }
    fn ends(&self, now: i64) -> Vec<End> {
        self.episodes(now).iter().map(|e| e.end).collect()
    }
    /// The number in the report, and its text.
    fn left_out(&self, now: i64) -> (Option<u64>, String) {
        let summary = Summary::read(&self.base(), &self.repo(), false, now).unwrap();
        let json: serde_json::Value = serde_json::from_str(&summary.json()).unwrap();
        (json["left_out"].as_u64(), summary.text())
    }
    /// An edited `tests/a.py` with a finding that a stop saw.
    fn stopped(&self) {
        self.write("tests/a.py", "one\nskip\n");
        self.record(&self.run(Seen::Stop, &[skip("tests/a.py", 2)]), START);
    }
}

#[test]
fn ten_runs_are_one_episode_and_an_edit_repairs_it() {
    let w = World::new();
    w.stopped();
    for i in 1..10 {
        w.check(&[skip("tests/a.py", 2 + i as u64)], START + i);
    }
    let all = w.episodes(START + 10);
    assert_eq!((all.len(), all[0].runs, all[0].first, all[0].last, all[0].end), (1, 10, START, START + 9, End::Open));
    assert_eq!(all[0].seen, [Seen::Check, Seen::Stop].into());
    w.write("tests/a.py", "one\nfixed\n");
    w.check(&[], START + 60);
    let all = w.episodes(START + 60);
    assert_eq!((all[0].end, all[0].ended, all[0].runs), (End::Repaired, Some(START + 60), 10));
}

#[test]
fn equal_findings_are_told_apart_by_their_number() {
    let w = World::new();
    w.write("tests/a.py", "one\nskip\nskip\nskip\n");
    w.check(&[skip("tests/a.py", 4), skip("tests/a.py", 2), skip("tests/a.py", 3)], START);
    assert_eq!(w.ends(START), [End::Open; 3]);
    w.write("tests/a.py", "one\nskip\nskip\nfixed\n");
    w.check(&[skip("tests/a.py", 2), skip("tests/a.py", 3)], START + 1);
    let mut ends = w.ends(START + 1);
    ends.sort_by_key(|end| *end as u8);
    assert_eq!(ends, [End::Open, End::Open, End::Repaired]);
}

#[test]
fn a_finding_that_is_gone_without_a_repair_is_removed() {
    type Act = fn(&World);
    let acts: [(&str, Act); 4] = [
        ("deleted", |w| std::fs::remove_file(w.repo().join("tests/a.py")).unwrap()),
        ("the version of the target", |w| w.write("tests/a.py", "one\n")),
        ("the same with other line ends", |w| w.write("tests/a.py", "one\r\n")),
        ("no edit", |_| ()),
    ];
    for (name, act) in acts {
        let w = World::new();
        w.stopped();
        act(&w);
        w.check(&[], START + 1);
        assert_eq!(w.ends(START + 1), [End::Removed], "{name}");
    }
}

#[test]
fn a_skip_in_another_file_is_a_new_episode_and_no_repair() {
    let w = World::new();
    w.stopped();
    w.write("tests/a.py", "one\nother\n");
    w.write("tests/b.py", "two\nskip\n");
    w.check(&[skip("tests/b.py", 2)], START + 1);
    assert_eq!(w.ends(START + 1), [End::Removed, End::Open]);
}

#[test]
fn an_approved_finding_is_not_repaired() {
    let w = World::new();
    w.stopped();
    let approved = Found { approved: true, hard: false, ..skip("tests/a.py", 2) };
    w.check(&[approved], START + 1);
    let all = w.episodes(START + 1);
    assert_eq!((all[0].end, all[0].runs, all[0].last), (End::Approved, 2, START + 1), "the approving run saw it too");
    w.write("tests/a.py", "one\nfixed\n");
    w.check(&[], START + 2);
    assert_eq!(w.ends(START + 2), [End::Approved]);
}

/// The verdict lists neither of them among its findings, and both are still in the code.
#[test]
fn what_an_owner_or_the_ci_lets_through_is_not_repaired() {
    let found = || Outcome::blocked(SKIP, "tests/a.py", "*").findings;
    let clean = || Outcome::of("team", vec![]);
    for (outcome, end) in [
        (Outcome { approved: found(), ..clean() }, End::Approved),
        (Outcome { for_ci: found(), ..clean() }, End::Open),
        (clean(), End::Repaired),
    ] {
        let w = World::new();
        w.write("tests/a.py", "one\nskip\n");
        w.check(&Found::all(&Outcome { findings: found(), ..clean() }), START);
        w.write("tests/a.py", "one\nskip\nmore\n");
        w.check(&Found::all(&outcome), START + 1);
        assert_eq!(w.ends(START + 1), [end]);
    }
}

#[test]
fn a_run_that_did_not_see_everything_closes_nothing() {
    let w = World::new();
    w.stopped();
    w.write("tests/a.py", "one\nfixed\n");
    w.record(&Run { complete: false, ..w.run(Seen::Check, &[]) }, START + 1);
    let rule = |rule: &str, file: &str| Found { rule: rule.into(), ..skip(file, 1) };
    w.check(&[rule("goodfence-policy-mixed", ".goodfence/config.toml")], START + 2);
    w.check(&[rule("goodfence-entry-unreadable", "tests/a.py")], START + 3);
    // It is listed as a warning, so it is not gone.
    w.check(&[Found { hard: false, ..skip("tests/a.py", 2) }], START + 4);
    // Without the version of the target nobody knows whether the edit was only taken back.
    w.record(&Run { base: None, ..w.run(Seen::Check, &[]) }, START + 5);
    assert_eq!(w.episodes(START + 5).iter().find(|e| e.rule == SKIP).unwrap().end, End::Open);
    w.check(&[], START + 6);
    assert_eq!(w.episodes(START + 6).iter().find(|e| e.rule == SKIP).unwrap().end, End::Repaired);
}

#[test]
fn only_a_stop_can_tell_that_the_policy_is_in_order_again() {
    let w = World::new();
    w.write("tests/a.py", "one\nskip\n");
    let drift = Found { rule: "goodfence-policy-drift".into(), ..skip("tests/a.py", 1) };
    w.record(&w.run(Seen::Stop, &[drift]), START);
    w.write("tests/a.py", "one\nfixed\n");
    w.check(&[], START + 1);
    assert_eq!(w.ends(START + 1), [End::Open]);
    w.record(&w.run(Seen::Stop, &[]), START + 2);
    assert_eq!(w.ends(START + 2), [End::Repaired]);
}

#[test]
fn only_the_same_place_or_a_later_commit_closes_an_episode() {
    let w = World::new();
    let other = w.top.join("other");
    w.git(&["worktree", "add", "-q", "-b", "other", other.to_str().unwrap()]);
    let elsewhere = |found: &[Found], now| {
        let run = Run { commit: w.git_in(&other, &["rev-parse", "HEAD"]), ..w.run(Seen::Check, found) };
        record(&w.base(), &other, &run, now, Instant::now() + Duration::from_secs(20)).unwrap();
    };
    w.stopped();
    elsewhere(&[], START + 1); // The same commit, but nobody committed the finding.
    assert_eq!(w.ends(START + 1), [End::Open]);
    w.commit();
    w.check(&[skip("tests/a.py", 2)], START + 2);
    elsewhere(&[], START + 3); // That commit is not in the history of the other branch.
    assert_eq!(w.ends(START + 3), [End::Open]);
    w.git_in(&other, &["merge", "-q", "--ff-only", "work"]);
    std::fs::write(other.join("tests/a.py"), "one\nfixed\n").unwrap();
    elsewhere(&[], START + 4);
    assert_eq!(w.ends(START + 4), [End::Repaired]);
}

#[test]
fn another_branch_in_the_same_folder_closes_nothing() {
    let w = World::new();
    w.stopped();
    w.git(&["checkout", "-q", "-b", "next"]);
    w.write("tests/a.py", "one\nfixed\n");
    w.check(&[], START + 1);
    assert_eq!(w.ends(START + 1), [End::Open]);
}

#[test]
fn a_push_judges_the_commit_and_not_the_folder() {
    let w = World::new();
    w.stopped();
    w.record(&w.run(Seen::Push, &[]), START + 1);
    assert_eq!(w.ends(START + 1), [End::Open], "the finding is in no commit yet");
    w.commit();
    w.record(&w.run(Seen::Push, &[skip("tests/a.py", 2)]), START + 2);
    w.write("tests/a.py", "one\nfixed\n");
    w.git(&["commit", "-q", "-a", "--amend", "-m", "y"]);
    w.record(&w.run(Seen::Push, &[]), START + 3);
    assert_eq!(w.ends(START + 3), [End::Repaired]);
}

#[test]
fn a_finding_that_comes_back_opens_its_episode_again() {
    let w = World::new();
    w.stopped();
    w.write("tests/a.py", "one\nfixed\n");
    w.check(&[], START + 1);
    w.check(&[skip("tests/a.py", 2)], START + 1 + FORGET);
    let all = w.episodes(START + 1 + FORGET);
    assert_eq!((all.len(), all[0].end, all[0].ended, all[0].runs), (1, End::Open, None, 2));
    w.write("tests/a.py", "one\nfixed again\n");
    w.check(&[], START + 2 + FORGET);
    w.check(&[skip("tests/a.py", 2)], START + 3 + 2 * FORGET);
    assert_eq!(w.ends(START + 3 + 2 * FORGET), [End::Repaired, End::Open]);
}

#[test]
fn an_episode_expires_after_fourteen_days() {
    let w = World::new();
    w.stopped();
    assert_eq!(w.ends(START + 14 * DAY - 1), [End::Open]);
    let all = w.episodes(START + 20 * DAY);
    assert_eq!((all[0].end, all[0].ended), (End::Expired, Some(START + 14 * DAY)));
}

fn many(file: &str, count: usize) -> Vec<Found> {
    (0..count).map(|i| Found { symbol: format!("test_{i}"), ..skip(file, 1 + i as u64) }).collect()
}

#[test]
fn a_run_with_very_many_findings_opens_64_and_says_how_many_it_left_out() {
    let w = World::new();
    w.write("tests/a.py", "one\nskip\n");
    w.check(&many("tests/a.py", 64), START);
    assert_eq!((w.episodes(START).len(), w.left_out(START).0), (64, Some(0)));
    assert!(!w.left_out(START).1.contains("left out"));

    let w = World::new();
    w.write("tests/a.py", "one\nskip\n");
    w.check(&many("tests/a.py", 65), START);
    assert_eq!((w.episodes(START).len(), w.left_out(START).0), (64, Some(1)));
    assert!(w.left_out(START).1.contains("\n1 more finding was left out of these numbers: one run adds at most 64 new ones."), "{}", w.left_out(START).1);
    w.check(&many("tests/a.py", 165), START + 1);
    assert_eq!((w.episodes(START + 1).len(), w.left_out(START + 1).0), (128, Some(37)));
    assert!(w.left_out(START + 1).1.contains("\n37 more findings were left out of these numbers"));
}

#[test]
fn a_finding_that_was_left_out_never_gets_a_later_first_day() {
    let w = World::new();
    let found = many("tests/a.py", 65);
    w.write("tests/a.py", "one\nskip\n");
    for day in 0..20 {
        w.check(&found, START + day * DAY);
    }
    let first_and_runs = |now| w.episodes(now).iter().map(|e| (e.first, e.runs)).collect::<Vec<_>>();
    assert_eq!(first_and_runs(START + 19 * DAY), [(START, 20); 64]);
    w.write("tests/a.py", "one\nfixed\n");
    w.check(&[], START + 20 * DAY);
    assert_eq!(w.ends(START + 20 * DAY), [End::Repaired; 64]);
    // It comes back within 14 days, so it is the same one.
    w.check(&found, START + 32 * DAY);
    assert_eq!(first_and_runs(START + 32 * DAY), [(START, 21); 64]);
    // Another finding has room in every run.
    w.check(&[found.clone(), vec![skip("tests/b.py", 1)]].concat(), START + 33 * DAY);
    assert_eq!(first_and_runs(START + 33 * DAY)[64..], [(START + 33 * DAY, 1)]);
    // An expired episode opens again within 14 days, so a finding that was left out is known for as long.
    w.check(&found, START + 61 * DAY);
    assert_eq!((w.episodes(START + 61 * DAY).len(), w.left_out(START + 61 * DAY).0), (65, Some(1)));
    // After that each is a new one.
    w.check(&found, START + 90 * DAY);
    assert_eq!(first_and_runs(START + 90 * DAY)[65..], [(START + 90 * DAY, 1); 64]);
    assert_eq!(w.left_out(START + 90 * DAY).0, Some(2));
}

#[test]
fn findings_beyond_the_room_for_left_out_ones_are_not_new_later() {
    let w = World::new();
    let found = many("tests/a.py", 64 + LEFT_OUT_MAX + 1);
    w.write("tests/a.py", "one\nskip\n");
    w.check(&found, START);
    w.check(&found, START + 1);
    assert_eq!(w.episodes(START + 1).iter().map(|e| (e.first, e.runs)).collect::<Vec<_>>(), [(START, 2); 64]);
    let text = Summary::read(&w.base(), &w.repo(), false, START + 1).unwrap().text();
    assert!(text.contains(&format!("\nAt least {LEFT_OUT_MAX} more findings were left out")), "{text}");
}

#[test]
fn very_many_findings_that_moved_to_another_file_are_not_repaired() {
    let w = World::new();
    w.write("tests/a.py", "one\nskip\n");
    w.check(&many("tests/a.py", 64), START);
    w.write("tests/a.py", "one\nfixed\n");
    w.write("tests/b.py", "two\nskip\n");
    w.check(&many("tests/b.py", 128), START + 1);
    let of_a: Vec<_> = w.episodes(START + 1).into_iter().filter(|e| e.first == START).map(|e| e.end).collect();
    assert_eq!(of_a, [End::Removed; 64]);
}

#[test]
fn a_full_store_evicts_what_was_not_seen_for_longest() {
    let w = World::new();
    w.stopped();
    for some in many("tests/b.py", OPEN_MAX).chunks(64) {
        w.record(&Run { complete: false, ..w.run(Seen::Check, some) }, START + 1);
    }
    let evicted: Vec<_> = w.episodes(START + 1).into_iter().filter(|e| e.end == End::Evicted).collect();
    assert_eq!(evicted.iter().map(|e| e.first).collect::<Vec<_>>(), [START]);
    assert_eq!(w.ends(START + 1).iter().filter(|end| **end == End::Open).count(), OPEN_MAX);
}

#[test]
fn nothing_is_recorded_without_the_new_consent() {
    let w = World::new();
    for consent in [&b"1\n"[..], b"2", b"3\n"] {
        w.allow(consent);
        w.stopped();
        assert!(!w.file(LEDGER).exists() && !w.file(SALT).exists(), "{consent:?}");
    }
    w.allow(Consent::EPISODES);
    w.write(".goodfence-no-local-metrics", "");
    w.stopped();
    assert!(!w.file(LEDGER).exists(), "the repository forbids it");
}

#[test]
fn a_repository_can_forbid_it_while_the_run_waits_for_its_turn() {
    let w = World::new();
    w.stopped();
    let dir = state::open_state_in(&w.base(), None, false).unwrap();
    let lock = dir.state_lock_until(Instant::now() + Duration::from_secs(1)).unwrap();
    let run = w.run(Seen::Check, &[skip("tests/a.py", 2)]);
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| w.record(&run, START + 1));
        std::thread::sleep(Duration::from_millis(300)); // Time to pass the first look and to meet the held lock.
        w.write(".goodfence-no-local-metrics", "");
        drop(lock);
        assert_eq!(waiting.join().unwrap(), Recorded::Declined);
    });
    assert_eq!(w.episodes(START + 1)[0].runs, 1);
}

#[test]
fn no_name_is_on_the_disk() {
    let w = World::new();
    w.stopped();
    w.commit();
    w.record(&w.run(Seen::Push, &[Found { symbol: "test_secret".into(), ..skip("tests/a.py", 2) }]), START + 1);
    let head = w.git(&["rev-parse", "HEAD"]);
    let names = ["tests", "a.py", "test_secret", "work", "gf-history", &head[..8]];
    for file in std::fs::read_dir(w.base().join("impact")).unwrap() {
        let path = file.unwrap().path();
        let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        for name in names {
            assert!(!text.contains(name), "{} holds {name}", path.display());
        }
    }
    assert!(std::fs::read_to_string(w.file(LEDGER)).unwrap().contains(SKIP), "a rule stays readable");
    // Another machine has another salt, and so other marks.
    let second = World::new();
    second.stopped();
    assert_ne!(second.episodes(START)[0].anchor, w.episodes(START)[0].anchor);
}

#[test]
fn a_damaged_store_is_never_written_over() {
    let w = World::new();
    w.stopped();
    let text = b"{\"schema\":3,\"rows\":[]}\n";
    let dir = state::open_state_in(&w.base(), None, false).unwrap();
    crate::sys::atomic_write_private(&dir, LEDGER, text).unwrap();
    let run = w.run(Seen::Check, &[skip("tests/a.py", 2)]);
    assert!(record(&w.base(), &w.repo(), &run, START, Instant::now() + Duration::from_secs(20)).is_err());
    assert_eq!(std::fs::read(w.file(LEDGER)).unwrap(), text);
}

#[test]
fn two_programs_at_once_lose_nothing() {
    let w = World::new();
    let run = |i: u32| Run { complete: false, ..w.run(Seen::Check, &[Found { symbol: format!("test_{i}"), ..skip("tests/a.py", 1) }]) };
    std::thread::scope(|scope| {
        for i in 0..4 {
            let (w, run) = (&w, run(i));
            scope.spawn(move || assert_eq!(w.record(&run, START), Recorded::Counted));
        }
    });
    assert_eq!(w.ends(START).len(), 4);
}

/// The state folder of the other tests is temporary itself, and then nothing is left out.
#[test]
fn a_repository_that_somebody_throws_away_is_left_out() {
    let (base, lasting) = (Path::new("/no such folder/state"), Path::new("/no such folder/repo"));
    assert!(state::is_left_out(base, &std::env::temp_dir().join("x")));
    assert!(!state::is_left_out(&std::env::temp_dir().join("state"), &std::env::temp_dir().join("x")));
    assert!(!state::is_left_out(base, lasting));
    let made = World::new();
    std::fs::write(made.top.join("CACHEDIR.TAG"), "").unwrap();
    assert!(state::is_left_out(base, &made.repo()));
}

#[test]
fn the_report_counts_only_repairs_and_says_what_it_cannot_see() {
    let episode = |rule: &str, end, seen: &[Seen], runs, ended| Episode {
        rule: format!("goodfence-{rule}"), anchor: [b'0'; 16], first: START, last: START, ended, runs, end, seen: seen.iter().copied().collect(),
    };
    let all = [
        episode("a", End::Repaired, &[Seen::Stop], 3, Some(START + 120)),
        episode("a", End::Repaired, &[Seen::Stop, Seen::Target], 5, Some(START + 7200)),
        episode("a", End::Removed, &[Seen::Push], 1, Some(START)),
        episode("a", End::Approved, &[Seen::Stop], 1, Some(START)),
        episode("a", End::Evicted, &[Seen::Stop], 1, Some(START)),
        episode("a", End::Open, &[Seen::Stop], 1, None),
        episode("a", End::Expired, &[Seen::Stop], 1, Some(START)),
        episode("b", End::Repaired, &[Seen::Check], 1, Some(START)),
    ];
    let text = Summary::of(&all, 0, Some([842, 5]), None).text();
    assert_eq!(Summary::of(&[], 0, None, None).text(), "No finding is recorded yet.");
    let set_back = Summary::of(&[episode("c", End::Repaired, &[Seen::Stop], 1, Some(START - 3600))], 0, None, None).text();
    assert!(set_back.lines().any(|l| l.starts_with("c ") && l.ends_with(" 0 s")), "somebody set the clock back\n{set_back}");
    let line = |start: &str| text.lines().find(|l| l.starts_with(start)).unwrap_or_else(|| panic!("{start:?} is not in\n{text}")).split_whitespace().collect::<Vec<_>>();
    assert!(text.starts_with("3 findings were gone before they reached the main branch: 2 repaired, 1 removed.\n"), "{text}");
    assert_eq!(line("a "), ["a", "7", "2", "1", "1", "1", "1", "1", "50%", "3", "2", "min"]);
    assert_eq!(line("b "), ["b", "1", "1", "0", "0", "0", "0", "0", "100%", "1", "0", "s"]);
    assert!(text.contains("`assert True`, is not checked here.") && text.contains("Before 0.19, not comparable: 842 failing runs, 5 later clean."));
}
