//! Cooldown, per-owner daily quota, uniqueness, newest-only queueing, the 2,000-object cap and idempotence.
use crate::common::*;
use scoreboard_settle::reject::Reject;
use scoreboard_settle::settle::{MAX_FILES, Object, Verdict};
use scoreboard_settle::state::State;

#[test]
fn the_rolling_thirty_minute_cooldown_is_per_repository_and_exact() {
    let mut sim = Sim::new();
    assert_eq!(sim.submit(Spec::new(1, 5, T0 + 1000)), Verdict::Scored);
    assert_eq!(sim.submit(Spec::new(1, 5, T0 + 1000 + 1799)), Verdict::Discarded(Reject::Cooldown), "29m59s later");
    assert_eq!(sim.submit(Spec::new(1, 5, T0 + 1000 + 1800)), Verdict::Scored, "30m00s later");
    // A refused attempt does not restart the clock: 30 minutes after the last *scored* submission is enough.
    assert_eq!(sim.submit(Spec::new(1, 5, T0 + 1000 + 1800 + 1799)), Verdict::Discarded(Reject::Cooldown));
    assert_eq!(sim.submit(Spec::new(1, 5, T0 + 1000 + 3600)), Verdict::Scored);
    // Another repository of the same owner has its own cooldown.
    assert_eq!(sim.submit(Spec::new(2, 5, T0 + 1000 + 3601)), Verdict::Scored);
}

#[test]
fn ten_scored_submissions_per_owner_per_day_then_the_quota_resets() {
    let mut sim = Sim::new();
    let specs: Vec<Spec> = (0..11).map(|i| Spec::new(100 + i, 5, T0 + 100 + i as i64 * 10)).collect();
    let verdicts = sim.batch(&specs, T0 + 1000);
    assert!(verdicts[..10].iter().all(|v| *v == Verdict::Scored), "{verdicts:?}");
    assert_eq!(verdicts[10], Verdict::Discarded(Reject::OwnerQuota));
    assert!(sim.row(110).is_none(), "a quota-refused repository is not enrolled");
    let other = sim.submit(Spec::new(200, 6, T0 + 2000));
    assert_eq!(other, Verdict::Scored, "another owner is unaffected");
    assert_eq!(sim.submit(Spec::new(110, 5, T0 + DAY + 10)), Verdict::Scored, "next UTC day");
}

#[test]
fn refused_attempts_do_not_consume_the_owner_quota() {
    let mut sim = Sim::new();
    assert_eq!(sim.submit(Spec::new(1, 5, T0 + 1000)), Verdict::Scored);
    for i in 1..30 {
        assert_eq!(sim.submit(Spec::new(1, 5, T0 + 1000 + i * 10)), Verdict::Discarded(Reject::Cooldown));
    }
    let specs: Vec<Spec> = (0..9).map(|i| Spec::new(300 + i, 5, T0 + 5000 + i as i64 * 10)).collect();
    assert!(sim.batch(&specs, T0 + 6000).iter().all(|v| *v == Verdict::Scored), "9 more fit under the 10-a-day quota");
}

#[test]
fn a_commit_sha_scores_once_per_repository_but_not_across_repositories() {
    let mut sim = Sim::new();
    let first = Spec::new(1, 5, T0 + 1000);
    let mut again = Spec::new(1, 5, T0 + 5000);
    again.sha.clone_from(&first.sha);
    let mut other_repo = Spec::new(2, 5, T0 + 5000);
    other_repo.sha.clone_from(&first.sha);
    assert_eq!(sim.submit(first), Verdict::Scored);
    assert_eq!(sim.submit(again), Verdict::Discarded(Reject::DuplicateSha));
    assert_eq!(sim.submit(other_repo), Verdict::Scored);
}

#[test]
fn only_the_newest_queued_receipt_per_repository_is_scored() {
    let mut sim = Sim::new();
    let (old, new) = (Spec::new(1, 5, T0 + 1000), Spec::new(1, 5, T0 + 2000)); // Different 30-minute windows.
    let verdicts = sim.batch(&[old.clone(), new.clone()], T0 + 2100);
    assert_eq!(verdicts, [Verdict::Discarded(Reject::Superseded), Verdict::Scored]);
    assert_eq!(sim.row(1).unwrap().last_scored, new.created);
    assert!(sim.state.jtis.contains_key(&old.jti), "the superseded receipt's jti is still burned");
}

#[test]
fn at_most_2000_objects_are_processed_taking_owners_in_turn() {
    let w = World::new();
    let junk = |owner: u32, i: u32| Object { name: format!("submit/{owner}/{i}/0.json"), size: 5, created: Some(T0 + i64::from(i)), data: b"junk\n".to_vec() };
    let objects: Vec<Object> = (0..1900).map(|i| junk(1, i)).chain((0..150).map(|i| junk(2, i))).chain((0..150).map(|i| junk(3, i))).collect();
    let report = w.run(&State::default(), &objects, T0 + 9000);
    let deferred: Vec<&String> = report.verdicts.iter().filter(|(_, v)| **v == Verdict::Deferred).map(|(k, _)| k).collect();
    assert_eq!(report.verdicts.len(), objects.len());
    assert_eq!(deferred.len(), objects.len() - MAX_FILES);
    assert!(deferred.iter().all(|n| n.starts_with("submit/1/")), "a heavy owner cannot crowd out the others");
    assert!(report.verdicts.iter().filter(|(k, _)| !k.starts_with("submit/1/")).all(|(_, v)| matches!(v, Verdict::Discarded(Reject::Malformed))));
    // Oldest first within the heavy owner: the newest objects are the ones deferred.
    assert!(deferred.iter().all(|n| n.rsplit('/').nth(1).unwrap().parse::<u32>().unwrap() >= 1700));
}

#[test]
fn rerunning_a_settled_batch_replays_every_jti_and_changes_no_score() {
    let w = World::new();
    let specs: Vec<Spec> = (0..5).map(|i| Spec::new(i + 1, 5, T0 + 100 + i as i64 * 10)).collect();
    let objects: Vec<Object> = specs.iter().map(|s| good(&w, s)).collect();
    let first = w.run_with(&State::default(), &objects, T0 + 300, [9; 32]);
    let second = w.run_with(&first.state, &objects, T0 + 400, [8; 32]);
    assert!(second.verdicts.values().all(|v| *v == Verdict::Discarded(Reject::Replay)));
    assert_eq!(second.state.repos, first.state.repos);
    assert_eq!(second.state.owners, first.state.owners);
    assert_eq!(second.state.jtis, first.state.jtis);
}

#[test]
fn a_crash_before_the_state_write_is_equivalent_to_never_having_run() {
    let w = World::new();
    let objects: Vec<Object> = (0..4).map(|i| good(&w, &Spec::new(i + 1, 5, T0 + 100 + i as i64 * 10))).collect();
    let attempt = w.run_with(&State::default(), &objects, T0 + 1000, [3; 32]);
    let retry = w.run_with(&State::default(), &objects, T0 + 1000, [3; 32]);
    assert_eq!(attempt.state, retry.state, "nothing was lost and nothing is counted twice");
    assert_eq!(attempt.verdicts, retry.verdicts);
}
