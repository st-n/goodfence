//! Wave 8c findings S-1..S-6 (Fable) and SB-1/SB-2 (Opus): each test failed against RC-1 before its fix.
use std::fs;

use crate::common::*;
use scoreboard_settle::receipt::Link;
use scoreboard_settle::reject::Reject;
use scoreboard_settle::settle::{MAX_FILES, Object, OWNER_DAILY, Verdict};
use scoreboard_settle::state::{self, State};
use scoreboard_settle::store;

const REPO: u64 = 77;
const OLD_OWNER: u64 = 5;
const NEW_OWNER: u64 = 6;

fn owned_by_old_owner() -> Sim {
    let mut sim = Sim::new();
    assert_eq!(sim.submit(Spec::new(REPO, OLD_OWNER, T0 + 100).link(Link::None)), Verdict::Scored);
    sim
}

#[test]
fn s1_a_transferred_repository_is_frozen_and_its_old_owner_cannot_delete_it() {
    let mut sim = owned_by_old_owner();
    let before = sim.row(REPO).unwrap().clone();
    // The new owner's verified submission is refused and earns nothing (the quota slot is not spent either).
    let verdict = sim.submit(Spec::new(REPO, NEW_OWNER, T0 + 2 * DAY).debt(1));
    assert_eq!(verdict, Verdict::Discarded(Reject::Transferred));
    assert_eq!(Reject::Transferred.code(), "transferred");
    let row = sim.row(REPO).unwrap();
    assert_eq!((&row.history, row.credit, row.last_scored, &row.shas, &row.owner_name), (&before.history, before.credit, before.last_scored, &before.shas, &before.owner_name));
    assert!(sim.state.owners.keys().all(|k| !k.starts_with(&state::owner_key(SECRET, &NEW_OWNER.to_string()))), "a refused submission spends no owner quota");
    // The old owner can no longer hide or purge the new owner's repository from a sibling.
    let mut sibling = Spec::new(9001, OLD_OWNER, T0 + 2 * DAY + 100);
    sibling.delete_repo = Some(REPO.to_string());
    assert_eq!(sim.submit(sibling), Verdict::Scored);
    let row = sim.row(REPO).unwrap();
    assert!((!row.hidden, row.delete_at) == (true, None), "the old owner's sibling must not hide the row: hidden={} delete_at={:?}", row.hidden, row.delete_at);
    // The new owner still controls deletion from the repository itself, and a freeze never blocks the old owner's other rows.
    assert_eq!(sim.submit(Spec::new(REPO, NEW_OWNER, T0 + 3 * DAY).delete()), Verdict::Recorded);
    assert!(sim.row(REPO).unwrap().hidden);
    assert_eq!(sim.submit(Spec::new(9001, OLD_OWNER, T0 + 3 * DAY + 4000)), Verdict::Scored);
}

#[test]
fn s1_the_same_owner_keeps_scoring_and_deleting_normally() {
    let mut sim = owned_by_old_owner();
    assert_eq!(sim.submit(Spec::new(REPO, OLD_OWNER, T0 + DAY)), Verdict::Scored);
    let mut sibling = Spec::new(9001, OLD_OWNER, T0 + 2 * DAY);
    sibling.delete_repo = Some(REPO.to_string());
    assert_eq!(sim.submit(sibling), Verdict::Scored);
    assert!(sim.row(REPO).unwrap().hidden, "an unfrozen row is still deletable by a same-owner sibling");
}

#[test]
fn s2_rows_expire_twelve_months_after_the_last_score_from_both_state_copies() {
    let mut sim = owned_by_old_owner();
    let last = sim.row(REPO).unwrap().last_scored;
    let first = sim.row(REPO).unwrap().clone();
    assert!(sim.tick(last + 365 * DAY - 1).purged.is_empty() && sim.row(REPO).is_some(), "one second short of 12 months");
    let dir = std::env::temp_dir().join(format!("gf-settle-expiry-{}-{}", std::process::id(), unique()));
    let genesis = scoreboard_settle::settle::Report { verdicts: Default::default(), previous: Default::default(), state: sim.state.clone(), purged: vec![] };
    store::write_two_copies(&dir, &genesis.previous, &genesis.state, 0).unwrap();
    let loaded = sim.state.version;
    let report = sim.w.run(&sim.state, &[], last + 800 * DAY);
    assert_eq!((report.state.repos.len(), report.purged.len()), (0, 1), "800 days later: rows=0 purged=1");
    store::write_two_copies(&dir, &report.previous, &report.state, loaded).unwrap();
    store::verify_purged(&dir, &report.purged).expect("expired row absent from BOTH copies");
    for name in [store::CURRENT, store::PREVIOUS] {
        let text = fs::read_to_string(dir.join(name)).unwrap();
        assert!(!text.contains(&first.anon) && !text.contains(&first.row_key), "{name}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn s2_a_row_that_is_rescored_stays_and_expiry_counts_from_the_new_score() {
    let mut sim = owned_by_old_owner();
    assert_eq!(sim.submit(Spec::new(REPO, OLD_OWNER, T0 + 300 * DAY)), Verdict::Scored);
    let last = sim.row(REPO).unwrap().last_scored;
    assert!(sim.tick(T0 + 500 * DAY).purged.is_empty(), "500 days after enrolment but 200 after the last score");
    assert_eq!(sim.tick(last + 365 * DAY).purged.len(), 1);
}

#[test]
fn s3_a_replayed_token_is_refused_on_the_next_thirty_minute_run_too() {
    let mut sim = owned_by_old_owner();
    let del = good(&sim.w, &Spec::new(REPO, OLD_OWNER, T0 + 3000).delete());
    let first = sim.w.run(&sim.state, std::slice::from_ref(&del), T0 + 3400);
    assert_eq!(first.verdicts[&del.name], Verdict::Recorded);
    sim.state = first.state;
    let again = sim.w.run(&sim.state, std::slice::from_ref(&del), T0 + 3400 + 1800);
    assert_eq!(again.verdicts[&del.name], Verdict::Discarded(Reject::Replay), "the next run must not forget the token id");
    let sub = good(&sim.w, &Spec::new(REPO + 1, OLD_OWNER, T0 + 9000));
    sim.state = sim.w.run(&sim.state, std::slice::from_ref(&sub), T0 + 9400).state;
    assert_eq!(sim.w.run(&sim.state, std::slice::from_ref(&sub), T0 + 9400 + 1800).verdicts[&sub.name], Verdict::Discarded(Reject::Replay));
}

#[test]
fn s3_token_ids_are_pruned_after_the_batch_not_before_it() {
    let sim = Sim::new();
    let spec = Spec::new(1, OLD_OWNER, T0 + 100);
    let mut state = State::default();
    state.jtis.insert(spec.jti.clone(), T0 + 200); // Already past its keep-until when the run starts.
    let obj = good(&sim.w, &spec);
    let report = sim.w.run(&state, std::slice::from_ref(&obj), T0 + 300);
    assert_eq!(report.verdicts[&obj.name], Verdict::Discarded(Reject::Replay), "an expired entry still blocks a replay in the same run");
    assert!(report.state.jtis.is_empty(), "and is dropped once the batch is done");
}

#[test]
fn s3_token_ids_are_kept_for_a_day_past_expiry_then_dropped() {
    let mut sim = Sim::new();
    let spec = Spec::new(1, OLD_OWNER, T0 + 100);
    assert_eq!(sim.submit(spec.clone()), Verdict::Scored);
    let expiry = spec.iat + 300;
    assert!(sim.tick(expiry + 60 + DAY).state.jtis.contains_key(&spec.jti), "kept for the 1-day inbox backup lifetime");
    assert!(sim.tick(expiry + 60 + DAY + 1).state.jtis.is_empty(), "then dropped, so the state stays bounded");
}

#[test]
fn s4_a_refused_submission_does_not_cancel_a_pending_deletion() {
    let mut sim = owned_by_old_owner();
    let del = Spec::new(REPO, OLD_OWNER, T0 + 300).delete();
    assert_eq!(sim.submit(del.clone()), Verdict::Recorded);
    assert_eq!(sim.submit(Spec::new(REPO, OLD_OWNER, T0 + 400)), Verdict::Discarded(Reject::Cooldown));
    let row = sim.row(REPO).unwrap();
    assert!(row.hidden && row.delete_at.is_some(), "a cooldown refusal cancels nothing");
    let mut dup = Spec::new(REPO, OLD_OWNER, T0 + DAY);
    dup.sha.clone_from(&sim.row(REPO).unwrap().shas[0]);
    assert_eq!(sim.submit(dup), Verdict::Discarded(Reject::DuplicateSha));
    assert!(sim.row(REPO).unwrap().hidden, "a duplicate-sha refusal cancels nothing");
    assert_eq!(sim.submit(Spec::new(REPO, OLD_OWNER, T0 + 2 * DAY)), Verdict::Scored);
    assert!(!sim.row(REPO).unwrap().hidden && sim.row(REPO).unwrap().delete_at.is_none(), "an accepted one still does");
}

#[test]
fn s5_the_daily_quota_survives_a_settlement_run_that_crosses_midnight() {
    let mut sim = Sim::new();
    let late = |i: u64| Spec::new(100 + i, OLD_OWNER, T0 + DAY - 600 + i as i64 * 10);
    let first: Vec<Spec> = (0..OWNER_DAILY as u64).map(late).collect();
    assert!(sim.batch(&first, T0 + DAY - 100).iter().all(|v| *v == Verdict::Scored));
    // Created the same UTC day but settled after midnight (a deferred or slow run): the day's quota is still spent.
    let straggler = Spec::new(300, OLD_OWNER, T0 + DAY - 300);
    assert_eq!(sim.batch(&[straggler], T0 + DAY + 60), [Verdict::Discarded(Reject::OwnerQuota)]);
    // The next day has its own quota, and a late object for the old day is still refused afterwards.
    assert_eq!(sim.submit(Spec::new(301, OLD_OWNER, T0 + DAY + 100)), Verdict::Scored);
    let second_straggler = Spec::new(302, OLD_OWNER, T0 + DAY - 200);
    assert_eq!(sim.batch(&[second_straggler], T0 + DAY + 200), [Verdict::Discarded(Reject::OwnerQuota)]);
    assert!(sim.tick(T0 + 3 * DAY).state.owners.is_empty(), "counters older than yesterday are dropped");
}

fn inbox_of(objects: &[Object]) -> (std::path::PathBuf, std::collections::BTreeMap<String, i64>) {
    let dir = std::env::temp_dir().join(format!("gf-settle-inbox-{}-{}", std::process::id(), unique()));
    let mut manifest = std::collections::BTreeMap::new();
    for o in objects {
        let path = dir.join(&o.name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, &o.data).unwrap();
        manifest.insert(o.name.clone(), o.created.unwrap());
    }
    (dir, manifest)
}

#[test]
fn s6_only_the_scheduled_objects_are_read_into_memory() {
    let objects: Vec<Object> = (0..MAX_FILES as u32 + 300).map(|i| raw_object(&format!("submit/{}/{i}/0.json", i % 40), b"junk\n".to_vec(), T0 + i64::from(i))).collect();
    let (dir, manifest) = inbox_of(&objects);
    let listed = store::read_inbox(&dir, &|name| manifest.get(name).copied()).unwrap();
    assert_eq!(listed.len(), objects.len(), "every object is described");
    assert!(listed.iter().all(|o| o.size == 5 && o.created.is_some()));
    assert_eq!(listed.iter().filter(|o| !o.data.is_empty()).count(), MAX_FILES, "bytes are read for the scheduled objects only");
    let report = World::new().run(&State::default(), &listed, T0 + 9000);
    let deferred = report.verdicts.values().filter(|v| **v == Verdict::Deferred).count();
    assert_eq!(deferred, 300);
    assert!(listed.iter().filter(|o| report.verdicts[&o.name] == Verdict::Deferred).all(|o| o.data.is_empty()), "no deferred object was ever read");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn s6_two_thousand_newer_owners_cannot_starve_an_older_honest_submission() {
    let w = World::new();
    let honest = good(&w, &Spec::new(1, 9, T0 + 100)); // Owner "9" sorts after every flooder id below.
    let flood = (0..MAX_FILES as u32).map(|i| raw_object(&format!("submit/{}/1/0.json", 1000 + i), b"junk\n".to_vec(), T0 + 1000 + i64::from(i)));
    let objects: Vec<Object> = flood.chain([honest.clone()]).collect();
    let report = w.run(&State::default(), &objects, T0 + 2000);
    assert_eq!(report.verdicts[&honest.name], Verdict::Scored, "the oldest queued object is served first");
    let deferred: Vec<&String> = report.verdicts.iter().filter(|(_, v)| **v == Verdict::Deferred).map(|(k, _)| k).collect();
    assert_eq!(deferred, ["submit/2999/1/0.json"], "the newest flooder is the one that waits");
}
