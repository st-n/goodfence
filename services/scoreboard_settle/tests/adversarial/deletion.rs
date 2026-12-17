//! Deletion: hide at once, purge after 7 days, cancel by a fresh submission, lost repositories, and rows
//! that are gone from BOTH state copies.
use std::path::PathBuf;

use crate::common::*;
use scoreboard_settle::export::export;
use scoreboard_settle::receipt::Link;
use scoreboard_settle::settle::Verdict;
use scoreboard_settle::state::PURGE_AFTER;
use scoreboard_settle::store;

const REPO: u64 = 4_242_424_242;
const OWNER: u64 = 9_191_919;

fn enrolled() -> Sim {
    let mut sim = Sim::new();
    assert_eq!(sim.submit(Spec::new(REPO, OWNER, T0 + 100).link(Link::None)), Verdict::Scored);
    assert_eq!(sim.submit(Spec::new(REPO + 1, OWNER, T0 + 200)), Verdict::Scored);
    sim
}

fn scratch(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("gf-settle-{label}-{}-{}", std::process::id(), unique()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_delete_request_hides_the_row_at_once_and_schedules_the_purge_in_seven_days() {
    let mut sim = enrolled();
    assert_eq!(export(&sim.state).entries.len(), 1);
    let del = Spec::new(REPO, OWNER, T0 + DAY).delete();
    assert_eq!(sim.submit(del.clone()), Verdict::Recorded);
    let row = sim.row(REPO).unwrap();
    assert!(row.hidden);
    assert_eq!(row.delete_at, Some(del.created + PURGE_AFTER));
    assert_eq!(export(&sim.state).entries.len(), 1, "the owner's other repository still shows (max over visible repos)");
    sim.submit(Spec::new(REPO + 1, OWNER, T0 + DAY + 10).delete());
    assert!(export(&sim.state).entries.is_empty(), "every row hidden: nothing is published");
}

#[test]
fn the_delete_cooldown_is_separate_from_the_submit_cooldown() {
    let mut sim = enrolled();
    assert_eq!(sim.submit(Spec::new(REPO, OWNER, T0 + 300).delete()), Verdict::Recorded, "minutes after a scored submission");
}

#[test]
fn the_row_survives_until_day_seven_then_is_purged_with_its_key_and_pseudonym() {
    let mut sim = enrolled();
    let anon = sim.row(REPO).unwrap().anon.clone();
    let del = Spec::new(REPO, OWNER, T0 + DAY).delete();
    sim.submit(del.clone());
    let due = del.created + PURGE_AFTER;
    assert!(sim.tick(due - 1).purged.is_empty() && sim.row(REPO).is_some());
    let report = sim.tick(due);
    assert_eq!(report.purged.len(), 1);
    assert!(sim.row(REPO).is_none() && sim.row(REPO + 1).is_some());
    assert_eq!(report.purged[0].anon, anon);
    assert!(!serde_json::to_string(&sim.state).unwrap().contains(&report.purged[0].row_key));
}

#[test]
fn a_fresh_submission_inside_the_window_cancels_the_deletion() {
    let mut sim = enrolled();
    let anon = sim.row(REPO).unwrap().anon.clone();
    let del = Spec::new(REPO, OWNER, T0 + DAY).delete();
    sim.submit(del.clone());
    assert_eq!(sim.submit(Spec::new(REPO, OWNER, T0 + 3 * DAY)), Verdict::Scored);
    let row = sim.row(REPO).unwrap();
    assert!(!row.hidden && row.delete_at.is_none());
    assert!(sim.tick(del.created + PURGE_AFTER + DAY).purged.is_empty());
    assert_eq!(sim.row(REPO).unwrap().anon, anon, "the same row survives, pseudonym unchanged");
}

#[test]
fn a_submission_created_after_the_window_cannot_resurrect_a_row_that_was_due() {
    let mut sim = enrolled();
    let anon = sim.row(REPO).unwrap().anon.clone();
    let del = Spec::new(REPO, OWNER, T0 + DAY).delete();
    sim.submit(del.clone());
    let late = Spec::new(REPO, OWNER, del.created + PURGE_AFTER + 100);
    let verdicts = sim.batch(&[late], del.created + PURGE_AFTER + 10_000);
    assert_eq!(verdicts, [Verdict::Scored]);
    let fresh = sim.row(REPO).unwrap();
    assert_ne!(fresh.anon, anon, "a new row with a new key and a new pseudonym");
    assert_eq!((fresh.credit, fresh.history.len(), fresh.hidden), (0, 1, false));
}

#[test]
fn a_repeated_delete_does_not_extend_the_window() {
    let mut sim = enrolled();
    let first = Spec::new(REPO, OWNER, T0 + DAY).delete();
    sim.submit(first.clone());
    sim.submit(Spec::new(REPO, OWNER, T0 + 3 * DAY).delete());
    assert_eq!(sim.row(REPO).unwrap().delete_at, Some(first.created + PURGE_AFTER));
}

#[test]
fn a_lost_repository_is_deleted_by_a_sibling_with_the_same_owner_only() {
    let mut sim = enrolled();
    let mut sibling = Spec::new(9001, OWNER, T0 + DAY);
    sibling.delete_repo = Some(REPO.to_string());
    assert_eq!(sim.submit(sibling.clone()), Verdict::Scored);
    assert!(sim.row(REPO).unwrap().hidden, "named by a repository of the same owner");
    assert_eq!(sim.row(REPO).unwrap().delete_at, Some(sibling.created + PURGE_AFTER));
    assert!(!sim.row(REPO + 1).unwrap().hidden, "only the named repository");
    let mut stranger = Spec::new(9002, OWNER + 1, T0 + DAY);
    stranger.delete_repo = Some((REPO + 1).to_string());
    assert_eq!(sim.submit(stranger), Verdict::Scored);
    assert!(!sim.row(REPO + 1).unwrap().hidden, "another owner cannot delete it");
    let mut unknown = Spec::new(9003, OWNER, T0 + DAY + 10).delete();
    unknown.delete_repo = Some("1".into());
    assert_eq!(sim.submit(unknown), Verdict::Recorded, "an unknown id is a no-op, not an error");
}

#[test]
fn deleted_rows_are_gone_from_both_state_copies() {
    let dir = scratch("purge");
    let mut sim = enrolled();
    let write = |sim: &Sim, report: &scoreboard_settle::settle::Report, loaded: u64| {
        store::write_two_copies(&dir, &report.previous, &sim.state, loaded).unwrap();
    };
    // Run 1: enrolment is already in `sim.state`; persist it as the first generation.
    let genesis = scoreboard_settle::settle::Report { verdicts: Default::default(), previous: Default::default(), state: sim.state.clone(), purged: vec![] };
    write(&sim, &genesis, 0);
    let del = Spec::new(REPO, OWNER, T0 + DAY).delete();
    let report = sim.w.run(&sim.state, &[good(&sim.w, &del)], del.created + 1);
    let loaded = sim.state.version;
    sim.state = report.state.clone();
    write(&sim, &report, loaded);
    let before = std::fs::read_to_string(dir.join(store::CURRENT)).unwrap() + &std::fs::read_to_string(dir.join(store::PREVIOUS)).unwrap();
    let anon = sim.row(REPO).unwrap().anon.clone();
    assert!(before.contains(&anon), "hidden, but still stored until day 7");
    // The purge run.
    let loaded = sim.state.version;
    let purge = sim.w.run(&sim.state, &[], del.created + PURGE_AFTER);
    sim.state = purge.state.clone();
    assert_eq!(purge.purged.len(), 1);
    write(&sim, &purge, loaded);
    store::verify_purged(&dir, &purge.purged).expect("gone from both copies");
    for name in [store::CURRENT, store::PREVIOUS] {
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        assert!(!text.contains(&anon) && !text.contains(&purge.purged[0].row_key) && !text.contains(&purge.purged[0].repo_key), "{name}");
        assert!(text.contains(&sim.row(REPO + 1).unwrap().anon), "{name} keeps the owner's other repository");
    }
    // Negative control: a naive "previous = old state" copy would still hold the row, and verification sees it.
    std::fs::write(dir.join(store::PREVIOUS), serde_json::to_vec(&report.state).unwrap()).unwrap();
    assert!(store::verify_purged(&dir, &purge.purged).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_concurrent_run_cannot_be_overwritten() {
    let dir = scratch("cas");
    let sim = enrolled();
    store::write_two_copies(&dir, &sim.state, &sim.state, 0).unwrap();
    let err = store::write_two_copies(&dir, &sim.state, &sim.state, 0).unwrap_err();
    assert!(err.contains("changed during this run"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn state_and_board_hold_no_raw_repository_owner_sha_or_scope_identifiers() {
    let mut sim = Sim::new();
    let spec = Spec::new(REPO, OWNER, T0 + 100).link(Link::None);
    let (sha, scope) = (spec.sha.clone(), spec.receipt().scope_digest);
    sim.submit(spec);
    let state_json = serde_json::to_string(&sim.state).unwrap();
    let board_json = serde_json::to_string(&export(&sim.state)).unwrap();
    for needle in [REPO.to_string(), OWNER.to_string(), format!("owner-{OWNER}"), format!("repo-{REPO}")] {
        assert!(!state_json.contains(&needle) && !board_json.contains(&needle), "{needle}");
    }
    assert!(!board_json.contains(&sha) && !board_json.contains(&scope), "anonymous rows never show a SHA or scope digest");
    assert!(state_json.contains(&sha), "the private state keeps the SHA for uniqueness");
}
