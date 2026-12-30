//! P4.4 scoring: aging, new-low-only credit, the 25 cap, owner max, churn and scope-digest freezes.
use crate::common::*;
use scoreboard_settle::export::{export, owner_scores};
use scoreboard_settle::settle::Verdict;

const AGE: i64 = 14 * DAY;

#[test]
fn credit_needs_a_debt_sample_that_is_at_least_14_server_days_old() {
    let mut sim = Sim::new();
    let enrolled = T0 + 105;
    assert_eq!(sim.submit(Spec::new(1, 5, T0 + 100).debt(100)), Verdict::Scored);
    assert_eq!(sim.submit(Spec::new(1, 5, 0).created(enrolled + AGE - 1).debt(60)), Verdict::Scored);
    assert_eq!(sim.credit(1), 0, "one second short of 14 days: the enrolled debt is not old enough");
    assert_eq!(sim.submit(Spec::new(1, 5, 0).created(enrolled + AGE - 1 + 1799).debt(50)), Verdict::Discarded(scoreboard_settle::reject::Reject::Cooldown));
    assert_eq!(sim.submit(Spec::new(1, 5, 0).created(enrolled + AGE - 1 + 1800).debt(40)), Verdict::Scored);
    assert_eq!(sim.credit(1), 25, "past 14 days: 100 -> 40 earns 60, capped at 25");
}

#[test]
fn a_sample_exactly_14_days_old_counts() {
    let mut sim = Sim::new();
    sim.submit(Spec::new(1, 5, 0).created(T0 + 1000).debt(100));
    sim.submit(Spec::new(1, 5, 0).created(T0 + 1000 + AGE).debt(97));
    assert_eq!(sim.credit(1), 3);
}

#[test]
fn credit_is_the_drop_below_the_aged_debt_capped_at_25_and_never_decreases() {
    let mut sim = Sim::new();
    sim.submit(Spec::new(1, 5, T0 + 100).debt(100));
    let day15 = T0 + 15 * DAY;
    sim.submit(Spec::new(1, 5, day15).debt(90));
    assert_eq!(sim.credit(1), 10);
    sim.submit(Spec::new(1, 5, day15 + 2000).debt(95));
    assert_eq!(sim.credit(1), 10, "a worse sample earns nothing and removes nothing");
    sim.submit(Spec::new(1, 5, day15 + 4000).debt(90));
    assert_eq!(sim.credit(1), 10, "returning to an old low is not a new low");
    sim.submit(Spec::new(1, 5, day15 + 6000).debt(1));
    assert_eq!(sim.credit(1), 25);
    sim.submit(Spec::new(1, 5, day15 + 8000).debt(0));
    assert_eq!(sim.credit(1), 25, "capped per repository");
}

#[test]
fn a_hundred_repositories_score_no_more_than_one() {
    let mut sim = Sim::new();
    let owner = 5;
    for repo in 0..100u64 {
        let day = (repo / 10) as i64;
        assert_eq!(sim.submit(Spec::new(1000 + repo, owner, T0 + day * DAY + (repo % 10) as i64 * 100).debt(100)), Verdict::Scored);
    }
    for repo in 0..100u64 {
        let day = 24 + (repo / 10) as i64;
        assert_eq!(sim.submit(Spec::new(1000 + repo, owner, T0 + day * DAY + (repo % 10) as i64 * 100).debt(0)), Verdict::Scored);
    }
    assert!((0..100).all(|r| sim.credit(1000 + r) == 25), "every repository maxes out its own row");
    let total: u32 = sim.state.repos.values().map(|r| r.credit).sum();
    assert_eq!(total, 2500);
    let scores = owner_scores(&sim.state);
    assert_eq!(scores.values().copied().collect::<Vec<_>>(), [25], "the owner score is the maximum, not the sum");
    let board = export(&sim.state);
    assert_eq!(board.entries.len(), 1);
    assert_eq!(board.entries[0].band, "15-25");
}

#[test]
fn two_hundred_commits_of_churn_earn_nothing() {
    let mut sim = Sim::new();
    for i in 0..200i64 {
        let at = T0 + (i / 10) * DAY + (i % 10) * 2000;
        let debt = if i % 2 == 0 { 100 } else { 130 };
        sim.submit(Spec::new(1, 5, at).debt(debt));
    }
    assert_eq!(sim.row(1).unwrap().shas.len(), 200, "all 200 were scored submissions");
    assert_eq!(sim.credit(1), 0, "debt that only oscillates never makes a new low below the aged reference");
    assert_eq!(export(&sim.state).entries[0].band, "enrolled");
}

#[test]
fn improving_inside_the_first_14_days_earns_nothing_however_often_it_is_submitted() {
    let mut sim = Sim::new();
    for i in 0..120i64 {
        let at = T0 + (i / 10) * DAY + (i % 10) * 2000;
        sim.submit(Spec::new(1, 5, at).debt(1000 - i as u32 * 8));
    }
    assert_eq!(sim.row(1).unwrap().shas.len(), 120);
    assert_eq!(sim.credit(1), 0);
}

#[test]
fn inflating_debt_then_cleaning_it_up_is_not_rewarded_until_the_inflation_has_aged() {
    let mut sim = Sim::new();
    sim.submit(Spec::new(1, 5, T0 + 100).debt(5000));
    sim.submit(Spec::new(1, 5, T0 + 100 + 3600).debt(10));
    assert_eq!(sim.credit(1), 0, "clean-up an hour after the inflated enrolment");
    sim.submit(Spec::new(1, 5, T0 + 100 + 7200).debt(0));
    assert_eq!(sim.credit(1), 0);
}

#[test]
fn narrowing_the_scope_freezes_credit_and_restarts_the_14_days() {
    let mut sim = Sim::new();
    sim.submit(Spec::new(1, 5, T0 + 100).debt(100).scope(1));
    sim.submit(Spec::new(1, 5, T0 + 15 * DAY).debt(80).scope(1));
    assert_eq!(sim.credit(1), 20);
    // Narrow the scope: the measured debt collapses for free.
    sim.submit(Spec::new(1, 5, T0 + 16 * DAY).debt(10).scope(2));
    assert_eq!(sim.credit(1), 20, "frozen, not increased");
    assert_eq!(sim.row(1).unwrap().history.len(), 1, "the 14 days restart from the narrowed debt");
    sim.submit(Spec::new(1, 5, T0 + 16 * DAY + 2000).debt(0).scope(2));
    assert_eq!(sim.credit(1), 20, "an immediate new low inside the new scope earns nothing");
    // Once the narrowed baseline has aged, genuine improvement counts again, still under the same cap.
    sim.submit(Spec::new(1, 5, T0 + 31 * DAY).debt(0).scope(2).created(T0 + 31 * DAY));
    assert_eq!(sim.credit(1), 20);
}

#[test]
fn credit_resumes_only_from_the_post_narrowing_baseline() {
    let mut sim = Sim::new();
    sim.submit(Spec::new(1, 5, T0 + 100).debt(100).scope(1));
    sim.submit(Spec::new(1, 5, T0 + 20 * DAY).debt(7).scope(2));
    assert_eq!(sim.credit(1), 0, "narrowed scope: the 93-unit drop is not credited");
    sim.submit(Spec::new(1, 5, T0 + 20 * DAY + 3000).debt(6).scope(2));
    sim.submit(Spec::new(1, 5, T0 + 35 * DAY).debt(1).scope(2));
    assert_eq!(sim.credit(1), 5, "reference is the 6-unit sample that is now 14 days old, not the old 100");
    sim.submit(Spec::new(1, 5, T0 + 36 * DAY).debt(1).scope(1));
    assert_eq!(sim.credit(1), 5, "widening back also resets and freezes");
}
