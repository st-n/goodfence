//! FABLE_CONSENT_LOCKED s2: `link = "owner"` needs `repository_visibility == "public"` exactly, anything else is
//! published as `anon-<hmac>` without failing settlement; and the receipt's `repository_id` must be the token's.
use crate::common::*;
use scoreboard_settle::export::export;
use scoreboard_settle::receipt::Link;
use scoreboard_settle::reject::Reject;
use scoreboard_settle::settle::Verdict;
use scoreboard_settle::state::State;
use serde_json::{Value, json};

const REPO: u64 = 31;
const OWNER: u64 = 5;

fn with_visibility(visibility: Option<Value>) -> impl Fn(&mut serde_json::Map<String, Value>) {
    move |claims| match &visibility {
        Some(v) => drop(claims.insert("repository_visibility".into(), v.clone())),
        None => drop(claims.remove("repository_visibility")),
    }
}

fn owner_submit(visibility: Option<Value>) -> (Sim, Verdict) {
    let (mut sim, spec) = (Sim::new(), Spec::new(REPO, OWNER, T0 + 100).link(Link::Owner));
    let object = Build::new(&spec).claims(with_visibility(visibility)).finish(&sim.w);
    let report = sim.w.run(&sim.state, std::slice::from_ref(&object), spec.created + 1);
    let verdict = report.verdicts[&object.name].clone();
    sim.state = report.state;
    (sim, verdict)
}

#[test]
fn owner_link_on_a_public_repository_publishes_the_owner() {
    let (sim, verdict) = owner_submit(Some(json!("public")));
    assert_eq!(verdict, Verdict::Scored);
    let entries = export(&sim.state).entries;
    assert_eq!(entries[0].owner.as_deref(), Some("owner-5"));
    assert_eq!((sim.row(REPO).unwrap().link, sim.row(REPO).unwrap().owner_name.as_deref()), (Link::Owner, Some("owner-5")));
}

#[test]
fn owner_link_without_exactly_public_is_published_as_the_pseudonym_and_settlement_succeeds() {
    let others = [
        Some(json!("private")), Some(json!("internal")), None, Some(json!("PUBLIC")), Some(json!("Public")), Some(json!(" public")),
        Some(json!("public ")), Some(json!("public\n")), Some(json!("")), Some(json!("unknown")), Some(Value::Null),
        Some(json!(true)), Some(json!(1)), Some(json!(["public"])), Some(json!({"v": "public"})),
    ];
    for visibility in others {
        let (sim, verdict) = owner_submit(visibility.clone());
        assert_eq!(verdict, Verdict::Downgraded, "{visibility:?} must downgrade, not fail");
        let row = sim.row(REPO).expect("the submission is still scored");
        assert_eq!((row.link, row.owner_name.as_deref()), (Link::None, None), "{visibility:?}: effective mode is recorded, name never stored");
        let entry = &export(&sim.state).entries[0];
        assert_eq!(entry.owner, None, "{visibility:?}");
        assert!(entry.id.starts_with("anon-"), "{visibility:?}");
        assert!(!serde_json::to_string(&export(&sim.state)).unwrap().contains("owner-5"), "{visibility:?}");
    }
}

#[test]
fn a_repository_that_goes_private_loses_its_published_name_on_the_next_submission() {
    let mut sim = Sim::new();
    assert_eq!(sim.submit(Spec::new(REPO, OWNER, T0 + 100).link(Link::Owner)), Verdict::Scored);
    assert_eq!(export(&sim.state).entries[0].owner.as_deref(), Some("owner-5"));
    let later = Spec::new(REPO, OWNER, T0 + 100 + 3600).link(Link::Owner);
    let object = Build::new(&later).claims(with_visibility(Some(json!("private")))).finish(&sim.w);
    let report = sim.w.run(&sim.state, std::slice::from_ref(&object), later.created + 1);
    assert_eq!(report.verdicts[&object.name], Verdict::Downgraded);
    assert_eq!(export(&report.state).entries[0].owner, None, "erased at the next submission, as the copy promises");
    assert_eq!(report.state.repos.values().next().unwrap().owner_name, None);
}

#[test]
fn link_none_stays_anonymous_on_a_public_repository() {
    let mut sim = Sim::new();
    assert_eq!(sim.submit(Spec::new(REPO, OWNER, T0 + 100).link(Link::None)), Verdict::Scored);
    assert_eq!(export(&sim.state).entries[0].owner, None);
}

fn settle_one(spec: &Spec, build: Build) -> (World, Verdict, State) {
    let w = World::new();
    let object = Build { spec, ..build }.finish(&w);
    let report = w.run(&State::default(), std::slice::from_ref(&object), spec.created + 1);
    let verdict = report.verdicts[&object.name].clone();
    (w, verdict, report.state)
}

#[test]
fn a_receipt_naming_another_repository_than_the_token_is_rejected_and_leaves_nothing_behind() {
    // The fork case: the consent file inherited from the parent names repository 31, the token is the fork's (77).
    let fork = Spec::new(77, OWNER, T0 + 100);
    let mut receipt = fork.receipt();
    receipt.repository_id = REPO.to_string();
    let bytes = serde_json::to_vec(&receipt).unwrap();
    let (_, verdict, state) = settle_one(&fork, Build::new(&fork).receipt_bytes(bytes));
    assert_eq!(verdict, Verdict::Discarded(Reject::RepositoryMismatch));
    assert_eq!(Reject::RepositoryMismatch.code(), "repository-mismatch");
    assert!(state.repos.is_empty() && state.jtis.is_empty() && state.owners.is_empty(), "no row, replay entry or quota slot: {state:?}");
}

#[test]
fn a_missing_or_malformed_receipt_repository_id_is_rejected_as_a_bad_receipt() {
    let spec = Spec::new(REPO, OWNER, T0 + 100);
    let good = serde_json::to_value(spec.receipt()).unwrap();
    let canonical = |v: &Value| serde_json::to_vec(v).unwrap();
    let mut missing = good.clone();
    missing.as_object_mut().unwrap().remove("repository_id");
    let mut wrong_type = good.clone();
    wrong_type["repository_id"] = json!(REPO);
    let mut not_digits = good.clone();
    not_digits["repository_id"] = json!("31 ");
    let mut empty = good.clone();
    empty["repository_id"] = json!("");
    for (label, doc) in [("missing", missing), ("number", wrong_type), ("not digits", not_digits), ("empty", empty)] {
        let (_, verdict, state) = settle_one(&spec, Build::new(&spec).receipt_bytes(canonical(&doc)));
        assert_eq!(verdict, Verdict::Discarded(Reject::BadReceipt), "{label}");
        assert!(state.repos.is_empty(), "{label}");
    }
}

#[test]
fn the_matching_repository_id_is_accepted() {
    let spec = Spec::new(REPO, OWNER, T0 + 100);
    assert_eq!(serde_json::to_value(spec.receipt()).unwrap()["repository_id"], json!("31"));
    let (_, verdict, state) = settle_one(&spec, Build::new(&spec));
    assert_eq!((verdict, state.repos.len()), (Verdict::Scored, 1));
}
