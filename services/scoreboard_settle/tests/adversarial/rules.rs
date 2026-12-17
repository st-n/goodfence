//! Claim, time, file-name, replay and receipt rules.
use crate::common::*;
use scoreboard_settle::encode::b64url_encode;
use scoreboard_settle::receipt::MAX_OBJECT;
use scoreboard_settle::reject::Reject;
use scoreboard_settle::settle::{Object, Verdict};
use scoreboard_settle::state::State;
use serde_json::{Map, Value, json};

fn one(w: &World, o: Object, now: i64) -> Verdict {
    let name = o.name.clone();
    w.run(&State::default(), &[o], now).verdicts.remove(&name).expect("verdict")
}

fn spec() -> Spec {
    Spec::new(12, 8, T0 + 100)
}

fn edit(w: &World, key: &'static str, value: Value) -> Verdict {
    let s = spec();
    one(w, Build::new(&s).claims(move |c: &mut Map<String, Value>| drop(c.insert(key.into(), value.clone()))).finish(w), s.created + 1)
}

#[test]
fn every_claim_rule_has_a_rejecting_case() {
    let w = World::new();
    let cases = [
        ("iss", json!("https://evil.example"), Reject::Issuer),
        ("runner_environment", json!("self-hosted"), Reject::Runner),
        ("event_name", json!("push"), Reject::Event),
        ("event_name", json!("pull_request_target"), Reject::Event),
        ("ref", json!("refs/tags/v1"), Reject::Ref),
        ("ref", json!("refs/pull/1/merge"), Reject::Ref),
        ("ref_protected", json!("false"), Reject::Ref),
        ("ref_protected", json!("True"), Reject::Ref),
        ("job_workflow_ref", json!("evil/repo/.github/workflows/scoreboard.yml@refs/heads/main"), Reject::Workflow),
        ("job_workflow_ref", json!("st-n/goodfence/.github/workflows/scoreboard-delete.yml@refs/tags/v1"), Reject::Workflow),
        ("job_workflow_ref", json!("st-n/goodfence/.github/workflows/scoreboard.yml.evil@refs/tags/v1"), Reject::Workflow),
        ("job_workflow_ref", json!("st-n/goodfence/.github/workflows/scoreboard.yml"), Reject::Workflow),
        ("job_workflow_sha", json!("f".repeat(40)), Reject::Workflow),
        ("job_workflow_sha", json!(super::common::WORKFLOW_SHA.to_uppercase()), Reject::Workflow),
        ("workflow_ref", json!("other/repo/.github/workflows/measure.yml@refs/heads/main"), Reject::Workflow),
        ("workflow_ref", json!("owner-8/repo-12x/.github/workflows/measure.yml@refs/heads/main"), Reject::Workflow),
        ("workflow_ref", json!("owner-8/repo-12/scripts/measure.yml@refs/heads/main"), Reject::Workflow),
        ("sha", json!("1".repeat(40)), Reject::ShaMismatch),
        ("jti", json!(""), Reject::ClaimValue),
        ("aud", json!("https://github.com/st-n/goodfence/scoreboard/v1/"), Reject::Audience),
        ("aud", json!("https://github.com/other/repo/scoreboard/v1/abc"), Reject::Audience),
    ];
    for (key, value, want) in cases {
        assert_eq!(edit(&w, key, value.clone()), Verdict::Discarded(want), "{key}={value}");
    }
}

#[test]
fn a_submit_token_cannot_authorise_a_delete_and_a_delete_token_cannot_submit() {
    let w = World::new();
    let s = spec().delete();
    let o = Build::new(&s).claims(|c| drop(c.insert("job_workflow_ref".into(), json!("st-n/goodfence/.github/workflows/scoreboard.yml@refs/tags/v1")))).finish(&w);
    assert_eq!(one(&w, o, s.created + 1), Verdict::Discarded(Reject::Workflow));
    assert_eq!(one(&w, good(&w, &s), s.created + 1), Verdict::Recorded);
}

#[test]
fn swapping_the_receipt_after_the_token_was_minted_breaks_the_audience() {
    let w = World::new();
    let s = spec();
    let minted_for = serde_json::to_vec(&s.receipt()).unwrap();
    let swapped = serde_json::to_vec(&s.clone().debt(0).receipt()).unwrap();
    let aud = format!("{}{}", scoreboard_settle::claims::AUD_PREFIX, scoreboard_settle::crypto::sha256_hex(&minted_for));
    let o = Build::new(&s).receipt_bytes(swapped).claims(move |c| drop(c.insert("aud".into(), json!(aud.clone())))).finish(&w);
    assert_eq!(one(&w, o, s.created + 1), Verdict::Discarded(Reject::Audience));
}

#[test]
fn age_and_skew_are_judged_at_the_server_recorded_creation_time() {
    let w = World::new();
    let at = |created_minus_iat: i64, lifetime: i64| {
        let mut s = spec();
        s.created = s.iat + created_minus_iat;
        let exp = s.iat + lifetime;
        let o = Build::new(&s).claims(move |c| drop(c.insert("exp".into(), json!(exp)))).finish(&w);
        one(&w, o, s.created + 1)
    };
    let long = 3600; // A long-lived token isolates the 15-minute age rule from expiry.
    assert_eq!(at(900, long), Verdict::Scored, "exactly 15 minutes old");
    assert_eq!(at(901, long), Verdict::Discarded(Reject::TimeWindow), "one second too old");
    assert_eq!(at(-60, long), Verdict::Scored, "60 seconds of skew");
    assert_eq!(at(-61, long), Verdict::Discarded(Reject::TimeWindow), "token from the future");
    assert_eq!(at(360, 300), Verdict::Scored, "expired 60 s ago is inside the skew");
    assert_eq!(at(361, 300), Verdict::Discarded(Reject::TimeWindow), "expired 61 s ago");
}

#[test]
fn the_settle_jobs_own_clock_is_irrelevant_to_token_validity() {
    let w = World::new();
    let s = spec();
    let o = good(&w, &s);
    assert_eq!(one(&w, o.clone(), s.created + 100_000), Verdict::Scored, "a late settle run must not expire an honest token");
    assert_eq!(one(&w, o, s.created - 100_000), Verdict::Scored, "an early settle clock must not reject it either");
}

#[test]
fn a_forged_file_name_is_discarded_even_with_a_perfect_token() {
    let w = World::new();
    let s = spec();
    let window = s.iat / 1800;
    for forged in [
        format!("submit/8/99/{window}.json"),
        format!("submit/99/12/{window}.json"),
        format!("submit/8/12/{}.json", window + 1),
        format!("delete/8/12/{window}.json"),
        format!("submit/8/12/{window}.JSON"),
        format!("submit/8/12/{window}.json "),
        format!("./submit/8/12/{window}.json"),
        format!("submit/08/12/{window}.json"),
        format!("submit/8/12/{window}.json/../x"),
        "submit/8/12/0.json".to_string(),
    ] {
        let o = Build::new(&s).named(&forged).finish(&w);
        assert_eq!(one(&w, o, s.created + 1), Verdict::Discarded(Reject::NameMismatch), "{forged}");
    }
    assert_eq!(one(&w, good(&w, &s), s.created + 1), Verdict::Scored);
}

#[test]
fn a_token_for_repository_a_cannot_be_filed_under_repository_b() {
    let w = World::new();
    let (a, b) = (Spec::new(500, 8, T0 + 100), Spec::new(501, 8, T0 + 100));
    let stolen = Build::new(&a).named(&object_name(&b)).finish(&w);
    let report = w.run(&State::default(), &[stolen], T0 + 200);
    assert_eq!(report.verdicts[&object_name(&b)], Verdict::Discarded(Reject::NameMismatch));
    assert!(report.state.repos.is_empty());
}

#[test]
fn a_replayed_jti_is_refused_in_the_same_batch_and_in_a_later_one() {
    let w = World::new();
    let first = spec();
    let mut second = Spec::new(13, 8, T0 + 100);
    second.jti.clone_from(&first.jti);
    let report = w.run(&State::default(), &[good(&w, &first), good(&w, &second)], T0 + 200);
    let verdicts = [&report.verdicts[&object_name(&first)], &report.verdicts[&object_name(&second)]];
    assert_eq!(verdicts.iter().filter(|v| ***v == Verdict::Scored).count(), 1);
    assert_eq!(verdicts.iter().filter(|v| ***v == Verdict::Discarded(Reject::Replay)).count(), 1);
    let again = w.run(&report.state, &[good(&w, &first)], T0 + 300);
    assert_eq!(again.verdicts[&object_name(&first)], Verdict::Discarded(Reject::Replay));
}

#[test]
fn objects_over_16_kib_are_dropped_unread() {
    let w = World::new();
    let s = spec();
    let valid = good(&w, &s);
    // A perfectly valid object whose recorded size is over the cap: the size alone decides, nothing is parsed.
    let big = Object { size: MAX_OBJECT as u64 + 1, ..valid.clone() };
    let empty = Object { name: "submit/1/2/3.json".into(), size: 1 << 40, created: Some(T0), data: Vec::new() };
    let report = w.run(&State::default(), &[big, empty], T0 + 200);
    assert_eq!(report.verdicts[&valid.name], Verdict::Discarded(Reject::Oversize));
    assert_eq!(report.verdicts["submit/1/2/3.json"], Verdict::Discarded(Reject::Oversize));
    assert!(report.state.repos.is_empty() && report.state.jtis.is_empty(), "an oversize object leaves no trace");
    let exactly = Object { size: MAX_OBJECT as u64, ..valid };
    assert_eq!(w.run(&State::default(), &[exactly], T0 + 200).state.repos.len(), 1, "16 KiB itself is allowed");
}

#[test]
fn objects_without_a_server_timestamp_are_discarded() {
    let w = World::new();
    let s = spec();
    let o = Object { created: None, ..good(&w, &s) };
    assert_eq!(one(&w, o, T0 + 200), Verdict::Discarded(Reject::NoTimestamp));
}

fn receipt_with(s: &Spec, edit: impl Fn(&mut Value)) -> Vec<u8> {
    let mut v: Value = serde_json::to_value(s.receipt()).unwrap();
    edit(&mut v);
    v.to_string().into_bytes()
}

#[test]
fn receipts_must_be_canonical_closed_schema_json() {
    let w = World::new();
    let s = spec();
    let canonical = serde_json::to_vec(&s.receipt()).unwrap();
    let pretty = serde_json::to_vec_pretty(&s.receipt()).unwrap();
    let mut trailing = canonical.clone();
    trailing.extend(b" ");
    let dup = String::from_utf8(canonical.clone()).unwrap().replacen("{", r#"{"action":"submit","#, 1).into_bytes();
    let schema = r#""schema":"goodfence-impact-receipt/1""#;
    let text = String::from_utf8(canonical.clone()).unwrap();
    let reordered = format!("{{{schema},{}", text.replacen(&format!(",{schema}"), "", 1).trim_start_matches('{')).into_bytes();
    let cases: Vec<(&str, Vec<u8>, Reject)> = vec![
        ("pretty (multi-line)", pretty, Reject::Malformed),
        ("trailing space", trailing, Reject::NotCanonical),
        ("duplicate key", dup, Reject::BadReceipt),
        ("unknown field", receipt_with(&s, |v| drop(v.as_object_mut().unwrap().insert("zzz".into(), json!(1)))), Reject::BadReceipt),
        ("missing field", receipt_with(&s, |v| drop(v.as_object_mut().unwrap().remove("link"))), Reject::BadReceipt),
        ("schema", receipt_with(&s, |v| v["schema"] = json!("goodfence-impact-receipt/2")), Reject::BadReceipt),
        ("uppercase sha", receipt_with(&s, |v| v["sha"] = json!("A".repeat(40))), Reject::BadReceipt),
        ("short sha", receipt_with(&s, |v| v["sha"] = json!("a".repeat(39))), Reject::BadReceipt),
        ("bad count key", receipt_with(&s, |v| v["counts"] = json!({"Bad Key": 1})), Reject::BadReceipt),
        ("negative count", receipt_with(&s, |v| v["counts"] = json!({"clone": -1})), Reject::BadReceipt),
        ("huge count", receipt_with(&s, |v| v["counts"] = json!({"clone": 1_000_001})), Reject::BadReceipt),
        ("float count", receipt_with(&s, |v| v["counts"] = json!({"clone": 1.5})), Reject::BadReceipt),
        ("delete id", receipt_with(&s, |v| v["delete_repository_id"] = json!("0123")), Reject::BadReceipt),
        ("bad action", receipt_with(&s, |v| v["action"] = json!("both")), Reject::BadReceipt),
        ("not utf-8", vec![0xff, 0xfe, 0x7b], Reject::BadReceipt),
        ("key order", reordered, Reject::NotCanonical),
    ];
    for (label, bytes, want) in cases {
        let o = Build::new(&s).receipt_bytes(bytes).finish(&w);
        assert_eq!(one(&w, o, s.created + 1), Verdict::Discarded(want), "{label}");
    }
}

#[test]
fn objects_that_are_not_receipt_newline_token_are_malformed() {
    let w = World::new();
    for (label, data) in [("no newline", b"{}".to_vec()), ("empty token", b"{}\n".to_vec()), ("space in token", b"{}\na b".to_vec()), ("binary token", b"{}\n\xff\xfe".to_vec())] {
        assert_eq!(one(&w, raw_object("submit/1/2/3.json", data, T0), T0 + 10), Verdict::Discarded(Reject::Malformed), "{label}");
    }
    let _ = b64url_encode(b"");
}
