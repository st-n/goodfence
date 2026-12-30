//! Signature, algorithm and claim-type attacks against the token verifier.
use crate::common::*;
use scoreboard_settle::encode::b64url_encode;
use scoreboard_settle::reject::Reject;
use scoreboard_settle::settle::Verdict;
use scoreboard_settle::state::State;
use serde_json::{Value, json};

fn verdict(w: &World, o: scoreboard_settle::settle::Object) -> Verdict {
    let name = o.name.clone();
    w.run(&State::default(), &[o], T0 + 100).verdicts.remove(&name).expect("verdict")
}

fn spec() -> Spec {
    Spec::new(11, 7, T0 + 10)
}

#[test]
fn a_well_formed_submission_is_scored_and_enrolled() {
    let w = World::new();
    let s = spec();
    let report = w.run(&State::default(), &[good(&w, &s)], T0 + 100);
    assert_eq!(report.verdicts[&object_name(&s)], Verdict::Scored);
    assert_eq!(report.state.repos.len(), 1);
    assert_eq!(report.state.version, 1);
}

#[test]
fn alg_none_and_every_non_rs256_algorithm_is_refused() {
    let w = World::new();
    for alg in ["none", "None", "NONE", "HS256", "HS512", "RS384", "RS512", "PS256", "ES256", "EdDSA", "rs256", ""] {
        let s = spec();
        let o = Build::new(&s).header(move |h| drop(h.insert("alg".into(), json!(alg)))).finish(&w);
        assert_eq!(verdict(&w, o), Verdict::Discarded(Reject::BadAlgorithm), "alg {alg:?}");
    }
    let s = spec();
    let o = Build::new(&s).header(|h| drop(h.remove("alg"))).finish(&w);
    assert_eq!(verdict(&w, o), Verdict::Discarded(Reject::BadAlgorithm));
}

#[test]
fn alg_none_with_an_empty_signature_is_refused() {
    let w = World::new();
    let s = spec();
    let good_obj = good(&w, &s);
    let text = String::from_utf8(good_obj.data.clone()).unwrap();
    let (receipt, token) = text.split_once('\n').unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let head = b64url_encode(br#"{"alg":"none","typ":"JWT","kid":"key-a"}"#);
    let forged = format!("{receipt}\n{head}.{}.", parts[1]);
    let o = raw_object(&good_obj.name, forged.into_bytes(), s.created);
    assert_eq!(verdict(&w, o), Verdict::Discarded(Reject::BadAlgorithm));
}

#[test]
fn hs256_confusion_signed_with_the_public_modulus_as_the_hmac_key_is_refused() {
    let w = World::new();
    let s = spec();
    let canonical = serde_json::to_vec(&s.receipt()).unwrap();
    let claims = default_claims(&s, &canonical);
    let head = b64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":"key-a"}"#);
    let body = b64url_encode(Value::Object(claims).to_string().as_bytes());
    let mac = scoreboard_settle::crypto::hmac_sha256(&w.signer.modulus(), format!("{head}.{body}").as_bytes());
    let mut data = canonical;
    data.extend(format!("\n{head}.{body}.{}", b64url_encode(&mac)).into_bytes());
    assert_eq!(verdict(&w, raw_object(&object_name(&s), data, s.created)), Verdict::Discarded(Reject::BadAlgorithm));
}

#[test]
fn headers_that_redirect_key_lookup_are_refused() {
    let w = World::new();
    for field in ["jku", "jwk", "x5u", "x5c", "x5t", "crit", "zip"] {
        let s = spec();
        let o = Build::new(&s).header(move |h| drop(h.insert(field.into(), json!("https://evil.example/keys")))).finish(&w);
        assert_eq!(verdict(&w, o), Verdict::Discarded(Reject::BadToken), "{field}");
    }
    let s = spec();
    let o = Build::new(&s).header(|h| drop(h.insert("typ".into(), json!("JOSE")))).finish(&w);
    assert_eq!(verdict(&w, o), Verdict::Discarded(Reject::BadToken));
}

#[test]
fn unknown_kid_wrong_key_and_tampering_fail_the_signature_check() {
    let w = World::new();
    let s = spec();
    assert_eq!(verdict(&w, Build::new(&s).header(|h| drop(h.insert("kid".into(), json!("nope")))).finish(&w)), Verdict::Discarded(Reject::UnknownKey));
    assert_eq!(verdict(&w, Build::new(&s).header(|h| drop(h.remove("kid"))).finish(&w)), Verdict::Discarded(Reject::UnknownKey));
    // Signed by key B, but claiming key A's kid.
    let other = World { signer: Signer::b().with_kid("key-a"), ring: w.ring.clone(), policy: w.policy.clone() };
    assert_eq!(verdict(&w, good(&other, &s)), Verdict::Discarded(Reject::BadSignature));
    // A payload edited after signing.
    let o = good(&w, &s);
    let text = String::from_utf8(o.data.clone()).unwrap();
    let (receipt, token) = text.split_once('\n').unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let mut claims: serde_json::Map<String, Value> = serde_json::from_slice(&scoreboard_settle::encode::b64url_decode(parts[1]).unwrap()).unwrap();
    claims.insert("repository_id".into(), json!("999"));
    let tampered = format!("{receipt}\n{}.{}.{}", parts[0], b64url_encode(Value::Object(claims).to_string().as_bytes()), parts[2]);
    assert_eq!(verdict(&w, raw_object(&o.name, tampered.into_bytes(), s.created)), Verdict::Discarded(Reject::BadSignature));
}

#[test]
fn malformed_signatures_and_token_shapes_are_refused() {
    let w = World::new();
    let s = spec();
    let o = good(&w, &s);
    let text = String::from_utf8(o.data.clone()).unwrap();
    let (receipt, token) = text.split_once('\n').unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let mut sig = scoreboard_settle::encode::b64url_decode(parts[2]).unwrap();
    let rebuild = |sig: &[u8]| format!("{receipt}\n{}.{}.{}", parts[0], parts[1], b64url_encode(sig));
    sig.push(0);
    let long = rebuild(&sig);
    sig.truncate(sig.len() - 2);
    let short = rebuild(&sig);
    let all_ff = rebuild(&vec![0xff; 256]);
    let first = if parts[2].starts_with('A') { "B" } else { "A" };
    let flipped = format!("{receipt}\n{}.{}.{first}{}", parts[0], parts[1], &parts[2][1..]);
    // A last character with non-zero unused bits is a second spelling of the same bytes: refuse it too.
    let tail = if parts[2].ends_with('B') { 'C' } else { 'B' };
    let respelled = format!("{receipt}\n{}.{}.{}{tail}", parts[0], parts[1], &parts[2][..parts[2].len() - 1]);
    let four = format!("{receipt}\n{token}.extra");
    let two = format!("{receipt}\n{}.{}", parts[0], parts[1]);
    for (label, data) in [("long", long), ("short", short), ("s>=n", all_ff), ("flipped", flipped), ("respelled", respelled)] {
        assert_eq!(verdict(&w, raw_object(&o.name, data.into_bytes(), s.created)), Verdict::Discarded(Reject::BadSignature), "{label}");
    }
    for data in [four, two] {
        assert_eq!(verdict(&w, raw_object(&o.name, data.into_bytes(), s.created)), Verdict::Discarded(Reject::BadToken));
    }
}

#[test]
fn json_types_are_part_of_the_claim_rules() {
    let w = World::new();
    let cases: [(&str, Value); 6] = [
        ("ref_protected", json!(true)),
        ("repository_id", json!(11)),
        ("repository_owner_id", json!(7)),
        ("aud", json!(["a", "b"])),
        ("iat", json!("1800000010")),
        ("exp", json!(1_800_000_310.5)),
    ];
    for (field, value) in cases {
        let s = spec();
        let o = Build::new(&s).claims(move |c| drop(c.insert(field.into(), value.clone()))).finish(&w);
        assert_eq!(verdict(&w, o), Verdict::Discarded(Reject::ClaimType), "{field}");
    }
}

#[test]
fn ids_must_be_ascii_digit_strings_without_leading_zeros() {
    let w = World::new();
    for bad in ["0", "0011", "-11", "+11", "11 ", "１１", "١١", "0x0b", "", "11.0"] {
        let s = spec();
        let o = Build::new(&s).claims(move |c| drop(c.insert("repository_id".into(), json!(bad)))).finish(&w);
        assert_eq!(verdict(&w, o), Verdict::Discarded(Reject::ClaimValue), "{bad:?}");
        let o2 = Build::new(&s).claims(move |c| drop(c.insert("repository_owner_id".into(), json!(bad)))).finish(&w);
        assert_eq!(verdict(&w, o2), Verdict::Discarded(Reject::ClaimValue), "owner {bad:?}");
    }
}
