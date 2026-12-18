//! Pseudonyms, link modes, month precision and the key ring.
use crate::common::*;
use scoreboard_settle::export::export;
use scoreboard_settle::jwks::Keyring;
use scoreboard_settle::receipt::Link;
use scoreboard_settle::reject::Reject;
use scoreboard_settle::settle::Verdict;
use scoreboard_settle::state::State;

#[test]
fn anonymous_rows_publish_a_per_row_keyed_pseudonym_and_a_month() {
    let (a, b) = (World::new(), World::new());
    let spec = Spec::new(31, 5, T0 + 100);
    let first = a.run_with(&State::default(), &[good(&a, &spec)], T0 + 200, [1; 32]);
    let second = b.run_with(&State::default(), &[good(&b, &spec)], T0 + 200, [2; 32]);
    let entry = &export(&first.state).entries[0];
    assert!(entry.id.starts_with("anon-") && entry.id.len() == 5 + 16 && entry.id[5..].bytes().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(entry.id, export(&second.state).entries[0].id, "the same repository under another row key is unlinkable");
    assert_eq!(entry.owner, None);
    assert_eq!(entry.since, scoreboard_settle::timefmt::month_label(T0 + 105));
    assert_eq!(entry.since.len(), 7, "YYYY-MM and nothing finer");
}

#[test]
fn link_owner_publishes_the_owner_name_and_none_removes_it_again() {
    let mut sim = Sim::new();
    sim.submit(Spec::new(31, 5, T0 + 100).link(Link::Owner));
    assert_eq!(export(&sim.state).entries[0].owner.as_deref(), Some("owner-5"));
    sim.submit(Spec::new(31, 5, T0 + 100 + 1800 * 2).link(Link::None));
    assert_eq!(export(&sim.state).entries[0].owner, None);
    assert_eq!(sim.row(31).unwrap().owner_name, None, "the name is erased, not just hidden");
}

#[test]
fn the_board_shows_bands_never_raw_credit_and_sorts_best_first() {
    let mut sim = Sim::new();
    for (repo, owner, drop) in [(1, 1, 0), (2, 2, 3), (3, 3, 10), (4, 4, 40)] {
        sim.submit(Spec::new(repo, owner, T0 + 100).debt(100));
        sim.submit(Spec::new(repo, owner, T0 + 15 * DAY).debt(100 - drop));
    }
    let bands: Vec<&str> = export(&sim.state).entries.iter().map(|e| e.band).collect();
    assert_eq!(bands, ["15-25", "5-14", "1-4", "enrolled"]);
    let json = serde_json::to_string(&export(&sim.state)).unwrap();
    assert!(!json.contains("credit") && !json.contains("\"25\""), "{json}");
}

#[test]
fn key_retention_is_24_hours_and_ambiguous_kids_are_dropped() {
    let a = Signer::a();
    let doc = a.jwks();
    let now = T0 + 100_000;
    assert_eq!(Keyring::from_fetches([(now - 86_400, doc.as_str())], now).len(), 1);
    assert!(Keyring::from_fetches([(now - 86_401, doc.as_str())], now).is_empty(), "older than 24 hours");
    assert!(Keyring::from_fetches([(now + 61, doc.as_str())], now).is_empty(), "a fetch from the future");
    assert!(Keyring::from_fetches([(now, "not json")], now).is_empty());
    // Same kid, different key material: the token cannot say which was meant, so neither is trusted.
    let clash = Signer::b().with_kid("key-a").jwks();
    assert!(Keyring::from_fetches([(now, doc.as_str()), (now - 10, clash.as_str())], now).is_empty());
    assert!(Keyring::from_fetches([(now, doc.as_str()), (now - 10, doc.as_str())], now).len() == 1, "identical re-fetch is fine");
}

#[test]
fn unusable_keys_are_ignored_not_trusted() {
    let n = scoreboard_settle::encode::b64url_encode(&Signer::a().modulus());
    let mk = |key: serde_json::Value| serde_json::json!({"keys": [key]}).to_string();
    let now = T0;
    for bad in [
        serde_json::json!({"kty": "EC", "kid": "k", "n": n, "e": "AQAB"}),
        serde_json::json!({"kty": "RSA", "kid": "k", "n": n, "e": "AQAB", "alg": "RS512"}),
        serde_json::json!({"kty": "RSA", "kid": "k", "n": n, "e": "AQAB", "use": "enc"}),
        serde_json::json!({"kty": "RSA", "kid": "k", "n": n, "e": "Aw"}),
        serde_json::json!({"kty": "RSA", "kid": "k", "n": "AQAB", "e": "AQAB"}),
        serde_json::json!({"kty": "RSA", "n": n, "e": "AQAB"}),
        serde_json::json!({"kty": "RSA", "kid": "", "n": n, "e": "AQAB"}),
    ] {
        assert!(Keyring::from_fetches([(now, mk(bad.clone()).as_str())], now).is_empty(), "{bad}");
    }
    let ok = serde_json::json!({"kty": "RSA", "kid": "k", "n": n, "e": "AQAB"});
    assert_eq!(Keyring::from_fetches([(now, mk(ok).as_str())], now).len(), 1);
}

#[test]
fn a_token_signed_by_an_expired_key_is_refused_once_the_key_leaves_the_ring() {
    let w = World::new();
    let spec = Spec::new(31, 5, T0 + 100);
    let object = good(&w, &spec);
    let stale = World { ring: Keyring::from_fetches([(T0 - 90_000, w.signer.jwks().as_str())], T0), ..World::new() };
    let verdict = stale.run(&State::default(), &[object], T0 + 200).verdicts.into_values().next().unwrap();
    assert_eq!(verdict, Verdict::Discarded(Reject::UnknownKey));
}
