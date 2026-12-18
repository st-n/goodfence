//! The key ring: GitHub's JWKS documents, fetched by the caller, merged under a 24-hour retention window.
//! Submissions never trigger a fetch. A `kid` must name exactly one RSA key: a `kid` that two retained
//! documents bind to different keys is dropped, because the token cannot say which one it meant.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::crypto::RsaKey;
use crate::encode::b64url_decode;

pub const RETENTION: i64 = 86_400;
const FUTURE_SKEW: i64 = 60;

#[derive(Debug, Default, Clone)]
pub struct Keyring {
    keys: BTreeMap<String, RsaKey>,
    conflicted: BTreeSet<String>,
}

fn parse_key(entry: &Value) -> Option<(String, RsaKey)> {
    let field = |name: &str| entry.get(name).and_then(Value::as_str);
    let usable = field("kty") == Some("RSA") && field("alg").is_none_or(|a| a == "RS256") && field("use").is_none_or(|u| u == "sig");
    let kid = field("kid").filter(|k| !k.is_empty() && k.len() <= 128)?;
    let key = RsaKey::new(&b64url_decode(field("n")?)?, &b64url_decode(field("e")?)?)?;
    usable.then(|| (kid.to_string(), key))
}

impl Keyring {
    /// Merges every `(fetched_at, jwks_json)` that is at most 24 hours old (and not from the future).
    pub fn from_fetches<'a>(fetches: impl IntoIterator<Item = (i64, &'a str)>, now: i64) -> Self {
        let mut ring = Self::default();
        for (fetched_at, text) in fetches {
            let age = now - fetched_at;
            if !(-FUTURE_SKEW..=RETENTION).contains(&age) {
                continue;
            }
            let Ok(doc) = serde_json::from_str::<Value>(text) else { continue };
            for (kid, key) in doc.get("keys").and_then(Value::as_array).into_iter().flatten().filter_map(parse_key) {
                ring.insert(kid, key);
            }
        }
        ring
    }

    fn insert(&mut self, kid: String, key: RsaKey) {
        match self.keys.get(&kid) {
            Some(existing) if *existing != key => {
                self.keys.remove(&kid);
                self.conflicted.insert(kid);
            }
            _ if self.conflicted.contains(&kid) => {}
            _ => {
                self.keys.insert(kid, key);
            }
        }
    }

    pub fn get(&self, kid: &str) -> Option<&RsaKey> {
        self.keys.get(kid)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}
