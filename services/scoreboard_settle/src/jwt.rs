//! RS256-only JWT verification. The signature is checked before the payload is parsed, the algorithm is a
//! constant (never read from the token to choose a verifier), and the header may not redirect key lookup.

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::encode::b64url_decode;
use crate::jwks::Keyring;
use crate::reject::Reject;

pub const MAX_TOKEN: usize = 8192;
const FORBIDDEN_HEADERS: [&str; 7] = ["jku", "jwk", "x5u", "x5c", "x5t", "crit", "zip"];

/// The claims the scoreboard reads. IDs and `ref_protected` are strings in GitHub's tokens; a JSON number or
/// boolean fails deserialization, so a type-confused token never reaches the rules. The one exception is
/// `repository_visibility`, which only ever narrows what is published.
#[derive(Debug, Deserialize, Clone)]
pub struct Claims {
    pub iss: String,
    pub aud: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub jti: String,
    pub repository: String,
    pub repository_id: String,
    pub repository_owner: String,
    pub repository_owner_id: String,
    pub sha: String,
    pub workflow_ref: String,
    pub job_workflow_ref: String,
    pub job_workflow_sha: String,
    pub runner_environment: String,
    pub event_name: String,
    #[serde(rename = "ref")]
    pub git_ref: String,
    pub ref_protected: String,
    /// GitHub's `repository_visibility` claim. Optional and deliberately untyped: a missing, null or non-string
    /// value is "not public", never a settlement failure (FABLE_CONSENT_LOCKED s2).
    #[serde(default)]
    pub repository_visibility: Option<Value>,
}

impl Claims {
    /// `link = "owner"` is honored only for the exact string `"public"` (case-sensitive).
    pub fn is_public(&self) -> bool {
        matches!(&self.repository_visibility, Some(Value::String(v)) if v == "public")
    }
}

fn header_kid(header: &Map<String, Value>) -> Result<&str, Reject> {
    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(Reject::BadAlgorithm);
    }
    if header.get("typ").is_some_and(|t| t.as_str() != Some("JWT")) || FORBIDDEN_HEADERS.iter().any(|h| header.contains_key(*h)) {
        return Err(Reject::BadToken);
    }
    header.get("kid").and_then(Value::as_str).ok_or(Reject::UnknownKey)
}

pub fn verify(token: &str, ring: &Keyring) -> Result<Claims, Reject> {
    if token.len() > MAX_TOKEN {
        return Err(Reject::BadToken);
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [head, body, sig] = parts[..] else { return Err(Reject::BadToken) };
    let header: Value = serde_json::from_slice(&b64url_decode(head).ok_or(Reject::BadToken)?).map_err(|_| Reject::BadToken)?;
    let kid = header_kid(header.as_object().ok_or(Reject::BadToken)?)?;
    let key = ring.get(kid).ok_or(Reject::UnknownKey)?;
    let signature = b64url_decode(sig).ok_or(Reject::BadSignature)?;
    if !key.verify(format!("{head}.{body}").as_bytes(), &signature) {
        return Err(Reject::BadSignature);
    }
    serde_json::from_slice(&b64url_decode(body).ok_or(Reject::BadToken)?).map_err(|_| Reject::ClaimType)
}
