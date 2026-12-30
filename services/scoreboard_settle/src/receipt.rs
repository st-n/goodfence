//! `goodfence-impact-receipt/1`: canonical JSON, at most 16 KiB with its token, no unknown fields.
//!
//! Canonical means exactly what `serde_json::to_vec` of this struct writes: fields in alphabetical order,
//! counts sorted by key, no whitespace, no trailing newline, and `delete_repository_id` present (as `null`).
//! `repository_id` is required: it is the consent file's repository and must equal the token's (fork guard).
//! Accepting only that form means the audience hash `sha256(receipt)` commits to one byte string per meaning.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::encode::{is_id, is_lower_hex};
use crate::reject::Reject;

pub const SCHEMA: &str = "goodfence-impact-receipt/1";
pub const MAX_OBJECT: usize = 16 * 1024;
const MAX_COUNTS: usize = 32;
const MAX_COUNT_VALUE: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Submit,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Link {
    None,
    Owner,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub action: Action,
    pub counts: BTreeMap<String, u32>,
    pub delete_repository_id: Option<String>,
    pub link: Link,
    /// The repository named by the committed consent file. Settlement requires it to equal the signed token's
    /// `repository_id`, so a consent file inherited by a fork can never submit for the fork.
    pub repository_id: String,
    pub schema: String,
    pub scope_digest: String,
    pub sha: String,
    pub target_sha: String,
    pub tool_digest: String,
    pub tool_version: String,
}

impl Receipt {
    /// Absolute debt: the sum of every count.
    pub fn debt(&self) -> u64 {
        self.counts.values().map(|v| u64::from(*v)).sum()
    }

    fn valid(&self) -> bool {
        let count_key = |k: &String| k.len() <= 48 && k.starts_with(|c: char| c.is_ascii_lowercase()) && k.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-');
        let version = !self.tool_version.is_empty() && self.tool_version.len() <= 32 && self.tool_version.bytes().all(|c| c.is_ascii_alphanumeric() || b".+-".contains(&c));
        self.schema == SCHEMA
            && is_lower_hex(&self.sha, &[40, 64])
            && is_lower_hex(&self.target_sha, &[40, 64])
            && is_lower_hex(&self.tool_digest, &[64])
            && is_lower_hex(&self.scope_digest, &[64])
            && version
            && self.counts.len() <= MAX_COUNTS
            && self.counts.iter().all(|(k, v)| count_key(k) && *v <= MAX_COUNT_VALUE)
            && is_id(&self.repository_id)
            && self.delete_repository_id.as_deref().is_none_or(is_id)
    }
}

/// Parses canonical receipt bytes. Oversize input is refused before any parsing.
pub fn parse(bytes: &[u8]) -> Result<Receipt, Reject> {
    if bytes.len() > MAX_OBJECT {
        return Err(Reject::Oversize);
    }
    let receipt: Receipt = serde_json::from_slice(bytes).map_err(|_| Reject::BadReceipt)?;
    if !receipt.valid() {
        return Err(Reject::BadReceipt);
    }
    match serde_json::to_vec(&receipt) {
        Ok(canon) if canon == bytes => Ok(receipt),
        _ => Err(Reject::NotCanonical),
    }
}

/// An inbox object is `<canonical receipt>\n<token>`, at most 16 KiB in total.
pub fn split_object(data: &[u8]) -> Result<(&[u8], &str), Reject> {
    if data.len() > MAX_OBJECT {
        return Err(Reject::Oversize);
    }
    let cut = data.iter().position(|b| *b == b'\n').ok_or(Reject::Malformed)?;
    let token = std::str::from_utf8(&data[cut + 1..]).map_err(|_| Reject::Malformed)?;
    if token.is_empty() || !token.bytes().all(|c| c.is_ascii_graphic()) {
        return Err(Reject::Malformed);
    }
    Ok((&data[..cut], token))
}
