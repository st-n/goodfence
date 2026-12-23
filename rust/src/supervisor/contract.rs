#![forbid(unsafe_code)]
//! Verdict and private-state grammar shared with the Python checker.

use super::ValidatedFinding;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const DISCLOSE_RULES: [&str; 2] = ["goodfence-test-oracle-changed", "goodfence-ci-reach-narrowed"];
pub const MAX_DISCLOSURES: usize = 32;
pub const MAX_DISCLOSED_KEYS: usize = 16;

pub fn anchor_without_ord(anchor: &str) -> &str {
    match anchor.rsplit_once('\0') {
        Some((base, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => base,
        _ => anchor,
    }
}

fn digest(s: &str) -> String {
    format!(
        "sha256:{}",
        super::runtime::hex_lower(&Sha256::digest(s.as_bytes()))
    )
}

fn valid_semantic(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::Array(items) => items.iter().all(valid_semantic),
        Value::Object(map) => map.values().all(valid_semantic),
        _ => true,
    }
}

/// Value maps use sorted keys. Decimal literals must be typed strings.
pub fn compute_semantic_delta(
    rule: &str,
    path: &str,
    test: &str,
    kind: &str,
    sem_target: &Value,
    sem_cand: &Value,
    multiplicity: u64,
) -> Option<String> {
    if !valid_semantic(sem_target) || !valid_semantic(sem_cand) {
        return None;
    }
    Some(digest(&format!(
        "{rule}\0{path}\0{test}\0{kind}\0{sem_target}\0{sem_cand}\0{multiplicity}"
    )))
}

pub fn compute_disclose_digest(deltas: &[&str]) -> String {
    if deltas.is_empty() {
        return String::new();
    }
    let mut sorted = deltas.to_vec();
    sorted.sort_unstable();
    digest(&sorted.join("\n"))
}

fn hex_id(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn trim_py_ws(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disclosure<'a> {
    pub rule: &'a str,
    pub kind: &'a str,
    pub path: &'a str,
    pub test: &'a str,
    pub delta: &'a str,
    pub witness: Option<&'a str>,
}

fn disclosures(data: &Map<String, Value>) -> Option<Vec<Disclosure<'_>>> {
    let fields = ["disclosures", "disclosures_truncated", "disclose_digest"];
    match data.get("schema").map(Value::as_u64) {
        None | Some(Some(1)) => return fields.iter().all(|k| !data.contains_key(*k)).then(Vec::new),
        Some(Some(2)) => {}
        _ => return None,
    }
    let rows = data.get("disclosures")?.as_array()?;
    if rows.len() > MAX_DISCLOSURES {
        return None;
    }
    let mut records = Vec::new();
    for row in rows {
        // Serde also accepts positional arrays for structs. Both wire records require objects.
        row.as_object()?;
        let record = Disclosure::deserialize(row).ok()?;
        if !DISCLOSE_RULES.contains(&record.rule)
            || !hex_id(record.delta, "sha256:")
            || [record.kind, record.path, record.test]
                .iter()
                .any(|s| trim_py_ws(s).is_empty())
        {
            return None;
        }
        records.push(record);
    }
    let claimed = data.get("disclose_digest")?.as_str()?;
    let valid = if data.get("disclosures_truncated")?.as_bool()? {
        records.len() == MAX_DISCLOSURES && hex_id(claimed, "sha256:")
    } else {
        claimed == compute_disclose_digest(&records.iter().map(|r| r.delta).collect::<Vec<_>>())
    };
    valid.then_some(records)
}

/// Validate a decoded full-check verdict independently of transport and exit status.
pub fn validate_verdict(value: &Value) -> bool {
    let Some(data) = value.as_object() else {
        return false;
    };
    if data.contains_key("error") || !matches!(value["mode"].as_str(), Some("local" | "team")) {
        return false;
    }
    let (Some(rows), Some(findings)) = (disclosures(data), value["findings"].as_array()) else {
        return false;
    };
    let truncated = value["disclosures_truncated"] == true;
    let mut hard = 0;
    for item in findings {
        // Reject positional arrays before Serde can decode them as findings.
        if !item.is_object() {
            return false;
        }
        let Ok(f) = ValidatedFinding::deserialize(item) else {
            return false;
        };
        if f.line == 0 || trim_py_ws(&f.rule).is_empty() || trim_py_ws(&f.file).is_empty() {
            return false;
        }
        match f.severity.as_str() {
            "HARD FAIL" => hard += 1,
            "WARN" if DISCLOSE_RULES.contains(&f.rule.as_str()) => {
                if !truncated && !rows.iter().any(|r| r.rule == f.rule && r.path == f.file) {
                    return false;
                }
            }
            "WARN" if !crate::authority::non_waivable(&f.rule) => {}
            _ => return false,
        }
    }
    value["ok"].as_bool() == Some(hard == 0)
        && data.get("hard_fail").is_none_or(|n| n.as_u64() == Some(hard))
        && data
            .get("warn")
            .is_none_or(|n| n.as_u64() == Some(findings.len() as u64 - hard))
}

pub fn is_disclosed_key(key: &str, value: &Value) -> bool {
    hex_id(key, "disclosed:") && value.as_u64().is_some_and(|n| n > 0)
}

/// Validate the cycle before reset. Only block counters contribute to the total.
pub fn preserve_disclosed_on_reset(state: &Value) -> Option<BTreeMap<&str, u64>> {
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut reported = 0;
    for (key, value) in state.as_object()? {
        if key == "impact" {
            let impact = value.as_array()?;
            if impact.len() != 2 || !impact.iter().all(Value::is_string) {
                return None;
            }
            continue;
        }
        let n = value.as_u64().filter(|n| *n > 0)?;
        if key.starts_with("block:") {
            total = total.checked_add(n)?;
        } else if key == "total_blocks" {
            reported = n;
        } else if is_disclosed_key(key, value) {
            entries.push((n, key.as_str()));
        } else {
            return None;
        }
    }
    entries.sort_unstable();
    (total == reported).then(|| {
        entries
            .into_iter()
            .rev()
            .take(MAX_DISCLOSED_KEYS)
            .map(|(n, k)| (k, n))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> Value {
        super::super::parse_strict_json(include_bytes!("../../../tests/parity/contract_vectors.json")).unwrap()
    }

    #[test]
    fn identity() {
        let data = vectors();
        for row in data["anchors"].as_array().unwrap() {
            assert_eq!(anchor_without_ord(row[0].as_str().unwrap()), row[1]);
        }
        for row in data["semantic"].as_array().unwrap() {
            let text = |i: usize| row[i].as_str().unwrap();
            let delta = row[6]
                .as_u64()
                .and_then(|n| compute_semantic_delta(text(0), text(1), text(2), text(3), &row[4], &row[5], n));
            assert_eq!(serde_json::to_value(delta).unwrap(), row[7], "{row}");
        }
        for row in data["digests"].as_array().unwrap() {
            let deltas: Vec<_> = row[0]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_str().unwrap())
                .collect();
            assert_eq!(compute_disclose_digest(&deltas), row[1]);
        }
    }

    #[test]
    fn sessions() {
        let data = vectors();
        for row in data["keys"].as_array().unwrap() {
            assert_eq!(is_disclosed_key(row[0].as_str().unwrap(), &row[1]), row[2]);
        }
        for row in data["resets"].as_array().unwrap() {
            let reset = preserve_disclosed_on_reset(&row[0]);
            assert_eq!(serde_json::to_value(reset).unwrap(), row[1]);
        }
    }

    #[test]
    fn verdicts() {
        for case in vectors()["verdicts"].as_array().unwrap() {
            let mut verdict = case["verdict"].clone();
            if let Some(n) = case["copies"].as_u64() {
                verdict["disclosures"] = Value::Array(vec![verdict["disclosures"][0].clone(); n as usize]);
            }
            assert_eq!(validate_verdict(&verdict), case["valid"], "{}", case["name"]);
        }
    }
}
