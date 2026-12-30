#![forbid(unsafe_code)]
//! The part of the verdict grammar shared with the Python checker that this program reads.

pub fn anchor_without_ord(anchor: &str) -> &str {
    match anchor.rsplit_once('\0') {
        Some((base, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => base,
        _ => anchor,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity() {
        let raw = include_bytes!("../../../tests/parity/contract_vectors.json");
        let data = super::super::parse_strict_json(raw).unwrap();
        for row in data["anchors"].as_array().unwrap() {
            assert_eq!(anchor_without_ord(row[0].as_str().unwrap()), row[1]);
        }
    }
}
