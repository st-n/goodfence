use crate::facts_types::Statement;
use sha2::{Digest, Sha256};
use std::fmt::Write;

#[derive(Default)]
pub(super) struct Body {
    // Generic AST nodes (e.g. AsyncWith) include all their child statements
    // in one fingerprint, even those below the five-token cutoff.
    pub inline: Option<Vec<String>>,
    pub statements: Vec<Statement>,
    pub weight: u32,
    pub hash: Sha256,
}

impl Body {
    pub fn append(&mut self, tokens: &[String], weight: u32) {
        if let Some(out) = &mut self.inline {
            out.extend_from_slice(tokens);
            return;
        }
        if tokens.len() < 5 {
            return;
        }
        let mut members = vec![];
        let mut shape = tokens
            .iter()
            .map(|s| {
                if let Some(attr) = s.strip_prefix('.') {
                    members.push(attr);
                    return "I";
                }
                if let Some(kw) = s.strip_suffix('=') {
                    members.push(kw)
                }
                s.as_str()
            })
            .collect::<Vec<_>>()
            .join(" ");
        shape.push('|');
        shape.push_str(&members.join(","));
        let key = u64::from_be_bytes(crate::blake2s::blake2s(shape.as_bytes()));
        self.statements.push(Statement { key, weight, tokens: tokens.iter().collect() });
        self.weight += weight;
        // The normalization vocabulary contains only identifiers and fixed
        // symbols. Match json.dumps(ensure_ascii=True) for Unicode members.
        let mut row = format!("[\"{key:016x}\",{weight},[\"{}\"]]\n", tokens.join("\",\""));
        if !row.is_ascii() {
            row = row.encode_utf16().fold(String::new(), |mut out, c| {
                if c < 128 {
                    out.push(c as u8 as char)
                } else {
                    write!(out, "\\u{c:04x}").unwrap()
                }
                out
            });
        }
        self.hash.update(row);
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 * bytes.len());
    for b in bytes {
        write!(out, "{b:02x}").unwrap()
    }
    out
}
