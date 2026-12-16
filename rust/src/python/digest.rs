//! Statement keys use BLAKE2s with digest length 8 (not a truncated 32-byte
//! digest). RFC 7693, unkeyed sequential mode. The locked crate set lacks it.
use crate::facts_types::Statement;
use sha2::{Digest, Sha256};
use std::fmt::Write;

fn key8(input: &[u8]) -> u64 {
    const IV: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    const SIGMA: [u64; 10] = [
        0x0123456789abcdef,
        0xea489fd61c02b753,
        0xb8c052fdae367194,
        0x7931dcbe265a40f8,
        0x905724afe1bc683d,
        0x2c6a0b834d75fe19,
        0xc51fed4a0763928b,
        0xdb7ec13950f4862a,
        0x6fe9b308c2d714a5,
        0xa2847615fb9e3cd0,
    ];
    let mut h = IV;
    h[0] ^= 0x01010008;
    for (i, block) in input.chunks(64).enumerate() {
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&h);
        v[8..].copy_from_slice(&IV);
        let mut bytes = [0; 64];
        bytes[..block.len()].copy_from_slice(block);
        let n = i * 64 + block.len();
        v[12] ^= n as u32;
        v[13] ^= ((n as u64) >> 32) as u32;
        if n == input.len() {
            v[14] = !v[14]
        }
        for mut sigma in SIGMA {
            for j in 0..8 {
                let [a, b, c, d] = [0, 1, 2, 3].map(|k| k * 4 + (j + k * (j / 4)) % 4);
                for (r, s) in [(16, 12), (8, 7)] {
                    let offset = (sigma >> 60) as usize * 4;
                    sigma <<= 4;
                    let m = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
                    v[a] = v[a].wrapping_add(v[b]).wrapping_add(m);
                    v[d] = (v[d] ^ v[a]).rotate_right(r);
                    v[c] = v[c].wrapping_add(v[d]);
                    v[b] = (v[b] ^ v[c]).rotate_right(s);
                }
            }
        }
        for j in 0..8 {
            h[j] ^= v[j] ^ v[j + 8]
        }
    }
    (u64::from(h[0].swap_bytes()) << 32) | u64::from(h[1].swap_bytes())
}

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
        let key = key8(shape.as_bytes());
        self.statements.push(Statement { key, weight, tokens: tokens.to_vec() });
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
