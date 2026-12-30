use crate::types::{ErrorKind, FenceError};
pub(crate) fn invalid(message: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-baseline-invalid", message)
}

use std::fmt::Write as _;
pub(crate) fn ascii(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c < '\u{7f}' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}
pub(crate) fn sha256(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut result = String::with_capacity(64);
    for b in Sha256::digest(data) {
        let _ = write!(result, "{b:02x}");
    }
    result
}

/// The extractor frontends use either a NUL (Python) or a tab (C-family)
/// between the diagnostic label and the display excerpt.
pub(crate) fn skip<'a>(
    path: &'a str,
    d: &'a crate::facts_types::DirectiveFact,
) -> (&'static str, &'a str, &'a str) {
    if d.rule == "goodfence-bare-cr" {
        return ("goodfence-bare-cr", path, "bare carriage return");
    }
    let (_, display) = crate::facts_types::snapshot::DirectiveFact::split(d);
    let (symbol, actual) = display.split_once(['\0', '\t']).unwrap_or((&d.rule, &d.detail));
    ("goodfence-test-skip-added", symbol, actual)
}
