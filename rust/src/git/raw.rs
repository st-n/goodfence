#![forbid(unsafe_code)]
//! What the scanner recorded about the bytes it read. A leaf: it must not depend
//! on `git::status`, `lease` or `authority`, so all three can use it.

/// Whether the scanned bytes are text with a bare CR. `Unknown` is never `No`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum BareCr {
    Yes,
    No,
    Unknown,
}

impl BareCr {
    pub fn of(bytes: &[u8]) -> Self {
        if is_text_bare_cr(bytes) { Self::Yes } else { Self::No }
    }
}

/// BLAKE3 of the scanned bytes, plus the bare-CR answer taken where they were read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Raw {
    pub digest: [u8; 32],
    pub bare_cr: BareCr,
}

pub(crate) fn is_text_bare_cr(raw: &[u8]) -> bool {
    raw.contains(&b'\r')
        && !raw.contains(&0)
        && std::str::from_utf8(raw).is_ok()
        && crate::cfamily::brace_replay::has_bare_cr(raw)
}
