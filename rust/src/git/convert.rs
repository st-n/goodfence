#![forbid(unsafe_code)]
//! What Git stores for a file of the checkout. Git calls a checkout clean when these bytes are unchanged.
//! Nothing here starts a program: a `filter` that Goodfence does not know is not applied.
use super::*;
use encoding_rs::{Encoding, UTF_8, UTF_16BE, UTF_16LE};
use sha2::{Digest, Sha256};

#[derive(Clone, Default)]
pub(crate) struct Transform {
    pub auto: bool,
    pub text: bool,
    pub binary: bool,
    pub lfs: bool,
    pub ident: bool,
    /// A filter program that is never run. Only an unchanged index entry tells that the file is clean.
    pub opaque: bool,
    /// The value of `working-tree-encoding`.
    pub encoding: Option<String>,
}

/// Git's own test (`gather_stats` and `convert_is_binary`).
fn binary(bytes: &[u8]) -> bool {
    let (mut printable, mut other) = (0usize, 0usize);
    for (i, &v) in bytes.iter().enumerate() {
        match v {
            0 => return true,
            b'\r' if bytes.get(i + 1) != Some(&b'\n') => return true,
            b'\r' | b'\n' => (),
            8 | 9 | 12 | 27 | 32..=126 | 128.. => printable += 1,
            _ => other += 1,
        }
    }
    // An end-of-file character of DOS at the end does not count.
    other -= usize::from(bytes.last() == Some(&26));
    printable >> 7 < other
}

/// `None` where Git would refuse or this table has no such encoding.
fn to_utf8(bytes: &[u8], name: &str) -> Option<Vec<u8>> {
    let name = name.to_ascii_uppercase();
    let (le, be) = (bytes.starts_with(b"\xff\xfe"), bytes.starts_with(b"\xfe\xff"));
    let (encoding, body): (&'static Encoding, _) = match name.as_str() {
        // The names without a byte order require a mark, the names with one forbid it.
        "UTF-16" | "UTF16" if le => (UTF_16LE, &bytes[2..]),
        "UTF-16" | "UTF16" if be => (UTF_16BE, &bytes[2..]),
        "UTF-16LE-BOM" | "UTF16LE-BOM" if le => (UTF_16LE, &bytes[2..]),
        "UTF-16LE" | "UTF16LE" if !le && !be => (UTF_16LE, bytes),
        "UTF-16BE" | "UTF16BE" if !le && !be => (UTF_16BE, bytes),
        "UTF-8" | "UTF8" => return Some(bytes.to_vec()),
        // The Web calls windows-1252 Latin-1. Git does not.
        "ISO-8859-1" | "ISO8859-1" | "LATIN1" | "LATIN-1" => {
            return Some(bytes.iter().map(|&b| char::from(b)).collect::<String>().into_bytes());
        }
        other if other.starts_with("UTF") => return None,
        other => (Encoding::for_label(other.as_bytes()).filter(|&e| e != UTF_8)?, bytes),
    };
    let text = encoding.decode_without_bom_handling_and_without_replacement(body)?;
    Some(text.into_owned().into_bytes())
}

/// Collapse `$Id: … $` to `$Id$`, as `ident_to_git` does: a keyword ends on its own line.
fn collapse_ident(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some(at) = rest.iter().position(|&b| b == b'$') {
        out.extend_from_slice(&rest[..=at]);
        rest = &rest[at + 1..];
        if rest.starts_with(b"Id:")
            && let Some(end) = rest[3..].iter().position(|&b| b == b'$')
            && !rest[3..3 + end].contains(&b'\n')
        {
            out.extend_from_slice(b"Id$");
            rest = &rest[3 + end + 1..];
        }
    }
    out.extend_from_slice(rest);
    out
}

impl Transform {
    pub fn key(&self, filemode: bool) -> [u8; 32] {
        // Changing an unrelated index entry must not invalidate every verified file.
        let flags = [self.auto, self.text, self.binary, self.lfs, self.ident, self.opaque, filemode];
        let mut h = blake3::Hasher::new();
        h.update(&flags.map(u8::from));
        h.update(self.encoding.as_deref().unwrap_or_default().as_bytes());
        *h.finalize().as_bytes()
    }

    /// Whether the stored bytes can differ from those on disk.
    pub fn converts(&self) -> bool {
        self.by_content() || self.ident || (!self.binary && (self.auto || self.text))
    }

    /// Whether Git itself needs more than the text rules, so that its verified stat data answers first.
    pub fn by_content(&self) -> bool {
        self.lfs || self.opaque || self.encoding.is_some()
    }

    pub fn clean(&self, bytes: &[u8], existing: impl FnOnce() -> Result<Vec<u8>>) -> Result<Vec<u8>> {
        if self.lfs && !bytes.is_empty() {
            let prefix = "version https://git-lfs.github.com/spec/v1\n";
            if bytes.len() < 1024 && bytes.starts_with(prefix.as_bytes()) {
                return Ok(bytes.to_vec());
            }
            return Ok(format!(
                "{prefix}oid sha256:{}\nsize {}\n",
                blake3::Hash::from(<[u8; 32]>::from(Sha256::digest(bytes))),
                bytes.len()
            )
            .into_bytes());
        }
        // Bytes that are not in the declared encoding cannot be stored. They stay as they are, which is a change.
        let decoded = self.encoding.as_deref().and_then(|name| to_utf8(bytes, name));
        let mut out = self.line_ends(decoded.unwrap_or_else(|| bytes.to_vec()), existing)?;
        if self.ident {
            out = collapse_ident(&out);
        }
        Ok(out)
    }

    fn line_ends(&self, bytes: Vec<u8>, existing: impl FnOnce() -> Result<Vec<u8>>) -> Result<Vec<u8>> {
        if self.binary || !(self.auto || self.text) || !bytes.windows(2).any(|p| p == b"\r\n") {
            return Ok(bytes);
        }
        if self.auto && !self.text && (binary(&bytes) || existing()?.windows(2).any(|p| p == b"\r\n")) {
            return Ok(bytes);
        }
        let mut next = bytes.iter().skip(1).copied().chain([0]);
        Ok(bytes.iter().copied().filter(|&b| next.next() != Some(b'\n') || b != b'\r').collect())
    }
}

#[test]
fn stored_bytes_match_git() {
    let clean = |t: &Transform, bytes: &[u8]| t.clean(bytes, || Ok(Vec::new())).unwrap();
    let ident = Transform { ident: true, ..Default::default() };
    // Each pair was taken from `git hash-object --path`.
    for (raw, stored) in [
        ("a $Id: abc $ b", "a $Id$ b"),
        ("a $Id:abc$ b", "a $Id$ b"),
        ("a $Id:$ b", "a $Id$ b"),
        ("a $Id: x\ny $ b", "a $Id: x\ny $ b"),
        ("$Id: $Id: x $", "$Id$Id: x $"),
        ("a $Idx: b $", "a $Idx: b $"),
        ("$Id$ $Id: 1 $", "$Id$ $Id$"),
        ("\0 $Id: abc $", "\0 $Id$"),
        ("$Id: a\r\n$", "$Id: a\r\n$"),
        ("$Id:", "$Id:"),
    ] {
        assert_eq!(clean(&ident, raw.as_bytes()), stored.as_bytes(), "{raw:?}");
    }
    for (name, raw, stored) in [
        ("UTF-16LE", &b"h\0\r\0\n\0"[..], Some(&b"h\r\n"[..])),
        ("UTF-16", b"\xff\xfeh\0", Some(b"h")),
        ("UTF-16", b"\xfe\xff\0h", Some(b"h")),
        ("UTF-16", b"h\0i\0", None),
        ("utf-16le", b"\xff\xfeh\0", None),
        ("UTF-16LE-BOM", b"\xff\xfeh\0", Some(b"h")),
        ("UTF-16LE", b"abc", None),
        ("ISO-8859-1", b"h\x80", Some(b"h\xc2\x80")),
        ("windows-1252", b"h\x80", Some(b"h\xe2\x82\xac")),
        ("SHIFT-JIS", b"\x82\xa0", Some(b"\xe3\x81\x82")),
        ("nonsense", b"abc", None),
    ] {
        assert_eq!(to_utf8(raw, name).as_deref(), stored, "{name}");
    }
    let both = Transform { encoding: Some("UTF-16LE".into()), text: true, ..Default::default() };
    assert_eq!(clean(&both, b"h\0\r\0\n\0"), b"h\n");
    let text = Transform { text: true, ..Default::default() };
    assert_eq!(clean(&text, b"a\r\r\nb\rc\r\n\r"), b"a\r\nb\rc\n\r");
}
