#![forbid(unsafe_code)]
//! What the scanner recorded about the bytes it read. A leaf: it must not depend
//! on `git::status`, `lease` or `authority`, so all three can use it.

use std::borrow::Cow;

/// Whether the scanned bytes have a bare CR. `Unknown` is never `No`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum BareCr {
    Yes,
    No,
    /// There is one, in bytes that no text has.
    Binary,
    Unknown,
}

impl BareCr {
    pub fn of(bytes: &[u8]) -> Self {
        if !bytes.contains(&b'\r') {
            return Self::No;
        }
        let text = decoded(bytes);
        match has_bare_cr(&text) {
            true if is_odd(&text) => Self::Binary,
            true => Self::Yes,
            false => Self::No,
        }
    }

    /// `is_obeyed`: some program reads the file by its name, or it is a link, which holds a path. Then no byte in it
    /// changes the answer.
    pub fn is_in_text(self, is_obeyed: bool) -> bool {
        self == Self::Yes || is_obeyed && self == Self::Binary
    }
}

/// The pictures and pages that can have few odd bytes, or a name such as `build.png`: how they end and how they begin.
const PICTURES: [(&str, &[u8]); 12] = [
    (".pdf", b"%PDF-"), (".pbm", b"P4"), (".pgm", b"P5"), (".ppm", b"P6"), (".pnm", b"P4"), (".pnm", b"P5"), (".pnm", b"P6"), (".pam", b"P7"),
    (".png", b"\x89PNG\r\n\x1a\n"), (".gif", b"GIF8"), (".jpg", b"\xff\xd8\xff"), (".jpeg", b"\xff\xd8\xff"),
];

/// How a picture of this name begins. Neither the name nor the beginning is enough: an author can write a text with either.
pub(crate) fn beginnings(path: &str) -> Vec<&'static [u8]> {
    let path = path.to_ascii_lowercase();
    PICTURES.iter().filter(|(end, _)| path.ends_with(end)).map(|(_, begin)| *begin).collect()
}

pub(crate) fn is_picture(path: &str, raw: &[u8]) -> bool {
    beginnings(path).iter().any(|begin| raw.starts_with(begin))
}

/// The text of a file, with UTF-16 as UTF-8.
pub(crate) fn decoded(raw: &[u8]) -> Cow<'_, [u8]> {
    let wide = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units = rest.as_chunks::<2>().0.iter().map(|pair| unit(*pair));
        char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect::<String>().into_bytes()
    };
    match raw {
        [0xff, 0xfe, rest @ ..] => Cow::Owned(wide(rest, u16::from_le_bytes)),
        [0xfe, 0xff, rest @ ..] => Cow::Owned(wide(rest, u16::from_be_bytes)),
        _ => Cow::Borrowed(raw),
    }
}

/// One odd byte makes no text binary: a binary file has several zeros, or many control characters. A script stays one.
fn is_odd(text: &[u8]) -> bool {
    let is_odd = |byte: &&u8| byte.is_ascii_control() && !matches!(byte, 0x08..=0x0d | 0x1a | 0x1b);
    let zeros = text.iter().filter(|byte| **byte == 0).count();
    let many = || std::str::from_utf8(text).is_err() && text.iter().filter(is_odd).count() > 1 + text.len() / 128;
    !text.starts_with(b"#!") && (zeros > 1 || many())
}

pub(crate) fn has_bare_cr(b: &[u8]) -> bool {
    b.windows(2).any(|w| w[0] == b'\r' && w[1] != b'\n') || b.ends_with(b"\r")
}

/// BLAKE3 of the scanned bytes, plus the bare-CR answer taken where they were read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Raw {
    pub digest: [u8; 32],
    pub bare_cr: BareCr,
}

#[cfg(test)]
mod tests {
    use super::{BareCr::{self, Binary, No, Yes}, is_picture};

    #[test]
    fn an_odd_byte_makes_no_text_binary() {
        let wide = |text: &str, unit: fn(u16) -> [u8; 2]| text.encode_utf16().flat_map(unit).collect::<Vec<_>>();
        let noise: Vec<u8> = (0..4096_u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).filter(|byte| *byte != 0).collect();
        for (raw, answer) in [
            (&b"one\rtwo\n"[..], Yes),
            (b"caf\xe9\rtwo\n", Yes),
            (b"\xff\rtwo", Yes),
            (b"\x01\xff\rtwo\n", Yes),
            (b"caf\xe9\r\ntwo\r\n", No),
            (&wide("\u{feff}one\rtwo\n", u16::to_le_bytes), Yes),
            (&wide("\u{feff}one\rtwo\n", u16::to_be_bytes), Yes),
            (&wide("\u{feff}one\r\ntwo\r\n", u16::to_le_bytes), No),
            (b"one\0\rtwo\n", Yes),
            (b"%PDF-1.7\r%\xe2\xe3\xcf\xd3\r1 0 obj\r", Yes),
            (b"#!/bin/sh\n# \0\0\rrun\n", Yes),
            (b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", Binary),
            (&noise, Binary),
        ] {
            assert_eq!(BareCr::of(raw), answer, "{}", raw[..raw.len().min(40)].escape_ascii());
        }
    }

    #[test]
    fn a_picture_has_its_name_and_its_beginning() {
        for (path, raw) in [("a/b.pgm", &b"P5\n3 1\n255\n\x00\r\xff"[..]), ("a.PNM", b"P6 1 1 255\nab\r"), ("a.pdf", b"%PDF-1.7\r"), ("build.png", b"\x89PNG\r\n\x1a\n")] {
            assert!(is_picture(path, raw), "{path}");
        }
        for (path, raw) in [("a.txt", &b"P5\n3 1\n255\n\x00\r\xff"[..]), ("a.pgm", b"# ok\rrun()\n"), ("a.pgm", b"P6 1 1 255\nab\r"), ("Makefile", b"GIF89a\r"), ("pdf", b"%PDF-")] {
            assert!(!is_picture(path, raw), "{path}");
        }
    }
}
