//! One file of a pack: what is known of it on both sides of the change.
use serde::Serialize;

pub const BASE: usize = 0;
pub const HEAD: usize = 1;
/// So many bytes at the start decide whether a file is text.
pub const PEEK: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Absent,
    Gitlink,
    /// Not read yet.
    Pending,
    Omitted,
    Binary,
    Text,
    Symlink,
}

impl Kind {
    /// Whether the file has a body that a reviewer reads.
    pub fn is_body(self) -> bool {
        matches!(self, Self::Text | Self::Symlink)
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Gitlink => "gitlink",
            Self::Pending => "pending",
            Self::Omitted => "omitted",
            Self::Binary => "binary",
            Self::Text => "text",
            Self::Symlink => "symlink",
        }
    }
    fn needs_review(self) -> bool {
        self.is_body() || self == Self::Omitted
    }
}

impl Serialize for Kind {
    fn serialize<S: serde::Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(self.name())
    }
}

#[derive(Clone, Debug)]
pub struct Side {
    pub mode: &'static str,
    pub oid: String,
    pub kind: Kind,
    pub bytes: Option<u64>,
    pub lines: Option<usize>,
}

impl Side {
    pub const ABSENT: Self = Self { mode: "", oid: String::new(), kind: Kind::Absent, bytes: None, lines: None };
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub number: usize,
    pub path: Vec<u8>,
    pub status: &'static str,
    /// Both sides have the same content; only the head is stored.
    pub same_blob: bool,
    pub sides: [Side; 2],
}

/// How the manifest writes an entry. The order of the fields is part of the format.
#[derive(Serialize)]
pub struct Row<'a> {
    id: String,
    path: String,
    status: &'a str,
    required: bool,
    same_blob: bool,
    mode_base: Option<&'a str>,
    mode_head: Option<&'a str>,
    oid_base: Option<&'a str>,
    oid_head: Option<&'a str>,
    kind_base: Kind,
    kind_head: Kind,
    bytes_base: Option<u64>,
    bytes_head: Option<u64>,
    lines_base: Option<usize>,
    lines_head: Option<usize>,
}

impl Entry {
    pub fn id(&self) -> String {
        format!("E{:04}", self.number)
    }

    /// The path with `%XX` for `%` and for every byte that is no visible ASCII letter.
    pub fn shown_path(&self) -> String {
        let show = |&b: &u8| if (0x21..=0x7E).contains(&b) && b != b'%' { char::from(b).to_string() } else { format!("%{b:02X}") };
        self.path.iter().map(show).collect()
    }

    /// What the file is instead of text, before and after if that differs.
    pub fn kinds(&self) -> String {
        let mut kinds: Vec<_> = self.sides.iter().map(|side| side.kind).filter(|&kind| kind != Kind::Absent).map(Kind::name).collect();
        kinds.dedup();
        kinds.join(", then ")
    }

    pub fn member(&self, side: usize) -> String {
        format!("b/{:04}.{}", self.number, side_name(side))
    }

    /// The sides that the body of `side` stands for. The head speaks for a base with the same content.
    pub fn same_body(&self, side: usize) -> std::ops::RangeInclusive<usize> {
        if self.same_blob && side == HEAD { BASE..=HEAD } else { side..=side }
    }

    pub fn is_context(&self) -> bool {
        self.status == "context"
    }

    pub fn required(&self) -> bool {
        !self.is_context() && self.sides.iter().any(|side| side.kind.needs_review())
    }

    pub fn row(&self) -> Row<'_> {
        let [base, head] = &self.sides;
        fn known<'a>(side: &Side, value: &'a str) -> Option<&'a str> {
            (side.kind != Kind::Absent).then_some(value)
        }
        Row {
            id: self.id(),
            path: self.shown_path(),
            status: self.status,
            required: self.required(),
            same_blob: self.same_blob,
            mode_base: known(base, base.mode),
            mode_head: known(head, head.mode),
            oid_base: known(base, &base.oid),
            oid_head: known(head, &head.oid),
            kind_base: base.kind,
            kind_head: head.kind,
            bytes_base: base.bytes,
            bytes_head: head.bytes,
            lines_base: base.lines,
            lines_head: head.lines,
        }
    }
}

pub fn side_name(side: usize) -> &'static str {
    if side == BASE { "base" } else { "head" }
}

/// Lines as an editor counts them: a last one without a line break is one too.
pub fn count_lines(data: &[u8]) -> usize {
    memchr::memchr_iter(b'\n', data).count() + usize::from(data.last().is_some_and(|&b| b != b'\n'))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    Text,
    /// No text, such as a picture, unless its name or its rights say that it is a program.
    Asset,
    /// Neither: perhaps text in another encoding, which a reviewer would miss.
    Other,
}

/// `whole`: `data` is the complete file, not its beginning.
pub fn content(data: &[u8], whole: bool) -> Content {
    /// Text in another encoding, and the first line of a program.
    const OTHER_TEXT: [&[u8]; 6] = [b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff", b"\xef\xbb\xbf", b"#!", b"<?"];
    if data[..data.len().min(PEEK)].contains(&0) && !OTHER_TEXT.iter().any(|start| data.starts_with(start)) {
        return Content::Asset;
    }
    let readable = match std::str::from_utf8(data) {
        Ok(_) => true,
        // The beginning of a file may end within a character.
        Err(error) => !whole && error.error_len().is_none(),
    };
    if readable && !data.contains(&0) { Content::Text } else { Content::Other }
}

#[test]
fn content_is_text_only_if_it_is_utf_8_without_a_zero() {
    let peek = [&[b'a'; PEEK - 1][..], "é".as_bytes()].concat();
    assert_eq!(content(&peek[..PEEK], false), Content::Text);
    assert_eq!(content(&peek[..PEEK], true), Content::Other);
    assert_eq!(content(b"\x89PNG\0", true), Content::Asset);
    assert_eq!(content(b"#!/bin/sh\0", true), Content::Other);
    assert_eq!(content(b"\xff\xfea\0", true), Content::Other);
    assert_eq!(content(&[&[b'a'; PEEK][..], b"\0"].concat(), true), Content::Other);
    assert_eq!(content(b"", true), Content::Text);
}

#[test]
fn a_last_line_without_a_break_counts() {
    assert_eq!([&b""[..], b"a", b"a\n", b"a\nb", b"\n\n"].map(count_lines), [0, 1, 1, 2, 2]);
}
