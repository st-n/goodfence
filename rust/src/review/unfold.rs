//! Takes the wrapping off a text, so that each rule has to know a secret in one form only.
use super::chars::{after, base64, blank, run, run_back, skip_one, space, starts};
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};

/// A text, and for each of its bytes the part of the original one that it comes from and how many wrappings it was in.
pub(super) struct View {
    pub text: Vec<u8>,
    from: Vec<(u32, u32, u8)>,
}

/// So many bytes are read for one text, all its forms together. It is enough for sixteen forms of the longest one.
const MAX_WORK: usize = 128 << 20;
/// A key file in base64, in YAML, in a string, in a diff: that is four. Nobody wraps by accident much deeper than that.
const MAX_DEPTH: u8 = 6;
/// The signs before the lines come off as often as they do. Each time keeps a form of the text in memory.
const MAX_MARGINS: usize = 32;
/// Before a line that was cut in two, they come off one by one: six of them, and the five dashes of a key.
const MAX_SIGNS: usize = 11;

/// Shows the text in each form that it has when wrappings come off, in any order, until none is left. The first one is
/// the text as it is. `false`: there are too many forms. The caller must not let such a text pass. `docs/REVIEW.md`
/// lists the wrappings for the user.
#[must_use]
pub(super) fn forms(data: &[u8], mut show: impl FnMut(&View)) -> bool {
    let from = (0..data.len() as u32).map(|at| (at, at + 1, 0)).collect();
    let mut seen = Seen { texts: HashSet::new(), hash: RandomState::new(), left: MAX_WORK };
    seen.visit(View { text: data.to_vec(), from }, 0, &mut show)
}

struct Seen {
    texts: HashSet<u64>,
    hash: RandomState,
    left: usize,
}

impl Seen {
    fn visit(&mut self, view: View, margins: usize, show: &mut impl FnMut(&View)) -> bool {
        if !self.texts.insert(self.hash.hash_one(&view.text)) {
            return true;
        }
        // Wrappings that stand beside each other in one text are not deep, however many kinds there are.
        let fits = view.from.iter().all(|&(.., depth)| depth <= MAX_DEPTH) && margins <= MAX_MARGINS;
        let Some(left) = self.left.checked_sub(view.text.len()).filter(|_| fits) else { return false };
        self.left = left;
        show(&view);
        if let Some(next) = view.after(zero, 1) {
            return self.visit(next, margins, show);
        }
        // Without it, the first line of a file is one like all others.
        if let Some(next) = view.after(mark, 0) {
            return self.visit(next, margins, show);
        }
        // Another kind of line end is no wrapping, and the steps below know one kind only.
        if let Some(next) = view.after(line_end, 0) {
            return self.visit(next, margins, show);
        }
        // A text in base64 has no escapes or percent signs in it, so the order counts for margins only: the sign of a diff
        // may stand in the middle of an escaped line end.
        let mut seen = (0, None);
        let inner = view.after(escape, 1).or_else(|| view.after(percent, 1))
            .or_else(|| view.after(|data, at, out| coded(data, at, out, &mut seen), 1));
        inner.is_none_or(|next| self.visit(next, margins, show))
            && view.after(margin, 0).is_none_or(|next| self.visit(next, margins + 1, show))
    }
}

impl View {
    /// The part of the original text. What was dropped behind the last byte belongs to it.
    pub fn origin(&self, start: usize, end: usize) -> (usize, usize) {
        (self.from[start].0 as usize, self.from[end - 1].1 as usize)
    }

    /// The text without one kind of wrapping. What stood in it is `deeper` than before. `step` writes what the wrapping at
    /// a place holds, and says how many bytes it takes there. 0: there is none.
    fn after(&self, mut step: impl FnMut(&[u8], usize, &mut Vec<u8>) -> usize, deeper: u8) -> Option<Self> {
        let first = (0..self.text.len()).find(|&at| step(&self.text, at, &mut Vec::new()) > 0)?;
        let mut next = Self { text: self.text[..first].to_vec(), from: self.from[..first].to_vec() };
        let mut at = first;
        while at < self.text.len() {
            let used = step(&self.text, at, &mut next.text);
            if used == 0 {
                next.text.push(self.text[at]);
            }
            let end = at + used.max(1);
            let (from, to) = (self.from[at].0, self.from[end - 1].1);
            let depth = self.from[at..end].iter().map(|part| part.2).max().unwrap_or(0) + if used > 0 { deeper } else { 0 };
            if next.text.len() > next.from.len() {
                next.from.resize(next.text.len(), (from, to, depth));
            } else if let Some(last) = next.from.last_mut() {
                (last.1, last.2) = (to, last.2.max(depth));
            }
            at = end;
        }
        Some(next)
    }
}

/// The zeros between the letters of UTF-16. One that stands alone separates two texts.
fn zero(data: &[u8], at: usize, _: &mut Vec<u8>) -> usize {
    let near = |at: Option<usize>| at.is_some_and(|at| data.get(at) == Some(&0));
    usize::from(data[at] == 0 && (near(at.checked_add(2)) || near(at.checked_sub(2))))
}

/// The mark at the start of a file in UTF-8 or UTF-16. In a diff it stands behind a sign.
fn mark(data: &[u8], at: usize, _: &mut Vec<u8>) -> usize {
    [&b"\xef\xbb\xbf"[..], b"\xff\xfe", b"\xfe\xff"].iter().find(|mark| starts(data, at, mark)).map_or(0, |mark| mark.len())
}

/// A line end of Windows or of an old Mac, also one that was converted twice.
fn line_end(data: &[u8], at: usize, out: &mut Vec<u8>) -> usize {
    let used = [&b"\r\r\n"[..], b"\r\n", b"\r"].iter().find(|end| starts(data, at, end)).map_or(0, |end| end.len());
    out.extend((used > 0).then_some(b'\n'));
    used
}

/// The number that `count` hex digits at `at` write.
fn hex(data: &[u8], at: usize, count: usize) -> Option<u32> {
    let digits = data.get(at..at + count)?;
    digits.iter().try_fold(0, |number, &b| Some(number << 4 | char::from(b).to_digit(16)?))
}

/// An escape as JSON and most languages have it, and a line that goes on in the next one.
fn escape(data: &[u8], at: usize, out: &mut Vec<u8>) -> usize {
    if data[at] != b'\\' {
        return 0;
    }
    let read = || match data.get(at + 1)? {
        b'u' => {
            let unit = hex(data, at + 2, 4)?;
            // Two of them write one letter beyond the first 65,536.
            let low = data.get(at + 6..at + 8).filter(|next| next == b"\\u").and_then(|_| hex(data, at + 8, 4));
            match (unit, low) {
                (0xd800..0xdc00, Some(low @ 0xdc00..0xe000)) => Some((char::from_u32(0x1_0000 + ((unit - 0xd800) << 10) + low - 0xdc00), 12)),
                _ => Some((char::from_u32(unit), 6)),
            }
        }
        b'x' => Some((char::from_u32(hex(data, at + 2, 2)?), 4)),
        b'\n' => Some((None, 2)),
        &b => {
            let letters = b"nrtbf\"'\\/".iter().zip(b"\n\r\t\x08\x0c\"'\\/");
            letters.into_iter().find(|(name, _)| **name == b).map(|(_, &letter)| (Some(letter.into()), 2))
        }
    };
    let Some((char, used)) = read() else { return 0 };
    out.extend(char.iter().flat_map(|char| char.encode_utf8(&mut [0; 4]).as_bytes().to_vec()));
    used
}

fn percent(data: &[u8], at: usize, out: &mut Vec<u8>) -> usize {
    // The bytes of other letters stay escaped: they stand in no secret, but in the name of a host.
    let byte = if data[at] == b'%' { hex(data, at + 1, 2).filter(|&byte| byte < 0x80) } else { None };
    out.extend(byte.map(|byte| byte as u8));
    if byte.is_some() { 3 } else { 0 }
}

/// A whole value or file in hex digits or in base64. It gets lines of its own, as it had them before. `seen` is the end of
/// the run of letters that was searched last, and the place of the text in it.
fn coded(data: &[u8], at: usize, out: &mut Vec<u8>, seen: &mut (usize, Option<(usize, usize)>)) -> usize {
    let bytes = |line: &[u8]| (0..line.len()).step_by(2).map(|at| Some(hex(line, at, 2)? as u8)).collect::<Option<_>>().unwrap_or_default();
    let read = |start| block(data, start, 2, bytes).or_else(|| block(data, start, 4, decoded));
    if at >= seen.0 {
        let end = run(data, at, base64);
        *seen = (end, places(data, at, end).into_iter().flatten().find(|&(_, start)| read(start).is_some()));
    }
    let Some((start, (text, end))) = seen.1.filter(|place| place.0 == at).and_then(|(_, start)| Some((start, read(start)?))) else { return 0 };
    out.extend([&data[at..start], b"\n", &text[..], b"\n"].concat());
    end - at
}

/// Where a text may begin in the run of letters from `at` to `end`, each time behind the place from which on the run gives
/// way to it. A search from each letter would take too long.
fn places(data: &[u8], at: usize, end: usize) -> [Option<(usize, usize)>; 3] {
    // No text begins with a `+`, and none holds seven of them with one more letter behind: their bytes are no text.
    let row = b"+++++++";
    let letter = run(data, at, |b| b == b'+');
    if letter == end {
        return [None; 3];
    }
    let behind = |found: Option<usize>| found.map(|start| letter + start + row.len());
    let (next, last) = (memchr::memmem::find(&data[letter..end - 1], row), memchr::memmem::rfind(&data[letter..end - 1], row));
    // At the start of a line, the sign of a diff comes off first. With it, only the first of several lines can be read.
    let signs = run_back(data, at, |b| b"+-".contains(&b));
    let in_line = signs > 0 && data[signs - 1] != b'\n';
    let first = if in_line || signs == at { Some(at) } else { behind(next) };
    // The slash is a letter of base64, but it may also belong to a path or a comment before it.
    let path = at + run_back(&data[at..], end - at, |b| b != b'/');
    let last = behind(last).or(in_line.then_some(letter));
    [first.map(|first| (first, first)), first.filter(|&first| first < path).map(|first| (first, path)), last.map(|last| (last, last))]
}

/// The text that `read` finds in the lines from `at` on, and their end. As programs write them, they are all of the same
/// length, only the last one may be shorter, and none ends inside a group of `size` letters.
fn block(data: &[u8], at: usize, size: usize, read: fn(&[u8]) -> Vec<u8>) -> Option<(Vec<u8>, usize)> {
    let mut text = Vec::new();
    let (mut start, mut end) = (at, at);
    let width = run(data, at, base64) - at;
    loop {
        let stop = run(data, start, base64);
        let bytes = read(&data[start..stop]);
        // The mark at the start of a file is no letter.
        let bytes = if start == at { &bytes[mark(&bytes, 0, &mut Vec::new())..] } else { &bytes };
        let before = text.len();
        text.extend(bytes);
        let plain = (before..text.len()).all(|at| is_text(text[at], &text[..at])) || other_letters(&text, before);
        if bytes.is_empty() || !plain {
            text.truncate(before);
            break;
        }
        end = skip_one(data, skip_one(data, stop, b"="), b"=");
        let in_string = data.get(end).is_some_and(|b| b"\"'".contains(b));
        let rest = run(data, end, if in_string { between } else { blank });
        let next = after(data, rest, b"\n").map(|line| next_piece(data, line));
        let Some(next) = next.or_else(|| in_string.then(|| run_back(data, rest, |b| !b"\"'".contains(&b)))) else { break };
        let long = run(data, next, base64) - next;
        let whole = long.is_multiple_of(size) || data.get(next + long) == Some(&b'=');
        if stop - start < width || !width.is_multiple_of(size) || long > width || !whole {
            break;
        }
        start = next;
    }
    // A name of three words has this length too, but its bytes are no text.
    (text.len() >= 8).then_some((text, end))
}

/// What may stand between two strings that a program joins. A comma or a colon separates two entries.
fn between(b: u8) -> bool {
    blank(b) || b"\"'+.\\".contains(&b)
}

/// Where the text of the next line begins. In code, each line can be a string that ends with a line end: then the rest of
/// that string, and the quote of the next one, stand between the two.
fn next_piece(data: &[u8], mut line: usize) -> usize {
    loop {
        let start = run(data, line, blank);
        // One letter alone is no base64, but Python and C write one before the quote.
        let quote = start + usize::from(data.get(start).is_some_and(|b| !b"\"',:".contains(b)));
        if !data.get(quote).is_some_and(|b| b"\"'".contains(b)) {
            return start;
        }
        let rest = run(data, quote, between);
        match after(data, rest, b"\n") {
            Some(next) => line = next,
            // Behind the last quote, a `+` belongs to the text.
            None => return run_back(data, rest, |b| !b"\"'".contains(&b)),
        }
    }
}

/// Zeros are those of UTF-16. Letters beyond ASCII are rare in a text that has a key in it.
fn is_text(byte: u8, before: &[u8]) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | b'\r' | b' '..=b'~')
        || (byte >= 0x80 && before.iter().rev().take(8).filter(|&&b| b >= 0x80).count() < before.len().min(8) / 2)
}

/// Whether the text from `at` on is one in UTF-8 without control signs. A letter may be cut in two at both ends.
fn other_letters(text: &[u8], at: usize) -> bool {
    let start = run_back(&text[..at], at, |b| (0x80..0xc0).contains(&b)).saturating_sub(1).max(at.saturating_sub(3));
    let whole = match std::str::from_utf8(&text[start..]) {
        Err(error) if error.error_len().is_none() => start + error.valid_up_to(),
        Err(_) => return false,
        Ok(_) => text.len(),
    };
    !text[start..whole].iter().any(|&b| b < b' ' && !space(b))
}

/// The bytes of a text in base64. Neither a wrong padding nor a letter too many hides a key.
pub(super) fn decoded(text: &[u8]) -> Vec<u8> {
    let value = |b: u8| match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let group = |four: &[u8]| {
        let bits = four.iter().fold(0_u32, |bits, &b| bits << 6 | u32::from(value(b))) << (6 * (4 - four.len()));
        bits.to_be_bytes().into_iter().skip(1).take(four.len() - 1)
    };
    text.chunks(4).flat_map(group).collect()
}

/// What stands before a line in a diff, a quotation, a comment, a block of YAML or a list of strings.
fn margin(data: &[u8], at: usize, _: &mut Vec<u8>) -> usize {
    if at > 0 && data[at - 1] != b'\n' {
        return 0;
    }
    let signs = |at| run(data, at, |b| b" \t+->\"'#".contains(&b));
    let mut end = signs(at);
    // Slashes directly before a letter may be the first ones of a text in base64: UTF-16 begins with them.
    while let Some(next) = after(data, end, b"//").filter(|&next| !data.get(next).is_some_and(|&b| base64(b))) {
        end = signs(next);
    }
    if (at > 1 && data[at - 2] == b'\\') || starts(data, end, b"\\\n") {
        // A line that was cut in two. Only one sign goes: the next one may belong to a key.
        // More signs than a diff of a diff can have are a line of a drawing.
        if data[at..end].iter().filter(|b| b"+->".contains(b)).count() > MAX_SIGNS {
            return 0;
        }
        return match run(data, at, |b| b == b'-') - at {
            1..=6 => 1,
            0 if data[at..].starts_with(b"> ") => 2,
            0 if b"+>".contains(&data[at]) => 1,
            0 => run(data, at, blank) - at,
            _ => 0,
        };
    }
    // The last five dashes belong to the first line of a key.
    end - at - if data[at..end].ends_with(b"-----") { 5 } else { 0 }
}
