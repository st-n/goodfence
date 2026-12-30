//! Private keys in armour: PEM and PuTTY's own format.
use super::chars::{Span, after, alnum, base64, blank, run, run_of, skip_one, starts, trim, upper_digit};

/// A line that opens or closes a key.
struct Marker {
    start: usize,
    end: usize,
    opens: bool,
    label: Vec<u8>,
}

fn line_break(data: &[u8], at: usize) -> Option<usize> {
    after(data, skip_one(data, at, b"\r"), b"\n")
}

/// Blanks, also as forms on the web write them.
fn blanks(data: &[u8], at: usize) -> usize {
    run(data, at, |b| blank(b) || b == b'+')
}

/// The end of the line of a key that follows `at`, without its line break.
fn line(data: &[u8], at: usize) -> Option<usize> {
    let next = |at| line_break(data, blanks(data, at));
    let mut at = next(at)?;
    while let Some(end) = next(at) {
        at = end;
    }
    at = blanks(data, at);
    let closed = |end: usize| {
        let end = blanks(data, end);
        (end == data.len() || matches!(data[end], b'"' | b'\'') || line_break(data, end).is_some()).then_some(end)
    };
    let text = run_of(data, at, base64, 1).map(|end| skip_one(data, skip_one(data, end, b"="), b"="));
    text.and_then(closed).or_else(|| {
        let name = [&b"Proc-Type:"[..], b"DEK-Info:"].iter().find_map(|name| after(data, at, name))?;
        closed(run_of(data, run(data, name, blank), |b| alnum(b) || matches!(b, b',' | b'-'), 1)?)
    })
}

/// How many of `lines` follow the head of a key that ends at `end`, and where the last one ends.
fn body(data: &[u8], mut end: usize, lines: usize) -> (usize, usize) {
    for count in 0..lines {
        let Some(next) = line(data, end) else { return (count, end) };
        end = next;
    }
    (lines, end)
}

/// The marker whose `BEGIN` or `END` stands at `at`. Between the dashes stand up to eight words
/// before `PRIVATE KEY`, and perhaps `BLOCK` behind it.
fn marker(data: &[u8], at: usize) -> Option<Marker> {
    // A line that was cut there may have its indentation left.
    let gap = |at| run_of(data, at, |b| blank(b) || b == b'+', 1);
    let start = at.checked_sub(5).filter(|&start| starts(data, start, b"-----"))?;
    let begin = after(data, at, b"BEGIN");
    let mut end = gap(begin.or_else(|| after(data, at, b"END"))?)?;
    let mut label = Vec::new();
    loop {
        let word = end;
        end = run_of(data, word, upper_digit, 1)?;
        label.extend(&data[word..end]);
        let Some(next) = gap(end) else { break };
        end = next;
        label.push(b' ');
    }
    let end = after(data, end, b"-----")?;
    let kind = label.strip_suffix(b" BLOCK").unwrap_or(&label).strip_suffix(b"PRIVATE KEY")?;
    // The words are separated by one space each, so the spaces count the words before `PRIVATE KEY`.
    let words = kind.iter().filter(|&&b| b == b' ').count();
    (words <= 8 && (kind.is_empty() || kind.ends_with(b" "))).then_some(Marker { start, end, opens: begin.is_some(), label })
}

/// Keys from a `BEGIN` to its `END`, or as far as their lines go.
pub(super) fn pem(data: &[u8], out: &mut Vec<Span>) {
    let mut places: Vec<usize> = memchr::memmem::find_iter(data, b"BEGIN").collect();
    places.extend(memchr::memmem::find_iter(data, b"END"));
    places.sort_unstable();
    let mut open: Option<Marker> = None;
    let cut_off = |key: &Marker| Span::cut("pem", key.start, body(data, key.end, data.len()).1);
    for marker in places.into_iter().filter_map(|at| marker(data, at)) {
        if marker.opens {
            out.extend(open.replace(marker).as_ref().map(cut_off));
        } else if let Some(key) = open.take_if(|key| key.label == marker.label) {
            out.push(Span::new("pem", key.start, marker.end));
        }
    }
    out.extend(open.as_ref().map(cut_off));
}

/// The private lines of a PuTTY key file.
pub(super) fn putty(data: &[u8], out: &mut Vec<Span>) {
    // Whether the first line of a key was there, and whether it stood on a line of its own.
    let mut head = None;
    let mut start = 0;
    for line in data.split(|&b| b == b'\n') {
        // The first line may stand behind something else, as in a string.
        if let Some(at) = memchr::memmem::find(line, b"PuTTY-User-Key-File-") {
            let number = at + b"PuTTY-User-Key-File-".len();
            if run_of(line, number, |b| b.is_ascii_digit(), 1).is_some_and(|end| end <= number + 3 && starts(line, end, b":")) {
                head = Some(at == 0 || head == Some(true));
            }
        } else if let Some(at) = after(line, 0, b"Private-Lines:") {
            let number = run(line, at, blank);
            let digits = run(line, number, |b| b.is_ascii_digit());
            let end = run(line, digits, blank);
            if digits > number && skip_one(line, end, b"\r") == line.len() && let Some(alone) = head.take() {
                // A number of more than seven digits is no real one: then every line that looks like a key counts.
                let count = match &line[number..digits] {
                    short if short.len() <= 7 => short.iter().fold(0, |n, d| n * 10 + usize::from(d - b'0')),
                    _ => usize::MAX,
                };
                let (read, end) = body(data, start + end, count);
                if count > 0 && (alone || end > start + line.len() + 16) {
                    out.push(Span { nameless: read < count, ..Span::new("ppk", start, end) });
                }
            }
        } else if head == Some(false) && !line.contains(&b':') && !trim(line).iter().all(|&b| base64(b) || b == b'=') {
            // The text that had the first line in it goes on with something else.
            head = None;
        }
        start += line.len() + 1;
    }
}
