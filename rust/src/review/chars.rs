//! Runs and spans of a text, and the marks of a random value. Every search for secrets reads the text through `run`.

/// One text that looks like a secret.
#[derive(Debug, PartialEq)]
pub(super) struct Span {
    pub rule: &'static str,
    pub start: usize,
    pub end: usize,
    /// The secret is cut off. An exception for what is left would let every secret with this head pass.
    pub nameless: bool,
}

impl Span {
    pub fn new(rule: &'static str, start: usize, end: usize) -> Self {
        Self { rule, start, end, nameless: false }
    }

    pub fn cut(rule: &'static str, start: usize, end: usize) -> Self {
        Self { rule, start, end, nameless: true }
    }
}

/// A set of bytes.
pub(super) type Class = fn(u8) -> bool;

#[cfg(test)]
thread_local! {
    /// Bytes that `run` looked at, so that a test can compare the work for a text with the work for a longer one.
    pub(super) static LOOKED_AT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The end of the longest run of `class` that starts at `at`.
pub(super) fn run(data: &[u8], at: usize, class: Class) -> usize {
    let len = data[at..].iter().take_while(|&&b| class(b)).count();
    #[cfg(test)]
    LOOKED_AT.set(LOOKED_AT.get() + len + 1);
    at + len
}

/// The start of the longest run of `class` that ends at `end`.
pub(super) fn run_back(data: &[u8], end: usize, class: Class) -> usize {
    let len = data[..end].iter().rev().take_while(|&&b| class(b)).count();
    #[cfg(test)]
    LOOKED_AT.set(LOOKED_AT.get() + len + 1);
    end - len
}

/// As `run`, if the run has at least `min` bytes.
pub(super) fn run_of(data: &[u8], at: usize, class: Class, min: usize) -> Option<usize> {
    let end = run(data, at, class);
    (end - at >= min).then_some(end)
}

pub(super) fn starts(data: &[u8], at: usize, text: &[u8]) -> bool {
    data.get(at..).is_some_and(|rest| rest.starts_with(text))
}

/// The end of `text` if it stands at `at`.
pub(super) fn after(data: &[u8], at: usize, text: &[u8]) -> Option<usize> {
    starts(data, at, text).then_some(at + text.len())
}

/// `at`, or one further if one of `any` stands there.
pub(super) fn skip_one(data: &[u8], at: usize, any: &[u8]) -> usize {
    at + usize::from(data.get(at).is_some_and(|b| any.contains(b)))
}

pub(super) fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
pub(super) fn upper_digit(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}
pub(super) fn word(b: u8) -> bool {
    alnum(b) || b == b'_'
}
pub(super) fn token(b: u8) -> bool {
    word(b) || b == b'-'
}
pub(super) fn base64(b: u8) -> bool {
    alnum(b) || matches!(b, b'+' | b'/')
}
pub(super) fn blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}
/// White space, with the vertical tab that `is_ascii_whitespace` leaves out.
pub(super) fn space(b: u8) -> bool {
    matches!(b, b' ' | b'\t'..=b'\r')
}

pub(super) fn trim_end(text: &[u8]) -> &[u8] {
    &text[..run_back(text, text.len(), space)]
}

pub(super) fn trim(text: &[u8]) -> &[u8] {
    trim_end(&text[run(text, 0, space)..])
}

/// Whether the bytes are spread as in a generated value: mixed letters or digits, and enough bits per byte.
pub(super) fn random_looking(value: &[u8]) -> bool {
    let mut counts = [0_u32; 256];
    value.iter().for_each(|&b| counts[usize::from(b)] += 1);
    let any = |class: fn(&u8) -> bool| value.iter().any(class);
    let digit = any(u8::is_ascii_digit);
    if !digit && !(any(u8::is_ascii_uppercase) && any(u8::is_ascii_lowercase)) {
        return false;
    }
    let size = value.len() as f64;
    let bits: f64 = counts.iter().filter(|&&n| n > 0).map(|&n| f64::from(n) / size).map(|p| -p * p.log2()).sum();
    bits >= if digit { 3.75 } else { 4.1 }
}
