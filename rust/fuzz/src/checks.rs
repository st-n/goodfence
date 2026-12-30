//! What every reader must hold: the same answer twice, no change by line ends, and work that grows with the length.
use crate::steps;
use goodfence_native::fuzz_surface::Answer;
use std::hash::{DefaultHasher, Hash, Hasher};

/// Twice the input may cost at most this many times the steps.
const MAX_GROWTH: f64 = 2.5;
/// Shorter readings are dominated by work that does not depend on the input.
const FIRST_LENGTH: usize = 4096;
const LONGEST: usize = 256 << 10;
/// Readers stop at 64 levels of nesting. Work grows evenly only where a text has far more of them.
const MANY_LEVELS: usize = 16 * 64;
const LONGEST_NESTED: usize = 640 << 10;

pub type Read<'a> = dyn Fn(&[u8]) -> Answer + 'a;

/// The checks that run for some inputs only. They depend on the bytes alone, so a finding
/// repeats from its file. `GOODFENCE_FUZZ_ALL=1` runs all, for shrinking a finding.
pub fn sometimes(data: &[u8], salt: u8, one_in: u64) -> bool {
    let mut hasher = DefaultHasher::new();
    (salt, data).hash(&mut hasher);
    hasher.finish().is_multiple_of(one_in) || runs_all()
}

fn runs_all() -> bool {
    std::env::var_os("GOODFENCE_FUZZ_ALL").is_some()
}

pub fn same_twice(data: &[u8], read: &Read<'_>) -> Answer {
    let first = read(data);
    if sometimes(data, 0, 16) {
        assert!(first == read(data), "two readings of the same bytes differ");
    }
    first
}

/// Windows line ends, and blank lines at the end, change no count.
pub fn line_ends(data: &[u8], first: &Answer, read: &Read<'_>) {
    if data.contains(&b'\r') || std::str::from_utf8(data).is_err() || !sometimes(data, 1, 4) {
        return;
    }
    let text = String::from_utf8_lossy(data);
    let windows = read(text.replace('\n', "\r\n").as_bytes());
    assert!(
        first.counts == windows.counts,
        "Windows line ends change the counts\n  LF   {}\n  CRLF {}",
        first.counts,
        windows.counts
    );
}

/// Repeat a middle part of the input: the steps may not grow much faster than the length.
pub fn growth(data: &[u8], read: &Read<'_>) {
    if data.is_empty() || !sometimes(data, 2, 32) {
        return;
    }
    let mut hasher = DefaultHasher::new();
    data.hash(&mut hasher);
    let pick = hasher.finish() as usize;
    let cut = |n: usize| if pick.is_multiple_of(3) { 0 } else { (pick >> 8) % n };
    let (a, tail) = data.split_at(cut(data.len()));
    let (b, c) = tail.split_at(tail.len() - (pick >> 24) % tail.len() * usize::from(!pick.is_multiple_of(3)));
    check_growth(a, b, c, read);
}

/// `a`, many times `b`, and `c`.
pub fn check_growth(a: &[u8], b: &[u8], c: &[u8], read: &Read<'_>) {
    let times = FIRST_LENGTH.div_ceil(b.len()).next_power_of_two();
    // Too much time or memory ends the process without a word about the text that needed it.
    if runs_all() {
        let [a, b, c] = [a, b, c].map(String::from_utf8_lossy);
        eprintln!("many times {b:?} between {a:?} and {c:?}");
    }
    let cost = |n: usize| {
        let text = [a, &b.repeat(n), c].concat();
        steps::of(|| drop(read(&text))) as f64
    };
    let mut last = cost(times);
    let mut ratios = Vec::new();
    for n in [2, 4, 8] {
        let next = cost(times * n);
        ratios.push(next / last.max(1.0));
        last = next;
        // One jump is a mode that begins at some length. Growth goes on.
        if ratios[ratios.len() - 1] <= MAX_GROWTH {
            break;
        }
    }
    // Where one level of nesting reads the next, work grows up to the limit of the levels.
    if ratios.iter().all(|r| *r > MAX_GROWTH) {
        let long = (LONGEST / b.len()).max((LONGEST_NESTED / b.len()).min(MANY_LEVELS)).max(2);
        ratios.push(cost(long) / cost(long / 2).max(1.0));
    }
    assert!(
        ratios.iter().any(|r| *r <= MAX_GROWTH),
        "steps grow {ratios:.2?} times for each doubling of {:?} between {:?} and {:?}",
        String::from_utf8_lossy(b),
        String::from_utf8_lossy(a),
        String::from_utf8_lossy(c)
    );
    // Deep nesting must end in an answer, not at the end of the stack.
    if sometimes(b, 3, 8) {
        read(&[a, &b.repeat(LONGEST / b.len()), c].concat());
    }
}

/// The answer to the same bytes, and the work for more of them. The reader gives no counts.
pub fn steady(data: &[u8], read: &Read<'_>) {
    same_twice(data, read);
    growth(data, read);
}

pub fn text(data: &[u8], read: &Read<'_>) {
    let first = same_twice(data, read);
    line_ends(data, &first, read);
    growth(data, read);
}
