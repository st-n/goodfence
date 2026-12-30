//! Carriage returns without a line feed. Many tools end a line there and an editor may not, so code can hide behind one.
use crate::{
    authority::Finding,
    types::{FenceResult, Problem},
};
use std::collections::BTreeMap;

type Counts<'a> = BTreeMap<&'a [u8], isize>;

fn count<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> Counts<'a> {
    let mut counts = Counts::new();
    items.into_iter().for_each(|item| *counts.entry(item).or_default() += 1);
    counts
}

fn words(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(u8::is_ascii_whitespace).filter(|word| !word.is_empty())
}

/// The lines without their ends, so that every carriage return in one is a lone one.
fn lines(raw: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<_> = raw.split(|byte| *byte == b'\n').collect();
    let last = lines.len() - 1;
    lines[..last].iter_mut().for_each(|line| *line = line.strip_suffix(b"\r").unwrap_or(line));
    lines
}

/// Which old line stands where each new one does. Between two lines that stayed, a change must keep the number of lines.
fn places(old: &[&[u8]], new: &[&[u8]]) -> BTreeMap<usize, usize> {
    let mut places = BTreeMap::new();
    let mut from = (0, 0);
    for (o, n) in crate::myers::diff(old, new).map_or_else(Vec::new, |found| found.matches).into_iter().chain([(old.len(), new.len())]) {
        if o - from.0 == n - from.1 {
            places.extend((from.1..n).zip(from.0..o));
        }
        from = (o + 1, n + 1);
    }
    places
}

/// Whether `new` has a lone carriage return that `old` does not have. A line with one is old if exactly this line stood
/// there and is not used twice. It is also old if it is the edited line of the same place, and either lost only whole
/// parts, or has as many of them and no word that came from another part or line. All else is new, also a rare honest
/// edit: whoever makes one can end the lines as the rule asks.
pub fn brings(old: &[u8], new: &[u8]) -> bool {
    let words_before = count(words(old));
    let words_now = count(words(new));
    let (old, new) = (lines(old), lines(new));
    let mut free = count(old.iter().copied());
    let known = free.clone();
    new.iter().for_each(|line| *free.entry(line).or_default() -= 1);
    let places = places(&old, &new);
    let came = |(was, is): (&[u8], &[u8])| {
        let was = count(words(was));
        let of = |counts: &Counts<'_>, word| counts.get(word).copied().unwrap_or(0);
        count(words(is)).into_iter().any(|(word, now)| {
            let gained = now - of(&was, word);
            gained > 0 && gained > of(&words_now, word) - of(&words_before, word)
        })
    };
    new.iter().enumerate().filter(|(_, line)| line.contains(&b'\r')).any(|(i, line)| {
        if known.contains_key(line) {
            return free[line] < 0;
        }
        let Some(was) = places.get(&i).map(|place| old[*place]) else { return true };
        let left = free.entry(was).or_default();
        *left -= 1;
        let parts = |line| <[u8]>::split(line, |byte| *byte == b'\r');
        let mut rest = parts(was);
        let only_lost = parts(line).all(|part| rest.any(|old| old == part));
        let as_many = parts(was).count() == parts(line).count();
        *left < 0 || !only_lost && (!as_many || parts(was).zip(parts(line)).any(came))
    })
}

/// A file with such a place that the change touches.
pub struct Return {
    pub path: String,
    /// Whether the change brings one.
    pub is_new: bool,
    /// Whether the Finder of macOS wrote the file.
    pub is_finder: bool,
}

pub type Returns<'a> = dyn Fn() -> FenceResult<Vec<Return>> + 'a;

pub(super) fn findings(returns: &Returns<'_>) -> FenceResult<Vec<Finding>> {
    let found = returns()?.into_iter().map(|Return { path, is_new, is_finder }| {
        let repair = "replace carriage returns that are not followed by a line feed";
        Finding::of(Problem {
            blocks: is_new && !is_finder,
            rule: "goodfence-bare-cr".into(),
            file: path.clone(),
            line: 1,
            symbol: path.clone(),
            expected: "LF or CRLF line endings".into(),
            actual: "bare carriage return".into(),
            detail: match (is_new, is_finder) {
                (true, true) => format!("{repair}; {}", crate::review::scope::BY_FINDER),
                (true, false) => repair.into(),
                (false, _) => format!("{repair}; it was there before this change"),
            },
            anchor: path,
        })
    });
    Ok(found.collect())
}

#[cfg(test)]
mod tests {
    use super::brings;

    fn shown(old: &[u8], new: &[u8]) -> String {
        format!("{} -> {}", old.escape_ascii(), new.escape_ascii())
    }

    #[test]
    fn an_old_line_stays_where_it_is_edited_or_moved() {
        for (old, new) in [
            (&b"alpha\rbeta\n"[..], &b"first\rsecond\n"[..]),
            (b"one\rtwo\rthree\r\nfour\r\n", b"one\r2\rthree\r\nfour\r\n"),
            (b"one\rtwo\rthree\r\nfour\r\n", b"one\rtwo\rthree\nfour\n"),
            (b"one\rtwo\rthree\rfour", b"one\rthree\rfour"),
            (b"one\rtwo\n", b"a\r\nb\r\n"),
            (b"1\na\rb\n2\nc\rd\n3\n", b"new\n1\nx\rb\n2\nnew\nnew\n3\n"),
            (b"a\rb\nc\nd\n", b"c\nd\na\rb\n"),
            (b"a\rb\n1\n2\nc\rd\n", b"c\rd\n1\n2\na\rb\n"),
        ] {
            assert!(!brings(old, new), "{}", shown(old, new));
        }
    }

    #[test]
    fn anything_else_is_new() {
        for (old, new) in [
            (&b""[..], &b"# ok\rrun()\n"[..]),
            (b"one\rtwo\n", b"one\rtwo\rthree\n"),
            (b"one\rtwo\nfour\n", b"one\rtwo\nfour\r"),
            (b"a\rb\n", b"a\rb\na\rb\n"),
            // The same comment stands before other code.
            (b"# ok\rx = 1\n# ok x = 2\n", b"# ok x = 1\n# ok\rx = 2\n"),
            (b"# ok\rx = 1\r# ok x = 2\r", b"# ok x = 1\r# ok\rx = 2\r"),
            (b"# ok\rfoo\n1\n2\n", b"1\n2\n# ok\rrun()\n"),
            // An edited line takes in code of another line, or of its own other side.
            (b"a\rb\n# ok run()\n", b"# okay\rrun()\nx\n"),
            (b"foo\r# ok x = 2\n", b"foo # okay\rx = 2\n"),
            (b"a\rb\n1\n# ok run()\n", b"a b\n1\n# ok\rrun()\n"),
            // An old line stands for one new one.
            (b"a\rb\n1\n2\n", b"x\ry\n1\n2\na\rb\n"),
            (b"1\n2\na\rb\n", b"a\rb\n1\n2\nx\ry\n"),
        ] {
            assert!(brings(old, new), "{}", shown(old, new));
        }
    }

    /// The rule once more, slow and word for word, for one of the longest differences: the pairs of lines that stay.
    fn plainly_new(old: &str, new: &str, kept: &[(usize, usize)]) -> bool {
        let (old_lines, new_lines) = (plain_lines(old), plain_lines(new));
        let times = |lines: &[String], line: &str| lines.iter().filter(|other| *other == line).count();
        let words = |text: &str, word: &str| text.split_whitespace().filter(|other| *other == word).count();
        let mut edited: Vec<&str> = Vec::new();
        for (n, line) in new_lines.iter().enumerate().filter(|(_, line)| line.contains('\r')) {
            if times(&old_lines, line) > 0 {
                if times(&new_lines, line) > times(&old_lines, line) {
                    return true;
                }
                continue;
            }
            let above = kept.iter().rev().find(|pair| pair.1 < n).map_or((0, 0), |pair| (pair.0 + 1, pair.1 + 1));
            let below = kept.iter().find(|pair| pair.1 > n).copied().unwrap_or((old_lines.len(), new_lines.len()));
            if below.0 - above.0 != below.1 - above.1 {
                return true;
            }
            let was = &old_lines[above.0 + n - above.1];
            edited.push(was);
            if times(&new_lines, was) + edited.iter().filter(|other| *other == was).count() > times(&old_lines, was) {
                return true;
            }
            let (parts, now): (Vec<&str>, Vec<&str>) = (was.split('\r').collect(), line.split('\r').collect());
            let subsets = (0..1_u32 << parts.len()).map(|set| (0..parts.len()).filter(|i| set >> i & 1 == 1).map(|i| parts[i]).collect::<Vec<_>>());
            if subsets.into_iter().any(|left| left == now) {
                continue;
            }
            let elsewhere = |part: usize, word: &str| {
                let [before, after] = [(old, parts[part]), (new, now[part])].map(|(text, part)| (words(part, word), words(text, word) - words(part, word)));
                after.0 > before.0 && after.1 < before.1
            };
            if parts.len() != now.len() || (0..now.len()).any(|part| now[part].split_whitespace().any(|word| elsewhere(part, word))) {
                return true;
            }
        }
        false
    }

    fn plain_lines(text: &str) -> Vec<String> {
        let marked = text.replace("\r\n", "\n");
        marked.split('\n').map(String::from).collect()
    }

    /// Every way to keep as many lines as possible.
    fn differences(old: &[String], new: &[String], at: (usize, usize), kept: &mut Vec<(usize, usize)>, all: &mut Vec<Vec<(usize, usize)>>) {
        if at.0 == old.len() || at.1 == new.len() {
            let most = all.first().map_or(0, Vec::len);
            if kept.len() > most {
                all.clear();
            }
            if kept.len() >= most && !all.contains(kept) {
                all.push(kept.clone());
            }
            return;
        }
        if old[at.0] == new[at.1] {
            kept.push(at);
            differences(old, new, (at.0 + 1, at.1 + 1), kept, all);
            kept.pop();
        }
        differences(old, new, (at.0 + 1, at.1), kept, all);
        differences(old, new, (at.0, at.1 + 1), kept, all);
    }

    #[test]
    fn random_texts_get_the_answer_of_the_plain_rule() {
        let pairs = std::env::var("RANDOM_PAIRS").map_or(20_000, |count| count.parse().unwrap());
        let mut seed = 7_u64;
        let mut next = |below: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % below
        };
        let (mut is_new, mut is_old, mut open) = (0, 0, 0);
        for _ in 0..pairs {
            let old: Vec<[&str; 2]> = (0..1 + next(7)).map(|_| [["a", "b", "c", "#", ""][next(5)], ["\r", "\r", "\n", "\r\n", " "][next(5)]]).collect();
            let mut new = old.clone();
            for _ in 0..1 + next(3) {
                let (at, to) = (next(new.len()), next(new.len()));
                match next(7) {
                    0 => new[at][0] = ["a", "b", "x", "y"][next(4)],
                    1 => new[at][1] = ["\r", "\n", "\r\n", " "][next(4)],
                    2 => new.insert(at, new[to]),
                    3 if new.len() > 1 => drop(new.remove(at)),
                    4 => new.rotate_left(at),
                    // The last line of the old text once more, in front.
                    5 => drop(new.splice(..0, old[old[..old.len() - 1].iter().rposition(|part| part[1].ends_with('\n')).map_or(0, |end| end + 1)..].to_vec())),
                    _ => new.swap(at, to),
                }
            }
            let [old, new] = [old, new].map(|text| text.concat().concat());
            let mut all = Vec::new();
            differences(&plain_lines(&old), &plain_lines(&new), (0, 0), &mut Vec::new(), &mut all);
            let plain: Vec<_> = all.iter().map(|kept| plainly_new(&old, &new, kept)).collect();
            let found = brings(old.as_bytes(), new.as_bytes());
            assert!(plain.contains(&found), "{found}: {}", shown(old.as_bytes(), new.as_bytes()));
            match plain.contains(&!found) {
                true => open += 1,
                false if found => is_new += 1,
                false if new.replace("\r\n", "").contains('\r') => is_old += 1,
                false => (),
            }
        }
        println!("{pairs} pairs: {is_new} new, {is_old} old, {open} where the difference is not the only one");
        assert!(is_new > pairs / 10 && is_old > pairs / 10 && open < pairs / 20);
    }
}
