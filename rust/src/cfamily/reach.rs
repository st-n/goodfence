#![forbid(unsafe_code)]
//! How far a comment silences a check that a later comment switches on again.
//!
//! Such a comment counts once, however far it reaches. So a reader also keeps the lines of code, and the law asks for the
//! ones that are silent now and were not before.
use std::collections::{BTreeMap, BTreeSet};

/// A line of a source file, and a hash of the code on it, or `NO_WORD`.
pub type Line = (u32, u64);

/// The text of a line without a letter or a digit, like a closing bracket. It is no sign that code has moved.
pub(crate) const NO_WORD: u64 = 0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub tool: String,
    /// Empty if it silences all of the tool.
    pub code: String,
    /// The first line inside and the first one behind it.
    pub from: u32,
    pub end: u32,
}

/// The ranges of a file and its lines of code, and what else the law asks of its text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    pub ranges: Vec<Range>,
    pub code: Vec<Line>,
    /// A tool seems to have written the file. Anybody can write that note, so it only adds words to a stop.
    pub is_made: bool,
}

pub(crate) const TO_THE_END: u32 = u32::MAX;

/// The first line inside, and the `#if` around the comment that began it.
type Begin = (u32, usize);

/// For a code and the number of its ignore how it began, if it was silent at all.
type Changes = BTreeMap<(String, usize), Option<Begin>>;

/// Each `#if` with its branches, known by its text and by what is around it: two with the same text hold together. An
/// inner one has a greater number, and 0 is the whole file.
#[derive(Default)]
pub(crate) struct Ifs {
    known: BTreeMap<(usize, String), usize>,
    around: Vec<usize>,
    here: usize,
}

impl Ifs {
    fn outside(&self, at: usize) -> usize {
        at.checked_sub(1).map_or(0, |i| self.around[i])
    }

    /// Reads a directive. `#else` belongs to the branch before it, and stands inside what is around both.
    pub fn read(&mut self, words: &[&str]) {
        let outside = match words.first() {
            Some(&("if" | "ifdef" | "ifndef")) => self.here,
            Some(word) if word.starts_with("el") => self.outside(self.here),
            Some(&"endif") => return self.here = self.outside(self.here),
            _ => return,
        };
        self.here = *self.known.entry((self.here, words.join(" "))).or_insert_with(|| {
            self.around.push(outside);
            self.around.len()
        });
    }

    /// Whether the compiler reads this place whenever it reads the one at `at`. Only then can it end what began there.
    fn holds_for(&self, mut at: usize) -> bool {
        while at > self.here {
            at = self.outside(at);
        }
        at == self.here
    }
}

/// What is silenced at one place while a reader goes through the comments of a file.
#[derive(Default)]
pub(crate) struct Tracker {
    /// For each tool and code how it began, under the number that the reader gave the ignore.
    open: BTreeMap<String, BTreeMap<String, BTreeMap<usize, Begin>>>,
    /// For each `push` the `#if` around it and what has changed since then.
    saved: BTreeMap<String, Vec<(usize, Changes)>>,
    done: Vec<Range>,
    /// Whether code stands before and behind the word on its own line. A comment or a directive has none that matters.
    pub beside: (bool, bool),
    pub ifs: Ifs,
}

fn is_all(code: &str) -> bool {
    matches!(code, "" | "*") || code.eq_ignore_ascii_case("all")
}

/// The codes, or the empty one that stands for all.
fn named(codes: &[String]) -> &[String] {
    static ALL: [String; 1] = [String::new()];
    if codes.is_empty() || codes.iter().any(|code| is_all(code)) { &ALL } else { codes }
}

impl Tracker {
    /// Silences a code from the line `from` on, or ends that. Gives what was there before.
    fn set(&mut self, tool: &str, code: &str, id: usize, from: Option<Begin>, line: u32) -> Option<Begin> {
        let codes = self.open.entry(tool.into()).or_default();
        let ids = codes.entry(code.into()).or_default();
        let before = if let Some(from) = from { ids.insert(id, from) } else { ids.remove(&id) };
        if ids.is_empty() {
            codes.remove(code);
        }
        if let Some((start, _)) = before.filter(|_| from.is_none()) {
            self.done.push(Range { tool: tool.into(), code: code.into(), from: start, end: line + u32::from(self.beside.0) });
        }
        before
    }

    /// The same, and the last `push` keeps what was there.
    fn change(&mut self, tool: &str, code: &str, id: usize, from: Option<Begin>, line: u32) {
        let before = self.set(tool, code, id, from, line);
        if let Some((_, changes)) = self.saved.get_mut(tool).and_then(|saved| saved.last_mut()) {
            changes.entry((code.into(), id)).or_insert(before);
        }
    }

    /// The first line that a word on `line` can silence.
    fn first(&self, line: u32) -> u32 {
        line + u32::from(!self.beside.1)
    }

    pub fn start(&mut self, tool: &str, codes: &[String], line: u32, id: usize) {
        for code in named(codes) {
            self.change(tool, code, id, Some((self.first(line), self.ifs.here)), line);
        }
    }

    pub fn end(&mut self, tool: &str, codes: &[String], line: u32) {
        let Some(open) = self.open.get(tool) else { return };
        let all = named(codes).iter().any(String::is_empty);
        let codes: Vec<String> = if all { open.keys().cloned().collect() } else { codes.to_vec() };
        for code in codes {
            let ids = self.open[tool].get(&code).map_or(Vec::new(), |ids| ids.iter().filter(|(_, begin)| self.ifs.holds_for(begin.1)).map(|(id, _)| *id).collect());
            for id in ids {
                self.change(tool, &code, id, None, line);
            }
        }
    }

    /// Ends the ignore with this number alone, which began with this tool and these codes.
    pub fn end_one(&mut self, tool: &str, codes: &[String], id: usize, line: u32) {
        for code in named(codes) {
            self.change(tool, code, id, None, line);
        }
    }

    pub fn push(&mut self, tool: &'static str) {
        self.saved.entry(tool.into()).or_default().push((self.ifs.here, BTreeMap::new()));
    }

    /// Brings back what was silent at the last `push`. Without one GCC ends everything and Clang nothing: the more silent
    /// of them counts.
    pub fn pop(&mut self, tool: &'static str, line: u32) {
        let saved = self.saved.entry(tool.into()).or_default();
        let Some(changes) = saved.iter().rposition(|(at, _)| self.ifs.holds_for(*at)).map(|i| saved.remove(i).1) else { return };
        for ((code, id), before) in changes {
            let is_open = self.open.get(tool).and_then(|codes| codes.get(&code)).is_some_and(|ids| ids.contains_key(&id));
            if is_open != before.is_some() {
                self.set(tool, &code, id, before.map(|(_, at)| (self.first(line), at)), line);
            }
        }
    }

    /// The reach of all, and the numbers of those that nothing has ended.
    pub fn finish(mut self, code: Vec<Line>) -> (Reach, BTreeSet<usize>) {
        let mut left = BTreeSet::new();
        for (tool, codes) in self.open {
            for (code, ids) in codes {
                left.extend(ids.keys());
                let range = |(from, _)| Range { tool: tool.clone(), code: code.clone(), from, end: TO_THE_END };
                self.done.extend(ids.into_values().map(range));
            }
        }
        (Reach { ranges: self.done, code, ..Reach::default() }, left)
    }
}

pub(crate) fn hash(text: &[u8]) -> u64 {
    blake3::hash(text).as_bytes()[..8].iter().fold(0, |all, byte| all << 8 | u64::from(*byte))
}

/// The lines of these tokens, which stand in the order of the source.
pub(crate) fn lines<'a>(tokens: impl Iterator<Item = (u32, &'a str)>) -> Vec<Line> {
    let (mut out, mut text, mut at) = (Vec::new(), String::new(), 0);
    let mut end = |line: u32, text: &mut String| {
        if !text.is_empty() {
            out.push((line, if text.contains(char::is_alphanumeric) { hash(text.as_bytes()) } else { NO_WORD }));
            text.clear();
        }
    };
    for (line, raw) in tokens {
        if line != at {
            end(at, &mut text);
            at = line;
        }
        text.push_str(raw);
        text.push('\0');
    }
    end(at, &mut text);
    out
}
