//! What a walk over includes sees of the repository, and what it finds there.
use super::lines::{Include, Read, is_limit};
use crate::{
    cfamily::shader::old_text,
    custody::paths::fold_key,
    resolvers::{
        cpp::types::ScanError,
        ctx::{self, Ctx},
        shader_ctx::{Fault, Tree, Work},
    },
    types::{FenceError, FenceResult},
};
use rustc_hash::FxHashMap;
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};
use unicode_normalization::{UnicodeNormalization, is_nfkc};

/// So many files are in memory at a time.
const BATCH: usize = 256;

/// Why a walk ended before its end.
pub(super) enum Stop {
    Limit(Fault),
    Refusal(FenceError),
}

impl From<Fault> for Stop {
    fn from(fault: Fault) -> Self {
        Self::Limit(fault)
    }
}

impl From<FenceError> for Stop {
    fn from(error: FenceError) -> Self {
        Self::Refusal(error)
    }
}

/// Everything that one include may lead to, each with the search profiles that find it.
pub(super) struct Found<'a> {
    pub source: &'a str,
    pub include: Include,
    pub paths: BTreeMap<&'a str, BTreeSet<&'a str>>,
    pub externals: BTreeMap<String, BTreeSet<&'a str>>,
    /// The profiles that find nothing. `None` if there is no such profile.
    pub unknown: Option<BTreeSet<&'a str>>,
}

fn text(raw: &[u8]) -> Result<String, &'static str> {
    ctx::text(raw).or_else(|cause| old_text(raw).ok_or(cause).and_then(|old| ctx::text(old.as_bytes())))
}

/// One spelling for all names that differ only in capitals or in the way an accent is stored. Some systems find a file
/// under each of them.
fn fold(path: &str) -> String {
    if path.is_ascii() {
        return path.to_ascii_lowercase();
    }
    let mut folded = String::with_capacity(path.len());
    for ch in path.nfc() {
        let mut bytes = [0; 4];
        match ch {
            '\u{b5}' => folded.push('\u{3bc}'),
            '\u{149}' => folded.push_str("\u{2bc}n"),
            '\u{17f}' => folded.push('s'),
            '\u{3d0}' => folded.push('\u{3b2}'),
            '\u{3d1}' => folded.push('\u{3b8}'),
            '\u{3d5}' => folded.push('\u{3c6}'),
            '\u{3d6}' => folded.push('\u{3c0}'),
            '\u{3f0}' => folded.push('\u{3ba}'),
            '\u{3f1}' => folded.push('\u{3c1}'),
            '\u{3f5}' => folded.push('\u{3b5}'),
            '\u{587}' => folded.push_str("\u{565}\u{582}"),
            '\u{1e9a}' => folded.push_str("a\u{2be}"),
            '\u{1e9b}' => folded.push('\u{1e61}'),
            '\u{fb00}' => folded.push_str("ff"),
            '\u{fb01}' => folded.push_str("fi"),
            '\u{fb02}' => folded.push_str("fl"),
            '\u{fb03}' => folded.push_str("ffi"),
            '\u{fb04}' => folded.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => folded.push_str("st"),
            '\u{fb13}' => folded.push_str("\u{574}\u{576}"),
            '\u{fb14}' => folded.push_str("\u{574}\u{565}"),
            '\u{fb15}' => folded.push_str("\u{574}\u{56b}"),
            '\u{fb16}' => folded.push_str("\u{57e}\u{576}"),
            '\u{fb17}' => folded.push_str("\u{574}\u{56d}"),
            // The shared key also replaces what only looks alike, such as a wide letter by a narrow one.
            _ if is_nfkc(ch.encode_utf8(&mut bytes)) => folded.push_str(&fold_key(ch.encode_utf8(&mut [0; 4]))),
            _ => folded.extend(ch.to_lowercase()),
        }
    }
    folded
}

pub(super) struct Repo<'a> {
    ctx: Ctx<'a>,
    reader: Read,
    pub tree: Tree<'a>,
    /// The includes of each file that was read.
    includes: FxHashMap<&'a str, Rc<[Include]>>,
    /// Files by [`fold`]. Empty until an exact name is missing.
    folded: Option<FxHashMap<String, Vec<&'a str>>>,
    /// What is no regular file, by [`fold`].
    blocked: FxHashMap<String, &'a str>,
    /// One fault for each path, cause and line.
    faults: BTreeMap<(String, String, Option<u32>), Fault>,
}

impl<'a> Repo<'a> {
    pub fn new(ctx: Ctx<'a>, reader: Read) -> Self {
        let blocked = ctx.listing.blocked.keys().map(|path| (fold(path), path.as_str())).collect();
        Self {
            ctx,
            reader,
            tree: Tree::new(ctx.listing),
            includes: FxHashMap::default(),
            folded: None,
            blocked,
            faults: BTreeMap::new(),
        }
    }

    pub fn into_faults(self) -> impl Iterator<Item = Fault> {
        self.faults.into_values()
    }

    pub fn note(&mut self, fault: Fault) {
        self.faults.entry((fault.path.clone(), fault.cause.clone(), fault.line)).or_insert(fault);
    }

    pub fn has_fault(&self, path: &str) -> bool {
        self.faults.range((path.to_owned(), String::new(), None)..).next().is_some_and(|((first, ..), _)| first == path)
    }

    /// The includes of a file that is no clean text, in the order of their places.
    fn partly(&self, raw: &[u8]) -> (Vec<Include>, Vec<ScanError>) {
        let (mut all, mut faults) = (vec![], vec![]);
        for text in ctx::readings(raw) {
            let (includes, more) = (self.reader)(&text);
            all.extend(includes);
            faults.extend(more);
        }
        all.sort_by_key(|include| include.offset);
        all.dedup_by(|b, a| (a.offset, &a.operand) == (b.offset, &b.operand));
        (all, faults)
    }

    /// Reads these files, if nobody did before. One that is no clean text has a fault beside its includes.
    pub fn read(&mut self, paths: impl Iterator<Item = &'a str>) -> FenceResult<()> {
        let paths: Vec<_> = paths.filter(|path| !self.includes.contains_key(path)).collect::<BTreeSet<_>>().into_iter().collect();
        for batch in paths.chunks(BATCH) {
            for (&path, raw) in batch.iter().zip(self.ctx.read.read(batch)?) {
                let raw = raw.as_deref();
                let (includes, faults) = match raw.map_or(Err("missing-input"), text) {
                    Ok(text) => (self.reader)(&text),
                    Err(cause) => {
                        self.note(Fault::new(path, cause));
                        self.partly(raw.unwrap_or_default())
                    }
                };
                for fault in faults {
                    self.note(Fault { line: fault.line, ..Fault::new(path, fault.cause) });
                }
                self.includes.insert(path, includes.into());
            }
        }
        Ok(())
    }

    /// The includes of a file. Reads those that wait in the queue behind it too, because one question for many files
    /// costs less.
    pub fn includes(&mut self, path: &'a str, queue: impl Iterator<Item = &'a str>) -> FenceResult<Rc<[Include]>> {
        if !self.includes.contains_key(path) {
            self.read(std::iter::once(path).chain(queue).take(BATCH))?;
        }
        Ok(self.includes[path].clone())
    }

    /// Goes on after a fault that belongs to one include, so that it hides no other. A limit ends the walk.
    pub fn settle<T: Default>(&mut self, found: Result<T, Fault>, source: &str, include: &Include) -> Result<T, Fault> {
        found.or_else(|fault| {
            if is_limit(&fault.cause) {
                return Err(fault);
            }
            self.note(Fault { detail: format!("include in {source}, line {}", include.line), ..fault });
            Ok(T::default())
        })
    }

    /// The files that `operand` below `base` can mean, and whether the spelling is exact.
    pub fn alike(&mut self, base: &str, operand: &str, climbs: bool) -> Result<(Vec<&'a str>, bool), Fault> {
        let exact = self.tree.lookup(base, operand, climbs)?;
        if exact.is_some() && self.blocked.is_empty() {
            return Ok((exact.into_iter().collect(), true));
        }
        let mut path = if base == "." { String::new() } else { base.to_owned() };
        for part in operand.split('/').filter(|part| *part != ".") {
            if part == ".." {
                path.truncate(path.rfind('/').unwrap_or(0));
                continue;
            }
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(part);
            let listing = self.ctx.listing;
            if !self.blocked.is_empty()
                && !listing.dirs.contains(&path)
                && !listing.files.contains_key(&path)
                && let Some(&blocked) = self.blocked.get(&fold(&path))
            {
                return Err(Fault::new(blocked, &listing.blocked[blocked]));
            }
        }
        if exact.is_some() {
            return Ok((exact.into_iter().collect(), true));
        }
        let folded = self.folded.get_or_insert_with(|| {
            let mut folded = FxHashMap::<_, Vec<_>>::default();
            for path in self.ctx.listing.files.keys() {
                folded.entry(fold(path)).or_default().push(path.as_str());
            }
            folded
        });
        let found = folded.get(&fold(&path)).cloned().unwrap_or_default();
        self.tree.charge(Work::Probe, found.len())?;
        Ok((found, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_joins_what_a_file_system_joins_and_nothing_else() {
        for (a, b) in [("A/B.hlsl", "a/b.HLSL"), ("\u{c9}", "e\u{301}"), ("STRASSE", "stra\u{df}e"), ("\u{3a3}", "\u{3c2}"), ("\u{fb01}", "FI")] {
            assert_eq!(fold(a), fold(b), "{a} {b}");
        }
        for (a, b) in [("\u{ff21}", "a"), ("\u{e9}", "e"), ("x\u{b2}", "x2"), ("\u{2160}", "i")] {
            assert_ne!(fold(a), fold(b), "{a} {b}");
        }
    }
}
