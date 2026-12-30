#![forbid(unsafe_code)]
//! Skip directives and bare CRs in changed files the main scan did not cover.
//!
//! Reads are lazy and digest-bound: bytes are fetched only when a decision
//! needs them, and every fetched byte string must hash (BLAKE3, as scanned)
//! to the digest the snapshot recorded.
use crate::{
    authority::{self, Scan, skips::{self, ExtraReader}},
    check::objects::{self, Snapshot},
    facts_types::{FileFacts, FileRole, LangDialect as D, source_text},
    git::raw::{self, BareCr},
    review::scope,
    resolvers,
    types::FenceResult,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub(super) fn is_reg_mode(mode: u32) -> bool {
    matches!(mode, 0o100644 | 0o100755)
}

/// A symlink's blob is its target path. The Python engine reads it like any other file, so the bare-CR rule
/// covers it too.
pub(super) fn is_link_mode(mode: u32) -> bool {
    mode == 0o120000
}

/// What the pass needs to know about the candidate and the base. `cand` and
/// `base` return `Ok(None)` only for a path that is not a regular file there.
pub(super) trait ExtraSource {
    fn cand(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>>;
    fn base(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>>;
    fn new_is_reg(&self, path: &str) -> bool;
    fn new_is_link(&self, path: &str) -> bool;
    /// The target of a candidate symlink; `Ok(None)` when `path` is not one.
    fn cand_link(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>>;
    fn old_is_reg(&self, path: &str) -> bool;
    fn old_contains(&self, path: &str) -> bool;
    fn bare_cr(&self, path: &str) -> BareCr;
}

fn lexed(path: &str) -> Option<(D, FileRole)> {
    resolvers::classify_source(path).filter(|&(d, _)| skips::is_lexed_skip_file(path, d))
}

/// The lines that a change adds to the files with a skip. Other line ends alone make no line new.
pub(super) fn added_lines<'a>(
    files: impl Iterator<Item = &'a FileFacts>,
    changed: &BTreeSet<String>,
    old_contains: impl Fn(&str) -> bool,
    base: &Snapshot,
    candidate: &Snapshot,
) -> BTreeMap<String, BTreeSet<u32>> {
    let texts = |s: &Snapshot| -> BTreeMap<String, Vec<u8>> {
        let windows = |p: &String| {
            let raw = s.raw_bytes(p)?;
            match source_text(raw, lexed(p)?.0) {
                Cow::Owned(text) => Some((p.clone(), text)),
                Cow::Borrowed(text) => (text.len() < raw.len()).then(|| (p.clone(), text.to_vec())),
            }
        };
        changed.iter().filter_map(windows).collect()
    };
    let (before, after) = (texts(base), texts(candidate));
    authority::added_lines_for(
        files,
        changed,
        old_contains,
        |p| before.get(p).map(Vec::as_slice).or_else(|| base.raw_bytes(p)),
        |p| after.get(p).map(Vec::as_slice).or_else(|| candidate.raw_bytes(p)),
    )
}

fn skip_only(path: &str, raw: &[u8], dialect: D, role: FileRole) -> FileFacts {
    let mut facts = skips::extract_skip_only(path, &source_text(raw, dialect), dialect, role);
    facts.content_sha256 = crate::graph::sha256(raw);
    facts
}

pub(super) fn active_sigs(raw: &[u8], path: &str, d: D, r: FileRole) -> Vec<String> {
    let text = source_text(raw, d);
    if d == D::Python2 {
        crate::python::active::python_active_signatures(&text, path, r)
    } else {
        crate::cfamily::brace_replay::cfamily_active_signatures(&text, d)
    }
}

/// Whether some program reads the file because of its name: code, settings, the files of Git, `Makefile`. `bare` tells
/// whether its bytes are text.
pub(super) fn is_obeyed(path: &str, bare: BareCr) -> bool {
    let is_code = if bare == BareCr::Binary { scope::is_code_in_bytes } else { scope::is_code };
    resolvers::classify(path).is_some() || is_code(path.as_bytes())
}

pub(super) fn collect_extra_skips(
    changed: &BTreeSet<String>,
    scans: (&Scan, &Scan, Option<&Scan>),
    added_lines: &mut BTreeMap<String, BTreeSet<u32>>,
    src: &dyn ExtraSource,
) -> FenceResult<authority::ExtraSkips> {
    let (before, after, protected) = scans;
    let mut extra = authority::ExtraSkips::default();
    if changed.is_empty() {
        return Ok(extra);
    }
    let paths = |s: &Scan| -> BTreeSet<String> { s.files.iter().map(|f| f.raw_path.clone()).collect() };
    let (in_after, in_before) = (paths(after), paths(before));
    let in_prot = protected.map(paths).unwrap_or_default();
    let in_scripts: BTreeSet<&str> = after.scripts.iter().map(|f| f.path.as_str()).collect();
    // Phase 1.
    for p in changed {
        let lexed = lexed(p);
        if src.new_is_link(p) {
            // A symlink target is text too (`ln -s $'a\rb' notes.txt`): the same recorded answer, else read once.
            let bare = match src.bare_cr(p) {
                BareCr::Unknown => src.cand_link(p)?.map_or(BareCr::No, |raw| BareCr::of(&raw)),
                known => known,
            };
            if bare.is_in_text(true) {
                extra.bare_cr.insert(p.clone());
            }
        } else if src.new_is_reg(p) {
            if let Some((dialect, role)) = lexed {
                // Candidate: only a lexed file the main scan did not cover.
                if (!in_after.contains(p) || (protected.is_some() && !in_prot.contains(p)))
                    && let Some(raw) = src.cand(p)?
                {
                    let ff = skip_only(p, &raw, dialect, role);
                    if !added_lines.contains_key(p) && src.old_contains(p) && ff.directives.iter().any(|d| d.kind == "skip") {
                        // Base bytes are needed only now that a skip directive exists.
                        let added = match src.base(p)? {
                            Some(b) => authority::added_line_numbers(&source_text(&b, dialect), &source_text(&raw, dialect)),
                            None => (1..=ff.line_count.max(1)).collect(),
                        };
                        added_lines.insert(p.clone(), added);
                    }
                    extra.head.push(ff);
                }
            } else if !in_scripts.contains(p.as_str()) {
                // Non-lexed: the recorded answer, else read once.
                let bare = match src.bare_cr(p) {
                    BareCr::Unknown => src.cand(p)?.map_or(BareCr::No, |raw| BareCr::of(&raw)),
                    known => known,
                };
                let of_finder = scope::named_by_finder(p.as_bytes());
                let is_shown = || match raw::beginnings(p).is_empty() && !of_finder {
                    true => Ok(false),
                    false => src.cand(p).map(|raw| raw.is_some_and(|raw| raw::is_picture(p, &raw) || scope::by_finder(p.as_bytes(), &raw))),
                };
                if bare.is_in_text(is_obeyed(p, bare)) && !is_shown()? {
                    extra.bare_cr.insert(p.clone());
                }
            }
        }
        // Base: a lexed file the base scan did not cover.
        if let Some((dialect, role)) = lexed
            && !in_before.contains(p)
            && src.old_is_reg(p)
            && let Some(raw) = src.base(p)?
        {
            extra.base.push(skip_only(p, &raw, dialect, role));
        }
    }
    // Phase 2: a removed or deleted active test, only when an exemption was touched.
    let any_exempt = after
        .files
        .iter()
        .chain(protected.into_iter().flat_map(|s| s.files.iter()))
        .chain(&extra.head)
        .any(|f| changed.contains(&f.raw_path) && f.directives.iter().any(|d| d.rule == "goodfence-test-skip-exempt"));
    if any_exempt {
        for p in changed {
            let Some((dialect, role)) = lexed(p) else { continue };
            if !src.old_is_reg(p) {
                continue;
            }
            let Some(b_raw) = src.base(p)? else { continue };
            let b_sigs = active_sigs(&b_raw, p, dialect, role);
            if b_sigs.is_empty() {
                continue;
            }
            if let Some(bf) = extra.base.iter_mut().find(|f| f.raw_path == *p) {
                let mut d = crate::facts_types::DirectiveFact {
                    kind: "skip".into(),
                    rule: "goodfence-base-active".into(),
                    line: 0,
                    end_line: 0,
                    detail: String::new(),
                };
                crate::facts_types::snapshot::DirectiveFact { identity: b_sigs.clone(), ..Default::default() }.attach(&mut d);
                bf.directives.push(d);
            }
            // A deleted or non-regular candidate removes every signature.
            let h_sigs: BTreeSet<String> = if src.new_is_reg(p) {
                src.cand(p)?.map(|raw| active_sigs(&raw, p, dialect, role).into_iter().collect()).unwrap_or_default()
            } else {
                BTreeSet::new()
            };
            extra.removed_active.extend(b_sigs.into_iter().filter(|s| !h_sigs.contains(s)));
        }
    }
    Ok(extra)
}

/// Live and `--ci` snapshots: retained bytes first, then digest-bound reads.
pub(super) struct SnapshotSource<'a> {
    base: &'a Snapshot,
    candidate: &'a Snapshot,
    reader: ExtraReader<'a>,
}

/// The bytes of `path` in `s` when its mode passes `accept` (a regular file, or a symlink for `cand_link`): retained bytes first, else `fetch` of the recorded
/// digest, which must return bytes that hash to it. Both sources gate on `records`; `TreeSource` also needs the leaf.
pub(super) fn side<'a>(
    s: &'a Snapshot,
    path: &str,
    accept: fn(u32) -> bool,
    fetch: impl FnOnce(&[u8; 32]) -> FenceResult<Vec<u8>>,
) -> FenceResult<Option<Cow<'a, [u8]>>> {
    let Some(&(mode, digest)) = s.records.get(path) else { return Ok(None) };
    if !accept(mode) {
        return Ok(None);
    }
    match s.raw_bytes(path) {
        Some(raw) => Ok(Some(Cow::Borrowed(raw))),
        None => fetch(&digest).map(|v| Some(Cow::Owned(v))),
    }
}

impl<'a> SnapshotSource<'a> {
    /// The work tree alone, without a comparison.
    pub(super) fn live(root: &'a Path, snapshot: &'a Snapshot) -> Self {
        Self { base: snapshot, candidate: snapshot, reader: ExtraReader::new(Some(root), false, "", "") }
    }
    pub(super) fn new(root: Option<&'a Path>, ci: bool, input: &'a objects::Inputs) -> Self {
        Self {
            base: &input.base,
            candidate: &input.candidate,
            reader: ExtraReader::new(root, ci, &input.target, &input.head)
                .converting(&input.rules)
                .stored(input.stored.as_ref()),
        }
    }
}

impl ExtraSource for SnapshotSource<'_> {
    fn cand(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>> {
        side(self.candidate, path, is_reg_mode, |d| self.reader.candidate(path, d))
    }
    fn base(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>> {
        side(self.base, path, is_reg_mode, |d| self.reader.base(path, d))
    }
    fn new_is_reg(&self, path: &str) -> bool {
        self.candidate.records.get(path).is_some_and(|&(m, _)| is_reg_mode(m))
    }
    fn new_is_link(&self, path: &str) -> bool {
        self.candidate.records.get(path).is_some_and(|&(m, _)| is_link_mode(m))
    }
    fn cand_link(&self, path: &str) -> FenceResult<Option<Cow<'_, [u8]>>> {
        side(self.candidate, path, is_link_mode, |d| self.reader.candidate_link(path, d))
    }
    fn old_is_reg(&self, path: &str) -> bool {
        self.base.records.get(path).is_some_and(|&(m, _)| is_reg_mode(m))
    }
    fn old_contains(&self, path: &str) -> bool {
        self.base.records.contains_key(path)
    }
    fn bare_cr(&self, path: &str) -> BareCr {
        self.candidate.bare_cr.get(path).copied().unwrap_or(BareCr::Unknown)
    }
}
