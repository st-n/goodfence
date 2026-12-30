//! The pack: every changed file before and after, the patch, and a manifest. The same commits give the same bytes.
use super::entry::{BASE, Content, Entry, HEAD, Kind, Row, Side, content, count_lines, side_name};
use super::{context, scope, screen::Screen, secrets::{self, Place}, source::{self, File, Source}};
use crate::types::{ErrorKind, FenceError, FenceResult};
use gix_hash::ObjectId as Id;
use gix_object::Kind as Object;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BYTES: usize = 2 << 20;
/// The manifest is one of them.
const MAX_FILES: usize = 400;
const MANIFEST: &str = "MANIFEST.json";
const PATCH: &str = "patch";

#[derive(Serialize)]
pub struct Omitted {
    id: String,
    path: String,
    side: &'static str,
    bytes: u64,
    pub reason: &'static str,
}

#[derive(Serialize)]
struct NonText {
    id: String,
    path: String,
    kind_base: Kind,
    kind_head: Kind,
}

#[derive(Serialize)]
struct Budget {
    max_bytes: usize,
    max_files: usize,
    used_bytes: usize,
    used_files: usize,
    context_max_bytes: usize,
    context_max_files: usize,
    context_used_bytes: usize,
    context_used_files: usize,
}

#[derive(Serialize)]
struct Manifest<'a> {
    schema: &'static str,
    base: String,
    head: String,
    budget: Budget,
    patch: Option<&'static str>,
    entries: Vec<Row<'a>>,
    non_text: Vec<NonText>,
    omitted: &'a [Omitted],
    context_dropped_symbols: &'a [String],
}

pub struct Pack {
    pub base: Id,
    pub head: Id,
    /// The changed files, then the unchanged ones that were added for context.
    pub entries: Vec<Entry>,
    pub members: BTreeMap<String, Vec<u8>>,
    pub omitted: Vec<Omitted>,
    dropped: Vec<String>,
}

fn refused(message: &str) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, secrets::REFUSED, message)
}

impl Pack {
    pub fn build(source: &Source, screen: &Screen, with_context: bool) -> FenceResult<Self> {
        let changes = source.changes()?;
        if let Some(at) = changes.keys().position(|path| scope::denied(path)) {
            return Err(refused(&format!("changed path matches the review denylist: {}", Place::Path(at + 1))));
        }
        let mut pack = Self {
            base: source.base, head: source.head, entries: vec![], members: BTreeMap::new(), omitted: vec![], dropped: vec![],
        };
        // The bodies may fill what an empty manifest leaves. Its entries are counted after that.
        let room = MAX_BYTES - pack.manifest()?.0.len();
        let paths: BTreeSet<_> = changes.keys().map(Vec::as_slice).collect();
        for (at, (path, sides)) in changes.iter().enumerate() {
            let entry = Entry {
                number: at + 1, path: path.clone(), status: source::status(sides),
                same_blob: matches!(sides, [Some(a), Some(b)] if a.oid == b.oid && !a.is_submodule() && !b.is_submodule()),
                sides: sides.map(|file| file.map_or(Side::ABSENT, unread)),
            };
            screen.pass(path, Place::Path(entry.number))?;
            pack.entries.push(entry);
        }
        pack.read_bodies(source, screen, room)?;
        if pack.omitted.is_empty() && !scope::overlap(&paths) {
            pack.add_patch(source, screen)?;
        }
        if with_context && pack.omitted.is_empty() {
            pack.add_context(source, screen)?;
        }
        source.recheck()?;
        pack.seal(screen)?;
        Ok(pack)
    }

    fn read_bodies(&mut self, source: &Source, screen: &Screen, mut room: usize) -> FenceResult<()> {
        let mut batch = source.batch();
        let mut starts = BTreeMap::new();
        for side in self.entries.iter_mut().flat_map(|entry| &mut entry.sides).filter(|side| side.kind == Kind::Pending) {
            if !starts.contains_key(&side.oid) {
                let id = Id::from_hex(side.oid.as_bytes()).map_err(|_| crate::git::invalid())?;
                starts.insert(side.oid.clone(), (id, source.measure(&mut batch, id)?));
            }
            side.bytes = Some(starts[&side.oid].1.0);
        }
        let mut added = Vec::new();
        for side in [HEAD, BASE] {
            let mut pending: Vec<_> = (0..self.entries.len())
                .filter(|&at| self.entries[at].sides[side].kind == Kind::Pending)
                .map(|at| (self.entries[at].sides[side].bytes.unwrap_or_default(), at))
                .collect();
            // Small files first, so that one large file does not push out many.
            pending.sort_unstable();
            for (size, at) in pending {
                let (id, (_, start)) = &starts[&self.entries[at].sides[side].oid];
                let too_long = size > room as u64;
                let data = if too_long || self.members.len() + 1 >= MAX_FILES { None } else { Some(batch.get(*id, Object::Blob)?) };
                let found = match &data {
                    Some(data) => content(data, true),
                    None => content(start, start.len() < super::entry::PEEK),
                };
                match (found, data) {
                    (Content::Text, Some(data)) => {
                        let entry = &mut self.entries[at];
                        screen.pass(&data, Place::Side(entry.number, side_name(side)))?;
                        room -= data.len();
                        store(entry, side, count_lines(&data));
                        added.push((at, side));
                        self.members.insert(entry.member(side), data);
                    }
                    (Content::Text, None) => self.omit(at, side, if too_long { "budget-bytes" } else { "budget-files" }),
                    (found, _) => self.leave_binary(at, side, found == Content::Asset, start),
                }
            }
        }
        for at in 0..self.entries.len() {
            for (side, other) in [(HEAD, BASE), (BASE, HEAD)] {
                let sides = &self.entries[at].sides;
                if sides[side].kind == Kind::Binary && sides[other].kind.is_body() {
                    self.omit(at, side, "text-binary");
                }
            }
        }
        // The entries of the manifest need room too.
        while self.body_bytes() + self.manifest()?.0.len() > MAX_BYTES
            && let Some((at, side)) = added.pop()
        {
            self.members.remove(&self.entries[at].member(side));
            self.omit(at, side, "budget-bytes");
        }
        Ok(())
    }

    /// Notes that a body which a reviewer needs is not in the pack.
    fn omit(&mut self, at: usize, side: usize, reason: &'static str) {
        let entry = &mut self.entries[at];
        for side in entry.same_body(side) {
            entry.sides[side].kind = Kind::Omitted;
            entry.sides[side].lines = None;
        }
        let bytes = entry.sides[side].bytes.unwrap_or_default();
        self.omitted.push(Omitted { id: entry.id(), path: entry.shown_path(), side: side_name(side), bytes, reason });
    }

    /// A picture is only named. A program, or text in another encoding, needs a review, and the pack cannot show it.
    fn leave_binary(&mut self, at: usize, side: usize, asset: bool, start: &[u8]) {
        let entry = &mut self.entries[at];
        let harmless = |side: &Side| side.mode == "100644" && (!scope::is_code(&entry.path) || scope::by_finder(&entry.path, start));
        if !asset || !entry.same_body(side).all(|side| harmless(&entry.sides[side])) {
            return self.omit(at, side, "non-utf8");
        }
        for side in entry.same_body(side) {
            entry.sides[side].kind = Kind::Binary;
        }
    }

    fn add_patch(&mut self, source: &Source, screen: &Screen) -> FenceResult<()> {
        let (in_patch, left_out): (Vec<_>, Vec<_>) =
            self.entries.iter().partition(|entry| entry.sides.iter().all(|side| side.kind == Kind::Absent || side.kind.is_body()));
        if in_patch.is_empty() || self.members.len() + 1 >= MAX_FILES {
            return Ok(());
        }
        let paths = |entries: &[&Entry]| entries.iter().map(|entry| entry.path.clone()).collect::<Vec<_>>();
        let Some(patch) = source.patch(&paths(&in_patch), &paths(&left_out), MAX_BYTES)?.filter(|patch| !patch.is_empty()) else { return Ok(()) };
        self.members.insert(PATCH.into(), patch);
        if self.body_bytes() + self.manifest()?.0.len() > MAX_BYTES {
            self.members.remove(PATCH);
            return Ok(());
        }
        screen.pass(&self.members[PATCH], Place::The(PATCH))
    }

    fn add_context(&mut self, source: &Source, screen: &Screen) -> FenceResult<()> {
        let room = MAX_BYTES.saturating_sub(self.body_bytes() + self.manifest()?.0.len());
        let (files, dropped) = context::collect(source, screen, &self.entries, &self.members, room, MAX_FILES - 1 - self.members.len())?;
        self.dropped = dropped;
        for context::Unchanged { path, file, data } in files {
            let mut side = unread(file);
            side.kind = Kind::Text;
            side.bytes = Some(data.len() as u64);
            side.lines = Some(count_lines(&data));
            let entry = Entry {
                number: self.entries.len() + 1, path, status: "context", same_blob: true, sides: [side.clone(), side],
            };
            screen.pass(&entry.path, Place::Path(entry.number))?;
            screen.pass(&data, Place::Side(entry.number, side_name(HEAD)))?;
            self.members.insert(entry.member(HEAD), data);
            self.entries.push(entry);
        }
        while self.body_bytes() + self.manifest()?.0.len() > MAX_BYTES
            && let Some(last) = self.entries.pop_if(|entry| entry.is_context())
        {
            self.members.remove(&last.member(HEAD));
        }
        Ok(())
    }

    fn seal(&mut self, screen: &Screen) -> FenceResult<()> {
        let (manifest, exact) = self.manifest()?;
        if !exact {
            return Err(refused("serialized evidence pack does not match its budget counters"));
        }
        if self.body_bytes() + manifest.len() > MAX_BYTES || self.members.len() + 1 > MAX_FILES {
            return Err(refused("serialized evidence pack exceeds its byte or member limit"));
        }
        screen.pass(&manifest, Place::The(MANIFEST))?;
        self.members.insert(MANIFEST.into(), manifest);
        Ok(())
    }

    fn body_bytes(&self) -> usize {
        self.members.values().map(Vec::len).sum()
    }

    /// The manifest of the members so far, and whether it states its own size. The size is part of the text, so it is
    /// written again until the number holds.
    fn manifest(&self) -> FenceResult<(Vec<u8>, bool)> {
        let context: Vec<_> = self.entries.iter().filter(|entry| entry.is_context()).collect();
        let bodies = self.body_bytes();
        let mut manifest = Manifest {
            schema: "goodfence-pack/2",
            base: self.base.to_string(),
            head: self.head.to_string(),
            budget: Budget {
                max_bytes: MAX_BYTES,
                max_files: MAX_FILES,
                used_bytes: bodies,
                used_files: self.members.len() + 1,
                context_max_bytes: context::MAX_BYTES,
                context_max_files: context::MAX_FILES,
                context_used_bytes: context.iter().filter_map(|entry| self.members.get(&entry.member(HEAD))).map(Vec::len).sum(),
                context_used_files: context.len(),
            },
            patch: self.has_patch().then_some(PATCH),
            entries: self.entries.iter().map(Entry::row).collect(),
            non_text: self.non_text().map(|entry| NonText {
                id: entry.id(), path: entry.shown_path(), kind_base: entry.sides[BASE].kind, kind_head: entry.sides[HEAD].kind,
            }).collect(),
            omitted: &self.omitted,
            context_dropped_symbols: &self.dropped,
        };
        let mut raw = Vec::new();
        for _ in 0..5 {
            manifest.budget.used_bytes = bodies + raw.len();
            let length = raw.len();
            let json = serde_json::to_string_pretty(&manifest).map_err(|_| crate::graph::invalid("cannot write the manifest"))?;
            raw = crate::graph::ascii(&json).into_bytes();
            raw.push(b'\n');
            if raw.len() == length {
                return Ok((raw, true));
            }
        }
        Ok((raw, false))
    }

    pub fn has_patch(&self) -> bool {
        self.members.contains_key(PATCH)
    }

    /// Changed files of which a reviewer gets only the name: pictures and submodules.
    pub fn non_text(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|entry| !entry.is_context() && !entry.required())
    }

    /// Bytes and files, with their limits.
    pub fn used(&self) -> [usize; 4] {
        [self.body_bytes(), MAX_BYTES, self.members.len(), MAX_FILES]
    }

    /// Names the pack: two packs with one digest have the same members with the same bytes.
    pub fn digest(&self) -> String {
        let mut hash = Sha256::new();
        for (name, data) in &self.members {
            for part in [name.as_bytes(), data] {
                hash.update((part.len() as u64).to_be_bytes());
                hash.update(part);
            }
        }
        hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Path, status, side and stored size of everything in the pack, sorted.
    pub fn inventory(&self) -> Vec<(String, String, &'static str, usize)> {
        let mut rows = Vec::new();
        let others = self.members.keys().filter(|name| !name.starts_with("b/"));
        rows.extend(others.map(|name| (name.clone(), "member".into(), "pack", self.members[name].len())));
        for entry in &self.entries {
            for side in [BASE, HEAD] {
                let kind = entry.sides[side].kind;
                if kind == Kind::Absent {
                    continue;
                }
                let stored = self.members.get(&entry.member(side));
                let mut status = entry.status.to_owned();
                if stored.is_none() && side == BASE && entry.same_blob && self.members.contains_key(&entry.member(HEAD)) {
                    status += ":same_blob";
                } else if stored.is_none() {
                    status = format!("{status}:{}", kind.name());
                }
                rows.push((entry.shown_path(), status, side_name(side), stored.map_or(0, Vec::len)));
            }
        }
        rows.sort();
        rows
    }
}

fn unread(file: File) -> Side {
    let kind = if file.is_submodule() { Kind::Gitlink } else { Kind::Pending };
    Side { mode: file.mode(), oid: file.oid.to_string(), kind, bytes: None, lines: None }
}

fn store(entry: &mut Entry, side: usize, lines: usize) {
    for at in entry.same_body(side) {
        let side = &mut entry.sides[at];
        side.kind = if side.mode == "120000" { Kind::Symlink } else { Kind::Text };
        side.lines = Some(lines);
    }
}
