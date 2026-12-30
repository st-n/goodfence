#![forbid(unsafe_code)]

use super::policy::{Config, Scan};
use super::types::{DiffLines, ExtraSkips, Finding};
use crate::facts_types::{FileFacts, FileRole, LangDialect, PaddedSource, snapshot::DirectiveFact};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn is_lexed_skip_file(path: &str, dialect: LangDialect) -> bool {
    !dialect.is_shader() && !path.ends_with("/Cargo.toml") && path != "Cargo.toml"
}


/// Lazily opened reads for the extra-skip pass. "Digest" is always the BLAKE3
/// of the bytes goodfence scanned, as held in `records`, never a Git object ID.
/// With `converting`, a file of the checkout is returned as Git would store it.
/// Setup errors, missing objects and mismatches refuse the check; only the
/// caller decides that a file is legitimately gone.
pub(crate) struct ExtraReader<'a> {
    root: Option<&'a std::path::Path>,
    ci: bool,
    target: &'a str,
    head: &'a str,
    rules: Option<&'a BTreeMap<String, crate::git::convert::Transform>>,
    stored: Option<&'a Stored>,
    live: std::cell::RefCell<Option<crate::git::Dir>>,
    objects: std::cell::RefCell<Option<Objects>>,
}

/// The compared trees as the snapshots saw them. A merge exists in this object view only, not in the repository.
pub(crate) struct Stored {
    pub db: crate::git::pack::Database,
    pub base: crate::git::Tree,
    /// For `--ci`: the proposed merge.
    pub candidate: crate::git::Tree,
}

struct Objects {
    db: crate::git::pack::Database,
    head: Option<crate::git::Tree>,
    base: Option<crate::git::Tree>,
}

fn bound(bytes: Vec<u8>, expected: &[u8; 32]) -> crate::types::FenceResult<Vec<u8>> {
    if blake3::hash(&bytes).as_bytes() == expected { Ok(bytes) } else { Err(crate::git::churn()) }
}

fn blob(db: &crate::git::pack::Database, leaf: Option<&crate::git::Leaf>) -> crate::types::FenceResult<Option<Vec<u8>>> {
    let Some(leaf) = leaf else { return Ok(None) };
    let id = gix_hash::ObjectId::from_hex(leaf.oid.as_bytes()).map_err(|_| crate::git::invalid())?;
    db.batch().get(id, gix_object::Kind::Blob).map(Some)
}

impl<'a> ExtraReader<'a> {
    pub(crate) fn new(root: Option<&'a std::path::Path>, ci: bool, target: &'a str, head: &'a str) -> Self {
        Self { root, ci, target, head, rules: None, stored: None, live: Default::default(), objects: Default::default() }
    }

    /// The conversions between the checkout and the stored files, for a diff against the target.
    pub(crate) fn converting(self, rules: &'a BTreeMap<String, crate::git::convert::Transform>) -> Self {
        Self { rules: Some(rules), ..self }
    }

    pub(crate) fn stored(self, stored: Option<&'a Stored>) -> Self {
        Self { stored, ..self }
    }

    fn root(&self) -> crate::types::FenceResult<&'a std::path::Path> {
        self.root.ok_or_else(crate::git::invalid)
    }

    fn objects<R>(&self, f: impl FnOnce(&mut Objects) -> crate::types::FenceResult<R>) -> crate::types::FenceResult<R> {
        use crate::git::{admin::Admin, pack::Database, status::tree};
        let mut slot = self.objects.borrow_mut();
        if slot.is_none() {
            let a = Admin::objects(self.root()?)?;
            let db = Database::load(&a.common, a.cfg.hash)?;
            let head = if self.ci {
                let id = gix_hash::ObjectId::from_hex(self.head.as_bytes()).map_err(|_| crate::git::invalid())?;
                Some(tree(&db, id)?)
            } else {
                None
            };
            *slot = Some(Objects { db, head, base: None });
        }
        f(slot.as_mut().ok_or_else(crate::git::invalid)?)
    }

    /// Reads from the worktree through `read`, whose bytes the digest must bind.
    fn worktree(&self, expected: &[u8; 32], read: impl FnOnce(&crate::git::Dir) -> crate::types::FenceResult<Vec<u8>>) -> crate::types::FenceResult<Vec<u8>> {
        let mut live = self.live.borrow_mut();
        if live.is_none() {
            // Only the worktree is read: no repository setup, and the digest binds the bytes.
            let abs = std::path::absolute(self.root()?).map_err(|_| crate::git::invalid())?;
            *live = Some(crate::git::admin::anchor(&abs)?);
        }
        bound(read(live.as_ref().ok_or_else(crate::git::invalid)?)?, expected)
    }

    /// The target of a candidate symlink the snapshot recorded with this digest. A link is never opened as a
    /// file through it: a live check reads the target itself, and `--ci` takes the blob, which is the target.
    pub(crate) fn candidate_link(&self, path: &str, expected: &[u8; 32]) -> crate::types::FenceResult<Vec<u8>> {
        if self.ci {
            return self.candidate(path, expected);
        }
        self.worktree(expected, |dir| crate::git::link_target(dir, path))
    }

    /// Candidate bytes of a path the snapshot recorded with this digest.
    pub(crate) fn candidate(&self, path: &str, expected: &[u8; 32]) -> crate::types::FenceResult<Vec<u8>> {
        if !self.ci {
            let raw = self.worktree(expected, |dir| Ok(crate::git::read(dir, path, None, 64 << 20)?.0))?;
            return match self.rules.and_then(|r| r.get(path)) {
                Some(rules) => rules.clean(&raw, || self.target_blob(path).map(Option::unwrap_or_default)),
                None => Ok(raw),
            };
        }
        let found = match self.stored {
            Some(s) => blob(&s.db, s.candidate.get(path)),
            None => self.objects(|o| blob(&o.db, o.head.as_ref().and_then(|t| t.get(path)))),
        };
        bound(found?.ok_or_else(crate::git::invalid)?, expected)
    }

    /// Base (target tip) bytes of a path the base snapshot recorded.
    pub(crate) fn base(&self, path: &str, expected: &[u8; 32]) -> crate::types::FenceResult<Vec<u8>> {
        bound(self.target_blob(path)?.ok_or_else(crate::git::invalid)?, expected)
    }

    fn target_blob(&self, path: &str) -> crate::types::FenceResult<Option<Vec<u8>>> {
        use crate::git::status::tree;
        if let Some(s) = self.stored {
            return blob(&s.db, s.base.get(path));
        }
        let target = self.target;
        self.objects(|o| {
            if o.base.is_none() {
                let id = gix_hash::ObjectId::from_hex(target.as_bytes()).map_err(|_| crate::git::invalid())?;
                o.base = Some(tree(&o.db, o.db.peel(id)?)?);
            }
            blob(&o.db, o.base.as_ref().and_then(|t| t.get(path)))
        })
    }
}

pub(crate) fn bind_blob(bytes: Vec<u8>, expected: &[u8; 32]) -> crate::types::FenceResult<Vec<u8>> {
    bound(bytes, expected)
}

pub(crate) fn extract_skip_only(
    path: &str,
    raw: &[u8],
    dialect: LangDialect,
    role: FileRole,
) -> FileFacts {
    let line_count = raw.iter().filter(|&&b| b == b'\n').count() as u32
        + u32::from(!raw.is_empty() && !raw.ends_with(b"\n"));
    let mut ff = FileFacts {
        raw_path: path.into(),
        dialect,
        role,
        content_sha256: crate::graph::sha256(raw),
        line_count,
        token_count: 0,
        bodies: vec![],
        imports: vec![],
        directives: vec![],
        errors: vec![],
        ignores: vec![],
        reach: Default::default(),
        names: Default::default(),
        decode_mode: "utf8".into(),
        test_integrity: super::test_integrity_scan::analyze_bytes(path, raw, dialect),
    };
    if dialect == LangDialect::Python2 {
        let mut buf = raw.to_vec();
        let src = PaddedSource::from_vec(path, dialect, role, &mut buf);
        if let Ok(mut py) = crate::python::extract_python_v2(&src) {
            py.directives.retain(|d| d.kind == "skip");
            crate::python::active::bind_python(raw, &mut py);
            ff.directives = py.directives;
        }
    } else if is_lexed_skip_file(path, dialect) {
        ff.directives = crate::cfamily::brace_replay::scan_skips(raw, dialect);
    }
    ff
}

fn exact_suffix(path: &str) -> String {
    std::path::Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| format!(".{s}"))
        .unwrap_or_default()
}

/// D4 + D5: Exact-blob, exact-case-suffix rename pairing that never lets an
/// excluded/generated/vendored base file explain a skip in a checked head file.
fn exact_suffix_renames<'a>(
    before: &[&'a FileFacts],
    after: &[&'a FileFacts],
    cfg: &Config,
) -> BTreeMap<&'a str, &'a str> {
    let _ = super::policy::exact_blob_renames;
    let before_paths: BTreeSet<&str> = before.iter().map(|f| f.raw_path.as_str()).collect();
    let after_paths: BTreeSet<&str> = after.iter().map(|f| f.raw_path.as_str()).collect();
    let mut del_checked: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
    let mut del_excl: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
    for f in before {
        let p = f.raw_path.as_str();
        if !after_paths.contains(p) {
            let key = (f.content_sha256.as_str(), exact_suffix(p));
            if cfg.includes(p) {
                del_checked.entry(key).or_default().push(p);
            } else {
                del_excl.entry(key).or_default().push(p);
            }
        }
    }
    let mut add_checked: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
    let mut add_excl: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
    for f in after {
        let p = f.raw_path.as_str();
        if !before_paths.contains(p) {
            let key = (f.content_sha256.as_str(), exact_suffix(p));
            if cfg.includes(p) {
                add_checked.entry(key).or_default().push(p);
            } else {
                add_excl.entry(key).or_default().push(p);
            }
        }
    }
    let mut pairs = BTreeMap::new();
    for (key, mut adds) in add_checked {
        if let Some(dels) = del_checked.get_mut(&key) {
            dels.sort_unstable();
            adds.sort_unstable();
            let used = dels.len().min(adds.len());
            for (old_p, new_p) in dels.drain(..used).zip(adds) {
                pairs.insert(new_p, old_p);
            }
        }
    }
    for (key, mut adds) in add_excl {
        let mut dels = del_checked.remove(&key).unwrap_or_default();
        dels.extend(del_excl.remove(&key).unwrap_or_default());
        if !dels.is_empty() {
            dels.sort_unstable();
            adds.sort_unstable();
            for (old_p, new_p) in dels.into_iter().zip(adds) {
                pairs.insert(new_p, old_p);
            }
        }
    }
    pairs
}

fn push_bare_cr(path: &str, actual: &str, emitted: &mut BTreeSet<String>, out: &mut Vec<Finding>) {
    if !emitted.insert(path.to_string()) {
        return;
    }
    let mut issue = Finding::new(
        "bare-cr",
        path,
        path,
        "LF or CRLF line endings",
        actual,
        "replace carriage returns that are not followed by a line feed",
    );
    issue.anchor.clear();
    out.push(issue);
}

pub(super) fn evaluate_skips(
    cfg: &Config,
    scan: &Scan,
    before: &Scan,
    diff: DiffLines<'_>,
    extra: Option<&ExtraSkips>,
    out: &mut Vec<Finding>,
) {
    let (changed, added_lines) = (diff.changed, diff.added);
    let mut before_map: BTreeMap<&str, &FileFacts> = BTreeMap::new();
    for f in &before.files {
        before_map.insert(f.raw_path.as_str(), f);
    }
    if let Some(ex) = extra {
        for f in &ex.base {
            before_map.entry(f.raw_path.as_str()).or_insert(f);
        }
    }
    let mut after_map: BTreeMap<&str, &FileFacts> = BTreeMap::new();
    for f in &scan.files {
        after_map.insert(f.raw_path.as_str(), f);
    }
    if let Some(ex) = extra {
        for f in &ex.head {
            after_map.entry(f.raw_path.as_str()).or_insert(f);
        }
    }
    let before_files: Vec<&FileFacts> = before_map.values().copied().collect();
    let after_files: Vec<&FileFacts> = after_map.values().copied().collect();

    let mut before_sha = BTreeMap::new();
    let mut existing = BTreeMap::new();
    let mut existing_exempt = BTreeMap::new();
    let mut base_active: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for f in &before_files {
        before_sha.insert(f.raw_path.as_str(), f.content_sha256.as_str());
        for d in &f.directives {
            if d.kind != "skip" {
                continue;
            }
            if d.rule == "goodfence-base-active" {
                base_active
                    .entry(f.raw_path.as_str())
                    .or_default()
                    .extend(DirectiveFact::read(d).identity);
                continue;
            }
            let symbol = crate::graph::skip(&f.raw_path, d).1;
            if d.rule == "goodfence-test-skip-exempt" {
                for entry in DirectiveFact::read(d).identity.into_iter().skip(1) {
                    if let Some((cov, _)) = entry.split_once('\t') {
                        *existing_exempt
                            .entry((f.raw_path.as_str(), symbol, cov.to_string()))
                            .or_insert(0usize) += 1;
                    }
                }
                continue;
            }
            for identity in DirectiveFact::read(d).identity {
                *existing
                    .entry((f.raw_path.as_str(), symbol, identity))
                    .or_insert(0usize) += 1;
            }
        }
    }
    let rename_src = exact_suffix_renames(&before_files, &after_files, cfg);
    let mut bare_cr_emitted: BTreeSet<String> = BTreeSet::new();
    for f in &scan.scripts {
        if f.bare_cr && changed.contains(&f.path) {
            push_bare_cr(&f.path, "bare carriage return", &mut bare_cr_emitted, out);
        }
    }
    if let Some(ex) = extra {
        // A lockfile that the policy watches is refused for it by its own rule.
        let watched = &cfg.lockfiles.cargo;
        for p in ex.bare_cr.iter().filter(|p| !(watched.enabled && watched.paths.contains(p))) {
            push_bare_cr(p, "bare carriage return", &mut bare_cr_emitted, out);
        }
    }
    let mut order = BTreeMap::new();
    for f in &after_files {
        let path = f.raw_path.as_str();
        let renamed_from = rename_src.get(path).copied();
        let lookup_path = renamed_from.unwrap_or(path);
        let prior_sha = before_sha.get(lookup_path).copied();
        let is_new_file = prior_sha.is_none();
        let content_changed = renamed_from.is_none()
            && (prior_sha.is_none_or(|sha| sha != f.content_sha256)
                || (is_new_file && changed.contains(path)));
        let file_added = if renamed_from.is_some() {
            None
        } else {
            added_lines.get(path)
        };
        for d in f.directives.iter().filter(|d| d.kind == "skip") {
            if d.rule == "goodfence-base-active" {
                continue;
            }
            let (rule, symbol, actual) = crate::graph::skip(path, d);
            let binding = DirectiveFact::read(d);
            if d.rule == "goodfence-test-skip-exempt" {
                if is_new_file || renamed_from.is_some() {
                    continue;
                }
                let span_end = d.end_line.max(d.line);
                let touched = file_added.and_then(|s| {
                    s.range(d.line..=span_end)
                        .find(|n| binding.lines.is_empty() || binding.lines.binary_search(n).is_ok())
                        .copied()
                });
                if touched.is_some() {
                    continue;
                }
                let mut moved_active = false;
                let active_set = base_active.get(lookup_path);
                for entry in binding.identity.iter().skip(1) {
                    let Some((cov, sig)) = entry.split_once('\t') else {
                        continue;
                    };
                    let key = (lookup_path, symbol, cov.to_string());
                    if let Some(count) = existing_exempt.get_mut(&key)
                        && *count > 0
                    {
                        *count -= 1;
                    } else if active_set.is_some_and(|set| set.contains(sig))
                        || extra.is_some_and(|ex| ex.removed_active.contains(sig))
                    {
                        moved_active = true;
                    }
                }
                if moved_active {
                    let i = order.entry((path, symbol)).or_insert(0);
                    out.push(
                        Finding::new(
                            "test-skip-added",
                            path,
                            symbol,
                            "active test (or explicit `reproducer:` reason in the skip directive)",
                            actual,
                            "diff adds test skip/weakening directive",
                        )
                        .at(d.line, format!("{path}\0{symbol}\0{i}")),
                    );
                    *i += 1;
                }
                continue;
            }
            let mut covered = || {
                let mut required = BTreeMap::new();
                for id in &binding.identity {
                    *required.entry((lookup_path, symbol, id.clone())).or_insert(0) += 1;
                }
                if required.is_empty()
                    || required.iter().any(|(k, n)| existing.get(k).is_none_or(|v| v < n))
                {
                    return false;
                }
                for (key, count) in required {
                    *existing.get_mut(&key).expect("checked above") -= count;
                }
                true
            };
            if rule == "goodfence-bare-cr" {
                if !content_changed && covered() {
                    continue;
                }
                push_bare_cr(path, actual, &mut bare_cr_emitted, out);
                continue;
            }
            let unverified = matches!(
                symbol,
                "Python tokenization failed" | "Python unsupported coding cookie"
            );
            let hit_line = if unverified {
                if content_changed {
                    file_added.and_then(|s| s.first().copied()).unwrap_or(1)
                } else if covered() {
                    continue;
                } else {
                    d.line
                }
            } else {
                let span_end = d.end_line.max(d.line);
                let touched = if is_new_file {
                    Some(d.line)
                } else {
                    file_added.and_then(|s| {
                        s.range(d.line..=span_end)
                            .find(|n| binding.lines.is_empty() || binding.lines.binary_search(n).is_ok())
                            .copied()
                    })
                };
                if let Some(line) = touched {
                    line
                } else if covered() {
                    continue;
                } else {
                    d.line
                }
            };
            let i = order.entry((path, symbol)).or_insert(0);
            let expected = if !binding.reproducer {
                "active test"
            } else {
                "active test (or explicit `reproducer:` reason in the skip directive)"
            };
            let detail = if unverified {
                "cannot verify added lines for test skips"
            } else {
                "diff adds test skip/weakening directive"
            };
            out.push(
                Finding::new("test-skip-added", path, symbol, expected, actual, detail)
                    .at(hit_line, format!("{path}\0{symbol}\0{i}")),
            );
            *i += 1;
        }
    }
}
