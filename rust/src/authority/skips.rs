#![forbid(unsafe_code)]

use super::policy::{Config, Scan};
use super::types::{DiffLines, ExtraSkips, Finding};
use crate::facts_types::{FileFacts, FileRole, LangDialect, PaddedSource, snapshot::DirectiveFact};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn is_lexed_skip_file(path: &str, dialect: LangDialect) -> bool {
    dialect != LangDialect::Wgsl && !path.ends_with("/Cargo.toml") && path != "Cargo.toml"
}

pub(crate) fn is_text_bare_cr(raw: &[u8]) -> bool {
    raw.contains(&b'\r')
        && !raw.contains(&0)
        && std::str::from_utf8(raw).is_ok()
        && crate::cfamily::brace_replay::has_bare_cr(raw)
}

pub(crate) fn read_extra_candidate_bytes(
    root: &std::path::Path,
    ci: bool,
    target_hex: &str,
    head_hex: &str,
    wanted: &[(&str, [u8; 32])],
) -> BTreeMap<String, Vec<u8>> {
    use crate::git::{
        self,
        admin::{Admin, Ancestry},
        merge::merge_tree,
        pack::Database,
        status::tree,
    };
    use gix_hash::ObjectId;
    use gix_object::Kind;
    let mut out = BTreeMap::new();
    if wanted.is_empty() {
        return out;
    }
    if !ci {
        let Ok(a) = Admin::open(root) else { return out };
        for &(path, _) in wanted {
            if let Ok((bytes, _)) = git::read(&a.root, path, None, 64 << 20) {
                out.insert(path.to_string(), bytes);
            }
        }
        return out;
    }
    let Ok(a) = Admin::objects(root) else { return out };
    let Ok(db) = Database::load(&a.common, a.cfg.hash) else { return out };
    let Ok(head_oid) = ObjectId::from_hex(head_hex.as_bytes()) else { return out };
    let Ok(head_tree) = tree(&db, head_oid) else { return out };
    let mut batch = db.batch();
    let mut merged: Option<git::Tree> = None;
    for &(path, expected) in wanted {
        if let Some(leaf) = head_tree.get(path)
            && let Ok(oid) = ObjectId::from_hex(leaf.oid.as_bytes())
            && let Ok(bytes) = batch.get(oid, Kind::Blob)
            && *blake3::hash(&bytes).as_bytes() == expected
        {
            out.insert(path.to_string(), bytes);
            continue;
        }
        if merged.is_none()
            && let Ok(target_oid) = ObjectId::from_hex(target_hex.as_bytes())
            && let Ok(target_id) = db.peel(target_oid)
            && let Ok(bases) = Ancestry::new(&db, target_id).bases(head_oid)
            && !bases.is_empty()
            && let Ok(mut tip_tree) = tree(&db, target_id)
            && let Ok(mt) = merge_tree(&db, &bases, &mut tip_tree, &head_tree, true)
        {
            merged = Some(mt);
        }
        if let Some(mt) = &merged
            && let Some(leaf) = mt.get(path)
            && let Ok(oid) = ObjectId::from_hex(leaf.oid.as_bytes())
            && let Ok(bytes) = batch.get(oid, Kind::Blob)
        {
            out.insert(path.to_string(), bytes);
        }
    }
    out
}

pub(crate) fn read_extra_base_bytes(
    root: &std::path::Path,
    target_hex: &str,
    wanted: &[&str],
) -> BTreeMap<String, Vec<u8>> {
    use crate::git::{admin::Admin, pack::Database, status::tree};
    use gix_hash::ObjectId;
    use gix_object::Kind;
    let mut out = BTreeMap::new();
    if wanted.is_empty() {
        return out;
    }
    let Ok(a) = Admin::objects(root) else { return out };
    let Ok(db) = Database::load(&a.common, a.cfg.hash) else { return out };
    let Ok(target_oid) = ObjectId::from_hex(target_hex.as_bytes()) else { return out };
    let Ok(target_id) = db.peel(target_oid) else { return out };
    let Ok(base_tree) = tree(&db, target_id) else { return out };
    let mut batch = db.batch();
    for &path in wanted {
        if let Some(leaf) = base_tree.get(path)
            && let Ok(oid) = ObjectId::from_hex(leaf.oid.as_bytes())
            && let Ok(bytes) = batch.get(oid, Kind::Blob)
        {
            out.insert(path.to_string(), bytes);
        }
    }
    out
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
        decode_mode: "utf8".into(),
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
        for p in &ex.bare_cr {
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
