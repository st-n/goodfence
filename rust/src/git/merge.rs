#![forbid(unsafe_code)]
use super::admin::Ancestry;
use super::*;

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Hunk {
    start: usize,
    end: usize,
    bytes: Vec<u8>,
}

fn myers_matches(a: &[&[u8]], b: &[&[u8]]) -> Option<Vec<(usize, usize)>> {
    let min_len = a.len().min(b.len());
    let mut prefix = 0usize;
    while prefix < min_len && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let a_mid = &a[prefix..];
    let b_mid = &b[prefix..];
    let mut pairs = Vec::with_capacity(min_len);
    for i in 0..prefix {
        pairs.push((i, i));
    }
    if !a_mid.is_empty() && !b_mid.is_empty() {
        let res = crate::myers::diff(a_mid, b_mid)?;
        pairs.extend(
            res.matches
                .into_iter()
                .map(|(ax, by)| (prefix + ax, prefix + by)),
        );
    }
    Some(pairs)
}

fn hunks(lines: &[&[u8]], side: &[u8]) -> Option<Vec<Hunk>> {
    let side_lines: Vec<_> = side.split_inclusive(|&b| b == b'\n').collect();
    let matches = myers_matches(lines, &side_lines)?;
    let mut edits = Vec::new();
    let mut ai_prev = 0usize;
    let mut bi_prev = 0usize;
    for (ai, bi) in matches {
        if ai > ai_prev || bi > bi_prev {
            let mut bytes = Vec::new();
            for line in &side_lines[bi_prev..bi] {
                bytes.extend_from_slice(line);
            }
            edits.push(Hunk {
                start: ai_prev,
                end: ai,
                bytes,
            });
        }
        ai_prev = ai + 1;
        bi_prev = bi + 1;
    }
    if ai_prev < lines.len() || bi_prev < side_lines.len() {
        let mut bytes = Vec::new();
        for line in &side_lines[bi_prev..] {
            bytes.extend_from_slice(line);
        }
        edits.push(Hunk {
            start: ai_prev,
            end: lines.len(),
            bytes,
        });
    }
    Some(edits)
}

fn is_blank(line: &[u8]) -> bool {
    line.iter().all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

fn is_blank_delimited_deletion(lines: &[&[u8]], h: &Hunk) -> bool {
    h.bytes.is_empty()
        && h.start > 0
        && h.start < h.end
        && is_blank(lines[h.start])
        && !is_blank(lines[h.start - 1])
        && (h.end == lines.len() || is_blank(lines[h.end]))
}

fn ambiguity_span(lines: &[&[u8]], hunk: &Hunk) -> (usize, usize) {
    let mut lo = hunk.start;
    let mut hi = hunk.end;
    let ins: Vec<&[u8]> = hunk.bytes.split_inclusive(|&b| b == b'\n').collect();
    if hunk.start == hunk.end && !ins.is_empty() {
        let len = ins.len();
        let mut rot_l = len;
        while lo > 0 && lines[lo - 1] == ins[(rot_l - 1) % len] {
            lo -= 1;
            rot_l = if rot_l == 1 { len } else { rot_l - 1 };
        }
        let mut rot_r = 0;
        while hi < lines.len() && lines[hi] == ins[rot_r % len] {
            hi += 1;
            rot_r += 1;
        }
    } else if hunk.start < hunk.end && ins.is_empty() {
        let len = hunk.end - hunk.start;
        let del = &lines[hunk.start..hunk.end];
        let keep_top = is_blank_delimited_deletion(lines, hunk);
        let mut rot_l = len;
        while !keep_top && lo > 0 && lines[lo - 1] == del[(rot_l - 1) % len] {
            lo -= 1;
            rot_l = if rot_l == 1 { len } else { rot_l - 1 };
        }
        let mut rot_r = 0;
        while hi < lines.len() && lines[hi] == del[rot_r % len] {
            hi += 1;
            rot_r += 1;
        }
    }
    (lo, hi)
}

fn directional(base: &[u8], tip: &[u8], head: &[u8]) -> Option<Vec<u8>> {
    let lines: Vec<_> = base.split_inclusive(|&b| b == b'\n').collect();
    let tip_edits = hunks(&lines, tip)?;
    let head_edits = hunks(&lines, head)?;
    // Reject if any non-identical tip/head hunk pair has overlapping or touching
    // shift-ambiguity spans (guards against diff-placement divergence from Git).
    for te in &tip_edits {
        let (tlo, thi) = ambiguity_span(&lines, te);
        for he in &head_edits {
            if te == he {
                continue;
            }
            let (hlo, hhi) = ambiguity_span(&lines, he);
            if tlo <= hhi && hlo <= thi {
                return None;
            }
        }
    }
    let mut edits = tip_edits;
    edits.extend(head_edits);
    edits.sort_unstable();
    edits.dedup();
    let mut out = Vec::new();
    let mut at = 0;
    for (i, edit) in edits.into_iter().enumerate() {
        if i != 0 && edit.start <= at {
            return None;
        }
        for line in &lines[at..edit.start] {
            out.extend_from_slice(line);
        }
        out.extend(edit.bytes);
        at = edit.end;
    }
    for line in &lines[at..] {
        out.extend_from_slice(line);
    }
    Some(out)
}

// Use an impossible text byte to preserve an unterminated last line when
// it becomes the first line. Reversing twice restores the exact bytes.
fn reversed(data: &[u8]) -> Vec<u8> {
    let lines: Vec<_> = data.split_inclusive(|&b| b == b'\n').collect();
    let mut out = Vec::with_capacity(data.len());
    for line in lines.into_iter().rev() {
        if let Some(raw) = line.strip_suffix(b"\0\n") {
            out.extend_from_slice(raw);
        } else {
            out.extend_from_slice(line);
            if !line.ends_with(b"\n") {
                out.extend_from_slice(b"\0\n");
            }
        }
    }
    out
}

pub(crate) fn merge3(base: &[u8], tip: &[u8], head: &[u8]) -> Option<Vec<u8>> {
    if [base, tip, head].iter().any(|b| b.len() > MAX || b.contains(&0)) {
        return None;
    }
    if tip == head || base == head {
        return Some(tip.to_vec());
    }
    if base == tip {
        return Some(head.to_vec());
    }
    let merged = directional(base, tip, head)?;
    if merged.len() > MAX {
        return None;
    }
    if let Some(back) = directional(&reversed(base), &reversed(tip), &reversed(head)) {
        return (merged == reversed(&back)).then_some(merged);
    }
    // Reversing a file can move a deletion/insertion past a blank-line boundary
    // (e.g. deleting a trailing function after `}\n\n`). Allow forward result ONLY
    // when forward passed ambiguity_span checks and every hunk has a clean boundary.
    let lines: Vec<_> = base.split_inclusive(|&b| b == b'\n').collect();
    let tip_edits = hunks(&lines, tip)?;
    let head_edits = hunks(&lines, head)?;
    let blank_protected = tip_edits
        .iter()
        .chain(&head_edits)
        .any(|h| is_blank_delimited_deletion(&lines, h));
    blank_protected.then_some(merged)
}

fn merge_mode(b: u32, t: u32, h: u32) -> Option<u32> {
    if ![b, t, h].into_iter().all(|m| matches!(m, 0o100644 | 0o100755)) {
        return None;
    }
    if t == h || b == h {
        Some(t)
    } else if b == t {
        Some(h)
    } else {
        None
    }
}

fn content(db: &pack::Database, b: &Leaf, t: &Leaf, h: &Leaf) -> Result<Option<Leaf>> {
    let Some(mode) = merge_mode(b.mode, t.mode, h.mode) else {
        return Ok(None);
    };
    if t.oid == h.oid || b.oid == h.oid {
        return Ok(Some(Leaf { mode, oid: t.oid.clone() }));
    }
    if b.oid == t.oid {
        return Ok(Some(Leaf { mode, oid: h.oid.clone() }));
    }
    let mut batch = db.batch();
    let mut blob = |leaf: &Leaf| batch.get(Id::from_hex(leaf.oid.as_bytes()).map_err(|_| invalid())?, Kind::Blob);
    merge3(&blob(b)?, &blob(t)?, &blob(h)?)
        .map(|data| Leaf::new(mode, db.store_blob(data)?))
        .transpose()
}

fn replace_leaf(tree: &mut Tree, path: &str, leaf: Option<&Leaf>) {
    if let Some(value) = leaf {
        tree.insert(path.to_owned(), value.clone());
    } else {
        tree.remove(path);
    }
}

fn path_basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn exact_renames<'a>(base: &'a Tree, side: &'a Tree) -> BTreeMap<&'a str, &'a str> {
    let mut deleted: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (p, leaf) in base {
        if !side.contains_key(p) {
            deleted.entry(leaf.oid.as_str()).or_default().push(p.as_str());
        }
    }
    let mut added: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (q, leaf) in side {
        if !base.contains_key(q) {
            added.entry(leaf.oid.as_str()).or_default().push(q.as_str());
        }
    }
    let mut pairs = BTreeMap::new();
    for (oid, sources) in deleted {
        let Some(targets) = added.get(oid) else { continue };
        if sources.len() == 1 {
            let src = sources[0];
            if targets.len() == 1 {
                pairs.insert(src, targets[0]);
            } else {
                let base_name = path_basename(src);
                let matching: Vec<_> = targets
                    .iter()
                    .copied()
                    .filter(|&q| path_basename(q) == base_name)
                    .collect();
                if matching.len() == 1 {
                    pairs.insert(src, matching[0]);
                }
            }
        } else {
            for &src in &sources {
                let base_name = path_basename(src);
                if sources.iter().filter(|&&s| path_basename(s) == base_name).count() != 1 {
                    continue;
                }
                let matching: Vec<_> = targets
                    .iter()
                    .copied()
                    .filter(|&q| path_basename(q) == base_name)
                    .collect();
                if matching.len() == 1 {
                    pairs.insert(src, matching[0]);
                }
            }
        }
    }
    pairs
}

fn combine(
    db: &pack::Database,
    base: &Tree,
    tip: &Tree,
    head: &Tree,
    unresolved: &mut BTreeSet<String>,
) -> Result<Tree> {
    let mut result = tip.clone();
    let tip_renames = exact_renames(base, tip);
    let head_renames = exact_renames(base, head);
    let mut handled = BTreeSet::<String>::new();

    for (&src, &dst) in &tip_renames {
        if let Some(&other_dst) = head_renames.get(src) {
            if other_dst != dst {
                unresolved.insert(dst.to_owned());
                unresolved.insert(other_dst.to_owned());
                handled.insert(dst.to_owned());
                handled.insert(other_dst.to_owned());
            }
            continue;
        }
        let Some(h) = head.get(src) else { continue };
        let b = &base[src];
        if h == b {
            continue;
        }
        handled.insert(src.to_owned());
        handled.insert(dst.to_owned());
        if head.contains_key(dst) {
            unresolved.insert(src.to_owned());
            unresolved.insert(dst.to_owned());
            continue;
        }
        let t_dst = &tip[dst];
        if let Some(mode) = merge_mode(b.mode, t_dst.mode, h.mode) {
            result.insert(dst.to_owned(), Leaf { mode, oid: h.oid.clone() });
        } else {
            unresolved.insert(src.to_owned());
            unresolved.insert(dst.to_owned());
        }
    }

    for (&src, &dst) in &head_renames {
        if tip_renames.contains_key(src) {
            continue;
        }
        let Some(t) = tip.get(src) else { continue };
        let b = &base[src];
        if t == b {
            continue;
        }
        handled.insert(src.to_owned());
        handled.insert(dst.to_owned());
        if tip.contains_key(dst) {
            unresolved.insert(src.to_owned());
            unresolved.insert(dst.to_owned());
            continue;
        }
        let h_dst = &head[dst];
        if let Some(mode) = merge_mode(b.mode, t.mode, h_dst.mode) {
            result.remove(src);
            result.insert(dst.to_owned(), Leaf { mode, oid: t.oid.clone() });
        } else {
            unresolved.insert(src.to_owned());
            unresolved.insert(dst.to_owned());
        }
    }

    for path in tip.keys().chain(head.keys().filter(|p| !tip.contains_key(*p))) {
        if handled.contains(path) {
            continue;
        }
        let (b, t, h) = (base.get(path), tip.get(path), head.get(path));
        if t == h || b == h {
            continue;
        }
        if b != t {
            if let (Some(b), Some(t), Some(h)) = (b, t, h)
                && let Some(merged) = content(db, b, t, h)?
            {
                result.insert(path.clone(), merged);
                continue;
            }
            unresolved.insert(path.clone());
        }
        replace_leaf(&mut result, path, h);
    }

    // Detect directory/file conflicts (Carbon F6): if a file path is also a
    // parent directory of another path, mark both unresolved, drop the target's
    // colliding entry, and keep the topic's entries so the topic is still checked.
    let mut df_conflicts = BTreeSet::new();
    for path in result.keys() {
        let mut prefix = path.as_str();
        while let Some(slash) = prefix.rfind('/') {
            prefix = &prefix[..slash];
            if result.contains_key(prefix) {
                df_conflicts.insert(prefix.to_owned());
                df_conflicts.insert(path.clone());
            }
        }
    }
    for path in df_conflicts {
        unresolved.insert(path.clone());
        replace_leaf(&mut result, &path, head.get(&path));
    }

    Ok(result)
}

fn ancestor(db: &pack::Database, bases: &[Id], unresolved: &mut BTreeSet<String>) -> Result<Tree> {
    let first = status::tree(db, *bases.first().ok_or_else(invalid)?)?;
    if let [a, b] = bases {
        let older = Ancestry::new(db, *a).bases(*b)?;
        if let [id] = older.as_slice() {
            return combine(db, &status::tree(db, *id)?, &status::tree(db, *b)?, &first, unresolved);
        }
    }
    for other in &bases[1..] {
        let files = status::tree(db, *other)?;
        for path in first.keys().chain(files.keys()) {
            if first.get(path) != files.get(path) {
                unresolved.insert(path.clone());
            }
        }
    }
    Ok(first)
}

pub(crate) fn merge_tree(db: &pack::Database, bases: &[Id], tip: &mut Tree, head: &Tree, ci: bool) -> Result<Tree> {
    let mut unresolved = BTreeSet::new();
    let base = ancestor(db, bases, &mut unresolved)?;
    let mut candidate = combine(db, &base, tip, head, &mut unresolved)?;
    if let Some(path) = unresolved.first() {
        if ci {
            return Err(crate::graph::invalid(format!("prospective merge conflict at {path}")));
        }
        eprintln!("goodfence pre-push: conflicts with target, checked against target policy");
        for path in unresolved {
            replace_leaf(&mut candidate, &path, head.get(&path));
            if !path.starts_with(".goodfence/") {
                replace_leaf(tip, &path, base.get(&path));
            }
        }
    }
    Ok(candidate)
}
