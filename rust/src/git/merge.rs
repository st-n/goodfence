#![forbid(unsafe_code)]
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

fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// The paths for which Git first asks whether `side` renamed a file or a folder. This merge cannot answer that: `side`
/// deleted a path and added others, and `other` changed the deleted path or added a file to a folder that is gone.
fn perhaps_renamed(base: &Tree, side: &Tree, other: &Tree) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    if side.keys().all(|p| base.contains_key(p)) {
        return result;
    }
    let deleted: BTreeSet<_> = base.keys().filter(|p| !side.contains_key(*p)).collect();
    result.extend(deleted.iter().filter(|p| other.get(**p) != base.get(**p)).map(|p| (*p).clone()));
    let left: BTreeSet<_> = side.keys().map(|p| folder(p)).collect();
    let gone: BTreeSet<_> = deleted.iter().map(|p| folder(p)).filter(|f| !left.contains(f)).collect();
    result.extend(other.keys().filter(|p| !base.contains_key(*p) && gone.contains(folder(p))).cloned());
    if !result.is_empty() {
        // Each new file of `side` can be the one that Git merges those changes into.
        result.extend(side.keys().filter(|p| !base.contains_key(*p)).cloned());
    }
    result
}

/// What a merge without Git leaves open.
#[derive(Default)]
pub(super) struct Open {
    pub conflicts: BTreeSet<String>,
    pub renames: BTreeSet<String>,
}

fn combine(db: &pack::Database, base: &Tree, tip: &Tree, head: &Tree, open: &mut Open) -> Result<Tree> {
    let mut result = tip.clone();
    open.renames.extend(perhaps_renamed(base, tip, head));
    open.renames.extend(perhaps_renamed(base, head, tip));
    let unresolved = &mut open.conflicts;

    for path in tip.keys().chain(head.keys().filter(|p| !tip.contains_key(*p))) {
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

    // Detect directory/file conflicts: if a file path is also a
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

/// The state that all of `commits` have in common with each other: one commit, or as in Git the merge of several.
/// Their merge bases are merged first, and theirs before that.
fn common(db: &pack::Database, commits: &[Id], depth: usize, open: &mut Open) -> Result<Tree> {
    if depth > 64 {
        return Err(undecided("the two branches were merged into each other too often to compare: merge the target into yours"));
    }
    let (first, rest) = commits.split_first().ok_or_else(invalid)?;
    let mut result = status::tree(db, *first)?;
    for (i, &next) in rest.iter().enumerate() {
        let mut bases = BTreeSet::new();
        for &merged in &commits[..=i] {
            // These two are merge bases themselves. If a shallow clone ends at them, Git joins them without a base.
            bases.extend(admin::present_bases(db, merged, next)?.0);
        }
        let mut best = Vec::new();
        for &id in &bases {
            let mut above = bases.iter().filter(|&&b| b != id);
            if !above.any(|&b| admin::merge_bases(db, b, id).is_ok_and(|found| found == [id])) {
                best.push(id);
            }
        }
        // A conflict between older bases is settled in the newer ones, so it stays inside.
        let base = if best.is_empty() { Tree::new() } else { common(db, &best, depth + 1, &mut Open::default())? };
        result = combine(db, &base, &result, &status::tree(db, next)?, open)?;
    }
    Ok(result)
}

/// The state that a live check of `head` compares with. Where several merge bases contradict each other, a version that
/// `head` still has unchanged counts, then that of the target, which contains all of them, then any.
pub(crate) fn common_state(db: &pack::Database, bases: &[Id], target: Id, head: &Tree) -> Result<Tree> {
    let mut open = Open::default();
    let mut result = common(db, bases, 0, &mut open)?;
    if !(open.conflicts.is_empty() && open.renames.is_empty()) {
        let known: Vec<_> = [&target].into_iter().chain(bases).map(|&id| status::tree(db, id)).collect::<Result<_>>()?;
        for path in open.conflicts.iter().chain(&open.renames) {
            let versions = || known.iter().filter_map(|tree| tree.get(path));
            let same = versions().find(|leaf| head.get(path) == Some(leaf));
            replace_leaf(&mut result, path, same.or_else(|| versions().next()));
        }
    }
    Ok(result)
}

pub(super) fn without_git(db: &pack::Database, bases: &[Id], tip: &Tree, head: &Tree) -> Result<(Tree, Open)> {
    let mut open = Open::default();
    let base = common(db, bases, 0, &mut open)?;
    let merged = combine(db, &base, tip, head, &mut open)?;
    Ok((merged, open))
}

/// The two trees that pre-push compares for a topic whose target has moved on: the target and the merge that Git makes.
/// At a conflicting path the topic's own changes are checked against the target policy.
pub(crate) fn topic(
    admin: &admin::Admin,
    db: &pack::Database,
    bases: &[Id],
    [target, head]: [Id; 2],
    until: std::time::Instant,
) -> Result<(Tree, Tree)> {
    let mut tip = status::tree(db, target)?;
    let own = status::tree(db, head)?;
    let (mut candidate, conflicts) = match prospective::merge(admin, db, bases, [target, head], until)? {
        Some(merged) => (merged.tree, merged.conflicts.into_iter().collect()),
        None => {
            let (merged, open) = without_git(db, bases, &tip, &own)?;
            if !open.renames.is_empty() {
                return Err(crate::prepush::refuse(
                    "undecided: a file was perhaps renamed, and that needs Git 2.38 or later; merge the target into the branch",
                ));
            }
            (merged, open.conflicts)
        }
    };
    if !conflicts.is_empty() {
        crate::check::render::tell("goodfence pre-push: conflicts with target, checked against target policy");
        let base = common_state(db, bases, target, &own)?;
        for path in conflicts {
            replace_leaf(&mut candidate, &path, own.get(&path));
            if !path.starts_with(".goodfence/") {
                replace_leaf(&mut tip, &path, base.get(&path));
            }
        }
    }
    Ok((tip, candidate))
}
