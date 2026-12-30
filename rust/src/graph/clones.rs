//! Seed frequencies are global (except shader domains), after exact collapse.
use crate::borders::PyText;
use super::{family_id, invalid};
use crate::types::FenceResult;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::facts_types::Statement;
#[derive(Debug, Clone, Deserialize)]
pub struct Function {
    pub member: String,
    pub language: String,
    pub digest: String,
    pub weight: u32,
    pub statements: Vec<Statement>,
}
#[derive(Debug, Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Family {
    pub id: String,
    pub tokens: u64,
    pub members: Vec<String>,
}

pub fn verify_ids<'a>(rows: impl IntoIterator<Item = &'a Family>) -> FenceResult<()> {
    let mut ids = FxHashMap::default();
    for f in rows {
        if f.members.len() < 2
            || f.tokens == 0
            || f.members.iter().any(|m| m.py_trim().is_empty())
            || f.members.windows(2).any(|p| p[0] >= p[1])
            || family_id(&f.members) != f.id
            || ids.insert(&f.id, &f.members).is_some_and(|old| old != &f.members)
        {
            return Err(invalid("ambiguous clone family ID or invalid members"));
        }
    }
    Ok(())
}

struct Groups(Vec<usize>);
impl Groups {
    fn new(n: usize) -> Self {
        Self((0..n).collect())
    }
    fn root(&mut self, mut a: usize) -> usize {
        while a != self.0[a] {
            self.0[a] = self.0[self.0[a]];
            a = self.0[a];
        }
        a
    }
    fn join(&mut self, a: usize, b: usize) {
        let x = self.root(a);
        self.0[x] = self.root(b);
    }
}

type Point = (usize, usize, u64);
type Region = Vec<usize>;
struct Pair {
    functions: [usize; 2],
    regions: [Region; 2],
    weight: u64,
}

// Strictly increasing coordinates. Publish a row only after all its queries.
// The second score component gives the earliest point on equal weights.
fn best_chain(points: &[Point]) -> Vec<Point> {
    let mut columns: Vec<_> = points.iter().map(|p| p.1).collect();
    columns.sort_unstable();
    columns.dedup();
    let rank = |i: usize| columns.binary_search(&points[i].1).unwrap() + 1;
    let mut tree = vec![(0, 0); columns.len() + 1];
    let mut scores = Vec::new();
    let mut prev = Vec::new();
    let mut start = 0;
    for (i, &(a, _, weight)) in points.iter().enumerate() {
        if a != points[start].0 {
            for (j, &score) in scores.iter().enumerate().skip(start) {
                let mut k = rank(j);
                while k < tree.len() {
                    tree[k] = tree[k].max(score);
                    k += k.isolate_lowest_one();
                }
            }
            start = i;
        }
        let mut k = rank(i) - 1;
        let mut best = (0, 0);
        while k > 0 {
            best = best.max(tree[k]);
            k &= k - 1;
        }
        prev.push((best.0 != 0).then_some(!best.1));
        scores.push((best.0 + weight, !i));
    }
    let mut chain = Vec::new();
    let mut at = scores.into_iter().max().map(|s| !s.1);
    while let Some(i) = at {
        chain.push(points[i]);
        at = prev[i];
    }
    chain.reverse();
    chain
}

fn accepted(run: &[Point], a: &[Statement], b: &[Statement]) -> Option<u64> {
    let weight = run.iter().map(|p| p.2).sum::<u64>();
    if run.len() < 4 || weight < 80 {
        return None;
    }
    let last = run.last()?;
    let span = |s: &[Statement]| s.iter().map(|t| u64::from(t.weight)).sum::<u64>();
    if 5 * weight < 2 * span(&a[run[0].0..=last.0]).max(span(&b[run[0].1..=last.1])) {
        return None;
    }
    let left = run.iter().flat_map(|p| a[p.0].tokens.iter());
    let right = run.iter().flat_map(|p| b[p.1].tokens.iter());
    let total = left.clone().count() + right.clone().count();
    let matches = left.zip(right).filter(|(x, y)| x == y).count();
    (5 * matches >= 2 * total.max(1)).then_some(weight)
}

fn align(functions: [usize; 2], a: &Function, b: &Function, out: &mut Vec<Pair>) -> FenceResult<()> {
    if a.weight.min(b.weight) < 80 || a.statements.len().min(b.statements.len()) < 4 {
        return Ok(());
    }
    let incomplete = [a, b].iter().any(|f| {
        f.statements.iter().any(|s| s.tokens.is_empty())
            || f.statements.iter().map(|s| u64::from(s.weight)).sum::<u64>() != u64::from(f.weight)
    });
    let (a, b) = (&a.statements, &b.statements);
    let mut positions = FxHashMap::<_, Vec<_>>::default();
    for (j, s) in b.iter().enumerate() {
        positions.entry(s.key).or_default().push(j);
    }
    let mut used_a = vec![false; a.len()];
    let mut used_b = vec![false; b.len()];
    loop {
        let mut points = vec![];
        'outer: for (i, s) in a.iter().enumerate() {
            if used_a[i] {
                continue;
            }
            for &j in positions.get(&s.key).into_iter().flatten() {
                if !used_b[j] {
                    points.push((i, j, u64::from(s.weight.min(b[j].weight))));
                    if points.len() == 250 {
                        break 'outer;
                    }
                }
            }
        }
        if points.len() < 4 {
            break;
        }
        if incomplete {
            // Even an ideal weighting cannot select four statements when
            // the maximum unweighted increasing chain is shorter than four.
            for point in &mut points {
                point.2 = 1;
            }
            if best_chain(&points).len() < 4 {
                break;
            }
            return Err(invalid(
                "near-clone alignment needs normalized statements and individual weights",
            ));
        }
        let chain = best_chain(&points);
        let mut best = None;
        for run in chain.chunk_by(|p, q| q.0 - p.0 <= 4 && q.1 - p.1 <= 4) {
            if let Some(weight) = accepted(run, a, b)
                && best.is_none_or(|(w, _)| weight > w)
            {
                best = Some((weight, run));
            }
        }
        let Some((weight, run)) = best else { break };
        let mut regions = [vec![], vec![]];
        for &(i, j, _) in run {
            used_a[i] = true;
            used_b[j] = true;
            regions[0].push(i);
            regions[1].push(j);
        }
        out.push(Pair {
            functions,
            regions,
            weight,
        });
    }
    Ok(())
}

fn pairs(fs: &[Function]) -> FenceResult<Vec<Pair>> {
    let mut exact = FxHashMap::default();
    let mut pairs = vec![];
    let mut seeds = FxHashMap::<_, Vec<usize>>::default();
    for (i, f) in fs.iter().enumerate() {
        let len = f.statements.len();
        if len >= 4 && f.weight >= 80 {
            let key = (&f.language, &f.digest, f.weight, &f.statements);
            if let Some(previous) = exact.insert(key, i) {
                pairs.push(Pair {
                    functions: [previous, i],
                    regions: std::array::from_fn(|_| (0..len).collect()),
                    weight: f.weight.into(),
                });
                continue;
            }
        }
        let domain = if f.language == "wgsl" { "wgsl" } else { "" };
        for s in &f.statements {
            let list = seeds.entry((domain, s.key)).or_default();
            if list.len() < 17 {
                list.push(i);
            }
        }
    }
    let mut hits = FxHashMap::<_, usize>::default();
    for list in seeds.values().filter(|v| (2..=16).contains(&v.len())) {
        let counts: Vec<_> = list.chunk_by(|a, b| a == b).map(|g| (g[0], g.len())).collect();
        for (k, &(a, n)) in counts.iter().enumerate() {
            for &(b, m) in &counts[k + 1..] {
                if fs[a].language == fs[b].language {
                    *hits.entry([a, b]).or_default() += n.min(m);
                }
            }
        }
    }
    for (pair, n) in hits {
        if n >= 2 {
            align(pair, &fs[pair[0]], &fs[pair[1]], &mut pairs)?;
        }
    }
    Ok(pairs)
}

pub fn detect_clones(fs: &[Function]) -> FenceResult<Vec<Family>> {
    let pairs = pairs(fs)?;
    let mut by_fn = vec![vec![]; fs.len()];
    for (i, pair) in pairs.iter().enumerate() {
        for (side, &f) in pair.functions.iter().enumerate() {
            by_fn[f].push(2 * i + side);
        }
    }
    let mut regions = Groups::new(2 * pairs.len());
    let indices = |i: usize| &pairs[i / 2].regions[i % 2];
    for items in by_fn {
        for (i, &x) in items.iter().enumerate() {
            let a = indices(x);
            for &y in &items[i + 1..] {
                let b = indices(y);
                let common = a.iter().filter(|p| b.binary_search(p).is_ok()).count();
                if common >= 4 && 3 * common >= a.len() + b.len() {
                    regions.join(x, y);
                }
            }
        }
    }
    let mut components = Groups::new(2 * pairs.len());
    let mut weights = FxHashMap::default();
    for (i, p) in pairs.iter().enumerate() {
        let [x, y] = [regions.root(i * 2), regions.root(i * 2 + 1)];
        components.join(x, y);
        for r in [x, y] {
            let w = weights.entry(r).or_insert(0);
            *w = (*w).max(p.weight);
        }
    }
    let mut groups = FxHashMap::<_, (BTreeSet<String>, u64, u64)>::default();
    for (r, w) in weights {
        let g = groups.entry(components.root(r)).or_default();
        g.0.insert(fs[pairs[r / 2].functions[r % 2]].member.clone());
        g.1 += w;
        g.2 = g.2.max(w);
    }
    let mut totals = BTreeMap::new();
    for (members, sum, max) in groups.into_values() {
        if sum - max >= 200 && members.len() >= 2 {
            *totals.entry(members.into_iter().collect::<Vec<_>>()).or_insert(0) += sum - max;
        }
    }
    let mut rows: Vec<_> = totals
        .into_iter()
        .map(|(members, tokens)| Family {
            id: family_id(&members),
            tokens,
            members,
        })
        .collect();
    rows.sort_by_key(|f| (std::cmp::Reverse(f.tokens), f.id.clone()));
    verify_ids(&rows)?;
    Ok(rows)
}

/// Each head family is assigned to one full member set. A short identifier
/// alone is never an authority key.
pub fn assign<'a>(head: &'a [Family], caps: &[Family]) -> BTreeMap<Vec<String>, Vec<&'a Family>> {
    let mut assigned = BTreeMap::<_, Vec<_>>::new();
    for f in head {
        let members: FxHashSet<_> = f.members.iter().collect();
        let candidates = caps.iter().filter_map(|r| {
            let common = r.members.iter().filter(|m| members.contains(*m)).count();
            (common >= 2).then_some((r, common, members.len() + r.members.len() - common))
        });
        let best = candidates.max_by(|&(a, x, n), &(b, y, m)| {
            (a.members == f.members, x * m, a.tokens, &a.id).cmp(&(
                b.members == f.members,
                y * n,
                b.tokens,
                &b.id,
            ))
        });
        assigned
            .entry(best.map(|b| b.0.members.clone()).unwrap_or_default())
            .or_default()
            .push(f);
    }
    assigned
}
