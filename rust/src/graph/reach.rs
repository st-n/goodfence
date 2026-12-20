#![forbid(unsafe_code)]
//! Bounded, deterministic transitive layer-reach engine for `reach = "transitive"`.
//!
//! Computes the lexicographically smallest shortest non-empty simple path
//! (or simple cycle when `src == dst`) for every reachable forbidden `(src, dst)` pair.
//! Fails closed on invalid inputs or work-budget exhaustion (`BudgetExceeded`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Deterministic edge provenance metadata ordered by `(site, line, label)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EdgeMeta {
    pub site: String,
    pub line: u32,
    pub label: String,
}

impl EdgeMeta {
    pub fn new(site: impl Into<String>, line: u32, label: impl Into<String>) -> Self {
        Self {
            site: site.into(),
            line,
            label: label.into(),
        }
    }
}

/// Directed multigraph edge from `from` to `to` with provenance metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub meta: EdgeMeta,
}

impl Edge {
    pub fn new(from: impl Into<String>, to: impl Into<String>, meta: EdgeMeta) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            meta,
        }
    }
}

/// Forbidden transitive rule matching any `src in from` reaching any `dst in to`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachRule {
    pub id: String,
    pub from: BTreeSet<String>,
    pub to: BTreeSet<String>,
}

/// One canonical edge step along a witness path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WitnessStep {
    pub from: String,
    pub to: String,
    pub meta: EdgeMeta,
}

/// Deterministic shortest witness path for one reachable forbidden `(rule_id, src, dst)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    pub rule_id: String,
    pub src: String,
    pub dst: String,
    /// Ordered node sequence `[src, ..., dst]` with `nodes.len() >= 2`.
    pub nodes: Vec<String>,
    /// Canonical minimum-`EdgeMeta` step for each consecutive pair `(nodes[i], nodes[i + 1])`.
    pub steps: Vec<WitnessStep>,
}

/// Deterministic work counters produced by [`check_reach`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReachStats {
    pub nodes: usize,
    pub edges: usize,
    pub collapsed_edges: usize,
    pub sources_searched: usize,
    pub visits: usize,
    pub max_visits: usize,
}

/// Complete sorted output of a bounded transitive reach evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachReport {
    pub violations: Vec<Violation>,
    pub stats: ReachStats,
}

/// Fail-closed error returned on invalid input or work-budget exhaustion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReachError {
    InvalidInput(String),
    BudgetExceeded {
        limit: usize,
        required_at_least: usize,
    },
}

impl fmt::Display for ReachError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid reach input: {msg}"),
            Self::BudgetExceeded {
                limit,
                required_at_least,
            } => write!(
                f,
                "reach visit budget exceeded (limit {limit}, required at least {required_at_least})"
            ),
        }
    }
}

impl std::error::Error for ReachError {}

/// Canonical, insertion-order-invariant directed graph stored as dense CSR arrays.
///
/// Node indices `0..node_count()` are ordered lexicographically by node name.
/// Each node's outgoing slice is sorted by destination index with multiedges
/// collapsed to their minimum [`EdgeMeta`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalGraph {
    names: Vec<String>,
    ids: BTreeMap<String, u32>,
    offsets: Vec<usize>,
    targets: Vec<u32>,
    metas: Vec<EdgeMeta>,
    collapsed_edges: usize,
}

impl CanonicalGraph {
    /// Validate and canonicalize a directed multigraph.
    pub fn build(edges: &[Edge]) -> Result<Self, ReachError> {
        let mut node_set = BTreeSet::new();
        let mut dedup: BTreeMap<(&str, &str), &EdgeMeta> = BTreeMap::new();
        for edge in edges {
            if edge.from.is_empty() || edge.to.is_empty() {
                return Err(ReachError::InvalidInput("empty node name in edge".into()));
            }
            node_set.insert(edge.from.as_str());
            node_set.insert(edge.to.as_str());
            dedup
                .entry((edge.from.as_str(), edge.to.as_str()))
                .and_modify(|existing| {
                    if &edge.meta < *existing {
                        *existing = &edge.meta;
                    }
                })
                .or_insert(&edge.meta);
        }

        if node_set.len() > u32::MAX as usize || dedup.len() > u32::MAX as usize {
            return Err(ReachError::InvalidInput("graph exceeds u32 index limit".into()));
        }

        let mut names = Vec::with_capacity(node_set.len());
        let mut ids = BTreeMap::new();
        for (idx, name) in node_set.into_iter().enumerate() {
            names.push(name.to_owned());
            ids.insert(name.to_owned(), idx as u32);
        }

        let mut offsets = vec![0usize; names.len() + 1];
        let mut targets = Vec::with_capacity(dedup.len());
        let mut metas = Vec::with_capacity(dedup.len());
        // BTreeMap iteration groups edges by sorted source, then sorted destination.
        for ((src, dst), meta) in dedup {
            let src_id = ids[src] as usize;
            let dst_id = ids[dst];
            offsets[src_id + 1] += 1;
            targets.push(dst_id);
            metas.push(meta.clone());
        }
        for i in 1..offsets.len() {
            offsets[i] += offsets[i - 1];
        }

        let collapsed_edges = edges.len().saturating_sub(targets.len());
        Ok(Self {
            names,
            ids,
            offsets,
            targets,
            metas,
            collapsed_edges,
        })
    }

    pub fn node_count(&self) -> usize {
        self.names.len()
    }

    pub fn edge_count(&self) -> usize {
        self.targets.len()
    }

    pub fn collapsed_edge_count(&self) -> usize {
        self.collapsed_edges
    }

    #[cfg(test)]
    fn edge_lookup(&self, src: u32, dst: u32) -> Option<usize> {
        let start = self.offsets[src as usize];
        let end = self.offsets[src as usize + 1];
        self.targets[start..end]
            .binary_search(&dst)
            .ok()
            .map(|rel| start + rel)
    }
}

/// Reusable per-source BFS scratch space cleared via epoch stamps without reallocating.
struct Scratch {
    epoch: u32,
    seen_epoch: Vec<u32>,
    target_epoch: Vec<u32>,
    parent: Vec<u32>,
    parent_edge: Vec<u32>,
    queue: Vec<u32>,
}

impl Scratch {
    fn new(node_count: usize) -> Self {
        Self {
            epoch: 0,
            seen_epoch: vec![0; node_count],
            target_epoch: vec![0; node_count],
            parent: vec![0; node_count],
            parent_edge: vec![0; node_count],
            queue: Vec::with_capacity(node_count),
        }
    }

    fn next_epoch(&mut self) -> u32 {
        if self.epoch == u32::MAX {
            self.seen_epoch.fill(0);
            self.target_epoch.fill(0);
            self.epoch = 1;
        } else {
            self.epoch += 1;
        }
        self.queue.clear();
        self.epoch
    }
}

fn validate_rules(rules: &[ReachRule]) -> Result<(), ReachError> {
    let mut seen_ids = BTreeSet::new();
    for rule in rules {
        if rule.id.is_empty() {
            return Err(ReachError::InvalidInput("empty rule id".into()));
        }
        if !seen_ids.insert(rule.id.as_str()) {
            return Err(ReachError::InvalidInput(format!(
                "duplicate rule id: {}",
                rule.id
            )));
        }
        if rule.from.iter().any(String::is_empty) {
            return Err(ReachError::InvalidInput(format!(
                "empty source node name in rule {}",
                rule.id
            )));
        }
        if rule.to.iter().any(String::is_empty) {
            return Err(ReachError::InvalidInput(format!(
                "empty target node name in rule {}",
                rule.id
            )));
        }
    }
    Ok(())
}

fn charge_visit(visits: &mut usize, max_visits: usize) -> Result<(), ReachError> {
    let next = visits.checked_add(1).ok_or(ReachError::BudgetExceeded {
        limit: max_visits,
        required_at_least: usize::MAX,
    })?;
    *visits = next;
    if next > max_visits {
        return Err(ReachError::BudgetExceeded {
            limit: max_visits,
            required_at_least: next,
        });
    }
    Ok(())
}

fn reconstruct_witness(
    graph: &CanonicalGraph,
    rule_id: &str,
    src: u32,
    dst: u32,
    final_step: (u32, u32),
    parent: &[u32],
    parent_edge: &[u32],
) -> Violation {
    let mut rev_nodes = vec![dst];
    let mut rev_edges = vec![final_step.1];
    let mut cur = final_step.0;
    while cur != src {
        rev_nodes.push(cur);
        rev_edges.push(parent_edge[cur as usize]);
        cur = parent[cur as usize];
    }
    rev_nodes.push(src);
    rev_nodes.reverse();
    rev_edges.reverse();

    let nodes: Vec<String> = rev_nodes
        .iter()
        .map(|&id| graph.names[id as usize].clone())
        .collect();
    let steps = rev_edges
        .into_iter()
        .enumerate()
        .map(|(i, edge_idx)| WitnessStep {
            from: nodes[i].clone(),
            to: nodes[i + 1].clone(),
            meta: graph.metas[edge_idx as usize].clone(),
        })
        .collect();

    Violation {
        rule_id: rule_id.to_owned(),
        src: graph.names[src as usize].clone(),
        dst: graph.names[dst as usize].clone(),
        nodes,
        steps,
    }
}

/// Evaluate all forbidden transitive rules on a canonicalized graph within `max_visits`.
///
/// Each active source runs at most one FIFO BFS over sorted adjacency lists, which
/// guarantees that the first discovery of every node yields the lexicographically
/// smallest shortest path from `src`. Work stops early once all forbidden targets for
/// `src` are discovered. Returns `BudgetExceeded` instead of silently dropping results.
pub fn check_reach(
    graph: &CanonicalGraph,
    rules: &[ReachRule],
    max_visits: usize,
) -> Result<ReachReport, ReachError> {
    validate_rules(rules)?;

    // Group active `(dst_id, rule_idx)` queries by sorted `src_id`.
    let mut by_source: BTreeMap<u32, Vec<(u32, usize)>> = BTreeMap::new();
    for (rule_idx, rule) in rules.iter().enumerate() {
        let active_dsts: Vec<u32> = rule
            .to
            .iter()
            .filter_map(|name| graph.ids.get(name).copied())
            .collect();
        if active_dsts.is_empty() {
            continue;
        }
        for src_name in &rule.from {
            if let Some(&src_id) = graph.ids.get(src_name) {
                let entry = by_source.entry(src_id).or_default();
                for &dst_id in &active_dsts {
                    entry.push((dst_id, rule_idx));
                }
            }
        }
    }

    let mut scratch = Scratch::new(graph.node_count());
    let mut violations = Vec::new();
    let mut visits = 0usize;
    let sources_searched = by_source.len();

    for (src, queries) in by_source {
        let epoch = scratch.next_epoch();
        let mut remaining = 0usize;
        for &(dst, _) in &queries {
            if scratch.target_epoch[dst as usize] != epoch {
                scratch.target_epoch[dst as usize] = epoch;
                remaining += 1;
            }
        }

        // Start from `src` without marking `src` in `seen_epoch`, so `src == dst`
        // resolves strictly to non-empty simple cycles (`>= 1` edge) and never loops.
        let mut src_hit: Option<(u32, u32)> = None;
        scratch.queue.push(src);
        let mut head = 0usize;

        'bfs: while head < scratch.queue.len() {
            let u = scratch.queue[head];
            head += 1;
            charge_visit(&mut visits, max_visits)?;

            let start = graph.offsets[u as usize];
            let end = graph.offsets[u as usize + 1];
            for edge_idx in start..end {
                charge_visit(&mut visits, max_visits)?;
                let v = graph.targets[edge_idx];
                if v == src {
                    if scratch.target_epoch[src as usize] == epoch && src_hit.is_none() {
                        src_hit = Some((u, edge_idx as u32));
                        remaining -= 1;
                        if remaining == 0 {
                            break 'bfs;
                        }
                    }
                    continue;
                }
                if scratch.seen_epoch[v as usize] != epoch {
                    scratch.seen_epoch[v as usize] = epoch;
                    scratch.parent[v as usize] = u;
                    scratch.parent_edge[v as usize] = edge_idx as u32;
                    if scratch.target_epoch[v as usize] == epoch {
                        remaining -= 1;
                        if remaining == 0 {
                            break 'bfs;
                        }
                    }
                    scratch.queue.push(v);
                }
            }
        }

        for &(dst, rule_idx) in &queries {
            let final_step = if dst == src {
                src_hit
            } else if scratch.seen_epoch[dst as usize] == epoch {
                Some((scratch.parent[dst as usize], scratch.parent_edge[dst as usize]))
            } else {
                None
            };
            if let Some(step) = final_step {
                violations.push(reconstruct_witness(
                    graph,
                    &rules[rule_idx].id,
                    src,
                    dst,
                    step,
                    &scratch.parent,
                    &scratch.parent_edge,
                ));
            }
        }
    }

    violations.sort();
    Ok(ReachReport {
        violations,
        stats: ReachStats {
            nodes: graph.node_count(),
            edges: graph.edge_count(),
            collapsed_edges: graph.collapsed_edge_count(),
            sources_searched,
            visits,
            max_visits,
        },
    })
}

/// Convenience entry point that validates/canonicalizes `edges` and runs [`check_reach`].
#[cfg(test)]
fn find_transitive_violations(
    edges: &[Edge],
    rules: &[ReachRule],
    max_visits: usize,
) -> Result<ReachReport, ReachError> {
    let graph = CanonicalGraph::build(edges)?;
    check_reach(&graph, rules, max_visits)
}

/// Validate that `violation` is a genuine, simple, rule-matching canonical witness on `graph`.
///
/// This checks structural validity, endpoint membership, simplicity (no repeated internal
/// vertices), edge existence, and exact canonical minimum [`EdgeMeta`]. Minimality across
/// all graph paths is verified independently by the test oracle.
#[cfg(test)]
fn validate_witness(
    graph: &CanonicalGraph,
    rules: &[ReachRule],
    violation: &Violation,
) -> Result<(), ReachError> {
    let rule = rules
        .iter()
        .find(|r| r.id == violation.rule_id)
        .ok_or_else(|| ReachError::InvalidInput("unknown rule id in witness".into()))?;
    if !rule.from.contains(&violation.src) || !rule.to.contains(&violation.dst) {
        return Err(ReachError::InvalidInput(
            "witness endpoints do not match rule sets".into(),
        ));
    }
    if violation.nodes.len() < 2 || violation.steps.len() + 1 != violation.nodes.len() {
        return Err(ReachError::InvalidInput(
            "witness length mismatch or empty path".into(),
        ));
    }
    if violation.nodes.first() != Some(&violation.src)
        || violation.nodes.last() != Some(&violation.dst)
    {
        return Err(ReachError::InvalidInput(
            "witness endpoints do not match node sequence".into(),
        ));
    }

    let mut seen = BTreeSet::new();
    let end_check_len = if violation.src == violation.dst {
        violation.nodes.len() - 1
    } else {
        violation.nodes.len()
    };
    for node in &violation.nodes[..end_check_len] {
        if !seen.insert(node.as_str()) {
            return Err(ReachError::InvalidInput(
                "witness path repeats a vertex (not simple)".into(),
            ));
        }
    }

    for (i, step) in violation.steps.iter().enumerate() {
        if step.from != violation.nodes[i] || step.to != violation.nodes[i + 1] {
            return Err(ReachError::InvalidInput(
                "witness step does not match adjacent nodes".into(),
            ));
        }
        let src_id = graph
            .ids
            .get(&step.from)
            .copied()
            .ok_or_else(|| ReachError::InvalidInput("unknown source node in witness".into()))?;
        let dst_id = graph
            .ids
            .get(&step.to)
            .copied()
            .ok_or_else(|| ReachError::InvalidInput("unknown target node in witness".into()))?;
        let edge_idx = graph
            .edge_lookup(src_id, dst_id)
            .ok_or_else(|| ReachError::InvalidInput("missing edge in witness".into()))?;
        if graph.metas[edge_idx] != step.meta {
            return Err(ReachError::InvalidInput(
                "witness edge metadata is not canonical".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(site: &str, line: u32, label: &str) -> EdgeMeta {
        EdgeMeta::new(site, line, label)
    }

    fn edge(from: &str, to: &str, site: &str, line: u32, label: &str) -> Edge {
        Edge::new(from, to, meta(site, line, label))
    }

    fn rule(id: &str, from: &[&str], to: &[&str]) -> ReachRule {
        ReachRule {
            id: id.into(),
            from: from.iter().map(|s| (*s).to_owned()).collect(),
            to: to.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// Independent brute-force all-pairs simple-path oracle (shares zero search logic with BFS).
    fn oracle_best_path(
        n: usize,
        adj: &[Vec<usize>],
        src: usize,
        dst: usize,
    ) -> Option<Vec<usize>> {
        fn dfs(
            cur: usize,
            dst: usize,
            adj: &[Vec<usize>],
            visited: &mut [bool],
            path: &mut Vec<usize>,
            best: &mut Option<Vec<usize>>,
        ) {
            if let Some(current_best) = best.as_ref()
                && path.len() >= current_best.len()
            {
                return;
            }
            for &next in &adj[cur] {
                if next == dst {
                    let mut cand = path.clone();
                    cand.push(next);
                    let better = match best.as_ref() {
                        None => true,
                        Some(b) => cand.len() < b.len() || (cand.len() == b.len() && cand < *b),
                    };
                    if better {
                        *best = Some(cand);
                    }
                    continue;
                }
                if !visited[next] {
                    visited[next] = true;
                    path.push(next);
                    dfs(next, dst, adj, visited, path, best);
                    path.pop();
                    visited[next] = false;
                }
            }
        }

        let mut visited = vec![false; n];
        visited[src] = true;
        let mut path = vec![src];
        let mut best = None;
        dfs(src, dst, adj, &mut visited, &mut path, &mut best);
        best
    }

    #[derive(Clone)]
    struct XorShift64(u64);
    impl XorShift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn shuffle<T>(&mut self, slice: &mut [T]) {
            for i in (1..slice.len()).rev() {
                let j = (self.next_u64() as usize) % (i + 1);
                slice.swap(i, j);
            }
        }
    }

    fn assert_matches_oracle(
        names: &[&str],
        adj: &[Vec<usize>],
        edges: &[Edge],
        rules: &[ReachRule],
        label: &str,
        validate: bool,
    ) {
        let report = find_transitive_violations(edges, rules, usize::MAX).unwrap();
        let graph = validate.then(|| CanonicalGraph::build(edges).unwrap());
        let mut actual: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
        for v in &report.violations {
            if let Some(g) = graph.as_ref() {
                validate_witness(g, rules, v).unwrap();
            }
            actual.insert(
                (v.src.as_str(), v.dst.as_str()),
                v.nodes.iter().map(String::as_str).collect(),
            );
        }
        let n = names.len();
        for src in 0..n {
            for dst in 0..n {
                let expected = oracle_best_path(n, adj, src, dst)
                    .map(|p| p.into_iter().map(|i| names[i]).collect::<Vec<_>>());
                assert_eq!(
                    actual.get(&(names[src], names[dst])).cloned(),
                    expected,
                    "{label} src={} dst={}",
                    names[src],
                    names[dst]
                );
            }
        }
    }

    #[test]
    fn exhaustive_all_3_node_directed_graphs_match_oracle() {
        let names = ["a", "b", "c"];
        let rules = vec![rule("all", &names, &names)];

        // 3 * 3 = 9 possible directed edges (including self-loops and cycles) => 512 graphs.
        for bits in 0u32..(1 << 9) {
            let mut adj = vec![Vec::new(); 3];
            let mut edges = Vec::new();
            for u in 0..3 {
                for v in 0..3 {
                    let bit = u * 3 + v;
                    if (bits >> bit) & 1 != 0 {
                        adj[u].push(v);
                        edges.push(edge(names[u], names[v], "g.rs", (bit + 1) as u32, "imp"));
                    }
                }
            }
            assert_matches_oracle(&names, &adj, &edges, &rules, &format!("bits={bits:#b}"), true);
        }
    }

    #[test]
    fn exhaustive_all_4_node_loopless_directed_graphs_match_oracle() {
        let names = ["a", "b", "c", "d"];
        let rules = vec![rule("all", &names, &names)];
        let pairs: Vec<(usize, usize)> = (0..4)
            .flat_map(|u| (0..4).filter(move |&v| u != v).map(move |v| (u, v)))
            .collect();

        // 4 * 3 = 12 possible loopless directed edges => 4,096 graphs (65,536 pairs).
        for bits in 0u32..(1 << 12) {
            let mut adj = vec![Vec::new(); 4];
            let mut edges = Vec::new();
            for (bit, &(u, v)) in pairs.iter().enumerate() {
                if (bits >> bit) & 1 != 0 {
                    adj[u].push(v);
                    edges.push(edge(names[u], names[v], "g4.rs", (bit + 1) as u32, "imp"));
                }
            }
            assert_matches_oracle(
                &names,
                &adj,
                &edges,
                &rules,
                &format!("4-node bits={bits:#b}"),
                false,
            );
        }
    }

    #[test]
    fn sampled_4_and_5_node_multigraphs_match_oracle_and_permutations() {
        let names = ["n0", "n1", "n2", "n3", "n4"];
        let rules = vec![rule("all", &names, &names)];
        let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);

        for case in 0..400 {
            let n = if case < 150 { 4 } else { 5 };
            let mut adj = vec![Vec::new(); n];
            let mut edges = Vec::new();
            let mut has_edge = vec![vec![false; n]; n];
            let edge_count = (rng.next_u64() as usize) % (n * n + 6);
            for idx in 0..edge_count {
                let u = (rng.next_u64() as usize) % n;
                let v = (rng.next_u64() as usize) % n;
                if !has_edge[u][v] {
                    has_edge[u][v] = true;
                    adj[u].push(v);
                }
                let line = 1 + (rng.next_u64() as u32) % 20;
                edges.push(edge(names[u], names[v], "m.rs", line, &format!("e{idx}")));
            }
            for list in &mut adj {
                list.sort_unstable();
            }

            // Verify every pair against the independent brute-force oracle.
            assert_matches_oracle(
                &names[..n],
                &adj,
                &edges,
                &rules,
                &format!("case={case} n={n}"),
                true,
            );
            let base_report = find_transitive_violations(&edges, &rules, usize::MAX).unwrap();

            // Reversed order must match identically.
            let mut reversed = edges.clone();
            reversed.reverse();
            assert_eq!(
                find_transitive_violations(&reversed, &rules, usize::MAX).unwrap(),
                base_report
            );

            // Random shuffle must match identically (including collapsed EdgeMeta and visit counts).
            let mut shuffled = edges.clone();
            rng.shuffle(&mut shuffled);
            assert_eq!(
                find_transitive_violations(&shuffled, &rules, usize::MAX).unwrap(),
                base_report
            );
        }
    }

    #[test]
    fn tied_shortest_paths_pick_lex_smallest_from_start() {
        // Two length-3 paths: s -> a -> z -> t beats s -> b -> c -> t even though c < z.
        let edges = vec![
            edge("s", "b", "f.rs", 1, "sb"),
            edge("b", "c", "f.rs", 2, "bc"),
            edge("c", "t", "f.rs", 3, "ct"),
            edge("s", "a", "f.rs", 4, "sa"),
            edge("a", "z", "f.rs", 5, "az"),
            edge("z", "t", "f.rs", 6, "zt"),
        ];
        let rules = vec![rule("r1", &["s"], &["t"])];
        let report = find_transitive_violations(&edges, &rules, usize::MAX).unwrap();
        assert_eq!(report.violations.len(), 1);
        assert_eq!(report.violations[0].nodes, vec!["s", "a", "z", "t"]);

        // Reversed insertion order produces identical output.
        let mut rev = edges.clone();
        rev.reverse();
        assert_eq!(
            find_transitive_violations(&rev, &rules, usize::MAX).unwrap(),
            report
        );
    }

    #[test]
    fn multiedge_selects_minimum_metadata_regardless_of_order() {
        let e1 = edge("a", "b", "z.rs", 10, "late");
        let e2 = edge("a", "b", "a.rs", 50, "early_site");
        let e3 = edge("a", "b", "a.rs", 5, "earliest_line");
        let rules = vec![rule("r", &["a"], &["b"])];

        let r1 = find_transitive_violations(&[e1.clone(), e2.clone(), e3.clone()], &rules, usize::MAX)
            .unwrap();
        let r2 = find_transitive_violations(&[e3, e1, e2], &rules, usize::MAX).unwrap();
        assert_eq!(r1, r2);
        assert_eq!(r1.stats.edges, 1);
        assert_eq!(r1.stats.collapsed_edges, 2);
        assert_eq!(r1.violations[0].steps[0].meta, meta("a.rs", 5, "earliest_line"));
    }

    #[test]
    fn exact_budget_boundary_passes_and_fails_closed() {
        let edges = vec![
            edge("a", "b", "g.rs", 1, "e"),
            edge("b", "c", "g.rs", 2, "e"),
            edge("c", "d", "g.rs", 3, "e"),
            edge("d", "a", "g.rs", 4, "cycle"),
        ];
        let rules = vec![rule("r", &["a"], &["d"])];

        let full = find_transitive_violations(&edges, &rules, usize::MAX).unwrap();
        let exact = full.stats.visits;
        assert!(exact > 0);

        let at_limit = find_transitive_violations(&edges, &rules, exact).unwrap();
        assert_eq!(at_limit.violations, full.violations);
        assert_eq!(at_limit.stats.visits, exact);

        let under = find_transitive_violations(&edges, &rules, exact - 1).unwrap_err();
        assert_eq!(
            under,
            ReachError::BudgetExceeded {
                limit: exact - 1,
                required_at_least: exact,
            }
        );
    }

    #[test]
    fn zero_budget_passes_only_when_zero_work_is_needed() {
        let edges = vec![edge("a", "b", "g.rs", 1, "e")];
        // No rule matches any present target => 0 visits.
        let r_absent = vec![rule("r", &["a"], &["missing"])];
        let ok = find_transitive_violations(&edges, &r_absent, 0).unwrap();
        assert!(ok.violations.is_empty());
        assert_eq!(ok.stats.visits, 0);

        // Rule matches present source and target => needs >= 1 visit => fails closed.
        let r_present = vec![rule("r", &["a"], &["b"])];
        let err = find_transitive_violations(&edges, &r_present, 0).unwrap_err();
        assert_eq!(
            err,
            ReachError::BudgetExceeded {
                limit: 0,
                required_at_least: 1,
            }
        );
    }

    #[test]
    fn invalid_inputs_and_corrupted_witnesses_are_rejected() {
        let valid_edges = vec![
            edge("a", "b", "g.rs", 1, "ab"),
            edge("b", "c", "g.rs", 2, "bc"),
            edge("b", "a", "g.rs", 3, "ba"),
        ];
        let valid_rules = vec![rule("r", &["a"], &["c"])];

        assert!(matches!(
            CanonicalGraph::build(&[edge("", "b", "g.rs", 1, "x")]),
            Err(ReachError::InvalidInput(_))
        ));
        assert!(matches!(
            find_transitive_violations(&valid_edges, &[rule("", &["a"], &["b"])], 100),
            Err(ReachError::InvalidInput(_))
        ));
        assert!(matches!(
            find_transitive_violations(
                &valid_edges,
                &[rule("dup", &["a"], &["b"]), rule("dup", &["b"], &["c"])],
                100
            ),
            Err(ReachError::InvalidInput(_))
        ));
        assert!(matches!(
            find_transitive_violations(&valid_edges, &[rule("r", &[""], &["b"])], 100),
            Err(ReachError::InvalidInput(_))
        ));

        let graph = CanonicalGraph::build(&valid_edges).unwrap();
        let report = check_reach(&graph, &valid_rules, 100).unwrap();
        let good = &report.violations[0];
        validate_witness(&graph, &valid_rules, good).unwrap();

        // Wrong metadata rejected.
        let mut bad_meta = good.clone();
        bad_meta.steps[0].meta.line = 999;
        assert!(validate_witness(&graph, &valid_rules, &bad_meta).is_err());

        // Non-existent edge rejected.
        let mut bad_edge = good.clone();
        bad_edge.nodes = vec!["a".into(), "c".into()];
        bad_edge.steps = vec![WitnessStep {
            from: "a".into(),
            to: "c".into(),
            meta: meta("g.rs", 1, "fake"),
        }];
        assert!(validate_witness(&graph, &valid_rules, &bad_edge).is_err());

        // Cyclic (non-simple) path rejected.
        let cyclic = Violation {
            rule_id: "r".into(),
            src: "a".into(),
            dst: "c".into(),
            nodes: vec!["a".into(), "b".into(), "a".into(), "b".into(), "c".into()],
            steps: vec![
                WitnessStep { from: "a".into(), to: "b".into(), meta: meta("g.rs", 1, "ab") },
                WitnessStep { from: "b".into(), to: "a".into(), meta: meta("g.rs", 3, "ba") },
                WitnessStep { from: "a".into(), to: "b".into(), meta: meta("g.rs", 1, "ab") },
                WitnessStep { from: "b".into(), to: "c".into(), meta: meta("g.rs", 2, "bc") },
            ],
        };
        assert!(validate_witness(&graph, &valid_rules, &cyclic).is_err());

        // Non-minimal witness rejected relative to engine output.
        let detour_edges = vec![
            edge("a", "c", "g.rs", 1, "direct"),
            edge("a", "b", "g.rs", 2, "ab"),
            edge("b", "c", "g.rs", 3, "bc"),
        ];
        let detour_graph = CanonicalGraph::build(&detour_edges).unwrap();
        let detour_report = check_reach(&detour_graph, &valid_rules, 100).unwrap();
        assert_eq!(detour_report.violations[0].nodes, vec!["a", "c"]);
        let non_minimal = Violation {
            rule_id: "r".into(),
            src: "a".into(),
            dst: "c".into(),
            nodes: vec!["a".into(), "b".into(), "c".into()],
            steps: vec![
                WitnessStep { from: "a".into(), to: "b".into(), meta: meta("g.rs", 2, "ab") },
                WitnessStep { from: "b".into(), to: "c".into(), meta: meta("g.rs", 3, "bc") },
            ],
        };
        assert_ne!(non_minimal.nodes, detour_report.violations[0].nodes);
        assert!(non_minimal.nodes.len() > detour_report.violations[0].nodes.len());
    }

    #[test]
    fn large_sparse_chain_and_cyclic_dense_graph_scale_linearly_in_visits() {
        // Sparse chain: visits scale strictly linearly (exact 2x ratio).
        let build_chain = |len: usize| -> (Vec<Edge>, Vec<ReachRule>) {
            let edges = (0..len)
                .map(|i| edge(&format!("n{i:05}"), &format!("n{:05}", i + 1), "c.rs", i as u32 + 1, "e"))
                .collect();
            let rules = vec![rule("chain", &["n00000"], &[&format!("n{len:05}")])];
            (edges, rules)
        };
        let (e1, r1) = build_chain(1000);
        let (e2, r2) = build_chain(2000);
        let rep1 = find_transitive_violations(&e1, &r1, 5_000).unwrap();
        let rep2 = find_transitive_violations(&e2, &r2, 5_000).unwrap();
        assert_eq!(rep1.violations[0].nodes.len(), 1001);
        assert_eq!(rep2.violations[0].nodes.len(), 2001);
        assert_eq!(rep1.stats.visits, 2000);
        assert_eq!(rep2.stats.visits, 4000);

        // Dense cyclic trap with unreachable sink: visits bounded by V + E and terminates cleanly.
        let k = 60usize;
        let mut dense_edges = Vec::with_capacity(k * k);
        for u in 0..k {
            for v in 0..k {
                dense_edges.push(edge(&format!("d{u:03}"), &format!("d{v:03}"), "d.rs", 1, "e"));
            }
        }
        dense_edges.push(edge("sink_in", "sink_out", "d.rs", 2, "isolated"));
        let dense_rules = vec![rule("trap", &["d000"], &["sink_out"])];
        let trap_report = find_transitive_violations(&dense_edges, &dense_rules, k + k * k).unwrap();
        assert!(trap_report.violations.is_empty());
        assert_eq!(trap_report.stats.visits, k + k * k);
    }

    #[test]
    fn self_loop_and_disconnected_components() {
        let edges = vec![
            edge("iso", "iso", "s.rs", 1, "self"),
            edge("x", "y", "s.rs", 2, "xy"),
            edge("y", "x", "s.rs", 3, "yx"),
        ];
        let rules = vec![
            rule("self_check", &["iso"], &["iso"]),
            rule("cycle_check", &["x"], &["x"]),
            rule("cross", &["iso"], &["y"]),
        ];
        let report = find_transitive_violations(&edges, &rules, 100).unwrap();
        assert_eq!(report.violations.len(), 2);
        assert_eq!(report.violations[0].rule_id, "cycle_check");
        assert_eq!(report.violations[0].nodes, vec!["x", "y", "x"]);
        assert_eq!(report.violations[1].rule_id, "self_check");
        assert_eq!(report.violations[1].nodes, vec!["iso", "iso"]);
    }

    #[test]
    fn shared_source_runs_single_bfs_and_sorts_violations() {
        let edges = vec![
            edge("s", "a", "f.rs", 1, "e"),
            edge("s", "b", "f.rs", 2, "e"),
            edge("a", "c", "f.rs", 3, "e"),
        ];
        let rules = vec![
            rule("r2", &["s"], &["c", "b"]),
            rule("r1", &["s"], &["b"]),
        ];
        let report = find_transitive_violations(&edges, &rules, 100).unwrap();
        assert_eq!(report.stats.sources_searched, 1);
        let keys: Vec<(&str, &str, &str)> = report
            .violations
            .iter()
            .map(|v| (v.rule_id.as_str(), v.src.as_str(), v.dst.as_str()))
            .collect();
        assert_eq!(keys, vec![("r1", "s", "b"), ("r2", "s", "b"), ("r2", "s", "c")]);
    }
}
