#![forbid(unsafe_code)]
//! Deterministic graph reduction. Node numbers are local to a single snapshot.
pub mod clones;
pub mod compress;
mod id;
mod layer_report;
mod layers;
mod roles;
mod util;
pub use id::family_id;
pub use layers::*;
pub use roles::{Role, Roles};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
pub(crate) use util::*;

pub type Site = (String, u32);
#[derive(Default, Debug, Clone)]
pub struct Package {
    pub nodes: BTreeSet<String>,
    pub edges: BTreeMap<(String, String), Site>,
    pub unresolved: usize,
}
impl Package {
    pub fn link(&mut self, a: &str, b: &str, site: Site) {
        if a == b {
            return;
        }
        self.nodes.insert(a.into());
        self.nodes.insert(b.into());
        let existing = self
            .edges
            .entry((a.into(), b.into()))
            .or_insert_with(|| site.clone());
        if site < *existing {
            *existing = site;
        }
    }

    pub fn components(&self) -> Vec<Vec<String>> {
        let names: Vec<_> = self.nodes.iter().collect();
        let ids: FxHashMap<_, _> = names.iter().enumerate().map(|(i, n)| (*n, i)).collect();
        let mut offsets = vec![0; names.len() + 1];
        let mut targets = Vec::with_capacity(self.edges.len());
        // BTreeMap order groups arcs by source, then destination.
        for (src, dst) in self.edges.keys() {
            offsets[ids[src] + 1] += 1;
            targets.push(ids[dst]);
        }
        for i in 1..offsets.len() {
            offsets[i] += offsets[i - 1];
        }
        let mut out = vec![];
        let mut index = vec![usize::MAX; names.len()];
        let mut low = index.clone();
        let mut active = vec![false; names.len()];
        let mut stack = vec![];
        let mut work = vec![];
        let mut next = 0;
        for root in 0..names.len() {
            if index[root] != usize::MAX {
                continue;
            }
            work.push((root, offsets[root]));
            while let Some(&mut (v, ref mut cursor)) = work.last_mut() {
                if index[v] == usize::MAX {
                    index[v] = next;
                    low[v] = next;
                    next += 1;
                    stack.push(v);
                    active[v] = true;
                }
                if *cursor < offsets[v + 1] {
                    let w = targets[*cursor];
                    *cursor += 1;
                    if index[w] == usize::MAX {
                        work.push((w, offsets[w]));
                    } else if active[w] {
                        low[v] = low[v].min(index[w]);
                    }
                    continue;
                }
                work.pop();
                if let Some(&(parent, _)) = work.last() {
                    low[parent] = low[parent].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut group = vec![];
                    while let Some(w) = stack.pop() {
                        active[w] = false;
                        group.push(names[w].clone());
                        if w == v {
                            break;
                        }
                    }
                    if group.len() > 1 {
                        group.sort();
                        out.push(group);
                    }
                }
            }
        }
        out.sort();
        out
    }
    pub fn witness(&self, module: &str, component: &[String]) -> Option<Site> {
        self.edges
            .range((module.to_owned(), String::new())..)
            .take_while(|((a, _), _)| a == module)
            .filter(|((_, b), _)| component.binary_search(b).is_ok())
            .map(|(_, site)| site)
            .min()
            .cloned()
    }
}
