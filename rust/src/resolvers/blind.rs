//! A program that finds the owner of no import, for the proof that the recorded answers notice it. Only in a build with
//! `failpoints`: the shipped program has no switch that weakens a rule.
use super::layout::Resolution;
use crate::{failpoints, graph::{Reference, ascii}};

fn off() -> Vec<String> {
    failpoints::switched_off("lang_off")
}

/// Every import of these languages leads nowhere.
pub(super) fn requests(refs: &mut [Reference]) {
    let off = off();
    for r in refs.iter_mut().filter(|r| off.contains(&r.lang)) {
        r.paths.clear();
        r.externals.clear();
    }
}

/// The same for a language that has judged its imports itself, and for the graph of its files.
pub(super) fn answers(out: &mut Resolution) {
    let off = off();
    for (mut key, sites) in std::mem::take(&mut out.layers) {
        if off.contains(&key.lang) && key.kind != "unresolved" {
            let text = out.evidence.remove(&key).unwrap_or_default();
            for site in sites {
                let operand = text.split(" operand '").nth(1).and_then(|rest| rest.split("', ").next()).unwrap_or("");
                key.target = ascii(&serde_json::json!([site.2, operand]).to_string());
                key.kind = "unresolved".into();
                out.layers.entry(key.clone()).or_default().insert(site);
            }
        } else {
            out.layers.entry(key).or_default().extend(sites);
        }
    }
    for (name, graph) in out.packages.iter_mut().chain(&mut out.cross) {
        if name.split(':').next().is_some_and(|lang| off.iter().any(|name| name == lang)) {
            graph.unresolved += std::mem::take(&mut graph.edges).len();
        }
    }
}
