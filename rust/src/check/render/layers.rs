//! What the layer rules saw in a repository. The languages count while they judge; here their counts stand beside the
//! edges.
use crate::{
    authority::Finding,
    custody::paths::matches_posix_glob,
    graph::{LayerKey, Rule, Witnesses},
    resolvers::Count,
    stop::safe_display_text,
};
use serde::Serialize;
use std::{collections::BTreeSet, fmt::Write};

/// The kind of an imported file that the policy leaves out.
const EXCLUDED: &str = "excluded_path";

#[derive(Serialize)]
pub(super) struct Layers<'a> {
    pub status: &'static str,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    pub notices: &'a [String],
    /// Always empty: 0.18.0 had an option that left out languages.
    pub omitted_rules: [(); 0],
    pub integrity: &'a [Finding],
    pub rules: Vec<RuleReport<'a>>,
}

#[derive(Serialize)]
pub(super) struct RuleReport<'a> {
    #[serde(skip)]
    rule: &'a Rule,
    id: &'a str,
    /// `null` if no language counted for the rule. That is not zero.
    source_count: Option<u32>,
    reference_count: Option<u32>,
    unresolved_reference_count: Option<u32>,
    owners_seen: Option<&'a BTreeSet<(String, String)>>,
    /// Patterns without a file: often a folder that was renamed, and a rule that no longer guards it.
    unmatched_selectors: BTreeSet<&'a str>,
    excluded_owners: Vec<&'a str>,
    uncovered_files: Vec<&'a str>,
    edges: Vec<Edge<'a>>,
    stale_keys: Vec<[&'a str; 5]>,
}

#[derive(Serialize)]
struct Edge<'a> {
    key: [&'a str; 5],
    coverage: &'static str,
    sites: Vec<Site<'a>>,
}

#[derive(Serialize)]
struct Site<'a> {
    file: &'a str,
    line: u32,
    offset: usize,
    form: &'a str,
    provenance: &'a str,
}

impl<'a> RuleReport<'a> {
    /// `sources` are the scanned files of the languages of the rule, `paths` all files of the repository.
    pub fn new(rule: &'a Rule, sources: &[&str], paths: &[&'a str], count: Option<&'a Count>) -> Self {
        let misses = |selector: &&String, files: &[&str]| {
            !files.iter().any(|path| matches_posix_glob(path, std::slice::from_ref(*selector)))
        };
        let from = rule.from.iter().chain(&rule.except_from).filter(|selector| misses(selector, sources));
        let to = rule.to.iter().filter(|selector| misses(selector, paths));
        let is_out = |(kind, owner): &&(String, String)| kind == EXCLUDED && !matches_posix_glob(owner, &rule.to);
        // Unity keeps shaders in a format of its own, which nobody reads.
        let is_unread = |path: &&&str| {
            path.to_ascii_lowercase().ends_with(".shader")
                && matches_posix_glob(path, &rule.from)
                && !matches_posix_glob(path, &rule.except_from)
        };
        let has_shaders = rule.langs.iter().any(|lang| lang == "hlsl");
        Self {
            rule,
            id: &rule.id,
            source_count: count.map(|c| c.sources),
            reference_count: count.map(|c| c.references),
            unresolved_reference_count: count.map(|c| c.unresolved),
            owners_seen: count.map(|c| &c.owners),
            unmatched_selectors: from.chain(to).map(String::as_str).collect(),
            excluded_owners: count.into_iter().flat_map(|c| &c.owners).filter(is_out).map(|(_, owner)| owner.as_str()).collect(),
            uncovered_files: if has_shaders { paths.iter().filter(is_unread).copied().collect() } else { vec![] },
            edges: vec![],
            stale_keys: vec![],
        }
    }

    /// `coverage` says whether the policy permits an edge, and by what.
    pub fn with_edges(mut self, layers: &'a Witnesses, coverage: impl Fn(&LayerKey) -> &'static str) -> Self {
        let own = layers.iter().filter(|(key, _)| key.rule == self.id);
        self.edges = own
            .map(|(key, sites)| {
                let sites = sites.iter().map(|(line, offset, form, provenance)| {
                    Site { file: &key.source, line: *line, offset: *offset, form, provenance }
                });
                Edge { key: key.fields(), coverage: coverage(key), sites: sites.collect() }
            })
            .collect();
        self
    }

    /// Permitted edges that no longer exist.
    pub fn with_stale(mut self, stale: impl Iterator<Item = &'a LayerKey>) -> Self {
        self.stale_keys = stale.filter(|key| key.rule == self.id).map(LayerKey::fields).collect();
        self
    }

    fn text(&self, out: &mut String) {
        let show = safe_display_text;
        let number = |n: Option<u32>| n.map_or("uncounted".into(), |n| n.to_string());
        let [sources, references, unresolved] = [self.source_count, self.reference_count, self.unresolved_reference_count].map(number);
        let _ = writeln!(out, "    - {}: {sources} sources, {references} references ({unresolved} unresolved)", self.id);
        let rule = self.rule;
        for (field, selectors) in [("from", &rule.from), ("to", &rule.to), ("except_from", &rule.except_from)] {
            for selector in selectors {
                let matched = if self.unmatched_selectors.contains(selector.as_str()) { "matched no files" } else { "matched files" };
                let _ = writeln!(out, "      {field} selector {} {matched}", show(selector));
            }
        }
        if !rule.to_external.is_empty() {
            let _ = writeln!(out, "      External names: {}", show(&rule.to_external.join(", ")));
        }
        let owners = match self.owners_seen {
            None => "uncounted".into(),
            Some(owners) if owners.is_empty() => "(none)".into(),
            Some(owners) => owners.iter().map(|(kind, owner)| format!("{kind} {}", show(owner))).collect::<Vec<_>>().join(", "),
        };
        let _ = writeln!(out, "      Resolver encountered: {owners}");
        for (label, paths) in [("Excluded owner outside to", &self.excluded_owners), ("Uncovered file", &self.uncovered_files)] {
            for path in paths {
                let _ = writeln!(out, "      {label}: {}", show(path));
            }
        }
        let key = |fields: &[&str; 5]| crate::graph::ascii(&serde_json::json!(fields).to_string());
        for edge in &self.edges {
            let _ = writeln!(out, "      {} {}", edge.coverage, key(&edge.key));
            for Site { file, line, offset, form, provenance } in &edge.sites {
                let _ = writeln!(out, "        {}:{line} at offset {offset} ({form}, {})", show(file), show(provenance));
            }
        }
        for stale in &self.stale_keys {
            let _ = writeln!(out, "      stale {}", key(stale));
        }
    }
}

impl Layers<'_> {
    pub fn text(&self, out: &mut String) {
        let _ = writeln!(out, "  Directed layer boundaries ({}):", self.status);
        for notice in self.notices {
            let _ = writeln!(out, "    {}", safe_display_text(notice));
        }
        for Finding { file, line, detail, .. } in self.integrity {
            let _ = writeln!(out, "    Incomplete input at {}:{line}: {}", safe_display_text(file), safe_display_text(detail));
        }
        self.rules.iter().for_each(|rule| rule.text(out));
    }
}
