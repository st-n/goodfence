//! The state of a repository without a comparison, for `goodfence report`.
use super::{json, layers::{Layers, RuleReport}};
use crate::{
    authority::{self, FILES, Finding, Policy, Scan},
    cache::Cache,
    check::{extra_skips::SnapshotSource, local, objects, project, scan, scripts::Scripts, sides::Side, test_names, today, unjudged, workers},
    facts_types::FileRole,
    graph::{LayerKey, clones::Family, invalid},
    law::{self, judge::nothing_stored},
    resolvers::{Sources, language},
    stop::safe_display_text,
    types::FenceResult,
};
use serde::{Deserialize, Serialize, Serializer};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    path::Path,
};

/// The units in which clones are counted.
const DETECTOR: &str = "goodfence/2";
const LARGEST: usize = 15;
/// The text shows so many rows of a list. JSON has all of them.
const SHOWN: usize = 10;
const NO_ROWS: &str = "`--layer-baseline`: a policy of version 2 has no rows for imports. What the protected branch has already may stay; \
    `goodfence report` shows it";

#[derive(Serialize)]
struct Document<'a> {
    files_by_lang: &'a BTreeMap<String, usize>,
    total_files: usize,
    unresolved_edges: &'a BTreeMap<String, usize>,
    detector: &'static str,
    clone_families: &'a [Family],
    cycles: BTreeMap<&'a str, Cycles<'a>>,
    suppressions: Ranked<'a>,
    largest_files: Vec<File<'a>>,
    #[serde(skip_serializing_if = "<[Finding]>::is_empty")]
    read_in_part: &'a [Finding],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    notices: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    layers: Option<Layers<'a>>,
}

#[derive(Serialize)]
struct Cycles<'a> {
    lang: &'a str,
    modules: usize,
    in_cycle: usize,
    unresolved_edges: usize,
    sccs: Vec<Vec<String>>,
}

/// An object whose keys keep the order of the rows.
struct Ranked<'a>(Vec<(&'a str, usize)>);

impl Serialize for Ranked<'_> {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.collect_map(self.0.iter().copied())
    }
}

#[derive(Serialize)]
struct File<'a> {
    file: &'a str,
    lines: u32,
}

/// The policy, and what a scan of the work tree finds under it.
pub struct Repository {
    policy: Policy,
    scan: Scan,
    /// Exact edges that the policy permits.
    known: BTreeSet<LayerKey>,
    /// Edges with a waiver, and whether it still holds.
    waived: BTreeMap<LayerKey, bool>,
    files_by_lang: BTreeMap<String, usize>,
    unresolved_edges: BTreeMap<String, usize>,
    /// Files that a layer rule needs and that cannot be read.
    integrity: Vec<Finding>,
    /// Files whose text did not tell everything that is counted here.
    read_in_part: Vec<Finding>,
    /// What else the numbers leave out, one line each.
    pub notices: Vec<String>,
}

#[derive(Deserialize)]
struct Known {
    #[serde(default)]
    layer_edge: BTreeSet<LayerKey>,
}

#[derive(Deserialize)]
struct Waivers {
    #[serde(default)]
    waiver: Vec<Waiver>,
}

#[derive(Deserialize)]
struct Waiver {
    rule: String,
    #[serde(default)]
    symbol: String,
    expires: String,
}

fn rows<T: for<'a> Deserialize<'a>>(raw: &[u8]) -> FenceResult<T> {
    toml::from_slice(raw).map_err(|e| invalid(e.message().to_owned()))
}

/// Edges with a waiver. The symbol of such a waiver names one edge and is no pattern.
fn waived<'a>(data: &Sources, edges: impl Iterator<Item = &'a LayerKey>, day: &str) -> FenceResult<BTreeMap<LayerKey, bool>> {
    let Some(raw) = data.get(FILES[3]) else { return Ok(BTreeMap::new()) };
    let mut holds = BTreeMap::new();
    for waiver in rows::<Waivers>(raw)?.waiver {
        holds.insert((waiver.rule, waiver.symbol), waiver.expires.as_str() >= day);
    }
    let rule = |key: &LayerKey| if key.kind == "unresolved" { "goodfence-layer-unresolved" } else { "goodfence-layer-forbidden" };
    Ok(edges.filter_map(|key| Some((key.clone(), *holds.get(&(rule(key).to_owned(), key.symbol()))?))).collect())
}

impl Repository {
    /// Reads the work tree at `root`. Without a recorded state it is measured against itself.
    /// `for_policy` says that its rows for the policy are wanted.
    pub fn read(root: &Path, no_cache: bool, for_policy: bool) -> FenceResult<Self> {
        let pool = workers(None)?;
        let mut cache = Cache::default();
        let (found, unread) = local::found(root, None, &pool, &mut cache, !no_cache)?.whole(objects::monitored)?;
        let (mut snapshot, mut notices) = (found.snapshot, found.warnings);
        notices.extend(unread);
        let config = law::settings(&snapshot.data)?;
        if for_policy && law::takes(&snapshot.data) {
            return Err(invalid(NO_ROWS));
        }
        notices.extend(unjudged::line(snapshot.records.keys(), &config));
        let hits = std::mem::take(&mut snapshot.hits);
        let [files] = project([(&snapshot, &config)], test_names(&[&snapshot]), hits, &pool, cache)?;
        let scan = scan(files, &snapshot, &config, Side::Candidate(&mut SnapshotSource::live(root, &snapshot)), &Scripts::default())?;
        let mut data = snapshot.data;
        let policy = if law::takes(&data) {
            // It stores no exceptions. What is left of an older policy means nothing.
            data.clear();
            nothing_stored(&config)?
        } else {
            data.entry(FILES[1].into()).or_insert_with(|| authority::fresh::baseline(&config, &scan));
            Policy::load(&data)?
        };
        let day = today()?;
        let judged = authority::compare(&policy, &policy, &scan, &scan, &scan, &BTreeSet::new(), &day)?;
        let (mut integrity, mut read_in_part) = (Vec::new(), Vec::new());
        for finding in judged.findings {
            match &*finding.rule {
                "goodfence-layer-input-integrity" => integrity.push(finding),
                "goodfence-parse-skipped" | "goodfence-parse-limit" => read_in_part.push(finding),
                _ => {}
            }
        }
        Ok(Self {
            known: rows::<Known>(&policy.baseline_bytes)?.layer_edge,
            waived: waived(&data, scan.resolution.layers.keys(), &day)?,
            policy,
            scan,
            files_by_lang: judged.files_by_lang,
            unresolved_edges: judged.unresolved_edges,
            integrity,
            read_in_part,
            notices,
        })
    }

    /// 1 if a file is missing that a layer rule needs: then nobody can say that the rule holds.
    pub fn code(&self) -> i32 {
        i32::from(!self.policy.config.rules().is_empty() && !self.integrity.is_empty())
    }

    pub fn json(&self) -> FenceResult<String> {
        json::document(&self.document())
    }

    /// The rows for `.goodfence/baseline.toml` that would permit all edges of today, or the files that hide some.
    pub fn layer_baseline(&self) -> Result<String, String> {
        if self.code() != 0 {
            let line = |f: &Finding| format!("{}:{}: {}\n", safe_display_text(&f.file), f.line, safe_display_text(&f.detail));
            return Err(self.integrity.iter().map(line).collect());
        }
        let row = |key: &LayerKey| {
            let fields = ["rule", "lang", "source", "kind", "target"].into_iter().zip(key.fields());
            fields.fold("[[layer_edge]]\n".to_owned(), |text, (name, value)| text + &format!("{name} = {}\n", quoted(value)))
        };
        let open = self.scan.resolution.layers.keys().filter(|key| !self.waived.contains_key(key));
        Ok(open.map(row).collect::<Vec<_>>().join("\n"))
    }

    fn document(&self) -> Document<'_> {
        let Scan { files, scripts, resolution, families, .. } = &self.scan;
        let sources = files.iter().filter(|f| f.role != FileRole::Manifest);
        let mut lines: Vec<_> = sources.map(|f| File { file: &f.raw_path, lines: f.line_count }).collect();
        lines.extend(scripts.iter().map(|f| File { file: &f.path, lines: f.facts.line_count }));
        lines.sort_by_key(|f| (Reverse(f.lines), f.file));
        lines.truncate(LARGEST);
        let mut muted = BTreeMap::<&str, usize>::new();
        for f in files {
            *muted.entry(self.scan.package(&f.raw_path)).or_default() += f.directives.iter().filter(|d| d.kind == "suppression").count();
        }
        for f in scripts {
            *muted.entry(self.scan.package(&f.path)).or_default() += f.facts.suppressions.len();
        }
        let mut suppressions: Vec<_> = muted.into_iter().filter(|(_, n)| *n > 0).collect();
        suppressions.sort_by_key(|(package, n)| (Reverse(*n), *package));
        let cycles = resolution.packages.iter().map(|(package, graph)| {
            let sccs = graph.components();
            let lang = package.split(':').next().unwrap_or_default();
            let in_cycle = sccs.iter().map(Vec::len).sum();
            (package.as_str(), Cycles { lang, modules: graph.nodes.len(), in_cycle, unresolved_edges: graph.unresolved, sccs })
        });
        Document {
            files_by_lang: &self.files_by_lang,
            total_files: self.files_by_lang.values().sum(),
            unresolved_edges: &self.unresolved_edges,
            detector: DETECTOR,
            clone_families: families,
            cycles: cycles.collect(),
            suppressions: Ranked(suppressions),
            largest_files: lines,
            read_in_part: &self.read_in_part,
            notices: &self.notices,
            layers: (!self.policy.config.rules().is_empty()).then(|| self.layers()),
        }
    }

    fn layers(&self) -> Layers<'_> {
        let Scan { files, scripts, resolution, paths, .. } = &self.scan;
        let complete = self.integrity.is_empty();
        let paths: Vec<&str> = paths.iter().map(String::as_str).filter(|path| !path.starts_with(".goodfence/")).collect();
        let scanned = files.iter().map(|f| (language(f.dialect), &*f.raw_path)).chain(scripts.iter().map(|f| (f.lang, &*f.path)));
        let scanned: Vec<_> = scanned.collect();
        let coverage = |key: &LayerKey| match self.waived.get(key) {
            _ if self.known.contains(key) => "baseline",
            Some(true) => "waiver",
            _ => "new",
        };
        let mut rules: Vec<_> = self.policy.config.rules().iter().collect();
        rules.sort_by_key(|rule| &rule.id);
        let reports = rules.into_iter().map(|rule| {
            let is_read = |(lang, _): &&(&str, &str)| rule.langs.iter().any(|own| own == lang);
            let sources: Vec<&str> = scanned.iter().filter(is_read).map(|(_, path)| *path).collect();
            // Edges that a file hides are not gone.
            let stale = self.known.iter().filter(|key| complete && !resolution.layers.contains_key(key));
            RuleReport::new(rule, &sources, &paths, resolution.counts.get(&rule.id))
                .with_edges(&resolution.layers, coverage)
                .with_stale(stale)
        });
        Layers {
            status: if complete { "complete" } else { "invalid" },
            notices: &resolution.notices,
            omitted_rules: [],
            integrity: &self.integrity,
            rules: reports.collect(),
        }
    }

    pub fn text(&self) -> String {
        let Document {
            files_by_lang, total_files, unresolved_edges, detector, clone_families, cycles, suppressions, largest_files, read_in_part,
            notices: _, layers,
        } = self.document();
        let show = safe_display_text;
        let mut out = String::from("goodfence report\n");
        let langs: Vec<_> = files_by_lang.iter().map(|(lang, n)| format!("{lang}={n}")).collect();
        let _ = writeln!(out, "  Files scanned ({total_files}): {}", if langs.is_empty() { "none".into() } else { langs.join(", ") });
        let tokens: u64 = clone_families.iter().map(|f| f.tokens).sum();
        let title = format!("Clone families ({}, {tokens} redundant `{detector}` tokens)", clone_families.len());
        section(&mut out, &title, clone_families.iter().take(SHOWN).map(|f| {
            format!("{}: {} tok | {}", f.id, f.tokens, f.members.iter().map(|m| show(m)).collect::<Vec<_>>().join(", "))
        }));
        section(&mut out, "SCC cycles", cycles.iter().flat_map(|(package, c)| {
            c.sccs.iter().map(move |scc| format!("{}: {{{}}} ({} modules)", show(package), show(&scc.join(", ")), scc.len()))
        }));
        let title = format!("Unresolved edges ({} total)", unresolved_edges.values().sum::<usize>());
        section(&mut out, &title, unresolved_edges.iter().map(|(package, n)| format!("{}: {n}", show(package))));
        section(&mut out, "Suppression hotspots", suppressions.0.iter().take(SHOWN).map(|(package, n)| format!("{}: {n}", show(package))));
        section(&mut out, "Largest source files", largest_files.iter().take(SHOWN).map(|f| format!("{}: {} lines", show(f.file), f.lines)));
        if !read_in_part.is_empty() {
            section(&mut out, "Read only in part, so clones, cycles and muted warnings may be missing", read_in_part.iter().map(|f| {
                format!("{}:{}: {}", show(&f.file), f.line, show(&f.actual))
            }));
        }
        if let Some(layers) = layers {
            layers.text(&mut out);
        }
        out
    }
}

fn section(out: &mut String, title: &str, rows: impl Iterator<Item = String>) {
    let _ = writeln!(out, "  {title}:");
    let before = out.len();
    rows.for_each(|row| {
        let _ = writeln!(out, "    - {row}");
    });
    if out.len() == before {
        out.push_str("    (none)\n");
    }
}

/// A TOML string. JSON escapes the same characters, but it writes others in pairs where TOML wants one number.
fn quoted(text: &str) -> String {
    let json = serde_json::Value::from(text).to_string();
    json.chars().map(|c| if c < '\u{7f}' { c.into() } else { format!("\\U{:08x}", u32::from(c)) }).collect()
}
