use super::util::{ascii, invalid};
use crate::{custody::paths::matches_posix_glob, types::FenceResult};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub langs: Vec<String>,
    pub from: Vec<String>,
    #[serde(default)]
    pub except_from: Vec<String>,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub to_external: Vec<String>,
    #[serde(default = "yes")]
    pub dev: bool,
    #[serde(default)]
    pub waivable: bool,
    pub reason: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LayerKey {
    pub rule: String,
    pub lang: String,
    pub source: String,
    pub kind: String,
    pub target: String,
}
impl LayerKey {
    pub fn fields(&self) -> [&str; 5] {
        [&self.rule, &self.lang, &self.source, &self.kind, &self.target]
    }
    pub fn symbol(&self) -> String {
        ascii(&serde_json::json!(self.fields()).to_string())
    }
}
pub type LayerSite = (u32, usize, String, String);
pub type Witnesses = BTreeMap<LayerKey, BTreeSet<LayerSite>>;
type Mask = [u64; 4];
fn mask(rules: &[Rule], select: impl Fn(&Rule) -> bool) -> Mask {
    let mut bits = [0; 4];
    for (i, r) in rules.iter().enumerate() {
        if select(r) {
            bits[i / 64] |= 1 << (i % 64);
        }
    }
    bits
}
#[derive(Debug, Clone)]
pub struct Reference {
    pub source: String,
    pub lang: String,
    pub operand: String,
    pub site: LayerSite,
    pub paths: Vec<String>,
    pub external: Option<String>,
    pub dev: bool,
}

pub type Evidence = BTreeMap<LayerKey, String>;

fn evidence(r: &Reference) -> String {
    let display = |s: &str| format!("'{}'", s.escape_debug());
    let mut text = format!("{} operand {}", r.site.2, display(&r.operand));
    let owners: Vec<_> = if r.paths.is_empty() {
        r.external
            .iter()
            .map(|s| format!("external {}", display(s)))
            .collect()
    } else {
        r.paths.iter().map(|s| format!("path {}", display(s))).collect()
    };
    if !owners.is_empty() {
        text.push_str(if owners.len() == 1 {
            ", owner: "
        } else {
            ", possible owners: "
        });
        text.push_str(&owners.join(", "));
    }
    if !r.site.3.is_empty() {
        text.push_str(&format!(" ({})", r.site.3));
    }
    text
}

pub fn witnesses(rules: &[Rule], refs: &[Reference]) -> FenceResult<(Witnesses, Evidence)> {
    let mut details = Evidence::new();
    let mut out = Witnesses::new();
    let mut seen = FxHashSet::default();
    // Chunking also handles generated policies with more than 256 selectors.
    for chunk in rules.chunks(256) {
        let mut destinations = FxHashMap::default();
        let mut sources = FxHashMap::default();
        for r in refs {
            let src = sources.entry((&r.source, &r.lang)).or_insert_with(|| {
                mask(chunk, |rule| {
                    rule.langs.contains(&r.lang)
                        && matches_posix_glob(&r.source, &rule.from)
                        && !matches_posix_glob(&r.source, &rule.except_from)
                })
            });
            let mut add = |i: usize, kind: &str, target: &str| -> FenceResult<()> {
                let rule = &chunk[i];
                if r.dev && !rule.dev {
                    return Ok(());
                }
                let key = LayerKey {
                    rule: rule.id.clone(),
                    lang: r.lang.clone(),
                    source: r.source.clone(),
                    kind: kind.into(),
                    target: target.into(),
                };
                if seen.insert((key.clone(), r.site.1)) {
                    if seen.len() > 1_000_000 {
                        return Err(invalid("edge-site-limit"));
                    }
                    let sites = out.entry(key.clone()).or_default();
                    if sites.first().is_none_or(|s| s > &r.site) {
                        details.insert(key, evidence(r));
                    }
                    sites.insert(r.site.clone());
                }
                Ok(())
            };
            let mut iterate = |dst: Mask, kind: &str, target: &str| -> FenceResult<()> {
                for j in 0..4 {
                    let mut bits = src[j] & dst[j];
                    while bits != 0 {
                        add(j * 64 + bits.trailing_zeros() as usize, kind, target)?;
                        bits &= bits - 1;
                    }
                }
                Ok(())
            };
            for path in &r.paths {
                let dst = destinations
                    .entry(path)
                    .or_insert_with(|| mask(chunk, |rule| matches_posix_glob(path, &rule.to)));
                iterate(*dst, "path", path)?;
            }
            if let Some(name) = &r.external {
                iterate(
                    mask(chunk, |rule| matches_posix_glob(name, &rule.to_external)),
                    "external",
                    name,
                )?;
            } else if r.paths.is_empty() {
                let operand = ascii(&serde_json::json!([r.site.2, r.operand]).to_string());
                iterate([u64::MAX; 4], "unresolved", &operand)?;
            }
        }
    }
    Ok((out, details))
}
fn yes() -> bool {
    true
}
