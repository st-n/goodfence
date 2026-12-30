use super::{roles::{self, Role, Roles}, util::{ascii, invalid}};
use crate::{custody::paths::matches_posix_glob, types::FenceResult};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, hash_map::Entry};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub langs: Vec<String>,
    pub from: Vec<String>,
    pub from_role: Option<Role>,
    pub to_role: Option<Role>,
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
    pub externals: Vec<String>,
    /// There may be owners besides those named here.
    pub unknown: bool,
    /// An unresolved reference that can only name a local repository file, never an external crate.
    pub local_only: bool,
    /// The reference is only compiled for the editor of the engine.
    pub editor_guard: bool,
    pub dev: bool,
}

pub type Evidence = BTreeMap<LayerKey, String>;

pub(crate) fn evidence(r: &Reference) -> String {
    let display = |s: &str| format!("'{}'", s.escape_debug());
    let mut text = format!("{} operand {}", r.site.2, display(&r.operand));
    let mut owners: Vec<_> = r.paths.iter().map(|s| format!("path {}", display(s))).collect();
    // A Rust path can be a file in one target and the standard library in another. Only the file is worth a word.
    if owners.is_empty() || r.lang != "rust" {
        owners.extend(r.externals.iter().map(|s| format!("external {}", display(s))));
    }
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

/// Takes the bits of the rules that name a role which the file does not have.
fn with_roles(
    mut bits: Mask,
    rules: &[Rule],
    names: impl Fn(&Rule) -> Option<Role>,
    takes: impl Fn(Role) -> FenceResult<bool>,
) -> FenceResult<Mask> {
    for (i, rule) in rules.iter().enumerate() {
        let bit = 1 << (i % 64);
        if bits[i / 64] & bit != 0
            && let Some(role) = names(rule)
            && !takes(role)?
        {
            bits[i / 64] &= !bit;
        }
    }
    Ok(bits)
}

/// `roles` are those of the files, if an engine gives them roles.
pub fn witnesses(
    rules: &[Rule],
    refs: &[Reference],
    roles: &BTreeMap<String, Roles>,
) -> FenceResult<(Witnesses, Evidence)> {
    let mut details = Evidence::new();
    let mut out = Witnesses::new();
    let mut seen = FxHashSet::default();
    // Chunking also handles generated policies with more than 256 selectors.
    for chunk in rules.chunks(256) {
        let mut destinations = FxHashMap::default();
        let mut sources = FxHashMap::default();
        for r in refs {
            let src = match sources.entry((&r.source, &r.lang, r.editor_guard)) {
                Entry::Occupied(known) => *known.get(),
                Entry::Vacant(new) => {
                    let bits = mask(chunk, |rule| {
                        rule.langs.contains(&r.lang)
                            && matches_posix_glob(&r.source, &rule.from)
                            && !matches_posix_glob(&r.source, &rule.except_from)
                    });
                    *new.insert(with_roles(bits, chunk, |rule| rule.from_role, |role| roles::takes_source(role, roles.get(&r.source), r.editor_guard))?)
                }
            };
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
                let dst = match destinations.entry(path) {
                    Entry::Occupied(known) => *known.get(),
                    Entry::Vacant(new) => {
                        let bits = mask(chunk, |rule| matches_posix_glob(path, &rule.to));
                        *new.insert(with_roles(bits, chunk, |rule| rule.to_role, |role| roles::takes_destination(role, roles.get(path)))?)
                    }
                };
                iterate(dst, "path", path)?;
            }
            for name in &r.externals {
                // `ns:A` is one namespace and no pattern.
                let takes = |rule: &Rule| match r.lang.as_str() {
                    "csharp" => rule.to_external.contains(name),
                    _ => matches_posix_glob(name, &rule.to_external),
                };
                iterate(mask(chunk, takes), "external", name)?;
            }
            if r.unknown || r.paths.is_empty() && r.externals.is_empty() {
                let operand = ascii(&serde_json::json!([r.site.2, r.operand]).to_string());
                let rules_mask = if r.local_only && !r.unknown {
                    mask(chunk, |rule| !rule.to.is_empty())
                } else {
                    [u64::MAX; 4]
                };
                iterate(rules_mask, "unresolved", &operand)?;
            }
        }
    }
    Ok((out, details))
}
fn yes() -> bool {
    true
}
