use crate::{
    custody::paths::{fold_key, matches_posix_glob, matches_security_glob},
    facts_types::FileFacts,
    graph::{
        LayerKey, Rule,
        clones::{Family, verify_ids},
        invalid, sha256,
    },
    resolvers::{Resolution, Sources},
    types::FenceResult,
};

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub const FILES: [&str; 4] = [
    ".goodfence/config.toml",
    ".goodfence/baseline.toml",
    ".goodfence/variants.toml",
    ".goodfence/waivers.toml",
];
pub(super) const TAG: &str = "goodfence/2";
pub struct Scan {
    pub files: Vec<FileFacts>,
    pub resolution: Resolution,
    pub families: Vec<Family>,
    pub(crate) lockfiles: Sources,
}
impl Scan {
    pub fn package(&self, p: &str) -> &str {
        self.resolution
            .suppression_packages
            .get(p)
            .map_or("", String::as_str)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub(super) enum Names {
    One(String),
    Many(Vec<String>),
}
impl Names {
    pub(super) fn values(&self) -> BTreeSet<String> {
        let names: Vec<_> = match self {
            Self::One(s) => s.split(',').collect(),
            Self::Many(v) => v.iter().map(String::as_str).collect(),
        };
        let mut values = BTreeSet::new();
        for n in names {
            let key = n.trim().to_lowercase();
            let group: &[&str] = match key.as_str() {
                "auto" | "all" => &["rust", "python", "cpp", "csharp", "jsts", "swift", "kotlin"],
                "ts" | "js" => &["jsts"],
                "c" | "c++" => &["cpp"],
                "cs" => &["csharp"],
                "rs" => &["rust"],
                "py" => &["python"],
                "mobile" => &["swift", "kotlin"],
                _ => &[&key],
            };
            values.extend(group.iter().map(|s| s.to_string()));
        }
        values
    }
}
pub(super) fn strings(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Size {
    pub(super) warn_lines: u32,
    pub(super) fail_lines: u32,
    pub(super) compression: String,
}
impl Default for Size {
    fn default() -> Self {
        Self {
            warn_lines: 1200,
            fail_lines: 2500,
            compression: "off".into(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cycles {
    pub(super) gate: Names,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Layers {
    pub(super) forbid: Vec<Rule>,
    pub(super) wgsl: crate::resolvers::Wgsl,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Locks {
    pub(super) cargo: Cargo,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Cargo {
    pub(super) enabled: bool,
    pub(super) paths: Vec<String>,
    pub(super) allow_version_change: bool,
    pub(super) allow_new_packages: bool,
    pub(super) allow_source_change: bool,
    pub(super) allow_checksum_change: bool,
    pub(super) allow_dep_edge_add: bool,
}
impl Default for Cargo {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: strings("Cargo.lock"),
            allow_version_change: false,
            allow_new_packages: false,
            allow_source_change: false,
            allow_checksum_change: false,
            allow_dep_edge_add: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub(super) schema: u32,
    pub mode: String,
    pub target: Option<String>,
    pub(super) languages: Names,
    pub(super) exclude_dirs: Vec<String>,
    pub(super) generated_globs: Vec<String>,
    pub(super) vendor_globs: Vec<String>,
    pub(super) protected_globs: Vec<String>,
    pub(super) size: Size,
    pub(super) cycles: Cycles,
    pub(super) layers: Layers,
    pub(super) lockfiles: Locks,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            schema: 1,
            mode: "team".into(),
            target: None,
            languages: Names::One("auto".into()),
            exclude_dirs: strings(
                ".git target build dist out third_party vendor node_modules .venv venv __pycache__ .next .build .gradle Pods DerivedData obj external",
            ),
            generated_globs: strings(
                "**/*.pb.h **/*.pb.cc **/*_pb2.py **/*.g.cs **/*.min.js **/build/generated/**",
            ),
            vendor_globs: vec![],
            protected_globs: vec![],
            size: Size::default(),
            cycles: Cycles {
                gate: Names::Many(strings("python rust jsts")),
            },
            layers: Layers::default(),
            lockfiles: Locks::default(),
        }
    }
}
impl Config {
    pub fn parse(data: &Sources) -> FenceResult<Self> {
        let mut cfg = read::<Self>(data, 0)?.unwrap_or_default();
        let mut ids = BTreeSet::new();
        let enabled = cfg.languages.values();
        let supported = |s: &String| {
            matches!(
                s.as_str(),
                "rust" | "python" | "cpp" | "csharp" | "jsts" | "swift" | "kotlin" | "wgsl"
            )
        };
        if cfg.schema != 1
            || !matches!(cfg.mode.as_str(), "team" | "local")
            || cfg.size.warn_lines == 0
            || cfg.size.fail_lines == 0
            || !matches!(cfg.size.compression.as_str(), "off" | "warn")
            || enabled.is_empty()
            || !enabled.iter().all(supported)
            || !cfg.cycles.gate.values().iter().all(supported)
        {
            return Err(invalid("unsupported configuration"));
        }
        cfg.wgsl().validate()?;
        for r in cfg.rules() {
            if r.id.is_empty()
                || !ids.insert(&r.id)
                || r.langs.is_empty()
                || !r.langs.iter().all(|s| enabled.contains(s))
                || r.from.is_empty()
                || r.to.is_empty() == r.to_external.is_empty()
                || r.reason.trim().is_empty()
            {
                return Err(invalid("invalid layer rule"));
            }
        }
        let mut paths = BTreeSet::new();
        cfg.lockfiles.cargo.paths.sort();
        for path in &cfg.lockfiles.cargo.paths {
            if path.split('/').any(|p| matches!(p, "" | "." | ".."))
                || path.contains(['*', '?', '[', ']', '\\'])
                || path.len() > 1024
                || fold_key(path)
                    .split('/')
                    .any(|s| matches!(s, ".git" | ".goodfence"))
                || !paths.insert(fold_key(path))
                || path.rsplit('/').next() != Some("Cargo.lock")
            {
                return Err(invalid("invalid lockfile path"));
            }
        }
        if !(1..=16).contains(&paths.len()) {
            return Err(invalid("expected 1 to 16 Cargo lockfile paths"));
        }
        Ok(cfg)
    }
    pub fn wgsl(&self) -> &crate::resolvers::Wgsl {
        &self.layers.wgsl
    }
    pub fn rules(&self) -> &[Rule] {
        &self.layers.forbid
    }
    pub fn languages(&self) -> BTreeSet<String> {
        self.languages.values()
    }
    pub fn includes(&self, p: &str) -> bool {
        !p.starts_with(".goodfence/")
            && !p.split('/').any(|d| self.exclude_dirs.iter().any(|x| x == d))
            && !matches_posix_glob(p, &self.generated_globs)
            && !matches_posix_glob(p, &self.vendor_globs)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Limits {
    pub(super) warn_lines: Option<u32>,
    pub(super) hard_fail_lines: Option<u32>,
}
#[derive(Clone, PartialEq, Eq, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cycle {
    pub(super) modules: usize,
    pub(super) in_cycle: usize,
    pub(super) acyclic: Vec<String>,
    pub(super) cyclic: Option<Vec<String>>,
}
#[derive(Clone, PartialEq, Eq, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Baseline {
    pub(super) schema: u32,
    pub(super) detector: String,
    #[serde(default)]
    pub(super) limits: Limits,
    #[serde(default)]
    pub(super) clone_family: Vec<Family>,
    #[serde(default)]
    pub(super) cycles: BTreeMap<String, Cycle>,
    #[serde(default)]
    pub(super) suppressions: BTreeMap<String, usize>,
    #[serde(default)]
    pub(super) layer_edge: Vec<LayerKey>,
}
#[derive(Clone, PartialEq, Eq, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Variant {
    pub(super) tokens: u64,
    pub(super) members: Vec<String>,
    pub(super) reason: String,
    pub(super) parity: String,
    pub(super) signed: Option<String>,
}
#[derive(Deserialize)]
pub(super) struct Variants {
    pub(super) schema: u32,
    pub(super) detector: Option<String>,
    #[serde(default)]
    pub(super) variant: Vec<Variant>,
}
pub(super) fn wildcard() -> String {
    "*".into()
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub(super) struct Waiver {
    pub(super) id: String,
    pub(super) rule: String,
    pub(super) reason: String,
    pub(super) expires: String,
    #[serde(default = "wildcard")]
    pub(super) symbol: String,
}
#[derive(Deserialize)]
pub(super) struct Waivers {
    #[serde(default)]
    pub(super) waiver: Vec<Waiver>,
}
#[derive(Clone)]
pub struct Policy {
    pub config: Config,
    pub digest: String,
    pub baseline_bytes: Vec<u8>,
    pub(super) baseline: Baseline,
    pub(super) variants: Vec<Variant>,
    pub(super) waivers: Vec<Waiver>,
}
pub(super) fn read<T: serde::de::DeserializeOwned>(data: &Sources, i: usize) -> FenceResult<Option<T>> {
    data.get(FILES[i])
        .map(|bytes| {
            let raw = str::from_utf8(bytes).map_err(|_| invalid("policy must be UTF-8"))?;
            toml::from_str(raw).map_err(|e| invalid(format!("{}: {e}", FILES[i])))
        })
        .transpose()
}
pub fn date(s: &str) -> FenceResult<&str> {
    let d = s
        .parse::<toml::value::Datetime>()
        .map_err(|_| invalid("expected YYYY-MM-DD"))?;
    if s.len() != 10 || d.date.is_none_or(|v| v.year == 0) || d.to_string() != s {
        return Err(invalid("invalid as-of date"));
    }
    Ok(s)
}
pub fn guarded(p: &str, protected: &[String], deny: &[String], locks: &[String]) -> bool {
    matches_security_glob(p, protected)
        || matches_security_glob(p, deny)
        || locks.iter().any(|s| fold_key(p) == fold_key(s))
}

impl Policy {
    pub fn load(data: &Sources) -> FenceResult<Self> {
        let config = Config::parse(data)?;
        let baseline = read::<Baseline>(data, 1)?.ok_or_else(|| invalid("missing baseline"))?;
        if baseline.schema != 1 || baseline.detector != TAG {
            return Err(invalid("native authority requires goodfence/2"));
        }
        verify_ids(&baseline.clone_family)?;
        let mut ids = BTreeSet::new();
        if baseline.clone_family.iter().any(|f| !ids.insert(&f.id))
            || baseline.layer_edge.iter().collect::<BTreeSet<_>>().len() != baseline.layer_edge.len()
        {
            return Err(invalid("duplicate baseline rows"));
        }
        for e in &baseline.layer_edge {
            if !config
                .rules()
                .iter()
                .any(|r| r.id == e.rule && r.langs.contains(&e.lang))
                || !matches!(e.kind.as_str(), "path" | "external" | "unresolved")
            {
                return Err(invalid("orphan or invalid layer edge"));
            }
        }
        let variants = if let Some(v) = read::<Variants>(data, 2)? {
            if v.schema != 1
                || (!v.variant.is_empty() || v.detector.is_some()) && v.detector.as_deref() != Some(TAG)
                || v.variant.iter().any(|r| {
                    r.tokens == 0
                        || r.members.len() < 2
                        || r.reason.trim().is_empty()
                        || r.parity.trim().is_empty()
                        || r.members.iter().any(|s| s.trim().is_empty())
                })
            {
                return Err(invalid("invalid variant policy"));
            }
            v.variant
        } else {
            vec![]
        };
        let mut waivers = read::<Waivers>(data, 3)?.map(|v| v.waiver).unwrap_or_default();
        let mut seen = BTreeSet::new();
        for w in &mut waivers {
            for s in [
                &mut w.id,
                &mut w.rule,
                &mut w.reason,
                &mut w.symbol,
                &mut w.expires,
            ] {
                *s = s.trim().into();
                if s.is_empty() {
                    return Err(invalid("empty waiver field"));
                }
            }
            date(&w.expires)?;
            if !seen.insert(w.id.clone()) {
                return Err(invalid("duplicate waiver"));
            }
            if w.rule.starts_with("goodfence-layer-") {
                let [id, lang, source, kind, target] = serde_json::from_str::<[String; 5]>(&w.symbol)
                    .map_err(|_| invalid("invalid layer waiver"))?;
                let edge = LayerKey {
                    rule: id,
                    lang,
                    source,
                    kind,
                    target,
                };
                if edge.symbol() != w.symbol
                    || baseline.layer_edge.contains(&edge)
                    || !config
                        .rules()
                        .iter()
                        .any(|r| r.id == edge.rule && r.waivable && r.langs.contains(&edge.lang))
                    || (edge.kind == "unresolved") != (w.rule == "goodfence-layer-unresolved")
                {
                    return Err(invalid("invalid layer waiver"));
                }
            }
        }
        let mut bytes = Vec::new();
        for path in FILES {
            bytes.extend(path.as_bytes());
            bytes.push(0);
            if let Some(content) = data.get(path) {
                bytes.extend(format!("PRESENT:{}:", content.len()).bytes());
                bytes.extend(content);
            } else {
                bytes.extend(b"ABSENT");
            }
            bytes.push(0);
        }
        Ok(Self {
            config,
            baseline,
            baseline_bytes: data[FILES[1]].clone(),
            variants,
            waivers,
            digest: sha256(&bytes),
        })
    }
    pub(super) fn limits(&self) -> [u32; 2] {
        let limits = &self.baseline.limits;
        [
            limits
                .warn_lines
                .filter(|&x| x > 0)
                .unwrap_or(self.config.size.warn_lines),
            limits
                .hard_fail_lines
                .filter(|&x| x > 0)
                .unwrap_or(self.config.size.fail_lines),
        ]
    }
}
