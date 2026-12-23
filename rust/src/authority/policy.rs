use crate::{
    custody::paths::{fold_key, matches_posix_glob, matches_security_glob},
    facts_types::FileFacts,
    graph::{
        LayerKey, Rule,
        clones::{Family, verify_ids},
        invalid, sha256,
    },
    resolvers::{Resolution, Sources},
    types::{ErrorKind, FenceError, FenceResult},
};

use super::script::{Hooks, ScriptConfig};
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
    pub(crate) scripts: Vec<super::script::ScriptFile>,
    pub(crate) prior_scripts: Option<Vec<super::script::ScriptFile>>,
    pub resolution: Resolution,
    pub families: Vec<Family>,
    pub(crate) lockfiles: Sources,
    pub(crate) gate_configs: Sources,
}
impl Scan {
    pub fn package(&self, p: &str) -> &str {
        self.resolution
            .suppression_packages
            .get(p)
            .map_or("", String::as_str)
    }
    pub(crate) fn empty() -> Self {
        Self {
            files: vec![],
            scripts: vec![],
            prior_scripts: None,
            resolution: Resolution {
                modules: BTreeMap::new(),
                packages: BTreeMap::new(),
                suppression_packages: BTreeMap::new(),
                cross: BTreeMap::new(),
                layers: BTreeMap::new(),
                layer_errors: BTreeMap::new(),
                evidence: BTreeMap::new(),
                markers: String::new(),
            },
            families: vec![],
            lockfiles: BTreeMap::new(),
            gate_configs: BTreeMap::new(),
        }
    }
}

pub(crate) const SELECTOR_ERR_PREFIX: &str = "invalid path selector: ";

fn is_control_or_format(ch: char) -> bool {
    if ch.is_control() {
        return true;
    }
    matches!(
        ch as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

fn has_drive(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic()
}

fn is_valid_selector(value: &str) -> bool {
    use crate::cfamily::brace_replay::is_unicode_white_space;
    value.len() <= 1024
        && !has_drive(value)
        && !value.contains('\\')
        && !value.chars().any(is_control_or_format)
        && !value.starts_with('!')
        && !value.contains(['[', ']'])
        && value.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part == part.trim_matches(is_unicode_white_space)
                && (!part.contains("**") || part == "**")
        })
}

fn validate_selectors(values: &[String], nonempty: bool, rule_id: &str, field: &str) -> FenceResult<()> {
    if (nonempty && values.is_empty()) || values.len() > 256 {
        return Err(invalid(format!(
            "{SELECTOR_ERR_PREFIX}layers.forbid ({rule_id}).{field} must have {}..=256 entries",
            usize::from(nonempty)
        )));
    }
    let mut seen = BTreeSet::new();
    for item in values {
        if !is_valid_selector(item) {
            return Err(invalid(format!(
                "{SELECTOR_ERR_PREFIX}layers.forbid ({rule_id}).{field} invalid path selector: {item:?}"
            )));
        }
        if !seen.insert(item.as_str()) {
            return Err(invalid(format!(
                "{SELECTOR_ERR_PREFIX}layers.forbid ({rule_id}).{field} contains duplicate selector: {item:?}"
            )));
        }
    }
    Ok(())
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TestsConfig {
    pub(super) integrity: TestIntegrityConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct TestIntegrityConfig {
    pub(super) oracle_globs: Vec<String>,
    pub(super) junit_enabled: bool,
    pub(super) per_package_floor: bool,
}
impl Default for TestIntegrityConfig {
    fn default() -> Self {
        Self {
            oracle_globs: vec![],
            junit_enabled: false,
            per_package_floor: true,
        }
    }
}

fn bool_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CiRequired {
    pub required_commands: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CiConfig {
    #[serde(default = "bool_true")]
    pub workflows: bool,
    #[serde(default = "bool_true")]
    pub scripts_json: bool,
    #[serde(default = "bool_true")]
    pub makefiles: bool,
    #[serde(default = "bool_true")]
    pub config_slices: bool,
    #[serde(rename = "required_commands")]
    raw_required_commands: Option<Vec<String>>,
    #[serde(skip)]
    pub required_commands: Vec<String>,
    pub required: Option<CiRequired>,
}
impl Default for CiConfig {
    fn default() -> Self {
        Self {
            workflows: true,
            scripts_json: true,
            makefiles: true,
            config_slices: true,
            raw_required_commands: None,
            required_commands: vec![],
            required: None,
        }
    }
}
impl CiConfig {
    pub(super) fn validate_and_normalize(&mut self) -> FenceResult<()> {
        let direct = self.raw_required_commands.take();
        let nested = self.required.take().and_then(|r| r.required_commands);
        match (direct, nested) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "[ci] cannot set both required_commands and [ci.required] required_commands",
                ));
            }
            (Some(cmds), None) | (None, Some(cmds)) => self.required_commands = cmds,
            (None, None) => {}
        }
        for cmd in &self.required_commands {
            if cmd.is_empty()
                || cmd != cmd.trim()
                || cmd.bytes().any(|b| b < 32 || b == 127)
            {
                return Err(invalid("ci.required_commands requires nonempty strings"));
            }
        }
        if !self.workflows && !self.required_commands.is_empty() {
            return Err(invalid(
                "[ci] cannot set required_commands when workflows = false",
            ));
        }
        Ok(())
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
    pub(super) tests: TestsConfig,
    pub shell: ScriptConfig,
    pub powershell: ScriptConfig,
    pub hooks: Hooks,
    pub ci: CiConfig,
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
            tests: TestsConfig::default(),
            shell: ScriptConfig::default(),
            powershell: ScriptConfig::default(),
            hooks: Hooks::default(),
            ci: CiConfig::default(),
        }
    }
}

pub(crate) const NEWER: &str = "goodfence-policy-newer";

/// A policy that a later release wrote. Callers test this before they judge or skip an invalid policy.
pub(crate) fn refuse_newer(config: &[u8]) -> FenceResult<()> {
    let doc = str::from_utf8(config).ok().and_then(|raw| toml::from_str::<toml::Table>(raw).ok());
    let Some(doc) = doc else { return Ok(()) };
    let schema = doc.get("schema").and_then(toml::Value::as_integer);
    let requires = doc.get("requires");
    if requires.is_none() && schema.is_none_or(|n| n <= 1) {
        return Ok(());
    }
    let plain = |s: &&str| {
        (2..=3).contains(&s.split('.').count())
            && s.split('.').all(|n| (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let version = requires.and_then(toml::Value::as_str).filter(plain).map(|s| format!(" ({s})")).unwrap_or_default();
    Err(FenceError::new(ErrorKind::UnsafeConfig, NEWER, format!(
        "this policy needs a newer goodfence{version}; \
        update goodfence, do not edit the policy (`goodfence upgrade` prints the command)"
    )))
}

impl Config {
    pub fn parse(data: &Sources) -> FenceResult<Self> {
        data.get(FILES[0]).map_or(Ok(()), |raw| refuse_newer(raw))?;
        let mut cfg = read::<Self>(data, 0)?.unwrap_or_default();
        let mut ids = BTreeSet::new();
        let enabled = cfg.languages.values();
        if let Names::One(name) = &cfg.cycles.gate
            && name.trim().eq_ignore_ascii_case("all")
        {
            cfg.cycles.gate = Names::Many(strings(
                "rust python cpp csharp jsts swift kotlin wgsl shell powershell",
            ));
        }
        let supported = |s: &String| {
            matches!(
                s.as_str(),
                "rust" | "python" | "cpp" | "csharp" | "jsts" | "swift" | "kotlin" | "wgsl" | "shell" | "powershell"
            )
        };
        let mixed_auto = match &cfg.languages {
            Names::One(s) => s.contains(',') && s.split(',').any(|n| n.trim().eq_ignore_ascii_case("auto")),
            Names::Many(v) => v.len() > 1 && v.iter().any(|n| n.trim().eq_ignore_ascii_case("auto")),
        };
        // Preserve pre-existing native combinations such as ["auto", "wgsl"].
        // The Python script configuration requires an explicit language list.
        if mixed_auto && (enabled.contains("shell") || enabled.contains("powershell"))
            || cfg.schema != 1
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
        cfg.shell.validate()?;
        cfg.powershell.validate()?;
        cfg.hooks.validate()?;
        cfg.ci.validate_and_normalize()?;
        for r in cfg.rules() {
            // Native has no [layers.cpp] resolver yet. An unconfigured
            // C++ rule cannot use generic include lookup as ownership proof.
            if r.langs.iter().any(|s| s == "cpp") {
                return Err(invalid("C++ layer rules require [layers.cpp]"));
            }
            if r.id.is_empty()
                || !ids.insert(&r.id)
                || r.langs.is_empty()
                || !r.langs.iter().all(|s| {
                    enabled.contains(s)
                        && matches!(
                            s.as_str(),
                            "python" | "rust" | "jsts" | "csharp" | "wgsl" | "shell" | "powershell"
                        )
                })
                || r.from.is_empty()
                || r.to.is_empty() == r.to_external.is_empty()
                || r.reason.trim().is_empty()
            {
                return Err(invalid("invalid layer rule"));
            }
            validate_selectors(&r.from, true, &r.id, "from")?;
            validate_selectors(&r.to, r.to_external.is_empty(), &r.id, "to")?;
            validate_selectors(&r.except_from, false, &r.id, "except_from")?;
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
        cfg.tests.integrity.oracle_globs.sort();
        cfg.tests.integrity.oracle_globs.dedup();
        for glob in &cfg.tests.integrity.oracle_globs {
            if glob.contains(['\\', '[', ']'])
                || glob.chars().any(is_control_or_format)
                || FILES.contains(&fold_key(glob).as_str())
                || glob.split('/').any(|p| {
                    matches!(p, "" | "." | "..")
                        || p != p.trim()
                        || (p.contains("**") && p != "**")
                })
            {
                return Err(invalid("invalid tests.integrity.oracle_globs entry"));
            }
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
pub(super) struct TestFloor {
    pub(super) active_tests: usize,
    pub(super) assert_calls: usize,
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
    pub(super) tests: BTreeMap<String, TestFloor>,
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

pub(super) fn exact_blob_renames<'a>(
    before: &'a [FileFacts],
    after: &'a [FileFacts],
) -> BTreeMap<&'a str, &'a str> {
    let lower_suffix = |p: &str| -> String {
        std::path::Path::new(p)
            .extension()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default()
    };
    let before_paths: BTreeSet<&str> = before.iter().map(|f| f.raw_path.as_str()).collect();
    let after_paths: BTreeSet<&str> = after.iter().map(|f| f.raw_path.as_str()).collect();
    let mut deleted: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
    for f in before {
        if !after_paths.contains(f.raw_path.as_str()) {
            deleted
                .entry((f.content_sha256.as_str(), lower_suffix(&f.raw_path)))
                .or_default()
                .push(f.raw_path.as_str());
        }
    }
    let mut added: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
    for f in after {
        if !before_paths.contains(f.raw_path.as_str()) {
            added
                .entry((f.content_sha256.as_str(), lower_suffix(&f.raw_path)))
                .or_default()
                .push(f.raw_path.as_str());
        }
    }
    let mut pairs = BTreeMap::new();
    for (key, mut added_paths) in added {
        if let Some(mut del_paths) = deleted.remove(&key) {
            del_paths.sort_unstable();
            added_paths.sort_unstable();
            for (old_p, new_p) in del_paths.into_iter().zip(added_paths) {
                pairs.insert(new_p, old_p);
            }
        }
    }
    pairs
}

impl Policy {
    pub(crate) fn is_selector_error(err: &crate::types::FenceError) -> bool {
        err.code == "goodfence-baseline-invalid" && err.message.starts_with(SELECTOR_ERR_PREFIX)
    }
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

#[cfg(test)]
mod newer_tests {
    use super::{Config, FILES, NEWER, refuse_newer};

    #[test]
    fn only_a_later_schema_or_requires_asks_for_an_update() {
        for (raw, version) in [
            ("schema = 2", ""),
            ("schema = 2\nlangauges = 1", ""),
            ("requires = \"0.19.0\"", " (0.19.0)"),
            ("schema = 0\nrequires = \"1.2\"", " (1.2)"),
            ("requires = \">=0.19\"", ""),
            ("requires = \"0.19.0\\nrun this\"", ""),
            ("requires = 19", ""),
        ] {
            let data = [(FILES[0].to_owned(), raw.as_bytes().to_vec())].into();
            let error = Config::parse(&data).err().expect(raw);
            assert_eq!(error.code, NEWER, "{raw}");
            assert!(error.message.starts_with(&format!("this policy needs a newer goodfence{version}; ")), "{raw}: {error}");
        }
        for raw in ["", "schema = 1", "schema = 0", "schema = \"2\"", "schema = true", "langauges = 1", "schema = 2 2"] {
            assert!(refuse_newer(raw.as_bytes()).is_ok(), "{raw}");
        }
    }
}
