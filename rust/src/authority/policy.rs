use crate::borders::{PyText, is_space};
use crate::{
    custody::paths::{fold_key, matches_posix_glob},
    facts_types::FileFacts,
    graph::{
        LayerKey, Rule,
        clones::{Family, verify_ids},
        invalid, sha256,
    },
    policy_values::{self as values, refuse, refuse_in},
    resolvers::{Resolution, Sources, is_native},
    types::{ErrorKind, FenceError, FenceResult},
};

use super::layers::{Layers, cpp::UNPAIRED};
use super::script::{Hooks, ScriptConfig};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub use crate::policy_values::FILES;
pub(super) const TAG: &str = "goodfence/2";
pub struct Scan {
    pub files: Vec<FileFacts>,
    pub(crate) scripts: Vec<super::script::ScriptFile>,
    pub(crate) prior_scripts: Option<Vec<super::script::ScriptFile>>,
    /// Lines on the target of the files that are over the limit now. An oversized file without an entry is new.
    pub(crate) prior_lines: BTreeMap<String, u32>,
    pub resolution: Resolution,
    pub families: Vec<Family>,
    pub(crate) lockfiles: Sources,
    /// Lockfiles that are too large to read, each with what tells whether it changed.
    pub(crate) large_lockfiles: BTreeMap<String, [u8; 32]>,
    /// Where the policy names a lockfile and the disk has something else, such as a folder.
    pub(crate) not_lockfiles: BTreeSet<String>,
    pub(crate) gate_configs: Sources,
    pub(crate) paths: Vec<String>,
}
impl Scan {
    pub fn package(&self, p: &str) -> &str {
        self.resolution
            .suppression_packages
            .get(p)
            .map_or("", String::as_str)
    }
    /// Whether this target had the forbidden import `key` of the `change` as often in the file `from`.
    pub(crate) fn had_import(&self, change: &Self, key: &LayerKey, from: &str) -> bool {
        let count = |scan: &Self, source: &str| scan.resolution.layers.get(&LayerKey { source: source.into(), ..key.clone() }).map_or(0, BTreeSet::len);
        key.kind != "unresolved" && (1..=count(self, from)).contains(&count(change, &key.source))
    }
    pub(crate) fn empty() -> Self {
        Self {
            files: vec![],
            scripts: vec![],
            prior_scripts: None,
            prior_lines: BTreeMap::new(),
            large_lockfiles: BTreeMap::new(),
            not_lockfiles: BTreeSet::new(),
            resolution: Resolution::default(),
            families: vec![],
            lockfiles: BTreeMap::new(),
            gate_configs: BTreeMap::new(),
            paths: vec![],
        }
    }
}

// Python reports this one as a configuration error (exit 2) although it is in [layers].
const MOBILE_LAYERS: &str = "layer rules do not support Swift or Kotlin";

fn wrong(mut err: FenceError) -> FenceError {
    err.kind = ErrorKind::InvalidPolicy;
    err
}

/// Where there are no settings, `migrate` has nothing to begin with and refuses. Those of one clone go into no commit.
pub(crate) fn no_baseline(has_settings: bool, is_local: bool) -> String {
    let way = match (has_settings, is_local) {
        (_, true) => "a person runs `goodfence migrate --write` at a terminal",
        (true, _) => "run `goodfence migrate --write`, then commit it",
        (false, _) => "run `goodfence init`",
    };
    format!("{}: missing baseline; {way}", FILES[1])
}

pub(crate) const OLDER_LOCAL: &str = "`mode = \"local\"` in a policy of version 1: a person runs `goodfence migrate --write` at a terminal, which makes version 2 of it";
/// What CI says about it when the target branch has one.
pub(crate) const OLDER_LOCAL_JUDGED: &str = "Old private policy, judged as before. To update: a person runs `goodfence migrate --write` at a terminal and commits the result.";

/// What the summary of a check and `doctor` say about settings that a later release will not judge any more.
pub(crate) const OLDER_SETTINGS: &str = "The settings in .goodfence/ are of version 1 and count as before. For its owner: `goodfence migrate --write` makes version 2 of them, in a change of its own.";

/// The policy asks for something that this program does not do, so it cannot decide: exit 2.
pub(crate) fn not_carried_out(why: String) -> FenceError {
    FenceError::new(ErrorKind::UnsupportedOnPlatform, "goodfence-unsupported-native", why)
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
        let mut found = BTreeSet::new();
        for name in names {
            let group: &[&str] = if name.py_trim().eq_ignore_ascii_case("auto") {
                &["rust", "python", "cpp", "csharp", "jsts", "swift", "kotlin"]
            } else {
                values::language(name).unwrap_or_default()
            };
            found.extend(group.iter().map(|s| s.to_string()));
        }
        found
    }
}
pub(super) fn strings(s: &str) -> Vec<String> {
    s.split(is_space).filter(|w| !w.is_empty()).map(String::from).collect()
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
#[serde(default, deny_unknown_fields)]
pub(super) struct Cycles {
    pub(super) gate: Names,
}
impl Default for Cycles {
    fn default() -> Self {
        Self { gate: Names::Many(strings("python rust jsts")) }
    }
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
                return Err(refuse("ci.required_commands", "is also set in [ci.required]", "keep one of the two lists"));
            }
            (Some(cmds), None) | (None, Some(cmds)) => self.required_commands = cmds,
            (None, None) => {}
        }
        values::list("ci.required_commands", &self.required_commands, false, values::text)?;
        if !self.workflows && !self.required_commands.is_empty() {
            return Err(refuse(
                "ci.required_commands",
                "has no effect with `workflows = false`",
                "remove `workflows = false`, or remove the commands",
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
            cycles: Cycles::default(),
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

/// How a message says that this program does not know a name. A later release may know it.
const UNKNOWN: [&str; 4] = [": unknown field", ": unknown variant", ": unknown language", "\" is not known"];

/// A name in the policy of the target may be a rule of a later release. Whoever takes it out may take out that rule, so
/// this is no mistake that a change may repair. The program cannot decide, and says so.
fn unknown_on_target(err: FenceError) -> FenceError {
    if err.code == NEWER || !UNKNOWN.iter().any(|words| err.message.contains(words)) {
        return err;
    }
    let message = format!(
        "{}. This is on the target branch, and a newer goodfence may know it: update the goodfence that runs in CI and try \
         again (`goodfence upgrade` prints the command). If it is a spelling mistake, the owner checks that only this word \
         changes and merges that one change by an exception from this check. Code comes afterwards, through the normal check",
        err.message
    );
    FenceError::new(ErrorKind::UnsafeConfig, NEWER, message)
}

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
    /// Every command reads config.toml here. What comes back is valid, and this program carries out all of it.
    pub fn parse(data: &Sources) -> FenceResult<Self> {
        data.get(FILES[0]).map_or(Ok(()), |raw| refuse_newer(raw))?;
        let err = match read::<Self>(data, 0).and_then(|cfg| cfg.unwrap_or_default().validated()) {
            Ok(cfg) => return Ok(cfg),
            Err(err) => err,
        };
        let raw = data.get(FILES[0]).and_then(|raw| str::from_utf8(raw).ok()).filter(|raw| !raw.starts_with(BOM));
        let Some(mut doc) = raw.and_then(|raw| toml::from_str::<toml::Table>(raw).ok()) else {
            return Err(wrong(err));
        };
        // As in Python, a mistake in one of these sections is a configuration error (exit 2)
        // and a mistake anywhere else is a finding (exit 1).
        for section in ["shell", "powershell", "hooks", "ci", "tests"] {
            doc.remove(section);
        }
        let rest = doc.try_into::<Self>().is_ok_and(|cfg| cfg.validated().is_ok());
        let undecided = rest || err.message.contains(MOBILE_LAYERS) || UNPAIRED.iter().any(|why| err.message.contains(why));
        Err(if undecided { err } else { wrong(err) })
    }

    fn of_target(data: &Sources) -> FenceResult<Self> {
        Self::parse(data).map_err(unknown_on_target)
    }

    fn validated(self) -> FenceResult<Self> {
        let mut cfg = self;
        if cfg.schema != 1 {
            return Err(refuse("schema", format!("{} is not known", cfg.schema), "write `schema = 1`"));
        }
        if !matches!(cfg.mode.as_str(), "team" | "local") {
            return Err(refuse("mode", format!("{:?} is not known", cfg.mode), "write \"team\""));
        }
        if cfg.target.as_ref().is_some_and(|t| t.py_trim().is_empty()) {
            return Err(refuse("target", "must be a non-empty string", "write the branch that you merge into, such as \"origin/main\""));
        }
        // Python ignores empty names, reads an empty list as "auto" and scans Swift and Kotlin together.
        let mut named: Vec<String> = match &cfg.languages {
            Names::One(s) => s.split(',').map(str::to_owned).collect(),
            Names::Many(v) => v.clone(),
        };
        named.retain(|n| !n.py_trim().is_empty());
        values::languages("languages", &named, Some("auto"))?;
        if named.iter().any(|n| matches!(n.py_trim().to_lowercase().as_str(), "swift" | "kotlin")) {
            named.push("mobile".into());
        }
        let auto = named.iter().any(|n| n.py_trim().eq_ignore_ascii_case("auto"));
        let mixed_auto = auto && named.len() > 1;
        cfg.languages = if named.is_empty() { Names::One("auto".into()) } else { Names::Many(named) };
        let enabled = cfg.languages.values();
        // Preserve pre-existing native combinations such as ["auto", "wgsl"].
        // The Python script configuration requires an explicit language list.
        if mixed_auto && (enabled.contains("shell") || enabled.contains("powershell")) {
            return Err(refuse("languages", "\"auto\" cannot stand beside shell or powershell", "write every language by name"));
        }
        match &cfg.cycles.gate {
            Names::One(name) if name.py_trim().eq_ignore_ascii_case("all") => {
                let mut all = strings("rust python cpp csharp jsts swift kotlin wgsl shell powershell");
                all.extend(strings("hlsl gdshader"));
                cfg.cycles.gate = Names::Many(all);
            }
            Names::One(name) => {
                return Err(refuse("cycles.gate", format!("{name:?} is not \"all\" and not a list"), "write a list such as [\"python\", \"rust\"]"));
            }
            Names::Many(names) => values::languages("cycles.gate", names, None)?,
        }
        for (key, limit) in [("size.warn_lines", cfg.size.warn_lines), ("size.fail_lines", cfg.size.fail_lines)] {
            if limit == 0 {
                return Err(refuse(key, "0 is no limit", "write a number above 0, or leave the key out"));
            }
        }
        if !matches!(cfg.size.compression.as_str(), "off" | "warn" | "fail") {
            return Err(refuse("size.compression", format!("{:?} is not known", cfg.size.compression), "write \"off\", \"warn\" or \"fail\""));
        }
        values::list("exclude_dirs", &cfg.exclude_dirs, false, values::folder_name)?;
        values::list("protected_globs", &cfg.protected_globs, false, values::pattern)?;
        // The matcher ignores `./` in front of these two and `/` behind them.
        let loose = |key: &str, glob: &str| values::pattern(key, glob.trim_start_matches("./").trim_end_matches('/'));
        values::list("generated_globs", &cfg.generated_globs, false, loose)?;
        values::list("vendor_globs", &cfg.vendor_globs, false, loose)?;
        cfg.layers.validate()?;
        cfg.shell.validate("shell")?;
        cfg.powershell.validate("powershell")?;
        cfg.hooks.validate()?;
        cfg.ci.validate_and_normalize()?;
        let mut ids = BTreeSet::new();
        for r in cfg.rules() {
            let key = |field: &str| format!("layers.forbid ({}).{field}", r.id);
            if !values::is_id(&r.id) {
                return Err(refuse("layers.forbid.id", format!("{:?} is no rule name", r.id), "use a-z, 0-9 and `-`, a letter first, at most 64"));
            }
            if !ids.insert(&r.id) {
                return Err(refuse("layers.forbid.id", format!("two rules have the name {:?}", r.id), "rename one of them"));
            }
            values::languages(&key("langs"), &r.langs, None)?;
            if r.langs.iter().any(|s| matches!(s.as_str(), "swift" | "kotlin")) {
                return Err(refuse(&key("langs"), MOBILE_LAYERS, "remove them from `langs`"));
            }
            let known = ["python", "rust", "jsts", "csharp", "wgsl", "shell", "powershell"];
            if let Some(lang) = r.langs.iter().find(|s| !known.contains(&s.as_str()) && !is_native(s)) {
                return Err(refuse(&key("langs"), format!("{lang:?} is a short form"), "write the full name, such as \"python\" or \"jsts\""));
            }
            if let Some(lang) = r.langs.iter().find(|s| !enabled.contains(*s)) {
                return Err(refuse(&key("langs"), format!("{lang:?} is not scanned"), "add it to `languages`, or remove it here"));
            }
            for (field, values) in [("langs", &r.langs), ("from", &r.from)] {
                if values.is_empty() {
                    return Err(refuse(&key(field), "is empty", "name at least one"));
                }
            }
            if r.to.is_empty() == r.to_external.is_empty() {
                return Err(refuse(&key("to"), "needs exactly one of `to` and `to_external`", "fill one of the two and remove the other"));
            }
            for (field, list) in [("from", &r.from), ("to", &r.to), ("except_from", &r.except_from), ("to_external", &r.to_external)] {
                if list.len() > 256 {
                    return Err(refuse(&key(field), format!("has {} entries, at most 256 are read", list.len()), "join some of them"));
                }
            }
            for (field, list) in [("from", &r.from), ("to", &r.to), ("except_from", &r.except_from)] {
                values::list(&key(field), list, true, values::selector)?;
            }
            for lang in &r.langs {
                values::list(&key("to_external"), &r.to_external, true, |key, name| Layers::external(key, lang, name))?;
            }
            values::text(&key("reason"), r.reason.py_trim())?;
        }
        cfg.lockfiles.cargo.paths.sort();
        let paths = &cfg.lockfiles.cargo.paths;
        const LOCKS: &str = "lockfiles.cargo.paths";
        values::list(LOCKS, paths, true, |key, path| {
            values::path(key, path)?;
            if path.rsplit('/').next() == Some("Cargo.lock") {
                return Ok(());
            }
            Err(refuse(key, format!("{path:?} is no Cargo.lock"), "write the path of a file with the name `Cargo.lock`"))
        })?;
        if paths.iter().map(|path| fold_key(path)).collect::<BTreeSet<_>>().len() != paths.len() {
            return Err(refuse(LOCKS, "names one file twice, in two spellings", "remove one of them"));
        }
        if !(1..=16).contains(&paths.len()) {
            return Err(refuse(LOCKS, format!("has {} entries", paths.len()), "name 1 to 16 files, or leave the key out"));
        }
        let oracles = &mut cfg.tests.integrity.oracle_globs;
        oracles.sort();
        oracles.dedup();
        values::list("tests.integrity.oracle_globs", oracles, false, values::selector)?;
        Ok(cfg)
    }
    pub fn layers(&self) -> &Layers {
        &self.layers
    }
    pub(crate) fn compression(&self) -> &str {
        &self.size.compression
    }
    pub fn rules(&self) -> &[Rule] {
        &self.layers.forbid
    }
    pub(crate) fn size_fail_lines(&self) -> u32 {
        self.size.fail_lines
    }
    pub fn languages(&self) -> BTreeSet<String> {
        self.languages.values()
    }
    /// Whether the policy leaves out every folder of this name.
    pub fn excludes_dir(&self, name: &str) -> bool {
        self.exclude_dirs.iter().any(|dir| dir == name)
    }
    /// Whether no file below this folder counts, whatever its name is.
    pub(crate) fn excludes_folder(&self, path: &str) -> bool {
        let folders = || path.match_indices('/').map(|(end, _)| &path[..end]).chain([path]);
        let whole = |glob: &String| glob.strip_suffix("/**").is_some_and(|glob| {
            let glob = [glob.to_owned()];
            folders().any(|folder| matches_posix_glob(folder, &glob))
        });
        path.split('/').any(|dir| self.excludes_dir(dir)) || self.generated_globs.iter().chain(&self.vendor_globs).any(whole)
    }
    pub fn includes(&self, p: &str) -> bool {
        !p.starts_with(".goodfence/")
            && !p.split('/').any(|dir| self.excludes_dir(dir))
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub(super) struct Waiver {
    pub(super) id: String,
    pub(super) rule: String,
    pub(super) reason: String,
    pub(super) expires: String,
    #[serde(default = "wildcard")]
    pub(super) symbol: String,
}

impl Waiver {
    pub(super) fn covers(&self, rule: &str, symbol: &str) -> bool {
        self.rule == rule && (self.symbol == "*" || self.symbol == symbol)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Waivers {
    pub(super) schema: Option<u32>,
    #[serde(default)]
    pub(super) waiver: Vec<Waiver>,
}
#[derive(Deserialize)]
struct VariantsCompat {
    schema: u32,
    detector: Option<String>,
    #[serde(default)]
    variant: Vec<Variant>,
}
#[derive(Deserialize)]
struct WaiverCompat {
    id: String,
    rule: String,
    reason: String,
    expires: String,
    #[serde(default = "wildcard")]
    symbol: String,
}
impl From<WaiverCompat> for Waiver {
    fn from(w: WaiverCompat) -> Self {
        Self { id: w.id, rule: w.rule, reason: w.reason, expires: w.expires, symbol: w.symbol }
    }
}
#[derive(Deserialize)]
struct WaiversCompat {
    #[serde(default)]
    waiver: Vec<WaiverCompat>,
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
/// The counting before [`TAG`].
const OLDER: &str = "goodfence/1";
const BOM: char = '\u{feff}';

/// The place and the reason of a TOML error, on one line that is safe to print.
pub(crate) fn syntax(file: &str, raw: &str, err: &toml::de::Error) -> FenceError {
    let at = err.span().map_or(0, |span| span.start.min(raw.len()));
    let line = raw.as_bytes()[..at].iter().filter(|&&b| b == b'\n').count() + 1;
    let reason = err.message().py_trim().replace('\n', " ");
    let reason: String = reason.chars().map(|c| if values::is_control_or_format(c) { '\u{fffd}' } else { c }).collect();
    // The name of a type says nothing to somebody who writes a policy.
    let reason = ["usize", "u64", "u32"].into_iter().fold(reason, |text, kind| {
        text.strip_suffix(&format!("expected {kind}")).map(|start| format!("{start}expected a whole number from 0 on")).unwrap_or(text)
    });
    invalid(format!("{file}: line {line}: {reason}; correct this line"))
}

pub(super) fn read<T: serde::de::DeserializeOwned>(data: &Sources, i: usize) -> FenceResult<Option<T>> {
    data.get(FILES[i])
        .map(|bytes| {
            let raw = str::from_utf8(bytes)
                .map_err(|_| invalid(format!("{}: is not UTF-8; save it as UTF-8 without BOM", FILES[i])))?;
            if raw.starts_with(BOM) {
                return Err(invalid(format!("{}: line 1: starts with a byte order mark; save it as UTF-8 without BOM", FILES[i])));
            }
            toml::from_str(raw).map_err(|err| syntax(FILES[i], raw, &err))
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
    pub(crate) fn is_wrong(err: &FenceError) -> bool {
        err.kind == ErrorKind::InvalidPolicy
    }
    /// Whether the stored numbers of `data` are of the older counting. Without an answer nobody can read them.
    pub(crate) fn has_older_numbers(data: &Sources) -> Option<bool> {
        read::<Baseline>(data, 1).ok()?.map(|baseline| baseline.detector == OLDER)
    }
    /// Whether `err`, from loading `data`, is about something that a change of the policy alone may repair. An older
    /// detector is no mistake: moving away from it has rules of its own, and this program cannot check them. Neither is
    /// a setting that only another release reads: a change that takes it out may take out a rule.
    pub(crate) fn is_repairable(err: &FenceError, data: &Sources) -> bool {
        let unread = |err: &FenceError| err.kind == ErrorKind::UnsupportedOnPlatform || err.code == NEWER;
        Self::is_wrong(err) || Config::of_target(data).is_err_and(|err| !unread(&err))
    }
    pub fn load(data: &Sources) -> FenceResult<Self> {
        Self::with_mode(Config::parse(data)?, data, false)
    }
    /// Reads version 1 files with 0.18.0 compatibility (including `goodfence/1` and unknown root/waiver keys).
    pub(crate) fn load_compatible(data: &Sources) -> FenceResult<Self> {
        let policy = Self::with_mode(Config::parse(data)?, data, true)?;
        Ok(if policy.baseline.detector == OLDER { policy.without_names_of_copies() } else { policy })
    }
    /// The policy of the target branch. A setting that this program understands and does not carry out is compared.
    pub(crate) fn load_target(data: &Sources) -> FenceResult<Self> {
        Self::with_mode(Config::of_target(data)?, data, false)
    }
    fn with_mode(config: Config, data: &Sources, compat: bool) -> FenceResult<Self> {
        Self::load_files(config, data, compat)
            .map_err(|err| if err.kind == ErrorKind::UnsupportedOnPlatform { err } else { wrong(err) })
    }
    fn load_files(config: Config, data: &Sources, compat: bool) -> FenceResult<Self> {
        const RESTORE: &str = "take the file from the target branch again";
        let baseline = read::<Baseline>(data, 1)?.ok_or_else(|| {
            if compat { invalid(format!("{}: missing baseline; {RESTORE}", FILES[1])) } else { invalid(no_baseline(data.contains_key(FILES[0]), config.mode == "local")) }
        })?;
        if baseline.detector == OLDER && !compat {
            let way = "run `goodfence migrate --write`, which takes them away, then commit it";
            return Err(not_carried_out(format!("{}: `detector`: numbers in the older `{OLDER}` units: {way}", FILES[1])));
        }
        if baseline.schema != 1 {
            return Err(refuse_in(FILES[1], "schema", format!("schema mismatch: {} is not 1", baseline.schema), RESTORE));
        }
        if baseline.detector != TAG && !(compat && baseline.detector == OLDER) {
            return Err(refuse_in(FILES[1], "detector", format!("{:?} is not {TAG:?}", baseline.detector), RESTORE));
        }
        if baseline.detector == TAG {
            let mut ids = BTreeSet::new();
            if verify_ids(&baseline.clone_family).is_err() || baseline.clone_family.iter().any(|f| !ids.insert(&f.id)) {
                let reason = "a row was edited by hand, is there twice or is of an older counting";
                let next = if compat { RESTORE.to_owned() } else { format!("{RESTORE}, or run `goodfence migrate --write`") };
                return Err(refuse_in(FILES[1], "clone_family", reason, &next));
            }
        } else if let Some((i, _)) = baseline.clone_family.iter().enumerate().find(|(_, f)| {
            f.id.py_trim().is_empty() || f.tokens == 0 || f.members.len() < 2 || f.members.iter().any(|m| m.py_trim().is_empty())
        }) {
            return Err(refuse_in(FILES[1], &format!("clone_family[{i}]"), "has an invalid entry", RESTORE));
        }
        if baseline.layer_edge.iter().collect::<BTreeSet<_>>().len() != baseline.layer_edge.len() {
            return Err(refuse_in(FILES[1], "layer_edge", "a row is there twice", "remove one of them"));
        }
        for (pkg, c) in &baseline.cycles {
            if c.acyclic.iter().chain(c.cyclic.iter().flatten()).any(|m| m.py_trim().is_empty()) {
                return Err(refuse_in(FILES[1], &format!("cycles.{pkg}"), "has an empty module name", RESTORE));
            }
        }
        for e in &baseline.layer_edge {
            if !config
                .rules()
                .iter()
                .any(|r| r.id == e.rule && r.langs.contains(&e.lang))
                || !matches!(e.kind.as_str(), "path" | "external" | "unresolved")
            {
                let reason = format!("no rule {:?} for {} in config.toml", e.rule, e.lang);
                return Err(refuse_in(FILES[1], "layer_edge", reason, "remove the row together with the rule"));
            }
        }
        let parsed_variants = if compat {
            read::<VariantsCompat>(data, 2)?.map(|v| (v.schema, v.detector, v.variant))
        } else {
            read::<Variants>(data, 2)?.map(|v| (v.schema, v.detector, v.variant))
        };
        let variants = if let Some((schema, detector, variant)) = parsed_variants {
            if schema != 1 {
                return Err(refuse_in(FILES[2], "schema", format!("schema mismatch: {schema} is not 1"), RESTORE));
            }
            let want = if compat { baseline.detector.as_str() } else { TAG };
            let unit = detector.as_deref().or_else(|| (!variant.is_empty()).then_some(OLDER));
            if unit.is_some_and(|u| u != want) {
                return Err(refuse_in(FILES[2], "detector", format!("must be {want:?}"), RESTORE));
            }
            for (i, r) in variant.iter().enumerate() {
                let wrong = [
                    ("tokens", r.tokens == 0, "must be above 0"),
                    ("members", r.members.len() < 2 || r.members.iter().any(|s| s.py_trim().is_empty()), "must name at least two functions"),
                    ("reason", r.reason.py_trim().is_empty(), "is empty"),
                    ("parity", r.parity.py_trim().is_empty(), "is empty"),
                ];
                if let Some((field, _, reason)) = wrong.into_iter().find(|w| w.1) {
                    return Err(refuse_in(FILES[2], &format!("variant[{i}].{field}"), reason, "fill it in, or remove the variant"));
                }
            }
            variant
        } else {
            vec![]
        };
        let parsed_waivers = if compat {
            read::<WaiversCompat>(data, 3)?.map(|w| (None, w.waiver.into_iter().map(Waiver::from).collect()))
        } else {
            read::<Waivers>(data, 3)?.map(|w| (w.schema, w.waiver))
        };
        if let Some(schema) = parsed_waivers.as_ref().and_then(|(s, _)| *s).filter(|&s| s != 1) {
            return Err(refuse_in(FILES[3], "schema", format!("schema mismatch: {schema} is not 1"), RESTORE));
        }
        let mut waivers = parsed_waivers.map(|(_, w)| w).unwrap_or_default();
        let mut seen = BTreeSet::new();
        for (i, w) in waivers.iter_mut().enumerate() {
            let refuse = |field: &str, reason: &str, next: &str| refuse_in(FILES[3], &format!("waiver[{i}].{field}"), reason, next);
            for (field, s) in [
                ("id", &mut w.id),
                ("rule", &mut w.rule),
                ("reason", &mut w.reason),
                ("symbol", &mut w.symbol),
                ("expires", &mut w.expires),
            ] {
                *s = s.py_trim().into();
                if s.is_empty() {
                    return Err(refuse(field, "is empty", "fill it in, or remove the waiver"));
                }
            }
            date(&w.expires).map_err(|_| refuse("expires", "is no date", "write YYYY-MM-DD"))?;
            if !seen.insert(w.id.clone()) {
                return Err(refuse("id", "is the name of two waivers", "rename or remove one of them"));
            }
            if w.rule.starts_with("goodfence-layer-") {
                const COPY: &str = "copy the symbol from the finding";
                let [id, lang, source, kind, target] = serde_json::from_str::<[String; 5]>(&w.symbol)
                    .map_err(|_| refuse("symbol", "is no layer edge", COPY))?;
                let edge = LayerKey {
                    rule: id,
                    lang,
                    source,
                    kind,
                    target,
                };
                if edge.symbol() != w.symbol || (edge.kind == "unresolved") != (w.rule == "goodfence-layer-unresolved") {
                    return Err(refuse("symbol", "does not belong to this rule", COPY));
                }
                if baseline.layer_edge.contains(&edge) {
                    return Err(refuse("symbol", "is already in baseline.toml", "remove the waiver"));
                }
                if !config
                    .rules()
                    .iter()
                    .any(|r| r.id == edge.rule && r.waivable && r.langs.contains(&edge.lang))
                {
                    return Err(refuse("symbol", "names a layer rule that is missing or not `waivable`", "remove the waiver, and repair the import"));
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
    /// These rules on another state of the code. The baseline records debt of the state that it was written for, so the
    /// rows of `state` count. Rows that only this policy has can belong to a gate that did not exist then; they stay.
    /// Floors for tests are the exception: they count tests that `state` does not have yet. `common` is the baseline from
    /// which both started: a limit that `state` did not change follows this policy.
    pub(crate) fn on_state(mut self, state: &[u8], common: &[u8]) -> FenceResult<Self> {
        let parse = |bytes: &[u8]| {
            read::<Baseline>(&Sources::from([(FILES[1].into(), bytes.to_vec())]), 1)?.ok_or_else(|| invalid("missing baseline"))
        };
        let (mut own, common) = (parse(state)?, parse(common)?);
        verify_ids(&own.clone_family)?;
        let rules = self.config.rules();
        own.layer_edge.retain(|e| rules.iter().any(|r| r.id == e.rule && r.langs.contains(&e.lang)));
        let tip = self.baseline;
        for family in tip.clone_family {
            if own.clone_family.iter().all(|f| f.id != family.id && f.members != family.members) {
                own.clone_family.push(family);
            }
        }
        for (package, row) in tip.cycles {
            own.cycles.entry(package).or_insert(row);
        }
        for (package, count) in tip.suppressions {
            own.suppressions.entry(package).or_insert(count);
        }
        for edge in tip.layer_edge {
            if !own.layer_edge.contains(&edge) {
                own.layer_edge.push(edge);
            }
        }
        if own.limits == common.limits {
            own.limits = tip.limits;
        }
        own.detector = tip.detector;
        self.baseline = own;
        self.baseline_bytes = state.to_vec();
        Ok(self)
    }
    pub(crate) fn lockfile_paths(&self) -> &[String] {
        let cargo = &self.config.lockfiles.cargo;
        if cargo.enabled { &cargo.paths } else { &[] }
    }
    /// The lines at which a file gets a warning and at which it fails: the tighter of baseline and config.
    pub(crate) fn size_limits(&self) -> [u32; 2] {
        let [warn, fail] = self.limits();
        [warn.min(self.config.size.warn_lines), fail.min(self.config.size.fail_lines)]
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
            let error = Config::parse(&data).expect_err(raw);
            assert_eq!(error.code, NEWER, "{raw}");
            assert!(error.message.starts_with(&format!("this policy needs a newer goodfence{version}; ")), "{raw}: {error}");
        }
        for raw in ["", "schema = 1", "schema = 0", "schema = \"2\"", "schema = true", "langauges = 1", "schema = 2 2"] {
            assert!(refuse_newer(raw.as_bytes()).is_ok(), "{raw}");
        }
    }
}
