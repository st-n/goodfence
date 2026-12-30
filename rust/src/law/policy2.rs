//! `config.toml` with `schema = 2`.
//!
//! [`Config`] reads the settings that both schemas have. [`Rules`] keeps them a second time as they are spelled, with
//! every default filled in, so that two policies can be compared key by key and a policy can be written back.
use crate::{
    authority::{Config, FILES, Finding, Policy, layers::Layers, syntax},
    custody::paths::fold_key,
    graph::Rule,
    policy_values::{self as values, is_control_or_format, refuse},
    pwsh::util::strip_known_ext,
    resolvers::Sources,
    shell::edges::{is_gate_sub, is_interp, is_mod, is_multi_sub, is_tool, stem_gate, sub_cmds, tool_name},
    types::{ErrorKind, FenceError, FenceResult, Problem},
};
use std::collections::{BTreeMap, BTreeSet};
use toml::{Table, Value};

#[derive(Clone, Debug, PartialEq)]
pub struct Rules {
    pub config: Config,
    /// The oldest version of this program that may judge.
    pub requires: [u32; 3],
    /// Whether a removed test blocks. Else it is a notice.
    pub block_removed: bool,
    /// The logins whose approvals count in CI. Without any nobody can approve there.
    pub owners: Vec<String>,
    schema: i64,
    settings: Table,
}

const DEFAULTS: &str = r#"
mode = "team"
languages = "auto"
exclude_dirs = [".git", "node_modules", "__pycache__", ".venv"]
generated_globs = ["**/*.pb.h", "**/*.pb.cc", "**/*_pb2.py", "**/*.g.cs", "**/*.min.js"]
vendor_globs = []
size = { warn_lines = 1200, fail_lines = 2500, compression = "off" }
cycles = { gate = ["python", "rust", "jsts"] }
lockfiles = { cargo = { enabled = false, paths = ["Cargo.lock"] } }
tests = { removed = "notice" }
owners = []
ci = { workflows = true, scripts_json = true, makefiles = true, config_slices = true }
"#;

/// What `schema = 1` leaves out where the file does not say it.
const OLDER_DEFAULTS: &str = r#"
exclude_dirs = [
    ".git", "target", "build", "dist", "out", "third_party", "vendor", "node_modules", ".venv", "venv", "__pycache__",
    ".next", ".build", ".gradle", "Pods", "DerivedData", "obj", "external",
]
generated_globs = ["**/*.pb.h", "**/*.pb.cc", "**/*_pb2.py", "**/*.g.cs", "**/*.min.js", "**/build/generated/**"]
"#;

/// Written even where they are the default, because a reader looks for them.
const ALWAYS_WRITTEN: [&str; 3] = ["exclude_dirs", "languages", "size"];

const LANGUAGES: [&str; 12] =
    ["rust", "python", "cpp", "csharp", "jsts", "swift", "kotlin", "wgsl", "hlsl", "gdshader", "shell", "powershell"];

/// Which change of a setting is a loosening.
enum Loose {
    /// A higher number, or none at all.
    Higher,
    /// One more entry.
    More,
    /// One entry less.
    Fewer,
    /// Other entries. Their order means nothing.
    Others,
    Off,
    On,
    /// A word that stands further left.
    Weaker(&'static [&'static str]),
}
use Loose::*;

/// Any change of a setting that is missing here is a loosening.
const SETTINGS: [(&str, Loose); 25] = [
    ("size.warn_lines", Higher),
    ("size.fail_lines", Higher),
    ("size.compression", Weaker(&["off", "warn", "fail"])),
    ("owners", More),
    ("tests.removed", Weaker(&["notice", "block"])),
    ("tests.integrity.junit_enabled", Off),
    ("lockfiles.cargo.paths", Others),
    ("lockfiles.cargo.allow_version_change", On),
    ("lockfiles.cargo.allow_new_packages", On),
    ("lockfiles.cargo.allow_source_change", On),
    ("lockfiles.cargo.allow_checksum_change", On),
    ("lockfiles.cargo.allow_dep_edge_add", On),
    ("hooks.allow_orphan_refs", More),
    ("ci.workflows", Off),
    ("ci.scripts_json", Off),
    ("ci.makefiles", Off),
    ("ci.config_slices", Off),
    ("ci.required_commands", Fewer),
    ("shell.source_roots", Others),
    ("shell.allow_suppressions", More),
    ("shell.function_warn_lines", Higher),
    ("shell.function_fail_lines", Higher),
    ("powershell.allow_suppressions", More),
    ("powershell.function_warn_lines", Higher),
    ("powershell.function_fail_lines", Higher),
];

/// A policy that a later release wrote. Its code is the same in every release that knows this error.
fn newer(version: &str) -> FenceError {
    let message = format!("this policy needs a newer goodfence{version}: update goodfence, do not edit the policy");
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-policy-newer", message)
}

fn wrong(mut err: FenceError) -> FenceError {
    err.kind = ErrorKind::InvalidPolicy;
    err
}

/// `0.19.0`, or `0.19` for the same.
fn version(text: &str) -> Option<[u32; 3]> {
    let mut out = [0; 3];
    let parts: Vec<_> = text.split('.').collect();
    if !(2..=3).contains(&parts.len()) {
        return None;
    }
    for (slot, part) in out.iter_mut().zip(parts) {
        *slot = part.parse().ok().filter(|_| part.len() <= 5 && part.bytes().all(|b| b.is_ascii_digit()))?;
    }
    Some(out)
}

fn requires(value: Option<Value>) -> FenceResult<[u32; 3]> {
    let Some(value) = value else { return Ok([0; 3]) };
    let known = value.as_str().and_then(version).ok_or_else(|| {
        wrong(refuse("requires", format!("{} is no version", spelled(&value)), "write a version such as \"0.19.0\""))
    })?;
    let own = [env!("CARGO_PKG_VERSION_MAJOR"), env!("CARGO_PKG_VERSION_MINOR"), env!("CARGO_PKG_VERSION_PATCH")];
    let own = own.map(|part| part.parse().expect("Cargo writes a number"));
    let [major, minor, patch] = known;
    if known > own { Err(newer(&format!(" ({major}.{minor}.{patch})"))) } else { Ok(known) }
}

fn table(text: &str) -> Table {
    toml::from_str(text).expect("a table in this file")
}

fn section<'a>(doc: &'a mut Table, key: &str) -> Option<&'a mut Table> {
    doc.get_mut(key)?.as_table_mut()
}

fn fill(doc: &mut Table, defaults: &Table) {
    for (key, value) in defaults {
        match (doc.get_mut(key), value) {
            (None, _) => _ = doc.insert(key.clone(), value.clone()),
            (Some(Value::Table(own)), Value::Table(value)) => fill(own, value),
            _ => {}
        }
    }
}

/// Settings that only served stored debt and waivers.
fn take_gone(doc: &mut Table) -> Option<&'static str> {
    let mut gone = None;
    let tests = section(doc, "tests").and_then(|tests| section(tests, "integrity"));
    if tests.is_some_and(|tests| tests.remove("per_package_floor").is_some()) {
        gone = Some("tests.integrity.per_package_floor");
    }
    let rules = section(doc, "layers").and_then(|layers| layers.get_mut("forbid")).and_then(Value::as_array_mut);
    for rule in rules.into_iter().flatten().filter_map(Value::as_table_mut) {
        if rule.remove("waivable").is_some() {
            gone = Some("layers.forbid.waivable");
        }
    }
    gone
}

/// The list has two places. Two policies are compared only in the shorter one.
fn join_required_commands(doc: &mut Table) {
    let Some(ci) = section(doc, "ci").filter(|ci| !ci.contains_key("required_commands")) else { return };
    let Some(required) = section(ci, "required") else { return };
    let commands = required.remove("required_commands");
    if required.is_empty() {
        ci.remove("required");
    }
    ci.extend(commands.map(|commands| ("required_commands".into(), commands)));
}

/// The settings that both schemas have. A mistake is shown with its line as this file spells it, because the numbers of
/// the lines are not those of the owner's file.
fn config(settings: &Table) -> FenceResult<Config> {
    let mut shared = settings.clone();
    shared.remove("owners");
    if let Some(tests) = section(&mut shared, "tests") {
        tests.remove("removed");
    }
    let mut text = String::new();
    write_table(&mut text, "", &shared);
    Config::parse(&Sources::from([(FILES[0].into(), text.clone().into_bytes())])).map_err(|mut err| {
        let place = err.message.strip_prefix(FILES[0]).and_then(|rest| rest.strip_prefix(": line ")?.split_once(": "));
        let line = place.and_then(|(line, reason)| Some((text.lines().nth(line.parse::<usize>().ok()? - 1)?, reason)));
        if let Some((line, reason)) = line {
            let line: String = line.chars().take(80).map(|c| if is_control_or_format(c) { '\u{fffd}' } else { c }).collect();
            err.message = format!("{}: `{line}`: {reason}", FILES[0]);
        }
        err
    })
}

/// The logins as GitHub writes them.
fn owners(value: &Value) -> FenceResult<Vec<String>> {
    let is_login = |text: &&str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let names = value.as_array().and_then(|names| names.iter().map(|name| name.as_str().filter(is_login).map(str::to_owned)).collect());
    names.ok_or_else(|| wrong(refuse("owners", "is no list of logins", "write names of GitHub without `@`, for example [\"ada\"]")))
}

/// The settings that a policy with `schema = 1` has without saying so, as `schema = 2` has to spell them.
pub(crate) fn older_defaults() -> Vec<(String, String)> {
    table(OLDER_DEFAULTS).iter().map(|(name, value)| (name.clone(), spelled(value))).collect()
}

/// The policy of a target without `config.toml`. Version 1 judged by its other files and the defaults then, and no file named
/// a branch, so a change that names one asks the owner. Without any file there is no policy.
pub(super) fn without_settings(stored: Vec<Option<Vec<u8>>>) -> Sources {
    let mut files: Sources = FILES[1..].iter().zip(stored).filter_map(|(path, raw)| Some(((*path).to_owned(), raw?))).collect();
    if !files.is_empty() {
        files.insert(FILES[0].into(), vec![]);
    }
    files
}

/// A policy of version 1 for its exceptions. Of numbers in an older counting only the rows that name something stay.
pub(super) fn with_exceptions(policy: &Sources) -> FenceResult<Policy> {
    Policy::load_compatible(policy)
}

/// A policy with `schema = 1` is translated strictly. `None` if there is no policy.
pub fn read(policy: &Sources) -> FenceResult<Option<Rules>> {
    read_mode(policy, false)
}

/// As [`read`], accepting 0.18.0-compatible version 1 files (for `migrate` and the target branch).
pub(crate) fn read_compatible(policy: &Sources) -> FenceResult<Option<Rules>> {
    read_mode(policy, true)
}

fn read_mode(policy: &Sources, compat: bool) -> FenceResult<Option<Rules>> {
    let Some(raw) = policy.get(FILES[0]) else { return Ok(None) };
    let text = str::from_utf8(raw).ok().filter(|text| !text.starts_with('\u{feff}'));
    // `Config::parse` would ask for a later program here, and the present one reads this policy once it is saved well.
    let Some(text) = text else {
        return Err(wrong(refuse("schema", "the file starts with a byte order mark or is not UTF-8", "save it as UTF-8 without BOM")));
    };
    let mut doc: Table = toml::from_str(text).map_err(|err| wrong(syntax(FILES[0], text, &err)))?;
    let schema = doc.get("schema").map_or(Some(1), Value::as_integer);
    if schema > Some(2) {
        let version = doc.get("requires").and_then(Value::as_str).filter(|text| version(text).is_some());
        return Err(newer(&version.map_or_else(String::new, |version| format!(" ({version})"))));
    }
    let requires = requires(doc.remove("requires"))?;
    let schema = if schema == Some(2) { 2 } else { 1 };
    if schema == 1 {
        let limits = if FILES[1..].iter().any(|path| policy.contains_key(*path)) {
            let loaded = if compat { with_exceptions(policy)? } else { Policy::load(policy)? };
            Some(loaded.size_limits())
        } else {
            Config::parse(policy)?;
            None
        };
        take_gone(&mut doc);
        fill(&mut doc, &table(OLDER_DEFAULTS));
        if let Some([warn, fail]) = limits {
            let size = doc.entry("size").or_insert_with(|| Table::new().into()).as_table_mut().expect("the policy is valid");
            size.extend([("warn_lines".into(), i64::from(warn).into()), ("fail_lines".into(), i64::from(fail).into())]);
        }
    } else if let Some(key) = take_gone(&mut doc) {
        return Err(wrong(refuse(key, "has no effect with `schema = 2`, which stores no exceptions", "remove it")));
    }
    doc.remove("schema");
    join_required_commands(&mut doc);
    fill(&mut doc, &table(DEFAULTS));
    let removed = doc["tests"].get("removed").and_then(Value::as_str);
    let block_removed = match removed {
        Some("block") => true,
        Some("notice") => false,
        _ if !doc["tests"].is_table() => false,
        _ => return Err(wrong(refuse("tests.removed", "is not known", "write \"notice\" or \"block\""))),
    };
    let owners = owners(&doc["owners"])?;
    Ok(Some(Rules { config: config(&doc)?, requires, block_removed, owners, schema, settings: doc }))
}

impl Rules {
    /// A removed test blocks, also where version 1 had no word for it.
    pub(crate) fn block_removed(&mut self) {
        self.settings["tests"]["removed"] = "block".into();
        self.block_removed = true;
    }

    pub(crate) fn warn_lines(&self) -> u32 {
        let lines = self.settings["size"]["warn_lines"].as_integer();
        lines.and_then(|lines| lines.try_into().ok()).unwrap_or(0)
    }

    /// The languages in which a circle of imports blocks.
    pub(super) fn cycle_languages(&self) -> BTreeSet<&'static str> {
        let gate = &self.settings["cycles"]["gate"];
        // The only word that `Config` takes instead of a list is "all".
        let names = gate.as_array().map_or(LANGUAGES.to_vec(), |names| names.iter().filter_map(Value::as_str).collect());
        names.into_iter().filter_map(values::language).flatten().copied().collect()
    }
}

fn is_plain_key(key: &str) -> bool {
    !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// TOML knows every escape of JSON.
fn quoted(text: &str) -> String {
    serde_json::json!(text).to_string().replace('\u{7f}', "\\u007f")
}

fn key_name(key: &str) -> String {
    if is_plain_key(key) { key.into() } else { quoted(key) }
}

pub(crate) fn spelled(value: &Value) -> String {
    let list = |parts: Vec<String>| parts.join(", ");
    match value {
        Value::String(text) => quoted(text),
        Value::Integer(n) => n.to_string(),
        Value::Float(n) => format!("{n:?}"),
        Value::Boolean(on) => on.to_string(),
        Value::Datetime(date) => date.to_string(),
        Value::Array(values) => format!("[{}]", list(values.iter().map(spelled).collect())),
        Value::Table(table) => {
            format!("{{ {} }}", list(table.iter().map(|(key, value)| format!("{} = {}", key_name(key), spelled(value))).collect()))
        }
    }
}

/// The rows of a value that has headers of its own.
fn sections(value: &Value) -> Option<(Vec<&Table>, [&'static str; 2])> {
    match value {
        Value::Table(table) => Some((vec![table], ["[", "]"])),
        Value::Array(rows) if !rows.is_empty() => Some((rows.iter().map(Value::as_table).collect::<Option<_>>()?, ["[[", "]]"])),
        _ => None,
    }
}

/// Every setting on a line of its own, and tables last, because a header ends the table before it.
fn write_table(out: &mut String, path: &str, table: &Table) {
    for (key, value) in table.iter().filter(|(_, value)| sections(value).is_none()) {
        out.push_str(&format!("{} = {}\n", key_name(key), spelled(value)));
    }
    for (key, value) in table {
        let Some((rows, [open, close])) = sections(value) else { continue };
        let name = if path.is_empty() { key_name(key) } else { format!("{path}.{}", key_name(key)) };
        for row in rows {
            if open == "[[" || row.is_empty() || row.values().any(|value| sections(value).is_none()) {
                out.push_str(&format!("\n{open}{name}{close}\n"));
            }
            write_table(out, &name, row);
        }
    }
}

fn drop_defaults(settings: &mut Table, defaults: &Table) {
    settings.retain(|key, value| match (value, defaults.get(key)) {
        (Value::Table(own), Some(Value::Table(default))) => {
            drop_defaults(own, default);
            !own.is_empty()
        }
        (value, default) => default != Some(value),
    });
}

/// [`read`] gives the same rules for this text.
pub fn render(rules: &Rules) -> FenceResult<String> {
    let mut settings = rules.settings.clone();
    drop_defaults(&mut settings, &table(DEFAULTS));
    for key in ALWAYS_WRITTEN {
        settings.insert(key.into(), rules.settings[key].clone());
    }
    let [major, minor, patch] = rules.requires;
    let mut out = String::from("schema = 2\n");
    if rules.requires != [0; 3] {
        out.push_str(&format!("requires = \"{major}.{minor}.{patch}\"\n"));
    }
    write_table(&mut out, "", &settings);
    Ok(out)
}

fn leaves<'a>(path: &str, table: &'a Table, out: &mut BTreeMap<String, &'a Value>) {
    for (key, value) in table {
        let path = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
        match value {
            Value::Table(table) => leaves(&path, table, out),
            _ => _ = out.insert(path, value),
        }
    }
}

fn entries(value: Option<&Value>) -> BTreeSet<&str> {
    value.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect()
}

fn named<'a>(word: &str, names: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let names: Vec<_> = names.into_iter().map(quoted).collect();
    (!names.is_empty()).then(|| format!("{word} {}", names.join(", ")))
}

fn is_empty(value: Option<&Value>) -> bool {
    value.is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
}

fn set_to(value: Option<&Value>) -> String {
    format!("set to {}", value.map_or("nothing".into(), spelled))
}

/// These are compared by their effect in functions of their own.
const BY_EFFECT: [&str; 7] = [
    "languages",
    "cycles.gate",
    "exclude_dirs",
    "generated_globs",
    "vendor_globs",
    "protected_globs",
    "tests.integrity.oracle_globs",
];

const ALLOWS_MORE: &str = "this allows more than the target does";
/// A change is compared with what the target has already. So a rule that finds more on the target lets a later change
/// take that away and do something in its place that only the old rule would have stopped.
const MAKES_ROOM: &str = "more is found on the target now, and that can make up for something that was stopped before";
const JUDGES_FIRST: &str = "the first entry that fits a command names it, so some commands are judged under another name now";
const MIXES: &str = "a change of these files can come together now with a change of those that were on the list before";

/// These decide how much is counted. No value of them is stricter than another for every change.
const COUNTING: [&str; 3] = ["size.fail_lines", "shell.allow_suppressions", "powershell.allow_suppressions"];

/// The setting, what changed and why that is a loosening.
type Loosening = (String, String, &'static str);

impl Loose {
    /// What `new` allows and `old` does not. The text never has the old value: the target may move on while somebody
    /// decides about this change.
    fn change(&self, old: Option<&Value>, new: Option<&Value>) -> Option<String> {
        let is = |value: Option<&Value>, on: bool| value.and_then(Value::as_bool).unwrap_or(false) == on;
        let lines = |value: Option<&Value>| value.and_then(Value::as_integer).unwrap_or(i64::MAX);
        let set = || set_to(new);
        match self {
            Higher => (lines(new) > lines(old)).then(set),
            More => named("also", entries(new).difference(&entries(old)).copied()),
            Fewer => named("without", entries(old).difference(&entries(new)).copied()),
            Others => (entries(old) != entries(new)).then(set),
            Off => (is(old, true) && is(new, false)).then(set),
            On => (is(old, false) && is(new, true)).then(set),
            Weaker(words) => {
                let rank = |value: Option<&Value>| words.iter().position(|word| value.and_then(Value::as_str) == Some(word));
                (rank(new) < rank(old)).then(set)
            }
        }
    }
}

/// Whether everything that `inner` takes is taken by `outer` too. `None` takes any number of parts, also none. The answer
/// may be `false` where a closer look would find that it is so.
fn within<T>(mut inner: &[Option<T>], mut outer: &[Option<T>], one: &impl Fn(&T, &T) -> bool) -> bool {
    // Most patterns differ in their first folder.
    while let ([Some(part), more @ ..], [Some(cover), covers @ ..]) = (inner, outer) {
        if !one(part, cover) {
            return false;
        }
        (inner, outer) = (more, covers);
    }
    // Row `i` says for every `j` whether `inner[i..]` lies within `outer[j..]`.
    let mut below: Vec<bool> = (0..=outer.len()).map(|j| outer[j..].iter().all(Option::is_none)).collect();
    for part in inner.iter().rev() {
        let mut row = vec![false; outer.len() + 1];
        for (j, cover) in outer.iter().enumerate().rev() {
            row[j] = match (part, cover) {
                (_, None) => below[j] || row[j + 1],
                (None, Some(_)) => false,
                (Some(part), Some(cover)) => below[j + 1] && one(part, cover),
            };
        }
        below = row;
    }
    below[0]
}

/// One name in a pattern. `letters` has `None` for `*` and `Some(None)` for `?`; it is missing if there is a `[`.
#[derive(Clone)]
struct Name {
    text: String,
    letters: Option<Vec<Option<Option<char>>>>,
}

impl Name {
    fn new(text: &str) -> Self {
        let letter = |c| match c {
            '*' => None,
            '?' => Some(None),
            c => Some(Some(c)),
        };
        Self { text: text.into(), letters: (!text.contains('[')).then(|| text.chars().map(letter).collect()) }
    }

    fn within(&self, outer: &Self) -> bool {
        let letters = |(inner, outer): (&Vec<_>, &Vec<_>)| within(inner, outer, &|a, b: &Option<char>| b.is_none() || a == b);
        self.text == outer.text || outer.text == "*" || self.letters.as_ref().zip(outer.letters.as_ref()).is_some_and(letters)
    }
}

/// A pattern for paths, as the matcher of this program reads it.
#[derive(Clone)]
struct Pattern<'a> {
    text: &'a str,
    names: Vec<Option<Name>>,
}

impl<'a> Pattern<'a> {
    fn new(text: &'a str) -> Self {
        let clean = text.trim_start_matches("./").trim_end_matches('/');
        let mut names: Vec<_> = clean.split('/').map(|name| (name != "**").then(|| Name::new(name))).collect();
        // Behind a folder it takes what is in the folder, and not the folder.
        if names.len() > 1 && names.last().is_some_and(Option::is_none) {
            names.insert(names.len() - 1, Some(Name::new("*")));
        }
        Self { text, names }
    }

    /// Every path with this name in it. In the name of a folder a `[` is only a letter.
    fn folder(text: &'a str) -> Self {
        let letters = text.chars().map(|c| Some(Some(c))).collect();
        Self { text, names: vec![None, Some(Name { text: text.replace('[', "\0"), letters: Some(letters) }), None] }
    }

    fn within(&self, outer: &Self) -> bool {
        within(&self.names, &outer.names, &Name::within)
    }
}

fn patterns(texts: &[String]) -> Vec<Pattern<'_>> {
    texts.iter().map(|text| Pattern::new(text)).collect()
}

struct Layer<'a> {
    rule: &'a Rule,
    from: Vec<Pattern<'a>>,
    except_from: Vec<Pattern<'a>>,
    to: Vec<Pattern<'a>>,
}

impl<'a> Layer<'a> {
    fn new(rule: &'a Rule) -> Self {
        Self { rule, from: patterns(&rule.from), except_from: patterns(&rule.except_from), to: patterns(&rule.to) }
    }
}

/// The patterns that no pattern of `cover` surely takes as a whole.
fn uncovered<'a>(patterns: &'a [Pattern<'a>], cover: &'a [Pattern<'a>]) -> impl Iterator<Item = &'a str> {
    patterns.iter().filter(|pattern| !cover.iter().any(|cover| pattern.within(cover))).map(|pattern| pattern.text)
}

/// What `new` lets through of the imports in `langs` that `old` forbids. The fields are listed, so that a new one cannot be
/// forgotten here.
fn loosened_rule(old: &Layer<'_>, new: &Layer<'_>, langs: &[String]) -> Vec<(&'static str, String)> {
    let Rule { id: _, langs: _, from: _, from_role, to_role, except_from: _, to: _, to_external, dev, waivable: _, reason: _ } = old.rule;
    let gone = |old: &[String], new: &[String]| named("without", old.iter().filter(|name| !new.contains(name)).map(String::as_str));
    let mut found = Vec::new();
    let lists = [
        ("langs", gone(langs, &new.rule.langs)),
        ("from", named("without", uncovered(&old.from, &new.from))),
        ("except_from", named("also", uncovered(&new.except_from, &old.except_from))),
        ("to", named("without", uncovered(&old.to, &new.to))),
        ("to_external", gone(to_external, &new.rule.to_external)),
    ];
    found.extend(lists.into_iter().filter_map(|(key, change)| Some((key, change?))));
    // Without a role a rule takes every file.
    for (key, old, new) in [("from_role", from_role, new.rule.from_role), ("to_role", to_role, new.rule.to_role)] {
        if let Some(role) = new.filter(|_| *old != new) {
            found.push((key, format!("set to {role:?}")));
        }
    }
    if *dev && !new.rule.dev {
        found.push(("dev", "set to false".into()));
    }
    found
}

/// The table with its sets in order.
fn wgsl(rules: &Rules) -> Option<Table> {
    let mut table = rules.settings.get("layers")?.get("wgsl")?.as_table()?.clone();
    for list in table.iter_mut().filter_map(|(_, value)| value.as_array_mut()) {
        list.sort_by_key(spelled);
    }
    Some(table)
}

/// Whether `new` forbids every import in `lang` that `old` forbids.
fn keeps(old: &Layer<'_>, new: &Layer<'_>, lang: &String) -> bool {
    let same = old.rule == new.rule;
    same || uncovered(&old.from, &new.from).next().is_none() && loosened_rule(old, new, std::slice::from_ref(lang)).is_empty()
}

fn loosened_layers(target: &Rules, change: &Rules) -> Vec<Loosening> {
    let (old, new) = (target.config.layers(), change.config.layers());
    let Layers { forbid, wgsl: old_wgsl, cpp, csharp, hlsl, gdshader } = old;
    let has_rule = |name: &str| forbid.iter().any(|rule| rule.langs.iter().any(|lang| lang == name));
    // Without a rule only shaders are followed from file to file, and only the circles among them count.
    let follows = |name: &str| target.cycle_languages().contains(name) || has_rule(name);
    // What such a table says decides which imports a rule sees. With `unity = true` nobody reads the folders that Unity
    // leaves out, so an import from there that was forbidden can pass.
    let tables = [
        ("wgsl", follows("wgsl") && *old_wgsl != new.wgsl && wgsl(target) != wgsl(change)),
        ("cpp", has_rule("cpp") && *cpp != new.cpp),
        ("csharp", has_rule("csharp") && *csharp != new.csharp),
        ("hlsl", follows("hlsl") && *hlsl != new.hlsl),
        ("gdshader", follows("gdshader") && *gdshader != new.gdshader),
    ];
    let changed = tables.into_iter().filter(|(_, differs)| *differs);
    let mut found: Vec<_> = changed.map(|(name, _)| (format!("layers.{name}"), "changed".into(), ALLOWS_MORE)).collect();
    let [old, new] = [forbid, &new.forbid].map(|rules| rules.iter().map(Layer::new).collect::<Vec<_>>());
    for rule in &old {
        let same = new.iter().find(|other| other.rule.id == rule.rule.id);
        // The name of a rule forbids nothing. So any of the new rules can keep what this one forbids in a language.
        if rule.rule.langs.iter().all(|lang| new.iter().any(|new| keeps(rule, new, lang))) {
            continue;
        }
        let key = format!("layers.forbid.{}", rule.rule.id);
        match same.map(|new| loosened_rule(rule, new, &rule.rule.langs)) {
            None => found.push((key, "removed".into(), ALLOWS_MORE)),
            Some(fields) => found.extend(fields.into_iter().map(|(field, change)| (format!("{key}.{field}"), change, ALLOWS_MORE))),
        }
    }
    found
}

/// What is left out of the scan, by the key of its setting.
fn left_out(rules: &Rules) -> Vec<(&'static str, Pattern<'_>)> {
    let list = |key: &'static str, pattern: fn(&'_ str) -> Pattern<'_>| {
        entries(rules.settings.get(key)).into_iter().map(move |text| (key, pattern(text)))
    };
    let globs = list("generated_globs", |text| Pattern::new(text)).chain(list("vendor_globs", |text| Pattern::new(text)));
    list("exclude_dirs", |text| Pattern::folder(text)).chain(globs).collect()
}

/// A file less in the scan is not checked. A file more brings its old faults and tests, and can answer for an import.
fn loosened_scan(target: &Rules, change: &Rules, found: &mut Vec<Loosening>) {
    let (old, new) = (left_out(target), left_out(change));
    let mut compare = |word, patterns: &[(&'static str, Pattern<'_>)], cover: &[(&'static str, Pattern<'_>)], why| {
        let mut lists = BTreeMap::<_, Vec<_>>::new();
        for (key, pattern) in patterns.iter().filter(|(_, pattern)| !cover.iter().any(|(_, cover)| pattern.within(cover))) {
            lists.entry(*key).or_default().push(pattern.text);
        }
        found.extend(lists.into_iter().filter_map(|(key, texts)| Some((key.into(), named(word, texts)?, why))));
    };
    compare("also", &new, &old, ALLOWS_MORE);
    compare("without", &old, &new, MAKES_ROOM);
    let (old, new) = (target.config.languages(), change.config.languages());
    let names = |word, a: &BTreeSet<String>, b: &BTreeSet<String>| named(word, a.difference(b).map(String::as_str));
    found.extend(names("without", &old, &new).map(|text| ("languages".into(), text, ALLOWS_MORE)));
    // Each language has its own numbers. Only the owner of an import and the partner of a removed test can be in another.
    let crosses = !target.config.rules().is_empty() || target.block_removed;
    found.extend(names("also", &new, &old).filter(|_| crosses).map(|text| ("languages".into(), text, MAKES_ROOM)));
}

/// Files that may only change without any other. So the list guards against a change of a file on it with one that is
/// not, and a longer list allows some of them. The matcher does not tell upper case from lower.
fn loosened_alone(key: &str, old: &[String], new: &[String], found: &mut Vec<Loosening>) {
    let fold = |list: &[String]| -> Vec<String> { list.iter().map(|text| fold_key(text)).collect() };
    let (old, new) = (fold(old), fold(new));
    let (old, new) = (patterns(&old), patterns(&new));
    found.extend(named("without", uncovered(&old, &new)).map(|text| (key.into(), text, ALLOWS_MORE)));
    if !old.is_empty() {
        found.extend(named("also", uncovered(&new, &old)).map(|text| (key.into(), text, MIXES)));
    }
}

/// The words of a gate command and whether it stands in the list for PowerShell.
type Gate<'a> = (Vec<&'a str>, bool);

fn gates(rules: &Rules) -> Vec<Gate<'_>> {
    let config = &rules.config;
    let words = |command| str::split(command, ' ').filter(|word| !word.is_empty()).collect();
    let shell = config.shell.gate_commands.iter().map(|command| (words(command), false));
    // Workflows and makefiles read both lists, in this order.
    shell.chain(config.powershell.gate_commands.iter().map(|command| (words(command), true))).collect()
}

/// The part of the first word that every spelling of the command has: no folder and no ending.
fn program(gate: &[&str]) -> String {
    let name = gate[0].rsplit(['/', '\\']).next().unwrap_or_default().to_lowercase();
    strip_known_ext(&name).to_owned()
}

/// Whether one command can fit both. They are taken apart only by words that differ in the same place, and by two folders:
/// an entry with a folder fits no script in another one.
fn overlap(a: &[&str], b: &[&str]) -> bool {
    let folder = |gate: &[&str]| gate[0].replace('\\', "/").to_lowercase().rsplit_once('/').map(|(folder, _)| folder.trim_start_matches("./").to_owned());
    let is_apart = folder(a).zip(folder(b)).is_some_and(|(a, b)| a != b);
    a != b && !is_apart && program(a) == program(b) && a.iter().zip(b).skip(1).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// Whether the entry can take a command from a gate that this program knows by itself, and give it another name.
fn renames_known(gate: &[&str], powershell: bool) -> bool {
    let name = gate[0].rsplit(['/', '\\']).next().unwrap_or_default().to_lowercase();
    let name = name.as_str();
    let sub = gate.get(1).copied().unwrap_or_default();
    let tool = tool_name(name);
    // The name of a tool is a gate already, but not every command of `goodfence` is one, nor `unittest` without Python.
    let is_known = gate.len() == 1 && !powershell && !matches!(name, "goodfence" | "unittest");
    match sub_cmds(tool) {
        // An entry also takes a command that leaves the tests out, which is no gate by itself.
        Some(_) if is_gate_sub(tool, sub, &[]) => gate.len() > 2 || tool != name || !is_gate_sub(tool, sub, &["-DskipTests".into()]),
        // Behind an option any command of the tool can follow, also a gate.
        Some(_) => gate.len() == 1 || is_multi_sub(name) || sub == "run" || sub.starts_with(['-', '+']),
        None => is_interp(name) || !is_known && (is_tool(name) || is_mod(name) || stem_gate(gate[0])),
    }
}

fn loosened_gates(target: &Rules, change: &Rules, found: &mut Vec<Loosening>) {
    let (old, new) = (gates(target), gates(change));
    let place: BTreeMap<_, _> = old.iter().enumerate().rev().map(|(i, gate)| (gate, i)).collect();
    let still: BTreeSet<_> = new.iter().collect();
    let key = |gate: &Gate<'_>| format!("{}.gate_commands", if gate.1 { "powershell" } else { "shell" });
    let text = |gate: &Gate<'_>| quoted(&gate.0.join(" "));
    let gone = old.iter().filter(|gate| !still.contains(gate));
    found.extend(gone.map(|gate| (key(gate), format!("without {}", text(gate)), ALLOWS_MORE)));
    let mut programs = BTreeMap::<_, Vec<_>>::new();
    for gate in &new {
        let before = programs.entry(program(&gate.0)).or_default();
        // Each command has the first entry that fits. An old entry must not lose one to an entry that was behind it.
        if let Some(known) = place.get(gate) {
            let passed = before.iter().find(|first: &&&Gate<'_>| overlap(&first.0, &gate.0) && place.get(*first).is_none_or(|at| at > known));
            found.extend(passed.map(|first| (key(first), format!("has {} before {}", text(first), text(gate)), JUDGES_FIRST)));
        } else if renames_known(&gate.0, gate.1) {
            found.push((key(gate), format!("also {}", text(gate)), JUDGES_FIRST));
        }
        before.push(gate);
    }
}

/// What the change allows and the target does not. Two policies are compared by what they do and not by how they are
/// written. Where nobody can tell from the two texts alone, it is a loosening too.
pub fn loosened(target: &Rules, change: &Rules) -> FenceResult<Vec<Finding>> {
    let mut found = Vec::new();
    if change.schema < target.schema {
        found.push(("schema".into(), format!("set to {}", change.schema), ALLOWS_MORE));
    }
    if change.requires < target.requires {
        let [major, minor, patch] = change.requires;
        found.push(("requires".into(), format!("set to {major}.{minor}.{patch}"), ALLOWS_MORE));
    }
    let (old, new) = (target.cycle_languages(), change.cycle_languages());
    found.extend(named("without", old.difference(&new).copied()).map(|text| ("cycles.gate".into(), text, ALLOWS_MORE)));
    found.extend(loosened_layers(target, change));
    loosened_scan(target, change, &mut found);
    loosened_gates(target, change, &mut found);
    // The exceptions of layer rules are protected like the list itself.
    let protected = |rules: &Rules| -> Vec<String> {
        let excepted = rules.config.rules().iter().flat_map(|rule| rule.except_from.clone());
        entries(rules.settings.get("protected_globs")).into_iter().map(String::from).chain(excepted).collect()
    };
    loosened_alone("protected_globs", &protected(target), &protected(change), &mut found);
    let oracles = |rules: &Rules| -> Vec<String> {
        let integrity = rules.settings["tests"].get("integrity");
        entries(integrity.and_then(|table| table.get("oracle_globs"))).into_iter().map(String::from).collect()
    };
    loosened_alone("tests.integrity.oracle_globs", &oracles(target), &oracles(change), &mut found);
    let [mut old, mut new] = [BTreeMap::new(), BTreeMap::new()];
    leaves("", &target.settings, &mut old);
    leaves("", &change.settings, &mut new);
    let by_effect = |key: &str| key.starts_with("layers.") || BY_EFFECT.contains(&key) || key.ends_with(".gate_commands");
    let keys: BTreeSet<_> = old.keys().chain(new.keys()).filter(|key| !by_effect(key)).collect();
    for key in keys {
        let (old, new) = (old.get(key).copied(), new.get(key).copied());
        let text = match SETTINGS.iter().find(|(known, _)| known == key) {
            Some((_, loose)) => loose.change(old, new).map(|text| (text, ALLOWS_MORE)).or_else(|| {
                let is_stricter = COUNTING.contains(&key.as_str()) && loose.change(new, old).is_some();
                is_stricter.then(|| (set_to(new), MAKES_ROOM))
            }),
            None if is_empty(old) && is_empty(new) => None,
            None => (old != new).then(|| (set_to(new), ALLOWS_MORE)),
        };
        found.extend(text.map(|(text, why)| (key.clone(), text, why)));
    }
    let finding = |(key, text, why): Loosening| {
        Finding::of(Problem {
            blocks: true,
            rule: "goodfence-policy-loosened".into(),
            file: FILES[0].into(),
            line: 1,
            expected: "as strict as on the target".into(),
            detail: format!("`{key}` {text}: {why}. Only an owner can approve that."),
            anchor: format!("{key} {text}"),
            symbol: key,
            actual: text,
        })
    };
    Ok(found.into_iter().map(finding).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources(text: &str) -> Sources {
        Sources::from([(FILES[0].into(), text.as_bytes().to_vec())])
    }

    fn rules(text: &str) -> Rules {
        read(&sources(text)).unwrap_or_else(|err| panic!("{text}: {err}")).unwrap()
    }

    fn refusal(text: &str) -> FenceError {
        read(&sources(text)).expect_err(text)
    }

    fn loose(old: &str, new: &str) -> Vec<String> {
        loosened(&rules(old), &rules(new)).unwrap().into_iter().map(|finding| finding.anchor).collect()
    }

    const FULL: &str = r#"
schema = 2
requires = "0.18.0"
target = "origin/main"
languages = ["python", "rust", "shell"]
exclude_dirs = ["gen", "a\"b", "été"]
generated_globs = ["**/*_pb2.py"]
protected_globs = ["scripts/**"]
[size]
warn_lines = 300
[cycles]
gate = "all"
[tests]
removed = "block"
integrity = { oracle_globs = ["golden/**"], junit_enabled = true }
[lockfiles.cargo]
enabled = true
paths = ["Cargo.lock", "rust/Cargo.lock"]
[ci.required]
required_commands = ["cargo test"]
[shell]
gate_commands = ["./check.sh --all"]
function_warn_lines = 50
function_fail_lines = 90
[layers.wgsl]
package_root = "shaders"
[[layers.wgsl.package]]
name = "ui"
root = "ui/shaders"
[[layers.forbid]]
id = "core"
langs = ["python"]
from = ["core/**"]
except_from = ["core/main.py"]
to = ["ui/**"]
reason = "\"core\" stands alone \\ below"
[[layers.forbid]]
id = "net"
langs = ["python", "rust"]
from = ["**"]
to_external = ["requests"]
dev = false
reason = "no network"
"#;

    #[test]
    fn a_policy_is_written_back_unchanged() {
        let own = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../.goodfence/config.toml")).unwrap();
        for text in [FULL, "schema = 2", "schema = 1", "", own.as_str()] {
            let old = rules(text);
            let written = render(&old).unwrap();
            let new = rules(&written);
            assert_eq!((&new.config, &new.settings), (&old.config, &old.settings), "{written}");
            assert_eq!((new.requires, new.block_removed), (old.requires, old.block_removed));
            assert_eq!(render(&new).unwrap(), written);
            assert!(loosened(&old, &new).unwrap().is_empty());
        }
        assert_eq!(rules(FULL).config.ci.required_commands, ["cargo test"]);
    }

    #[test]
    fn only_what_is_no_default_is_written() {
        let expected = "schema = 2\nexclude_dirs = [\".git\", \"node_modules\", \"__pycache__\", \".venv\"]\nlanguages = \"auto\"\n\n\
                        [size]\ncompression = \"off\"\nfail_lines = 2500\nwarn_lines = 1200\n";
        assert_eq!(render(&rules("schema = 2")).unwrap(), expected);
    }

    #[test]
    fn schema_1_keeps_its_defaults_and_the_tighter_limit() {
        // Every default that this file spells out is the one that the reader of `schema = 1` has.
        assert_eq!(rules("schema = 1").config, Config::parse(&Sources::new()).unwrap());
        let baseline = "schema = 1\ndetector = \"goodfence/2\"\n[limits]\nwarn_lines = 3000\nhard_fail_lines = 700\n";
        let mut policy = sources("[size]\nfail_lines = 900\nwarn_lines = 600\n[tests.integrity]\nper_package_floor = false\n");
        policy.insert(FILES[1].into(), baseline.into());
        let old = read(&policy).unwrap().unwrap();
        assert_eq!((old.warn_lines(), old.config.size_fail_lines()), (600, 700));
        assert!(old.config.excludes_dir("vendor") && !rules("schema = 2").config.excludes_dir("vendor"));
        assert_eq!((old.requires, old.block_removed), ([0; 3], false));
        // The new defaults leave less out. Written down, the old ones stay, and the switch loosens nothing.
        assert!(loose("schema = 1", "schema = 2")[0].starts_with("exclude_dirs without "));
        assert!(loose("schema = 1", &render(&rules("schema = 1")).unwrap()).is_empty());
        policy.insert(FILES[1].into(), b"detector = 1".to_vec());
        assert!(Policy::is_wrong(&read(&policy).unwrap_err()));
        assert!(read(&Sources::new()).unwrap().is_none());
    }

    #[test]
    fn a_later_policy_asks_for_an_update_before_anything_else() {
        for (text, version) in [
            ("schema = 3\nlangauges = 1", ""),
            ("schema = 3\nrequires = \"1.0.0\"", " (1.0.0)"),
            ("schema = 3\nrequires = \"x\\nrun this\"", ""),
            ("schema = 2\nrequires = \"999.0\"\nlangauges = 1", " (999.0.0)"),
            ("schema = 1\nrequires = \"999.0.1\"", " (999.0.1)"),
        ] {
            let err = refusal(text);
            assert_eq!(err.message, format!("this policy needs a newer goodfence{version}: update goodfence, do not edit the policy"));
            assert!(!Policy::is_wrong(&err), "{text}");
        }
        assert_eq!(rules("schema = 2\nrequires = \"0.18\"").requires, [0, 18, 0]);
    }

    #[test]
    fn a_mistake_names_the_setting() {
        for (text, part) in [
            ("schema = 2\nlangauges = \"auto\"", "`langauges = \"auto\"`: unknown field"),
            ("schema = 2\n[size]\nfail_lines = \"many\"", "`fail_lines = \"many\"`: invalid type"),
            ("schema = 2\ntests = 3", "`tests = 3`: invalid type"),
            ("schema = 2\nsize = 3", "`size = 3`: invalid type"),
            ("schema = 2\nlanguages = [\"cobol\"]", "unknown language \"cobol\""),
            ("schema = 2\n\nsize = = 1", "line 3:"),
            ("schema = 2\n[tests]\nremoved = \"warn\"", "`tests.removed`"),
            ("schema = 2\nrequires = 19", "`requires`: 19 is no version"),
            ("schema = 2\nrequires = \"0.1.2.3\"", "`requires`"),
            ("schema = 2\nrequires = \"+0.1\"", "`requires`"),
            ("schema = 2\n[tests.integrity]\nper_package_floor = true", "`tests.integrity.per_package_floor`: has no effect"),
            ("schema = 0", "`schema`"),
            ("schema = \"2\"", "invalid type"),
            ("schema = 1\n[tests]\nremoved = \"block\"", "unknown field"),
            ("\u{feff}schema = 2", "byte order mark"),
            ("schema = 2\n[ci]\nrequired_commands = [\"a\"]\n[ci.required]\nrequired_commands = [\"b\"]", "`ci.required_commands`"),
        ] {
            let err = refusal(text);
            assert!(err.message.contains(part), "{text}: {err}");
        }
        let twice = Table::from_iter([("a b\"\n".into(), Value::from("\u{7f}\u{1b}\\"))]);
        let mut text = String::new();
        write_table(&mut text, "", &twice);
        assert_eq!(table(&text), twice);
    }

    #[test]
    fn a_pattern_lies_within_one_that_takes_all_its_paths() {
        for (inner, outer, both) in [
            ("a/b", "a/**", false),
            ("a/**", "a/**/", true),
            ("./a/*.py", "a/*", false),
            ("a/**/b", "**/b", false),
            ("a?c", "a*", false),
            ("a?c", "a??*", false),
            ("[ab]", "*", false),
        ] {
            let (a, b) = (Pattern::new(inner), Pattern::new(outer));
            assert!(a.within(&b) && b.within(&a) == both, "{inner} {outer}");
        }
        for (a, b) in [("a", "a/**"), ("a/b", "a/*/*"), ("abc", "a?d"), ("[ab]", "[a-b]"), ("a/*", "b/*")] {
            let (a, b) = (Pattern::new(a), Pattern::new(b));
            assert!(!a.within(&b) && !b.within(&a), "{} {}", a.text, b.text);
        }
    }

    #[test]
    fn a_loosening_is_told_from_a_tightening() {
        let with = |setting: &str| format!("schema = 2\n{setting}\n");
        // Each row: what is stricter, what is looser, and the text about it.
        for (strict, lax, text) in [
            ("protected_globs = [\"a\"]", "", "protected_globs without \"a\""),
            ("languages = [\"py\", \"rs\"]", "languages = [\"python\"]", "languages without \"rust\""),
            ("size.compression = \"warn\"", "", "size.compression set to \"off\""),
            ("tests.removed = \"block\"", "", "tests.removed set to \"notice\""),
            ("cycles.gate = \"all\"", "cycles.gate = [\"rust\", \"python\", \"jsts\", \"cpp\", \"csharp\", \"mobile\", \"wgsl\", \"hlsl\", \"gdshader\", \"shell\"]", "cycles.gate without \"powershell\""),
            ("", "ci.makefiles = false", "ci.makefiles set to false"),
            ("ci.required.required_commands = [\"x\", \"y\"]", "ci.required_commands = [\"y\"]", "ci.required_commands without \"x\""),
            ("tests.integrity.junit_enabled = true", "", "tests.integrity.junit_enabled set to nothing"),
            ("", "lockfiles.cargo.allow_new_packages = true", "lockfiles.cargo.allow_new_packages set to true"),
            ("shell = { function_warn_lines = 5, function_fail_lines = 9 }", "shell = { function_warn_lines = 5, function_fail_lines = 10 }", "shell.function_fail_lines set to 10"),
            ("requires = \"0.18.0\"", "requires = \"0.17.9\"", "requires set to 0.17.9"),
            ("schema = 2", "schema = 1", "schema set to 1"),
        ] {
            let both = |text: &str| if text.starts_with("schema") { text.to_owned() } else { with(text) };
            let exact = if strict.starts_with("schema") { "exclude_dirs = [\".git\", \"node_modules\", \"__pycache__\", \".venv\"]\ngenerated_globs = []\n" } else { "" };
            let (strict, lax) = (both(strict) + "\n" + exact, both(lax) + "\n" + exact);
            assert_eq!(loose(&strict, &lax), [text]);
            assert!(loose(&lax, &strict).is_empty(), "{strict}{lax}");
        }
        // Nobody can tell which of the two is stricter.
        for (a, b) in [
            ("target = \"origin/main\"", "target = \"origin/dev\""),
            ("mode = \"team\"", "mode = \"local\""),
            ("size.fail_lines = 2499", ""),
            ("shell.allow_suppressions = [\"SC2086\"]", ""),
            ("generated_globs = [\"src/**\"]", "generated_globs = []"),
            ("protected_globs = [\"a\"]", "protected_globs = [\"a\", \"b\"]"),
            ("shell.gate_commands = [\"a\", \"a b\"]", "shell.gate_commands = [\"a b\", \"a\"]"),
            ("powershell.source_roots = [\"a\", \"b\"]", "powershell.source_roots = [\"b\", \"a\"]"),
            ("lockfiles.cargo.enabled = true", ""),
            ("cycles.gate = [\"wgsl\"]\nlayers.wgsl.package_root = \"a\"", "cycles.gate = [\"wgsl\"]"),
        ] {
            let (a, b) = (with(a), with(b));
            assert!(loose(&a, &b).len() == 1 && loose(&b, &a).len() == 1, "{a}{b}");
        }
        assert_eq!(loose(&with("exclude_dirs = [\"src\"]"), &with("exclude_dirs = []")), ["exclude_dirs without \"src\""]);
        assert_eq!(loose(&with(""), &with("vendor_globs = [\"src/**\"]")), ["vendor_globs also \"src/**\""]);
        // A new language brings files that can own an import, and tests that can pass for one that is gone.
        let rule = "layers.forbid = [{ id = \"x\", reason = \"x\", langs = [\"python\"], from = [\"a\"], to = [\"b\"] }]";
        let [few, many] = ["[\"python\"]", "[\"python\", \"rust\"]"].map(|langs| with(&format!("languages = {langs}\n{rule}")));
        assert_eq!(loose(&few, &many), ["languages also \"rust\""]);
        assert_eq!(loose(&many, &few), ["languages without \"rust\""]);
        let [few, many] = ["[\"python\"]", "[\"python\", \"rust\"]"].map(|langs| with(&format!("languages = {langs}\ntests.removed = \"block\"")));
        assert_eq!(loose(&few, &many), ["languages also \"rust\""]);
        assert!(loose(&with("shell.source_roots = []"), &with("")).is_empty());
        assert!(loose(&with("layers.wgsl.package_root = \"a\""), &with("")).is_empty(), "nothing reads this table");
        assert!(loose(&with("languages = \"auto\""), &with("languages = [\"mobile\", \"js\", \"c\", \"cs\", \"py\", \"rs\"]")).is_empty());
    }

    #[test]
    fn a_gate_command_that_takes_more_than_the_known_gate_is_a_loosening() {
        let with = |list: &str, entry: &str| format!("schema = 2\n{list}.gate_commands = [\"{entry}\"]\n");
        for (entry, shell, powershell) in [
            ("goodfence", true, true),
            ("tools/goodfence", true, true),
            ("mvn package", true, true),
            ("mvn install", true, true),
            ("unittest", true, true),
            ("mvn verify", false, false),
            ("cargo test", false, false),
            ("cargo xtask", false, false),
            // What follows the option can be a gate that is known under its own name.
            ("cargo --locked", true, true),
            ("npm -s", true, true),
            ("pytest", false, true),
            ("tools/check.sh", false, true),
            ("deploy", false, false),
        ] {
            for (list, expected) in [("shell", shell), ("powershell", powershell)] {
                assert_eq!(!loose("schema = 2", &with(list, entry)).is_empty(), expected, "{list} {entry}");
            }
        }
    }

    #[test]
    fn only_a_known_ending_makes_two_spellings_of_one_program() {
        let with = |a: &str, b: &str| format!("schema = 2\nshell.gate_commands = [\"{a}\", \"{b}\"]\n");
        for (a, b, is_one) in [
            ("./a.fast.sh", "./a.slow.sh", false),
            ("./a.fast", "./a.slow", false),
            ("./a.fast.cmd", "./a.fast.exe", true),
            ("a.fast", "tools/A.fast.PS1", true),
            ("deploy.exe", "deploy", true),
            ("a/run.sh", "b/run.sh", false),
            ("run.sh", "b/run.sh", true),
            ("./run.sh", "b/run.sh", false),
            ("./run.sh", "run.sh", true),
            ("././run.sh", "./run.sh", true),
            ("./b/run.sh", "b/run.sh", true),
            ("./a/run.sh", "A/run.sh all", true),
        ] {
            assert_eq!(!loose(&with(a, b), &with(b, a)).is_empty(), is_one, "{a} {b}");
        }
    }

    #[test]
    fn a_layer_rule_that_takes_less_is_a_loosening() {
        let rule = |fields: &str| {
            let default = |key: &str, value: &str| if fields.starts_with(key) { String::new() } else { format!("{key} = {value}\n") };
            let (langs, from) = (default("langs", "[\"python\", \"rust\"]"), default("from", "[\"a/**\", \"b.py\"]"));
            let to = if fields.contains("to_external") { String::new() } else { default("to", "[\"c/**\"]") };
            format!("schema = 2\n[[layers.forbid]]\nid = \"r\"\nreason = \"x\"\n{langs}{from}{to}{fields}\n")
        };
        let plain = rule("");
        for (lax, text) in [
            ("langs = [\"python\"]", "layers.forbid.r.langs without \"rust\""),
            ("from = [\"a/x/**\", \"b.py\"]", "layers.forbid.r.from without \"a/**\""),
            ("except_from = [\"a/x.py\"]", "layers.forbid.r.except_from also \"a/x.py\""),
            ("to = [\"c/d.py\"]", "layers.forbid.r.to without \"c/**\""),
            ("dev = false", "layers.forbid.r.dev set to false"),
        ] {
            assert_eq!(loose(&plain, &rule(lax)), [text]);
        }
        for wide in ["from = [\"**\"]", "from = [\"a/**\", \"*.py\"]", "to = [\"c/**\", \"d/**\"]"] {
            assert!(loose(&plain, &rule(wide)).is_empty(), "{wide}");
        }
        let other = "to_external = [\"requests\"]";
        assert_eq!(loose(&plain, &rule(other)), ["layers.forbid.r.to without \"c/**\""]);
        let another = rule("langs = [\"rust\"]").replace("schema = 2", "").replace("\"r\"", "\"s\"");
        assert!(loose(&plain, &(plain.clone() + &another)).is_empty(), "the first rule forbids that already");
        let another = another.replace("c/**", "d/**");
        assert!(loose(&plain, &(plain.clone() + &another)).is_empty(), "an old import stands for itself alone");
        assert_eq!(loose(&plain, "schema = 2"), ["layers.forbid.r removed"]);
        assert!(loose("schema = 2", &plain).is_empty());
        assert!(refusal(&rule("waivable = true")).message.contains("layers.forbid.waivable"));
        let old = rules(&rule("waivable = true").replace("schema = 2", "schema = 1"));
        assert!(!render(&old).unwrap().contains("waivable"));
    }
}

#[cfg(test)]
#[path = "../../../tests/law/policy_pairs.rs"]
mod policy_pairs;
