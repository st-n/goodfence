#![forbid(unsafe_code)]
//! Config takeovers: settings that a tool reads instead of a watched table.
//!
//! The rule reads the settings that count for a tool before and after a change, as data. Equal data is no takeover,
//! however the files moved. A file that it cannot read stands for itself: every change of it counts.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::resolvers::{Sources, classify, join, split};

use super::common::{GateEvalConfig, GateFinding, SETTINGS};
use super::exact::{PYRIGHT, strip_jsonc, toml_to_json};

const PYPROJECT: &str = "pyproject.toml";
/// Files that also serve other tools. A tool reads them only for its own section.
const SHARED: &[&str] = &[PYPROJECT, "setup.cfg", "tox.ini"];
const TOOLS: &[&str] = &["ruff", "pytest", "mypy", "pyright", "coverage", "cargo"];
/// Tool, file, and section with the settings ("" is the whole file).
pub(super) type Place = (&'static str, &'static str, &'static str);
/// Where a tool finds its settings, in its own order. Run a new name against the real tool first.
pub(super) const PLACES: &[Place] = &[
    ("ruff", ".ruff.toml", ""),
    ("ruff", "ruff.toml", ""),
    ("ruff", PYPROJECT, "tool.ruff"),
    ("pytest", "pytest.toml", "pytest"),
    ("pytest", ".pytest.toml", "pytest"),
    ("pytest", "pytest.ini", "pytest"),
    ("pytest", ".pytest.ini", "pytest"),
    ("pytest", PYPROJECT, "tool.pytest"),
    ("pytest", "tox.ini", "pytest"),
    ("pytest", "setup.cfg", "tool:pytest"),
    ("mypy", "mypy.ini", "mypy"),
    ("mypy", ".mypy.ini", "mypy"),
    ("mypy", PYPROJECT, "tool.mypy"),
    ("mypy", "setup.cfg", "mypy"),
    ("pyright", "pyrightconfig.json", ""),
    ("pyright", PYPROJECT, "tool.pyright"),
    ("coverage", ".coveragerc", ""),
    ("coverage", ".coveragerc.toml", "tool.coverage"),
    ("coverage", "setup.cfg", "coverage:"),
    ("coverage", "tox.ini", "coverage:"),
    ("coverage", PYPROJECT, "tool.coverage"),
    ("cargo", ".cargo/config", ""),
    ("cargo", ".cargo/config.toml", ""),
];
/// Sections that coverage knows. It ignores any other `[coverage:...]`.
const COVERAGE: &[&str] = &["run", "report", "html", "xml", "json", "lcov", "paths"];
/// Flags of rustc that set the level of a lint, with their rank. A lint without a flag has the rank `UNSET`.
const LEVELS: &[(&str, u8)] = &[
    ("--allow", 0), ("-A", 0), ("--cap-lints", 0), ("--warn", 1), ("-W", 1), ("--force-warn", 1),
    ("--deny", 3), ("-D", 3), ("--forbid", 4), ("-F", 4),
];
const UNSET: u8 = 2;

/// Settings of ruff that choose rules.
const RULES: &[&str] = &["select", "ignore", "extend-select", "extend-ignore"];
/// The symbol of a finding of this rule. The text output shows the reason for it.
pub(crate) const SYMBOL: &str = "config-takeover";
/// Starts the content of a link; its target follows.
pub(crate) const LINK: u8 = 0;
/// Line ends of Python's `str.splitlines`, by which pytest reads its settings.
const SPLIT_LINES: &[char] = &['\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}', '\u{2029}'];

/// The folder and all folders above it, the nearest first; "" is the root.
fn upwards(dir: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(dir), |d| (!d.is_empty()).then(|| split(d).0))
}

/// Every folder that holds one of these files, however deep.
fn folders_of(paths: &[String]) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    for path in paths {
        for folder in upwards(split(path).0) {
            // The folders above a known one are known too.
            if !out.insert(folder) {
                break;
            }
        }
    }
    out
}

/// Files whose text the rule needs. A config can include any `.toml` file, the settings in an `.ini` or `.cfg` file can
/// stand behind a link, and `.cargo` itself can be a link.
pub(crate) fn is_takeover_path(path: &str) -> bool {
    let name = split(path).1;
    let is_open = [".toml", ".ini", ".cfg"].iter().any(|end| name.ends_with(end));
    name == ".cargo" || is_open || PLACES.iter().any(|place| place.1.ends_with(name) && split(place.1).1 == name)
}

/// Sections with their settings. Python's `configparser` ends a line only where Python's files do. So behind another sign
/// a comment goes on, and `STRICT` is `strict`, except in the sections of pytest.
fn parse_ini(text: &str) -> Value {
    let mut doc = parse_sections(text, &['\n', '\r'], str::to_lowercase);
    let of_pytest = parse_sections(text, SPLIT_LINES, str::to_owned);
    for section in ["pytest", "tool:pytest"] {
        doc.as_object_mut().map(|doc| doc.remove(section));
        if let Some(found) = of_pytest.get(section) {
            doc[section] = found.clone();
        }
    }
    doc
}

/// A deeper line goes on with the setting above it.
fn parse_sections(text: &str, line_ends: &[char], as_key: fn(&str) -> String) -> Value {
    let mut doc = Value::Object(Map::new());
    let (mut section, mut key, mut depth) = (String::new(), String::new(), usize::MAX);
    for full in text.split(line_ends) {
        let mut line = full.trim();
        let indent = full.len() - full.trim_start().len();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if indent <= depth {
            if let Some((name, _)) = line.strip_prefix('[').and_then(|rest| rest.rsplit_once(']')) {
                (section, depth) = (name.to_owned(), usize::MAX);
                if doc[&section].is_null() {
                    doc[&section] = Map::new().into();
                }
                continue;
            }
            let (name, value) = line.split_once(['=', ':']).unwrap_or((line, ""));
            (key, line, depth) = (as_key(name.trim()), value.trim(), indent);
            doc[&section][&key] = "".into();
        }
        let whole = format!("{}\n{line}", doc[&section][&key].as_str().unwrap_or_default());
        doc[&section][&key] = whole.trim().into();
    }
    doc
}

/// A link is the text of its target. Null: the file is not valid.
fn parse(name: &str, raw: &[u8]) -> Value {
    let text = String::from_utf8_lossy(raw).trim_start_matches('\u{feff}').to_owned();
    let doc = match name.rsplit('.').next() {
        _ if raw.starts_with(&[LINK]) => return text[1..].into(),
        Some("json") => strip_jsonc(&text, PYRIGHT).ok().and_then(|text| serde_json::from_str(&text).ok()),
        Some("ini" | "cfg" | "coveragerc") => Some(parse_ini(&text)),
        _ => toml::from_str(&text).ok().map(|table| toml_to_json(&toml::Value::Table(table))),
    };
    doc.filter(Value::is_object).unwrap_or_default()
}

/// Whether a tool of [`PLACES`] reads its settings from a file of this name, outside `pyproject.toml` and Cargo.
pub(super) fn is_tool_file(path: &str) -> bool {
    let name = split(path).1;
    PLACES.iter().any(|place| place.0 != "cargo" && place.1 != PYPROJECT && place.1 == name)
}

/// The settings that each tool reads from this one file, by tool. None: no tool has settings in it.
pub(super) fn tool_settings(path: &str, raw: &[u8]) -> Result<Option<Value>, String> {
    let name = split(path).1;
    let doc = parse(name, raw);
    if doc.is_string() {
        // A link: its target is the setting.
        return Ok(Some(doc));
    }
    if !doc.is_object() {
        return Err("config-slice-malformed".into());
    }
    let places = PLACES.iter().filter(|place| place.0 != "cargo" && place.1 == name);
    let tools: Map<String, Value> = places.filter_map(|&place| Some((place.0.to_owned(), Value::Object(pick(&doc, place)?)))).collect();
    Ok((!tools.is_empty()).then_some(Value::Object(tools)))
}

/// Whether this file switches pyright off and sets no rule beside that. Then `# pyright: basic` in a source adds checks.
pub(crate) fn switches_pyright_off(path: &str, raw: &[u8]) -> bool {
    const PLACES_ONLY: &[&str] = &["$schema", "include", "exclude", "ignore", "venv", "venvPath", "pythonVersion", "pythonPlatform"];
    let Ok(Some(tools)) = tool_settings(path, raw) else { return false };
    tools.get("pyright").and_then(Value::as_object).is_some_and(|settings| {
        settings.get("typeCheckingMode").and_then(Value::as_str) == Some("off")
            && settings.keys().all(|key| key == "typeCheckingMode" || PLACES_ONLY.contains(&key.as_str()))
    })
}

/// The settings of one tool in a parsed file. None: the tool goes on to the next file.
fn pick(doc: &Value, (_, name, section): Place) -> Option<Map<String, Value>> {
    let table = section.split('.').try_fold(doc, |at, key| at.get(key)).and_then(Value::as_object);
    let mut found = table.cloned().unwrap_or_default();
    // `[coverage:run]`, and `[mypy-module]` beside `[mypy]`
    for (key, val) in doc.as_object()? {
        let Some(key) = key.strip_prefix(section).filter(|key| !key.is_empty()) else { continue };
        let known = COVERAGE.contains(&key) && val.as_object().is_some_and(|sets| !sets.is_empty());
        if table.is_some() || section == "coverage:" && known {
            found.insert(key.to_owned(), val.clone());
        }
    }
    // An empty section wins too, but not `[tool.pytest]`.
    if !found.is_empty() || table.is_some() && section != "tool.pytest" {
        return Some(found);
    }
    doc.as_object().filter(|_| !SHARED.contains(&name)).cloned()
}

/// Fill `own` with the settings of a file that it starts from. Any setting of `own` stays, and its lists replace those below.
/// With `adds_up` the lists add up, as in Cargo and in the `extend-` settings of ruff.
fn merge(tool: &str, adds_up: bool, own: &mut Map<String, Value>, below: Map<String, Value>) {
    // The rules of each ruff file are one layer, and `select` drops the layers below it. Each `<` marks one layer down.
    let is_rule = |key: &str| tool == "ruff" && RULES.contains(&key.trim_end_matches('<'));
    let (has_rules, selects) = (own.keys().any(|key| is_rule(key)), own.contains_key("select"));
    for (key, val) in below {
        let adds_up = adds_up || key.starts_with("extend-");
        match (own.get_mut(&key), val) {
            (_, _) if is_rule(&key) && selects => {}
            (_, val) if is_rule(&key) && has_rules => drop(own.insert(key + "<", val)),
            (None, val) => drop(own.insert(key, val)),
            (Some(Value::Object(own)), Value::Object(val)) if key != "per-file-ignores" => merge(tool, adds_up, own, val),
            (Some(Value::Array(own)), Value::Array(val)) if adds_up => drop(own.splice(0..0, val)),
            _ => {}
        }
    }
}

fn list(val: Option<&Value>) -> Vec<Value> {
    val.map_or(vec![], |val| val.as_array().cloned().unwrap_or_else(|| vec![val.clone()]))
}

/// One side of the change.
struct Side<'a> {
    name: &'static str,
    /// Links, and the files that the rule can read. Each is parsed once.
    docs: BTreeMap<&'a str, Value>,
    touched: &'a BTreeSet<String>,
}

impl<'a> Side<'a> {
    fn both(base: &'a Sources, cand: &'a Sources, touched: &'a BTreeSet<String>) -> [Self; 2] {
        [("before", base), ("after", cand)].map(|(name, files)| {
            let known = files.iter().filter(|(path, raw)| is_takeover_path(path) || raw.starts_with(&[LINK]));
            Self { name, docs: known.map(|(path, raw)| (path.as_str(), parse(path, raw))).collect(), touched }
        })
    }

    /// The path behind links, of the file and of its folder. A link that leads nowhere is its own end.
    fn follow(&self, path: &str, seen: &mut BTreeSet<String>) -> String {
        let link = |p: &str| self.docs.get(p)?.as_str();
        let mut path = path.to_owned();
        while seen.insert(path.clone()) {
            let (dir, name) = split(&path);
            seen.insert(dir.to_owned());
            let folder = || join(&join(split(dir).0, link(dir)?)?, name);
            let Some(next) = link(&path).and_then(|target| join(dir, target)).or_else(folder) else { break };
            path = next;
        }
        path
    }

    /// Stands for a file that cannot be read. It is equal on both sides only while nobody touches the file.
    fn unread(&self, path: &str) -> String {
        format!("{path} {}", if self.touched.contains(path) { self.name } else { "" })
    }

    /// The settings in one file and in the files it starts from. None: the file is not there or has none for the tool.
    fn load(&self, path: &str, place: Place, seen: &mut BTreeSet<String>) -> Option<Map<String, Value>> {
        let real = self.follow(path, seen);
        let doc = self.docs.get(real.as_str()).or(self.docs.get(path))?;
        if !doc.is_object() {
            // The rule for the table reports a broken `pyproject.toml`.
            return (place.1 != PYPROJECT).then(|| Map::from_iter([(self.unread(&real), Value::Null)]));
        }
        let mut own = pick(doc, place)?;
        let extend = match place.0 { "ruff" => "extend", "pyright" => "extends", "cargo" => "include", _ => "" };
        for val in list(own.remove(extend).as_ref()).iter().rev() {
            let rel = val.as_str().or_else(|| val.get("path")?.as_str()).unwrap_or_default();
            let base = join(split(path).0, rel).unwrap_or_else(|| rel.to_owned());
            // A name of the tool itself, such as `pyproject.toml`, or a file with settings only
            let same = PLACES.iter().find(|p| p.0 == place.0 && p.1 == split(rel).1);
            if !seen.contains(&base) {
                let below = self.load(&base, *same.unwrap_or(&(place.0, place.1, "")), seen);
                merge(place.0, place.0 == "cargo", &mut own, below.unwrap_or_else(|| Map::from_iter([(self.unread(&base), Value::Null)])));
            }
        }
        Some(own)
    }

    /// The settings that count for a tool in the folder `dir`, from any file or from the watched table alone, with their files.
    fn settings(&self, tool: &str, dir: &str, table_only: bool) -> Option<(Map<String, Value>, BTreeSet<String>)> {
        let folders = if tool == "coverage" { 1 } else { usize::MAX };
        // pyright looks for its own file in all folders first.
        let find = |table: bool| {
            upwards(dir).take(folders).filter_map(move |dir| {
                let is_wanted = |file| if table { file == PYPROJECT } else { tool != "pyright" || file != PYPROJECT };
                let wanted = |p: &&Place| p.0 == tool && is_wanted(p.1);
                PLACES.iter().filter(wanted).find_map(|&place| {
                    let (path, mut files) = (join(dir, place.1)?, BTreeSet::new());
                    self.load(&path, place, &mut files).map(|values| (values, files))
                })
            })
        };
        let mut found = find(table_only).chain(find(true));
        let mut out = found.next()?;
        // Cargo adds the files of all folders up. Any other tool takes the first.
        for (values, files) in found.filter(|_| tool == "cargo") {
            merge(tool, true, &mut out.0, values);
            out.1.extend(files);
        }
        Some(out)
    }

    /// What the settings for a tool in the folder `dir` mean, and the files behind them. A meaning is a rank for each lint of
    /// Cargo, and what the rule cannot look into ranks lowest. For any other tool all settings together are one entry.
    fn meaning(&self, tool: &str, dir: &str) -> (BTreeMap<String, u8>, BTreeSet<String>) {
        let Some((doc, mut files)) = self.settings(tool, dir, false) else { return Default::default() };
        if tool != "cargo" {
            return (BTreeMap::from([(Value::Object(doc).to_string(), 0)]), files);
        }
        let mut ranks: BTreeMap<String, u8> = doc.iter().filter(|(_, v)| v.is_null()).map(|(k, _)| (k.clone(), 0)).collect();
        let mut outside = |rel: &str| {
            let near = |d| Some(self.follow(&join(d, rel)?, &mut files)).filter(|p| self.touched.contains(p));
            (self.unread(&upwards(dir).find_map(near).unwrap_or_else(|| rel.to_owned())), 0)
        };
        let build = doc.get("build");
        let set = |key| build.and_then(|b| b.get(key)).and_then(Value::as_str);
        ranks.insert("warnings".into(), match set("warnings") { Some("allow") => 0, Some("deny") => 3, _ => UNSET });
        ranks.extend(["rustc", "rustc-wrapper", "rustc-workspace-wrapper"].into_iter().filter_map(set).map(&mut outside));
        let targets = doc.get("target").and_then(Value::as_object).into_iter().flatten().map(|(name, t)| (name.as_str(), Some(t)));
        for (scope, table) in [("", build)].into_iter().chain(targets) {
            for key in ["rustflags", "rustdocflags"] {
                let flags = list(table.and_then(|t| t.get(key)));
                let mut words = flags.iter().filter_map(Value::as_str).flat_map(str::split_whitespace);
                while let Some(word) = words.next() {
                    if let Some((rest, rank)) = LEVELS.iter().find_map(|l| Some((word.strip_prefix(l.0)?, l.1))) {
                        let lint = if rest.is_empty() { words.next().unwrap_or_default() } else { rest.trim_start_matches('=') };
                        ranks.insert(format!("{scope} {key} {}", lint.replace('-', "_")), rank);
                    }
                    ranks.extend(word.strip_prefix('@').map(&mut outside));
                }
            }
        }
        (ranks, files)
    }

    /// The folder of the workspace that Cargo uses in `dir`.
    fn workspace<'d>(&self, dir: &'d str) -> &'d str {
        let manifests = || upwards(dir).filter_map(|dir| Some((dir, self.docs.get(join(dir, "Cargo.toml")?.as_str())?)));
        manifests().find(|(_, doc)| doc.get("workspace").is_some()).or_else(|| manifests().next()).map_or(dir, |(dir, _)| dir)
    }
}

/// A table without a setting in it, at any depth.
fn says_nothing(val: &Value) -> bool {
    val.as_object().is_some_and(|table| table.values().all(says_nothing))
}

/// Whether each tool still gets the same settings in the folder of this file. A link that is new or leads somewhere else is
/// always looked at: whoever edits the file behind it need not know that it holds settings.
pub(super) fn keeps_settings(base: &Sources, cand: &Sources, touched: &BTreeSet<String>, path: &str) -> bool {
    let (dir, name) = split(path);
    let [old, new] = Side::both(base, cand, touched);
    let same = |tool| old.meaning(tool, dir).0 == new.meaning(tool, dir).0;
    if name == PYPROJECT {
        return TOOLS.iter().all(|&tool| same(tool));
    }
    // Where a table counts, the rule for takeovers judges the file. Settings where there were none weaken nothing.
    let had_none = |tool| old.settings(tool, dir, false).is_none_or(|(sets, _)| sets.values().all(says_nothing));
    let judged_elsewhere = |tool| old.settings(tool, dir, true).is_some() || had_none(tool);
    let is_link = new.docs.get(path).is_some_and(Value::is_string);
    is_tool_file(path) && !is_link && TOOLS.iter().all(|&tool| judged_elsewhere(tool) || same(tool))
}

/// The names of all files below a folder.
fn names_in<'p>(paths: &'p [String], dir: &str) -> BTreeSet<&'p str> {
    paths.iter().filter_map(|path| path.strip_prefix(dir)?.strip_prefix('/')).collect()
}

/// Settings that a tool reads instead of a watched table count like an edit of that table. Without a table, the settings of
/// its own file count, and the files that it starts from or leads to are watched like it.
pub(super) fn evaluate_takeovers(
    base_files: &Sources,
    cand_files: &Sources,
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
    findings: &mut Vec<GateFinding>,
    notices: &mut Vec<String>,
) {
    let [old, new] = Side::both(base_files, cand_files, touched);
    let sets = |doc: &Value, table| doc.pointer(table).and_then(Value::as_object).is_some_and(|table| !table.is_empty());
    let manifests = old.docs.iter().filter(|(path, doc)| {
        split(path).1 == "Cargo.toml" && (cfg.includes)(path) && (sets(doc, "/lints") || sets(doc, "/workspace/lints"))
    });
    let lints: BTreeMap<&str, &str> = manifests.map(|(p, _)| (new.workspace(split(p).0), *p)).collect();
    // A new folder is a new project, except for Cargo, where the workspace decides.
    let known = folders_of(cfg.base_paths);
    let configs = base_files.keys().chain(cand_files.keys()).filter(|p| is_takeover_path(p) && (cfg.includes)(p));
    let dirs: BTreeSet<&str> = configs.flat_map(|p| upwards(split(p).0).take(2)).collect();
    let mut hits: BTreeMap<(&String, &str), Option<String>> = BTreeMap::new();
    let mut moved = BTreeSet::new();
    // A folder that is gone takes its settings along. A new folder with the same names of files is that folder, renamed.
    let alive = folders_of(cfg.cand_paths);
    let gone: Vec<(BTreeSet<&str>, &str)> =
        dirs.iter().filter(|dir| !alive.contains(*dir)).map(|dir| (names_in(cfg.base_paths, dir), *dir)).collect();
    let origins = |dir| {
        let names = if known.contains(dir) || gone.is_empty() { BTreeSet::new() } else { names_in(cfg.cand_paths, dir) };
        let renamed: Vec<&str> = gone.iter().filter(|old| old.0 == names).map(|old| old.1).collect();
        if renamed.is_empty() { vec![dir] } else { renamed }
    };
    let folders: Vec<(&str, Vec<&str>)> = dirs.iter().filter(|dir| alive.contains(*dir)).map(|dir| (*dir, origins(dir))).collect();
    for (&tool, (dir, origins)) in TOOLS.iter().flat_map(|tool| folders.iter().map(move |folder| (tool, folder))) {
        let table = if tool == "cargo" {
            lints.get(new.workspace(dir)).map(|p| p.to_string())
        } else {
            let found = origins.iter().filter(|dir| known.contains(*dir)).find_map(|dir| old.settings(tool, dir, true));
            found.and_then(|found| found.1.into_iter().find(|p| p.ends_with(PYPROJECT)))
        };
        // The rule for the table reports a file that is gone.
        if table.as_ref().is_some_and(|p| !(cfg.includes)(p) || !new.docs.contains_key(p.as_str())) {
            continue;
        }
        let had_settings = |dir: &&str| {
            known.contains(dir) && old.settings(tool, dir, false).is_some_and(|(sets, _)| !sets.values().all(says_nothing))
        };
        if table.is_none() && (tool == "cargo" || !origins.iter().any(had_settings)) {
            continue;
        }
        let (now, new_files) = new.meaning(tool, dir);
        let (was, old_files): (Vec<_>, Vec<_>) = origins.iter().map(|dir| old.meaning(tool, dir)).unzip();
        let rank = |ranks: &BTreeMap<String, u8>, name| ranks.get(name).copied().unwrap_or(UNSET);
        let same = was.iter().any(|was| was.keys().chain(now.keys()).all(|name| rank(&now, name) >= rank(was, name)));
        let old_files = old_files.into_iter().flatten().collect();
        // The rule for the table reports `pyproject.toml`. A link to source code does not make the code a setting.
        let [(old_code, was), (code, now)] = [old_files, new_files].map(|files| {
            let own = touched.iter().filter(|p| files.contains(*p) && !p.ends_with(PYPROJECT));
            own.partition::<Vec<_>, _>(|p| classify(p).is_some())
        });
        if !same {
            // A file that the tool does not read now took nothing over, unless it is the one that went away.
            for path in [now, was, code, old_code].into_iter().find(|files| !files.is_empty()).unwrap_or_default() {
                // Without a table, the rule for settings reports the tool's own file.
                if table.is_some() || !is_tool_file(path) {
                    hits.entry((path, tool)).or_insert(table.clone());
                }
            }
        } else if let Some(src) = table && tool != "cargo" && !now.is_empty() && new.settings(tool, dir, true).is_none() {
            moved.insert(format!("[OWNER REVIEW REQUIRED] [tool.{tool}] moved from {src} to {}; with the same settings", now[0]));
        }
    }
    notices.extend(moved);
    let is_broken = |side: &Side<'_>, path: &str| side.docs.get(path).is_some_and(Value::is_null);
    for ((path, tool), src) in hits {
        // Whoever repairs or deletes it took nothing over. The rule for settings says that it was broken.
        if tool != "cargo" && is_broken(&old, path) && !is_broken(&new, path) {
            continue;
        }
        let table = if tool == "cargo" { "[lints]".to_owned() } else { format!("[tool.{tool}]") };
        let reads = if new.docs.contains_key(path.as_str()) || !is_takeover_path(path) { "reads" } else { "no longer reads" };
        let role = src.map_or(" for its settings".to_owned(), |src| format!(", which goes before {table} in {src}"));
        let text = format!("{tool} {reads} {path}{role}");
        findings.push(GateFinding {
            rule: "goodfence-policy-mixed".into(),
            file: path.clone(),
            line: 1,
            symbol: SYMBOL.into(),
            expected: "the linter and compiler settings of the target".into(),
            actual: text,
            detail: SETTINGS.into(),
            anchor: format!("ci-takeover\0{path}\0{table}"),
        });
    }
}
