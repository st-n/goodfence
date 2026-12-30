#![forbid(unsafe_code)]
//! Canonical linter-config slice hashing (parity with `gate_slices.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::{graph::sha256, resolvers::Sources};

use super::{
    common::{GateEvalConfig, GateFinding, SETTINGS},
    exact::{ESLINT, TYPESCRIPT, close_jsonc, exact_json, exactly, number, string, strip_jsonc, toml_to_json},
    makefile::{decode_utf8_bounded, is_json_number},
    yaml::{YamlKind, YamlNode, parse_yaml_subset},
};

/// The symbol of a finding about the settings in one file.
const SYMBOL: &str = "linter-config-slice";
const PYPROJECT_SLICE_TOOLS: &[&str] = &["ruff", "mypy", "pyright", "pytest", "coverage"];
const TSCONFIG_NON_LINT_KEYS: &[&str] = &[
    "paths",
    "baseUrl",
    "rootDir",
    "rootDirs",
    "outDir",
    "outFile",
    "declarationDir",
    "tsBuildInfoFile",
    "incremental",
    "composite",
];
const TSCONFIG_TOP_KEYS: &[&str] = &["extends", "files", "include", "exclude"];
pub(super) const ESLINT_JS_NAMES: &[&str] = &[
    "eslint.config.js",
    "eslint.config.mjs",
    "eslint.config.cjs",
    "eslint.config.ts",
    "eslint.config.mts",
    "eslint.config.cts",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceKind {
    Pyproject,
    Cargo,
    Tsconfig,
    TomlFull,
    Eslint,
    /// A file of its own for the Python tools that `pyproject.toml` can also configure.
    PythonTool,
}

/// Whether a name belongs to TypeScript or ESLint for how it begins and ends, whatever stands between.
pub(super) fn is_named_by_ending(name: &str) -> bool {
    name.starts_with("tsconfig") && name.ends_with(".json") || name.starts_with(".eslintrc")
}

pub fn slice_kind(path: &str) -> Option<SliceKind> {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name == "pyproject.toml" {
        return Some(SliceKind::Pyproject);
    }
    if name == "Cargo.toml" {
        return Some(SliceKind::Cargo);
    }
    if name.starts_with("tsconfig") && name.ends_with(".json") {
        return Some(SliceKind::Tsconfig);
    }
    if matches!(name, "clippy.toml" | ".clippy.toml" | "deny.toml") {
        return Some(SliceKind::TomlFull);
    }
    if name.starts_with(".eslintrc") || ESLINT_JS_NAMES.contains(&name) {
        return Some(SliceKind::Eslint);
    }
    super::takeover::is_tool_file(path).then_some(SliceKind::PythonTool)
}

fn parse_yaml_plain_scalar(value: &str) -> serde_json::Value {
    match value {
        "true" | "True" | "TRUE" => return serde_json::Value::Bool(true),
        "false" | "False" | "FALSE" => return serde_json::Value::Bool(false),
        _ => {}
    }
    let b = value.as_bytes();
    let body = b.strip_prefix(b"-").unwrap_or(b);
    let whole = !body.is_empty() && body.iter().all(u8::is_ascii_digit);
    let real = value.contains(['.', 'e', 'E']) && body.first().is_some_and(u8::is_ascii_digit) && value.parse::<f64>().is_ok();
    if !whole && !real {
        return string(value);
    }
    // `010` is a number, but YAML versions disagree on which one.
    match number(value).filter(|_| is_json_number(value)) {
        Some(written) => exactly(&written),
        None => value.parse::<i64>().ok().filter(|_| is_json_number(value)).map_or_else(|| exactly(value), |n| n.into()),
    }
}

fn yaml_to_json(node: &YamlNode) -> serde_json::Value {
    match &node.kind {
        YamlKind::Null => serde_json::Value::Null,
        YamlKind::Scalar { value, quoted, .. } => {
            if *quoted {
                string(value)
            } else {
                parse_yaml_plain_scalar(value)
            }
        }
        YamlKind::Seq(items) => serde_json::Value::Array(items.iter().map(yaml_to_json).collect()),
        YamlKind::Map(entries) => {
            let mut sorted: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
            for (k, _, v) in entries {
                sorted.insert(k.as_str(), yaml_to_json(v));
            }
            let mut map = serde_json::Map::new();
            for (k, v) in sorted {
                map.insert(k.to_owned(), v);
            }
            serde_json::Value::Object(map)
        }
    }
}

fn canonicalize_json(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(obj) => {
            let sorted: BTreeMap<&String, &serde_json::Value> = obj.iter().collect();
            let mut map = serde_json::Map::new();
            for (k, v) in sorted {
                map.insert(k.clone(), canonicalize_json(v));
            }
            serde_json::Value::Object(map)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

fn json_ascii(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c <= '\u{7f}' {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

fn hash_canonical_json(val: &serde_json::Value) -> String {
    let canon = canonicalize_json(val);
    let compact = serde_json::to_string(&canon).unwrap_or_default();
    sha256(json_ascii(&compact).as_bytes())
}

fn is_empty_json_slice(val: &serde_json::Value) -> bool {
    val.is_null()
        || val.as_object().is_some_and(serde_json::Map::is_empty)
        || val.as_array().is_some_and(Vec::is_empty)
        || val.as_str().is_some_and(str::is_empty)
}

pub fn canonical_linter_slice_hash(path: &str, raw: &[u8]) -> Result<Option<String>, String> {
    let is_data = [".json", ".yml", ".yaml", ".eslintrc"].iter().any(|end| path.to_ascii_lowercase().ends_with(end));
    Ok(linter_slice(path, raw)?.map(|slice| match slice {
        serde_json::Value::String(code) if !is_data => sha256(code.as_bytes()),
        slice => hash_canonical_json(&slice),
    }))
}

/// The settings of a linter or compiler in a file, or the lines of one that is code.
fn linter_slice(path: &str, raw: &[u8]) -> Result<Option<serde_json::Value>, String> {
    let Some(kind) = slice_kind(path) else {
        return Ok(None);
    };
    if kind == SliceKind::PythonTool {
        // Read like the takeover rule reads it: through a link, and with a name in Latin-1 beside the settings.
        return super::takeover::tool_settings(path, raw);
    }
    let text = decode_utf8_bounded(raw, "config-slice")?;
    match kind {
        SliceKind::Pyproject | SliceKind::Cargo | SliceKind::TomlFull => {
            let doc: toml::Value =
                toml::from_str(&text).map_err(|_| "config-slice-malformed-toml".to_owned())?;
            let Some(tbl) = doc.as_table() else {
                return Err("config-slice-malformed-toml".into());
            };
            match kind {
                SliceKind::Pyproject => {
                    let Some(tool) = tbl.get("tool").and_then(toml::Value::as_table) else {
                        return Ok(None);
                    };
                    let mut map = serde_json::Map::new();
                    for &k in PYPROJECT_SLICE_TOOLS {
                        if let Some(v) = tool.get(k) {
                            map.insert(k.to_owned(), toml_to_json(v));
                        }
                    }
                    Ok((!map.is_empty()).then_some(serde_json::Value::Object(map)))
                }
                SliceKind::Cargo => {
                    let mut map = serde_json::Map::new();
                    if let Some(lints) = tbl.get("lints") {
                        map.insert("lints".into(), toml_to_json(lints));
                    }
                    if let Some(ws) = tbl.get("workspace").and_then(toml::Value::as_table)
                        && let Some(wlints) = ws.get("lints")
                    {
                        map.insert("workspace.lints".into(), toml_to_json(wlints));
                    }
                    Ok((!map.is_empty()).then_some(serde_json::Value::Object(map)))
                }
                SliceKind::TomlFull => {
                    if tbl.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(toml_to_json(&doc)))
                    }
                }
                _ => unreachable!(),
            }
        }
        SliceKind::PythonTool => unreachable!("answered above"),
        SliceKind::Tsconfig => {
            let cleaned = strip_jsonc(&text, TYPESCRIPT).map_err(str::to_owned)?;
            let doc: serde_json::Value =
                serde_json::from_str(&exact_json(&cleaned)).map_err(|_| "config-slice-malformed-json".to_owned())?;
            let Some(obj) = doc.as_object() else {
                return Err("config-slice-malformed-json".into());
            };
            let mut sl = serde_json::Map::new();
            if let Some(co_val) = obj.get("compilerOptions") {
                let Some(co) = co_val.as_object() else {
                    return Err("config-slice-malformed-json".into());
                };
                let mut filt = serde_json::Map::new();
                for (k, v) in co {
                    if !TSCONFIG_NON_LINT_KEYS.contains(&k.as_str()) {
                        filt.insert(k.clone(), v.clone());
                    }
                }
                if !filt.is_empty() {
                    sl.insert("compilerOptions".into(), serde_json::Value::Object(filt));
                }
            }
            for &key in TSCONFIG_TOP_KEYS {
                if let Some(v) = obj.get(key) {
                    sl.insert(key.into(), v.clone());
                }
            }
            Ok((!sl.is_empty()).then_some(serde_json::Value::Object(sl)))
        }
        SliceKind::Eslint => {
            let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
            if name.ends_with(".yml") || name.ends_with(".yaml") {
                let node = parse_yaml_subset(raw).map_err(|e| e.cause.to_owned())?;
                let obj = yaml_to_json(&node);
                return Ok((!is_empty_json_slice(&obj)).then_some(obj));
            }
            if name.ends_with(".json") {
                let cleaned = strip_jsonc(&text, ESLINT).map_err(str::to_owned)?;
                let doc: serde_json::Value =
                    serde_json::from_str(&exact_json(&cleaned)).map_err(|_| "config-slice-malformed-json".to_owned())?;
                return Ok((!is_empty_json_slice(&doc)).then_some(doc));
            }
            if name == ".eslintrc" {
                if let Ok(cleaned) = strip_jsonc(&text, ESLINT)
                    && let Ok(doc) = serde_json::from_str::<serde_json::Value>(&exact_json(&cleaned))
                {
                    return Ok((!is_empty_json_slice(&doc)).then_some(doc));
                }
                let node = parse_yaml_subset(raw).map_err(|_| "config-slice-malformed-json".to_owned())?;
                let obj = yaml_to_json(&node);
                return Ok((!is_empty_json_slice(&obj)).then_some(obj));
            }
            let norm = text
                .split('\n')
                .map(str::trim)
                .filter(|ln| !ln.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            Ok((!norm.is_empty()).then_some(serde_json::Value::String(norm)))
        }
    }
}

fn holds(whole: &serde_json::Value, part: &serde_json::Value) -> bool {
    match (whole, part) {
        (serde_json::Value::Object(whole), serde_json::Value::Object(part)) => {
            part.iter().all(|(key, val)| whole.get(key).is_some_and(|now| holds(now, val)))
        }
        _ => whole == part,
    }
}

/// Whether a setting is gone or different that the tool itself still obeyed in a broken file of the target. TypeScript
/// reports a missing bracket and goes on with the settings. The tools of the other files refuse a file that is no JSON or
/// TOML, so nothing was in force there.
fn loses_a_setting(path: &str, before: &[u8], after: Option<&[u8]>) -> bool {
    let slice = |raw: &[u8]| linter_slice(path, raw).ok().flatten().unwrap_or_default();
    let text = String::from_utf8_lossy(before);
    let obeyed = match slice_kind(path) {
        Some(SliceKind::Tsconfig) => close_jsonc(&text).unwrap_or_default(),
        Some(SliceKind::Eslint) => text.into_owned(),
        _ => return false,
    };
    let was = slice(obeyed.as_bytes());
    !was.is_null() && !holds(&after.map(slice).unwrap_or_default(), &was)
}

pub(crate) fn evaluate_config_slices(
    base_files: &Sources,
    cand_files: &Sources,
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
    keeps_settings: impl Fn(&str) -> bool,
    findings: &mut Vec<GateFinding>,
) {
    let slice_paths: Vec<&String> = touched
        .iter()
        .filter(|p| slice_kind(p).is_some() && (cfg.includes)(p))
        .collect();
    if slice_paths.is_empty() {
        return;
    }
    let mut changed_slices: Vec<&String> = Vec::new();
    for path in slice_paths {
        let base_res = base_files
            .get(path.as_str())
            .map(|raw| canonical_linter_slice_hash(path, raw));
        let c_hash = match cand_files.get(path.as_str()) {
            None => None,
            Some(raw) => match canonical_linter_slice_hash(path, raw) {
                Ok(h) => h,
                Err(err) => {
                    findings.push(GateFinding {
                        rule: "goodfence-parse-limit".into(),
                        file: path.clone(),
                        line: 1,
                        symbol: err.clone(),
                        expected: "valid linter configuration".into(),
                        actual: err,
                        detail: "linter configuration could not be parsed".into(),
                        anchor: format!("ci-slice-parse\0{path}"),
                    });
                    continue;
                }
            },
        };
        let b_hash = match base_res {
            None => None,
            Some(Ok(h)) => h,
            Some(Err(err)) => {
                findings.push(GateFinding {
                    rule: "goodfence-parse-limit".into(),
                    file: path.clone(),
                    line: 1,
                    symbol: format!("baseline:{err}"),
                    expected: "parseable baseline linter configuration".into(),
                    actual: err,
                    detail: "baseline linter configuration could not be parsed; cannot verify slice preservation".into(),
                    anchor: format!("ci-slice-base-parse\0{path}"),
                });
                if loses_a_setting(path, &base_files[path], cand_files.get(path).map(Vec::as_slice)) {
                    changed_slices.push(path);
                }
                continue;
            }
        };
        // An empty ESLint file sets nothing, but it can win over another one: in its folder, and a flat one also below.
        let (home, name) = path.split_at(path.rfind('/').map_or(0, |at| at + 1));
        let is_eslint = |path: &str| slice_kind(path) == Some(SliceKind::Eslint);
        let has_rival = is_eslint(path) && base_files.keys().filter(|p| *p != path && is_eslint(p)).any(|p| {
            p.strip_prefix(home).is_some_and(|rest| !name.starts_with('.') || !rest.contains('/'))
        });
        let or_empty = |hash: Option<String>, files: &Sources| hash.or((has_rival && files.contains_key(path)).then(String::new));
        if or_empty(b_hash, base_files) != or_empty(c_hash, cand_files) && !keeps_settings(path) {
            changed_slices.push(path);
        }
    }
    for path in changed_slices {
        findings.push(GateFinding {
            rule: "goodfence-policy-mixed".into(),
            file: path.clone(),
            line: 1,
            symbol: SYMBOL.into(),
            expected: "the linter and compiler settings of the target".into(),
            actual: "changed settings".into(),
            detail: SETTINGS.into(),
            anchor: format!("ci-slice\0{path}"),
        });
    }
}

#[cfg(test)]
mod comment_ends {
    use super::{super::takeover::tool_settings, canonical_linter_slice_hash};

    /// Settings behind a `//` comment, or nothing, as the tool that reads the file sees them.
    #[test]
    fn a_comment_ends_where_the_tool_ends_it() {
        let with = |end: &str, setting: &str| format!("{{\"include\": [\"src\"] // ok{end}, {setting}\n}}").into_bytes();
        let slice = |path: &str, end: &str| canonical_linter_slice_hash(path, &with(end, "\"compilerOptions\": {\"strict\": false}")).unwrap();
        for (path, end, seen) in [
            ("tsconfig.json", "\u{2028}", true),
            ("tsconfig.json", "\u{2029}", true),
            ("tsconfig.json", "\u{85}", false),
            (".eslintrc.json", "\r\n", true),
            (".eslintrc.json", "\u{2028}", false),
        ] {
            assert_eq!(slice(path, end) == slice(path, "\n"), seen, "{path} {}", end.escape_debug());
        }
        // These files are refused with a lone carriage return, whatever stands behind it.
        assert!(canonical_linter_slice_hash("tsconfig.json", b"{} // ok\r").is_err());
        let pyright = |end: &str| tool_settings("pyrightconfig.json", &with(end, "\"typeCheckingMode\": \"off\"")).unwrap();
        assert_eq!(pyright("\r"), pyright("\n"));
        assert_ne!(pyright("\u{2028}"), pyright("\n"));
        let ini = |name: &str, section: &str, end: &str| tool_settings(name, format!("[{section}]\na = 1\n# ok{end}b = 2\n").as_bytes()).unwrap();
        for (name, section, end, seen) in [
            ("mypy.ini", "mypy", "\r", true),
            ("mypy.ini", "mypy", "\u{85}", false),
            ("pytest.ini", "pytest", "\r", true),
            ("pytest.ini", "pytest", "\u{85}", true),
        ] {
            assert_eq!(ini(name, section, end) == ini(name, section, "\n"), seen, "{name} {}", end.escape_debug());
        }
    }
}
