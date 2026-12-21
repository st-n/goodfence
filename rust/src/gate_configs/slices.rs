#![forbid(unsafe_code)]
//! Canonical linter-config slice hashing (parity with `gate_slices.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::{graph::sha256, resolvers::Sources};

use super::{
    common::{GateEvalConfig, GateFinding},
    makefile::decode_utf8_bounded,
    yaml::{YamlKind, YamlNode, parse_yaml_subset},
};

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
const ESLINT_JS_NAMES: &[&str] = &[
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
    None
}

fn copy_json_string(src: &str, start: usize, out: &mut String) -> usize {
    let mut chars = src[start..].char_indices();
    if let Some((_, quote)) = chars.next() {
        out.push(quote);
    }
    while let Some((off, ch)) = chars.next() {
        out.push(ch);
        if ch == '\\' {
            if let Some((_, esc)) = chars.next() {
                out.push(esc);
            }
            continue;
        }
        if ch == '"' {
            return start + off + 1;
        }
    }
    src.len()
}

pub fn strip_jsonc(text: &str) -> Result<String, &'static str> {
    let bytes = text.as_bytes();
    let mut no_comments = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'"' {
            i = copy_json_string(text, i, &mut no_comments);
        } else if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let Some(rel) = text[i + 2..].find("*/") else {
                return Err("jsonc-unterminated-comment");
            };
            let end = i + 2 + rel;
            for _ in text[i + 2..end].bytes().filter(|&b| b == b'\n') {
                no_comments.push('\n');
            }
            i = end + 2;
        } else {
            let ch = text[i..].chars().next().unwrap();
            no_comments.push(ch);
            i += ch.len_utf8();
        }
    }
    let src_bytes = no_comments.as_bytes();
    let mut cleaned = String::with_capacity(no_comments.len());
    let mut j = 0;
    while j < src_bytes.len() {
        let c = src_bytes[j];
        if c == b'"' {
            j = copy_json_string(&no_comments, j, &mut cleaned);
        } else if c == b',' {
            let mut k = j + 1;
            while k < src_bytes.len() && matches!(src_bytes[k], b' ' | b'\t' | b'\n' | b'\r') {
                k += 1;
            }
            if k < src_bytes.len() && matches!(src_bytes[k], b'}' | b']') {
                j += 1;
            } else {
                cleaned.push(',');
                j += 1;
            }
        } else {
            let ch = no_comments[j..].chars().next().unwrap();
            cleaned.push(ch);
            j += ch.len_utf8();
        }
    }
    Ok(cleaned)
}

fn toml_to_json(val: &toml::Value) -> serde_json::Value {
    match val {
        toml::Value::String(s) => serde_json::Value::String(s.clone()),
        toml::Value::Integer(n) => serde_json::Value::Number((*n).into()),
        toml::Value::Float(f) => {
            if f.is_nan() {
                serde_json::Value::String("NaN".into())
            } else if f.is_infinite() {
                serde_json::Value::String(if f.is_sign_positive() { "inf" } else { "-inf" }.into())
            } else {
                serde_json::Number::from_f64(*f)
                    .map_or_else(|| serde_json::Value::String(f.to_string()), serde_json::Value::Number)
            }
        }
        toml::Value::Boolean(b) => serde_json::Value::Bool(*b),
        toml::Value::Datetime(dt) => serde_json::Value::String(dt.to_string()),
        toml::Value::Array(arr) => serde_json::Value::Array(arr.iter().map(toml_to_json).collect()),
        toml::Value::Table(tbl) => {
            let mut map = serde_json::Map::new();
            let sorted: BTreeMap<&String, &toml::Value> = tbl.iter().collect();
            for (k, v) in sorted {
                map.insert(k.clone(), toml_to_json(v));
            }
            serde_json::Value::Object(map)
        }
    }
}

fn parse_yaml_plain_scalar(value: &str) -> serde_json::Value {
    match value {
        "true" | "True" | "TRUE" => return serde_json::Value::Bool(true),
        "false" | "False" | "FALSE" => return serde_json::Value::Bool(false),
        _ => {}
    }
    let b = value.as_bytes();
    let body = b.strip_prefix(b"-").unwrap_or(b);
    if !body.is_empty() && body.iter().all(u8::is_ascii_digit) && let Ok(n) = value.parse::<i64>() {
        return serde_json::Value::Number(n.into());
    }
    if (value.contains('.') || value.contains('e') || value.contains('E'))
        && !body.is_empty()
        && body[0].is_ascii_digit()
        && let Ok(f) = value.parse::<f64>()
        && f.is_finite()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return serde_json::Value::Number(num);
    }
    serde_json::Value::String(value.to_owned())
}

fn yaml_to_json(node: &YamlNode) -> serde_json::Value {
    match &node.kind {
        YamlKind::Null => serde_json::Value::Null,
        YamlKind::Scalar { value, quoted, .. } => {
            if *quoted {
                serde_json::Value::String(value.clone())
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
    let Some(kind) = slice_kind(path) else {
        return Ok(None);
    };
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
                    Ok((!map.is_empty()).then(|| hash_canonical_json(&serde_json::Value::Object(map))))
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
                    Ok((!map.is_empty()).then(|| hash_canonical_json(&serde_json::Value::Object(map))))
                }
                SliceKind::TomlFull => {
                    if tbl.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(hash_canonical_json(&toml_to_json(&doc))))
                    }
                }
                _ => unreachable!(),
            }
        }
        SliceKind::Tsconfig => {
            let cleaned = strip_jsonc(&text).map_err(str::to_owned)?;
            let doc: serde_json::Value =
                serde_json::from_str(&cleaned).map_err(|_| "config-slice-malformed-json".to_owned())?;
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
            Ok((!sl.is_empty()).then(|| hash_canonical_json(&serde_json::Value::Object(sl))))
        }
        SliceKind::Eslint => {
            let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
            if name.ends_with(".yml") || name.ends_with(".yaml") {
                let node = parse_yaml_subset(raw).map_err(|e| e.cause.to_owned())?;
                let obj = yaml_to_json(&node);
                return Ok((!is_empty_json_slice(&obj)).then(|| hash_canonical_json(&obj)));
            }
            if name.ends_with(".json") {
                let cleaned = strip_jsonc(&text).map_err(str::to_owned)?;
                let doc: serde_json::Value =
                    serde_json::from_str(&cleaned).map_err(|_| "config-slice-malformed-json".to_owned())?;
                return Ok((!is_empty_json_slice(&doc)).then(|| hash_canonical_json(&doc)));
            }
            if name == ".eslintrc" {
                if let Ok(cleaned) = strip_jsonc(&text)
                    && let Ok(doc) = serde_json::from_str::<serde_json::Value>(&cleaned)
                {
                    return Ok((!is_empty_json_slice(&doc)).then(|| hash_canonical_json(&doc)));
                }
                let node = parse_yaml_subset(raw).map_err(|_| "config-slice-malformed-json".to_owned())?;
                let obj = yaml_to_json(&node);
                return Ok((!is_empty_json_slice(&obj)).then(|| hash_canonical_json(&obj)));
            }
            let norm = text
                .split('\n')
                .map(str::trim)
                .filter(|ln| !ln.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            Ok((!norm.is_empty()).then(|| sha256(norm.as_bytes())))
        }
    }
}

pub(crate) fn evaluate_config_slices(
    base_files: &Sources,
    cand_files: &Sources,
    touched: &BTreeSet<String>,
    cfg: &GateEvalConfig<'_>,
    findings: &mut Vec<GateFinding>,
    notices: &mut Vec<String>,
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
                continue;
            }
        };
        if b_hash != c_hash {
            changed_slices.push(path);
        }
    }
    if changed_slices.is_empty() {
        return;
    }
    let changed_set: BTreeSet<&str> = changed_slices.iter().map(|s| s.as_str()).collect();
    let other_count = touched.iter().filter(|p| !changed_set.contains(p.as_str())).count();
    if other_count > 0 {
        for path in changed_slices {
            findings.push(GateFinding {
                rule: "goodfence-policy-mixed".into(),
                file: path.clone(),
                line: 1,
                symbol: "linter-config-slice".into(),
                expected: "separate PR for linter config changes".into(),
                actual: format!("linter config slice changed with {other_count} other file(s)"),
                detail: "canonical linter config slice cannot be modified alongside non-config edits".into(),
                anchor: format!("ci-slice\0{path}"),
            });
        }
    } else {
        for path in changed_slices {
            notices.push(format!("[OWNER REVIEW REQUIRED] linter config slice changed: {path}"));
        }
    }
}
