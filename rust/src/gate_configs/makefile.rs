#![forbid(unsafe_code)]
//! `Makefile`/`justfile` recipe parser and `package.json` `scripts` parser (parity with `gate_slices.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use crate::shell::edges::split_ascii_ws;

use super::yaml::MAX_YAML_BYTES;

pub const MAX_GATE_CONFIG_BYTES: usize = MAX_YAML_BYTES;

pub fn decode_utf8_bounded(raw: &[u8], label: &str) -> Result<String, String> {
    if raw.len() > MAX_GATE_CONFIG_BYTES {
        return Err(format!("{label}-size-limit"));
    }
    if raw.contains(&0) {
        return Err(format!("{label}-encoding"));
    }
    let body = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
    let text = std::str::from_utf8(body).map_err(|_| format!("{label}-encoding"))?;
    let normalized = text.replace("\r\n", "\n");
    if normalized.contains('\r') {
        return Err(format!("{label}-encoding"));
    }
    Ok(normalized)
}

pub fn is_justfile_path(path: &str) -> bool {
    matches!(path.rsplit('/').next().unwrap_or(path), "justfile" | "Justfile" | ".justfile")
}

pub fn is_makefile_path(path: &str) -> bool {
    matches!(
        path.rsplit('/').next().unwrap_or(path),
        "Makefile" | "makefile" | "GNUmakefile" | "justfile" | "Justfile" | ".justfile"
    )
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MakeTarget {
    pub name: String,
    pub line: u32,
    pub prereqs: Vec<String>,
    pub recipes: Vec<(u32, bool, String)>,
    pub is_pwsh: bool,
}

const MAKE_COND_DIRECTIVES: &[&str] = &["if", "ifdef", "ifndef", "ifeq", "ifneq", "else", "endif"];
const MAKE_OTHER_DIRECTIVES: &[&str] = &[
    "include", "-include", "sinclude", "export", "unexport", "override", "define", "endef", "vpath",
];
const JUST_DIRECTIVES: &[&str] = &["alias", "export", "import", "mod", "set"];

fn strip_recipe_prefixes(raw_cmd: &str) -> (bool, String) {
    let mut s = raw_cmd.trim_start_matches([' ', '\t']);
    let mut ignore = false;
    while let Some(first) = s.as_bytes().first().copied() {
        if matches!(first, b'@' | b'-' | b'+') {
            if first == b'-' {
                ignore = true;
            }
            s = s[1..].trim_start_matches([' ', '\t']);
        } else {
            break;
        }
    }
    (ignore, s.to_owned())
}

fn is_valid_just_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'_' | b'-'))
}

fn is_pwsh_shebang(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("#!") else {
        return false;
    };
    let low = rest.to_ascii_lowercase();
    split_ascii_ws(&low).iter().any(|tok| {
        let base = tok.replace('\\', "/");
        let name = base.rsplit('/').next().unwrap_or(&base);
        matches!(name, "pwsh" | "pwsh.exe" | "powershell" | "powershell.exe")
    })
}

pub fn parse_makefile(path: &str, raw: &[u8]) -> Result<BTreeMap<String, MakeTarget>, String> {
    let text = decode_utf8_bounded(raw, "makefile")?;
    let is_just = is_justfile_path(path);
    let lines: Vec<&str> = text.split('\n').collect();
    let mut targets: BTreeMap<String, MakeTarget> = BTreeMap::new();
    let mut cur_names: Vec<String> = Vec::new();
    let mut cur_line: u32 = 1;
    let mut cur_prereqs: Vec<String> = Vec::new();
    let mut cur_recipes: Vec<(u32, bool, String)> = Vec::new();
    let mut cur_is_pwsh = false;
    let mut just_default_pwsh = false;
    let mut ignored_targets: BTreeSet<String> = BTreeSet::new();
    let mut ignore_all = false;

    let flush = |targets: &mut BTreeMap<String, MakeTarget>,
                 cur_names: &[String],
                 cur_line: u32,
                 cur_prereqs: &[String],
                 cur_recipes: &[(u32, bool, String)],
                 cur_is_pwsh: bool| {
        for tname in cur_names {
            targets
                .entry(tname.clone())
                .and_modify(|prev| {
                    prev.prereqs.extend(cur_prereqs.iter().cloned());
                    prev.recipes.extend(cur_recipes.iter().cloned());
                    prev.is_pwsh |= cur_is_pwsh;
                })
                .or_insert_with(|| MakeTarget {
                    name: tname.clone(),
                    line: cur_line,
                    prereqs: cur_prereqs.to_vec(),
                    recipes: cur_recipes.to_vec(),
                    is_pwsh: cur_is_pwsh,
                });
        }
    };

    let mut i = 0;
    while i < lines.len() {
        let ln = lines[i];
        let lno = i as u32 + 1;
        if ln.trim_matches([' ', '\t']).is_empty() {
            i += 1;
            continue;
        }
        let is_recipe = (if is_just { ln.starts_with([' ', '\t']) } else { ln.starts_with('\t') })
            && !cur_names.is_empty();
        if is_recipe {
            let mut chunks = vec![ln.trim_start_matches([' ', '\t']).to_owned()];
            let start_lno = lno;
            while chunks.last().is_some_and(|c| c.ends_with('\\')) && i + 1 < lines.len() {
                if let Some(last) = chunks.last_mut() {
                    last.pop();
                }
                i += 1;
                chunks.push(lines[i].trim_start_matches([' ', '\t']).to_owned());
            }
            let joined = chunks
                .into_iter()
                .filter(|c| !c.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if is_just && cur_recipes.is_empty() && joined.starts_with("#!") {
                if is_pwsh_shebang(&joined) {
                    cur_is_pwsh = true;
                }
                i += 1;
                continue;
            }
            if !joined.is_empty() && !joined.starts_with('#') {
                let (ign, cmd) = strip_recipe_prefixes(&joined);
                if !cmd.is_empty() {
                    cur_recipes.push((start_lno, ign, cmd));
                }
            }
            i += 1;
            continue;
        }
        let stripped = ln.trim_matches([' ', '\t']);
        if stripped.starts_with('#') {
            i += 1;
            continue;
        }
        let first_raw = stripped.split_whitespace().next().unwrap_or("");
        let first_tok = first_raw.split('(').next().unwrap_or(first_raw);
        if !is_just && MAKE_COND_DIRECTIVES.contains(&first_tok) {
            // Preserve current target ownership across Make conditionals.
            i += 1;
            continue;
        }
        if is_just && first_tok == "set" {
            let low = stripped.to_ascii_lowercase();
            if low.contains("shell") && (low.contains("pwsh") || low.contains("powershell")) {
                just_default_pwsh = true;
            }
        }
        let is_other_dir = if is_just {
            JUST_DIRECTIVES.contains(&first_tok)
        } else {
            MAKE_OTHER_DIRECTIVES.contains(&first_tok)
        };
        if is_other_dir {
            flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
            cur_names.clear();
            cur_prereqs.clear();
            cur_recipes.clear();
            cur_is_pwsh = false;
            i += 1;
            continue;
        }
        let colon = stripped.find(':');
        if colon.is_none_or(|c| c == 0 || stripped.as_bytes().get(c + 1) == Some(&b'=')) {
            if stripped.contains('=') {
                flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
                cur_names.clear();
                cur_prereqs.clear();
                cur_recipes.clear();
                cur_is_pwsh = false;
            }
            i += 1;
            continue;
        }
        let colon = colon.unwrap();
        let lhs = stripped[..colon].trim();
        if !is_just && lhs == ".IGNORE" {
            flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
            cur_names.clear();
            cur_prereqs.clear();
            cur_recipes.clear();
            cur_is_pwsh = false;
            let rhs = stripped[colon + 1..].split('#').next().unwrap_or("");
            let ign_list = split_ascii_ws(rhs);
            if ign_list.is_empty() {
                ignore_all = true;
            } else {
                ignored_targets.extend(ign_list);
            }
            i += 1;
            continue;
        }
        if (!is_just && (lhs.contains('=') || lhs.starts_with('.')))
            || (is_just && lhs.starts_with('['))
        {
            flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
            cur_names.clear();
            cur_prereqs.clear();
            cur_recipes.clear();
            cur_is_pwsh = false;
            i += 1;
            continue;
        }
        if is_just {
            let Some(head) = lhs.trim_start_matches('@').split_whitespace().next() else {
                flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
                cur_names.clear();
                cur_prereqs.clear();
                cur_recipes.clear();
                cur_is_pwsh = false;
                i += 1;
                continue;
            };
            if !is_valid_just_name(head) {
                flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
                cur_names.clear();
                cur_prereqs.clear();
                cur_recipes.clear();
                cur_is_pwsh = false;
                i += 1;
                continue;
            }
            flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
            cur_recipes.clear();
            cur_prereqs = split_ascii_ws(stripped[colon + 1..].split('#').next().unwrap_or(""));
            cur_names = vec![head.to_owned()];
            cur_is_pwsh = just_default_pwsh;
            cur_line = lno;
            i += 1;
            continue;
        }
        flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
        cur_recipes.clear();
        let rhs = &stripped[colon + 1..];
        let pre_part = if let Some((pre, inline_cmd)) = rhs.split_once(';') {
            let (ign, cmd) = strip_recipe_prefixes(inline_cmd);
            if !cmd.is_empty() {
                cur_recipes.push((lno, ign, cmd));
            }
            pre
        } else {
            rhs
        };
        cur_prereqs = split_ascii_ws(pre_part.split('#').next().unwrap_or(""));
        cur_names = split_ascii_ws(lhs);
        cur_is_pwsh = false;
        cur_line = lno;
        i += 1;
    }
    flush(&mut targets, &cur_names, cur_line, &cur_prereqs, &cur_recipes, cur_is_pwsh);
    if ignore_all || !ignored_targets.is_empty() {
        for (tname, tgt) in &mut targets {
            if ignore_all || ignored_targets.contains(tname) {
                for (_, ign, _) in &mut tgt.recipes {
                    *ign = true;
                }
            }
        }
    }
    Ok(targets)
}

// --- package.json `scripts` parser (serde Visitor duplicate-key detection at any depth) ---

struct DupCheckSeed<'a> {
    dup: &'a mut bool,
}

impl<'de> DeserializeSeed<'de> for DupCheckSeed<'_> {
    type Value = serde_json::Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(DupCheckVisitor { dup: self.dup })
    }
}

struct DupCheckVisitor<'a> {
    dup: &'a mut bool,
}

impl<'de> Visitor<'de> for DupCheckVisitor<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> { Ok(serde_json::Value::Bool(v)) }
    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> { Ok(serde_json::Value::Number(v.into())) }
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> { Ok(serde_json::Value::Number(v.into())) }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite float"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> { Ok(serde_json::Value::String(v.to_owned())) }
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> { Ok(serde_json::Value::String(v)) }
    fn visit_none<E>(self) -> Result<Self::Value, E> { Ok(serde_json::Value::Null) }
    fn visit_unit<E>(self) -> Result<Self::Value, E> { Ok(serde_json::Value::Null) }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(DupCheckSeed { dup: self.dup })? {
            out.push(elem);
        }
        Ok(serde_json::Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let val = map.next_value_seed(DupCheckSeed { dup: self.dup })?;
            if out.insert(key, val).is_some() {
                *self.dup = true;
            }
        }
        Ok(serde_json::Value::Object(out))
    }
}

fn find_json_script_lines(text: &str) -> BTreeMap<String, u32> {
    let b = text.as_bytes();
    let mut found = BTreeMap::new();
    let mut i = 0usize;
    let mut line: u32 = 1;
    let mut depth: i32 = 0;
    let mut in_scripts = false;
    let mut scripts_depth: i32 = 0;

    let parse_json_str = |start: usize, line: &mut u32| -> Option<(String, usize, u32)> {
        let sline = *line;
        let mut j = start + 1;
        while j < b.len() {
            if b[j] == b'\\' {
                if j + 1 < b.len() && b[j + 1] == b'\n' {
                    *line += 1;
                }
                j += 2;
                continue;
            }
            if b[j] == b'\n' {
                *line += 1;
            }
            if b[j] == b'"' {
                let s = serde_json::from_str::<String>(&text[start..=j]).ok()?;
                return Some((s, j + 1, sline));
            }
            j += 1;
        }
        None
    };

    while i < b.len() {
        match b[i] {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                if in_scripts && depth == scripts_depth {
                    break;
                }
                depth -= 1;
                i += 1;
            }
            b'"' => {
                let Some((s, next_i, sline)) = parse_json_str(i, &mut line) else { break };
                i = next_i;
                let mut k = i;
                let mut tmp_line = line;
                while k < b.len() && matches!(b[k], b' ' | b'\t' | b'\r' | b'\n') {
                    if b[k] == b'\n' {
                        tmp_line += 1;
                    }
                    k += 1;
                }
                if k < b.len() && b[k] == b':' {
                    if !in_scripts && depth == 1 && s == "scripts" {
                        k += 1;
                        while k < b.len() && matches!(b[k], b' ' | b'\t' | b'\r' | b'\n') {
                            if b[k] == b'\n' {
                                tmp_line += 1;
                            }
                            k += 1;
                        }
                        if k < b.len() && b[k] == b'{' {
                            in_scripts = true;
                            depth += 1;
                            scripts_depth = depth;
                            line = tmp_line;
                            i = k + 1;
                        }
                    } else if in_scripts && depth == scripts_depth {
                        found.entry(s).or_insert(sline);
                    }
                }
            }
            _ => i += 1,
        }
    }
    found
}

pub fn parse_pkg_scripts(raw: &[u8]) -> Result<BTreeMap<String, (u32, String)>, String> {
    let text = decode_utf8_bounded(raw, "package-json")?;
    let mut dup = false;
    let mut de = serde_json::Deserializer::from_str(&text);
    let val = DupCheckSeed { dup: &mut dup }
        .deserialize(&mut de)
        .map_err(|_| "package-json-malformed".to_owned())?;
    de.end().map_err(|_| "package-json-malformed".to_owned())?;
    let Some(obj) = val.as_object() else {
        return Err("package-json-malformed".into());
    };
    if dup {
        return Err("package-json-duplicate-key".into());
    }
    let Some(scripts_val) = obj.get("scripts") else {
        return Ok(BTreeMap::new());
    };
    let Some(scripts_obj) = scripts_val.as_object() else {
        return Err("package-json-malformed".into());
    };
    let mut raw_map = BTreeMap::new();
    for (k, v) in scripts_obj {
        let Some(s) = v.as_str() else {
            return Err("package-json-malformed".into());
        };
        raw_map.insert(k.clone(), s.to_owned());
    }
    let line_map = find_json_script_lines(&text);
    let mut out = BTreeMap::new();
    for (k, v) in raw_map {
        let line = line_map.get(&k).copied().unwrap_or(1);
        out.insert(k, (line, v));
    }
    Ok(out)
}
