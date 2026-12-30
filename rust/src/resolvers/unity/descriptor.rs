//! One `.asmdef`, `.asmref`, sidecar or package manifest of Unity: its limits, its fields and where its names stand.
use crate::{
    borders::PyText,
    graph::{Role, invalid},
    policy_values::is_control_or_format,
    types::FenceError,
};
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashSet};

pub(super) const MANIFEST: &str = "Packages/manifest.json";
const MAX_DEPTH: usize = 32;
const MAX_ENTRIES: usize = 4096;
const MAX_NAME: usize = 8192;

/// Why there is no index.
#[derive(Debug)]
pub(super) enum Stop {
    /// Unity itself could not use the project. This is a finding at `path`.
    Broken { path: String, cause: String, detail: String },
    /// No verdict is possible.
    Refused(FenceError),
}
pub(super) type Result<T> = std::result::Result<T, Stop>;

impl From<FenceError> for Stop {
    fn from(err: FenceError) -> Self {
        Self::Refused(err)
    }
}

pub(super) fn quoted(text: &str) -> String {
    format!("'{}'", text.escape_debug())
}

pub(super) fn broken(path: &str, cause: &str, detail: impl Into<String>) -> Stop {
    Stop::Broken { path: path.into(), cause: cause.into(), detail: detail.into() }
}

/// More than this program reads. Nobody may pass a check by making a file larger.
pub(super) fn too_much(path: &str, cause: &str) -> Stop {
    Stop::Refused(invalid(format!("{}: {cause}", quoted(path))))
}

/// The field that names another assembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    /// `reference` of an `.asmref`.
    Joined,
    /// `references` of an `.asmdef`.
    Assembly,
    /// `precompiledReferences`.
    Library,
}

impl Form {
    fn of(field: &str) -> Option<Self> {
        Some(match field {
            "reference" => Self::Joined,
            "references" => Self::Assembly,
            "precompiledReferences" => Self::Library,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Joined => "cs-asmref",
            Self::Assembly => "cs-assembly",
            Self::Library => "cs-dll",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Operand {
    pub form: Form,
    pub text: String,
    pub line: u32,
    /// In characters from the start of the file.
    pub offset: usize,
}

fn string_end(text: &str, quote: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = quote + 1;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'"' => return Some(at + 1),
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
    None
}

/// Limits the depth before the text is parsed, refuses a key that an object has twice, and notes where the names of other
/// assemblies stand. Only a key at the top chooses a field; [`assembly`] and [`joined`] then refuse every other shape of
/// its value.
fn operands(path: &str, text: &str) -> Result<Vec<Operand>> {
    let syntax = || broken(path, "unity-json", "");
    let mut found = Vec::new();
    let mut at = 0;
    // The keys so far of each open bracket.
    let mut open: Vec<HashSet<String>> = Vec::new();
    let (mut seen, mut line, mut offset) = (0, 1, 0);
    let mut field = None;
    while let Some(next) = text[at..].find(['"', '{', '}', '[', ']']) {
        let start = at + next;
        at = start + 1;
        match text.as_bytes()[start] {
            b'{' | b'[' => {
                open.push(HashSet::new());
                if open.len() > MAX_DEPTH {
                    return Err(too_much(path, "unity-json-depth-cap"));
                }
            }
            b'}' | b']' => drop(open.pop().ok_or_else(syntax)?),
            _ => {
                at = string_end(text, start).ok_or_else(syntax)?;
                let value: String = serde_json::from_str(&text[start..at]).map_err(|_| syntax())?;
                if value.contains('\0') {
                    return Err(syntax());
                }
                let depth = open.len();
                if text[at..].trim_start_matches([' ', '\t', '\n']).starts_with(':') {
                    if depth == 1 {
                        field = Form::of(&value);
                    }
                    if !open.last_mut().is_some_and(|keys| keys.insert(value)) {
                        return Err(syntax());
                    }
                } else if let Some(form) = field.filter(|&form| depth == if form == Form::Joined { 1 } else { 2 }) {
                    if found.len() >= MAX_ENTRIES {
                        return Err(too_much(path, "unity-entry-cap"));
                    }
                    let between = &text[seen..start];
                    line += between.matches('\n').count() as u32;
                    offset += between.chars().count();
                    seen = start;
                    found.push(Operand { form, text: value, line, offset });
                }
            }
        }
    }
    Ok(found)
}

pub(super) fn parse(path: &str, text: &str) -> Result<(Map<String, Value>, Vec<Operand>)> {
    let found = operands(path, text)?;
    match serde_json::from_str(text) {
        Ok(Value::Object(doc)) => Ok((doc, if path == MANIFEST { vec![] } else { found })),
        _ => Err(broken(path, "unity-json", "")),
    }
}

/// The rules of the policy for `asm:NAME`, for names of any length.
fn is_assembly_name(name: &str) -> bool {
    !matches!(name, "" | "." | ".." | ".git" | ".goodfence")
        && name == name.py_trim()
        && !name.contains(|c: char| {
            is_control_or_format(c) || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '[' | ']')
        })
}

fn is_guid(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A name exactly as written, or `GUID:` in lower case.
pub(super) fn identity(path: &str, value: &str) -> Result<String> {
    if value.len() > MAX_NAME {
        return Err(too_much(path, "operand-byte-limit"));
    }
    if let Some(guid) = value.strip_prefix("GUID:").filter(|guid| is_guid(guid)) {
        return Ok(format!("GUID:{}", guid.to_ascii_lowercase()));
    }
    if !is_assembly_name(value) {
        return Err(broken(path, "unity-invalid-reference", ""));
    }
    Ok(value.into())
}

/// An `.asmref` has one field and nothing else.
pub(super) fn joined(path: &str, doc: &Map<String, Value>) -> Result<()> {
    let Some(value) = doc.get("reference").filter(|_| doc.len() == 1) else {
        return Err(broken(path, "unity-asmref-fields", ""));
    };
    let name = value.as_str().ok_or_else(|| broken(path, "unity-invalid-reference", ""))?;
    identity(path, name).map(drop)
}

pub(super) struct Assembly {
    pub name: String,
    /// What the settings prove about its scripts. A folder or a name proves nothing about the code itself.
    pub source: BTreeSet<Role>,
}

const BOOLS: [&str; 4] = ["allowUnsafeCode", "autoReferenced", "noEngineReferences", "overrideReferences"];
const LISTS: [&str; 6] =
    ["references", "includePlatforms", "excludePlatforms", "defineConstraints", "optionalUnityReferences", "precompiledReferences"];

pub(super) fn assembly(path: &str, doc: &Map<String, Value>) -> Result<Assembly> {
    let wrong = |cause: &str, field: &str| broken(path, cause, field);
    let name = doc.get("name").and_then(Value::as_str).filter(|name| is_assembly_name(name));
    let name = name.ok_or_else(|| wrong("unity-invalid-name", ""))?;
    let known = |key: &str| BOOLS.contains(&key) || LISTS.contains(&key) || matches!(key, "name" | "rootNamespace" | "versionDefines");
    if !doc.keys().all(|key| known(key)) || !doc.get("rootNamespace").is_none_or(Value::is_string) {
        return Err(wrong("unity-asmdef-fields", ""));
    }
    if let Some(key) = BOOLS.into_iter().find(|key| !doc.get(*key).is_none_or(Value::is_boolean)) {
        return Err(wrong("unity-boolean", key));
    }
    let mut entries = 0;
    for (key, value) in doc.iter().filter(|(key, _)| LISTS.contains(&key.as_str()) || *key == "versionDefines") {
        let items = value.as_array().ok_or_else(|| wrong("unity-array", key))?;
        entries += items.len();
        if entries > MAX_ENTRIES {
            return Err(too_much(path, "unity-entry-cap"));
        }
        if key == "versionDefines" {
            let fits = |row: &Map<String, Value>| {
                row.len() == 3 && ["name", "expression", "define"].iter().all(|key| row.get(*key).is_some_and(Value::is_string))
            };
            if !items.iter().all(|row| row.as_object().is_some_and(fits)) {
                return Err(wrong("unity-version-define", ""));
            }
            continue;
        }
        let texts: Option<Vec<&str>> = items.iter().map(|item| item.as_str().filter(|text| !text.py_trim().is_empty())).collect();
        let texts = texts.ok_or_else(|| wrong("unity-invalid-entry", key))?;
        let read = |text: &str| if key == "references" { identity(path, text) } else { Ok(text.to_owned()) };
        let texts = texts.into_iter().map(read).collect::<Result<Vec<String>>>()?;
        if texts.iter().collect::<BTreeSet<_>>().len() < texts.len() {
            return Err(wrong("unity-duplicate-entry", key));
        }
    }
    let list = |key: &str| -> Vec<&str> {
        doc.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect()
    };
    let (include, optional) = (list("includePlatforms"), list("optionalUnityReferences"));
    if !include.is_empty() && !list("excludePlatforms").is_empty() {
        return Err(wrong("unity-platform-conflict", ""));
    }
    if !optional.is_empty() && optional != ["TestAssemblies"] {
        return Err(wrong("unity-optional-references", ""));
    }
    let overrides = doc.get("overrideReferences").and_then(Value::as_bool).unwrap_or(false);
    for library in list("precompiledReferences") {
        if !overrides || !library.strip_suffix(".dll").is_some_and(is_assembly_name) {
            return Err(wrong("unity-precompiled-references", ""));
        }
        if library.len() > MAX_NAME {
            return Err(too_much(path, "operand-byte-limit"));
        }
    }
    let mut source = BTreeSet::new();
    // `GetPlatformFromName` of Unity compares without regard to case.
    if !include.is_empty() && include.iter().all(|platform| platform.eq_ignore_ascii_case("Editor")) {
        source.insert(Role::Editor);
    }
    if !optional.is_empty() || list("defineConstraints").iter().any(|define| define.py_trim() == "UNITY_INCLUDE_TESTS") {
        source.insert(Role::Tests);
    }
    if source.is_empty() {
        source.insert(Role::Runtime);
    }
    Ok(Assembly { name: name.into(), source })
}

/// The folders below `Packages` that the manifest takes packages from, and the number of packages from elsewhere.
pub(super) fn packages(doc: &Map<String, Value>) -> Result<(Vec<&str>, usize)> {
    let Some(value) = doc.get("dependencies") else { return Ok((vec![], 0)) };
    let versions: Option<Vec<&str>> = value.as_object().and_then(|deps| deps.values().map(Value::as_str).collect());
    let versions = versions.ok_or_else(|| broken(MANIFEST, "unity-dependencies", ""))?;
    if versions.len() > MAX_ENTRIES {
        return Err(too_much(MANIFEST, "unity-entry-cap"));
    }
    let others = versions.iter().filter(|version| !version.starts_with("file:")).count();
    let folders: Vec<&str> = versions.into_iter().filter_map(|version| version.strip_prefix("file:")).collect();
    match folders.iter().any(|folder| folder.contains('%')) {
        true => Err(broken(MANIFEST, "unity-package-path", "")),
        false => Ok((folders, others)),
    }
}

/// The parts of a path to a local package. `..` may not leave `Packages`, not even on the way.
pub(super) fn package_steps(operand: &str) -> Result<Vec<String>> {
    if operand.len() > MAX_NAME {
        return Err(too_much(operand, "operand-byte-limit"));
    }
    let mut steps = vec!["Packages".to_owned()];
    let mut parts = vec!["Packages"];
    for part in operand.split('/') {
        if part == "." {
            continue;
        }
        if part == ".." && parts.len() > 1 {
            parts.pop();
            continue;
        }
        let odd = matches!(part, "" | ".." | ".git" | ".goodfence") || part != part.py_trim();
        if odd || part.contains(|c: char| matches!(c, ':' | '\\') || is_control_or_format(c)) {
            return Err(broken(operand, "unsafe-path", ""));
        }
        parts.push(part);
        steps.push(parts.join("/"));
    }
    steps.push(parts.join("/"));
    Ok(steps)
}

/// The GUID in a sidecar. Only a line of its own counts, not one below `Importer:`.
pub(super) fn guid(path: &str, text: &str) -> Result<String> {
    let mut found = None;
    for line in text.split('\n') {
        let Some(value) = line.strip_prefix("guid").and_then(|rest| rest.trim_start_matches([' ', '\t']).strip_prefix(':')) else {
            continue;
        };
        let value = value.trim_matches([' ', '\t']);
        if found.is_some() || !is_guid(value) {
            return Err(broken(path, "unity-invalid-guid", ""));
        }
        found = Some(value.to_ascii_lowercase());
    }
    found.ok_or_else(|| broken(path, "unity-missing-guid", ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_found_where_they_stand() {
        let text = "{\n \"name\":\"É\", \"rootNamespace\":\"X\",\n \"versionDefines\":[{\"name\":\"X\",\"expression\":\"references\",\"define\":\"X\"}],\n \
                    \"overrideReferences\":true,\n \"precompiledReferences\":[\n \"F.dll\"],\n \"refer\\u0065nces\": [\n \"\\u0058\", \"UnityEditor\",\n \"Y\"]}";
        let (_, found) = parse("Assets/a.asmdef", text).unwrap();
        let at = |needle: &str| text[..text.find(needle).unwrap()].chars().count();
        let expected = [
            (Form::Library, 6, at("\"F.dll\""), "F.dll"),
            (Form::Assembly, 8, at("\"\\u0058\""), "X"),
            (Form::Assembly, 8, at("\"UnityEditor\""), "UnityEditor"),
            (Form::Assembly, 9, at("\"Y\""), "Y"),
        ];
        assert_eq!(found.iter().map(|o| (o.form, o.line, o.offset, o.text.as_str())).collect::<Vec<_>>(), expected);
    }

    #[test]
    fn a_name_may_have_8192_bytes() {
        assert!(identity("a", &"é".repeat(4096)).is_ok());
        assert!(matches!(identity("a", &("é".repeat(4096) + "x")), Err(Stop::Refused(_))));
    }
}
