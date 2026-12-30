//! `[layers.hlsl]` and `[layers.gdshader]`: where shaders look for an include.
use crate::{policy_values as values, types::FenceResult};
use serde::{Deserialize, Deserializer};

/// One table `[[layers.hlsl.mount]]`: a folder of the engine and where it lies in the repository.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub prefix: String,
    pub root: String,
}

/// One table `[[layers.hlsl.search]]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    pub id: String,
    #[serde(deserialize_with = "sorted")]
    pub from: Vec<String>,
    pub include_roots: Vec<String>,
    #[serde(default)]
    pub quote_roots: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Hlsl {
    pub include_roots: Vec<String>,
    #[serde(deserialize_with = "sorted")]
    pub external_includes: Vec<String>,
    #[serde(deserialize_with = "sorted")]
    pub search: Vec<Search>,
    #[serde(deserialize_with = "sorted")]
    pub mount: Vec<Mount>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Gdshader {
    pub project_root: String,
}

impl Default for Gdshader {
    fn default() -> Self {
        Self { project_root: ".".into() }
    }
}

/// Another order of these entries is no change of the policy. That of the roots is one.
fn sorted<'de, D: Deserializer<'de>, T: Deserialize<'de> + Ord>(input: D) -> Result<Vec<T>, D::Error> {
    let mut entries = Vec::deserialize(input)?;
    entries.sort();
    Ok(entries)
}

pub(super) fn validate(hlsl: Option<&Hlsl>, gdshader: Option<&Gdshader>) -> FenceResult<()> {
    if let Some(gdshader) = gdshader {
        values::directory("layers.gdshader.project_root", &gdshader.project_root)?;
    }
    let Some(hlsl) = hlsl else { return Ok(()) };
    list("layers.hlsl.include_roots", &hlsl.include_roots, values::directory)?;
    list("layers.hlsl.external_includes", &hlsl.external_includes, |key, name| {
        if name.len() <= MAX_NAME_BYTES && is_external(name) {
            return Ok(());
        }
        let next = "write it as in `#include`, such as `UnityCG.cginc`, or `SDK/**` for a folder";
        Err(values::refuse(key, format!("{name:?} is no name of an include"), next))
    })?;
    at_most_256("layers.hlsl.mount", hlsl.mount.len())?;
    for (i, mount) in hlsl.mount.iter().enumerate() {
        check_mount(mount, &hlsl.mount[..i])?;
    }
    at_most_256("layers.hlsl.search", hlsl.search.len())?;
    for (i, search) in hlsl.search.iter().enumerate() {
        check_search(search)?;
        if hlsl.search[..i].iter().any(|other| other.id == search.id) {
            let reason = format!("two profiles have the name {:?}", search.id);
            return Err(values::refuse("layers.hlsl.search.id", reason, "rename one of them"));
        }
    }
    Ok(())
}

const MAX_NAME_BYTES: usize = 1024;

fn at_most_256(key: &str, entries: usize) -> FenceResult<()> {
    if entries > 256 {
        return Err(values::refuse(key, format!("has {entries} entries, at most 256 are read"), "join some of them"));
    }
    Ok(())
}

fn list(key: &str, entries: &[String], read: impl Fn(&str, &str) -> FenceResult<()>) -> FenceResult<()> {
    at_most_256(key, entries.len())?;
    values::list(key, entries, true, read)
}

fn check_mount(mount: &Mount, before: &[Mount]) -> FenceResult<()> {
    let prefix = &mount.prefix;
    let package = prefix.strip_prefix("Packages/").is_some_and(|name| !name.contains('/'));
    if prefix.len() > MAX_NAME_BYTES || !is_include(prefix) || !(prefix.starts_with('/') || prefix == "Assets" || package) {
        let next = "write `/Name`, `Assets` or `Packages/name`";
        return Err(values::refuse("layers.hlsl.mount.prefix", format!("{prefix:?} is no folder of an engine"), next));
    }
    let below = |outer: &str, inner: &str| inner.strip_prefix(outer).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    if let Some(other) = before.iter().map(|mount| &mount.prefix).find(|other| below(other, prefix) || below(prefix, other)) {
        let reason = format!("{prefix:?} overlaps {other:?}");
        return Err(values::refuse("layers.hlsl.mount.prefix", reason, "give every mount a folder of its own"));
    }
    values::directory("layers.hlsl.mount.root", &mount.root)
}

fn check_search(search: &Search) -> FenceResult<()> {
    let id = &search.id;
    let is_plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if id.len() > 64 || !id.starts_with(|c: char| c.is_ascii_lowercase()) || !id.bytes().all(is_plain) {
        let next = "use a-z, 0-9 and `-`, a letter first, at most 64";
        return Err(values::refuse("layers.hlsl.search.id", format!("{id:?} is no profile name"), next));
    }
    let key = |field: &str| format!("layers.hlsl.search ({id}).{field}");
    if search.from.is_empty() {
        return Err(values::refuse(&key("from"), "is empty", "name at least one pattern"));
    }
    list(&key("from"), &search.from, values::selector)?;
    list(&key("include_roots"), &search.include_roots, values::directory)?;
    list(&key("quote_roots"), &search.quote_roots, values::directory)?;
    if let Some(root) = search.quote_roots.iter().find(|root| search.include_roots.contains(root)) {
        return Err(values::refuse(&key("quote_roots"), format!("{root:?} is in `include_roots` too"), "keep it in one list"));
    }
    Ok(())
}

/// Whether an `#include` can have this name in every compiler.
pub(crate) fn is_include(name: &str) -> bool {
    let is_plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-');
    let mut parts = name.strip_prefix('/').unwrap_or(name).split('/');
    parts.all(|part| !matches!(part, "" | "." | ".." | ".git" | ".goodfence") && part.bytes().all(is_plain))
}

/// Whether `name` can stand in `to_external` of a rule for HLSL, such as `SDK/**`.
pub(crate) fn is_external(name: &str) -> bool {
    is_include(name.strip_suffix("/**").unwrap_or(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(text: &str) -> bool {
        #[derive(Deserialize)]
        struct Tables {
            hlsl: Option<Hlsl>,
            gdshader: Option<Gdshader>,
        }
        let tables: Tables = toml::from_str(text).expect("tables");
        validate(tables.hlsl.as_ref(), tables.gdshader.as_ref()).is_ok()
    }

    #[test]
    fn settings_that_cannot_work_are_refused() {
        for (text, fine) in [
            ("", true),
            ("[gdshader]\nproject_root = 'game'", true),
            ("[gdshader]\nproject_root = '../game'", false),
            ("[gdshader]\nproject_root = ''", false),
            ("[hlsl]\ninclude_roots = ['.', 'a/b']", true),
            ("[hlsl]\ninclude_roots = ['a', 'a']", false),
            ("[hlsl]\ninclude_roots = ['a/.git']", false),
            ("[hlsl]\nexternal_includes = ['UnityCG.cginc', 'SDK/**', '/Engine/a.ush']", true),
            ("[hlsl]\nexternal_includes = ['**']", false),
            ("[hlsl]\nexternal_includes = ['a/../b.hlsl']", false),
            ("[hlsl]\nmount = [{ prefix = '/Engine', root = 'e' }, { prefix = 'Assets', root = '.' }]", true),
            ("[hlsl]\nmount = [{ prefix = 'Packages/com.a', root = 'p' }]", true),
            ("[hlsl]\nmount = [{ prefix = 'Packages', root = 'p' }]", false),
            ("[hlsl]\nmount = [{ prefix = 'Packages/a/b', root = 'p' }]", false),
            ("[hlsl]\nmount = [{ prefix = 'Other', root = 'p' }]", false),
            ("[hlsl]\nmount = [{ prefix = '/A', root = 'a' }, { prefix = '/A/B', root = 'b' }]", false),
            ("[hlsl]\nmount = [{ prefix = '/A', root = 'a' }, { prefix = '/AB', root = 'b' }]", true),
            ("[hlsl]\nsearch = [{ id = 'dxc', from = ['a/**'], include_roots = ['b'], quote_roots = ['c'] }]", true),
            ("[hlsl]\nsearch = [{ id = 'DXC', from = ['a/**'], include_roots = [] }]", false),
            ("[hlsl]\nsearch = [{ id = 'dxc', from = [], include_roots = [] }]", false),
            ("[hlsl]\nsearch = [{ id = 'dxc', from = ['a'], include_roots = ['b'], quote_roots = ['b'] }]", false),
            ("[hlsl]\nsearch = [{ id = 'a', from = ['a'], include_roots = [] }, { id = 'a', from = ['b'], include_roots = [] }]", false),
        ] {
            assert_eq!(check(text), fine, "{text}");
        }
    }

    #[test]
    fn only_the_order_of_roots_counts() {
        let read = |text: &str| toml::from_str::<Hlsl>(text).expect("a table");
        let names = |a: &str, b: &str| read(&format!("external_includes = ['{a}', '{b}']"));
        assert_eq!(names("a.h", "b.h"), names("b.h", "a.h"));
        let roots = |a: &str, b: &str| read(&format!("include_roots = ['{a}', '{b}']"));
        assert_ne!(roots("a", "b"), roots("b", "a"));
    }
}
