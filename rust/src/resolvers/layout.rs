use crate::{
    facts_types::{ImportFact, LangDialect as D},
    graph::{Evidence, Package, Witnesses},
};
use std::collections::{BTreeMap, BTreeSet};
pub type Sources = BTreeMap<String, Vec<u8>>;
pub type Module = (String, String);
#[derive(Default)]
pub struct Resolution {
    pub modules: BTreeMap<String, Vec<Module>>,
    pub packages: BTreeMap<String, Package>,
    pub suppression_packages: BTreeMap<String, String>,
    pub cross: BTreeMap<String, Package>,
    pub layers: Witnesses,
    pub layer_errors: BTreeMap<String, BTreeSet<(String, u32, String, String)>>,
    pub evidence: Evidence,
    pub markers: String,
}

pub fn language(d: D) -> &'static str {
    match d {
        D::Python2 => "python",
        D::Rust => "rust",
        D::C | D::Cpp => "cpp",
        D::CSharp => "csharp",
        D::Kotlin => "kotlin",
        D::Swift => "swift",
        D::Wgsl => "wgsl",
        _ => "jsts",
    }
}
pub(super) fn split(p: &str) -> (&str, &str) {
    p.rsplit_once('/').unwrap_or(("", p))
}
pub(super) fn top(p: &str) -> &str {
    p.split_once('/').map_or("root", |v| v.0)
}
pub(super) fn stem(p: &str) -> &str {
    p.rsplit_once('.').map_or(p, |v| v.0)
}
pub(super) fn join(base: &str, path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains([':', '\\']) {
        return None;
    }
    let mut parts: Vec<_> = base.split('/').filter(|s| !s.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "." | "" => continue,
            ".." => {
                parts.pop()?;
            }
            ".git" | ".goodfence" => return None,
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

pub(super) fn site_offset(i: &ImportFact, src: &str, lang: &str) -> usize {
    let mut cursor = (0, 0);
    site_offset_cursor(i, src, lang, &mut cursor)
}

pub(super) fn site_offset_cursor(
    i: &ImportFact,
    src: &str,
    lang: &str,
    cursor: &mut (u32, usize),
) -> usize {
    if lang == "rust"
        && let Some(pos) = i.kind.position
    {
        return src.get(..pos as usize).unwrap_or("").chars().count();
    }
    let raw = i.raw_spec.trim_matches(['"', '\'', '<', '>']);
    let start = src
        .split_inclusive('\n')
        .take(i.line.saturating_sub(1) as usize)
        .map(str::len)
        .sum::<usize>();
    let line = src[start..].lines().next().unwrap_or("");
    let min_col = if lang == "jsts" && i.line == cursor.0 {
        cursor.1
    } else {
        0
    };
    let find_from = |needle: &str| {
        let from = min_col.min(line.len());
        line.get(from..)
            .and_then(|s| s.find(needle).map(|p| from + p))
            .or_else(|| line.find(needle))
    };
    let pos = if lang == "python"
        && let Some(col) = i.kind.position
    {
        Some(col as usize)
    } else if lang == "wgsl" {
        line.rfind(raw.rsplit("::").next().unwrap_or(raw))
    } else if lang == "jsts" && i.kind == "dynamic-import" {
        find_from("import(").or_else(|| find_from("import"))
    } else if lang == "jsts" {
        find_from(i.kind.as_str())
    } else {
        line.find(i.kind.as_str())
    }
    .unwrap_or_else(|| line.len() - line.trim_start().len());
    if lang == "jsts" {
        let step = line.get(pos..).and_then(|s| s.chars().next()).map_or(1, char::len_utf8);
        *cursor = (i.line, pos + step);
    }
    src.get(..start + pos).unwrap_or("").chars().count()
}
