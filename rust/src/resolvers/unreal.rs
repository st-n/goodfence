use super::layout::*;
use crate::{graph::invalid, types::FenceResult};
use std::collections::BTreeMap;

/// Only descriptors provide module roles. C# build scripts are path markers,
/// never executed or interpreted as dependency declarations.
pub fn unreal_inventory(sources: &Sources) -> FenceResult<String> {
    let mut inventory = Vec::<[String; 4]>::new();
    let mut owners = BTreeMap::new();
    let mut roles = BTreeMap::new();
    for (p, data) in sources {
        if !p.ends_with(".uproject") && !p.ends_with(".uplugin") {
            continue;
        }
        let doc: serde_json::Value =
            serde_json::from_slice(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data))
                .map_err(|e| invalid(e.to_string()))?;
        let root = split(p).0;
        if owners.insert(root, p).is_some() {
            return Err(invalid("duplicate Unreal descriptor"));
        }
        inventory.push([p.clone(), String::new(), String::new(), String::new()]);
        if let Some(rows) = doc.get("Modules") {
            for row in rows.as_array().ok_or_else(|| invalid("invalid Modules"))? {
                let field = |key: &str| {
                    row[key]
                        .as_str()
                        .map(String::from)
                        .ok_or_else(|| invalid("invalid module declaration"))
                };
                if roles.insert((root, field("Name")?), field("Type")?).is_some() {
                    return Err(invalid("duplicate module"));
                }
            }
        }
    }
    for p in sources.keys() {
        let lower = p.to_ascii_lowercase();
        if !lower.ends_with(".build.cs") && !lower.ends_with(".target.cs") {
            continue;
        }
        let (dir, name) = split(p);
        let (parent, module) = split(dir);
        if lower.ends_with(".target.cs") {
            if !owners.is_empty()
                && (module != "Source" || !owners.contains_key(parent) || !name.ends_with(".Target.cs"))
            {
                return Err(invalid("invalid target marker"));
            }
            continue;
        }
        let mut root = parent;
        while !root.is_empty() && !owners.contains_key(root) {
            root = split(root).0;
        }
        let source = join(root, "Source").ok_or_else(|| invalid("invalid Unreal root"))?;
        if name != format!("{module}.Build.cs") || !dir.starts_with(&format!("{source}/")) {
            if owners.is_empty() {
                continue;
            }
            return Err(invalid("invalid build marker"));
        }
        let role = roles
            .remove(&(root, module.into()))
            .or_else(|| (parent == format!("{source}/ThirdParty")).then(|| "ThirdParty".into()));
        if role.is_none() && !owners.is_empty() {
            return Err(invalid("untyped Unreal module"));
        }
        inventory.push([
            owners.get(root).map_or("", |s| s.as_str()).into(),
            module.into(),
            p.clone(),
            role.unwrap_or_default(),
        ]);
    }
    if !roles.is_empty() {
        return Err(invalid("missing Unreal marker"));
    }
    inventory.sort();
    let bytes = crate::graph::ascii(&serde_json::json!(inventory).to_string());
    Ok(crate::graph::sha256(bytes.as_bytes()))
}
