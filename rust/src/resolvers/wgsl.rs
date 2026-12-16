use super::layout::*;
use crate::{graph::invalid, types::FenceResult};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRoot {
    name: String,
    root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Wgsl {
    package_root: String,
    package: Vec<PackageRoot>,
    external_packages: Vec<String>,
}
impl Default for Wgsl {
    fn default() -> Self {
        Self {
            package_root: ".".into(),
            package: vec![],
            external_packages: vec![],
        }
    }
}
fn inside(root: &str, path: &str) -> bool {
    root == "." || root == path || path.strip_prefix(root).is_some_and(|rest| rest.starts_with('/'))
}
impl Wgsl {
    pub fn validate(&self) -> FenceResult<()> {
        let valid = |s: &str| s == "." || !s.is_empty() && join("", s).as_deref() == Some(s);
        if !valid(&self.package_root) {
            return Err(invalid("invalid WGSL package root"));
        }
        let mut names: BTreeSet<_> = self.external_packages.iter().collect();
        for (i, p) in self.package.iter().enumerate() {
            if !valid(&p.root)
                || p.name.is_empty()
                || !names.insert(&p.name)
                || inside(&p.root, &self.package_root)
                || self.package[..i]
                    .iter()
                    .any(|q| inside(&p.root, &q.root) || inside(&q.root, &p.root))
            {
                return Err(invalid("ambiguous WGSL package"));
            }
        }
        Ok(())
    }
    pub(super) fn external(&self, spec: &str) -> Option<String> {
        let name = spec.split("::").next()?;
        self.external_packages.iter().find(|s| *s == name).cloned()
    }
    pub(super) fn resolve(
        &self,
        p: &str,
        spec: &str,
        paths: &BTreeSet<&str>,
        providers: &BTreeMap<String, String>,
    ) -> Option<String> {
        if self.external(spec).is_some() {
            return None;
        }
        let mut prefix = spec;
        while !prefix.is_empty() {
            if let Some(path) = providers.get(prefix) {
                return Some(path.clone());
            }
            prefix = prefix.rsplit_once("::").map_or("", |v| v.0);
        }
        if spec.ends_with(".wgsl") || spec.ends_with(".wesl") {
            return [split(p).0, ""]
                .into_iter()
                .filter_map(|d| join(d, spec))
                .find(|s| paths.contains(s.as_str()));
        }
        let mut parts = spec.split("::").peekable();
        let head = parts.next()?;
        let origin = self
            .package
            .iter()
            .find(|pkg| inside(&pkg.root, p))
            .map_or(&self.package_root, |pkg| &pkg.root);
        let mut base = match head {
            "package" if inside(origin, p) => origin.clone(),
            "self" => stem(p).into(),
            "super" => {
                let mut dir = split(p).0;
                while parts.peek() == Some(&"super") {
                    parts.next();
                    if dir.is_empty() {
                        return None;
                    }
                    dir = split(dir).0;
                }
                dir.into()
            }
            other => self.package.iter().find(|pkg| pkg.name == other)?.root.clone(),
        };
        if base == "." {
            base.clear();
        }
        let mut tail: Vec<_> = parts.collect();
        if tail.len() > 1 {
            tail.pop();
        }
        loop {
            let name = if tail.is_empty() {
                "package".to_string()
            } else {
                tail.join("/")
            };
            let path = join(&base, &name)?;
            for ext in ["wesl", "wgsl"] {
                let file = format!("{path}.{ext}");
                if paths.contains(file.as_str()) {
                    return Some(file);
                }
            }
            tail.pop()?;
        }
    }
}
