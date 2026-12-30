use crate::{policy_values as values, types::FenceResult};
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRoot {
    pub(super) name: String,
    pub(super) root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Wgsl {
    pub(super) package_root: String,
    pub(super) package: Vec<PackageRoot>,
    pub(super) external_packages: Vec<String>,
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
        values::directory("layers.wgsl.package_root", &self.package_root)?;
        let package = |key: &str, name: &str| values::package(key, "wgsl", name);
        values::list("layers.wgsl.external_packages", &self.external_packages, true, package)?;
        let mut names: BTreeSet<_> = self.external_packages.iter().collect();
        for (i, p) in self.package.iter().enumerate() {
            package("layers.wgsl.package.name", &p.name)?;
            values::directory("layers.wgsl.package.root", &p.root)?;
            if !names.insert(&p.name) {
                let reason = format!("{:?} is the name of two packages", p.name);
                return Err(values::refuse("layers.wgsl.package.name", reason, "rename or remove one of them"));
            }
            if inside(&p.root, &self.package_root)
                || self.package[..i]
                    .iter()
                    .any(|q| inside(&p.root, &q.root) || inside(&q.root, &p.root))
            {
                let reason = format!("{:?} contains or lies in the root of another package", p.root);
                return Err(values::refuse("layers.wgsl.package.root", reason, "give every package a folder of its own"));
            }
        }
        Ok(())
    }
}
