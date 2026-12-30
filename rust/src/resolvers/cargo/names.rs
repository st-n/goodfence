//! The names that each `use` of production code passes on from a module, and the items of the module itself.
use crate::facts_types::{FileFacts, ImportScope};
use std::collections::{BTreeMap, BTreeSet};

/// What the `use` declarations of one module name.
#[derive(Default)]
pub(super) struct Uses<'a> {
    /// The names that code outside of tests can take from the module by a `use`, and the items of the module itself.
    pub passed: BTreeMap<String, BTreeSet<String>>,
    pub passed_globs: BTreeSet<String>,
    pub items: BTreeSet<&'a str>,
    /// Those of `passed` and `passed_globs` that code outside of the module can take too.
    pub public: BTreeSet<String>,
    pub public_globs: BTreeSet<String>,
    /// The modules that a `mod` line declares in it.
    pub modules: BTreeSet<&'a str>,
}

impl Uses<'_> {
    /// Whether code that says these words can need the item: by its name, or by a method if it is a trait.
    pub fn is_needed(&self, item: &str, said: &[String]) -> bool {
        let methods = self.items.iter().filter_map(|other| other.strip_prefix(item)?.strip_prefix("::"));
        !self.items.contains(item) || methods.chain([item]).any(|word| word == "!" || said.binary_search_by(|said| (**said).cmp(word)).is_ok())
    }
}

/// The declarations by file and region.
#[derive(Default)]
pub(super) struct Names<'a>(BTreeMap<&'a str, BTreeMap<u32, Uses<'a>>>);

/// For each import, the module whose names it sees. A module inside a block belongs to the module around the block.
pub(super) fn layer_regions(file: &FileFacts) -> Vec<u32> {
    let mut outer = BTreeMap::new();
    let regions = file.imports.iter().enumerate().map(|(ordinal, import)| {
        let region = outer.get(&import.kind.region).copied().unwrap_or(import.kind.region);
        if import.kind.graph_only && import.kind == "inline" {
            outer.insert(ordinal as u32 + 1, region);
        }
        region
    });
    regions.collect()
}

impl<'a> Names<'a> {
    pub fn get(&self, file: &str, region: u32) -> Option<&Uses<'a>> {
        self.0.get(file)?.get(&region)
    }

    pub fn add(&mut self, file: &'a FileFacts) {
        let regions = self.0.entry(&file.raw_path).or_default();
        for (name, region) in &file.names.items {
            regions.entry(*region).or_default().items.insert(name);
        }
        for (import, region) in file.imports.iter().zip(layer_regions(file)) {
            let kind = &import.kind;
            if *kind == "mod" && !kind.graph_only && !kind.in_block {
                regions.entry(region).or_default().modules.insert(&import.raw_spec);
            }
            if *kind != "use" || kind.graph_only || kind.in_block || import.scope() != ImportScope::Module {
                continue;
            }
            let absolute = kind.argument.starts_with("::");
            let spec = if absolute { format!("::{}", import.raw_spec) } else { import.raw_spec.clone() };
            let uses = regions.entry(region).or_default();
            if kind.argument.ends_with('*') {
                uses.public_globs.extend(kind.is_public.then(|| spec.clone()));
                uses.passed_globs.insert(spec);
            } else {
                let own = spec.rsplit("::").next().unwrap_or_default();
                let name = if kind.alias.is_empty() { own } else { &kind.alias }.to_owned();
                uses.public.extend(kind.is_public.then(|| name.clone()));
                uses.passed.entry(name).or_default().insert(spec);
            }
        }
    }
}
