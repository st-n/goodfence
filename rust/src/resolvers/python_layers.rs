//! The files that a Python import can mean, for the rules on layers. The import graph has a lookup of its own.
use super::{Index, names_by_place, reference, split};
use crate::{
    facts_types::{FileFacts, ImportFact, ImportScope},
    graph::Reference,
};
use std::collections::BTreeSet;

impl<'a> Index<'a> {
    pub(super) fn index_python(&mut self, path: &'a str, node: &str) {
        for name in names_by_place(path).into_iter().chain([node.to_owned()]) {
            self.python_layers.entry(name).or_default().insert(path);
        }
    }

    /// The files that `spec` means from the folder of `path`: a relative import, or one beside a script that is in no package.
    fn python_beside(&self, path: &str, spec: &str) -> Vec<String> {
        let directory = split(path).0;
        let tail = spec.trim_start_matches('.');
        let level = spec.len() - tail.len();
        let is_package = || directory.is_empty() || self.paths.contains(format!("{directory}/__init__.py").as_str());
        let mut parts: Vec<_> = directory.split('/').filter(|s| !s.is_empty()).collect();
        if level > parts.len() || level == 0 && is_package() {
            return vec![];
        }
        parts.truncate(parts.len() - level.saturating_sub(1));
        if !tail.is_empty() {
            parts.extend(tail.split('.'));
        }
        let base = parts.join("/");
        vec![format!("{base}.py"), format!("{base}/__init__.py")]
    }

    fn python_owners(&self, path: &str, spec: &str) -> Vec<String> {
        let named = self.python_layers.get(spec).filter(|_| !spec.starts_with('.'));
        let found = named.into_iter().flatten().map(|path| path.to_string());
        let beside = self.python_beside(path, spec).into_iter().filter(|path| self.paths.contains(path.as_str()));
        found.chain(beside).collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// Whether a link on the way of `spec` counts for a rule. Then the import `r` says so.
    fn is_blocked(&self, spec: &str, r: &mut Reference) -> bool {
        self.linked.as_ref().is_some_and(|linked| linked.block(spec, &self.python_beside(&r.source, spec), r))
    }

    pub(super) fn python_references(
        &self,
        f: &FileFacts,
        i: &ImportFact,
        offset: usize,
        refs: &mut Vec<Reference>,
    ) {
        let p = &f.raw_path;
        let (base, children) = if matches!(i.kind.as_str(), "from" | "py-from") {
            i.raw_spec
                .trim_start_matches("from ")
                .split_once(" import ")
                .unwrap_or((&i.raw_spec, ""))
        } else {
            (i.raw_spec.as_str(), "")
        };
        let is_named = !matches!(i.scope(), ImportScope::Computed | ImportScope::UnknownFromList);
        let paths = if is_named { self.python_owners(p, base) } else { vec![] };
        let mut r = reference(f, i, offset, paths);
        if !r.externals.is_empty()
            && !self
                .python_owners(p, base.split('.').next().unwrap_or(""))
                .is_empty()
        {
            r.externals.clear();
        }
        let is_blocked = is_named && self.is_blocked(base, &mut r);
        // A name of the list that is no module is one that the package defines.
        if i.scope() == ImportScope::FromList && r.paths.is_empty() && !is_blocked {
            return;
        }
        if children.is_empty() {
            refs.push(r);
            return;
        }
        r.operand = base.into();
        let mut children_found = false;
        for child in children
            .split(',')
            .filter_map(|s| s.split_whitespace().next())
            .filter(|s| *s != "*")
        {
            let operand = format!(
                "{base}{}{child}",
                if base.ends_with('.') { "" } else { "." }
            );
            let mut child = Reference {
                paths: self.python_owners(p, &operand),
                operand: operand.clone(),
                externals: vec![],
                ..r.clone()
            };
            if self.is_blocked(&operand, &mut child) || !child.paths.is_empty() {
                children_found = true;
                refs.push(child);
            } else if r.paths.is_empty() {
                refs.push(Reference {
                    operand,
                    ..r.clone()
                });
                children_found = true;
            }
        }
        if !children_found || !r.paths.is_empty() {
            refs.push(r);
        }
    }
}
