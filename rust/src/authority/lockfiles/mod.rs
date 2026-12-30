//! Cargo policy is evaluated once over the union of monitored paths. Both
//! authorities must permit a transition for it to pass.
mod parse;
use super::{policy::{Cargo, Scan}, types::Finding};
use crate::graph::{ascii, sha256};
use parse::{Catalog, Document, Error, Graph, Key, track};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_FINDINGS: usize = 4096;

#[derive(Clone, Copy)]
pub(super) struct Permission {
    pub name: &'static str,
    pub(super) suffix: &'static str,
    read: fn(&Cargo) -> bool,
}
impl Permission {
    pub fn allowed(self, policy: &Cargo) -> bool {
        (self.read)(policy)
    }
}

const VERSION: Permission = Permission {
    name: "allow_version_change",
    suffix: "version-changed",
    read: |p| p.allow_version_change,
};
const ADD: Permission = Permission {
    name: "allow_new_packages",
    suffix: "package-added",
    read: |p| p.allow_new_packages,
};
const SOURCE: Permission = Permission {
    name: "allow_source_change",
    suffix: "source-changed",
    read: |p| p.allow_source_change,
};
const CHECKSUM: Permission = Permission {
    name: "allow_checksum_change",
    suffix: "checksum-changed",
    read: |p| p.allow_checksum_change,
};
const EDGE: Permission = Permission {
    name: "allow_dep_edge_add",
    suffix: "dep-added",
    read: |p| p.allow_dep_edge_add,
};
pub(super) const PERMISSIONS: [Permission; 5] = [VERSION, ADD, SOURCE, CHECKSUM, EDGE];

fn symbol((name, version, source): Key<'_>) -> String {
    let label = source.map_or_else(
        || "path".into(),
        |s| format!("{}:{}", s.split('+').next().unwrap(), &sha256(s.as_bytes())[..12]),
    );
    format!("{name}@{version} ({label})")
}

fn input(path: &str, side: &str, (kind, reason): Error) -> Finding {
    let mut detail = format!("Cannot validate {side} Cargo.lock ({reason}).");
    if side == "base" && kind == "missing" {
        detail.push_str(" Synchronize the branch with the protected target.");
    }
    if kind == "unsupported-version" {
        detail.push_str(" Only versions 3 and 4 are read: write the lockfile anew with Cargo 1.83 or later, or turn off [lockfiles.cargo].");
    }
    let mut f = Finding::new(
        &format!("lockfile-{kind}"),
        path,
        "Cargo.lock",
        "bounded Cargo.lock v3/v4",
        &format!("{side} {kind}"),
        &detail,
    );
    let mut anchor = vec!["cargo/1", path, side];
    if !matches!(kind, "missing" | "unsupported-version") {
        anchor.push(kind);
    }
    anchor.push(reason);
    f.anchor = ascii(&json!(anchor).to_string());
    f
}

type Keys<'a> = BTreeSet<Key<'a>>;
type Successors<'a> = BTreeMap<Key<'a>, Key<'a>>;

fn buckets<'a, T: Ord>(keys: &Keys<'a>, group: impl Fn(Key<'a>) -> T) -> BTreeMap<T, Keys<'a>> {
    let mut result = BTreeMap::<_, Keys>::new();
    for &key in keys {
        result.entry(group(key)).or_default().insert(key);
    }
    result
}

fn competing(left: &Keys<'_>, right: &Keys<'_>) -> bool {
    let versions: BTreeSet<_> = right.iter().map(|k| k.1).collect();
    let sources: BTreeSet<_> = right.iter().map(|k| k.2).collect();
    left.iter()
        .any(|k| versions.contains(k.1) && sources.contains(&k.2))
}

// Pair simultaneous singletons only. A competing version and source match
// must remain ambiguous, irrespective of iteration order.
fn replacements<'a>(old: &mut Keys<'a>, new: &mut Keys<'a>) -> Successors<'a> {
    let mut pairs = BTreeMap::new();
    if competing(old, new) || competing(new, old) {
        return pairs;
    }
    for pass in 0..4 {
        if old.is_empty() || new.is_empty() {
            break;
        }
        let group = |k: Key<'a>| match pass {
            0 => (k.2, track(k.1), ""),
            1 => (k.2, None, ""),
            2 => (None, None, k.1),
            _ => (None, None, k.0),
        };
        let right = buckets(new, group);
        for (bucket, left) in buckets(old, group) {
            if let Some(matches) = right.get(&bucket)
                && left.len() == 1
                && matches.len() == 1
            {
                let (a, b) = (*left.first().unwrap(), *matches.first().unwrap());
                pairs.insert(a, b);
                old.remove(&a);
                new.remove(&b);
            }
        }
    }
    pairs
}

struct Comparison<'a> {
    path: &'a str,
    protected: Option<&'a Cargo>,
    proposed: Option<&'a Cargo>,
    out: &'a mut Vec<Finding>,
}

impl Comparison<'_> {
    fn require(
        &mut self,
        permission: Permission,
        anchor: Value,
        symbol: &str,
        detail: &str,
    ) -> Result<(), ()> {
        if self.protected.is_some_and(|p| permission.allowed(p))
            && self.proposed.is_none_or(|p| permission.allowed(p))
        {
            return Ok(());
        }
        if self.out.len() >= MAX_FINDINGS {
            return Err(());
        }
        let key = permission.name;
        let suffix = permission.suffix;
        let mut f = Finding::new(
            &format!("lockfile-{suffix}"),
            self.path,
            symbol,
            &format!("{key} = true"),
            &format!("{key} = false"),
            detail,
        );
        if detail.is_empty() {
            f.detail = format!("Cargo {}.", suffix.replace('-', " "));
        }
        let mut parts = vec![json!("cargo/1"), json!(self.path)];
        parts.extend_from_slice(anchor.as_array().unwrap());
        f.anchor = ascii(&Value::Array(parts).to_string());
        self.out.push(f);
        Ok(())
    }

    fn catalog<'a>(
        &mut self,
        label: &str,
        before: &Catalog<'a>,
        after: &Catalog<'a>,
    ) -> Result<Successors<'a>, ()> {
        let mut successors = BTreeMap::new();
        let by_name = |k: Key<'a>| k.0;
        let originals = buckets(&before.keys().copied().collect(), by_name);
        let mut removed = Keys::new();
        for (&key, checksum) in before {
            if let Some(candidate) = after.get(&key) {
                successors.insert(key, key);
                if candidate != checksum {
                    self.require(CHECKSUM, json!([label, "A", "checksum", key]), &symbol(key), "")?;
                }
            } else {
                removed.insert(key);
            }
        }
        let mut old = buckets(&removed, by_name);
        let added = after
            .keys()
            .filter(|k| !before.contains_key(*k))
            .copied()
            .collect();
        for (name, mut new) in buckets(&added, by_name) {
            let old = old.entry(name).or_default();
            for (a, b) in replacements(old, &mut new) {
                successors.insert(a, b);
                for (permission, action, needed) in [
                    (VERSION, "version", a.1 != b.1),
                    (SOURCE, "source", a.2 != b.2),
                    (CHECKSUM, "checksum", before[&a].is_some() && after[&b].is_none()),
                ] {
                    if needed {
                        self.require(
                            permission,
                            json!([label, "B", action, a, b]),
                            &symbol(b),
                            &format!("Replaces {}.", symbol(a)),
                        )?;
                    }
                }
            }
            if new.is_empty() {
                continue;
            }
            if old.is_empty() {
                self.additions(label, originals.get(name), &new)?;
            } else {
                self.ambiguous(label, name, old, &new, before, after)?;
            }
        }
        Ok(successors)
    }

    fn additions(&mut self, label: &str, original: Option<&Keys<'_>>, new: &Keys<'_>) -> Result<(), ()> {
        let versions: BTreeSet<_> = original.into_iter().flatten().map(|k| k.1).collect();
        let sources: BTreeSet<_> = original.into_iter().flatten().map(|k| k.2).collect();
        for &key in new {
            let id = symbol(key);
            self.require(ADD, json!([label, "C", "add", key]), &id, "")?;
            if original.is_some() {
                let version = !versions.contains(key.1);
                let source = !sources.contains(&key.2);
                if version || !source {
                    self.require(VERSION, json!([label, "C", "version", key]), &id, "")?;
                }
                if source || !version {
                    self.require(SOURCE, json!([label, "C", "source", key]), &id, "")?;
                }
            }
        }
        Ok(())
    }

    fn ambiguous(
        &mut self,
        label: &str,
        name: &str,
        old: &Keys<'_>,
        new: &Keys<'_>,
        before: &Catalog<'_>,
        after: &Catalog<'_>,
    ) -> Result<(), ()> {
        let group = sha256(json!([label, name, old, new]).to_string().as_bytes());
        let detail = format!(
            "Ambiguous {name} group {} with {} old and {} new records.",
            &group[..12],
            old.len(),
            new.len()
        );
        for &key in new {
            self.require(ADD, json!([label, "D", "add", group, key]), &symbol(key), &detail)?;
        }
        let a = old.iter().filter(|k| before[*k].is_some()).count();
        let b = new.iter().filter(|k| after[*k].is_some()).count();
        let first = old.first().unwrap();
        for (permission, action, needed) in [
            (VERSION, "version", old.iter().chain(new).any(|k| k.1 != first.1)),
            (SOURCE, "source", old.iter().chain(new).any(|k| k.2 != first.2)),
            (CHECKSUM, "checksum", a > b + old.len().saturating_sub(new.len())),
        ] {
            if needed {
                self.require(permission, json!([label, "D", action, group]), name, &detail)?;
            }
        }
        Ok(())
    }

    fn graphs(&mut self, before: &Graph<'_>, after: &Graph<'_>) -> Result<(), ()> {
        let successors = self.catalog("package", &before.packages, &after.packages)?;
        self.catalog("patch.unused", &before.unused, &after.unused)?;
        let carried: BTreeSet<_> = before
            .edges
            .iter()
            .filter_map(|(a, b)| Some((*successors.get(a)?, *successors.get(b)?)))
            .collect();
        for &(parent, child) in after.edges.difference(&carried) {
            self.require(
                EDGE,
                json!(["E", parent, child]),
                &symbol(parent),
                &format!("New dependency on {}.", symbol(child)),
            )?;
        }
        Ok(())
    }
}

pub(super) fn compare(
    old: &Cargo,
    new: &Cargo,
    before: &Scan,
    after: &Scan,
    mixed: bool,
) -> Vec<Finding> {
    let mut out = vec![];
    let paths: BTreeSet<_> = [old, new]
        .into_iter()
        .filter(|c| c.enabled)
        .flat_map(|c| &c.paths)
        .collect();
    let mut totals = [0, 0];
    for path in paths {
        let protected = (old.enabled && old.paths.contains(path)).then_some(old);
        let proposed = (new.enabled && new.paths.contains(path)).then_some(new);
        if !mixed && proposed.is_none() && before.lockfiles.get(path) == after.lockfiles.get(path) && before.large_lockfiles.get(path) == after.large_lockfiles.get(path) {
            // Nobody can say that something unreadable did not change.
            if after.not_lockfiles.contains(path) {
                out.push(input(path, "candidate", ("malformed", "not a file")));
            }
            continue;
        }
        let gone: Vec<_> = [("base", before), ("candidate", after)].into_iter().filter(|(_, side)| !side.lockfiles.contains_key(path)).collect();
        let result = if gone.is_empty() {
            let left = Document::parse(&before.lockfiles[path], &mut totals[0]);
            let right = Document::parse(&after.lockfiles[path], &mut totals[1]);
            match (left.as_ref().map_err(|e| *e).and_then(Document::graph), right.as_ref().map_err(|e| *e).and_then(Document::graph)) {
                (Ok(left), Ok(right)) => Comparison { path, protected, proposed, out: &mut out }.graphs(&left, &right),
                (left, right) => {
                    let wrong = [("base", left.err()), ("candidate", right.err())];
                    out.extend(wrong.into_iter().filter_map(|(side, error)| Some(input(path, side, error?))));
                    Ok(())
                }
            }
        } else {
            // Nothing is compared then, so a mistake in the other file is not the matter.
            out.extend(gone.into_iter().map(|(side, scan)| {
                let why = if scan.large_lockfiles.contains_key(path) { ("limit", "bytes") } else { ("missing", "missing") };
                input(path, side, why)
            }));
            Ok(())
        };
        if result.is_err() || out.len() > MAX_FINDINGS {
            out.truncate(MAX_FINDINGS - 1);
            out.push(input(path, "comparison", ("limit", "findings")));
            break;
        }
    }
    out
}
