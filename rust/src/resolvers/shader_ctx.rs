//! What the shader languages share when they look for a file: folders, limits and errors.
use super::{ctx::Listing, layout::{LayerError, Resolution}};
use crate::{
    borders::PyText,
    graph::{Rule, invalid},
    policy_values::is_control_or_format,
    types::FenceResult,
};
use std::{cell::Cell, collections::BTreeSet};

const MAX_OPERAND_BYTES: usize = 8192;

/// What keeps the imports from being resolved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Fault {
    pub path: String,
    pub cause: String,
    pub line: Option<u32>,
    pub detail: String,
}

impl Fault {
    pub fn new(path: &str, cause: &str) -> Self {
        Self { path: path.into(), cause: cause.into(), ..Self::default() }
    }

    /// At a limit nobody knows what is missing, so no answer about the imports counts.
    pub(super) fn is_limit(&self) -> bool {
        self.cause.ends_with("-cap") || self.cause == "operand-byte-limit" || self.detail.contains("depth exceeded")
    }

    /// Tells every rule for `lang`. Without such a rule nobody would hear of the fault, so the run ends.
    pub fn report(self, lang: &str, rules: &[Rule], out: &mut Resolution) -> FenceResult<()> {
        let mut concerned = rules.iter().filter(|rule| rule.langs.iter().any(|l| l == lang)).peekable();
        if self.is_limit() || concerned.peek().is_none() {
            let detail = if self.detail.is_empty() { String::new() } else { format!(" ({})", self.detail) };
            return Err(invalid(format!("'{}': {}{detail}", self.path, self.cause)));
        }
        out.layer_errors.extend(concerned.map(|rule| LayerError {
            path: self.path.clone(),
            lang: lang.into(),
            rule: rule.id.clone(),
            cause: self.cause.clone(),
            line: self.line,
            detail: self.detail.clone(),
        }));
        Ok(())
    }
}

/// The rules for `lang`. Without one, a rule without a name takes the faults, so that they are told and end no run.
pub(super) fn asking(lang: &str, rules: &[Rule]) -> Vec<Rule> {
    let named: Vec<Rule> = rules.iter().filter(|rule| rule.langs.iter().any(|one| one == lang)).cloned().collect();
    if !named.is_empty() {
        return named;
    }
    vec![Rule {
        id: String::new(),
        langs: vec![lang.into()],
        from: vec![],
        from_role: None,
        to_role: None,
        except_from: vec![],
        to: vec![],
        to_external: vec![],
        dev: true,
        waivable: false,
        reason: String::new(),
    }]
}

/// Work that a small file can multiply.
#[derive(Clone, Copy)]
pub(super) enum Work {
    /// Files and names that are visited.
    State,
    /// Questions to an index.
    Probe,
    /// Possible owners of the imports.
    Owner,
}

/// The files of one side and the work that may still be spent on them.
pub(super) struct Tree<'a> {
    pub listing: &'a Listing,
    /// Nothing longer than this is blocked.
    longest_blocked: usize,
    spent: [Cell<usize>; 3],
}

impl<'a> Tree<'a> {
    pub fn new(listing: &'a Listing) -> Self {
        let longest_blocked = listing.blocked.keys().map(String::len).max().unwrap_or(0);
        Self { listing, longest_blocked, spent: Default::default() }
    }

    pub fn charge(&self, work: Work, n: usize) -> Result<(), Fault> {
        let (limit, cause) = match work {
            Work::State => (250_000, "engine-state-cap"),
            Work::Probe => (20_000_000, "engine-probe-cap"),
            Work::Owner => (1_000_000, "engine-contribution-cap"),
        };
        let spent = &self.spent[work as usize];
        spent.set(spent.get() + n);
        if spent.get() > limit { Err(Fault::new(".", cause)) } else { Ok(()) }
    }

    /// The file `operand` below the folder `base`. `.` stands for the root of the repository. With `climbs`, `..` may
    /// lead up to that root.
    ///
    /// Every folder on the way counts, also one that a later `..` leaves again.
    pub fn lookup(&self, base: &str, operand: &str, climbs: bool) -> Result<Option<&'a str>, Fault> {
        if operand.len() > MAX_OPERAND_BYTES {
            return Err(Fault::new(operand, "operand-byte-limit"));
        }
        // Long names cost time too.
        self.charge(Work::Probe, operand.len() / 64)?;
        let folders = base.split('/').filter(|part| !matches!(*part, "" | ".")).map(|part| (part, false));
        let mut path = String::with_capacity(base.len() + 1 + operand.len());
        for (part, written) in folders.chain(operand.split('/').map(|part| (part, true))) {
            if written && part == "." {
                continue;
            }
            if written && climbs && part == ".." && !path.is_empty() {
                path.truncate(path.rfind('/').unwrap_or(0));
                continue;
            }
            if matches!(part, "" | "." | ".." | ".git" | ".goodfence")
                || part.contains([':', '\\'])
                || part.chars().any(is_control_or_format)
                || part.py_trim() != part
            {
                return Err(Fault::new(operand, "unsafe-path"));
            }
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(part);
            self.charge(Work::Probe, 1)?;
            if path.len() <= self.longest_blocked
                && let Some(cause) = self.listing.blocked.get(&path)
            {
                return Err(Fault::new(&path, cause));
            }
        }
        Ok(self.listing.files.get_key_value(&path).map(|(known, _)| known.as_str()))
    }

    /// Whether each folder of the settings is there. A wrong name would turn every import below it into a miss.
    pub fn check_folders<'r>(&self, folders: impl Iterator<Item = &'r str>) -> Result<(), Fault> {
        for folder in folders.filter(|folder| *folder != ".").collect::<BTreeSet<_>>() {
            self.lookup(".", folder, false)?;
            if !self.listing.dirs.contains(folder) {
                return Err(Fault::new(folder, "engine-missing-root"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn listing() -> Listing {
        let paths = BTreeMap::from([("a/b/c.wgsl", 0o100_644), ("d.wgsl", 0o100_644), ("a/link", 0o120_000)]);
        let paths: Vec<_> = paths.into_iter().map(|(path, mode)| (path.to_owned(), mode)).collect();
        Listing::new(paths.iter().map(|(path, mode)| (path, *mode)))
    }

    #[test]
    fn lookup_stays_in_the_repository_and_off_links() {
        let listing = listing();
        let tree = Tree::new(&listing);
        for (base, operand, climbs, found) in [
            ("a", "b/c.wgsl", false, Ok(Some("a/b/c.wgsl"))),
            (".", "a/./b/c.wgsl", false, Ok(Some("a/b/c.wgsl"))),
            ("a/b", "../../d.wgsl", true, Ok(Some("d.wgsl"))),
            ("a/b", "../../e.wgsl", true, Ok(None)),
            ("a/b", "../../../d.wgsl", true, Err(("../../../d.wgsl", "unsafe-path"))),
            ("a/b", "../c.wgsl", false, Err(("../c.wgsl", "unsafe-path"))),
            ("", "a//b", true, Err(("a//b", "unsafe-path"))),
            ("", "/d.wgsl", true, Err(("/d.wgsl", "unsafe-path"))),
            ("", "C:/d.wgsl", true, Err(("C:/d.wgsl", "unsafe-path"))),
            ("", "a\\b", true, Err(("a\\b", "unsafe-path"))),
            ("", " d.wgsl", true, Err((" d.wgsl", "unsafe-path"))),
            ("", ".git/config", true, Err((".git/config", "unsafe-path"))),
            ("", "a/link/../../d.wgsl", true, Err(("a/link", "symlink"))),
        ] {
            let found = found.map_err(|(path, cause)| Fault::new(path, cause));
            assert_eq!(tree.lookup(base, operand, climbs), found, "{base} {operand}");
        }
        let long = "a".repeat(MAX_OPERAND_BYTES + 1);
        assert_eq!(tree.lookup(".", &long, false).unwrap_err().cause, "operand-byte-limit");
    }

    #[test]
    fn folders_of_the_settings_have_to_exist() {
        let listing = listing();
        let tree = Tree::new(&listing);
        assert_eq!(tree.check_folders([".", "a/b", "a"].into_iter()), Ok(()));
        assert_eq!(tree.check_folders(["a", "x"].into_iter()), Err(Fault::new("x", "engine-missing-root")));
        assert_eq!(tree.check_folders(["d.wgsl"].into_iter()), Err(Fault::new("d.wgsl", "engine-missing-root")));
        assert_eq!(tree.check_folders(["a/link"].into_iter()), Err(Fault::new("a/link", "symlink")));
    }

    #[test]
    fn work_has_a_limit() {
        let listing = listing();
        let tree = Tree::new(&listing);
        assert_eq!(tree.charge(Work::State, 250_000), Ok(()));
        assert_eq!(tree.charge(Work::Owner, 1_000_000), Ok(()));
        assert_eq!(tree.charge(Work::State, 1), Err(Fault::new(".", "engine-state-cap")));
    }
}
