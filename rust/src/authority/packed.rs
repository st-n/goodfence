//! Findings about files that were packed into fewer lines.
use super::{
    policy::{Policy, Scan},
    types::Finding,
};
use crate::{graph::compress, resolvers::{language, may_be_long}, types::FenceResult};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

/// The two sides of a change, the target first.
type Reads<'a, 'b> = [&'b dyn Fn(&str) -> FenceResult<Option<Cow<'a, [u8]>>>; 2];

/// Under the law an old file may stay above the limit, so it is measured there too. The length of a test file does not
/// count, so nothing is gained by packing one.
pub(crate) fn compression(
    policy: &Policy,
    changed: &BTreeSet<String>,
    [before, after]: [&Scan; 2],
    [base, candidate]: Reads<'_, '_>,
    is_law: bool,
) -> FenceResult<Vec<Finding>> {
    let mode = policy.config.compression();
    if mode == "off" {
        return Ok(vec![]);
    }
    let langs = |scan: &Scan| -> BTreeMap<String, &'static str> {
        scan.files.iter().filter(|f| !is_law || !may_be_long(f)).map(|f| (f.raw_path.clone(), language(f.dialect))).collect()
    };
    let (old, new) = (langs(before), langs(after));
    let mut changes = Vec::new();
    // A test that became code is new there, also if nobody edited it.
    let turned: BTreeSet<_> = new.keys().filter(|path| is_law && !old.contains_key(*path)).chain(changed).collect();
    for path in turned {
        let Some(lang) = new.get(path).or_else(|| old.get(path)) else { continue };
        // A file that the policy did not judge on one side has no past there, or no present here.
        let old = if old.contains_key(path) { base(path)? } else { None };
        let new = if new.contains_key(path) { candidate(path)? } else { None };
        changes.push(compress::Change { lang, path, old, new });
    }
    let found = compress::findings(&changes, policy.size_limits(), mode == "fail", is_law)?;
    Ok(found.into_iter().map(Finding::of).collect())
}
