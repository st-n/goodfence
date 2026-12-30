//! What this release finds on the target although an earlier one counted less. A change is not to blame for that, and
//! may still add nothing to it.
use super::{
    findings::{script_checks, structural, suppression_sites},
    policy::{Baseline, Cycle, Policy, Scan, Waiver},
    test_integrity::measure_package_test_counts,
    types::{Finding, PARTLY_READ},
};
use crate::graph::LayerKey;
use std::collections::{BTreeMap, BTreeSet};

/// What an update can find for the first time in code that nobody touched. The numbers are counted again instead.
const NAMED: [&str; 5] = [
    "goodfence-clone-grown",
    "goodfence-clone-new",
    "goodfence-layer-debt-stale",
    "goodfence-layer-forbidden",
    "goodfence-layer-unresolved",
];

/// A policy with a stored number replaced where the target itself is worse than it.
pub(super) fn recount(target: &Policy, before: &Scan) -> Policy {
    let mut today = target.clone();
    let numbers = &mut today.baseline;
    for (package, sites) in suppression_sites(before) {
        let cap = numbers.suppressions.entry(package.into()).or_default();
        *cap = sites.len().max(*cap);
    }
    let counts = measure_package_test_counts(before);
    for (package, floor) in &mut numbers.tests {
        let (active, asserts) = counts.get(package).copied().unwrap_or_default();
        floor.active_tests = active.min(floor.active_tests);
        floor.assert_calls = asserts.min(floor.assert_calls);
    }
    for (name, package) in &before.resolution.packages {
        let circles: BTreeSet<String> = package.components().into_iter().flatten().collect();
        if circles.is_empty() {
            continue;
        }
        let cap = numbers.cycles.entry(name.clone()).or_insert_with(|| Cycle {
            modules: package.nodes.len(),
            in_cycle: 0,
            acyclic: package.nodes.iter().cloned().collect(),
            cyclic: Some(vec![]),
        });
        cap.in_cycle = circles.len().max(cap.in_cycle);
        cap.acyclic.retain(|module| !circles.contains(module));
        if let Some(cyclic) = &mut cap.cyclic {
            *cyclic = circles.into_iter().chain(cyclic.drain(..)).collect::<BTreeSet<_>>().into_iter().collect();
        }
    }
    today
}

/// Takes over the numbers of `today` that the policy still has as they were `stored`. One that the change has written
/// itself stays.
pub(super) fn adopt(policy: &mut Policy, stored: &Policy, today: &Policy) {
    fn rows<V: Clone + PartialEq>(own: &mut BTreeMap<String, V>, stored: &BTreeMap<String, V>, today: &BTreeMap<String, V>) {
        for (key, value) in today.iter().filter(|(key, value)| stored.get(*key) != Some(value)) {
            if own.get(key) == stored.get(key) {
                own.insert(key.clone(), value.clone());
            }
        }
    }
    let (own, Baseline { suppressions, cycles, tests, .. }) = (&mut policy.baseline, &stored.baseline);
    rows(&mut own.suppressions, suppressions, &today.baseline.suppressions);
    rows(&mut own.cycles, cycles, &today.baseline.cycles);
    rows(&mut own.tests, tests, &today.baseline.tests);
}

impl Policy {
    /// Copies have other names in the older counting, so nobody can say which ones an exception means: each of them means
    /// all, and none lasts longer than the first.
    pub(crate) fn without_names_of_copies(mut self) -> Self {
        self.baseline.clone_family.clear();
        let mut copies: Vec<&mut Waiver> = self.waivers.iter_mut().filter(|waiver| waiver.rule.starts_with("goodfence-clone-")).collect();
        let first = copies.iter().map(|waiver| waiver.expires.clone()).min().unwrap_or_default();
        for waiver in &mut copies {
            (waiver.rule, waiver.symbol, waiver.expires) = ("goodfence-clone-new".into(), "*".into(), first.clone());
        }
        self
    }
}

/// The faults of `after` for which the policy of version 1 has nothing but an exception that has run out on that `day`. It
/// blocks them, so a change to version 2, which stores no exceptions, does not free them. Neither does another name: where
/// such a fault left its place, one of the same rule in a new place stands for it.
pub(crate) fn no_longer_excepted(target: &Policy, [before, after]: [&Scan; 2], changed: &BTreeSet<String>, day: &str) -> Vec<Finding> {
    if target.waivers.iter().all(|waiver| waiver.expires.as_str() >= day) {
        return vec![];
    }
    let faults = |scan: &Scan| {
        let mut found = Vec::new();
        structural(target, scan, Some(before), changed, &mut found, true);
        script_checks(target, scan, Some(before), &mut found);
        found.retain(Finding::hard);
        found
    };
    let until = |f: &Finding| {
        let covering = target.waivers.iter().filter(|waiver| waiver.covers(&f.rule, &f.symbol));
        covering.map(|waiver| waiver.expires.as_str()).max()
    };
    let is_past = |last: &&str| *last < day;
    let (old, mut found) = (faults(before), faults(after));
    let places = |found: &[Finding]| -> BTreeSet<_> { found.iter().map(|f| (f.rule.clone(), f.symbol.clone())).collect() };
    let (were, are) = (places(&old), places(&found));
    let place = |f: &Finding| (f.rule.clone(), f.symbol.clone());
    // One that still holds and moves in the same change must not stand for one that ran out.
    let gone = old.iter().filter(|f| !are.contains(&place(f)));
    let left: BTreeMap<_, _> = gone.filter_map(|f| Some((f.rule.clone(), until(f).filter(is_past)?))).collect();
    found.retain_mut(|f| {
        let moved = left.get(&f.rule).copied().filter(|_| !were.contains(&place(f)));
        let Some(last) = until(f).or(moved).filter(is_past) else { return false };
        f.detail = format!("{}; its exception ran out on {last}: repair it, or an owner approves it", f.detail);
        true
    });
    found
}

/// What the target has too. An exception of its policy that has run out, or that the change deletes, was the only reason
/// why such a finding did not count, so it counts now. So does an import that has no known owner in `after` either, but
/// can lead to other places there.
pub(super) fn known(target: &Policy, [before, after]: [&Scan; 2], changed: &BTreeSet<String>) -> Vec<Finding> {
    let mut found = Vec::new();
    structural(target, before, None, changed, &mut found, true);
    script_checks(target, before, None, &mut found);
    let excepted = |f: &Finding| target.waivers.iter().any(|waiver| waiver.covers(&f.rule, &f.symbol));
    let layers = before.resolution.layers.keys().filter(|key| key.kind == "unresolved");
    let turned: BTreeSet<String> = layers.filter(|key| !after.resolution.leads_as(&before.resolution, key)).map(LayerKey::symbol).collect();
    found.retain(|f| {
        let rule = f.rule.as_str();
        let is_new = excepted(f) || rule == "goodfence-layer-unresolved" && turned.contains(&f.symbol);
        !is_new && (NAMED.contains(&rule) || PARTLY_READ.contains(&rule))
    });
    found
}
