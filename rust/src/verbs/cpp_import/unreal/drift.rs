//! What a policy says differently than a fresh proposal, and what a person added to it.
use super::{
    audit::is_below,
    inventory::is_header,
    notes::line,
    proposal::{MARK, Proposal},
    rules::{ENGINE, is_of_editor},
};
use crate::{
    authority::{Config, layers::cpp::{CppLayers, CppSearch}},
    custody::paths::matches_posix_glob,
    graph::Rule,
    resolvers::{cpp::index::{Rules, is_seed}, ctx::Listing, split},
    verbs::{cpp_import::{compare::is_managed, profiles::MOST}, import_session::Session},
};
use std::collections::{BTreeMap, BTreeSet};

const GRANTED: &str = "ue-internal-";

/// Whether a file of `listing` that `counts` has a path for `selector`.
fn is_live(selector: &str, listing: &Listing, counts: impl Fn(&str) -> bool) -> bool {
    // Nearly all of them are the whole folder of a module.
    if let Some(folder) = selector.strip_suffix("**").filter(|folder| folder.ends_with('/') && !folder.contains(['*', '?'])) {
        let below = listing.files.range(folder.to_owned()..).take_while(|(path, _)| path.starts_with(folder));
        return below.into_iter().any(|(path, _)| counts(path));
    }
    if !selector.contains(['*', '?']) {
        return listing.files.contains_key(selector) && counts(selector);
    }
    listing.files.keys().any(|path| counts(path) && matches_posix_glob(path, &[selector.to_owned()]))
}

/// The comment with the digest, exactly once. Inside of a value it is data.
pub fn has_marker(text: &str, marker: &str) -> bool {
    let mut markers = text.lines().map(str::trim).filter(|line| line.starts_with(MARK));
    let read = |text: &str| toml::from_str::<toml::Table>(text).ok();
    markers.next() == Some(marker) && markers.next().is_none() && read(&text.replace(marker, "#")) == read(text)
}

/// A rule as it was proposed: a person may let a module use the `Internal` folder of another one.
fn without_grants(rule: &Rule) -> Rule {
    let is_grant = rule.id.starts_with(GRANTED) && rule.except_from.iter().all(|from| rule.from.contains(from));
    Rule { except_from: if is_grant { vec![] } else { rule.except_from.clone() }, ..rule.clone() }
}

/// A rule without the headers that depend on what the project includes today.
fn without_headers(rule: &Rule) -> Rule {
    let to_external = rule.to_external.iter().filter(|name| is_of_editor(name)).cloned().collect();
    Rule { to_external, ..rule.clone() }
}

/// Whether the game may include none of the headers in `unshipped` that the policy declares.
fn has_editor_headers(cpp: &CppLayers, rules: &[Rule], unshipped: &BTreeSet<String>) -> bool {
    let covers = |a: &str, b: &str| matches_posix_glob(b, &[a.to_owned()]);
    let is_unshipped = |name: &&String| unshipped.iter().any(|other| covers(other, name) || covers(name, other));
    let forbidden: Vec<String> = rules.iter().flat_map(|rule| &rule.to_external).cloned().collect();
    cpp.external_headers.iter().filter(is_unshipped).all(|name| matches_posix_glob(name, &forbidden))
}

/// Whether no module may include a header of the engine that its build file does not give it.
fn has_refused_headers(cpp: &CppLayers, rules: &[Rule], refused: &BTreeSet<(String, String)>) -> bool {
    let is_forbidden = |path: &str, name: &str| {
        let takes = |rule: &Rule| matches_posix_glob(path, &rule.from) && !matches_posix_glob(path, &rule.except_from);
        rules.iter().any(|rule| takes(rule) && matches_posix_glob(name, &rule.to_external))
    };
    refused.iter().filter(|(_, name)| matches_posix_glob(name, &cpp.external_headers)).all(|(path, name)| is_forbidden(path, name))
}

/// Whether `profile` searches the folders of the module alone, as a policy from before the build files were read.
/// It finds less than the proposal, and what it does not find is an error of the check.
fn is_narrower(profile: &CppSearch, proposed: &CppSearch, own: Option<&usize>) -> bool {
    let is_own = own.is_some_and(|own| proposed.include_roots[..*own] == profile.include_roots);
    is_own && CppSearch { include_roots: proposed.include_roots.clone(), ..profile.clone() } == *proposed
}

fn managed(cpp: &CppLayers) -> BTreeMap<&str, &CppSearch> {
    cpp.search.iter().filter(|profile| is_managed(&profile.id)).map(|profile| (profile.id.as_str(), profile)).collect()
}

/// The profiles that a newer proposal would widen.
fn narrower<'a>(cpp: &'a CppLayers, proposal: &Proposal) -> BTreeSet<&'a str> {
    let known = managed(cpp);
    let pairs = proposal.cpp.search.iter().filter_map(|proposed| Some((*known.get(proposed.id.as_str())?, proposed)));
    let is_narrower = |(profile, proposed): &(&CppSearch, &CppSearch)| profile != proposed && is_narrower(profile, proposed, proposal.own_folders.get(&proposed.id));
    pairs.filter(is_narrower).map(|(profile, _)| profile.id.as_str()).collect()
}

fn has_proposed_tables(cpp: &CppLayers, proposal: &Proposal) -> bool {
    let (known, narrower) = (managed(cpp), narrower(cpp, proposal));
    let is_same = |proposed: &CppSearch| known.get(proposed.id.as_str()).is_some_and(|known| *known == proposed || narrower.contains(known.id.as_str()));
    // Headers of other projects and of the build are for a person to say.
    let globals = |cpp: &CppLayers| CppLayers { search: vec![], generated_headers: vec![], external_headers: vec![], ..cpp.clone() };
    // A folder that is shared with the engine is only left out here, so that naming it is the stricter way.
    known.len() == proposal.cpp.search.len() && proposal.cpp.search.iter().all(is_same) && globals(cpp) == globals(&proposal.cpp)
}

/// What the policy has to say differently. `text` is the one that `config` was read from.
pub fn differences(session: &Session, config: &Config, text: &str, proposal: &Proposal) -> BTreeSet<&'static str> {
    let listing = &session.listing;
    let mut found = BTreeSet::new();
    let mut check = |is_same: bool, name| if !is_same { found.insert(name); };
    check(has_marker(text, &proposal.marker()), "inventory");
    let mut rules: Vec<Rule> = config.rules().iter().filter(|rule| is_managed(&rule.id)).map(without_grants).collect();
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    // The rule about the engine depends on what the project includes today. What it has to say is asked below.
    let fixed = |rules: &[Rule]| rules.iter().filter(|rule| !rule.id.starts_with(ENGINE)).map(without_headers).collect::<Vec<_>>();
    let is_same = fixed(&rules) == fixed(&proposal.rules);
    check(is_same && config.rules().len() <= MOST, "rules");
    let Some(cpp) = config.layers().cpp.as_ref() else {
        check(false, "missing-cpp");
        return found;
    };
    check(has_proposed_tables(cpp, proposal) && cpp.search.len() <= MOST, "profiles-or-headers");
    check(has_editor_headers(cpp, &rules, &proposal.unshipped), "editor-headers");
    check(has_refused_headers(cpp, &rules, &proposal.refused), "engine-headers");

    let (managed, by_hand): (Vec<_>, Vec<_>) = cpp.search.iter().partition(|profile| is_managed(&profile.id));
    let own_rules = || config.rules().iter().filter(|rule| is_managed(&rule.id));
    let sources: BTreeSet<&String> = own_rules().flat_map(|rule| rule.from.iter().chain(&rule.except_from)).chain(managed.iter().flat_map(|profile| &profile.from)).collect();
    let targets: BTreeSet<&String> = own_rules().flat_map(|rule| &rule.to).collect();
    let is_used = sources.iter().all(|from| is_live(from, listing, is_seed)) && targets.iter().all(|to| is_live(to, listing, |_| true));
    check(is_used, "dead-selector");

    let modules: BTreeSet<&str> = proposal.inventory.iter().filter(|row| !row[2].is_empty()).map(|row| split(&row[2]).0).collect();
    let has_grants = own_rules().any(|rule| rule.id.starts_with(GRANTED) && !rule.except_from.is_empty());
    let active = Rules::new(config.rules());
    let sources: Vec<String> = sources.into_iter().cloned().collect();
    let by_hand: Vec<String> = by_hand.iter().flat_map(|profile| &profile.from).cloned().collect();
    let mut headers = BTreeSet::new();
    for path in listing.files.keys().filter(|path| is_seed(path)) {
        let is_own = is_below(path, &modules);
        check(!(has_grants && is_own && !session.config.includes(path) && active.of(path).is_empty()), "hidden-seed");
        if is_own && is_header(path) {
            headers.insert(split(path).1);
        }
        let is_by_hand = !by_hand.is_empty() && matches_posix_glob(path, &by_hand);
        check(!(is_by_hand && (is_own || matches_posix_glob(path, &sources))), "manual-profile-overlap");
    }
    let additions = [cpp.generated_headers.clone(), cpp.external_headers.clone()].concat();
    let is_free = |name: &String| !headers.contains(name.as_str()) && !matches_posix_glob(name, &proposal.cpp.internal_headers);
    check(additions.iter().all(is_free), "header-overlap");
    check(!proposal.required.iter().any(|name| matches_posix_glob(name, &additions)), "reclassified-unknown");
    found
}

/// Each addition of a person to the proposed tables, one line for each.
pub fn additions(config: &Config, listing: &Listing, proposal: &Proposal) -> Vec<String> {
    let grants = config.rules().iter().filter(|rule| rule.id.starts_with(GRANTED));
    let mut rows: Vec<Vec<String>> = grants.flat_map(|rule| rule.except_from.iter().map(|from| vec!["except_from".into(), rule.id.clone(), from.clone()])).collect();
    if let Some(cpp) = &config.layers().cpp {
        rows.extend(cpp.external_headers.iter().map(|name| vec!["external".into(), name.clone()]));
        rows.extend(cpp.generated_headers.iter().map(|name| {
            let is_there = listing.files.keys().any(|path| path.strip_suffix(name.as_str()).is_some_and(|dir| dir.is_empty() || dir.ends_with('/')));
            vec![if is_there { "stale-generated" } else { "generated" }.into(), name.clone()]
        }));
        rows.extend(narrower(cpp, proposal).into_iter().map(|id| vec!["narrow-search".into(), id.into()]));
    }
    rows.iter().map(|row| line(row)).collect()
}
