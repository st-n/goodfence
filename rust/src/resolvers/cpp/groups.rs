//! The verdict on the candidates of one request. Candidates of two search profiles are never mixed.
use super::types::{Candidates, Slot};
use crate::{
    custody::paths::matches_posix_glob,
    graph::{Evidence, LayerKey, LayerSite, Reference, Rule, Witnesses, ascii},
    types::FenceResult,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

/// So many examples stand in one line of evidence. The others are only counted.
const SHOWN: usize = 8;
/// So many requests of searches and so many places of findings are looked at. With more the check refuses to decide.
pub const MAX_REQUESTS: usize = 1_000_000;

/// Kind and name, as in [`LayerKey`].
type End<'a> = (&'static str, &'a str);

/// What one search found for the request.
struct Group<'a> {
    slot: &'a Slot,
    refs: Vec<&'a Reference>,
    ends: BTreeSet<End<'a>>,
    unknown: bool,
}

/// `site` holds everything that was found for one request: one place in one file, one form and one operand.
/// The text of each place comes from [`provenance`]. The caller limits the number of places. The answer is whether a
/// rule names the request.
/// `kind` says for a path whether it is a `path` or an `excluded_path`, which the policy leaves out.
pub fn judge(
    rules: &[Rule],
    site: &[Candidates],
    kind: impl Fn(&str) -> &'static str + Copy,
    (layers, details): (&mut Witnesses, &mut Evidence),
) -> FenceResult<bool> {
    let Some(Candidates { reference: request, .. }) = site.first() else {
        return Ok(false);
    };
    let mut is_named = false;
    debug_assert!(site.iter().all(|c| {
        let r = &c.reference;
        (&r.source, r.site.1, &r.site.2, &r.operand) == (&request.source, request.site.1, &request.site.2, &request.operand)
    }));
    let mut groups = BTreeMap::new();
    for Candidates { reference, slot } in site {
        let empty = || Group { slot, refs: vec![], ends: BTreeSet::new(), unknown: false };
        groups.entry(slot).or_insert_with(empty).add(reference);
    }
    let unresolved = ascii(&serde_json::json!([request.site.2, request.operand]).to_string());
    for rule in rules {
        if !rule.langs.iter().any(|lang| lang == "cpp")
            || !matches_posix_glob(&request.source, &rule.from)
            || matches_posix_glob(&request.source, &rule.except_from)
        {
            continue;
        }
        let mut proofs = BTreeMap::<End<'_>, Vec<&Group<'_>>>::new();
        for group in groups.values() {
            for end in group.verdict(rule, &unresolved) {
                proofs.entry(end).or_default().push(group);
            }
        }
        for ((end, target), proof) in proofs {
            let key = LayerKey {
                rule: rule.id.clone(),
                lang: "cpp".into(),
                source: request.source.clone(),
                kind: end.into(),
                target: target.into(),
            };
            let place = proof.iter().flat_map(|group| &group.refs).map(|r| place(r)).min();
            if let Some(place) = place {
                is_named = true;
                witness(key, place, || evidence(request, &proof, kind), (layers, details));
            }
        }
    }
    Ok(is_named)
}

impl<'a> Group<'a> {
    fn add(&mut self, r: &'a Reference) {
        self.refs.push(r);
        self.ends.extend(r.paths.iter().map(|path| ("path", path.as_str())));
        self.ends.extend(r.externals.iter().map(|name| ("external", name.as_str())));
        self.unknown |= r.unknown || r.paths.is_empty() && r.externals.is_empty();
    }

    /// The forbidden ends, and `unresolved` if another end is possible too. Without profiles nothing says which end is
    /// the real one, so a forbidden end that may be another is only unresolved.
    fn verdict<'b>(&self, rule: &Rule, unresolved: &'b str) -> BTreeSet<End<'b>>
    where
        'a: 'b,
    {
        let mut forbidden: BTreeSet<End<'b>> = BTreeSet::new();
        forbidden.extend(self.ends.iter().filter(|(kind, target)| {
            matches_posix_glob(target, if *kind == "path" { &rule.to } else { &rule.to_external })
        }));
        if self.unknown || !forbidden.is_empty() && forbidden.len() < self.ends.len() {
            if self.slot.is_none() {
                forbidden.clear();
            }
            forbidden.insert(("unresolved", unresolved));
        }
        forbidden
    }

    /// The examples behind this group with their full number, which can be larger.
    fn examples(&self) -> (Vec<String>, usize) {
        let mut notes = BTreeMap::new();
        for text in self.refs.iter().map(|r| r.site.3.as_str()).filter(|text| !text.is_empty()) {
            let (examples, count) = read_provenance(text);
            notes.insert(shown(&examples, count), (examples, count));
        }
        if notes.is_empty() {
            let mut names: Vec<_> = self.ends.iter().map(|(_, target)| quoted(target)).collect::<BTreeSet<_>>().into_iter().collect();
            if names.is_empty() {
                names.push("unresolved".into());
            }
            let count = names.len();
            return (names, count);
        }
        let count = notes.values().map(|(_, count)| count).sum();
        (notes.into_values().flat_map(|(examples, _)| examples).map(str::to_owned).collect(), count)
    }
}

/// Joins the examples for a place. Read them only with [`judge`], which counts and shortens those of several searches.
pub fn provenance(examples: &[String]) -> String {
    let mut text = examples[..examples.len().min(SHOWN)].join("\n");
    if examples.len() > SHOWN {
        let _ = write!(text, "\n{}", examples.len());
    }
    text
}

fn read_provenance(text: &str) -> (Vec<&str>, usize) {
    let mut examples: Vec<_> = text.split('\n').collect();
    let count = examples.get(SHOWN).and_then(|count| count.parse().ok()).unwrap_or(examples.len());
    examples.truncate(SHOWN);
    (examples, count)
}

fn shown<S: std::borrow::Borrow<str>>(examples: &[S], count: usize) -> String {
    let mut text = examples[..examples.len().min(SHOWN)].join(", ");
    if count > SHOWN {
        let _ = write!(text, " ({} omitted)", count - SHOWN);
    }
    text
}

/// Where the request stands, with a text for people.
fn place(r: &Reference) -> LayerSite {
    let (examples, count) = read_provenance(&r.site.3);
    (r.site.0, r.site.1, r.site.2.clone(), shown(&examples, count))
}

fn evidence(request: &Reference, proof: &[&Group<'_>], kind: impl Fn(&str) -> &'static str) -> String {
    let mut text = format!("{} operand {}", request.site.2, quoted(&request.operand));
    let (mut lines, mut total) = (vec![], 0);
    for group in proof {
        let Some((profile, slot)) = group.slot else {
            let named = group.ends.iter().map(|&(end, name)| (if end == "path" { kind(name) } else { end }, name));
            let owners: Vec<_> = named.collect::<BTreeSet<_>>().iter().map(|(kind, name)| format!("{kind} {}", quoted(name))).collect();
            if !owners.is_empty() {
                let label = if owners.len() > 1 { "possible owners" } else { "owner" };
                let _ = write!(text, ", {label}: {}", owners.join(", "));
            }
            if let Some(note) = group.refs.iter().map(|r| place(r)).min().map(|place| place.3).filter(|note| !note.is_empty()) {
                let _ = write!(text, " ({note})");
            }
            continue;
        };
        let slot = slot.map_or("None".into(), |slot| slot.to_string());
        let (examples, count) = group.examples();
        lines.extend(examples.into_iter().take(SHOWN - lines.len().min(SHOWN)).map(|example| format!("{profile} slot {slot} {example}")));
        total += count;
    }
    if total > 0 {
        let _ = write!(text, ", {}", shown(&lines, total));
    }
    text
}

/// Adds one place. The first place in the file gives the evidence.
fn witness(key: LayerKey, place: LayerSite, evidence: impl FnOnce() -> String, (layers, details): (&mut Witnesses, &mut Evidence)) {
    let sites = layers.entry(key.clone()).or_default();
    let start = (place.0, place.1, String::new(), String::new());
    let end = (place.0, place.1 + 1, String::new(), String::new());
    let known = sites.range(start..end).next().cloned();
    if let Some(known) = known {
        if known <= place {
            return;
        }
        sites.remove(&known);
    }
    if sites.first().is_none_or(|first| *first > place) {
        details.insert(key, evidence());
    }
    sites.insert(place);
}

/// A name in quotes and only in ASCII, as Python's `ascii` writes it.
pub fn quoted(name: &str) -> String {
    let quote = if name.contains('\'') && !name.contains('"') { '"' } else { '\'' };
    let mut out = String::with_capacity(name.len() + 2);
    out.push(quote);
    for c in name.chars() {
        let _ = match c {
            '\t' => write!(out, "\\t"),
            '\n' => write!(out, "\\n"),
            '\r' => write!(out, "\\r"),
            '\\' => write!(out, "\\\\"),
            _ if c == quote => write!(out, "\\{c}"),
            ' '..='~' => write!(out, "{c}"),
            ..'\u{100}' => write!(out, "\\x{:02x}", c as u32),
            ..'\u{10000}' => write!(out, "\\u{:04x}", c as u32),
            _ => write!(out, "\\U{:08x}", c as u32),
        };
    }
    out.push(quote);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(to: &str, to_external: &str) -> Rule {
        let list = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        Rule {
            id: "ui".into(),
            langs: vec!["cpp".into()],
            from: vec!["app/**".into()],
            from_role: None,
            to_role: None,
            except_from: vec!["app/free/**".into()],
            to: list(to),
            to_external: list(to_external),
            dev: true,
            waivable: false,
            reason: "One way.".into(),
        }
    }

    /// `ends`: paths, `<name>` for something outside, `?` for a miss.
    fn found(search: Option<(&str, Option<u32>)>, line: u32, ends: &str, note: &str) -> Candidates {
        let ends: Vec<_> = ends.split_whitespace().collect();
        let external = |end: &&str| end.strip_prefix('<').and_then(|end| end.strip_suffix('>')).map(str::to_owned);
        Candidates {
            reference: Reference {
                source: "app/a.cc".into(),
                lang: "cpp".into(),
                operand: "<x.h>".into(),
                site: (line, 10, "cpp-include".into(), note.into()),
                paths: ends.iter().filter(|end| **end != "?" && external(end).is_none()).map(|end| (*end).into()).collect(),
                externals: ends.iter().filter_map(external).collect(),
                unknown: ends.contains(&"?"),
                local_only: false,
                editor_guard: false,
                dev: false,
            },
            slot: search.map(|(profile, slot)| (profile.into(), slot)),
        }
    }

    fn judged(rule: Rule, site: &[Candidates]) -> (Witnesses, Evidence) {
        let mut out = (Witnesses::new(), Evidence::new());
        judge(&[rule], site, |_| "path", (&mut out.0, &mut out.1)).unwrap();
        out
    }

    fn targets(rule: Rule, site: &[Candidates]) -> Vec<String> {
        judged(rule, site).0.into_keys().map(|key| if key.kind == "unresolved" { "?".into() } else { key.target }).collect()
    }

    const MISS: &str = "?";

    #[test]
    fn a_forbidden_file_of_one_profile_is_not_excused_by_another() {
        let (p, q) = (Some(("p", Some(0))), Some(("q", Some(0))));
        for (site, expected) in [
            (vec![found(p, 1, "bad/x.h", ""), found(q, 1, "ok/x.h", "")], vec!["bad/x.h"]),
            (vec![found(p, 1, "bad/x.h", ""), found(q, 1, "<x.h>", "")], vec!["bad/x.h"]),
            (vec![found(p, 1, "bad/x.h", ""), found(q, 1, "bad/y.h", "")], vec!["bad/x.h", "bad/y.h"]),
            (vec![found(p, 1, "bad/x.h", ""), found(q, 1, MISS, "")], vec!["bad/x.h", "?"]),
            (vec![found(p, 1, "ok/x.h", ""), found(q, 1, MISS, "")], vec!["?"]),
            (vec![found(p, 1, "ok/x.h", ""), found(q, 1, "<x.h>", "")], vec![]),
            // Two answers of one search: either can be the real one.
            (vec![found(p, 1, "bad/x.h", ""), found(p, 1, "ok/x.h", "")], vec!["bad/x.h", "?"]),
            (vec![found(p, 1, "bad/x.h ?", "")], vec!["bad/x.h", "?"]),
            // The same profile at another place in its list is another search.
            (vec![found(p, 1, "bad/x.h", ""), found(Some(("p", None)), 1, "ok/x.h", "")], vec!["bad/x.h"]),
        ] {
            assert_eq!(targets(rule("bad/**", ""), &site), expected, "{site:?}");
            let reversed: Vec<_> = site.iter().rev().cloned().collect();
            assert_eq!(judged(rule("bad/**", ""), &reversed), judged(rule("bad/**", ""), &site));
        }
    }

    #[test]
    fn without_profiles_a_file_that_may_be_another_is_only_unresolved() {
        for (ends, expected) in [
            ("bad/x.h", vec!["bad/x.h"]),
            ("bad/x.h bad/y.h", vec!["bad/x.h", "bad/y.h"]),
            ("bad/x.h ok/x.h", vec!["?"]),
            ("ok/x.h", vec![]),
            ("<x.h>", vec![]),
            ("", vec!["?"]),
            (MISS, vec!["?"]),
        ] {
            assert_eq!(targets(rule("bad/**", ""), &[found(None, 1, ends, "")]), expected, "{ends}");
        }
    }

    #[test]
    fn a_rule_for_outside_names_does_not_look_at_files() {
        let sdk = || rule("", "sdk/**");
        assert_eq!(targets(sdk(), &[found(None, 1, "<sdk/a.h>", "")]), ["sdk/a.h"]);
        assert!(targets(sdk(), &[found(None, 1, "sdk/a.h", "")]).is_empty());
        assert!(targets(sdk(), &[found(None, 1, "<sdk>", "")]).is_empty());
        assert!(targets(rule("sdk/**", ""), &[found(None, 1, "<sdk/a.h>", "")]).is_empty());
    }

    #[test]
    fn only_rules_for_this_file_count() {
        let site = [found(None, 1, "bad/x.h", "")];
        let with = |change: fn(&mut Rule)| {
            let mut rule = rule("bad/**", "");
            change(&mut rule);
            targets(rule, &site)
        };
        assert_eq!(with(|_| ()), ["bad/x.h"]);
        assert!(with(|rule| rule.langs = vec!["hlsl".into()]).is_empty());
        assert!(with(|rule| rule.from = vec!["lib/**".into()]).is_empty());
        assert!(with(|rule| rule.except_from = vec!["app/*.cc".into()]).is_empty());
    }

    #[test]
    fn the_evidence_names_every_search_that_proves_it() {
        let site = [
            found(Some(("q", None)), 1, "bad/x.h", &provenance(&["local owner 'bad/x.h'".into()])),
            found(Some(("p", Some(2))), 1, "bad/x.h", &provenance(&["slot 2 owner 'bad/x.h'".into(), "slot 3 shadow 'ok/x.h'".into()])),
            found(Some(("r", Some(0))), 1, "ok/x.h", "slot 0 owner 'ok/x.h'"),
        ];
        let (layers, details) = judged(rule("bad/**", ""), &site);
        assert_eq!(
            details.values().collect::<Vec<_>>(),
            ["cpp-include operand '<x.h>', p slot 2 slot 2 owner 'bad/x.h', p slot 2 slot 3 shadow 'ok/x.h', q slot None local owner 'bad/x.h'"]
        );
        assert_eq!(layers.values().flatten().map(|place| place.3.as_str()).collect::<Vec<_>>(), ["local owner 'bad/x.h'"]);

        let many: Vec<_> = (0..11).map(|slot| format!("slot {slot} shadow 'x'")).collect();
        let (_, details) = judged(rule("bad/**", ""), &[found(Some(("p", Some(0))), 1, "bad/x.h", &provenance(&many))]);
        let text = details.values().next().unwrap();
        assert!(text.ends_with("p slot 0 slot 7 shadow 'x' (3 omitted)"), "{text}");

        let (_, details) = judged(rule("bad/**", ""), &[found(None, 1, "bad/x.h", "primary owner 'bad/x.h'")]);
        assert_eq!(details.values().next().unwrap(), "cpp-include operand '<x.h>', owner: path 'bad/x.h' (primary owner 'bad/x.h')");
    }

    #[test]
    fn the_first_place_of_a_file_gives_the_evidence() {
        let mut later = found(None, 7, "bad/x.h", "later");
        later.reference.site.1 = 70;
        let sites = [[later], [found(None, 1, "bad/x.h", "first")]];
        let mut out = (Witnesses::new(), Evidence::new());
        for site in sites.iter().chain(&sites) {
            judge(&[rule("bad/**", "")], site, |_| "path", (&mut out.0, &mut out.1)).unwrap();
        }
        assert_eq!(out.0.values().flatten().map(|place| place.0).collect::<Vec<_>>(), [1, 7]);
        assert!(out.1.values().all(|text| text.ends_with("(first)")), "{:?}", out.1);
    }

    #[test]
    fn quoted_names_have_only_ascii() {
        for (name, text) in [
            ("a b", "'a b'"), ("it's", "\"it's\""), ("'\"", "'\\'\"'"), ("a\\b\n\t\r", "'a\\\\b\\n\\t\\r'"),
            ("\u{1}\u{7f}\u{e9}", "'\\x01\\x7f\\xe9'"), ("\u{20ac}\u{1f980}", "'\\u20ac\\U0001f980'"),
        ] {
            assert_eq!(quoted(name), text);
        }
    }
}
