//! A change of the assemblies can take runtime code out of the reach of a rule. This names each loss, and lets it pass
//! only as a change of its own that carries the receipt for exactly these losses.
use super::{
    super::{
        ctx::{Ctx, UnityIndex},
        layout::split,
    },
    descriptor::{MANIFEST, quoted},
    similar::{self, Print, Prints},
};
use crate::{
    graph::{Role, Roles, ascii, sha256},
    policy_values::FILES,
    types::{FenceResult, Problem},
};
use std::collections::{BTreeMap, BTreeSet};

const RECEIPT: &str = "# goodfence-unity-transition-sha256=";
const BATCH: usize = 256;

/// A file and the roles that it had on the target and does not have now.
struct Loss<'a> {
    old: &'a str,
    new: &'a str,
    source: Vec<&'static str>,
    destination: Vec<&'static str>,
}

fn is_script(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".cs")
}

fn lost(before: &BTreeSet<Role>, after: &BTreeSet<Role>, guarded: &BTreeSet<Role>) -> Vec<&'static str> {
    let mut names: Vec<_> = before.difference(after).filter(|role| guarded.contains(role)).map(|role| role.name()).collect();
    names.sort_unstable();
    names
}

/// Which roles may not get lost without a word: those that separate shipped code from tools, and those that rules name.
struct Guarded {
    source: BTreeSet<Role>,
    destination: BTreeSet<Role>,
}

impl Guarded {
    fn by(ctx: &Ctx<'_>) -> Self {
        let rules = &ctx.cfg.forbid;
        Self {
            source: rules.iter().filter_map(|rule| rule.from_role).chain([Role::Runtime]).collect(),
            destination: rules.iter().filter_map(|rule| rule.to_role).chain([Role::Editor, Role::Tests]).collect(),
        }
    }

    fn loss<'a>(&self, (old, before): (&'a str, &Roles), (new, after): (&'a str, &Roles)) -> Option<Loss<'a>> {
        let source = lost(&before.source, &after.source, &self.source);
        let destination = lost(&before.destination, &after.destination, &self.destination);
        (!source.is_empty() || !destination.is_empty()).then_some(Loss { old, new, source, destination })
    }
}

/// The files with roles that only one side has.
fn only_in(ctx: &Ctx<'_>, other: &Ctx<'_>, suffix: &str) -> FenceResult<Prints> {
    let has_suffix = |path: &str| split(path).1.rsplit_once('.').is_some_and(|(_, end)| end.eq_ignore_ascii_case(suffix));
    let is_alone = |path: &&String| has_suffix(path) && !other.listing.files.contains_key(*path);
    let paths: Vec<&str> = ctx.listing.files.keys().filter(is_alone).map(String::as_str).collect();
    let mut prints = Prints::new();
    for batch in paths.chunks(BATCH) {
        let found = batch.iter().zip(ctx.read.read(batch)?);
        prints.extend(found.filter_map(|(path, raw)| Some((path.to_string(), Print::of(&raw?)))));
    }
    Ok(prints)
}

fn is_metadata(path: &str) -> bool {
    path == MANIFEST
        || (path.starts_with("Assets/") || path.starts_with("Packages/"))
            && [".asmdef", ".asmref", ".meta"].iter().any(|suffix| path.ends_with(suffix))
}

fn problem(rule: &str, [expected, actual, detail]: [&str; 3]) -> Problem {
    Problem {
        blocks: true,
        rule: rule.into(),
        file: FILES[0].into(),
        line: 1,
        symbol: "unity-transition".into(),
        expected: expected.into(),
        actual: actual.into(),
        detail: detail.into(),
        anchor: "unity-transition".into(),
    }
}

fn mixed() -> Problem {
    problem("goodfence-policy-mixed", [
        "isolated Unity metadata change",
        "unrelated changes",
        "Separate Unity ownership changes from other policy and source edits.",
    ])
}

/// A tuple as Python prints it, which is how reviewers know these lines.
fn tuple(names: &[&str]) -> String {
    match names {
        [one] => format!("('{one}',)"),
        _ => format!("({})", names.iter().map(|name| format!("'{name}'")).collect::<Vec<_>>().join(", ")),
    }
}

fn first_line(raw: &[u8]) -> (&[u8], Option<&[u8]>) {
    match raw.iter().position(|&byte| byte == b'\n') {
        Some(end) => (&raw[..end], Some(&raw[end + 1..])),
        None => (raw, None),
    }
}

fn is_receipt(line: &[u8]) -> bool {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.strip_prefix(RECEIPT.as_bytes())
        .is_some_and(|hash| hash.len() == 64 && hash.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The first line of `config.toml` that allows exactly these losses against this commit.
fn receipt(commit: &str, losses: &[Loss<'_>]) -> String {
    let rows: Vec<_> = losses.iter().map(|loss| (loss.old, loss.new, &loss.source, &loss.destination)).collect();
    let payload = ascii(&serde_json::json!(["unity-transition/1", commit, rows]).to_string());
    format!("{RECEIPT}{}", sha256(payload.as_bytes()))
}

/// Compares what the policy says and not how it is written.
fn same_settings(old: &[u8], new: &[u8]) -> bool {
    let read = |raw| str::from_utf8(raw).ok().and_then(|text: &str| text.parse::<toml::Table>().ok());
    old == new || read(old).zip(read(new)).is_some_and(|(old, new)| old == new)
}

/// The two texts of `config.toml`.
fn policies(base: &Ctx<'_>, new: &Ctx<'_>) -> FenceResult<[Vec<u8>; 2]> {
    let read = |ctx: &Ctx<'_>| -> FenceResult<Vec<u8>> { Ok(ctx.read.read(&FILES[..1])?.pop().flatten().unwrap_or_default()) };
    Ok([read(base)?, read(new)?])
}

/// The target has metadata that nobody can use, and the change repairs it. Nothing can be compared, so nothing else may
/// come with it.
pub(super) fn repair(touched: &BTreeSet<String>) -> (Vec<Problem>, Vec<String>) {
    // The mistake can be the case of the suffix itself.
    let fits = |path: &String| is_metadata(path) || is_metadata(&with_lower_suffix(path));
    if touched.is_empty() || !touched.iter().all(fits) {
        return (vec![mixed()], vec![]);
    }
    (vec![], vec!["[OWNER REVIEW REQUIRED] isolated repair of invalid Unity metadata".into()])
}

fn with_lower_suffix(path: &str) -> String {
    let stem = path.rfind('.').unwrap_or(path.len());
    format!("{}{}", &path[..stem], path[stem..].to_lowercase())
}

/// Files that are gone while a new file has the same name but other content. Git sees no move there, so no receipt can
/// ask for one; the reviewer gets to know it.
fn rewritten(before: &UnityIndex, after: &UnityIndex, pairs: &BTreeMap<&str, &str>, guarded: &Guarded) -> Vec<String> {
    let mut added = BTreeMap::<&str, Vec<&str>>::new();
    for path in after.roles.keys().filter(|path| !before.roles.contains_key(*path) && is_script(path)) {
        added.entry(split(path).1).or_default().push(path);
    }
    let gone = before.roles.iter().filter(|(path, _)| !after.roles.contains_key(*path) && !pairs.contains_key(path.as_str()));
    let lines = gone.filter_map(|(old, roles)| {
        let [new] = added.get(split(old).1)?[..] else { return None };
        let loss = guarded.loss((old, roles), (new, &after.roles[new]))?;
        let (source, destination) = (tuple(&loss.source), tuple(&loss.destination));
        Some(format!("Unity script {} is gone and {} is new; as a move it would lose source={source} destination={destination}", quoted(old), quoted(new)))
    });
    lines.collect()
}

pub(super) fn judge(
    base: &Ctx<'_>,
    new: &Ctx<'_>,
    [before, after]: [&UnityIndex; 2],
    commit: &str,
    changed: &BTreeSet<String>,
) -> FenceResult<(Vec<Problem>, Vec<String>)> {
    let guarded = Guarded::by(base);
    let mut notices = Vec::new();
    let mut prints = Vec::new();
    for suffix in ["cs", "asmdef", "asmref"] {
        prints.push((only_in(base, new, suffix)?, only_in(new, base, suffix)?));
    }
    let mut pairs = BTreeMap::new();
    for (old, now) in &prints {
        let (found, is_whole) = similar::pairs(old, now);
        pairs.extend(found);
        if !is_whole {
            notices.push("[NOT COMPARED] too many moved Unity files: only moves without any edit were compared".into());
        }
    }
    let mut losses = Vec::new();
    for (old, roles) in &before.roles {
        let now = if after.roles.contains_key(old) { Some(old.as_str()) } else { pairs.get(old.as_str()).copied() };
        let Some((now, current)) = now.and_then(|path| Some((path, after.roles.get(path)?))) else { continue };
        losses.extend(guarded.loss((old, roles), (now, current)));
    }
    notices.extend(rewritten(before, after, &pairs, &guarded));
    if losses.is_empty() {
        return Ok((vec![], notices));
    }

    let mut touched = changed.clone();
    let digest = |path: &str, side: fn(&(Prints, Prints)) -> &Prints| prints.iter().find_map(|both| side(both).get(path)).map(|p| p.digest);
    for loss in losses.iter().filter(|loss| loss.old != loss.new && is_script(loss.old)) {
        if digest(loss.old, |both| &both.0) == digest(loss.new, |both| &both.1) {
            touched.remove(loss.old);
            touched.remove(loss.new);
        }
    }
    let [original, proposed] = policies(base, new)?;
    touched.remove(FILES[0]);
    if !same_settings(&original, &proposed) || !touched.iter().all(|path| is_metadata(path)) {
        return Ok((vec![mixed()], notices));
    }
    let expected = receipt(commit, &losses);
    let (line, rest) = first_line(&proposed);
    let is_valid = line.strip_suffix(b"\r").unwrap_or(line) == expected.as_bytes();
    let Some(rest) = rest.filter(|_| is_valid && proposed != original) else {
        let detail = "Put the expected receipt on the first line of config.toml.";
        let actual = "missing, malformed or stale Unity transition receipt";
        return Ok((vec![problem("goodfence-layer-input-integrity", [&expected, actual, detail])], notices));
    };
    // The receipt takes the place of an older one, and nothing else in the file moves.
    let (prior, below) = first_line(&original);
    let body = below.filter(|_| is_receipt(prior)).unwrap_or(&original);
    if rest != body {
        return Ok((vec![mixed()], notices));
    }
    notices.extend(losses.iter().map(|loss| {
        let (source, destination) = (tuple(&loss.source), tuple(&loss.destination));
        format!("[OWNER REVIEW REQUIRED] Unity role loss {} -> {} source={source} destination={destination}", quoted(loss.old), quoted(loss.new))
    }));
    Ok((vec![], notices))
}
