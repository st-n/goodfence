//! The comments and attributes that silence a tool, and whether one of them came to silence more codes than before. The
//! numbers count a group of codes once, however large it is, so they do not see that.
use super::{Judged, policy2::Rules};
use crate::{authority::Scan, cfamily::reach::{Line, NO_WORD, Range, TO_THE_END}, facts_types::{FileFacts, FileRole, IgnoreFact}, gate_configs::takeover::switches_pyright_off, python::active::comments, resolvers::{ctx::Ctx, language}, types::FenceResult};
use std::collections::{BTreeMap, BTreeSet};

/// `codes` is empty if it silences all of them.
pub(super) struct Ignore<'a> {
    pub lang: &'static str,
    pub word: &'a str,
    pub codes: Vec<&'a str>,
    pub reach: u64,
    pub group: bool,
    pub whole: bool,
    /// The text that it stands on, if it silences any and does not hold for the whole file.
    pub over: Option<u64>,
    /// The first line that it silences, and the first one behind them.
    pub lines: (u32, u32),
    /// It silences several lines, or all lines up to a comment that ends it.
    pub is_wide: bool,
    /// Another comment ends it, or the end of its block. Else it belongs to its line or its item.
    pub is_range: bool,
    /// The other parts of the same comment that come before it, for codes that end somewhere else.
    pub part: usize,
    /// The paths of the modules that a `mod x;` in these lines declares, without an extension.
    pub modules: Vec<String>,
    pub file: &'a str,
    pub line: u32,
}

impl Ignore<'_> {
    /// It silences no line of code.
    pub fn is_idle(&self) -> bool {
        self.over.is_none() && !self.whole
    }
}

/// What an ignore silences: its text and its lines. `end` is the first line behind them, or 0 if it takes the next code.
fn place(whole: bool, at: u32, end: u32, code: &[Line]) -> (Option<u64>, (u32, u32)) {
    let next = code[code.partition_point(|line| line.0 < at)..].iter().find(|line| line.1 != NO_WORD);
    match next.filter(|line| end == 0 || line.0 < end) {
        _ if whole => (None, (0, TO_THE_END)),
        Some(&(line, text)) => (Some(text), (line, end.max(line + 1))),
        None => (None, (at, end.max(at + 1))),
    }
}

/// The lines of code between these two, without those that have no word.
pub(super) fn inside(code: &[Line], (from, end): (u32, u32)) -> impl Iterator<Item = Line> {
    code[code.partition_point(|line| line.0 < from)..].iter().take_while(move |line| line.0 < end).inspect(|_| looked()).filter(|line| line.1 != NO_WORD).copied()
}

#[cfg(test)]
thread_local! {
    /// How many lines, files and codes this thread looked at. A test compares it for trees of different size.
    pub(super) static LOOKED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(super) fn looked() {
    #[cfg(test)]
    LOOKED.set(LOOKED.get() + 1);
}

/// The paths of the modules that a `mod x;` in these lines declares. Each path that a condition can choose counts.
fn modules(file: &FileFacts, lines: (u32, u32)) -> Vec<String> {
    let (folder, name) = file.raw_path.rsplit_once('/').unwrap_or(("", &file.raw_path));
    let own = Some(name.trim_end_matches(".rs")).filter(|name| !matches!(*name, "lib" | "main" | "mod"));
    let mut out = Vec::new();
    for decl in file.imports.iter().filter(|import| import.kind == "mod" && (lines.0..lines.1).contains(&import.line)) {
        // The inline modules around it are folders.
        let mut around = Vec::new();
        let mut region = decl.kind.region;
        while let Some(outer) = region.checked_sub(1).and_then(|i| file.imports.get(i as usize)) {
            around.insert(0, outer.raw_spec.as_str());
            region = outer.kind.region;
        }
        let mut add = |own: Option<&str>, last: &str| {
            let parts = Some(folder).into_iter().chain(own).chain(around.iter().copied()).flat_map(|part| part.split('/')).chain(last.split('/'));
            let mut path: Vec<&str> = Vec::new();
            for part in parts.filter(|part| !matches!(*part, "" | ".")) {
                if part == ".." {
                    path.pop();
                } else {
                    path.push(part);
                }
            }
            out.push(path.join("/"));
        };
        for attr in &decl.kind.paths {
            add(own.filter(|_| decl.kind.region > 0), attr.path.trim_end_matches(".rs"));
        }
        if decl.kind.paths.iter().all(|attr| attr.conditional) {
            add(own, &decl.raw_spec);
        }
    }
    out
}

/// The ranges of a file, by their first line.
type Ranges<'a> = BTreeMap<u32, Vec<&'a Range>>;

/// The lines of each code of a comment that another one ends. They begin behind it, or on its own line if code follows
/// there. One that ends at once has no lines, so its end is not behind its beginning.
fn until<'a>(ranges: &Ranges<'a>, fact: &'a IgnoreFact) -> BTreeMap<Option<(u32, u32)>, Vec<&'a str>> {
    let begins = |line: u32| ranges.get(&line).into_iter().flatten().filter(|range| range.tool == fact.tool);
    let find = |code: &str| begins(fact.line + 1).chain(begins(fact.line)).filter(|range| range.code.is_empty() || range.code == code).map(|range| (range.from, range.end)).reduce(|one, other| if one.0 < one.1 { one } else { other });
    let mut out = BTreeMap::<_, Vec<&str>>::new();
    fact.codes.iter().for_each(|code| out.entry(find(code)).or_default().push(code));
    if out.is_empty() {
        out.insert(find(""), Vec::new());
    }
    out
}

pub(super) fn ignores<'a>(scan: &'a Scan, rules: &Rules) -> Vec<Ignore<'a>> {
    let mut out = Vec::new();
    for file in scan.files.iter().filter(|f| f.role != FileRole::Test) {
        let mut ranges = Ranges::new();
        file.reach.ranges.iter().for_each(|range| ranges.entry(range.from).or_default().push(range));
        for fact in &file.ignores {
            // Codes that end in different places are ignores of their own.
            out.extend(until(&ranges, fact).into_iter().enumerate().map(|(part, (range, codes))| {
                let whole = fact.whole && range.is_none_or(|range| range.1 == TO_THE_END);
                let is_range = range.is_some_and(|range| range.0 < range.1);
                let (over, lines) = match range {
                    Some(lines) if is_range => (inside(&file.reach.code, lines).next().map(|line| line.1), lines),
                    // It ends at once, and the code beside it is not inside.
                    Some(_) if fact.end == 0 => (None, (fact.line, fact.line)),
                    _ => place(false, fact.over, fact.end, &file.reach.code),
                };
                let modules = if !is_range && fact.end > 0 && !fact.whole { modules(file, lines) } else { Vec::new() };
                Ignore {
                    lang: language(file.dialect),
                    word: &fact.tool,
                    codes,
                    reach: u64::from(whole) + u64::from(fact.group),
                    group: fact.group,
                    whole,
                    over: over.filter(|_| !whole),
                    lines: if whole && !is_range { (0, TO_THE_END) } else { lines },
                    is_range,
                    part,
                    is_wide: whole || is_range && lines.0 + 1 < lines.1 || !modules.is_empty() || !is_range && inside(&file.reach.code, lines).nth(1).is_some(),
                    modules,
                    file: &file.raw_path,
                    line: fact.line,
                }
            }));
        }
    }
    for file in scan.scripts.iter().filter(|f| f.role != FileRole::Test) {
        let config = if file.lang == "shell" { &rules.config.shell } else { &rules.config.powershell };
        let hits = file.facts.suppressions.iter().filter(|hit| !config.allow_suppressions.contains(&hit.lint));
        out.extend(hits.map(|hit| {
            let whole = hit.reach() > u64::from(hit.is_group());
            let (over, lines) = place(whole, hit.line, hit.end, &file.code);
            Ignore { lang: file.lang, word: &hit.kind, codes: vec![&hit.lint], reach: hit.reach(), group: hit.is_group(), whole, over, lines, is_range: false, part: 0, is_wide: whole || inside(&file.code, lines).nth(1).is_some(), modules: Vec::new(), file: &file.path, line: hit.line }
        }));
    }
    out
}

/// Inspections of Kotlin that got another name with its new compiler: the old one, and the new one. A pair stands here
/// only if both are known to tell the same.
const RENAMED: [(&str, &str); 1] = [("RemoveRedundantCallsOfConversionMethods", "REDUNDANT_CALL_OF_CONVERSION_METHOD")];

/// An annotation that follows such a name on the same line is the old one, so it gets the old name here.
pub(super) fn follow_renames<'a>(before: &[Ignore<'a>], after: &mut [Ignore<'a>]) {
    for (old, new) in RENAMED {
        let has = |one: &Ignore<'_>, code: &str| one.lang == "kotlin" && one.over.is_some() && one.codes.contains(&code);
        let place = |one: &Ignore<'a>| (one.file, one.word, one.over);
        let known: BTreeSet<_> = before.iter().filter(|one| has(one, old) && !has(one, new)).map(place).collect();
        for one in after.iter_mut().filter(|one| has(one, new) && !has(one, old) && known.contains(&place(one))) {
            one.codes.iter_mut().filter(|code| **code == new).for_each(|code| *code = old);
        }
    }
}

/// Whether the target switches pyright off in so many words. With a second settings file somewhere nobody can say which
/// one holds.
pub(super) fn is_pyright_off(target: &Ctx<'_>) -> FenceResult<bool> {
    const FILES: [&str; 2] = ["pyrightconfig.json", "pyproject.toml"];
    let is_other = |path: &str| path.rsplit_once('/').is_some_and(|(_, name)| FILES.contains(&name));
    if target.listing.files.keys().chain(target.listing.links.keys()).any(|path| is_other(path)) {
        return Ok(false);
    }
    let read = target.read.read(&FILES)?;
    let first = FILES.iter().zip(&read).find_map(|(path, raw)| Some((path, raw.as_deref()?)));
    Ok(first.is_some_and(|(path, raw)| switches_pyright_off(path, raw)))
}

fn is_mode(fact: &IgnoreFact) -> bool {
    fact.tool == "pyright" && fact.whole && !fact.codes.is_empty() && fact.codes.iter().all(|code| matches!(code.as_str(), "basic" | "standard"))
}

/// Whether this comment sets a type checker for its whole file.
pub(super) fn relaxes(word: &str, reach: u64) -> bool {
    reach > 0 && matches!(tool(word), "mypy" | "pyright")
}

/// Takes the comments away that only switch pyright on. In a file that has or had another order for pyright they can take
/// checks away, and nobody knows which orders a file had that came from another place.
pub(super) fn without_pyright_modes(judged: &Judged<'_>, scans: [Option<&mut Scan>; 2]) -> FenceResult<()> {
    let mut scans: Vec<&mut Scan> = scans.into_iter().flatten().collect();
    let has_mode = |file: &&FileFacts| file.ignores.iter().any(is_mode);
    let paths: BTreeSet<String> = scans.iter().flat_map(|scan| scan.files.iter().filter(has_mode).map(|file| file.raw_path.clone())).collect();
    if paths.is_empty() {
        return Ok(());
    }
    let listed: Vec<&str> = paths.iter().map(String::as_str).collect();
    let [before, after] = [judged.b.read.read(&listed)?, judged.c.read.read(&listed)?];
    let orders = |raw: &Option<Vec<u8>>| -> Vec<String> {
        let of_part = |part: &str| {
            let (tool, order) = part.split_once(':')?;
            (tool.trim().eq_ignore_ascii_case("pyright") && !order.trim_start().starts_with("ignore")).then(|| order.trim().to_owned())
        };
        let settings = |order: String| order.split(',').map(|setting| setting.trim().to_owned()).collect::<Vec<_>>();
        comments(raw.as_deref().unwrap_or_default()).iter().flat_map(|comment| comment.split('#')).filter_map(of_part).flat_map(settings).collect()
    };
    let is_gone = |path: &&str| !judged.c.listing.files.contains_key(*path) && [".py", ".pyi"].iter().any(|end| path.to_ascii_lowercase().ends_with(end));
    let gone: Vec<&str> = judged.b.listing.files.keys().map(String::as_str).filter(is_gone).collect();
    let left: Vec<String> = judged.b.read.read(&gone)?.iter().flat_map(orders).collect();
    let is_kept = |old: &String, new: &String| old == new || (old.as_str(), new.as_str()) == ("basic", "standard");
    let only_switches_on = |(before, after): (&Option<Vec<u8>>, &Option<Vec<u8>>)| {
        let (old, new) = (orders(before), orders(after));
        let is_kept_here = |old: &String| new.is_empty() || new.iter().any(|new| is_kept(old, new));
        // A rule that is switched on beside the mode takes no check away.
        let is_on = |setting: &&String| setting.starts_with("report") && setting.split_once('=').is_some_and(|(_, value)| matches!(value.trim(), "true" | "error"));
        let is_one = |settings: &[String]| settings.iter().filter(|setting| !is_on(setting)).count() <= 1;
        is_one(&old) && is_one(&new) && old.iter().all(is_kept_here) && !(before.is_none() && !left.iter().all(is_kept_here))
    };
    let spared: BTreeSet<&str> = listed.iter().zip(before.iter().zip(&after)).filter(|(_, sides)| only_switches_on(*sides)).map(|(path, _)| *path).collect();
    for file in scans.iter_mut().flat_map(|scan| &mut scan.files).filter(|file| spared.contains(file.raw_path.as_str())) {
        file.ignores.retain(|fact| !is_mode(fact));
    }
    Ok(())
}

/// The program that listens. Most have several words, and all of them begin with its name.
pub(super) fn tool(word: &str) -> &str {
    match word {
        "allow" | "expect" => "rustc",
        _ if word.starts_with("NOLINT") => "clang-tidy",
        _ if word.ends_with("noqa") => "noqa",
        _ if word.contains("Suppress") => "Suppress",
        _ => word.split(['-', ':', ' ']).next().unwrap_or(word),
    }
}

pub(super) fn is_all(code: &str) -> bool {
    matches!(code, "" | "*" | "warnings" | "-Weverything") || code.eq_ignore_ascii_case("all")
}

/// Whether the name alone does not say which codes it silences: those that begin with it are found without this.
fn is_group(code: &str) -> bool {
    is_all(code) || code.contains('*') || code.starts_with("SC") && code.contains('-') || matches!(code, "clippy::all" | "unused" | "-Wall" | "-Wextra")
}

/// The lints of rustc that `unused` stands for and that do not have that word in front.
const UNUSED: [&str; 7] = ["dead_code", "map_unit_fn", "path_statements", "redundant_semicolons", "unreachable_code", "unreachable_patterns", "unreachable_cfg_select_predicates"];
/// Those that have it in front and that `unused` leaves out.
const UNUSED_ALONE: [&str; 7] = ["unused_associated_type_bounds", "unused_comparisons", "unused_crate_dependencies", "unused_import_braces", "unused_lifetimes", "unused_qualifications", "unused_results"];

/// Something for each code of each program.
pub(super) struct ByCode<'a, V> {
    all: BTreeMap<Key<'a>, V>,
    groups: BTreeMap<(&'static str, &'a str), BTreeSet<&'a str>>,
}

impl<'a, V: Default> ByCode<'a, V> {
    pub fn new() -> Self {
        Self { all: BTreeMap::new(), groups: BTreeMap::new() }
    }

    pub fn entry(&mut self, key: Key<'a>) -> &mut V {
        if is_group(key.2) {
            self.groups.entry((key.0, key.1)).or_default().insert(key.2);
        }
        self.all.entry(key).or_default()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Key<'a>, &V)> {
        self.all.iter()
    }

    /// What there is for this code, first, and for all that silence it too. A walk over all codes for each one would take
    /// the square of their number.
    pub fn covering<'s>(&'s self, (lang, tool, code): Key<'s>) -> impl Iterator<Item = &'s V> {
        let shorter = code.char_indices().map(move |(end, _)| &code[..end]);
        let groups = self.groups.get(&(lang, tool)).into_iter().flatten().copied().filter(move |group| !code.starts_with(group));
        let wider = shorter.chain(groups).inspect(|_| looked()).filter(move |other| is_wider(tool, other, code));
        std::iter::once(code).chain(wider).filter_map(move |code| self.all.get(&(lang, tool, code)))
    }
}

/// Whether `new` silences everything that `old` does, and more.
pub(super) fn is_wider(tool: &str, new: &str, old: &str) -> bool {
    let range = |code: &str| {
        let (first, last) = code.split_once('-').unwrap_or((code, code));
        let number = |code: &str| code.strip_prefix("SC")?.parse::<u32>().ok();
        Some((number(first)?, number(last)?))
    };
    if new == old || is_all(new) || is_all(old) {
        return is_all(new) && !is_all(old);
    }
    if let (Some(new), Some(old)) = (range(new), range(old)) {
        return new.0 <= old.0 && old.1 <= new.1;
    }
    if let Some((begin, end)) = new.split_once('*') {
        return old.len() + 1 >= new.len() && old.starts_with(begin) && old.ends_with(end);
    }
    match new {
        "clippy::all" => ["complexity", "correctness", "perf", "style", "suspicious"].iter().any(|group| old.strip_prefix("clippy::") == Some(group)),
        "unused" => old != "unused" && (UNUSED.contains(&old) || old.starts_with("unused_") && !UNUSED_ALONE.contains(&old)),
        "-Wall" | "-Wextra" => old == "-Wunused",
        // `E5` stands for all codes that begin with it, `lint/style` for all rules below it.
        _ => old.strip_prefix(new).is_some_and(|rest| matches!(tool, "noqa" | "pylint") || rest.starts_with('/')),
    }
}

/// Language, program and code.
pub(super) type Key<'a> = (&'static str, &'a str, &'a str);

/// The codes of an ignore, or the empty one that stands for all.
pub(super) fn codes<'a>(one: &Ignore<'a>) -> impl Iterator<Item = Key<'a>> + use<'a> {
    let (lang, tool) = (one.lang, tool(one.word));
    let codes = match one.word {
        // It tells when there is nothing left to silence. `@ts-ignore` stays silent then too.
        "@ts-expect-error" => vec!["expect-error"],
        _ if one.codes.is_empty() => vec![""],
        _ => one.codes.clone(),
    };
    codes.into_iter().map(move |code| (lang, tool, code))
}
