//! Imports and dotted names of C#, and the files that declare them.
use super::{
    ctx::{self, Ctx, Language, UnityIndex},
    kinds::is_checked,
    layout::{BEHIND, LayerError, Resolution, import},
    links::{Links, hides, judges},
};
use crate::{
    custody::paths::matches_posix_glob,
    facts_types::{LangDialect, Op, Ops},
    graph::{Reference, Rule, invalid},
    types::FenceResult,
};
use rayon::prelude::*;
use opened::{Opened, Projects, Script};
use outside::{BATCH, Outside};
use resolve::{Blind, Found, Sees, Usings};
use std::collections::{BTreeMap, BTreeSet};
use symbols::Symbols;

mod lex;
mod opened;
mod outside;
mod resolve;
pub mod scan;
mod shadow;
mod symbols;

const LANG: &str = "csharp";
/// A message can name so many owners. Of more, each reference names only a few that a rule asks for.
const MANY_OWNERS: usize = 256;
const FEW_OWNERS: usize = 8;
/// So many names in doubt are told one by one.
const MAX_DOUBTS: usize = 20;

pub struct Native;

impl Language for Native {
    fn id(&self) -> &'static str {
        LANG
    }

    fn layers(&self, ctx: &Ctx<'_>, out: &mut Resolution, refs: &mut Vec<Reference>) -> FenceResult<()> {
        let (scripts, broken) = read(ctx, out)?;
        let settings = ctx.cfg.csharp.iter().flat_map(|table| &table.external_namespaces);
        let rules: Vec<_> = ctx.cfg.forbid.iter().filter(|rule| rule.langs.iter().any(|lang| lang == LANG)).collect();
        let links = Links::new(&ctx.listing.links);
        let is_target = |path: &str| rules.iter().any(|rule| matches_posix_glob(path, &rule.to));
        let outside = Outside::read(ctx, &links, &broken, is_target)?;
        let forbidden = rules.iter().flat_map(|rule| &rule.to_external).filter_map(|name| name.strip_prefix("ns:"));
        let mut symbols = Symbols::new(settings.map(String::as_str), forbidden);
        let projects = if ctx.unity.is_some() { Projects::default() } else { Projects::read(ctx)? };
        let asked = Asked::new(&ctx.cfg.forbid, &scripts, &links, &projects);
        for (file, script) in scripts.iter().enumerate() {
            symbols.add(file, asked.is_target[file], &script.ops.declarations);
        }
        let opens = |op: &&Op| op.tag == "cs-import";
        let shared = scripts.iter().flat_map(|script| &script.ops.requests).filter(opens).filter(|op| op.flags & scan::GLOBAL_USING != 0);
        let shared: BTreeSet<&str> = shared.map(resolve::target).collect();
        for script in &scripts {
            let own: BTreeSet<&str> = script.ops.requests.iter().filter(opens).map(resolve::target).collect();
            symbols.add_calls(&script.ops.requests, |op, space| own.contains(space) || shared.contains(space) || resolve::is_around(op, space));
        }
        let homes: Vec<_> = scripts.iter().map(|script| projects.only(script.path)).collect();
        let globals = Globals::new(&scripts, ctx.unity, &projects);
        let opened = Opened::new(&scripts, &projects, ctx.unity.is_some(), &asked.is_target);
        let mut doubts = Vec::new();
        let included = ctx.files.iter().filter(|f| f.dialect == LangDialect::CSharp).map(|f| f.raw_path.as_str());
        let mut sources: BTreeSet<&str> = included.collect();
        sources.extend(ctx.unity.iter().flat_map(|unity| unity.owners.keys().map(String::as_str)));

        for (file, script) in scripts.iter().enumerate().filter(|(_, script)| sources.contains(script.path)) {
            let mut own = Usings::default();
            own.bind_global(&script.ops.requests, true);
            let of_project = projects.usings(script.path);
            let mut visible = globals.visible(script, projects.only(script.path), &own);
            visible.insert(1, &of_project);
            let blocked = asked.blocked(script.path);
            let sees = |other: usize| {
                let sees = |home: Option<&str>| projects.sees(homes[file]?, home?);
                // A project takes a script at each of its places.
                let linked = asked.through(other, script.path, &blocked).map(|linked| sees(linked.home));
                linked.fold(sees(homes[other]), |a, b| if a == Some(true) || b == Some(true) { Some(true) } else { a.and(b) })
            };
            let near: Vec<&Rule> = rules.iter().copied().filter(|rule| binds(rule, script.path)).collect();
            let unread = outside.unread(&near);
            let link = outside.link(&near);
            let blind = Blind { lines: unread.is_some(), names: unread.is_some() && !projects.opens_platform(script.path) };
            let is_library = |name: &str| outside::is_platform(name) || projects.has_package(script.path, name);
            let found = resolve::resolve(&symbols, &outside, blind, &is_library, &script.ops.requests, &visible, &sees);
            for (op, found) in found.into_iter().chain(opened.uses(file, &sees)) {
                if op.tag == "cs-import" {
                    let space = if op.flags & scan::ABSOLUTE != 0 {
                        ""
                    } else {
                        op.context.first().map_or("", String::as_str)
                    };
                    let names = out.csharp_usings.entry(script.path.into()).or_default();
                    let line = names.entry((space.into(), resolve::target(op).into())).or_default();
                    if found.is_unexplained_namespace {
                        *line = Some(line.map_or(op.line, |old| old.min(op.line)));
                    }
                }
                if found.is_doubt {
                    doubts.extend(asked.doubt(script, op, &found, &sees));
                    continue;
                }
                let met = asked.met(&found, script.path, &blocked, &sees);
                let overflow = asked.is_overflow(&found, script.path, &near, &blocked, &sees);
                let cover = link.filter(|_| found.is_library);
                if !near.is_empty() && (found.is_library || found.is_unknown) {
                    let (is_library, lines) = out.libraries.entry(import(LANG, script.path, op.tag, &op.operand)).or_insert((true, 0));
                    *is_library &= cover.is_some();
                    *lines += 1;
                }
                let proof = |paths: &[String], unknown: bool| {
                    let link = paths.iter().any(|path| links.lead(path)).then(|| BEHIND.to_owned());
                    let link = if !met.is_empty() {
                        Some(links.proof(&met))
                    } else if overflow {
                        Some(format!("{BEHIND}: too many links lead to this file"))
                    } else {
                        link
                    };
                    let unread = unread.map(|path| format!("nobody reads '{}', which could declare it", path.escape_debug()));
                    let cover = cover.map(|(link, rule)| {
                        let (link, rule) = (link.escape_debug(), rule.id.escape_debug());
                        format!("nobody reads the link '{link}', which could declare this name where rule '{rule}' forbids it: put a copy in its place, or remove the link")
                    });
                    let place = link.or(cover).or_else(|| unread.filter(|_| unknown));
                    script.assembly.map(String::from).into_iter().chain(place).collect::<Vec<_>>().join("; ")
                };
                let found = Found { is_unknown: found.is_unknown || !met.is_empty() || overflow || cover.is_some(), ..found };
                asked.references(script, found, &sees, refs, |paths, externals, unknown| Reference {
                    source: script.path.into(),
                    lang: LANG.into(),
                    operand: op.operand.clone(),
                    site: (op.line, op.offset as usize, op.tag.into(), proof(&paths, unknown)),
                    paths,
                    externals,
                    unknown,
                    local_only: false,
                    editor_guard: scan::is_editor_only(op),
                    dev: false,
                });
            }
        }
        if doubts.len() > MAX_DOUBTS {
            let more = doubts.len() - MAX_DOUBTS;
            doubts.truncate(MAX_DOUBTS);
            doubts.push(format!("[LAYERS] {more} more C# names could be forbidden types."));
        }
        out.notices.extend(doubts);
        Ok(())
    }
}

fn is_script(path: &str, has_unity: bool) -> bool {
    let is_internal = path.starts_with(".goodfence/") || path.split('/').any(|part| part == ".git");
    // Unity does not compile what stands in such a folder.
    let is_hidden = path.starts_with("Assets/") || path.starts_with("Packages/");
    let is_hidden = is_hidden && path.split('/').any(|part| part.starts_with('.') || part.ends_with('~'));
    let suffix = path.rsplit_once('.').map_or("", |(_, suffix)| suffix);
    suffix.eq_ignore_ascii_case("cs") && !is_internal && !(has_unity && is_hidden)
}

/// The compiler reads what is no UTF-8 with the old code page of Windows. Here only the ASCII in it counts, and that
/// no other byte ends a line, as Latin-1 would have it for `\x85`.
fn text(raw: &[u8]) -> Result<String, &'static str> {
    match ctx::text(raw) {
        Err("invalid-utf8") => ctx::text(raw.iter().map(|&byte| if byte == 0x85 { '…' } else { byte.into() }).collect::<String>().as_bytes()),
        text => text,
    }
}

/// Every script in the order of the paths, also those that the policy leaves out: they declare names too. A file that
/// cannot be read is an error and is not in the list. With them come the paths of all that have an error.
///
/// An error concerns the rules that name the file on either side. For others nothing depends on it.
fn read<'a>(ctx: &Ctx<'a>, out: &mut Resolution) -> FenceResult<(Vec<Script<'a>>, BTreeSet<String>)> {
    let unity = ctx.unity;
    let mut broken = BTreeSet::new();
    let mut fail = |path: &str, cause: &str, line: Option<u32>| {
        broken.insert(path.to_owned());
        let has_roles = |rule: &Rule| rule.from_role.is_some() || rule.to_role.is_some();
        let concerns = |rule: &&Rule| has_roles(rule) || binds(rule, path) || matches_posix_glob(path, &rule.to);
        for rule in ctx.cfg.forbid.iter().filter(|rule| rule.langs.iter().any(|lang| lang == LANG)).filter(concerns) {
            let (path, lang, rule, cause) = (path.into(), LANG.into(), rule.id.clone(), cause.into());
            out.layer_errors.insert(LayerError { path, lang, rule, cause, line, detail: String::new() });
        }
    };
    for (path, cause) in ctx.listing.blocked.iter().filter(|(path, _)| is_script(path, unity.is_some())) {
        fail(path, cause, None);
    }
    let paths: Vec<&str> = ctx.listing.files.keys().map(String::as_str).filter(|p| is_script(p, unity.is_some())).collect();
    let mut scripts = Vec::with_capacity(paths.len());
    let threads = crate::threads::short_step().map_err(invalid)?;
    for batch in paths.chunks(BATCH) {
        let raw = ctx.read.read(batch)?;
        let read = raw.par_iter().map(|raw| {
            let raw = raw.as_deref().ok_or("missing-input")?;
            text(raw).map(|text| scan::read(&text))
        });
        let texts: Vec<Result<Ops, &str>> = threads.install(|| read.collect());
        for (&path, ops) in batch.iter().zip(texts) {
            let ops = match ops {
                Ok(ops) => ops,
                Err(cause) => {
                    fail(path, cause, None);
                    continue;
                }
            };
            for error in &ops.errors {
                // Behind a limit nothing was read, so nobody knows what is missing.
                if error.cause.ends_with("-cap") {
                    return Err(invalid(format!("'{path}': {}", error.cause)));
                }
                fail(path, &error.cause, (error.line > 0).then_some(error.line));
            }
            let assembly = unity.and_then(|unity| unity.owners.get(path)).map(String::as_str);
            scripts.push(Script { path, assembly, ops });
        }
    }
    Ok((scripts, broken))
}

/// The `global using` lines of all files.
enum Globals<'a> {
    /// A line of another file may hold and may not, unless both belong to one project alone.
    Anywhere { all: Usings, projects: BTreeMap<&'a str, Usings> },
    Assemblies(BTreeMap<&'a str, Usings>),
}

impl<'a> Globals<'a> {
    fn new(scripts: &[Script<'a>], unity: Option<&UnityIndex>, found: &Projects<'a>) -> Self {
        if unity.is_none() {
            let (mut all, mut projects) = (Usings::default(), BTreeMap::<_, Usings>::new());
            for script in scripts {
                all.bind_global(&script.ops.requests, false);
                if let Some(folder) = found.only(script.path) {
                    projects.entry(folder).or_default().bind_global(&script.ops.requests, true);
                }
            }
            return Self::Anywhere { all, projects };
        }
        let mut assemblies = BTreeMap::<_, Usings>::new();
        for script in scripts {
            if let Some(assembly) = script.assembly {
                assemblies.entry(assembly).or_default().bind_global(&script.ops.requests, true);
            }
        }
        Self::Assemblies(assemblies)
    }

    /// Those that `script` sees. `own` are the ones that stand in it, `project` is the only one that takes it.
    fn visible<'s>(&'s self, script: &Script<'_>, project: Option<&str>, own: &'s Usings) -> Vec<&'s Usings> {
        match self {
            Self::Anywhere { all, projects } => std::iter::once(own).chain(project.and_then(|name| projects.get(name))).chain([all]).collect(),
            Self::Assemblies(assemblies) => vec![script.assembly.and_then(|name| assemblies.get(name)).unwrap_or(own)],
        }
    }
}

fn binds(rule: &Rule, path: &str) -> bool {
    matches_posix_glob(path, &rule.from) && !matches_posix_glob(path, &rule.except_from)
}

/// Another path of a script, which it has by links.
struct Linked<'a> {
    name: String,
    /// How much of the path of the script the links lead to.
    end: usize,
    /// By number.
    way: usize,
    /// Whether a rule forbids the path.
    is_target: bool,
    /// The project that takes the script there.
    home: Option<&'a str>,
}

/// What the rules for C# ask for. A namespace can have thousands of files, and most rules name few of them.
struct Asked<'a> {
    rules: Vec<&'a Rule>,
    paths: Vec<&'a str>,
    linked: Vec<Vec<Linked<'a>>>,
    /// For each script, by rule, the largest prefix length whose linked names by the links that the rule judges overflowed the
    /// per-file cap. Empty where no names overflowed.
    overflow: Vec<Vec<Option<usize>>>,
    /// The links on the way to such a path. Many scripts share them.
    ways: Vec<BTreeSet<String>>,
    is_target: Vec<bool>,
    externals: BTreeSet<&'a str>,
}

impl<'a> Asked<'a> {
    fn new(rules: &'a [Rule], scripts: &[Script<'a>], links: &Links<'_>, projects: &Projects<'a>) -> Self {
        let rules: Vec<_> = rules.iter().filter(|rule| rule.langs.iter().any(|lang| lang == LANG)).collect();
        let is_target = |path: &str| rules.iter().any(|rule| matches_posix_glob(path, &rule.to));
        let is_judged = |link: &str| is_checked(link) || rules.iter().any(|rule| hides(link, rule));
        let keep = links.relevant(is_judged);
        // Where the names overflow, each rule counts only those by the links that it judges, so the links of another rule
        // never crowd out its own or make it stop.
        let mut by_rule = None;
        let mut ways = BTreeMap::new();
        let mut linked_entry = |(end, name): (usize, String)| {
            let next = ways.len();
            let way = *ways.entry(links.met(&name).into_iter().collect::<BTreeSet<_>>()).or_insert(next);
            Linked { end, way, is_target: is_target(&name), home: projects.only(&name), name }
        };
        let mut linked: Vec<Vec<Linked<'a>>> = Vec::with_capacity(scripts.len());
        let mut overflow = Vec::with_capacity(scripts.len());
        for script in scripts {
            let (mut names, cap) = links.names_in(script.path, &keep);
            let mut caps = Vec::new();
            if cap.is_some() {
                let by_rule = by_rule.get_or_insert_with(|| rules.iter().map(|rule| links.relevant(|link| judges(link, rule))).collect::<Vec<_>>());
                let mut seen = BTreeSet::new();
                names.clear();
                for keep in by_rule.iter() {
                    let (more, cap) = links.names_in(script.path, keep);
                    names.extend(more.into_iter().filter(|(_, name)| seen.insert(name.clone())));
                    caps.push(cap);
                }
            }
            linked.push(names.into_iter().map(&mut linked_entry).collect());
            overflow.push(caps);
        }
        let mut ways: Vec<_> = ways.into_iter().collect();
        ways.sort_unstable_by_key(|(_, number)| *number);
        Self {
            paths: scripts.iter().map(|script| script.path).collect(),
            is_target: scripts
                .iter()
                .zip(&linked)
                .zip(&overflow)
                .map(|((script, linked), caps)| {
                    caps.iter().any(Option::is_some) || linked.iter().any(|linked| linked.is_target) || is_target(script.path)
                })
                .collect(),
            linked,
            overflow,
            ways: ways.into_iter().map(|(way, _)| way).collect(),
            externals: rules.iter().flat_map(|rule| &rule.to_external).map(String::as_str).collect(),
            rules,
        }
    }

    /// Whether a script that declares what was found overflowed the linked-name cap for a rule of `from`.
    fn is_overflow(&self, found: &Found<'_>, from: &str, near: &[&Rule], blocked: &[bool], sees: Sees<'_>) -> bool {
        let over = |file: usize| {
            let path = self.paths[file];
            let is_near = |rule: &&Rule| near.iter().any(|near| std::ptr::eq(*near, *rule));
            let caps = self.rules.iter().zip(&self.overflow[file]).filter(|(rule, _)| is_near(rule));
            caps.filter_map(|(_, cap)| *cap).any(|end| {
                end == path.len() || !from.strip_prefix(&path[..end]).is_some_and(|rest| rest.starts_with('/'))
            })
        };
        let files = found.files(sees);
        files.iter().any(|&file| over(file))
            && (!found.is_unused || files.iter().all(|&file| over(file) || self.through(file, from, blocked).next().is_some()))
    }

    /// The other paths of a file that count for the script `from`. A folder that a link leads to is no other place for what
    /// stands in it itself.
    fn linked<'s>(&'s self, file: usize, from: &'s str) -> impl Iterator<Item = &'s Linked<'a>> {
        let path = self.paths[file];
        let is_outside = move |end: usize| end == path.len() || !from.strip_prefix(&path[..end]).is_some_and(|rest| rest.starts_with('/'));
        self.linked[file].iter().filter(move |linked| is_outside(linked.end))
    }

    /// Every path of a file that a rule may ask for.
    fn names<'s>(&'s self, file: usize, from: &'s str) -> impl Iterator<Item = &'s str> {
        let linked = self.linked(file, from).filter(|linked| linked.is_target).map(|linked| linked.name.as_str());
        std::iter::once(self.paths[file]).chain(linked)
    }

    /// Which of the ways keep a rule for the script `from` from an answer.
    fn blocked(&self, from: &str) -> Vec<bool> {
        self.ways.iter().map(|met| Links::block(met, self.rules.iter().copied(), LANG, from)).collect()
    }

    /// The other paths of a file whose way is `blocked`.
    fn through<'s>(&'s self, file: usize, from: &'s str, blocked: &'s [bool]) -> impl Iterator<Item = &'s Linked<'a>> {
        self.linked(file, from).filter(|linked| blocked[linked.way])
    }

    /// The links on a `blocked` way to a script that declares what was found. What a line only opens counts if every type
    /// is behind one.
    fn met(&self, found: &Found<'_>, from: &str, blocked: &[bool], sees: Sees<'_>) -> BTreeSet<String> {
        if !blocked.contains(&true) {
            return BTreeSet::new();
        }
        let ways = |file: usize| self.through(file, from, blocked).map(|linked| linked.way).collect::<Vec<_>>();
        let ways: Vec<Vec<usize>> = found.files(sees).into_iter().map(ways).collect();
        let counts = !found.is_unused || ways.iter().all(|ways| !ways.is_empty());
        ways.iter().filter(|_| counts).flatten().flat_map(|way| self.ways[*way].iter().cloned()).collect()
    }

    /// The line for the user about a name that a rule may forbid. It changes no verdict.
    fn doubt(&self, script: &Script<'_>, op: &Op, found: &Found<'_>, sees: Sees<'_>) -> Option<String> {
        let files = found.files(sees);
        let forbids = |rule: &&&Rule| binds(rule, script.path) && files.iter().any(|&file| self.names(file, script.path).any(|path| matches_posix_glob(path, &rule.to)));
        let rule = self.rules.iter().find(forbids).filter(|_| found.is_asked())?;
        let owners: Vec<_> = files.iter().take(FEW_OWNERS).map(|&file| self.paths[file]).collect();
        let (path, line, name, owners) = (script.path, op.line, &op.operand, owners.join(", "));
        Some(format!("[LAYERS] {path}:{line}: `{name}` could be the type in {owners} (rule {}). It is not certain and does not block.", rule.id))
    }

    /// Adds what `new` makes of the owners, or nothing if no rule asks for any of them.
    fn references(
        &self,
        script: &Script<'_>,
        mut found: Found<'_>,
        sees: Sees<'_>,
        refs: &mut Vec<Reference>,
        new: impl Fn(Vec<String>, Vec<String>, bool) -> Reference,
    ) {
        // Whatever a line opens is forbidden if every type is. Of some of them nobody says that the file uses them.
        if found.is_unused {
            let is_forbidden = |rule: &&Rule| {
                let is_target = |&file: &usize| self.paths[file] == script.path || self.names(file, script.path).any(|path| matches_posix_glob(path, &rule.to));
                binds(rule, script.path) && found.files(sees).iter().all(is_target)
            };
            if !found.is_asked() || !self.rules.iter().any(is_forbidden) {
                found.owners.clear();
            }
        }
        let is_asked = found.is_asked() || found.externals.iter().any(|name| self.externals.contains(name.as_str()));
        if !is_asked && !found.is_unknown {
            return;
        }
        let mut files = found.files(sees);
        let mut size = MANY_OWNERS;
        if files.len() > MANY_OWNERS {
            files.retain(|&file| self.is_target[file]);
            size = FEW_OWNERS;
        }
        let mut parts = files.chunks(size).map(|part| part.iter().flat_map(|&file| self.names(file, script.path)).map(str::to_owned).collect());
        refs.push(new(parts.next().unwrap_or_default(), found.externals.into_iter().collect(), found.is_unknown));
        refs.extend(parts.map(|paths| new(paths, vec![], false)));
    }
}

#[cfg(test)]
#[path = "../../../tests/csharp/layers.rs"]
mod tests;
