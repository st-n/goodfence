//! Holds the imports of scripts against the rules.
use super::{
    manifests::{Manifests, Project, cap, split_package},
    resolve::{Candidate, Halt, Resolver},
};
use crate::{
    custody::paths::matches_posix_glob,
    facts_types::{FileFacts, ImportFact, source_text},
    graph::{Evidence, LayerKey, LayerSite, Reference, Rule, Witnesses, ascii, evidence, invalid},
    policy_values::is_js_package,
    resolvers::{
        ctx::Ctx,
        layout::{Count, LayerError, Resolution, SiteText, language, split},
        links::Links,
    },
    types::FenceResult,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::json;
use std::{borrow::Cow, collections::{BTreeMap, BTreeSet}};

const MAX_OPERAND_BYTES: usize = 8192;
const MAX_SITES: usize = 1_000_000;
/// Sources in memory at the same time.
const READ_AT_ONCE: usize = 64;

/// The spelling of a request and its form, as findings and baselines name it.
fn spelling(import: &ImportFact) -> (&'static str, String, String) {
    let text = if import.kind.argument.is_empty() { &import.raw_spec } else { &import.kind.argument };
    let (form, loader) = match import.kind.as_str() {
        "import" => ("js-import", ""),
        "export" => ("js-export", ""),
        "dynamic-import" => ("js-load", "import"),
        loader => ("js-load", loader),
    };
    let proof = match (loader, import.is_type_only) {
        _ if is_literal(import) && import.raw_spec.starts_with("node:") => "node-builtin",
        ("", true) => "type-only",
        ("", false) => "value",
        _ => loader,
    };
    let operand = if loader.is_empty() { text.clone() } else { ascii(&json!([loader, text]).to_string()) };
    (form, operand, proof.into())
}

fn is_literal(import: &ImportFact) -> bool {
    import.kind.argument.is_empty() && !import.kind.uncertain
}

/// The imports of a file, with the module that the compiler loads for its markup.
fn requests<'i>(imports: &'i [ImportFact], project: &Project) -> Vec<Cow<'i, ImportFact>> {
    let mut out = Vec::new();
    for import in imports {
        if import.kind != "jsx" {
            out.push(Cow::Borrowed(import));
            continue;
        }
        let modules: BTreeSet<_> = project.settings.iter().filter_map(|settings| settings.jsx_module(&import.raw_spec)).collect();
        for raw_spec in modules {
            let mut kind = import.kind.clone();
            kind.name = "import".into();
            out.push(Cow::Owned(ImportFact { raw_spec, kind, ..import.clone() }));
        }
    }
    out
}

/// The owners that the rule forbids, or `None` if nobody can tell.
fn verdict<'c>(rule: &Rule, owners: &'c [Candidate], forbids: impl Fn(&Candidate) -> bool) -> Option<Vec<&'c Candidate>> {
    let mut forbidden = Vec::new();
    let mut permitted = false;
    for owner in owners {
        match owner {
            Candidate::Unknown => return None,
            Candidate::Absent(_) | Candidate::Within(_) if forbids(owner) => return None,
            // A disk that ignores case loads the forbidden package for this name.
            Candidate::External(name) if !forbids(owner) && rule.to_external.iter().any(|other| other.eq_ignore_ascii_case(name)) => return None,
            Candidate::Possible(name) if rule.to_external.iter().any(|other| other.eq_ignore_ascii_case(name)) => return None,
            Candidate::Spelled(text) if rule.to_external.iter().any(|name| text.contains(name.as_str())) => return None,
            // What may not even exist does not blur the owners that do.
            Candidate::Absent(_) | Candidate::Within(_) | Candidate::Possible(_) | Candidate::Spelled(_) => {}
            owner if forbids(owner) => forbidden.push(owner),
            _ => permitted = true,
        }
    }
    (forbidden.is_empty() || !permitted).then_some(forbidden)
}

/// All names of a path, the written one first and the real one last.
fn names(links: &Links<'_>, path: &str) -> Vec<String> {
    if links.lead(path) { links.way(path).names } else { vec![path.into()] }
}

struct Judge<'a> {
    files: &'a BTreeMap<String, u32>,
    links: &'a Links<'a>,
    rules: Vec<&'a Rule>,
    /// The rules that forbid an owner, or a place where it may be, by their place in `rules`.
    forbidding: FxHashMap<Candidate, Vec<usize>>,
    counts: BTreeMap<String, Count>,
    layers: Witnesses,
    evidence: Evidence,
    sites: usize,
}

impl<'a> Judge<'a> {
    fn forbidding(&mut self, owner: &Candidate) -> &[usize] {
        if !self.forbidding.contains_key(owner) {
            // A rule may mean the name in the import or the place that a link leads to.
            let names = match owner {
                Candidate::Path(path) | Candidate::Absent(path) | Candidate::Within(path) => names(self.links, path),
                _ => vec![],
            };
            let forbids = |rule: &Rule| match owner {
                Candidate::Path(_) => names.iter().any(|path| matches_posix_glob(path, &rule.to)),
                Candidate::External(name) => rule.to_external.contains(name),
                Candidate::Absent(_) => names.iter().flat_map(|path| Candidate::possible_names(path)).any(|name| matches_posix_glob(&name, &rule.to)),
                Candidate::Within(_) => names.iter().any(|folder| {
                    let start = format!("{folder}/");
                    let below = self.files.range(start.clone()..).map(|(path, _)| path).take_while(|path| path.starts_with(&start));
                    Candidate::possible_names(folder).chain(below.cloned()).any(|name| matches_posix_glob(&name, &rule.to))
                }),
                _ => false,
            };
            let found = (0..self.rules.len()).filter(|&i| forbids(self.rules[i])).collect();
            self.forbidding.insert(owner.clone(), found);
        }
        &self.forbidding[owner]
    }

    fn judge(&mut self, source: &str, applies: &[usize], owners: &[Candidate], request: &Reference, scanned: &FxHashSet<&str>) -> FenceResult<()> {
        for owner in owners {
            self.forbidding(owner);
        }
        for &i in applies {
            let rule = self.rules[i];
            let found = verdict(rule, owners, |owner| self.forbidding[owner].contains(&i));
            let count = self.counts.entry(rule.id.clone()).or_default();
            count.references += 1;
            count.unresolved += u32::from(found.is_none());
            count.owners.extend(owners.iter().filter_map(|owner| match owner {
                Candidate::Path(path) => {
                    let real = self.links.real(path);
                    let kind = if scanned.contains(&*real) { "path" } else { "excluded_path" };
                    Some((kind.into(), real.into_owned()))
                }
                Candidate::External(name) => Some(("external".into(), name.clone())),
                _ => None,
            }));
            let targets: Vec<(&str, String)> = match found {
                None => vec![("unresolved", ascii(&json!([request.site.2, request.operand]).to_string()))],
                Some(found) => found.into_iter().filter_map(|owner| match owner {
                    // Of the names that the rule forbids, the one next to the file.
                    Candidate::Path(path) => names(self.links, path).into_iter().rfind(|name| matches_posix_glob(name, &rule.to)).map(|name| ("path", name)),
                    Candidate::External(name) => Some(("external", name.clone())),
                    _ => None,
                }).collect(),
            };
            for (kind, target) in targets {
                let key = LayerKey { rule: rule.id.clone(), lang: "jsts".into(), source: source.into(), kind: kind.into(), target };
                self.add(key, request)?;
            }
        }
        Ok(())
    }

    fn add(&mut self, key: LayerKey, request: &Reference) -> FenceResult<()> {
        let sites = self.layers.entry(key.clone()).or_default();
        if sites.first().is_none_or(|first| first > &request.site) {
            self.evidence.insert(key, evidence(request));
        }
        self.sites += usize::from(sites.insert(request.site.clone()));
        if self.sites > MAX_SITES { Err(invalid("edge-site-limit")) } else { Ok(()) }
    }
}

/// Returns how many names it looked up.
pub(super) fn judge(ctx: &Ctx<'_>, out: &mut Resolution) -> FenceResult<u64> {
    let rules: Vec<&Rule> = ctx.cfg.forbid.iter().filter(|rule| rule.langs.iter().any(|lang| lang == "jsts")).collect();
    let applies = |path: &str| -> Vec<usize> {
        let selects = |rule: &Rule| matches_posix_glob(path, &rule.from) && !matches_posix_glob(path, &rule.except_from);
        (0..rules.len()).filter(|&i| selects(rules[i])).collect()
    };
    let sources: Vec<(&FileFacts, Vec<usize>)> = ctx.files.iter()
        .filter(|file| language(file.dialect) == "jsts")
        .map(|file| (file, applies(&file.raw_path)))
        .filter(|(_, applies)| !applies.is_empty())
        .collect();
    let paths: Vec<&str> = sources.iter().map(|(file, _)| file.raw_path.as_str()).collect();
    let scanned: FxHashSet<&str> = ctx.files.iter().map(|file| file.raw_path.as_str()).collect();
    let resolver = Resolver::new(&ctx.listing.files, Manifests::new(ctx, &paths)?);
    let mut judge = Judge {
        files: &ctx.listing.files,
        links: resolver.links(),
        rules,
        forbidding: FxHashMap::default(),
        counts: BTreeMap::new(),
        layers: Witnesses::new(),
        evidence: Evidence::new(),
        sites: 0,
    };
    for (file, applies) in &sources {
        for &i in applies {
            let rule = &judge.rules[i].id;
            judge.counts.entry(rule.clone()).or_default().sources += 1;
            out.layer_errors.extend(file.errors.iter().filter(|error| error.cause == "jsts-loader-syntax").map(|error| LayerError {
                path: file.raw_path.clone(),
                lang: "jsts".into(),
                rule: rule.clone(),
                cause: error.cause.clone(),
                line: (error.line > 0).then_some(error.line),
                detail: error.detail.clone(),
            }));
        }
    }
    let mut other_case = BTreeSet::new();
    let with_imports: Vec<_> = sources.iter().filter(|(file, _)| !file.imports.is_empty()).collect();
    for part in with_imports.chunks(READ_AT_ONCE) {
        let paths: Vec<&str> = part.iter().map(|(file, _)| file.raw_path.as_str()).collect();
        for ((file, applies), raw) in part.iter().zip(ctx.read.read(&paths)?) {
            let path = file.raw_path.as_str();
            let raw = raw.ok_or_else(|| cap(path, "manifest-read"))?;
            let text = source_text(&raw, file.dialect);
            let text = String::from_utf8_lossy(&text);
            let text = SiteText::new(&text);
            let mut seen: FxHashSet<(LayerSite, String)> = FxHashSet::default();
            let project = resolver.manifests.project(path)?;
            for import in requests(&file.imports, &project) {
                let import = import.as_ref();
                let (form, operand, proof) = spelling(import);
                if operand.len() > MAX_OPERAND_BYTES {
                    return Err(cap(path, "layer-operand-cap"));
                }
                let folder = split(path).0;
                let resolve = || resolver.resolve(&project, folder, &import.raw_spec, import.is_type_only);
                let owners = if is_literal(import) {
                    resolve()
                } else if import.kind.argument.is_empty() && is_js_package(split_package(&import.raw_spec).0) {
                    // The loader may be another one, but the name of a package is no file for any of them.
                    resolve().map(|owners| owners.iter().cloned().map(Candidate::doubted).collect::<Vec<_>>().into())
                } else {
                    Ok(vec![Candidate::Unknown].into())
                };
                let owners = owners.map_err(|halt| match halt {
                    Halt::Cap(cause) => cap(path, cause),
                    Halt::Read(error) => error,
                })?;
                let site = (import.line, text.offset(import, "jsts", &mut (0, 0)), form.into(), proof);
                if !seen.insert((site.clone(), operand.clone())) {
                    continue;
                }
                let is_missing = is_literal(import) && !owners.iter().any(|owner| matches!(owner, Candidate::Path(_)));
                let missing = owners.iter().filter_map(|owner| if let Candidate::Absent(path) = owner { resolver.in_other_case(path) } else { None });
                if let Some(other) = is_missing.then(|| missing.min()).flatten() {
                    other_case.insert(format!(
                        "{path}:{} imports {}, which is missing here; a computer that ignores case loads {}",
                        import.line, json!(import.raw_spec), json!(other)
                    ));
                }
                let named = |wanted: fn(&Candidate) -> Option<&String>| owners.iter().filter_map(wanted).cloned().collect();
                let request = Reference {
                    source: path.into(),
                    lang: "jsts".into(),
                    operand,
                    site,
                    paths: named(|owner| if let Candidate::Path(path) = owner { Some(path) } else { None }),
                    externals: named(|owner| if let Candidate::External(name) = owner { Some(name) } else { None }),
                    unknown: false,
                    local_only: false,
                    editor_guard: false,
                    dev: false,
                };
                let known = judge.sites;
                judge.judge(path, applies, &owners, &request, &scanned)?;
                if judge.sites > known {
                    let text = ascii(&json!([request.site.2, request.operand]).to_string());
                    out.ends.entry(["jsts".into(), path.into(), text]).or_default().extend(owners.iter().map(|owner| match owner {
                        Candidate::Path(path) => ("path", resolver.links().real(path).into_owned()),
                        Candidate::External(name) => ("external", name.clone()),
                        Candidate::Absent(path) => ("absent", resolver.links().real(path).into_owned()),
                        Candidate::Within(folder) => ("within", resolver.links().real(folder).into_owned()),
                        Candidate::Possible(name) => ("possible", name.clone()),
                        Candidate::Spelled(text) => ("spelled", text.clone()),
                        Candidate::Unknown => ("unknown", String::new()),
                    }));
                }
            }
        }
    }
    out.notices.extend(resolver.manifests.gone.take().iter().map(|(path, parent)| {
        format!("{path} extends {}, which is not in the repository; an import that it may explain blocks only a folder that it may reach", json!(parent))
    }));
    out.notices.extend(other_case);
    out.notices.extend(resolver.outside.take().iter().map(|link| {
        format!("{} leads out of the repository, so nobody reads what an import finds behind it", json!(link))
    }));
    // A broken manifest can keep every rule from an answer.
    for error in resolver.manifests.errors.take() {
        out.layer_errors.extend(judge.rules.iter().map(|rule| LayerError { rule: rule.id.clone(), ..error.clone() }));
    }
    out.counts.append(&mut judge.counts);
    out.add_witnesses((judge.layers, judge.evidence));
    Ok(resolver.lookups.get())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authority::layers::Layers,
        cfamily::extract::extract_cfamily,
        facts_types::{FileRole, LangDialect, PaddedSource},
        resolvers::{Offsets, Sources, ctx::{Listing, Memory}},
    };

    /// The names looked up for so many sources, each with a relative import, an alias and a package. With `way` the
    /// first one goes through a link, and `more` links are elsewhere.
    fn lookups(count: usize, way: &str, more: usize) -> u64 {
        let aliases: Vec<_> = (0..100).map(|i| format!("\"@{i}/*\":[\"./app/d{}/*\"]", i % 10)).collect();
        let tsconfig = format!("{{\"compilerOptions\":{{\"paths\":{{{}}}}}}}", aliases.join(","));
        let mut sources = Sources::from([("tsconfig.json".to_owned(), tsconfig.into_bytes())]);
        let mut files = Vec::new();
        for i in 0..count {
            let text = format!("import './{way}f{}'; import '@{}/f{}'; import 'react';", (i + 10) % count, i % 100, i);
            let (path, mut raw) = (format!("app/d{}/f{i}.ts", i % 10), text.clone().into_bytes());
            files.push(extract_cfamily(&PaddedSource::from_vec(&path, LangDialect::TypeScript, FileRole::Production, &mut raw)).unwrap());
            sources.insert(path, text.into_bytes());
        }
        let rule = toml::from_str("id='no'\nlangs=['jsts']\nfrom=['app/**']\nto=['core/**']\nreason='r'").unwrap();
        let cfg = Layers { forbid: vec![rule], ..Layers::default() };
        let near = (0..10).map(|i| (format!("app/d{i}/lnk"), format!("../e{i}").into())).chain((0..10).map(|i| (format!("app/e{i}"), format!("d{i}").into())));
        let links = near.chain((0..more).map(|i| (format!("lib/l{i}"), "../app".into()))).collect();
        let listing = Listing { links, ..Listing::new(sources.keys().map(|path| (path, 0o100_644))) };
        let read = Memory { sources: &sources, offsets: &Offsets::new() };
        let mut out = Resolution::default();
        let lookups = judge(&Ctx { files: &files, cfg: &cfg, listing: &listing, read: &read, includes: &|_| true, unity: None }, &mut out).unwrap();
        assert_eq!((out.layers.len(), out.counts["no"].references as usize), (0, 3 * count));
        lookups
    }

    #[test]
    fn lookups_grow_with_the_sources() {
        for way in ["", "lnk/"] {
            let (few, many) = (lookups(100, way, 0), lookups(1000, way, 0));
            assert!(few > 0 && many <= 11 * few, "{few} lookups for 100 sources, {many} for 1000");
            assert_eq!(lookups(100, way, 5000), few, "links elsewhere cost nothing");
        }
        assert!(lookups(100, "lnk/", 0) <= 2 * lookups(100, "", 0));
    }
}
