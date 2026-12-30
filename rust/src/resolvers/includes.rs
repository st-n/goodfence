//! Includes of HLSL and Godot shaders.
//!
//! An include can lead to any file, so files that the policy leaves out and files of another kind are read too.
use super::{ctx::{Ctx, Language}, layout::{Resolution, language}};
use crate::{
    authority::layers::shaders::{Gdshader, Hlsl},
    custody::paths::matches_posix_glob,
    graph::{Reference, Rule, evidence, witnesses},
    types::FenceResult,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};

mod godot;
mod hlsl;
mod lines;
mod repo;

use super::shader_ctx::{Fault, asking};
use repo::{Found, Repo, Stop};

pub struct Native {
    lang: &'static str,
    /// What the rules call an include.
    form: &'static str,
    reader: lines::Read,
}

pub static HLSL: Native = Native { lang: "hlsl", form: "hlsl-include", reader: lines::hlsl };
pub static GDSHADER: Native = Native { lang: "gdshader", form: "gd-include", reader: lines::godot };

impl Language for Native {
    fn id(&self) -> &'static str {
        self.lang
    }

    fn layers(&self, ctx: &Ctx<'_>, out: &mut Resolution, _refs: &mut Vec<Reference>) -> FenceResult<()> {
        let files = ctx.files.iter().filter(|file| language(file.dialect) == self.lang);
        let seeds: BTreeSet<_> = files.map(|file| file.raw_path.as_str()).collect();
        let nodes = &mut out.packages.entry(self.package()).or_default().nodes;
        nodes.extend(seeds.iter().map(|path| (*path).to_owned()));

        let (no_hlsl, no_godot) = (Hlsl::default(), Gdshader::default());
        let settings = (ctx.cfg.hlsl.as_ref().unwrap_or(&no_hlsl), ctx.cfg.gdshader.as_ref().unwrap_or(&no_godot));
        let mut repo = Repo::new(*ctx, self.reader);
        repo.read(seeds.iter().copied())?;
        for file in ctx.files.iter().filter(|file| language(file.dialect) == self.lang) {
            // The limits for functions see nothing of such a file, and nobody else says so.
            if let Some(error) = file.errors.first() && !repo.has_fault(&file.raw_path) {
                repo.note(Fault::new(&file.raw_path, &error.cause));
            }
        }
        for folder in self.folders(settings) {
            if let Err(fault) = repo.tree.check_folders(std::iter::once(folder.as_str())) {
                if !ctx.cfg.forbid.iter().any(|rule| self.names(rule)) {
                    return fault.report(self.lang, &ctx.cfg.forbid, out);
                }
                // An old fault can be only a warning, so it must not hide an include that is new.
                repo.note(fault);
            }
        }
        let found = match self.lang {
            "hlsl" => hlsl::walk(&mut repo, settings.0, &seeds),
            _ => {
                let root = settings.1.project_root.as_str();
                // Without its folder the project may be anywhere in the repository.
                godot::walk(&mut repo, if ctx.listing.dirs.contains(root) { root } else { "." }, &seeds)
            }
        };
        let mut found = match found {
            Ok(found) => found,
            Err(Stop::Limit(fault)) => return fault.report(self.lang, &ctx.cfg.forbid, out),
            Err(Stop::Refusal(error)) => return Err(error),
        };
        self.tell(repo, &ctx.cfg.forbid, out)?;
        for found in &mut found {
            if found.include.trailing {
                // The fault of the line says it already.
                found.unknown = None;
            }
        }
        self.link(&found, out);
        self.judge(found, &ctx.cfg.forbid, out)
    }
}

impl Native {
    fn package(&self) -> String {
        format!("{}:workspace", self.lang)
    }

    fn names(&self, rule: &Rule) -> bool {
        rule.langs.iter().any(|lang| lang == self.lang)
    }

    /// Every folder that the settings name for this language.
    fn folders<'a>(&self, (hlsl, godot): (&'a Hlsl, &'a Gdshader)) -> Vec<&'a String> {
        if self.lang != "hlsl" {
            return vec![&godot.project_root];
        }
        let searches = hlsl.search.iter().flat_map(|search| search.include_roots.iter().chain(&search.quote_roots));
        hlsl.include_roots.iter().chain(searches).chain(hlsl.mount.iter().map(|mount| &mount.root)).collect()
    }

    /// Gives the faults of the files to the rules. A fault that no rule asks for gets no rule, but it is told.
    fn tell(&self, repo: Repo<'_>, rules: &[Rule], out: &mut Resolution) -> FenceResult<()> {
        let asking = asking(self.lang, rules);
        let is_ruled = rules.iter().any(|rule| self.names(rule));
        for fault in repo.into_faults() {
            if !is_ruled || fault.cause != "invalid-operand" {
                fault.report(self.lang, &asking, out)?;
                continue;
            }
            // This file is readable. Only the rules for its includes miss something.
            let takes = |rule: &&Rule| matches_posix_glob(&fault.path, &rule.from) && !matches_posix_glob(&fault.path, &rule.except_from);
            let asking: Vec<Rule> = asking.iter().filter(takes).cloned().collect();
            if !asking.is_empty() {
                fault.report(self.lang, &asking, out)?;
            }
        }
        Ok(())
    }

    fn link(&self, found: &[Found<'_>], out: &mut Resolution) {
        let graph = out.packages.entry(self.package()).or_default();
        for Found { source, include, paths, unknown, .. } in found {
            for path in paths.keys() {
                graph.link(source, path, ((*source).into(), include.line));
            }
            graph.unresolved += usize::from(unknown.is_some());
        }
    }

    /// An include can lead to one file with some profiles and to another one with others. Each owner names its own
    /// profiles, and its evidence names all owners.
    fn judge(&self, found: Vec<Found<'_>>, rules: &[Rule], out: &mut Resolution) -> FenceResult<()> {
        if !rules.iter().any(|rule| self.names(rule)) {
            return Ok(());
        }
        let mut refs = Vec::with_capacity(found.len());
        let mut divided = FxHashMap::default();
        for Found { source, include, paths, externals, unknown } in found {
            let offset = include.offset as usize;
            let part = |profiles: &String| Reference {
                source: source.into(),
                lang: self.lang.into(),
                operand: include.operand.clone(),
                site: (include.line, offset, self.form.into(), profiles.clone()),
                paths: vec![],
                externals: vec![],
                unknown: false,
                local_only: false,
                editor_guard: false,
                dev: false,
            };
            let joined = |profiles: BTreeSet<&str>| Vec::from_iter(profiles).join(", ");
            let mut whole = part(&String::new());
            let mut parts = BTreeMap::new();
            for (path, profiles) in paths {
                parts.entry(joined(profiles)).or_insert_with_key(part).paths.push(path.into());
                whole.paths.push(path.into());
            }
            for (name, profiles) in externals {
                parts.entry(joined(profiles)).or_insert_with_key(part).externals.push(name.clone());
                whole.externals.push(name);
            }
            if let Some(profiles) = unknown {
                parts.entry(joined(profiles)).or_insert_with_key(part).unknown = true;
            }
            if parts.len() > 1 {
                divided.insert((source, offset), whole);
            }
            refs.extend(parts.into_values());
        }
        let (layers, mut details) = witnesses(rules, &refs, &out.roles)?;
        let named: BTreeSet<&str> = layers.keys().map(|key| key.source.as_str()).collect();
        out.add_ends(refs.iter().filter(|r| named.contains(r.source.as_str())));
        for (key, detail) in &mut details {
            let first = layers.get(key).and_then(BTreeSet::first);
            if let Some(site) = first
                && let Some(whole) = divided.get(&(key.source.as_str(), site.1))
            {
                *detail = evidence(&Reference { site: site.clone(), ..whole.clone() });
            }
            // The quotes belong to the include and are no quotes of this text.
            *detail = detail.replace("\\\"", "\"");
        }
        out.add_witnesses((layers, details));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
