//! Where Godot looks for an include: `res://` is the folder of the project, any other name starts beside the file.
use super::repo::{Found, Repo, Stop};
use crate::resolvers::{layout::split, shader_ctx::{Fault, Work}};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub(super) fn walk<'a>(repo: &mut Repo<'a>, project: &str, seeds: &BTreeSet<&'a str>) -> Result<Vec<Found<'a>>, Stop> {
    let mut all = Vec::new();
    let mut seen = seeds.clone();
    let mut queue: VecDeque<_> = seeds.iter().copied().collect();
    while let Some(source) = queue.pop_front() {
        repo.tree.charge(Work::State, 1)?;
        for include in repo.includes(source, queue.iter().copied())?.iter() {
            repo.tree.charge(Work::Owner, 1)?;
            let file = include.name.as_deref().map_or(Ok(None), |name| find(repo, project, source, name));
            let file = repo.settle(file, source, include)?;
            if let Some(file) = file
                && seen.insert(file)
            {
                queue.push_back(file);
            }
            let nameless = BTreeSet::from([""]);
            all.push(Found {
                source,
                include: include.clone(),
                paths: file.map(|file| (file, nameless.clone())).into_iter().collect(),
                externals: BTreeMap::new(),
                unknown: file.is_none().then_some(nameless),
            });
        }
    }
    Ok(all)
}

/// Nothing outside of the project is there for the engine. It simplifies a name before it looks, so `a/../b` is `b`
/// also without a folder `a`.
fn find<'a>(repo: &Repo<'a>, project: &str, source: &str, name: &str) -> Result<Option<&'a str>, Fault> {
    let inside = name.strip_prefix("res://");
    let is_project_path = inside.is_some();
    let (folder, name, mut depth) = if let Some(name) = inside {
        (project, name, 0)
    } else {
        let folder = split(source).0;
        let below = if project == "." { Some(folder) } else { folder.strip_prefix(project) };
        let Some(below) = below.filter(|below| project == "." || below.is_empty() || below.starts_with('/')) else {
            return Err(Fault::new(folder, "unsafe-path"));
        };
        (folder, name, below.split('/').filter(|part| !part.is_empty()).count())
    };
    for part in name.split('/').filter(|part| *part != ".") {
        if part != ".." {
            depth += 1;
        } else if depth == 0 {
            return Err(Fault::new(name, "unsafe-path"));
        } else {
            depth -= 1;
        }
    }
    let file = repo.tree.lookup(folder, name, true)?;
    // Whoever writes `res://a/../b` means a file that is there. Without one it stays a path that nobody can trust.
    if file.is_none() && is_project_path && name.split('/').any(|part| part == "..") {
        return Err(Fault::new(name, "unsafe-path"));
    }
    Ok(file)
}
