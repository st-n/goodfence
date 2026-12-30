//! Types without a dot in front, whose namespace another file or the project opened for the whole assembly.
//!
//! Only what the compiler could not read in another way is a reference. In doubt it is a line for the user.
use super::{
    outside::values,
    resolve::{Found, Sees, Usings},
    scan::{ATTRIBUTE, CONDITIONAL, GLOBAL_USING, UNCERTAIN, long_name},
    symbols::{Owners, outer},
};
use crate::{
    facts_types::{Op, Ops},
    resolvers::{ctx::{self, Ctx}, layout::split},
    types::FenceResult,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::BTreeMap;

pub struct Script<'a> {
    pub path: &'a str,
    /// Only Unity tells it.
    pub assembly: Option<&'a str>,
    pub ops: Ops,
}

/// The project takes no script but those that it names.
const ONLY_NAMED: &str = "<EnableDefaultCompileItems>false</EnableDefaultCompileItems>";
/// What may take a file out of its project or a line out of a file, which only MSBuild could tell.
const UNREAD: [&str; 5] = ["<compile", "<import", "enabledefaultcompileitems", "enabledefaultitems", "defaultitemexcludes"];

/// The project files.
#[derive(Default)]
pub struct Projects<'a> {
    by_folder: FxHashMap<&'a str, Project>,
    /// The projects that name a script themselves.
    linked: FxHashMap<String, Vec<&'a str>>,
    /// One of them may take scripts from anywhere.
    may_share: bool,
}

#[derive(Default)]
struct Project {
    /// Which scripts it takes is known.
    is_plain: bool,
    /// It takes only the scripts that it names, not every one below its folder.
    is_list: bool,
    lines: Vec<Op>,
    /// The SDK opens `System` and more in every script.
    is_open: bool,
    /// The folders of the projects that it refers to, also through others. `None`: only MSBuild could tell.
    refers: Option<FxHashSet<String>>,
    /// In lower case, without those of the projects that it refers to.
    packages: FxHashSet<String>,
}

/// The folders around `path`, the closest first and the root, which is empty, last.
fn above(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(split(path).0), |folder| (!folder.is_empty()).then(|| split(folder).0))
}

impl<'a> Projects<'a> {
    pub fn read(ctx: &Ctx<'a>) -> FenceResult<Self> {
        let mut found = Self::default();
        for path in ctx.listing.files.keys().filter(|path| path.to_ascii_lowercase().ends_with(".csproj")) {
            let folder = split(path).0;
            if found.by_folder.contains_key(folder) {
                // Two projects in one folder: nobody knows which of them takes a script.
                found.by_folder.insert(folder, Project::default());
                found.may_share = true;
                continue;
            }
            let nearest = |name: &str| {
                let mut paths = above(path).map(|folder| if folder.is_empty() { name.into() } else { format!("{folder}/{name}") });
                paths.find(|path| ctx.listing.files.contains_key(path))
            };
            let shared = ["Directory.Build.props", "Directory.Build.targets"].into_iter().filter_map(nearest);
            let central = if let Some(path) = nearest("Directory.Packages.props") {
                ctx.read.read(&[&path])?.pop().flatten().and_then(|raw| ctx::text(&raw).ok()).map(|text| without_comments(&text))
            } else {
                None
            };
            let paths: Vec<String> = std::iter::once(path.clone()).chain(shared).collect();
            let raw = ctx.read.read(&paths.iter().map(String::as_str).collect::<Vec<_>>())?;
            let texts = raw.iter().map(|raw| ctx::text(raw.as_deref()?).ok().map(|text| without_comments(&text)));
            let project = texts.collect::<Option<Vec<_>>>().map(|mut texts| {
                let (mut own, scripts) = links(folder, &texts[0]);
                let is_list = own.contains(ONLY_NAMED) && !scripts.is_empty();
                if is_list {
                    own = own.replace(ONLY_NAMED, "");
                }
                for script in scripts {
                    found.linked.entry(script).or_default().push(folder);
                }
                let all = (own + &texts[1..].concat()).to_ascii_lowercase();
                let takes_more = |tag: &str| tag.split('>').next().is_some_and(|tag| tag.contains("include"));
                found.may_share |= all.contains("<import") || all.split("<compile").skip(1).any(takes_more);
                let is_plain = texts[0].contains("Sdk") && !UNREAD.iter().any(|word| all.contains(word));
                // MSBuild reads the shared file with the properties first and the one with the targets last, so what one of
                // them removes is what stood before it.
                let (last, first): (Vec<_>, Vec<_>) = paths[1..].iter().zip(&texts[1..]).partition(|(path, _)| path.ends_with(".targets"));
                let in_order = first.into_iter().map(|(_, text)| text).chain(texts.first()).chain(last.into_iter().map(|(_, text)| text));
                let lines = usings(&in_order.map(String::as_str).collect::<String>());
                let is_open = ["enable", "true"].iter().any(|value| all.contains(&format!("<implicitusings>{value}<")));
                let refers = references(folder, &texts[0]);
                texts.extend(central);
                Project { is_plain, is_list, lines, is_open, refers, packages: packages(&texts) }
            });
            found.may_share |= project.is_none();
            found.by_folder.insert(folder, project.unwrap_or_default());
        }
        let direct: FxHashMap<&str, _> = found.by_folder.iter().map(|(folder, project)| (*folder, project.refers.clone())).collect();
        for project in found.by_folder.values_mut() {
            let mut open: Vec<String> = project.refers.iter().flatten().cloned().collect();
            while let (Some(folder), Some(all)) = (open.pop(), &mut project.refers) {
                match direct.get(folder.as_str()) {
                    Some(Some(more)) => open.extend(more.iter().filter(|folder| all.insert((*folder).clone())).cloned()),
                    Some(None) => project.refers = None,
                    None => {}
                }
            }
        }
        Ok(found)
    }

    /// Whether a script of the project in the folder `from` can use what stands in the project in `to`.
    pub fn sees(&self, from: &str, to: &str) -> Option<bool> {
        Some(from == to || self.by_folder[from].refers.as_ref()?.contains(to))
    }

    /// Whether each project that takes `script` has a package with the namespace `name`.
    pub fn has_package(&self, script: &str, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        let has = |folder: &str| {
            let refers = self.by_folder[folder].refers.iter().flatten().map(String::as_str);
            let mut projects = std::iter::once(folder).chain(refers).filter_map(|folder| self.by_folder.get(folder));
            projects.any(|project| above_name(&name).any(|part| project.packages.contains(part)))
        };
        let folders = self.folders(script);
        !folders.is_empty() && folders.into_iter().all(has)
    }

    /// The folders of the projects that take `script`: those above it, the closest first, then those that name it. The
    /// SDK leaves out some folders.
    fn folders(&self, script: &str) -> Vec<&'a str> {
        let is_in = |folder: &str| {
            let mut inside = script[folder.len()..].trim_start_matches('/').split('/');
            let is_output = inside.clone().next().is_some_and(|part| part.eq_ignore_ascii_case("bin") || part.eq_ignore_ascii_case("obj"));
            !is_output && !inside.any(|part| part.starts_with('.'))
        };
        let around = above(script).filter_map(|folder| self.by_folder.get_key_value(folder));
        let around = around.filter(|(folder, project)| !project.is_list && is_in(folder)).map(|(folder, _)| *folder);
        around.chain(self.linked.get(script).into_iter().flatten().copied()).collect()
    }

    fn folder(&self, script: &str) -> Option<&'a str> {
        self.folders(script).first().copied()
    }

    /// The same, if no other project can compile `script` too. Else a name in it may have an owner for each of them.
    pub fn only(&self, script: &str) -> Option<&'a str> {
        match self.folders(script)[..] {
            [folder] if self.by_folder[folder].is_plain && !self.may_share => Some(folder),
            _ => None,
        }
    }

    /// Whether the SDK may open namespaces of the platform in `script`.
    pub fn opens_platform(&self, script: &str) -> bool {
        self.folders(script).into_iter().any(|folder| self.by_folder[folder].is_open)
    }

    /// The `using` lines that the project of `script` has.
    pub fn usings(&self, script: &str) -> Usings {
        let mut usings = Usings::default();
        if let Some(project) = self.folder(script).map(|folder| &self.by_folder[folder]).filter(|project| project.is_plain) {
            usings.bind_global(&project.lines, self.only(script).is_some());
        }
        usings
    }
}

/// `name` and the namespaces around it.
fn above_name(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| Some(outer(name))).take_while(|name| !name.is_empty())
}

/// The packages that the texts of a project name, in lower case. `Godot.NET.Sdk/4.3.0` brings `Godot`.
fn packages(texts: &[String]) -> FxHashSet<String> {
    const TAGS: [&str; 3] = ["<PackageReference", "<PackageVersion", "<GlobalPackageReference"];
    let sdk = |sdk: &str| sdk.to_ascii_lowercase().split_once(".net.sdk").map(|(name, _)| name.to_owned());
    let of = |text: &String| {
        let named = TAGS.into_iter().flat_map(move |open| {
            text.split(open)
                .skip(1)
                .filter(|tag| tag.starts_with(char::is_whitespace))
                .filter_map(|tag| attribute(tag, "Include"))
                .map(str::to_ascii_lowercase)
        });
        named.chain(values(text, "Sdk=\"").filter_map(sdk)).collect::<Vec<_>>()
    };
    texts.iter().flat_map(of).collect()
}

/// The value of `key` in the tag at the beginning of `text`. It may stand in quotes of either kind, with space around the `=`.
fn attribute<'t>(text: &'t str, key: &str) -> Option<&'t str> {
    let mut rest = text;
    loop {
        let (before, behind) = rest.split_once('=').filter(|(before, _)| !before.contains('>'))?;
        let behind = behind.trim_start();
        let quote = behind.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (value, next) = behind[1..].split_once(quote)?;
        if before.split_whitespace().next_back() == Some(key) {
            return Some(value);
        }
        rest = next;
    }
}

fn without_comments(text: &str) -> String {
    let mut parts = text.split("<!--");
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |out, part| out + part.split_once("-->").map_or("", |(_, rest)| rest))
}

/// The file that `tag` in a project in `folder` names. `None`: only MSBuild could tell.
fn included(folder: &str, tag: &str) -> Option<String> {
    let path = attribute(tag, "Include")?.replace('\\', "/");
    let mut parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
    for part in path.split('/').filter(|part| *part != ".") {
        if part == ".." { parts.pop().map(drop)? } else { parts.push(part) }
    }
    (!path.contains(['$', '@', '%', '*', '?', ';', '&'])).then(|| parts.join("/"))
}

/// The folders of the projects that the text of a project in `folder` names.
fn references(folder: &str, text: &str) -> Option<FxHashSet<String>> {
    text.split("<ProjectReference").skip(1).map(|tag| included(folder, tag).map(|path| split(&path).0.to_owned())).collect()
}

/// The scripts that the text of a project names one by one, and the text without them. A text with conditions stays.
fn links(folder: &str, text: &str) -> (String, Vec<String>) {
    let mut parts = text.split("<Compile Include=");
    let (mut rest, mut scripts) = (parts.next().unwrap_or_default().to_owned(), Vec::new());
    for part in parts {
        let script = part.split_once("/>").filter(|(tag, _)| !tag.contains('>') && !text.contains("Condition"));
        if let Some((script, behind)) = script.and_then(|(tag, behind)| Some((included(folder, &format!("Include={tag}"))?, behind))) {
            scripts.push(script);
            rest += behind;
        } else {
            rest = rest + "<Compile Include=" + part;
        }
    }
    (rest, scripts)
}

/// The `<Using>` items of a project file, as the lines that the SDK writes for them.
fn usings(text: &str) -> Vec<Op> {
    let mut found: Vec<Op> = Vec::new();
    let mut open: Vec<bool> = Vec::new();
    let mut rest = text;
    while let Some((_, behind)) = rest.split_once('<') {
        let mut quote = None;
        let end = behind.find(|c| {
            match quote {
                Some(open) if open == c => quote = None,
                None if matches!(c, '"' | '\'') => quote = Some(c),
                _ => {}
            }
            c == '>' && quote.is_none()
        });
        let Some(end) = end else { break };
        let (tag, next) = behind.split_at(end);
        rest = next;
        if tag.starts_with('/') {
            open.pop();
        }
        if tag.starts_with(['/', '?', '!']) {
            continue;
        }
        let name = tag.split(|c: char| c.is_whitespace() || c == '/').next().unwrap_or_default();
        let value = |key: &str| attribute(tag, key);
        let may_miss = open.last() == Some(&true) || tag.contains("Condition") || matches!(name, "Otherwise" | "Target");
        if name.eq_ignore_ascii_case("using") {
            for target in value("Include").into_iter().flat_map(|names| names.split(';')).map(str::trim) {
                let alias = value("Alias").map(str::to_owned);
                let is_static = value("Static").is_some_and(|text| text.eq_ignore_ascii_case("true"));
                let is_plain = !target.is_empty() && !target.contains(['$', '@', '%', '&', '*']);
                let flags = [(may_miss, CONDITIONAL), (!is_plain, UNCERTAIN)].iter().filter(|(on, _)| *on).map(|(_, flag)| flag).sum::<u32>();
                let tag = if alias.is_some() { "cs-alias" } else if is_static { "cs-static" } else { "cs-import" };
                found.push(Op { tag, operand: target.into(), alias, flags: flags | GLOBAL_USING, ..Op::default() });
            }
            for target in value("Remove").into_iter().flat_map(|names| names.split(';')).map(str::trim) {
                found.iter_mut().filter(|op| op.operand == target).for_each(|op| op.flags |= CONDITIONAL);
            }
        }
        if !tag.ends_with('/') {
            open.push(may_miss);
        }
    }
    found
}

/// Which files are compiled together, and what is open in all of them.
struct Unit<'a> {
    /// Else a line of one file may hold in another or not.
    is_proven: bool,
    /// Namespaces and types, with whether each is open whatever the build sets.
    open: BTreeMap<&'a str, bool>,
    /// The targets of each alias.
    aliases: BTreeMap<&'a str, BTreeMap<&'a str, bool>>,
}

/// The types of the repository and the places where they can be used without a dot.
pub struct Opened<'a> {
    scripts: &'a [Script<'a>],
    /// By the last part of the name, which ends with the number of type arguments if there are any: what stands before
    /// it, and the files. One look tells of nearly every name that the repository does not declare it.
    types: FxHashMap<&'a str, BTreeMap<&'a str, Owners>>,
    none: BTreeMap<&'a str, Owners>,
    /// The full names of types. What stands in one a derived class has without any `using`.
    classes: FxHashSet<&'a str>,
    units: FxHashMap<Option<&'a str>, Unit<'a>>,
    /// The unit of each script.
    unit_of: Vec<Option<&'a str>>,
}

fn full_name(op: &Op) -> &str {
    op.name.as_deref().unwrap_or(&op.operand)
}

/// What stands before the last part of a name, and that part.
fn parts(name: &str) -> (&str, &str) {
    name.rsplit_once('.').unwrap_or(("", name))
}

impl<'a> Opened<'a> {
    pub fn new(scripts: &'a [Script<'a>], projects: &'a Projects<'a>, has_unity: bool, is_asked: &[bool]) -> Self {
        let unit_of = |script: &Script<'a>| if has_unity { script.assembly } else { projects.folder(script.path) };
        let unit_of: Vec<_> = scripts.iter().map(unit_of).collect();
        let mut units: FxHashMap<Option<&str>, Unit<'_>> = FxHashMap::default();
        let of_projects = projects.by_folder.iter().filter(|_| !has_unity).map(|(folder, project)| (Some(*folder), project.lines.as_slice()));
        let of_script = |script: &'a Script<'a>| {
            let units = if has_unity { vec![script.assembly] } else { projects.folders(script.path).into_iter().map(Some).collect() };
            let units = if units.is_empty() { vec![None] } else { units };
            units.into_iter().map(|unit| (unit, script.ops.requests.as_slice()))
        };
        let of_scripts = scripts.iter().flat_map(of_script);
        for (unit, lines) in of_projects.chain(of_scripts) {
            for op in lines.iter().filter(|op| op.tag != "cs-name" && op.flags & (GLOBAL_USING | UNCERTAIN) == GLOBAL_USING) {
                let is_proven = unit.is_some_and(|folder| has_unity || projects.by_folder[folder].is_plain);
                let unit = units.entry(unit).or_insert_with(|| Unit { is_proven, open: BTreeMap::new(), aliases: BTreeMap::new() });
                let lines = op.alias.as_deref().map_or(&mut unit.open, |alias| unit.aliases.entry(alias).or_default());
                *lines.entry(full_name(op)).or_default() |= op.flags & CONDITIONAL == 0;
            }
        }
        let (mut types, mut classes) = (FxHashMap::<_, BTreeMap<_, Owners>>::default(), FxHashSet::default());
        if !units.is_empty() {
            let declared = |script: &'a Script<'a>| script.ops.declarations.iter().filter(|op| op.tag == "cs-type");
            for (file, script) in scripts.iter().enumerate() {
                for op in declared(script) {
                    let (space, name) = parts(full_name(op));
                    let owners = types.entry(name).or_default().entry(space).or_default();
                    owners.add(file, is_asked[file], op.flags & CONDITIONAL == 0);
                    owners.has_base |= !op.context.is_empty();
                }
            }
            classes.extend(scripts.iter().flat_map(declared).map(full_name));
        }
        Self { scripts, types, none: BTreeMap::new(), classes, units, unit_of }
    }

    /// What the names without a dot in one file stand for, if a line outside of the file opened it.
    pub fn uses(&self, file: usize, sees: Sees<'_>) -> Vec<(&'a Op, Found<'_>)> {
        let Some(unit) = self.units.get(&self.unit_of[file]) else { return vec![] };
        let requests = &self.scripts[file].ops.requests;
        let is_own = |op: &&Op| op.tag == "cs-import" && op.flags & GLOBAL_USING == 0;
        let own: Vec<&Op> = requests.iter().filter(is_own).collect();
        let find = |op: &'a Op| {
            let name = full_name(op);
            if op.flags & ATTRIBUTE == 0 {
                return self.find(file, unit, sees, &own, op, name);
            }
            let short = self.find(file, unit, sees, &own, op, name).filter(|(_, found)| found.owners.iter().any(|owners| owners.has_base));
            let Some((_, mut found)) = self.find(file, unit, sees, &own, op, &long_name(name)) else { return short };
            found.is_doubt |= short.is_some();
            found.owners.extend(short.into_iter().flat_map(|(_, found)| found.owners));
            Some((op, found))
        };
        requests.iter().filter(|op| op.tag == "cs-name").filter_map(find).collect()
    }

    /// Types in projects that the own one does not refer to count only if there is no other.
    fn find(&self, file: usize, unit: &Unit<'a>, sees: Sees<'_>, own: &[&Op], op: &'a Op, name: &str) -> Option<(&'a Op, Found<'_>)> {
        let is_seen = |owners: &Owners| owners.files.iter().any(|&other| sees(other) != Some(false));
        let seen = |owners: &Owners| {
            let has_seen = is_seen(owners);
            owners.files.iter().copied().filter(|&other| !has_seen || sees(other) != Some(false)).collect::<Vec<_>>()
        };
        let types = self.types.get(name).unwrap_or(&self.none);
        let of_alias = |(target, is_certain): (&&'a str, &bool)| {
            let (space, name) = parts(target);
            let (space, owners) = self.types.get(name)?.get_key_value(space)?;
            Some((*space, owners, *is_certain))
        };
        let mut hits: Vec<_> = unit.aliases.get(name).into_iter().flatten().filter_map(of_alias).collect();
        let is_alias = !hits.is_empty();
        if !is_alias {
            hits.extend(types.iter().filter_map(|(space, owners)| Some((*space, owners, *unit.open.get(space)?))));
        }
        if hits.iter().any(|(_, owners, _)| is_seen(owners)) {
            hits.retain(|(_, owners, _)| is_seen(owners));
        }
        let target = hits.first()?.0;
        let is_whole = |owners: &Owners| seen(owners).windows(2).all(|files| self.unit_of[files[0]] == self.unit_of[files[1]]);
        let mut is_certain = unit.is_proven && (is_alias || hits.len() == 1);
        is_certain &= hits.iter().all(|(_, owners, is_certain)| *is_certain && owners.is_certain && is_whole(owners));
        is_certain &= !types.keys().any(|space| *space != target && self.classes.contains(space));

        // The namespaces around the name come before every line that opens one.
        let spaces: Vec<&str> = std::iter::successors(Some(op.context[0].as_str()), |space| (!space.is_empty()).then(|| outer(space))).collect();
        if let Some(inner) = spaces.iter().find_map(|space| types.get(space).filter(|owners| is_seen(owners))) {
            if inner.is_certain && inner.files.iter().any(|&other| self.unit_of[other] == self.unit_of[file]) {
                return None;
            }
            is_certain = false;
        }
        for line in own {
            // The line can leave out the namespaces around it.
            let around = |rest: &str| rest.is_empty() || rest.strip_suffix('.').is_some_and(|space| spaces.contains(&space));
            let opened = |other: &str| other.strip_suffix(full_name(line)).is_some_and(around);
            if !is_alias && opened(target) {
                return None; // The line in the file is a reference already.
            }
            is_certain &= is_alias || !types.keys().any(|space| opened(space));
            // Inside a namespace a line comes first, and nobody knows what a library has.
            is_certain &= line.context[1] == "0";
        }
        let owners = hits.into_iter().map(|(_, owners, _)| owners).collect();
        Some((op, Found { owners, is_doubt: !is_certain, ..Found::default() }))
    }
}
