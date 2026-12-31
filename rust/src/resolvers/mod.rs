#![forbid(unsafe_code)]
//! Repository-scoped indexes. No path or content keyed resolution survives a run.
use crate::{
    cfamily::shader,
    facts_types::{FileFacts, FileRole, ImportFact, ImportScope, LangDialect as D},
    graph::{Reference, Rule, invalid, witnesses},
    python::portable::PYTHON_SYNTAX,
    types::FenceResult,
};
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "failpoints")]
mod blind;
mod cargo;
mod counts;
mod kinds;
pub mod cpp;
pub mod csharp;
pub mod ctx;
pub mod includes;
pub mod jsts;
pub(crate) mod links;
mod python_layers;
mod roles;
mod shader_ctx;
pub mod unity;
pub(crate) mod wgsl;
pub mod wgsl_layers;
pub(crate) use roles::{TestNames, may_be_long, settle_roles};
pub use wgsl::Wgsl;

mod layout;
pub(crate) use kinds::is_checked;
pub use kinds::{classify, classify_source};
pub use layout::*;
use crate::authority::layers::Layers;
use ctx::{Ctx, Language};

pub static LANGUAGES: [&dyn Language; 6] =
    [&csharp::Native, &jsts::Native, &cpp::Native, &wgsl_layers::Native, &includes::HLSL, &includes::GDSHADER];

/// Whether the language reads its imports itself.
pub(crate) fn is_native(lang: &str) -> bool {
    LANGUAGES.iter().any(|language| language.id() == lang)
}

fn is_shader(lang: &str) -> bool {
    matches!(lang, "wgsl" | "hlsl" | "gdshader")
}

/// Whether the language tells the errors in its files itself, to each rule that they concern.
pub(crate) fn tells_errors(d: D) -> bool {
    let lang = language(d);
    is_shader(lang)
}

fn declared(f: &FileFacts, keyword: &str) -> Option<String> {
    f.imports.iter().find(|i| i.kind == keyword).map(|i| i.raw_spec.clone())
}

fn identify(f: &FileFacts, paths: &BTreeSet<&str>) -> (String, Module) {
    let p = f.raw_path.as_str();
    let (mut dir, name) = split(p);
    let lang = language(f.dialect);
    let mut pkg = format!("{lang}:{}", top(p));
    let mut node = p.to_string();
    let mut workspace = false;
    match f.dialect {
        D::Python2 => {
            let mut chain = vec![];
            while !dir.is_empty() && paths.contains(format!("{dir}/__init__.py").as_str()) {
                let (parent, part) = split(dir);
                chain.push(part);
                dir = parent;
            }
            if let Some(root) = chain.last() {
                pkg = format!("python:{root}");
                chain.reverse();
                if name != "__init__.py" {
                    chain.push(stem(name));
                }
                node = chain.join(".");
            } else {
                node = stem(p).replace('/', ".");
            }
        }
        D::Kotlin | D::CSharp => {
            let kotlin = f.dialect == D::Kotlin;
            node = declared(f, if kotlin { "package" } else { "namespace" })
                .unwrap_or_else(|| stem(p).replace('/', "."));
            if kotlin {
                pkg = format!("kotlin:{}", node.split('.').next().unwrap());
                workspace = true;
            }
        }
        D::Swift => {
            let parts: Vec<_> = p.split('/').collect();
            node = if parts.len() >= 3
                && matches!(
                    parts[0].to_lowercase().as_str(),
                    "sources" | "src" | "modules"
                ) {
                parts[1]
            } else if parts.len() > 1 {
                parts[0]
            } else {
                stem(name)
            }
            .into();
            pkg = format!("swift:{node}");
            workspace = true;
        }
        D::Wgsl | D::Hlsl | D::Gdshader => pkg = format!("{lang}:workspace"),
        _ => {}
    }
    (
        pkg.clone(),
        (
            if workspace {
                format!("{lang}:workspace")
            } else {
                pkg
            },
            node,
        ),
    )
}

/// The modules of Python test files. No import of the graph leads there.
const PYTHON_TESTS: &str = "python tests";

#[derive(Default)]
struct Index<'a> {
    paths: BTreeSet<&'a str>,
    modules: FxHashMap<(&'static str, String), Vec<&'a str>>,
    python_layers: FxHashMap<String, BTreeSet<&'a str>>,
    linked: Option<links::PythonLinks<'a>>,
    headers: FxHashMap<&'a str, Vec<&'a str>>,
    /// The types of Kotlin whose names look like a part of a package, with their package.
    small_types: BTreeSet<String>,
}
impl<'a> Index<'a> {
    fn js(&self, p: &str, spec: &str) -> Option<String> {
        if !(spec.starts_with("./") || spec.starts_with("../") || matches!(spec, "." | "..")) {
            return None;
        }
        let base = join(split(p).0, spec)?;
        if self.paths.contains(base.as_str()) {
            return Some(base);
        }
        let replacements: &[&str] = match base.rsplit_once('.').map(|v| v.1) {
            Some("js") => &["ts", "tsx"],
            Some("jsx") => &["tsx"],
            Some("mjs") => &["mts"],
            Some("cjs") => &["cts"],
            _ => &[],
        };
        replacements
            .iter()
            .map(|ext| format!("{}.{ext}", stem(&base)))
            .chain(
                [
                    ".ts",
                    ".tsx",
                    ".js",
                    ".jsx",
                    ".mjs",
                    ".cjs",
                    ".mts",
                    ".cts",
                    "/index.ts",
                    "/index.tsx",
                    "/index.js",
                    "/index.jsx",
                ]
                .iter()
                .map(|x| format!("{base}{x}")),
            )
            .find(|s| self.paths.contains(s.as_str()))
    }
    fn lookup(&self, lang: &'static str, mut name: &str) -> Vec<String> {
        loop {
            if let Some(found) = self.modules.get(&(lang, name.to_string())) {
                return found.iter().map(|s| s.to_string()).collect();
            }
            let Some((prefix, _)) = name.rsplit_once('.') else {
                return vec![];
            };
            name = prefix;
        }
    }
    /// `import org.junit.Assert` does not lead to a package `org`: behind that only a declaration can stand, or a type and
    /// what is in it.
    fn kotlin(&self, spec: &str) -> Vec<String> {
        let packages = std::iter::successors(Some(spec), |name| Some(name.rsplit_once('.')?.0));
        let known = |name: &str| Some((name.len(), self.modules.get(&("kotlin", name.to_string()))?));
        let Some((length, found)) = { packages }.find_map(known) else { return vec![] };
        let inside = spec[length..].trim_start_matches('.');
        let first = inside.split('.').next().unwrap_or_default();
        let is_type = || !first.starts_with(char::is_lowercase) || self.small_types.contains(&format!("{}.{first}", &spec[..length]));
        if first == inside || is_type() { found.iter().map(|path| path.to_string()).collect() } else { vec![] }
    }
    fn python(&self, modules: &'static str, p: &str, node: &str, raw: &str) -> Vec<String> {
        let (base, children) = raw
            .strip_prefix("from ")
            .unwrap_or(raw)
            .split_once(" import ")
            .unwrap_or((raw, ""));
        let level = base.bytes().take_while(|&c| c == b'.').count();
        let mut parts = vec![];
        if level != 0 {
            parts = node.split('.').collect();
            let up = level - usize::from(split(p).1 == "__init__.py");
            parts.truncate(parts.len().saturating_sub(up));
        }
        if !base[level..].is_empty() {
            parts.push(&base[level..]);
        }
        let name = parts.join(".");
        let mut folder: Vec<_> = split(p).0.split('/').filter(|part| !part.is_empty()).collect();
        folder.truncate(folder.len().saturating_sub(level.saturating_sub(1)));
        // Several packages can have the same name. A relative import stays in its own, unless only another folder has the
        // module: one package can stand in several. Any other import takes the nearest.
        let own = |name: &str| {
            let mut found = self.lookup(modules, name);
            let is_own = |path: &String| split(path).0.split('/').zip(&folder).filter(|(a, b)| a == *b).count() == folder.len();
            if level != 0 && found.iter().any(is_own) {
                found.retain(is_own);
            }
            if found.len() > 1 { nearest(split(p).0, found.iter().map(String::as_str)) } else { found }
        };
        let mut paths = own(&name);
        for child in children
            .split(',')
            .filter_map(|c| c.split_whitespace().next())
        {
            paths.extend(own(&format!("{name}.{child}")));
        }
        paths.sort();
        paths.dedup();
        paths
    }
    fn resolve(&self, p: &str, (_, node): &Module, lang: &'static str, spec: &str) -> Vec<String> {
        let found = match lang {
            "python" => return self.python(lang, p, node, spec),
            "kotlin" => return self.kotlin(spec),
            "csharp" | "swift" => {
                return self.lookup(lang, spec.trim_start_matches("global::"));
            }
            "cpp" => {
                let inc = spec.replace('\\', "/");
                let result = [split(p).0, ""]
                    .into_iter()
                    .filter_map(|d| join(d, &inc))
                    .find(|x| self.paths.contains(x.as_str()));
                if result.is_none()
                    && let Some(set) = self.headers.get(split(&inc).1)
                {
                    let suffix = format!("/{}", inc.trim_start_matches('/'));
                    return nearest(split(p).0, set.iter().copied().filter(|s| s.ends_with(&suffix)));
                }
                result
            }
            "jsts" => self.js(p, spec),
            _ => None,
        };
        found.into_iter().collect()
    }
}

/// The paths that share the most leading folders with `dir`. More than one is ambiguous.
fn nearest<'a>(dir: &str, paths: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut best = (0, Vec::new());
    for path in paths {
        let shared = dir.split('/').zip(split(path).0.split('/')).take_while(|(a, b)| a == b).count();
        if shared > best.0 {
            best = (shared, Vec::new());
        }
        if shared == best.0 {
            best.1.push(path.to_string());
        }
    }
    best.1
}

pub(crate) fn lexical(f: &FileFacts, raw: &[u8]) -> (Vec<u32>, Vec<u8>) {
    let text = crate::facts_types::source_text(raw, f.dialect);
    let text = String::from_utf8_lossy(&text);
    let declarations = match f.dialect {
        _ if f.role == FileRole::Manifest => raw.to_vec(),
        _ => vec![],
    };
    if f.imports.is_empty() {
        return (vec![], declarations);
    }
    let src = text.replace("\r\n", "\n").replace('\r', "\n");
    let lang = language(f.dialect);
    let text = SiteText::new(&src);
    let mut cursor = (0u32, 0usize);
    let offsets = f
        .imports
        .iter()
        .map(|i| text.offset(i, lang, &mut cursor) as u32)
        .collect();
    (offsets, declarations)
}

/// Whether the reader found a place where a layer rule may miss an import. Only files with a rule report it.
pub(crate) fn hides_imports(cause: &str) -> bool {
    matches!(cause, "jsts-loader-syntax" | PYTHON_SYNTAX | RUST_NUL | RUST_ENCODING)
}

const RUST_NUL: &str = "rust-nul-byte";
const RUST_ENCODING: &str = "rust-invalid-utf8";

/// Why no build takes such a Rust file. What the reader finds in it all the same may be wrong.
pub(crate) fn unread_by_rustc(raw: &[u8]) -> Option<&'static str> {
    if raw.contains(&0) { Some(RUST_NUL) } else { str::from_utf8(raw).is_err().then_some(RUST_ENCODING) }
}

fn reference(f: &FileFacts, i: &ImportFact, offset: usize, paths: Vec<String>) -> Reference {
    let lang = language(f.dialect);
    let raw = i.raw_spec.trim_matches(['"', '\'', '<', '>']);
    let relative = !i.kind.argument.is_empty() || raw.starts_with('.') || raw.starts_with("from .");
    let (form, proof) = match (lang, i.kind.as_str()) {
        ("python", _) if matches!(i.scope(), ImportScope::Computed | ImportScope::UnknownFromList) => ("py-load", ""),
        ("python", _) if matches!(i.scope(), ImportScope::Dynamic | ImportScope::FromList) => {
            ("py-load", if relative { "" } else { "python-import-name" })
        }
        ("python", "from" | "py-from") => {
            ("py-from", if relative { "" } else { "python-import-name" })
        }
        ("python", _) => ("py-import", "python-import-name"),
        _ => (i.kind.as_str(), ""),
    };
    let external = match lang {
        "python" if matches!(i.scope(), ImportScope::Computed | ImportScope::UnknownFromList) => None,
        // `import_module(".a", package="b")` has an argument, and its operand is the whole name.
        "python" if (!relative || !i.kind.argument.is_empty()) && paths.is_empty() => Some(
            raw.trim_start_matches("from ")
                .split(['.', ' '])
                .next()
                .unwrap()
                .into(),
        ),
        "cpp" if paths.is_empty() && i.raw_spec.starts_with('<') => Some(raw.into()),
        "csharp" if paths.is_empty() => Some(format!("ns:{raw}")),
        _ => None,
    };
    Reference {
        source: f.raw_path.clone(),
        lang: lang.into(),
        operand: if i.scope() == ImportScope::UnknownFromList {
            crate::graph::ascii(&serde_json::json!([i.kind.as_str(), i.raw_spec, "fromlist"]).to_string())
        } else if form == "py-load" {
            let argument = if i.kind.argument.is_empty() {
                &i.raw_spec
            } else {
                &i.kind.argument
            };
            crate::graph::ascii(&serde_json::json!([i.kind.as_str(), argument]).to_string())
        } else {
            raw.into()
        },
        site: (i.line, offset, form.into(), proof.into()),
        paths,
        externals: external.into_iter().collect(),
        unknown: i.kind.uncertain,
        local_only: false,
        editor_guard: false,
        dev: i.kind == "dev-dependency",
    }
}

pub fn resolve(files: &[FileFacts], sources: &Sources, rules: &[Rule]) -> FenceResult<Resolution> {
    configured(files, sources, rules, &Wgsl::default())
}
pub fn configured(
    files: &[FileFacts],
    sources: &Sources,
    rules: &[Rule],
    shader: &Wgsl,
) -> FenceResult<Resolution> {
    let layers = Layers { forbid: rules.to_vec(), wgsl: shader.clone(), ..Layers::default() };
    with_offsets(files, sources, &layers, &Offsets::new(), &|_| true)
}

/// Resolves files that have no repository behind them.
pub(crate) fn with_offsets(
    files: &[FileFacts],
    sources: &Sources,
    cfg: &Layers,
    offsets: &Offsets,
    includes: &(dyn Fn(&str) -> bool + Sync),
) -> FenceResult<Resolution> {
    let listing = ctx::Listing::new(sources.keys().map(|path| (path, 0o100_644)));
    let read = ctx::Memory { sources, offsets };
    in_tree(Ctx { files, cfg, listing: &listing, read: &read, includes, unity: None }, sources, offsets)
}

/// `sources` and `offsets` are what the scan of `ctx.files` left in memory.
pub(crate) fn in_tree(ctx: Ctx<'_>, sources: &Sources, offsets: &Offsets) -> FenceResult<Resolution> {
    let Ctx { files, cfg, .. } = ctx;
    let rules = cfg.forbid.as_slice();
    let mut index = Index {
        paths: files.iter().map(|f| f.raw_path.as_str()).collect(),
        ..Index::default()
    };
    index.linked = links::PythonLinks::new(&ctx, &index.paths);
    let mut out = Resolution::default();
    let rust_layers = rules.iter().any(|r| r.langs.iter().any(|l| l == "rust"));
    let mut refs = vec![];
    let cargo = cargo::Layout::new(ctx, sources, &mut out, rust_layers.then_some(&mut refs))?;
    if rust_layers {
        cargo.check_selectors(&ctx.listing.files, rules)?;
    }
    for f in files {
        let p = f.raw_path.as_str();
        let lang = language(f.dialect);
        if f.dialect == D::Rust {
            continue;
        }
        let (pkg, m) = identify(f, &index.paths);
        if lang == "python" && !rules.is_empty() {
            index.index_python(p, &m.1);
        }
        if lang == "cpp" && f.role == FileRole::Production {
            index.headers.entry(split(p).1).or_default().push(p);
        }
        if lang == "kotlin" {
            index.small_types.extend(f.imports.iter().filter(|i| i.kind == "type").map(|i| format!("{}.{}", m.1, i.raw_spec)));
        }
        let modules = if lang == "python" && f.role != FileRole::Production { PYTHON_TESTS } else { lang };
        let mut names = BTreeSet::from([m.1.clone()]);
        // A package below a folder that is none has a name of its own. Two of them can share it, so the graph follows no
        // other name: imports that never meet would close a circle.
        if lang == "python" {
            let by_place = names_by_place(p);
            names.extend(by_place.contains(&m.1).then_some(by_place).into_iter().flatten());
        }
        for name in names {
            index.modules.entry((modules, name)).or_default().push(p);
        }
        out.suppression_packages.insert(p.into(), pkg);
        out.modules.insert(p.into(), vec![m]);
    }
    let production: BTreeSet<_> = files
        .iter()
        .filter(|f| f.role == FileRole::Production)
        .map(|f| f.raw_path.as_str())
        .collect();
    let mut of_tests = BTreeMap::<&str, Vec<String>>::new();
    for f in files {
        let p = &f.raw_path;
        let lang = language(f.dialect);
        let native = is_native(lang);
        if !native && !rules.is_empty() && !f.errors.is_empty() {
            for e in f.errors.iter().filter(|e| hides_imports(&e.cause)) {
                for rule in rules.iter().filter(|r| {
                    r.langs.iter().any(|l| l == lang)
                        && (crate::custody::paths::matches_posix_glob(p, &r.from)
                            && !crate::custody::paths::matches_posix_glob(p, &r.except_from)
                            || lang == "rust" && crate::custody::paths::matches_posix_glob(p, &r.to))
                }) {
                    out.layer_errors.insert(LayerError {
                        path: p.clone(),
                        lang: lang.into(),
                        rule: rule.id.clone(),
                        cause: e.cause.strip_prefix("rust-").unwrap_or(&e.cause).into(),
                        line: (e.line > 0).then_some(e.line),
                        detail: e.detail.clone(),
                    });
                }
            }
        }
        let sites = offsets.get(p);
        // Cargo needs source offsets only for Rust layer references, never for the module graph.
        let shared = if f.dialect == D::Rust { rust_layers } else { !native && !rules.is_empty() };
        let src = if sites.is_none() && shared && !f.imports.is_empty() {
            String::from_utf8_lossy(sources.get(p).map_or(&[], Vec::as_slice))
                .replace("\r\n", "\n")
                .replace('\r', "\n")
        } else {
            String::new()
        };
        let text = SiteText::new(&src);
        if f.dialect == D::Rust {
            cargo.reduce(
                f,
                |path| index.paths.contains(path) || ctx.listing.files.contains_key(path),
                sites,
                &text,
                &mut out,
                rust_layers.then_some(&mut refs),
            )?;
            continue;
        }
        if is_shader(lang) {
            continue;
        }
        for m @ (pkg, node) in out.modules.get(p).into_iter().flatten() {
            let graph = out.packages.entry(pkg.clone()).or_default();
            if f.role == FileRole::Production {
                graph.nodes.insert(node.clone());
            }
            let mut prev_js = (0u32, 0usize);
            for (ordinal, i) in f.imports.iter().enumerate() {
                if matches!(i.kind.as_str(), "namespace" | "package" | "type" | "ue_marker") {
                    continue;
                }
                if lang == "csharp" && i.raw_spec.len() > 4096 {
                    // Its own reader has a limit and tells the place.
                    continue;
                }
                if i.raw_spec.len() > 8192 {
                    return Err(invalid("operand-byte-limit"));
                }
                let spec = i.raw_spec.trim_matches(['"', '\'', '<', '>']);
                let runtime = f.role == FileRole::Production && i.scope() == ImportScope::Module;
                let targets = if runtime || lang != "python" {
                    index.resolve(p, m, lang, spec)
                } else {
                    vec![]
                };
                let runs = matches!(i.scope(), ImportScope::Module | ImportScope::Function | ImportScope::Dynamic);
                if runs || i.kind == "dynamic-import" || i.scope() == ImportScope::Test && !i.is_type_only {
                    let found = if lang == "python" { index.python(PYTHON_TESTS, p, node, spec) } else { targets.clone() };
                    // A namespace that code and tests share leads to the code.
                    if !found.iter().any(|t| production.contains(t.as_str())) {
                        if f.role == FileRole::Production { out.imported_tests.extend(found) } else { of_tests.entry(p.as_str()).or_default().extend(found) }
                    }
                }
                if runtime
                    && targets.is_empty()
                    && (spec.starts_with('.')
                        || spec.starts_with("@/")
                        || spec.starts_with("from .")
                        || lang == "cpp")
                {
                    graph.unresolved += 1;
                }
                if runtime && !(lang == "cpp" && targets.len() > 1) {
                    for t in &targets {
                        if !production.contains(t.as_str()) {
                            continue;
                        }
                        for (target, dst) in out.modules.get(t).into_iter().flatten() {
                            let site = (p.clone(), i.line);
                            if target == pkg {
                                graph.link(node, dst, site);
                            } else if matches!(lang, "cpp" | "python" | "jsts") {
                                out.cross
                                    .entry(lang.into())
                                    .or_default()
                                    .link(pkg, target, site);
                            }
                        }
                    }
                }
                if shared {
                    let offset = sites.map_or_else(
                        || text.offset(i, lang, &mut prev_js),
                        |s| s[ordinal] as usize,
                    );
                    if lang == "python" {
                        // A text that Python refuses has an error in place of its imports.
                        if !f.errors.iter().any(|e| e.cause == PYTHON_SYNTAX) {
                            index.python_references(f, i, offset, &mut refs);
                        }
                    } else {
                        refs.push(reference(f, i, offset, targets));
                    }
                }
            }
        }
    }
    // What such a file imports is code as well.
    let mut open: Vec<String> = out.imported_tests.iter().cloned().collect();
    while let Some(path) = open.pop() {
        for next in of_tests.remove(path.as_str()).into_iter().flatten() {
            if out.imported_tests.insert(next.clone()) {
                open.push(next);
            }
        }
    }
    ask_languages(ctx, &mut out, &mut refs)?;
    out.notices.extend(unreadable_places(files));
    out.packages.retain(|_, g| !g.nodes.is_empty());
    #[cfg(feature = "failpoints")]
    blind::requests(&mut refs);
    name_rules(rules, &mut out.layer_errors);
    let scanned = files.iter().map(|f| f.raw_path.as_str()).collect();
    let sources = files.iter().filter(|f| f.role != FileRole::Manifest).map(|f| (language(f.dialect), f.raw_path.as_str()));
    counts::requests(rules, sources, &refs, &scanned, &mut out);
    reduce_layers(rules, refs, &mut out)?;
    #[cfg(feature = "failpoints")]
    blind::answers(&mut out);
    counts::unresolved(&mut out, |_| true);
    Ok(out)
}

/// Says how many functions the limits for length and copies may not see.
fn unreadable_places(files: &[FileFacts]) -> Option<String> {
    let notes = files.iter().flat_map(|f| f.directives.iter().filter(|d| d.kind == shader::UNREADABLE).map(move |d| (&f.raw_path, d)));
    let places: usize = notes.clone().filter_map(|(_, d)| d.detail.parse::<usize>().ok()).sum();
    let (path, first) = notes.min_by_key(|(path, d)| (*path, d.line))?;
    Some(format!(
        "[NOT READ] {places} place(s) in shaders may hold a function that this program cannot read, first `{}` in {path}:{}. \
         Often a macro from another file.",
        first.rule, first.line
    ))
}

/// An error in the settings of Cargo keeps every rule for Rust from an answer. In other languages an error without a rule
/// is told as it is, because it also counts where no rule asks for the language.
fn name_rules(rules: &[Rule], errors: &mut BTreeSet<LayerError>) {
    let is_general = |error: &LayerError| error.rule.is_empty() && error.lang == "rust";
    let (general, named): (BTreeSet<_>, BTreeSet<_>) = std::mem::take(errors).into_iter().partition(is_general);
    *errors = named;
    for error in general {
        let concerned = rules.iter().filter(|rule| rule.langs.contains(&error.lang));
        errors.extend(concerned.map(|rule| LayerError { rule: rule.id.clone(), ..error.clone() }));
    }
}

fn ask_languages(ctx: Ctx<'_>, out: &mut Resolution, refs: &mut Vec<Reference>) -> FenceResult<()> {
    let has_unity = ctx.cfg.csharp.as_ref().is_some_and(|csharp| csharp.unity);
    let unity = if has_unity { unity::index(&ctx, &mut out.layer_errors)? } else { None };
    if let Some(index) = &unity {
        out.roles.clone_from(&index.roles);
        out.notices.extend(index.notices.iter().cloned());
        refs.extend(index.refs.iter().cloned());
    }
    let ctx = Ctx { unity: unity.as_ref(), ..ctx };
    for language in LANGUAGES {
        let id = language.id();
        // Without its assemblies no import of a Unity project can be judged, and the errors say so.
        if id == "csharp" && has_unity && ctx.unity.is_none() {
            continue;
        }
        let named = ctx.cfg.forbid.iter().any(|rule| rule.langs.iter().any(|lang| lang == id));
        if named || is_shader(id) && ctx.files.iter().any(|f| self::language(f.dialect) == id) {
            language.layers(&ctx, out, refs)?;
        }
    }
    Ok(())
}

// Owners of a single import are alternatives. A rule which forbids only
// some of them has an unresolved reference, not a definite path violation.
// Keep the normal batched graph pass for all unambiguous references.
fn reduce_layers(
    rules: &[Rule],
    mut refs: Vec<Reference>,
    out: &mut Resolution,
) -> FenceResult<()> {
    for r in refs.iter().filter(|r| r.lang == "rust") {
        let owners = r.paths.len() + r.externals.len() + usize::from(r.unknown);
        let takes = |rule: &Rule| {
            rule.langs.contains(&r.lang)
                && crate::custody::paths::matches_posix_glob(&r.source, &rule.from)
                && !crate::custody::paths::matches_posix_glob(&r.source, &rule.except_from)
        };
        if (owners > cargo::MAX_OWNERS || r.operand.len() > cargo::MAX_OPERAND) && rules.iter().any(takes) {
            let cause = if owners > cargo::MAX_OWNERS { "layer-candidate-cap" } else { "layer-operand-cap" };
            return Err(invalid(format!("{}:{}: {cause}", r.source, r.site.0)));
        }
    }
    let mut alternatives = Vec::new();
    // One mount in which nothing explains a name leaves the whole import open. The other owners still tell whether it is
    // the import of the target.
    let is_open = |r: &Reference| r.unknown && r.lang == "rust" && r.site.2 != "cargo-dep";
    refs.retain(|r| {
        // A crate can come from its registry or from a folder here, and a name in the code can be either under a `cfg`.
        let owners = r.paths.len() + if r.lang == "rust" { r.externals.len() } else { 0 };
        if (owners > 1 || is_open(r)) && matches!(r.lang.as_str(), "rust" | "python") {
            alternatives.push(r.clone());
            false
        } else {
            true
        }
    });
    // Some languages have judged their own requests before.
    let found = witnesses(rules, &refs, &out.roles)?;
    let mut named: BTreeSet<String> = found.0.keys().map(|key| key.source.clone()).collect();
    out.add_witnesses(found);
    let mut count: usize = out.layers.values().map(BTreeSet::len).sum();
    for r in &alternatives {
        let (_, details) = witnesses(rules, std::slice::from_ref(r), &out.roles)?;
        named.extend(details.keys().map(|key| key.source.clone()));
        let mut hits = FxHashMap::default();
        for key in details.keys() {
            *hits.entry(key.rule.clone()).or_insert(0) += 1;
        }
        for (mut key, detail) in details {
            if is_open(r) || hits[&key.rule] < r.paths.len() + r.externals.len() {
                key.kind = "unresolved".into();
                key.target =
                    crate::graph::ascii(&serde_json::json!([r.site.2, r.operand]).to_string());
            }
            let sites = out.layers.entry(key.clone()).or_default();
            // A conditional path and the enclosing mod share a source site.
            // Keep the earliest form, then the first evidence in source order.
            let start = (r.site.0, r.site.1, String::new(), String::new());
            if let Some(old) = sites
                .range(start..)
                .next()
                .filter(|s| s.1 == r.site.1)
                .cloned()
            {
                if old <= r.site {
                    continue;
                }
                sites.remove(&old);
            } else {
                count += 1;
                if count > 1_000_000 {
                    return Err(invalid("edge-site-limit"));
                }
            }
            if sites.first().is_none_or(|site| site > &r.site) {
                out.evidence.insert(key, detail);
            }
            sites.insert(r.site.clone());
        }
    }
    out.add_ends(refs.iter().chain(&alternatives).filter(|r| named.contains(&r.source)));
    // Python repr leaves double quotes intact in single-quoted operands.
    for detail in out.evidence.values_mut() {
        if detail.starts_with("py-load ")
            || detail.starts_with("js-load ")
            || detail.starts_with("rust-include ")
        {
            *detail = detail.replace("\\\"", "\"");
        }
    }
    Ok(())
}

pub(crate) fn script_edges(
    scripts: &[crate::authority::script::ScriptFile],
    rules: &[Rule],
    out: &mut Resolution,
) -> FenceResult<()> {
    use crate::authority::script::EdgeStatus;
    let mut refs = Vec::new();
    for file in scripts {
        let package = format!("{}:root", file.lang);
        out.suppression_packages.insert(file.path.clone(), package.clone());
        if file.facts.limit.is_some() {
            continue;
        }
        let graph = out.packages.entry(package).or_default();
        graph.nodes.insert(file.path.clone());
        for (index, e) in file.facts.edges.iter().enumerate() {
            let mut paths = Vec::new();
            let mut external = None;
            match (e.status, e.target.as_ref().filter(|t| !t.is_empty())) {
                (EdgeStatus::Resolved, Some(t)) => {
                    graph.link(&file.path, t, (file.path.clone(), e.line));
                    paths.push(t.clone());
                }
                (EdgeStatus::External, target) => external = Some(target.unwrap_or(&e.raw).clone()),
                _ => graph.unresolved += 1,
            }
            if !rules.is_empty() {
                if e.raw.len() > 8192 {
                    return Err(invalid("operand-byte-limit"));
                }
                refs.push(Reference {
                    source: file.path.clone(),
                    lang: file.lang.into(),
                    operand: e.raw.clone(),
                    site: (e.line, index, e.form(file.lang).into(), String::new()),
                    paths,
                    externals: external.into_iter().collect(),
                    unknown: false,
                    local_only: false,
                    editor_guard: false,
                    dev: false,
                });
            }
        }
    }
    if !rules.is_empty() {
        // A script may load a file that no rule scans, such as a list of settings.
        let scanned = out.suppression_packages.keys().cloned().collect::<Vec<_>>();
        let scanned = scanned.iter().map(String::as_str).collect();
        let sources = scripts.iter().map(|file| (file.lang, file.path.as_str()));
        counts::requests(rules, sources, &refs, &scanned, out);
    }
    if !refs.is_empty() {
        let found = witnesses(rules, &refs, &out.roles)?;
        let named: BTreeSet<&str> = found.0.keys().map(|key| key.source.as_str()).collect();
        out.add_ends(refs.iter().filter(|r| named.contains(r.source.as_str())));
        out.add_witnesses(found);
        counts::unresolved(out, |lang| scripts.iter().any(|file| file.lang == lang));
        if out.layers.values().map(BTreeSet::len).sum::<usize>() > 1_000_000 {
            return Err(invalid("edge-site-limit"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts_types::PaddedSource;

    #[test]
    fn an_error_without_a_rule_is_told_where_no_rule_asks_for_its_language() {
        let rule = |id: &str, lang: &str| -> Rule { serde_json::from_value(serde_json::json!({"id": id, "langs": [lang], "from": ["a/**"], "to": ["b/**"], "reason": ""})).unwrap() };
        let error = |lang: &str, rule: &str| LayerError { path: "x".into(), lang: lang.into(), rule: rule.into(), cause: "c".into(), line: None, detail: String::new() };
        let mut errors = BTreeSet::from([error("rust", ""), error("hlsl", ""), error("cpp", "r2")]);
        name_rules(&[rule("r1", "rust"), rule("r2", "rust"), rule("r3", "cpp")], &mut errors);
        assert_eq!(errors, BTreeSet::from([error("rust", "r1"), error("rust", "r2"), error("hlsl", ""), error("cpp", "r2")]));
    }

    #[test]
    fn an_unknown_import_is_an_old_one_only_while_it_can_lead_to_the_same_places() {
        let rule = r#"{"id": "r", "langs": ["rust", "python", "shell"], "from": ["a/**"], "to": ["near/**"], "reason": ""}"#;
        let rules: Vec<Rule> = vec![serde_json::from_str(rule).unwrap()];
        // One text at two places of a file. `?` stands for a place that nobody knows, `<name>` for one outside.
        let read = |lang: &str, places: [&str; 2]| {
            let refs = places.iter().enumerate().map(|(at, ends)| {
                let ends: Vec<_> = ends.split_whitespace().collect();
                let external = |end: &&str| end.strip_prefix('<').and_then(|end| end.strip_suffix('>')).map(str::to_owned);
                Reference {
                    source: "a/one".into(),
                    lang: lang.into(),
                    operand: "x".into(),
                    site: (at as u32 + 1, at, "use".into(), String::new()),
                    paths: ends.iter().filter(|end| **end != "?" && external(end).is_none()).map(|end| (*end).into()).collect(),
                    externals: ends.iter().filter_map(external).collect(),
                    unknown: ends.contains(&"?"),
                    local_only: false,
                    editor_guard: false,
                    dev: false,
                }
            });
            let mut out = Resolution::default();
            reduce_layers(&rules, refs.collect(), &mut out).unwrap();
            out
        };
        for lang in ["rust", "python", "shell"] {
            for (before, after, is_old) in [
                (["?", "?"], ["?", "?"], true),
                // The place in the file says nothing.
                (["?", "far/b ?"], ["far/b ?", "?"], true),
                (["?", "far/b ?"], ["?", "?"], true),
                // The text names the first place alone, and this is the second.
                (["?", "?"], ["?", "near/b ?"], false),
                (["?", "?"], ["?", "<near> ?"], false),
                (["far/b far/c ?", "?"], ["far/b near/c ?", "?"], false),
            ] {
                let (old, now) = (read(lang, before), read(lang, after));
                let key = now.layers.keys().find(|key| key.kind == "unresolved").unwrap();
                assert!(old.layers.contains_key(key));
                assert_eq!(now.leads_as(&old, key), is_old, "{lang} {before:?} {after:?}");
            }
        }
    }

    #[test]
    fn a_test_has_the_name_that_its_language_gives_it() {
        let (tests, code) = ("import { it } from 'x';\nit('a', () => { f(); });\n", "export const f = 1;\n");
        for (path, text, is_test) in [
            ("ui/OldTest.ts", tests, true),
            ("ui/ButtonTest.tsx", tests, true),
            ("ui/ButtonTests.mjs", tests, true),
            // The name alone is easy to give.
            ("ui/ContestTest.tsx", code, false),
            ("ui/Button.tsx", tests, false),
            // Other code of the program can use these without an import that names them.
            ("base/map_unittest.cc", "int f();\n", false),
            ("base/MapTest.cxx", "int f();\n", false),
            ("App.Tests/Flow.cs", "class A { }\n", false),
            ("src/FlowSpec.kt", "class A\n", false),
            ("Sources/FlowTestCase.swift", "class A { }\n", false),
            ("benchmarks/speed.py", "x = 1\n", true),
            ("examples/one.py", "x = 1\n", true),
            ("app/example.py", "x = 1\n", false),
            ("src/test_flow.rs", "fn a() {}\n", false),
            ("test/flow.rs", "fn a() {}\n", false),
            ("src/testing.rs", "fn a() {}\n", false),
        ] {
            let (dialect, role) = classify_source(path).unwrap();
            let mut data = text.as_bytes().to_vec();
            let source = PaddedSource::from_vec(path, dialect, role, &mut data);
            let file = if dialect == D::Python2 { crate::python::extract_python_v2(&source) } else { crate::cfamily::extract_cfamily(&source) }.unwrap();
            // The stored numbers of schema 1 count them as code. Only `ui/OldTest.ts` was a test there already.
            for (names, is_test) in [(TestNames::All, is_test), (TestNames::Schema1, path == "ui/OldTest.ts")] {
                let mut files = [file.clone()];
                settle_roles(&mut files, &Sources::from([(path.to_owned(), text.as_bytes().to_vec())]), names).unwrap();
                assert_eq!(files[0].role == FileRole::Test, is_test, "{path}");
            }
        }
    }

    #[test]
    fn a_test_file_that_code_imports_is_named() {
        let texts = [
            ("app/a.py", "from tests import helpers\ndef f():\n    import tests.lazy\n"),
            ("tests/helpers.py", "import tests.deeper\n"),
            ("tests/lazy.py", "x = 1\n"),
            ("tests/deeper.py", "import tests.deepest\nimport tests.helpers\n"),
            ("tests/deepest.py", "x = 1\n"),
            ("tests/test_b.py", "import tests.apart\n"),
            ("tests/apart.py", "x = 1\n"),
            ("tests/test_a.py", "import app.a\n"),
            ("src/a.cpp", "#include \"../tests/fake.h\"\n"),
            ("tests/fake.h", "int f();\n"),
            ("tests/other.h", "int g();\n"),
            ("src/A.cs", "using N.Shared;\n"),
            ("src/B.cs", "namespace N.Shared;\n"),
            ("tests/C.cs", "namespace N.Shared;\n"),
            ("src/a.ts", "import { f } from '../tests/util';\n"),
            ("tests/util.ts", "export const f = 1;\n"),
            ("src/lazy.ts", "export const f = () => import('../tests/late');\n"),
            ("tests/late.ts", "export const f = 1;\n"),
            ("tests/b.test.ts", "const f = () => import('./never');\n"),
            ("tests/never.ts", "export const f = 1;\n"),
        ];
        let read = |(path, text): (&str, &str)| {
            let (dialect, role) = classify_source(path).unwrap();
            let mut data = text.as_bytes().to_vec();
            let source = PaddedSource::from_vec(path, dialect, role, &mut data);
            match dialect {
                D::Python2 => crate::python::extract_python_v2(&source),
                _ => crate::cfamily::extract_cfamily(&source),
            }
            .unwrap()
        };
        let sources: Sources = texts.iter().map(|(path, text)| (path.to_string(), text.as_bytes().to_vec())).collect();
        let found = resolve(&texts.map(read), &sources, &[]).unwrap().imported_tests;
        let found: Vec<&str> = found.iter().map(String::as_str).collect();
        assert_eq!(found, ["tests/deeper.py", "tests/deepest.py", "tests/fake.h", "tests/helpers.py", "tests/late.ts", "tests/lazy.py", "tests/util.ts"]);
    }
}
