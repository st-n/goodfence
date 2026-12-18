#![forbid(unsafe_code)]
//! Repository-scoped indexes. No path or content keyed resolution survives a run.
use crate::{
    facts_types::{FileFacts, FileRole, ImportFact, ImportScope, LangDialect as D},
    graph::{Reference, Rule, invalid, witnesses},
    types::FenceResult,
};
use rustc_hash::FxHashMap;
use std::collections::BTreeSet;
mod cargo;
mod unreal;
mod wgsl;
pub use unreal::unreal_inventory;
pub use wgsl::Wgsl;

mod layout;
use crate::facts_types::snapshot::LangDialect as Input;
pub use layout::*;

pub fn classify(p: &str) -> Option<(Input, FileRole)> {
    let dialect = match p.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
        "sh" | "bash" => Input::Shell,
        "ps1" | "psm1" => Input::PowerShell,
        "psd1" => return Some((Input::PowerShell, FileRole::Manifest)),
        _ => return classify_source(p).map(|(d, r)| (d.into(), r)),
    };
    let (dir, name) = split(p);
    let test = common_test_path(dir, stem(name), "");
    Some((dialect, if test { FileRole::Test } else { FileRole::Production }))
}

pub fn classify_source(p: &str) -> Option<(D, FileRole)> {
    let (dir, name) = split(p);
    if name == "Cargo.toml" {
        return Some((D::Rust, FileRole::Manifest));
    }
    let ext = name.rsplit_once('.')?.1;
    let dialect = match ext.to_ascii_lowercase().as_str() {
        "py" => D::Python2,
        "rs" => D::Rust,
        "wgsl" | "wesl" => D::Wgsl,
        "c" if ext == "c" => D::C,
        "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" => D::Cpp,
        "cs" => D::CSharp,
        "swift" => D::Swift,
        "kt" | "kts" => D::Kotlin,
        "tsx" => D::Tsx,
        "ts" | "mts" | "cts" => D::TypeScript,
        "jsx" => D::Jsx,
        "js" | "cjs" | "mjs" => D::JavaScript,
        _ => return None,
    };
    let s = stem(name);
    let test = match dialect {
        D::Python2 => {
            dir.split('/').any(|d| matches!(d, "test" | "tests"))
                || s == "conftest"
                || s.starts_with("test_")
                || s.ends_with("_test")
        }
        D::Rust => {
            dir.split('/')
                .any(|d| matches!(d, "tests" | "benches" | "examples"))
                || matches!(s, "test" | "tests")
                || s.starts_with("tests_")
                || s.ends_with("_tests")
                || s.ends_with("_test")
        }
        _ => common_test_path(dir, s, ext),
    };
    Some((dialect, if test { FileRole::Test } else { FileRole::Production }))
}

fn common_test_path(dir: &str, s: &str, ext: &str) -> bool {
            let lower = s.to_ascii_lowercase();
            dir.to_ascii_lowercase().split('/').any(|d| {
                matches!(
                    d,
                    "test" | "tests" | "__tests__" | "spec" | "benches" | "examples"
                )
            }) || lower.starts_with("test_")
                || ["_test", "_tests", ".test", ".spec"]
                    .iter()
                    .any(|x| lower.ends_with(x))
                || matches!(
                    ext,
                    "cs" | "kt" | "swift" | "cpp" | "cc" | "java" | "h" | "hpp"
                ) && (s.ends_with("Test") || s.ends_with("Tests"))
}

fn declared(f: &FileFacts, src: &str, keyword: &str) -> Option<String> {
    f.imports
        .iter()
        .find(|i| i.kind == keyword)
        .map(|i| i.raw_spec.clone())
        .or_else(|| {
            src.lines().find_map(|line| {
                line.trim_start()
                    .strip_prefix(keyword)?
                    .strip_prefix(' ')?
                    .split([' ', ';', '{', '\t'])
                    .find(|v| !v.is_empty())
                    .map(str::to_owned)
            })
        })
}
fn identify(f: &FileFacts, src: &str, paths: &BTreeSet<&str>) -> (String, Module) {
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
            node = declared(f, src, if kotlin { "package" } else { "namespace" })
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
        D::Wgsl => pkg = "wgsl:workspace".into(),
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

#[derive(Default)]
struct Index<'a> {
    paths: BTreeSet<&'a str>,
    modules: FxHashMap<(&'static str, String), Vec<&'a str>>,
    python_layers: FxHashMap<String, BTreeSet<&'a str>>,
    headers: FxHashMap<&'a str, Vec<&'a str>>,
    shader: Wgsl,
    providers: std::collections::BTreeMap<String, String>,
}
impl<'a> Index<'a> {
    fn index_python(&mut self, path: &'a str, node: &str) {
        let module = stem(path).strip_suffix("/__init__").unwrap_or(stem(path));
        for name in [
            node.to_owned(),
            module.replace('/', "."),
            module.trim_start_matches("src/").replace('/', "."),
        ] {
            self.python_layers.entry(name).or_default().insert(path);
        }
    }

    fn python_owners(&self, path: &str, spec: &str) -> Vec<String> {
        let directory = split(path).0;
        let tail = spec.trim_start_matches('.');
        let level = spec.len() - tail.len();
        let mut owners = BTreeSet::new();
        if level == 0 {
            if let Some(found) = self.python_layers.get(spec) {
                owners.extend(found.iter().map(|p| p.to_string()));
            }
            if directory.is_empty()
                || self
                    .paths
                    .contains(format!("{directory}/__init__.py").as_str())
            {
                return owners.into_iter().collect();
            }
        }
        let mut parts: Vec<_> = directory.split('/').filter(|s| !s.is_empty()).collect();
        if level > parts.len() {
            return vec![];
        }
        parts.truncate(parts.len() - level.saturating_sub(1));
        if !tail.is_empty() {
            parts.extend(tail.split('.'));
        }
        let base = parts.join("/");
        for target in [format!("{base}.py"), format!("{base}/__init__.py")] {
            if self.paths.contains(target.as_str()) {
                owners.insert(target);
            }
        }
        owners.into_iter().collect()
    }

    fn python_references(
        &self,
        f: &FileFacts,
        i: &ImportFact,
        offset: usize,
        refs: &mut Vec<Reference>,
    ) {
        let p = &f.raw_path;
        let (base, children) = if matches!(i.kind.as_str(), "from" | "py-from") {
            i.raw_spec
                .trim_start_matches("from ")
                .split_once(" import ")
                .unwrap_or((&i.raw_spec, ""))
        } else {
            (i.raw_spec.as_str(), "")
        };
        let paths = if matches!(i.scope(), ImportScope::Computed | ImportScope::UnknownFromList) {
            vec![]
        } else {
            self.python_owners(p, base)
        };
        if i.scope() == ImportScope::FromList && paths.is_empty() {
            return;
        }
        let mut r = reference(f, i, offset, paths);
        if r.external.is_some()
            && !self
                .python_owners(p, base.split('.').next().unwrap_or(""))
                .is_empty()
        {
            r.external = None;
        }
        if children.is_empty() {
            refs.push(r);
            return;
        }
        r.operand = base.into();
        let mut children_found = false;
        for child in children
            .split(',')
            .filter_map(|s| s.split_whitespace().next())
            .filter(|s| *s != "*")
        {
            let operand = format!(
                "{base}{}{child}",
                if base.ends_with('.') { "" } else { "." }
            );
            let paths = self.python_owners(p, &operand);
            if !paths.is_empty() {
                children_found = true;
                refs.push(Reference {
                    paths,
                    operand,
                    external: None,
                    ..r.clone()
                });
            } else if r.paths.is_empty() {
                refs.push(Reference {
                    operand,
                    ..r.clone()
                });
                children_found = true;
            }
        }
        if !children_found || !r.paths.is_empty() {
            refs.push(r);
        }
    }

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
    fn python(&self, p: &str, node: &str, raw: &str) -> Vec<String> {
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
        let mut paths = self.lookup("python", &name);
        for child in children
            .split(',')
            .filter_map(|c| c.split_whitespace().next())
        {
            paths.extend(self.lookup("python", &format!("{name}.{child}")));
        }
        paths.sort();
        paths.dedup();
        paths
    }
    fn resolve(&self, p: &str, (_, node): &Module, lang: &'static str, spec: &str) -> Vec<String> {
        let found = match lang {
            "python" => return self.python(p, node, spec),
            "csharp" | "kotlin" | "swift" => {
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
                    let suffix = format!("/{inc}");
                    return set
                        .iter()
                        .filter(|s| s.ends_with(&suffix))
                        .map(|s| s.to_string())
                        .collect();
                }
                result
            }
            "jsts" => self.js(p, spec),
            "wgsl" => self.shader.resolve(p, spec, &self.paths, &self.providers),
            _ => None,
        };
        found.into_iter().collect()
    }
}

// These are lexical inputs only. Imports, packages, providers and layer
// witnesses are resolved against the current inventory on every run.
pub(crate) type Offsets = std::collections::BTreeMap<String, Vec<u32>>;
pub(crate) fn lexical(f: &FileFacts, raw: &[u8]) -> (Vec<u32>, Vec<u8>) {
    let text = String::from_utf8_lossy(raw);
    let declarations = match f.dialect {
        _ if f.role == FileRole::Manifest => raw.to_vec(),
        D::Wgsl | D::Kotlin | D::CSharp => text
            .lines()
            .filter(|line| {
                let s = line.trim_start();
                s.starts_with("#define_import_path ")
                    || s.starts_with("package ")
                    || s.starts_with("namespace ")
            })
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes(),
        _ => vec![],
    };
    if f.imports.is_empty() {
        return (vec![], declarations);
    }
    let src = text.replace("\r\n", "\n").replace('\r', "\n");
    let lang = language(f.dialect);
    let mut cursor = (0u32, 0usize);
    let offsets = f
        .imports
        .iter()
        .map(|i| site_offset_cursor(i, &src, lang, &mut cursor) as u32)
        .collect();
    (offsets, declarations)
}

fn js_package_seg(s: &str) -> bool {
    let mut b = s.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

fn is_js_package_name(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix('@') {
        rest.split_once('/')
            .is_some_and(|(scope, pkg)| js_package_seg(scope) && js_package_seg(pkg))
    } else {
        js_package_seg(name)
    }
}

fn js_external(spec: &str) -> Option<String> {
    if spec.starts_with("./")
        || spec.starts_with("../")
        || matches!(spec, "." | "..")
        || spec.starts_with(['#', '/'])
        || spec.contains('!')
    {
        return None;
    }
    if let Some(rest) = spec.strip_prefix("node:") {
        let name = rest.split('/').next().unwrap_or("");
        return is_js_package_name(name).then(|| name.to_string());
    }
    let parts: Vec<&str> = spec.split('/').collect();
    let count = if spec.starts_with('@') { 2 } else { 1 };
    if parts.len() < count {
        return None;
    }
    let name = parts[..count].join("/");
    if !is_js_package_name(&name)
        || parts[count..]
            .iter()
            .any(|p| p.is_empty() || matches!(*p, "." | ".."))
    {
        return None;
    }
    Some(name)
}

fn reference(f: &FileFacts, i: &ImportFact, offset: usize, paths: Vec<String>) -> Reference {
    let lang = language(f.dialect);
    let raw = i.raw_spec.trim_matches(['"', '\'', '<', '>']);
    let relative = !i.kind.argument.is_empty() || raw.starts_with('.') || raw.starts_with("from .");
    let (form, mut proof) = match (lang, i.kind.as_str()) {
        ("python", _) if matches!(i.scope(), ImportScope::Computed | ImportScope::UnknownFromList) => ("py-load", ""),
        ("python", _) if matches!(i.scope(), ImportScope::Dynamic | ImportScope::FromList) => {
            ("py-load", if relative { "" } else { "python-import-name" })
        }
        ("python", "from" | "py-from") => {
            ("py-from", if relative { "" } else { "python-import-name" })
        }
        ("python", _) => ("py-import", "python-import-name"),
        ("jsts", "require") => ("js-load", "require"),
        ("jsts", "module.require") => ("js-load", "module.require"),
        ("jsts", "dynamic-import") => ("js-load", "import"),
        ("jsts", "import") => ("js-import", if i.is_type_only { "type-only" } else { "value" }),
        ("jsts", "export") => ("js-export", if i.is_type_only { "type-only" } else { "value" }),
        _ => (i.kind.as_str(), ""),
    };
    if lang == "jsts" && raw.starts_with("node:") {
        proof = "node-builtin";
    }
    let external = match lang {
        "python" if matches!(i.scope(), ImportScope::Computed | ImportScope::UnknownFromList) => None,
        "python" if !relative && paths.is_empty() => Some(
            raw.trim_start_matches("from ")
                .split(['.', ' '])
                .next()
                .unwrap()
                .into(),
        ),
        "jsts" if paths.is_empty() => js_external(raw),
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
        } else if form == "js-load" {
            let loader = match i.kind.as_str() {
                "dynamic-import" => "import",
                other => other,
            };
            crate::graph::ascii(&serde_json::json!([loader, raw]).to_string())
        } else {
            raw.into()
        },
        site: (i.line, offset, form.into(), proof.into()),
        paths,
        external,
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
    with_offsets(files, sources, rules, shader, &Offsets::new())
}

pub(crate) fn with_offsets(
    files: &[FileFacts],
    sources: &Sources,
    rules: &[Rule],
    shader: &Wgsl,
    offsets: &Offsets,
) -> FenceResult<Resolution> {
    let mut index = Index {
        shader: shader.clone(),
        paths: files.iter().map(|f| f.raw_path.as_str()).collect(),
        ..Index::default()
    };
    let mut out = Resolution {
        markers: unreal_inventory(sources)?,
        ..Resolution::default()
    };
    let rust_layers = rules.iter().any(|r| r.langs.iter().any(|l| l == "rust"));
    let mut refs = vec![];
    let cargo = cargo::Layout::new(files, sources, &mut out, rust_layers.then_some(&mut refs))?;
    for f in files {
        let p = f.raw_path.as_str();
        let lang = language(f.dialect);
        if f.dialect == D::Rust {
            continue;
        }
        let src = String::from_utf8_lossy(sources.get(p).map_or(&[], Vec::as_slice));
        if lang == "wgsl" {
            for name in src.lines().filter_map(|line| {
                line.trim_start()
                    .strip_prefix("#define_import_path ")?
                    .split_whitespace()
                    .next()
            }) {
                if index
                    .providers
                    .insert(name.into(), p.into())
                    .is_some_and(|v| v != p)
                {
                    return Err(invalid("conflicting oil provider"));
                }
            }
        }
        let (pkg, m) = identify(f, &src, &index.paths);
        if lang == "python" && !rules.is_empty() {
            index.index_python(p, &m.1);
        }
        if lang == "cpp" {
            index.headers.entry(split(p).1).or_default().push(p);
        }
        if lang != "python" || f.role == FileRole::Production {
            index
                .modules
                .entry((lang, m.1.clone()))
                .or_default()
                .push(p);
        }
        out.suppression_packages.insert(p.into(), pkg);
        out.modules.insert(p.into(), vec![m]);
    }
    let production: BTreeSet<_> = files
        .iter()
        .filter(|f| f.role == FileRole::Production)
        .map(|f| f.raw_path.as_str())
        .collect();
    for f in files {
        let p = &f.raw_path;
        let lang = language(f.dialect);
        if lang == "jsts" && !rules.is_empty() && !f.errors.is_empty() {
            for e in f.errors.iter().filter(|e| e.cause == "jsts-loader-syntax") {
                for rule in rules.iter().filter(|r| {
                    r.langs.iter().any(|l| l == "jsts")
                        && crate::custody::paths::matches_posix_glob(p, &r.from)
                        && !crate::custody::paths::matches_posix_glob(p, &r.except_from)
                }) {
                    out.layer_errors.entry(p.clone()).or_default().insert((
                        e.cause.clone(),
                        e.line,
                        rule.id.clone(),
                        e.detail.clone(),
                    ));
                }
            }
        }
        let sites = offsets.get(p);
        let src = if sites.is_none() && !rules.is_empty() && !f.imports.is_empty() {
            String::from_utf8_lossy(sources.get(p).map_or(&[], Vec::as_slice))
                .replace("\r\n", "\n")
                .replace('\r', "\n")
        } else {
            String::new()
        };
        if f.dialect == D::Rust {
            cargo.reduce(
                f,
                &index.paths,
                sites,
                &src,
                &mut out,
                rust_layers.then_some(&mut refs),
            )?;
            continue;
        }
        for m @ (pkg, node) in out.modules.get(p).into_iter().flatten() {
            let graph = out.packages.entry(pkg.clone()).or_default();
            if f.role == FileRole::Production {
                graph.nodes.insert(node.clone());
            }
            let mut prev_js = (0u32, 0usize);
            for (ordinal, i) in f.imports.iter().enumerate() {
                if matches!(i.kind.as_str(), "namespace" | "package" | "ue_marker") {
                    continue;
                }
                if i.raw_spec.len() > 4096 {
                    return Err(invalid("operand-byte-limit"));
                }
                let spec = i.raw_spec.trim_matches(['"', '\'', '<', '>']);
                let runtime = f.role == FileRole::Production && i.scope() == ImportScope::Module;
                let targets = if runtime || lang != "python" {
                    index.resolve(p, m, lang, spec)
                } else {
                    vec![]
                };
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
                if !rules.is_empty() {
                    let offset = sites.map_or_else(
                        || site_offset_cursor(i, &src, lang, &mut prev_js),
                        |s| s[ordinal] as usize,
                    );
                    if lang == "python" {
                        index.python_references(f, i, offset, &mut refs);
                    } else {
                        let mut r = reference(f, i, offset, targets);
                        if lang == "wgsl" {
                            r.external = shader.external(spec);
                        }
                        refs.push(r);
                    }
                }
            }
        }
    }
    out.packages.retain(|_, g| !g.nodes.is_empty());
    reduce_layers(rules, refs, &mut out)?;
    Ok(out)
}

// Owners of a single import are alternatives. A rule which forbids only
// some of them has an unresolved reference, not a definite path violation.
// Keep the normal batched graph pass for all unambiguous references.
fn reduce_layers(
    rules: &[Rule],
    mut refs: Vec<Reference>,
    out: &mut Resolution,
) -> FenceResult<()> {
    let mut alternatives = Vec::new();
    refs.retain(|r| {
        if r.paths.len() > 1 && matches!(r.lang.as_str(), "rust" | "python") {
            alternatives.push(r.clone());
            false
        } else {
            true
        }
    });
    (out.layers, out.evidence) = witnesses(rules, &refs)?;
    let mut count: usize = out.layers.values().map(BTreeSet::len).sum();
    for r in alternatives {
        let (_, details) = witnesses(rules, std::slice::from_ref(&r))?;
        let mut hits = FxHashMap::default();
        for key in details.keys() {
            *hits.entry(key.rule.clone()).or_insert(0) += 1;
        }
        for (mut key, detail) in details {
            if hits[&key.rule] < r.paths.len() {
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
                    external,
                    dev: false,
                });
            }
        }
    }
    if !refs.is_empty() {
        let (layers, evidence) = witnesses(rules, &refs)?;
        out.layers.extend(layers);
        out.evidence.extend(evidence);
        if out.layers.values().map(BTreeSet::len).sum::<usize>() > 1_000_000 {
            return Err(invalid("edge-site-limit"));
        }
    }
    Ok(())
}
