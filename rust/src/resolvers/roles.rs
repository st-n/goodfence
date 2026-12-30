//! Roles that a path alone cannot decide: Cargo lists its targets, and a name such as `runTest.ts`
//! stands for tests only if the file calls a test function.
use super::{cargo::{compiled_files, layer_roots}, layout::*};
use crate::cfamily::extract::CALLS_TESTS;
use crate::facts_types::{FileFacts, FileRole, ImportScope, LangDialect as D};
use crate::types::FenceResult;
use std::collections::{BTreeMap, BTreeSet};

/// Which names say that a file is a test. A policy with `schema = 1` stores numbers that were counted with the short list,
/// so with another one they would no longer fit.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TestNames {
    Schema1,
    All,
}

fn in_test_folder(dir: &str) -> bool {
    dir.split('/').any(|d| matches!(d, "tests" | "benches" | "examples"))
}

fn placed_like_rust_test(path: &str) -> bool {
    let (dir, name) = split(path);
    let s = stem(name);
    in_test_folder(dir) || matches!(s, "test" | "tests") || s.starts_with("tests_") || s.ends_with("_tests") || s.ends_with("_test")
}

fn named_like_script_test(path: &str, names: TestNames) -> bool {
    let name = split(path).1;
    let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext).to_ascii_lowercase();
    let is_script = matches!(&*ext, "js" | "ts") || names == TestNames::All && matches!(&*ext, "jsx" | "cjs" | "mjs" | "tsx" | "cts" | "mts");
    is_script && (stem(name).ends_with("Test") || stem(name).ends_with("Tests"))
}

/// Code gets there only by an import, which makes it code again. In the other languages a program uses a file without
/// naming it, so a name like that of a test says nothing.
fn is_python_aside(path: &str) -> bool {
    split(path).0.split('/').any(|d| matches!(d, "benches" | "benchmarks" | "examples"))
}

/// A test may have any length. Where a program uses a file without naming it, only a folder says that it is a test.
pub(crate) fn may_be_long(file: &FileFacts) -> bool {
    let is_named = !matches!(file.dialect, D::C | D::Cpp | D::CSharp | D::Kotlin | D::Swift);
    file.role == FileRole::Test && (is_named || in_any_test_folder(split(&file.raw_path).0))
}

/// What a test file keeps: its skips and its imports, which only layer rules look at.
fn make_test(f: &mut FileFacts) {
    f.role = FileRole::Test;
    f.token_count = 0;
    f.bodies = Vec::new();
    f.directives.retain(|d| d.kind != "suppression");
    for import in &mut f.imports {
        if import.kind.scope == ImportScope::Module {
            import.kind.scope = ImportScope::Test;
        }
    }
}

/// The files that the libraries, programs and build scripts of all packages compile, and the files of tests: the roots of
/// the test targets, as Cargo lists or discovers them, and the modules that only a `#[cfg(test)]` names.
fn cargo_targets(files: &[FileFacts], data: &Sources) -> FenceResult<[BTreeSet<String>; 2]> {
    let mut targets = [BTreeSet::new(), BTreeSet::new()];
    let sources: BTreeMap<&str, &FileFacts> = files
        .iter()
        .filter(|f| f.dialect == D::Rust && f.role != FileRole::Manifest)
        .map(|f| (f.raw_path.as_str(), f))
        .collect();
    if sources.is_empty() {
        return Ok(targets);
    }
    // Such a file, or one that nobody has read, can take a module of the tests into the program. Then a `#[cfg(test)]` says
    // nothing.
    let mut for_tests = Vec::new();
    let mut is_open = sources.values().any(|file| file.names.is_open);
    for (path, raw) in data.iter().filter(|(path, _)| split(path).1 == "Cargo.toml") {
        // A manifest that cannot be read is an error of the graph, which names it.
        let Some(doc) = str::from_utf8(raw).ok().and_then(|text| toml::from_str::<toml::Table>(text).ok()) else {
            continue;
        };
        let Some(package) = doc.get("package").or_else(|| doc.get("project")) else { continue };
        let dir = split(path).0;
        for (tag, root) in layer_roots(dir, &doc, package, &sources) {
            let kind = tag[dir.len() + 2..].split('/').next().unwrap_or_default();
            if matches!(kind, "test" | "bench" | "example") {
                for_tests.extend(compiled_files(&sources, &root, true)?.0);
                targets[1].insert(root);
            } else if !in_test_folder(dir) {
                // A package among the tests or examples of another one only serves them.
                let (files, missing, has_more) = compiled_files(&sources, &root, false)?;
                targets[0].extend(files);
                is_open |= missing > 0;
                if has_more {
                    for_tests.extend(compiled_files(&sources, &root, true)?.0);
                }
            }
        }
    }
    if !is_open {
        targets[1].extend(for_tests);
    }
    Ok(targets)
}

pub(crate) fn settle_roles(files: &mut [FileFacts], data: &Sources, names: TestNames) -> FenceResult<()> {
    let [production, tests] = cargo_targets(files, data)?;
    for f in files.iter_mut().filter(|f| f.role == FileRole::Production) {
        let notes = f.directives.len();
        f.directives.retain(|d| d.kind != CALLS_TESTS);
        let calls_tests = f.directives.len() < notes;
        let path = f.raw_path.as_str();
        let test = match f.dialect {
            D::Rust => !production.contains(path) && (tests.contains(path) || placed_like_rust_test(path)),
            D::Python2 => names == TestNames::All && is_python_aside(path),
            _ => calls_tests && named_like_script_test(path, names),
        };
        if test {
            make_test(f);
        }
    }
    Ok(())
}
