//! The order in which files arrive says nothing about them, so it must not change what an import leads to. A resolver
//! asks for files through its context alone, else a tree that is on no disk would get another answer.

use crate::corpus::{self, Body, Item};
use crate::verdict::Verdict;
use goodfence_native::authority::Config;
use goodfence_native::cfamily::extract::extract_cfamily;
use goodfence_native::check::reduce;
use goodfence_native::facts_types::{FileFacts, LangDialect, PaddedSource};
use goodfence_native::law::policy2;
use goodfence_native::python::extract_python_v2;
use goodfence_native::resolvers::{Resolution, Sources, classify_source, language};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;

fn sources(item: &Item) -> Sources {
    let tree = match &item.body {
        Body::Case(case) => &case.worktree,
        Body::Source(source) => &source.files,
    };
    let files = tree.iter().filter(|(_, entry)| entry.mode.starts_with("100"));
    files.map(|(path, entry)| (path.clone(), entry.data.clone())).collect()
}

/// `None` for a file that this program does not take, as `check` leaves it out.
fn facts(path: &str, raw: &[u8], cfg: &Config) -> Option<FileFacts> {
    let (dialect, role) = classify_source(path)?;
    if !cfg.languages().contains(language(dialect)) || !cfg.includes(path) {
        return None;
    }
    let mut data = raw.to_vec();
    let source = PaddedSource::from_vec(path, dialect, role, &mut data);
    let read = if dialect == LangDialect::Python2 { extract_python_v2(&source) } else { extract_cfamily(&source) };
    read.ok()
}

/// Everything that rules, cycles and reports take from the imports.
fn told(out: &Resolution) -> String {
    format!(
        "{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}\n{:?}",
        out.layers, out.evidence, out.layer_errors, out.packages, out.cross, out.modules, out.roles, out.counts
    )
}

fn resolved(files: Vec<FileFacts>, data: &Sources, cfg: &Config) -> String {
    match reduce(files, data, cfg, None) {
        Ok(scan) => told(&scan.resolution),
        Err(refusal) => refusal.to_string(),
    }
}

/// Other orders of the same files: backwards, and two that depend on the names alone.
fn orders(files: &[FileFacts]) -> [Vec<FileFacts>; 3] {
    let shuffled = |salt: u8| {
        let mut files = files.to_vec();
        files.sort_by_key(|f| Sha256::new().chain_update([salt]).chain_update(&f.raw_path).finalize().to_vec());
        files
    };
    [files.iter().rev().cloned().collect(), shuffled(1), shuffled(2)]
}

type Resolver = dyn Fn(Vec<FileFacts>, &Sources, &Config) -> String + Sync;

/// `None` if the policy is not for this program or there is only one file.
fn is_steady(item: &Item, resolve: &Resolver) -> Option<bool> {
    let data = sources(item);
    let cfg = policy2::read(&data).ok()??.config;
    let files: Vec<FileFacts> = data.iter().filter_map(|(path, raw)| facts(path, raw, &cfg)).collect();
    if files.len() < 2 {
        return None;
    }
    let sorted = resolve(files.clone(), &data, &cfg);
    Some(orders(&files).into_iter().all(|files| resolve(files, &data, &cfg) == sorted))
}

fn prove(items: &[Item], resolve: &Resolver) -> Verdict {
    let one = |item: &Item| {
        let mut verdict = Verdict::default();
        match is_steady(item, resolve) {
            Some(true) => verdict.good(),
            Some(false) => verdict.red(format!("{}: another order of the files, another answer", item.place())),
            None => {}
        }
        verdict
    };
    let judged = corpus::each(items, one);
    let compared = items.iter().zip(&judged).filter(|(_, one)| one.good + one.red.len() > 0);
    let compared: BTreeSet<&String> = compared.map(|(item, _)| &item.file).collect();
    let files: BTreeSet<&String> = items.iter().map(|item| &item.file).filter(|file| file.ends_with("-imports.txt")).collect();
    let mut verdict: Verdict = judged.into_iter().collect();
    for file in files.difference(&compared) {
        verdict.open(format!("{file}: no two files could be put in another order"));
    }
    verdict
}

#[test]
fn order_of_files_changes_nothing() {
    let verdict = prove(&corpus::items(""), &resolved);
    assert!(verdict.good + verdict.red.len() > 400, "only {} trees were compared", verdict.good);
    verdict.settle("order");
}

/// A resolver for which the first file wins is noticed.
#[test]
fn order_notices_a_first_file_that_wins() {
    let first = |files: Vec<FileFacts>, data: &Sources, cfg: &Config| {
        let first = files.first().map(|f| f.raw_path.clone());
        format!("{first:?} {}", resolved(files, data, cfg))
    };
    let items = corpus::items("jsts-imports.txt");
    let verdict = prove(&items, &first);
    assert!(verdict.good == 0 && !verdict.red.is_empty(), "{} trees hide it", verdict.good);
    let single: Vec<Item> = items.into_iter().filter(|item| sources(item).len() < 2).take(1).collect();
    assert_eq!(prove(&single, &resolved).open.len(), single.len(), "a language of which nothing was compared");
}

/// Words that reach the disk, the environment or another program. A path alone is enough: `exists()` asks the disk.
const OUTSIDE: [&str; 20] = [
    "std::fs", "fs::", "File::open", "std::env", "env::", "std::process", "Command::", "std::net", "path::Path", "Path::",
    ".exists()", ".try_exists()", ".is_file()", ".is_dir()", ".is_symlink()", ".metadata()", ".symlink_metadata()",
    ".read_dir()", ".read_link()", ".canonicalize()",
];

/// The lines of the product code in a file that reach past the context. Its tests may do what they want.
fn reaches_out(code: &str) -> Vec<String> {
    let mut parts = code.split("#[cfg(test)]\nmod ");
    let mut product = parts.next().unwrap_or(code).to_owned();
    for part in parts {
        // The tests stand in a file of their own, or in a block up to the first brace at the start of a line.
        let is_file = part.lines().next().is_some_and(|line| line.ends_with(';'));
        product += part.split_once(if is_file { "\n" } else { "\n}\n" }).map_or("", |(_, rest)| rest);
    }
    let is_code = |line: &&str| !line.trim_start().starts_with("//") && OUTSIDE.iter().any(|word| line.contains(word));
    product.lines().filter(is_code).map(|line| line.trim().to_owned()).collect()
}

fn read_folder(folder: &Path, files: &mut BTreeSet<std::path::PathBuf>) {
    for entry in std::fs::read_dir(folder).expect("the sources") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            read_folder(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") && path.file_stem().is_some_and(|name| name != "tests") {
            files.insert(path);
        }
    }
}

#[test]
fn no_resolver_reads_the_disk() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/resolvers");
    let mut files = BTreeSet::new();
    read_folder(&root, &mut files);
    assert!(files.len() > 10, "the resolvers are not in {}", root.display());
    let mut verdict = Verdict::default();
    for file in &files {
        match reaches_out(&std::fs::read_to_string(file).expect("UTF-8")).first() {
            Some(line) => verdict.red(format!("{}: {line}", file.display())),
            None => verdict.good(),
        }
    }
    verdict.settle("no disk below resolvers");
    let code = "// std::fs\nlet a = std::fs::read(p);\n#[cfg(test)]\nmod tests { use std::fs; }\n";
    assert_eq!(reaches_out(code), ["let a = std::fs::read(p);"]);
    for asks in ["Path::new(p).exists()", ".is_file()", "env::args()", "let p = std::path::PathBuf::from(p);"] {
        assert_eq!(reaches_out(&format!("#[cfg(test)]\nmod tests;\n{asks}\n")), [asks]);
        assert_eq!(reaches_out(&format!("#[cfg(test)]\nmod tests {{\n    fs::read(p);\n}}\n{asks}\n")), [asks]);
    }
}
