//! The folders that one compiler call searches. An option that could change them goes to a person by its
//! name, and so does one that is not known here.
use super::{
    folders::{Folders, MAX_PATH, Stop, accept, ensure, has_drive, known},
    windows,
};
use crate::{custody::paths::fold_key, graph::sha256, resolvers::ctx::Listing, verbs::cpp_import::profiles::Chain};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    slice::Iter,
};

pub const MAX_WORDS: usize = 4096;
/// As many as the policy takes in one list.
const MAX_ROOTS: usize = 256;
const MAX_EXAMPLES: usize = 16;
const MAX_FORCED: u32 = 4;

/// In the order of [`Chain`].
const SEARCH: [&str; 3] = ["-iquote", "-I", "-isystem"];
const SYSTEM: usize = 2;
const COMPILERS: [&str; 6] = ["cc", "c++", "gcc", "g++", "clang", "clang++"];
/// The manuals of GCC and Clang give each group of options its own beginning. Warnings, the language and its code,
/// optimization, debugging, the machine and libraries: none of these says where a header lies. `-m32` takes other
/// folders of the compiler itself, but none of the repository.
const GROUPS: [&str; 8] = ["-W", "-f", "-O", "-g", "-m", "-l", "-L", "-R"];
/// What the manuals say about headers all the same, under the beginning of such a group: words for the preprocessor,
/// modules that stand for a header, plugins that can do anything, the search as `cl` does it, another GCC, and folders of
/// files that `#embed` takes.
const HEADERS: [&str; 15] = [
    "-Wp,", "-fmodule", "-fcxx-modules", "-fimplicit-module", "-fbuiltin-module", "-fsystem-module", "-fprebuilt-",
    "-fplugin", "-fpass-plugin", "-fms-compatibility", "-foffload-via-llvm", "-gcc-", "-module-", "-mzos-sys-include",
    "-fembed-dir",
];
/// Options of the call, of its output and of the linker, which have no common beginning.
const WORDS: [&str; 34] = [
    "-c", "-S", "-E", "-P", "-C", "-CC", "-H", "-v", "-w", "-s", "-p", "-pg", "-pipe", "-pthread", "-pie", "-no-pie", "-static",
    "-static-libgcc", "-static-libstdc++", "-shared", "-shared-libgcc", "-rdynamic", "-pedantic", "-pedantic-errors", "-ansi",
    "-trigraphs", "-save-temps", "-M", "-MM", "-MD", "-MMD", "-MP", "-MG", "-Qunused-arguments",
];
/// The same with an operand in the next word.
const WITH_OPERAND: [&str; 13] = [
    "-l", "-L", "-T", "-u", "-z", "-Xlinker", "-Xassembler", "-aux-info", "--param", "-mllvm", "-dumpbase", "-dumpdir", "-MJ",
];
const C_STANDARDS: [&str; 8] = ["89", "90", "99", "11", "17", "18", "2x", "23"];
const CPP_STANDARDS: [&str; 11] = ["98", "03", "11", "14", "17", "20", "2a", "23", "2b", "26", "2c"];

/// What the import saw, for its report. Names from outside the repository stay out of it.
#[derive(Default)]
pub struct Tally {
    pub counts: BTreeMap<&'static str, u32>,
    examples: BTreeMap<&'static str, BTreeSet<String>>,
}

impl Tally {
    pub fn count(&mut self, what: &'static str) {
        *self.counts.entry(what).or_default() += 1;
    }

    /// Counts a path of the build machine and keeps its digest: the smallest ones, so the order of the rows is all the same.
    fn note(&mut self, what: &'static str, host: &str) {
        self.count(what);
        let examples = self.examples.entry(what).or_default();
        examples.insert(sha256(host.as_bytes())[..20].to_owned());
        if examples.len() > MAX_EXAMPLES {
            examples.pop_last();
        }
    }

    pub fn examples(&self) -> Vec<(String, String)> {
        let pairs = self.examples.iter().flat_map(|(what, digests)| digests.iter().map(|digest| ((*what).to_owned(), digest.clone())));
        pairs.collect()
    }
}

/// The headers that Unreal puts before each file. They lie in the folder of the build, which the repository leaves out.
pub struct ForcedHeaders {
    /// Every name in the repository, folded: a header of this name could be meant instead.
    names: HashSet<String>,
    /// Where the build of each project and plugin writes.
    build_folders: Vec<String>,
}

impl ForcedHeaders {
    pub fn new(listing: &Listing) -> Self {
        let paths = listing.files.keys().chain(&listing.dirs).chain(listing.blocked.keys());
        let names = paths.map(|path| fold_key(path.rsplit('/').next().unwrap_or(path))).collect();
        let build_folder = |path: &String| {
            let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
            let named = |ending: &str| name.len() > ending.len() && name.ends_with(ending);
            let plugin = folder.strip_prefix("Plugins/").is_some_and(|rest| !rest.is_empty()) && named(".uplugin");
            let project = folder.is_empty() && named(".uproject");
            (project || plugin).then(|| format!("{folder}{}Intermediate/Build/", if project { "" } else { "/" }))
        };
        Self { names, build_folders: listing.files.keys().filter_map(build_folder).collect() }
    }

    fn is_name(&self, name: &str) -> bool {
        let middle = name.strip_prefix("Definitions.").or_else(|| name.strip_prefix("SharedPCH."));
        let middle = middle.and_then(|rest| rest.strip_suffix(".h")).unwrap_or_default();
        let plain = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-');
        !middle.is_empty() && middle.bytes().all(plain) && !self.names.contains(&fold_key(name))
    }

    fn is_built(&self, path: &str) -> bool {
        self.build_folders.iter().any(|folder| path.starts_with(folder))
    }
}

/// Splits a command line where every shell agrees on the result. Anything that a shell would replace is refused.
pub fn split(line: &str) -> Result<Vec<String>, Stop> {
    let (mut words, mut word, mut quote) = (Vec::new(), None::<String>, None);
    for c in line.chars() {
        accept(!matches!(c, '\\' | '$' | '`') && (quote.is_some() || !";|&<>()*?[]{}!#~".contains(c)), "shell")?;
        if quote.is_none() && c == ' ' {
            words.extend(word.take());
            ensure(words.len() <= MAX_WORDS, "too many words in one command")?;
            continue;
        }
        let word = word.get_or_insert_default();
        match quote {
            Some(open) if open == c => quote = None,
            None if matches!(c, '"' | '\'') => quote = Some(c),
            _ => word.push(c),
        }
    }
    accept(quote.is_none(), "shell")?;
    words.extend(word);
    ensure(words.len() <= MAX_WORDS, "too many words in one command")?;
    Ok(words)
}

/// The value of an option: attached to it or the next word.
fn operand<'a>(attached: &'a str, rest: &mut Iter<'a, String>) -> &'a str {
    if attached.is_empty() { rest.next().map_or("", String::as_str) } else { attached }
}

/// Whether `value` is empty or starts like an option, a file of options or a folder of the SDK.
fn is_doubtful(value: &str) -> bool {
    value.is_empty() || value.starts_with(['-', '@', '='])
}

fn is_identifier(name: &str) -> bool {
    !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) && name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

/// Numbers with dots between them.
fn is_version(text: &str) -> bool {
    text.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn is_compiler(program: &str) -> bool {
    let assigns = program.split_once('=').is_some_and(|(name, _)| is_identifier(name));
    let name = program.rsplit('/').next().unwrap_or(program);
    let (tool, version) = name.split_once('-').map_or((name, None), |(tool, version)| (tool, Some(version)));
    !(assigns || program.starts_with('-') || program.starts_with("//") || has_drive(program))
        && COMPILERS.contains(&tool)
        && version.is_none_or(is_version)
}

fn is_standard(dialect: &str, name: &str) -> bool {
    let Some(rest) = name.strip_prefix("gnu").or_else(|| name.strip_prefix('c')) else { return false };
    if dialect == "c" { C_STANDARDS.contains(&rest) } else { rest.strip_prefix("++").is_some_and(|year| CPP_STANDARDS.contains(&year)) }
}

fn leaves_search_alone(word: &str) -> bool {
    let begins = |with: &[&str]| with.iter().any(|begin| word.starts_with(begin));
    begins(&GROUPS) && (!begins(&HEADERS) || word.starts_with("-fno-")) || word.starts_with("--param=")
}

/// Reads the words of one call that compiles `source` in the folder `cwd`, both on the build machine.
pub fn search_folders(
    words: &[String], cwd: &str, source: &str, folders: &Folders<'_>, forced: Option<&ForcedHeaders>, tally: &mut Tally,
) -> Result<Chain, Stop> {
    ensure(words.len() <= MAX_WORDS, "too many words in one command")?;
    // The file could name more folders. It is not opened: what a row names is only text.
    accept(!words.iter().any(|word| word.starts_with('@')), "response-file")?;
    let expands = |word: &String| word.contains(['$', '`']) || !folders.on_windows && word.contains('\\');
    accept(!words.iter().any(expands), "expansion")?;
    let (program, rest) = words.split_first().ok_or(Stop::Manual("expansion"))?;
    ensure(program.len() <= MAX_PATH, "a path that is too long")?;
    if program.contains('/') || folders.on_windows && program.contains('\\') {
        folders.resolve(cwd, program)?;
    }
    let program = if folders.on_windows { windows::program(program) } else { program.clone() };
    let is_cl = folders.on_windows && matches!(program.as_str(), "cl" | "clang-cl");
    // `CLANG_~1` is a short name of `clang++`, but only the disk knows that.
    let why = if folders.has_short_name(&program) { "short-name" } else { "driver" };
    accept(is_cl || is_compiler(&program), why)?;
    let translated = if is_cl { windows::as_gcc(rest)? } else { Vec::new() };
    let rest = if is_cl { &translated } else { rest };
    let dialect = if source.ends_with(".c") { "c" } else { "c++" };
    let mut chain = Chain::default();
    let mut kinds = HashMap::<String, usize>::new();
    let (mut sdk, mut left_out, mut found, mut forced_count) = (false, false, false, 0);
    let mut rest = rest.iter();
    while let Some(word) = rest.next() {
        let word = word.as_str();
        if WORDS.contains(&word) {
            continue;
        }
        if let Some((kind, attached)) = SEARCH.iter().enumerate().find_map(|(kind, option)| Some((kind, word.strip_prefix(option)?))) {
            let value = operand(attached, &mut rest);
            accept(!is_doubtful(value), "search")?;
            let place = folders.resolve(cwd, value)?;
            let Some(root) = place.repo else {
                let outside = kind == SYSTEM && folders.is_absolute(value) && !folders.holds_repository(&place.host);
                accept(outside, "external-root")?;
                accept(!folders.has_short_name(&place.host), "short-name")?;
                left_out = true;
                tally.note("host-system", &place.host);
                continue;
            };
            // The folder that was left out comes first, so a header of this one could be hidden behind it.
            accept(kind != SYSTEM || !left_out, "shadowed-system")?;
            accept(folders.is_root(&root), "missing-root")?;
            match kinds.get(&root) {
                Some(&known) => {
                    accept(known == kind, "cross-category")?;
                    tally.count("repeated-root");
                }
                None => {
                    chain[kind].push(root.clone());
                    kinds.insert(root, kind);
                }
            }
        } else if matches!(word, "-isysroot" | "--sysroot") || word.starts_with("-isysroot/") || word.starts_with("--sysroot=/") {
            let value = operand(word.find('/').map_or("", |at| &word[at..]), &mut rest);
            accept(!sdk && value.starts_with('/'), "sdk")?;
            let place = folders.resolve(cwd, value)?;
            accept(place.repo.is_none(), "sdk")?;
            sdk = true;
            tally.note("host-sdk", &place.host);
        } else if word == "-o" || ["-MF", "-MT", "-MQ"].iter().any(|option| word.starts_with(option)) {
            let value = operand(word.get(3..).unwrap_or_default(), &mut rest);
            known(!is_doubtful(value) && !value.starts_with("//") && (folders.on_windows || !has_drive(value)), word)?;
            ensure(value.len() <= MAX_PATH, "a path that is too long")?;
        } else if word.starts_with("-D") || word.starts_with("-U") {
            let value = operand(&word[2..], &mut rest);
            let (name, text) = value.split_once('=').map_or((value, None), |(name, text)| (name, Some(text)));
            known(is_identifier(name) && (word.starts_with("-D") || text.is_none()), word)?;
            tally.count("definition");
        } else if word == "-x" {
            accept(operand("", &mut rest) == dialect, "dialect")?;
        } else if let Some(standard) = word.strip_prefix("-std=") {
            accept(is_standard(dialect, standard), "dialect")?;
        } else if folders.on_windows && word == "-Xclang" {
            // CMake gives both to each file: the library of the runtime and the kind of debug information.
            let value = operand("", &mut rest);
            known(value == "-gcodeview" || value.starts_with("--dependent-lib="), &format!("{word} {value}"))?;
        } else if word == "-arch" {
            let value = operand("", &mut rest);
            known(matches!(value, "arm64" | "x86_64"), &format!("{word} {value}"))?;
            tally.count("arch");
        } else if let Some(version) = word.strip_prefix("-mmacosx-version-min=") {
            known(is_version(version) && version.split('.').count() <= 3, word)?;
            tally.count("macos-min");
        } else if let Some(forced) = forced.filter(|_| word == "-include") {
            let value = operand("", &mut rest);
            forced_count += 1;
            let name = value.rsplit('/').next().unwrap_or(value);
            let plain = !value.starts_with(['-', '=']) && value.split('/').all(|part| part != "..");
            accept(forced_count <= MAX_FORCED && plain && forced.is_name(name), "forced-header")?;
            let place = folders.resolve(cwd, value)?;
            let known = place.repo.as_ref().map_or(value.starts_with('/'), |path| forced.is_built(path));
            accept(known, "forced-header")?;
            tally.note("forced-header", &place.host);
        } else if WITH_OPERAND.contains(&word) {
            known(rest.next().is_some(), word)?;
        } else if !leaves_search_alone(word) {
            let next = if word.starts_with("-X") { operand("", &mut rest) } else { "" };
            known(!word.starts_with('-'), format!("{word} {next}").trim_end())?;
            accept(!found && folders.resolve(cwd, word)?.host == source, "second-file")?;
            found = true;
        }
    }
    accept(found, "missing-source")?;
    accept(chain.iter().all(|roots| roots.len() <= MAX_ROOTS), "root-limit")?;
    Ok(chain)
}
