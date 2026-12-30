//! Gives the files, folders and declarations of a recorded case other names. The case says the same as before.

use crate::case::{Case, Commit, Entry, Run, Source, Tree};
use crate::corpus::{Body, Item};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Words that a language, a build tool or this program knows. A file or a function with such a name keeps it.
const KNOWN: &str = "
    abstract actual alias all and any apps arg args as assert asserts async at auto await base baseline bash bat bench
    benches bin bool boolean bootstrap break build builtin by byte c call cargo case catch cc cfg cginc char check
    checks circleci cjs class cls cmd cmp code codex compute concept config conftest const constexpr constructor
    continue cpp create crate cs csproj css csx cts ctx cxx cycle cycles d debug def default define defined del delete
    dep deps describe detach dev disable disabled dist do doc docs double dyn dynamic edge edges editor elif else empty
    enable enabled end endif engine enum env error eval examples exception exec exempt exit expect export extend extends
    extern f fail failed fails false file files final finally first fixture fixtures float fn for forbid foreach from fs
    full fun func function functions fxh gd gdshader gdshaderinc gen generated get git github gitlab go goodfence group
    h has headers hh hlsl hlsli hook hooks hpp html http https husky hxx i id if ignore ignored impl implementation
    implements import imports in include includes index inherits init inline input instance int interface internal into
    invoke ios is it itself ixx java javascript jest job jobs js json jsx jsonc jupyter just key kotlin kt kts lambda
    layer layers let lib library limit line lines link lint list load lock lockfile loop m macro main make manifest map
    match math md member members method mjs mocha mock mod mode module modules move mts mut name namespace namespaces
    native new next node none not notebook null number object of on only op open operator option optional or os oracle
    out override package packages pad params parametrize part partial pass patch path paths pip plugin plugins pnpm
    posix pragma present print private proc profile project protected provide ps psd psm pub public push py pyi
    pyproject pytest python quote raise raises react readonly record ref register release report require requires result
    return returns root rs rule rules run runs runtime rust s scope script scripts sealed search self selftest set setup
    sh sha shader shadow shell signed site size sizeof skip skipif skipped skips slow some source sources spec src st
    state static status std step steps stop str strict string struct sub submodule super suppression suppressions swift
    switch symbol sys system t tables target td template test testcase tests teardown text then this throw throws time
    to todo toml topic trait true try ts tsconfig tsx txt type typedef typename types typescript u uht uint undefined
    union unit unittest unity unreal unresolved unsafe unsigned uplugin uproject use usf ush using uv val value values
    var vec vendor virtual visible vitest void volatile w wasm wesl wgsl where while win with workflow workflows
    workspace x xfail xml xor y yaml yarn yield yml z zsh";
/// The word behind one of these is the name of something that the file declares.
const DECLARES: [&str; 21] = [
    "class", "const", "def", "define", "define_import_path", "enum", "fn", "fun", "func", "function", "interface", "let", "mod",
    "module", "namespace", "package", "static", "struct", "trait", "type", "var",
];
/// The names in these folders mean something to a tool.
const FIXED: [&str; 5] = [".goodfence", ".github", ".git", ".cargo", ".claude"];

/// Calls `take` for each word of a text, with its place. `parse_HTTPFile2` has the words `parse`, `HTTP` and `File`.
/// The letter behind a backslash belongs to an escape and to no word.
fn words<'a>(text: &'a str, mut take: impl FnMut(usize, &'a str)) {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\' {
            at += 2;
            continue;
        }
        let start = at;
        while bytes.get(at).is_some_and(u8::is_ascii_uppercase) {
            at += 1;
        }
        let small = bytes.get(at).is_some_and(u8::is_ascii_lowercase);
        if small && at - start > 1 {
            // The last capital letter begins the next word.
            at -= 1;
        } else {
            while bytes.get(at).is_some_and(u8::is_ascii_lowercase) {
                at += 1;
            }
        }
        if at == start {
            at += 1;
        } else {
            take(start, &text[start..at]);
        }
    }
}

/// The new name of each word, both in small letters.
#[derive(Clone, Default)]
pub struct Names(pub BTreeMap<String, String>);

impl Names {
    pub fn text(&self, text: &str) -> String {
        let (mut out, mut done) = (String::with_capacity(text.len()), 0);
        words(text, |start, word| {
            let Some(new) = self.0.get(&word.to_ascii_lowercase()) else { return };
            out += &text[done..start];
            let is_loud = |i: usize| word.as_bytes().get(i).or(word.as_bytes().last()).is_some_and(u8::is_ascii_uppercase);
            // `A` is both a capitalised and a loud word; as a name it is written like `App`.
            let one = word.len() == 1;
            let cased = |(i, c): (usize, char)| if is_loud(i) && !(one && i > 0) { c.to_ascii_uppercase() } else { c };
            out.extend(new.chars().enumerate().map(cased));
            done = start + word.len();
        });
        out + &text[done..]
    }

    fn bytes(&self, data: &mut Vec<u8>) {
        if let Ok(text) = str::from_utf8(data) {
            *data = self.text(text).into_bytes();
        }
    }

    fn tree(&self, tree: &Tree) -> Tree {
        let renamed = |(path, entry): (&String, &Entry)| {
            let mut entry = entry.clone();
            if entry.mode != "160000" {
                self.bytes(&mut entry.data);
            }
            (self.text(path), entry)
        };
        tree.iter().map(renamed).collect()
    }

    pub fn run(&self, run: &Run) -> Run {
        let args = run.args.iter().map(|arg| self.text(arg)).collect();
        Run { args, label: run.label.clone(), answer: run.answer.clone(), ..*run }
    }

    /// The item with the new names. Its answers stay the recorded ones.
    pub fn apply(&self, item: &Item) -> Item {
        let body = match &item.body {
            Body::Source(source) => Body::Source(Source {
                file: source.file.clone(),
                title: source.title.clone(),
                files: self.tree(&source.files),
                run: self.run(&source.run),
            }),
            Body::Case(case) => Body::Case(Box::new(Case {
                file: case.file.clone(),
                title: case.title.clone(),
                sha256: case.sha256,
                place: case.place,
                commits: case.commits.iter().map(|commit| self.commit(commit)).collect(),
                head: case.head.clone(),
                symbolic: case.symbolic.clone(),
                index: case.index.as_ref().map(|tree| self.tree(tree)),
                worktree: self.tree(&case.worktree),
                config: case.config.clone(),
                inside_git: case.inside_git.clone(),
                outside: self.tree(&case.outside),
                runs: case.runs.iter().map(|run| self.run(run)).collect(),
            })),
        };
        Item { folder: item.folder, file: item.file.clone(), body }
    }

    fn commit(&self, commit: &Commit) -> Commit {
        Commit { parents: commit.parents.clone(), refs: commit.refs.clone(), tree: self.tree(&commit.tree) }
    }

    /// The same names without some of them.
    pub fn without(&self, kept: &BTreeSet<String>) -> Self {
        Names(self.0.iter().filter(|(old, _)| !kept.contains(*old)).map(|(old, new)| (old.clone(), new.clone())).collect())
    }
}

/// Words for the files and declarations of a case that nobody but the case knows.
fn own_words(item: &Item) -> BTreeSet<String> {
    let mut own = BTreeSet::new();
    let mut add = |text: &str| words(text, |_, word| _ = own.insert(word.to_ascii_lowercase()));
    let mut stored = BTreeSet::new();
    for (path, entry) in item.trees().into_iter().flatten() {
        if FIXED.contains(&path.split('/').next().unwrap_or("")) {
            // The name of a stored clone family is a digest of its members, so these names have to stay.
            let text = str::from_utf8(&entry.data).ok().filter(|text| text.contains("\"cf-"));
            text.into_iter().for_each(|text| words(text, |_, word| _ = stored.insert(word.to_ascii_lowercase())));
            continue;
        }
        path.split('/').for_each(|part| add(part.split('.').next().unwrap_or("")));
        let Ok(text) = str::from_utf8(&entry.data) else { continue };
        let mut before = "";
        for word in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|word| !word.is_empty()) {
            if DECLARES.contains(&before) {
                add(word);
            }
            before = word;
        }
    }
    // Words of the answer that do not come from the repository.
    let answers = item.runs().iter().flat_map(|run| &run.answer);
    let rules = answers.filter_map(|line| line.split(' ').find(|word| word.starts_with("goodfence-")));
    rules.for_each(|rule| words(rule, |_, word| _ = own.remove(word)));
    KNOWN.split_whitespace().for_each(|word| _ = own.remove(word));
    &own - &stored
}

/// Names from a secret seed. They sort like the old ones, because some answers begin with the first of several files.
pub fn names(seed: &str, item: &Item) -> Names {
    let own = own_words(item);
    let mut taken: BTreeSet<String> = KNOWN.split_whitespace().map(str::to_owned).collect();
    for (path, entry) in item.trees().into_iter().flatten() {
        for text in [path.as_str(), &String::from_utf8_lossy(&entry.data)] {
            words(text, |_, word| _ = taken.insert(word.to_ascii_lowercase()));
        }
    }
    let mut new = BTreeSet::new();
    for round in 0_u32.. {
        if new.len() == own.len() {
            break;
        }
        let digest = Sha256::digest(format!("{seed}\0{}\0{}\0{round}", item.file, item.title()));
        let word: String = digest.iter().take(7).map(|byte| char::from(b'a' + byte % 26)).collect();
        if !taken.contains(&word) {
            new.insert(word);
        }
    }
    Names(own.into_iter().zip(new).collect())
}
