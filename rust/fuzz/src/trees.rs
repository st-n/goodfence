//! Inputs with several files: parts with a NUL between them, each a path, a line end and the text.
use crate::checks::{growth, line_ends, sometimes};
use goodfence_native::fuzz_surface::{self as engine, Answer};
use std::collections::BTreeMap;

type Tree<'a> = BTreeMap<String, &'a [u8]>;

/// Asks about every import of each language. A tree can bring a `.goodfence/config.toml` of its own.
const POLICY: &str = r#"
schema = 2
languages = ["rust", "python", "cpp", "csharp", "jsts", "wgsl", "hlsl", "gdshader"]
[layers.cpp]
include_roots = [".", "inc"]
[layers.hlsl]
include_roots = ["inc"]
[layers.csharp]
unity = true
[[layers.forbid]]
id = "all"
langs = ["rust", "python", "cpp", "csharp", "jsts", "wgsl", "hlsl", "gdshader"]
from = ["**"]
to = ["core/**"]
reason = "One way."
"#;

/// What is committed when the imports of C++ are proposed.
pub const IMPORT: &[(&str, &str)] = &[
    ("Game.uproject", "{\"FileVersion\": 3, \"Modules\": [{\"Name\": \"Game\", \"Type\": \"Runtime\"}]}\n"),
    ("Source/Game/Game.Build.cs", "public class Game : ModuleRules { public Game(ReadOnlyTargetRules T) : base(T) {} }\n"),
    ("Source/Game/Private/A.cpp", "#include \"A.h\"\n"),
    ("Source/Game/Public/A.h", "int f();\n"),
    ("a.cpp", "#include \"b.h\"\n"),
    ("inc/b.h", "int g();\n"),
    ("build/compile_commands.json", "[{\"directory\": \"/w\", \"file\": \"a.cpp\", \"command\": \"c++ -Iinc -c a.cpp\"}]\n"),
];

/// What is committed when the rules for a Unity project are proposed.
pub const UNITY: &[(&str, &str)] = &[
    ("ProjectSettings/ProjectVersion.txt", "m_EditorVersion: 6000.0.30f1\n"),
    ("Packages/manifest.json", "{\"dependencies\": {\"com.unity.test-framework\": \"1.4.5\"}}\n"),
    ("Assets/Game/Game.asmdef", "{\"name\": \"Game\"}\n"),
    ("Assets/Game/A.cs", "class A {}\n"),
    ("Assets/Tools/Editor/B.cs", "class B {}\n"),
];

/// A path that every system can store, so that a tree can also be written to a disk.
fn is_path(path: &str) -> bool {
    path.len() < 200
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| !matches!(part, "" | "." | "..") && part.len() < 100 && !part.eq_ignore_ascii_case(".git"))
}

/// No path is a folder of another one. The first of two wins.
pub fn parse(data: &[u8]) -> Tree<'_> {
    let mut tree = Tree::new();
    for part in data.split(|byte| *byte == 0) {
        let end = part.iter().position(|byte| *byte == b'\n').unwrap_or(part.len());
        let Some(path) = str::from_utf8(&part[..end]).ok().filter(|path| is_path(path)) else { continue };
        let is_below = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        if !tree.keys().any(|known: &String| is_below(known, path) || is_below(path, known)) {
            tree.insert(path.to_owned(), part.get(end + 1..).unwrap_or_default());
        }
    }
    tree
}

/// Two states of a tree. A part of the second one begins with `>` and stands for the file of the same path.
pub fn sides(data: &[u8]) -> [Tree<'_>; 2] {
    let (new, base): (Tree<'_>, Tree<'_>) = parse(data).into_iter().partition(|(path, _)| path.starts_with('>'));
    let mut after = base.clone();
    after.extend(new.into_iter().map(|(path, raw)| (path[1..].to_owned(), raw)).filter(|(path, _)| is_path(path)));
    [base, after]
}

fn read(tree: &Tree<'_>, backwards: bool) -> Answer {
    engine::layers(tree, POLICY, backwards)
}

pub fn layers(data: &[u8]) {
    let tree = parse(data);
    let first = read(&tree, false);
    assert!(first == read(&tree, true), "another order of the files gives another answer\n  {}\n  {}", first.all, read(&tree, true).all);
    // One file at a time is changed. Which one depends on the bytes alone.
    let names = tree.keys().filter(|path| !path.starts_with(".goodfence/") && !path.starts_with("links/"));
    let Some(path) = names.clone().nth(data.len() % names.count().max(1)) else { return };
    let with = |raw: &[u8]| {
        let mut other: Tree<'_> = tree.clone();
        other.insert(path.clone(), raw);
        read(&other, false)
    };
    line_ends(tree[path], &first, &with);
    if sometimes(data, 4, 4) {
        growth(tree[path], &with);
    }
}
