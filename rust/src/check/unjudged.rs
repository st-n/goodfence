#![forbid(unsafe_code)]
//! Which program files no rule looks at, so that a clean answer is never read as an answer about them.

use crate::{
    authority::{Config, words::NOT_JUDGED},
    facts_types::FileRole,
    resolvers::{classify, classify_source, language},
};
use std::collections::{BTreeMap, BTreeSet};

/// Languages in one list, the most frequent first. The line stays readable where a project has examples in thirty.
const ROWS: usize = 6;

/// The name of a language as its users write it.
pub(crate) fn plain(lang: &str) -> &str {
    match lang {
        "rust" => "Rust",
        "python" => "Python",
        "cpp" => "C/C++",
        "csharp" => "C#",
        "jsts" => "JavaScript/TypeScript",
        "swift" => "Swift",
        "kotlin" => "Kotlin",
        "wgsl" => "WGSL",
        "powershell" => "PowerShell",
        other => other,
    }
}

/// Languages that people write programs in and that this program has no scanner for.
fn unknown_language(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next()?;
    Some(match name.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
        "go" => "Go",
        "java" => "Java",
        "php" => "PHP",
        "rb" => "Ruby",
        "scala" => "Scala",
        "dart" => "Dart",
        "lua" => "Lua",
        "m" | "mm" => "Objective-C",
        "pl" | "pm" => "Perl",
        "r" => "R",
        "ex" | "exs" => "Elixir",
        "erl" => "Erlang",
        "hs" => "Haskell",
        "clj" | "cljs" | "cljc" => "Clojure",
        "zig" => "Zig",
        "nim" => "Nim",
        "cr" => "Crystal",
        "ml" | "mli" => "OCaml",
        "groovy" => "Groovy",
        "jl" => "Julia",
        "fs" | "fsx" => "F#",
        "vb" => "Visual Basic",
        "sol" => "Solidity",
        "f90" | "f95" => "Fortran",
        "gd" => "GDScript",
        "vue" => "Vue",
        "svelte" => "Svelte",
        "astro" => "Astro",
        "ipynb" => "Jupyter",
        "cu" => "CUDA",
        "glsl" | "vert" | "frag" => "GLSL",
        "hlsl" | "hlsli" | "usf" | "ush" => "HLSL",
        "metal" => "Metal",
        "shader" => "Unity ShaderLab",
        "zsh" | "fish" => "zsh/fish",
        _ => return None,
    })
}

/// Resources and scenes of Godot are data, but each can have a shader inside. Nobody asks about that without a policy for
/// such shaders.
fn is_godot_resource(path: &str, enabled: &BTreeSet<String>) -> bool {
    let path = path.to_ascii_lowercase();
    enabled.contains("gdshader") && (path.ends_with(".tres") || path.ends_with(".tscn"))
}

/// One line for all program files that `config` includes and no rule reads.
pub(crate) fn line<'a>(paths: impl Iterator<Item = &'a String>, config: &Config) -> Option<String> {
    let enabled = config.languages();
    let (mut unknown, mut off) = (BTreeMap::<&str, usize>::new(), BTreeMap::<&str, usize>::new());
    for path in paths {
        let known = match classify_source(path) {
            Some((dialect, role)) => Some((language(dialect), role)),
            None => classify(path).map(|(_, role)| (if path.to_ascii_lowercase().ends_with("sh") { "shell" } else { "powershell" }, role)),
        };
        let (list, name) = match known {
            Some((_, FileRole::Manifest)) => continue,
            Some((lang, _)) if enabled.contains(lang) => continue,
            Some((lang, _)) => (&mut off, plain(lang)),
            None => {
                let resource = || is_godot_resource(path, &enabled).then_some("shader code inside Godot resources");
                let Some(name) = unknown_language(path).or_else(resource) else { continue };
                (&mut unknown, name)
            }
        };
        // Asked last, because it compares the path with every pattern of the policy.
        if config.includes(path) {
            *list.entry(name).or_default() += 1;
        }
    }
    let list = |langs: &BTreeMap<&str, usize>| {
        let mut rows: Vec<_> = langs.iter().map(|(lang, n)| (std::cmp::Reverse(*n), *lang)).collect();
        rows.sort_unstable();
        let more = rows.len().saturating_sub(ROWS);
        let mut rows: Vec<_> = rows.iter().take(ROWS).map(|(n, lang)| format!("{lang} ({} file{})", n.0, if n.0 == 1 { "" } else { "s" })).collect();
        if more > 0 {
            rows.push(format!("{more} more languages"));
        }
        rows.join(", ")
    };
    let mut parts = Vec::new();
    if !unknown.is_empty() {
        parts.push(format!("goodfence cannot read: {}", list(&unknown)));
    }
    if !off.is_empty() {
        parts.push(format!("not switched on in `languages` of .goodfence/config.toml: {}", list(&off)));
    }
    (!parts.is_empty()).then(|| format!("{NOT_JUDGED}{}", parts.join("; ")))
}
