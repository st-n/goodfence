#![forbid(unsafe_code)]
//! One reader per kind of value in `config.toml`. Every key uses the reader of its kind.
//!
//! | Kind             | Keys                                                                                  |
//! |------------------|---------------------------------------------------------------------------------------|
//! | [`languages`]    | `languages`, `cycles.gate`, `layers.forbid.langs`                                      |
//! | [`path`]         | `lockfiles.cargo.paths`                                                               |
//! | [`directory`]    | `shell`/`powershell` `source_roots`, `layers.wgsl` `package_root` and `package.root`, all roots in `layers.cpp` |
//! | [`folder_name`]  | `exclude_dirs`                                                                        |
//! | [`pattern`]      | `protected_globs`, `generated_globs`, `vendor_globs`                                  |
//! | [`selector`]     | `layers.forbid` `from`, `to`, `except_from`, `tests.integrity.oracle_globs`, `layers.cpp.search.from` |
//! | [`package`]      | `layers.forbid.to_external`, `layers.wgsl` `external_packages` and `package.name`      |
//! | [`text`]         | `gate_commands`, `allow_suppressions`, `ci.required_commands`, `layers.forbid.reason` |
//!
//! A value that can never match would switch a rule off without a word, so it is refused. Every refusal
//! names the file, the key, the reason and one next step.

use crate::{
    borders::PyText,
    custody::paths::fold_key,
    graph::invalid,
    types::{FenceError, FenceResult},
};
pub(crate) use crate::borders::is_control_or_format;
use std::{collections::BTreeSet, fmt::Display};

pub const FILES: [&str; 4] = [
    ".goodfence/config.toml",
    ".goodfence/baseline.toml",
    ".goodfence/variants.toml",
    ".goodfence/waivers.toml",
];
const MAX_BYTES: usize = 1024;

pub(crate) fn refuse_in(file: &str, key: &str, reason: impl Display, next: &str) -> FenceError {
    invalid(format!("{file}: `{key}`: {reason}; {next}"))
}

pub(crate) fn refuse(key: &str, reason: impl Display, next: &str) -> FenceError {
    refuse_in(FILES[0], key, reason, next)
}

/// Canonical names for one entry of a language list; `None` for a name that no scanner has.
pub(crate) fn language(name: &str) -> Option<&'static [&'static str]> {
    Some(match name.py_trim().to_lowercase().as_str() {
        "rust" | "rs" => &["rust"],
        "python" | "py" => &["python"],
        "cpp" | "c++" | "c" => &["cpp"],
        "csharp" | "cs" => &["csharp"],
        "jsts" | "ts" | "js" => &["jsts"],
        "swift" => &["swift"],
        "kotlin" => &["kotlin"],
        "mobile" => &["swift", "kotlin"],
        "wgsl" => &["wgsl"],
        "hlsl" => &["hlsl"],
        "gdshader" => &["gdshader"],
        "shell" => &["shell"],
        "powershell" => &["powershell"],
        _ => return None,
    })
}

/// `word` stands for a whole group and is only valid where the key says so.
pub(crate) fn languages<'a>(key: &str, names: impl IntoIterator<Item = &'a String>, word: Option<&str>) -> FenceResult<()> {
    for name in names {
        if language(name).is_none() && word.is_none_or(|w| !name.py_trim().eq_ignore_ascii_case(w)) {
            let next = match key {
                "languages" => "use \"auto\" or names from rust, python, cpp, csharp, jsts, swift, kotlin, wgsl, hlsl, gdshader, shell, powershell",
                "cycles.gate" => "write `gate = \"all\"` for every language, or a list of names such as [\"python\", \"rust\"]",
                _ => "use the names from `languages`",
            };
            return Err(refuse(key, format!("unknown language {name:?}"), next));
        }
    }
    Ok(())
}

/// What a path and a pattern have in common: parts between `/`, counted from the root of the repository.
fn unusable_parts(value: &str) -> Option<&'static str> {
    if value.is_empty() {
        return Some("is empty");
    }
    if value.len() > MAX_BYTES {
        return Some("is longer than 1024 bytes");
    }
    if value.chars().any(is_control_or_format) {
        return Some("has a control or invisible character");
    }
    if value.contains('\\') {
        return Some("has a backslash");
    }
    let b = value.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        return Some("starts with a drive letter");
    }
    value.split('/').find_map(|part| match part {
        "" => Some("has an empty part (`/` at the start or end, or `//`)"),
        "." | ".." => Some("has a part `.` or `..`"),
        _ if part != part.py_trim() => Some("has a space at the edge of a part"),
        _ => None,
    })
}

pub(crate) fn path(key: &str, value: &str) -> FenceResult<()> {
    let reason = unusable_parts(value).or_else(|| {
        if value.contains(['*', '?', '[', ']', ':']) {
            Some("has a character for patterns or a `:`")
        } else if fold_key(value).split('/').any(|p| matches!(p, ".git" | ".goodfence")) {
            Some("lies in `.git` or `.goodfence`")
        } else {
            None
        }
    });
    reason.map_or(Ok(()), |why| {
        Err(refuse(key, format!("{value:?} {why}"), "write a path from the root of the repository, such as `tools/build`"))
    })
}

pub(crate) fn directory(key: &str, value: &str) -> FenceResult<()> {
    if value == "." { Ok(()) } else { path(key, value) }
}

/// Compared with each single folder name on the way to a file.
pub(crate) fn folder_name(key: &str, value: &str) -> FenceResult<()> {
    let reason = if value.contains('/') { Some("is a path, but only the name of a folder can match") } else { unusable_parts(value) };
    let reason = reason.or_else(|| value.contains(['*', '?']).then_some("is a pattern, but only the exact name of a folder can match"));
    reason.map_or(Ok(()), |why| {
        Err(refuse(key, format!("{value:?} {why}"), "write one folder name such as `build`, or use `vendor_globs` for a path or pattern"))
    })
}

const PATTERN: &str = "write a pattern from the root of the repository, such as `src/**`";

pub(crate) fn pattern(key: &str, value: &str) -> FenceResult<()> {
    let reason = unusable_parts(value).or_else(|| {
        if value.starts_with('!') {
            Some("starts with `!`, which does not exclude anything")
        } else if value.split('/').any(|part| part.contains("**") && part != "**") {
            Some("has `**` inside a part")
        } else if FILES.contains(&fold_key(value).as_str()) {
            Some("is a policy file, which is always protected")
        } else {
            None
        }
    });
    reason.map_or(Ok(()), |why| Err(refuse(key, format!("{value:?} {why}"), PATTERN)))
}

/// A pattern in which `[` has no meaning.
pub(crate) fn selector(key: &str, value: &str) -> FenceResult<()> {
    pattern(key, value)?;
    if value.contains(['[', ']']) {
        return Err(refuse(key, format!("{value:?} has `[` or `]`"), PATTERN));
    }
    Ok(())
}

/// The name of a rule or of a search profile.
pub(crate) fn is_id(id: &str) -> bool {
    id.len() <= 64
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// npm takes only lower case for new packages, but older ones such as `JSONStream` keep their name.
pub(crate) fn is_js_package(name: &str) -> bool {
    let part = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphanumeric()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    name.strip_prefix('@').map_or_else(|| part(name), |rest| rest.split_once('/').is_some_and(|(scope, name)| part(scope) && part(name)))
}

fn is_word(s: &str) -> bool {
    !s.is_empty() && !s.starts_with(|c: char| c.is_ascii_digit()) && s.chars().all(|c| c == '_' || crate::cfamily::tokens::py_is_alnum(c))
}

/// A namespace in a table of C#, where it needs no `ns:`.
pub(crate) fn namespace(key: &str, value: &str) -> FenceResult<()> {
    if value.len() <= MAX_BYTES && value.split('.').all(is_word) {
        return Ok(());
    }
    Err(refuse(key, format!("{value:?} is no namespace"), "write names with dots between them, such as `System.Net`"))
}

/// `ns:` is a namespace, `asm:` an assembly and `dll:` a library file.
fn is_csharp_name(value: &str) -> bool {
    let is_file = |s: &str| {
        !matches!(s, "" | "." | ".." | ".git" | ".goodfence")
            && s == s.py_trim()
            && !s.contains(|c: char| is_control_or_format(c) || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '[' | ']'))
    };
    match value.split_once(':') {
        Some(("ns", name)) => name.split('.').all(is_word),
        Some(("asm", name)) => is_file(name),
        Some(("dll", name)) => name.strip_suffix(".dll").is_some_and(is_file),
        _ => false,
    }
}

/// The name under which `lang` imports something from outside the repository.
pub(crate) fn package(key: &str, lang: &str, value: &str) -> FenceResult<()> {
    let ok = match lang {
        "python" => value.is_ascii() && is_word(value),
        "rust" => !value.is_empty() && !value.starts_with('-') && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "jsts" => is_js_package(value),
        "csharp" => is_csharp_name(value),
        "gdshader" => false,
        "wgsl" => is_word(value) && !matches!(value, "package" | "self" | "super"),
        _ => !value.is_empty() && value == value.py_trim() && !value.chars().any(is_control_or_format) && !value.contains(['*', '?', '[', ']']),
    };
    external(key, lang, value, ok)
}

/// Refuses a name of something outside the repository, unless `ok`.
pub(crate) fn external(key: &str, lang: &str, value: &str, ok: bool) -> FenceResult<()> {
    if ok && value.len() <= MAX_BYTES {
        return Ok(());
    }
    let next = match lang {
        "csharp" => "write `ns:System.Net` for a namespace, `asm:Name` for an assembly or `dll:Name.dll` for a library",
        "jsts" => "write the package name from package.json, such as `react` or `@scope/name`, without a path in the package",
        "rust" => "write the name from Cargo.toml, such as `serde`, without `::`",
        "hlsl" => "write it as in `#include`, such as `UnityCG.cginc`, or `SDK/**` for a folder",
        "gdshader" => "remove it: an include of Godot never leaves the project",
        "wgsl" => "write the first part of the import, such as `bevy_pbr` for `bevy_pbr::mesh`",
        "cpp" => "write it as in `#include`, such as `fmt/core.h`, or `fmt/**` for a folder",
        "shell" | "powershell" => "write the text that the script loads, without patterns",
        _ => "write the first part of the import, such as `requests` for `requests.auth`",
    };
    Err(refuse(key, format!("{value:?} is no {lang} name that an import can have"), next))
}

pub(crate) fn text(key: &str, value: &str) -> FenceResult<()> {
    let reason = if value.py_trim().is_empty() {
        "is empty"
    } else if value != value.py_trim() {
        "has white space at the start or end"
    } else if value.chars().any(char::is_control) {
        "has a control character"
    } else {
        return Ok(());
    };
    Err(refuse(key, format!("{value:?} {reason}"), "write it on one line without space around it, or remove it"))
}

/// Read every entry with the reader of its kind. A second entry of the same text is a slip of the pen.
pub(crate) fn list(key: &str, values: &[String], unique: bool, read: impl Fn(&str, &str) -> FenceResult<()>) -> FenceResult<()> {
    let mut seen = BTreeSet::new();
    for value in values {
        read(key, value)?;
        if !seen.insert(value) && unique {
            return Err(refuse(key, format!("names {value:?} twice"), "remove one of them"));
        }
    }
    Ok(())
}
