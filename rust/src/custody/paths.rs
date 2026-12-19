#![forbid(unsafe_code)]
//! Cross-OS path validation, hostile UNC/device refusal, and universal security glob folding.

use crate::types::{ErrorKind, FenceError, FenceResult};
use std::collections::HashMap;
use std::path::Path;
use unicode_normalization::UnicodeNormalization;

const WIN_DEVICES: &[&str] = &[
    "con", "prn", "aux", "nul", "conin$", "conout$", "clock$",
    "com0", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
    "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn err(kind: ErrorKind, code: &'static str, msg: impl Into<String>) -> FenceError {
    FenceError::new(kind, code, msg)
}

/// NFKC + Unicode casefold matching Python `unicodedata.normalize("NFKC", s).casefold()`.
pub(crate) fn fold_key(input: &str) -> String {
    if input.is_ascii() {
        return input.to_ascii_lowercase();
    }
    let mut out = String::with_capacity(input.len());
    // Python 3.14 uses Unicode 16. Later assignments with new combining,
    // decomposition or lowercase data must remain inert normalization boundaries.
    let mut rest = input;
    while let Some((pos, c)) = rest.char_indices().find(|&(_, c)| post_unicode16(c)) {
        fold_segment(&rest[..pos], &mut out);
        out.push(c);
        rest = &rest[pos + c.len_utf8()..];
    }
    fold_segment(rest, &mut out);
    out
}

fn post_unicode16(c: char) -> bool {
    matches!(c,
        '\u{558}' | '\u{58b}'..='\u{58c}' | '\u{5c8}'..='\u{5c9}'
        | '\u{1acf}'..='\u{1af0}' | '\u{209d}'..='\u{209f}' | '\u{a7ce}'
        | '\u{a7d2}' | '\u{a7d4}' | '\u{a7f1}'
        | '\u{107bb}'..='\u{107bf}' | '\u{10ecb}'..='\u{10ecf}' | '\u{10ef0}'..='\u{10efb}'
        | '\u{16ea0}'..='\u{16eb8}' | '\u{1b123}'..='\u{1b126}' | '\u{1d127}'..='\u{1d128}'
        | '\u{1d250}'..='\u{1d252}' | '\u{1d25b}'..='\u{1d25c}' | '\u{1d25f}'
        | '\u{1d280}'..='\u{1d281}' | '\u{1d6a6}' | '\u{1df95}'
        | '\u{1dfcd}'..='\u{1dfff}' | '\u{1e6e3}' | '\u{1e6e6}'
        | '\u{1e6ee}'..='\u{1e6ef}' | '\u{1e6f5}'
        | '\u{a7dd}' | '\u{a7e2}' | '\u{ab6c}'..='\u{ab6d}'
        | '\u{1df40}' | '\u{1df48}' | '\u{1df4a}' | '\u{1df4d}' | '\u{1df51}'
        | '\u{1df68}' | '\u{1df6a}' | '\u{1df6c}' | '\u{1df6e}' | '\u{1df72}'
        | '\u{1df74}' | '\u{1df76}' | '\u{1df78}' | '\u{1df7a}' | '\u{1df7c}' | '\u{1df7e}'
    )
}

// Generated from NFKC-stable scalars with chr(i).casefold() != chr(i).lower().
fn fold_segment(input: &str, out: &mut String) {
    for ch in input.nfkc() {
        match ch {
            '\u{13a0}'..='\u{13f5}' => out.push(ch),
            '\u{13f8}'..='\u{13fd}' => out.push(char::from_u32(ch as u32 - 8).unwrap()),
            '\u{ab70}'..='\u{abbf}' => out.push(char::from_u32(ch as u32 - 0xab70 + 0x13a0).unwrap()),
            '\u{df}' | '\u{1e9e}' => out.push_str("\u{73}\u{73}"),
            '\u{1f0}' => out.push_str("\u{6a}\u{30c}"),
            '\u{345}' => out.push('\u{3b9}'),
            '\u{390}' => out.push_str("\u{3b9}\u{308}\u{301}"),
            '\u{3b0}' => out.push_str("\u{3c5}\u{308}\u{301}"),
            '\u{3c2}' => out.push('\u{3c3}'),
            '\u{1c80}' => out.push('\u{432}'),
            '\u{1c81}' => out.push('\u{434}'),
            '\u{1c82}' => out.push('\u{43e}'),
            '\u{1c83}' => out.push('\u{441}'),
            '\u{1c84}' | '\u{1c85}' => out.push('\u{442}'),
            '\u{1c86}' => out.push('\u{44a}'),
            '\u{1c87}' => out.push('\u{463}'),
            '\u{1c88}' => out.push('\u{a64b}'),
            '\u{1e96}' => out.push_str("\u{68}\u{331}"),
            '\u{1e97}' => out.push_str("\u{74}\u{308}"),
            '\u{1e98}' => out.push_str("\u{77}\u{30a}"),
            '\u{1e99}' => out.push_str("\u{79}\u{30a}"),
            '\u{1f50}' => out.push_str("\u{3c5}\u{313}"),
            '\u{1f52}' => out.push_str("\u{3c5}\u{313}\u{300}"),
            '\u{1f54}' => out.push_str("\u{3c5}\u{313}\u{301}"),
            '\u{1f56}' => out.push_str("\u{3c5}\u{313}\u{342}"),
            '\u{1f80}' | '\u{1f88}' => out.push_str("\u{1f00}\u{3b9}"),
            '\u{1f81}' | '\u{1f89}' => out.push_str("\u{1f01}\u{3b9}"),
            '\u{1f82}' | '\u{1f8a}' => out.push_str("\u{1f02}\u{3b9}"),
            '\u{1f83}' | '\u{1f8b}' => out.push_str("\u{1f03}\u{3b9}"),
            '\u{1f84}' | '\u{1f8c}' => out.push_str("\u{1f04}\u{3b9}"),
            '\u{1f85}' | '\u{1f8d}' => out.push_str("\u{1f05}\u{3b9}"),
            '\u{1f86}' | '\u{1f8e}' => out.push_str("\u{1f06}\u{3b9}"),
            '\u{1f87}' | '\u{1f8f}' => out.push_str("\u{1f07}\u{3b9}"),
            '\u{1f90}' | '\u{1f98}' => out.push_str("\u{1f20}\u{3b9}"),
            '\u{1f91}' | '\u{1f99}' => out.push_str("\u{1f21}\u{3b9}"),
            '\u{1f92}' | '\u{1f9a}' => out.push_str("\u{1f22}\u{3b9}"),
            '\u{1f93}' | '\u{1f9b}' => out.push_str("\u{1f23}\u{3b9}"),
            '\u{1f94}' | '\u{1f9c}' => out.push_str("\u{1f24}\u{3b9}"),
            '\u{1f95}' | '\u{1f9d}' => out.push_str("\u{1f25}\u{3b9}"),
            '\u{1f96}' | '\u{1f9e}' => out.push_str("\u{1f26}\u{3b9}"),
            '\u{1f97}' | '\u{1f9f}' => out.push_str("\u{1f27}\u{3b9}"),
            '\u{1fa0}' | '\u{1fa8}' => out.push_str("\u{1f60}\u{3b9}"),
            '\u{1fa1}' | '\u{1fa9}' => out.push_str("\u{1f61}\u{3b9}"),
            '\u{1fa2}' | '\u{1faa}' => out.push_str("\u{1f62}\u{3b9}"),
            '\u{1fa3}' | '\u{1fab}' => out.push_str("\u{1f63}\u{3b9}"),
            '\u{1fa4}' | '\u{1fac}' => out.push_str("\u{1f64}\u{3b9}"),
            '\u{1fa5}' | '\u{1fad}' => out.push_str("\u{1f65}\u{3b9}"),
            '\u{1fa6}' | '\u{1fae}' => out.push_str("\u{1f66}\u{3b9}"),
            '\u{1fa7}' | '\u{1faf}' => out.push_str("\u{1f67}\u{3b9}"),
            '\u{1fb2}' => out.push_str("\u{1f70}\u{3b9}"),
            '\u{1fb3}' | '\u{1fbc}' => out.push_str("\u{3b1}\u{3b9}"),
            '\u{1fb4}' => out.push_str("\u{3ac}\u{3b9}"),
            '\u{1fb6}' => out.push_str("\u{3b1}\u{342}"),
            '\u{1fb7}' => out.push_str("\u{3b1}\u{342}\u{3b9}"),
            '\u{1fc2}' => out.push_str("\u{1f74}\u{3b9}"),
            '\u{1fc3}' | '\u{1fcc}' => out.push_str("\u{3b7}\u{3b9}"),
            '\u{1fc4}' => out.push_str("\u{3ae}\u{3b9}"),
            '\u{1fc6}' => out.push_str("\u{3b7}\u{342}"),
            '\u{1fc7}' => out.push_str("\u{3b7}\u{342}\u{3b9}"),
            '\u{1fd2}' => out.push_str("\u{3b9}\u{308}\u{300}"),
            '\u{1fd6}' => out.push_str("\u{3b9}\u{342}"),
            '\u{1fd7}' => out.push_str("\u{3b9}\u{308}\u{342}"),
            '\u{1fe2}' => out.push_str("\u{3c5}\u{308}\u{300}"),
            '\u{1fe4}' => out.push_str("\u{3c1}\u{313}"),
            '\u{1fe6}' => out.push_str("\u{3c5}\u{342}"),
            '\u{1fe7}' => out.push_str("\u{3c5}\u{308}\u{342}"),
            '\u{1ff2}' => out.push_str("\u{1f7c}\u{3b9}"),
            '\u{1ff3}' | '\u{1ffc}' => out.push_str("\u{3c9}\u{3b9}"),
            '\u{1ff4}' => out.push_str("\u{3ce}\u{3b9}"),
            '\u{1ff6}' => out.push_str("\u{3c9}\u{342}"),
            '\u{1ff7}' => out.push_str("\u{3c9}\u{342}\u{3b9}"),
            other => out.extend(other.to_lowercase()),
        }
    }
}

pub(crate) fn reject_absolute_link(target: &str) -> FenceResult<()> {
    if target.starts_with(['/', '\\']) || target.as_bytes().get(1) == Some(&b':') {
        return Err(err(ErrorKind::CustodyEscape, "goodfence-abs-symlink", "absolute symlink rejected"));
    }
    Ok(())
}

fn is_control_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Minimal single-component boundary check for OS `*at`/parent-relative operations.
pub(crate) fn validate_single_component(comp: &str) -> FenceResult<()> {
    validate_os_component(comp, cfg!(windows))
}

/// Cross-platform OS ancestor component validation (permits Windows 8.3 short-name
/// ancestors such as `RUNNER~1`, while still rejecting ADS, Win32 devices, control/bidi,
/// trailing dots/spaces, separators, and `.`/`..`).
pub(crate) fn validate_os_path_component(comp: &str) -> FenceResult<()> {
    validate_os_component(comp, true)
}

fn validate_os_component(comp: &str, windows: bool) -> FenceResult<()> {
    if comp.is_empty() || comp == "." || comp == ".." || comp.contains(['/', '\\', '\0']) {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-unsafe-component", format!("invalid single component: {comp:?}")));
    }
    if windows {
        // OS operations also open .git itself, unlike monitored tree paths.
        validate_windows_component(comp, &fold_key(comp))?;
    }
    Ok(())
}

/// Reject UNC shares (`\\host\share`, `//host/share`, `\\?\UNC\...`) and Win32 device/pipe paths
/// (`\\.\pipe\*`, `\\?\pipe\*`, `\\?\GLOBALROOT\...`) BEFORE any OS syscall (`QA-M3-3`).
pub fn reject_hostile_os_path(path: &Path) -> FenceResult<()> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-empty-or-nul-path", "empty or NUL path"));
    }
    let normalized = raw.replace('/', r"\");
    if normalized.starts_with(r"\??\")
        || (normalized.starts_with(r"\\") && !local_verbatim_path(&raw))
        || has_hostile_drive_component(&normalized)
    {
        return Err(err(ErrorKind::ForbiddenAlias, "goodfence-hostile-device-or-unc", format!("refusing Win32 device/pipe/UNC target: {raw}")));
    }
    Ok(())
}

// Mirror `local_verbatim_path` for non-verbatim drive-prefixed paths (`C:\...`)
// so ADS (`:`), Win32 device stems (`CON`), trailing dot/space, and control/bidi
// characters are rejected symmetrically before any OS open.
fn has_hostile_drive_component(normalized: &str) -> bool {
    let bytes = normalized.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return false;
    }
    normalized[3..]
        .split('\\')
        .filter(|part| !part.is_empty() && *part != "." && *part != "..")
        .any(|part| validate_windows_component(part, &fold_key(part)).is_err())
}

// Only literal backslashes delimit a verbatim namespace. Accept just local
// drives and volume GUIDs, then apply the same checks as handle-relative opens.
fn local_verbatim_path(raw: &str) -> bool {
    let Some((root, tail)) = raw.strip_prefix(r"\\?\").and_then(|p| p.split_once('\\')) else {
        return false;
    };
    let drive = matches!(root.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic());
    (drive || is_volume_guid(root))
        && tail.split_terminator('\\').all(|part| validate_os_component(part, true).is_ok())
}

pub(super) fn is_volume_guid(root: &str) -> bool {
    let lower = root.to_ascii_lowercase();
    let guid = lower.strip_prefix("volume{").and_then(|s| s.strip_suffix('}'));
    guid.is_some_and(|g| g.len() == 36 && g.bytes().enumerate().all(|(i, b)| {
        if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() }
    }))
}

/// Validate every path component across all OSes (case/NFKC collisions, 8.3 `~`, ADS, trailing dot/space,
/// control chars, `..`, and Win32 device names even with extensions).
pub fn validate_repo_path_component(comp: &str) -> FenceResult<()> {
    validate_and_fold_component(comp).map(drop)
}

fn validate_and_fold_component(comp: &str) -> FenceResult<String> {
    validate_os_component(comp, false)?;
    let key = fold_key(comp);
    let stem = validate_windows_component(comp, &key)?;
    // TEMP and profile ancestors can legitimately use 8.3 names. Only
    // repository paths must exclude aliases of other tracked entries.
    if let Some((_, suffix)) = stem.rsplit_once('~')
        && !suffix.is_empty()
        && suffix.chars().all(|c| c.is_ascii_digit())
    {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-short-name-alias", format!("8.3 short-name alias rejected: {comp:?}")));
    }
    if key == ".git" {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-nonportable-component", format!("nonportable normalized component: {comp:?}")));
    }
    Ok(key)
}

fn validate_windows_component<'a>(comp: &str, key: &'a str) -> FenceResult<&'a str> {
    if comp.chars().any(is_control_or_bidi) {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-control-char", format!("control/bidi char in {comp:?}")));
    }
    if comp.ends_with([' ', '.']) || comp.contains(':') {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-nonportable-component", format!("nonportable component: {comp:?}")));
    }
    if key.is_empty()
        || matches!(key, "." | "..")
        || key.ends_with([' ', '.'])
        || key.contains([':', '/', '\\'])
    {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-nonportable-component", format!("nonportable normalized component: {comp:?}")));
    }
    let stem = key.split('.').next().unwrap_or("").trim_end_matches(' ');
    if WIN_DEVICES.contains(&stem) {
        return Err(err(ErrorKind::UnsafePathName, "goodfence-win32-device-name", format!("Win32 device name rejected: {comp:?}")));
    }
    Ok(stem)
}

/// In a complete directory enumeration every name has a single parent.
/// Reject even identical duplicates, including a file/directory conflict.
pub(crate) fn validate_siblings<'a>(names: impl IntoIterator<Item = &'a str>) -> FenceResult<()> {
    let names = names.into_iter();
    let mut seen = HashMap::with_capacity(names.size_hint().0);
    for name in names {
        if let Some(orig) = seen.insert(validate_and_fold_component(name)?, name) {
            return Err(err(ErrorKind::UnsafePathName, "goodfence-path-collision", format!("path collision: {orig:?} vs {name:?}")));
        }
    }
    Ok(())
}

/// Validate a full set of repository relative paths for component portability and cross-OS case/NFKC collisions.
pub fn validate_tree_paths(paths: &[String]) -> FenceResult<()> {
    let mut nodes: HashMap<(usize, String), (&str, usize, bool)> = HashMap::new();
    let mut next_id = 1usize;
    for raw in paths {
        if raw.is_empty() || raw.starts_with('/') || raw.ends_with('/') || raw.contains("//") || raw.contains(['\\', '\0']) {
            return Err(err(ErrorKind::UnsafePathName, "goodfence-invalid-tree-path", format!("invalid repo path: {raw:?}")));
        }
        let mut parts = raw.split('/').peekable();
        let mut parent = 0usize;
        while let Some(part) = parts.next() {
            let folded = validate_and_fold_component(part)?;
            let is_dir = parts.peek().is_some();
            let (orig, child_id, was_dir) = *nodes.entry((parent, folded)).or_insert_with(|| {
                let id = next_id;
                next_id += 1;
                (part, id, is_dir)
            });
            if orig != part || was_dir != is_dir {
                return Err(err(ErrorKind::UnsafePathName, "goodfence-path-collision", format!("path collision: {orig:?} vs {part:?} in {raw:?}")));
            }
            parent = child_id;
        }
    }
    Ok(())
}

fn strip_dot_slash(mut p: &str) -> &str {
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    p
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    let negate = p.get(i).is_some_and(|&c| c == '!' || c == '^');
    if negate { i += 1; }
    let first = i;
    let mut hit = false;
    while i < p.len() {
        if p[i] == ']' && i > first {
            return Some((if negate { !hit } else { hit }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            hit |= p[i] <= ch && ch <= p[i + 2];
            i += 3;
        } else {
            hit |= p[i] == ch;
            i += 1;
        }
    }
    None
}

fn match_segment(seg: &str, pat: &str) -> bool {
    let (s, p): (Vec<char>, Vec<char>) = (seg.chars().collect(), pat.chars().collect());
    let (mut si, mut pi, mut star_pi, mut star_si) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] == '*' {
            (star_pi, pi, star_si) = (Some(pi), pi + 1, si);
        } else if pi < p.len() && p[pi] == '[' {
            match match_char_class(&p, pi, s[si]) {
                Some((true, next_pi)) => (si, pi) = (si + 1, next_pi),
                None if s[si] == '[' => (si, pi) = (si + 1, pi + 1),
                _ => {
                    if let Some(sp) = star_pi {
                        (star_si, si, pi) = (star_si + 1, star_si + 1, sp + 1);
                    } else {
                        return false;
                    }
                }
            }
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            (si, pi) = (si + 1, pi + 1);
        } else if let Some(sp) = star_pi {
            (star_si, si, pi) = (star_si + 1, star_si + 1, sp + 1);
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

fn match_glob_dp(rel: &str, pattern: &str) -> bool {
    let clean_pat = strip_dot_slash(pattern).trim_end_matches('/');
    if clean_pat == "**" {
        return true;
    }
    let segments: Vec<&str> = strip_dot_slash(rel).split('/').collect();
    let parts: Vec<&str> = clean_pat.split('/').collect();
    let mut matched = vec![false; segments.len() + 1];
    matched[0] = true;
    for (pos, &part) in parts.iter().enumerate() {
        if part == "**" {
            if pos > 0 && pos + 1 == parts.len() {
                return matched.iter().zip(segments.iter()).any(|(&m, &seg)| m && !seg.is_empty());
            }
            for i in 1..matched.len() {
                matched[i] = matched[i] || matched[i - 1];
            }
        } else {
            let mut next = vec![false; segments.len() + 1];
            let has_meta = part.contains(['*', '?', '[']);
            for (i, &seg) in segments.iter().enumerate() {
                if matched[i] && (if has_meta { match_segment(seg, part) } else { seg == part }) {
                    next[i + 1] = true;
                }
            }
            matched = next;
        }
    }
    matched[segments.len()]
}

/// Universal case/NFKC-folded matcher for `protected_globs` / `deny_globs` / lockfiles (`D5`).
pub fn matches_security_glob(raw_path: &str, globs: &[String]) -> bool {
    if globs.is_empty() {
        return false;
    }
    let folded_path = fold_key(raw_path);
    globs.iter().any(|g| match_glob_dp(&folded_path, &fold_key(g)))
}

/// Exact-case POSIX matcher for ordinary source globs (`D5`).
pub fn matches_posix_glob(raw_path: &str, globs: &[String]) -> bool {
    globs.iter().any(|g| match_glob_dp(raw_path, g))
}

#[test]
fn relative_opens_reject_windows_streams_without_banning_unix_colons() {
    assert!(validate_os_component("x:y", true).is_err());
    assert_eq!(validate_single_component("x:y").is_err(), cfg!(windows));
}

#[test]
fn windows_relative_names_are_checked_before_the_os_call() {
    for name in [
        "x:y", "x::$DATA", "x：ads", "CON.toml", "NUL", "aux .txt", "LPT¹.rs",
        "a.", "a ", ".", "..", "a/b", "a\\b", "a\0b", "x\ny", r"\\host\share", r"\\?\UNC\host\share",
    ] {
        let error = validate_os_component(name, true).unwrap_err();
        assert_eq!(error.kind, ErrorKind::UnsafePathName, "{name}");
        #[cfg(windows)]
        assert!(validate_single_component(name).is_err(), "{name}");
    }
    for name in [".git", ".goodfence", "café", "backup~", "COM10.txt"] {
        validate_os_component(name, true).unwrap();
    }
}

#[test]
fn short_names_are_valid_os_ancestors_but_never_repo_components() {
    for name in ["RUNNER~1", "FOO~1", "foO~123.bin"] {
        validate_single_component(name).unwrap();
        validate_os_component(name, true).unwrap();
        assert_eq!(validate_repo_path_component(name).unwrap_err().code, "goodfence-short-name-alias");
    }
    for path in [
        r"C:\Users\RUNNER~1\AppData\Local\Temp", r"\\?\C:\Users\RUNNER~1\AppData\Local\Temp",
        r"\\?\D:\", r"\\?\Volume{11111111-2222-3333-4444-555555555555}\repo",
    ] {
        reject_hostile_os_path(Path::new(path)).unwrap();
    }
}
