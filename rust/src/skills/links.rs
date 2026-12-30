//! Linux and macOS: one copy of the skill for each version, a link to it from every client, and a hint in the client's own
//! instructions. An update moves only links that point to a copy of ours, and never back to an older one.
use super::files::{BEGIN, EDITED, HINT, Removal, SKILL_MD, SKILL_NAME, Snapshot, around, churn, holds_hint, refuse};
use crate::{
    hosts::{HOSTS, HostSpec},
    sys::{self, WriteBudget},
    types::FenceResult,
    verbs::attach::checkout::rewrite_as,
};
use std::{
    io::ErrorKind,
    os::unix::fs::symlink,
    path::{Component, Path, PathBuf},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const COPIES: &str = ".config/goodfence/skills";
const FOREIGN: &str = "unrelated entry preserved";
const NEWER: &str = "link of a newer goodfence preserved";
const MAX_HINT_BYTES: u64 = 1 << 20;

fn failed(what: &str, path: &Path, e: &std::io::Error) -> crate::types::FenceError {
    refuse(format!("cannot {what} {}: {e}", path.display()))
}

/// The folder of a client, which its own variable can move.
fn client(home: &Path, spec: &HostSpec) -> Option<PathBuf> {
    let own = (!spec.env_home_var.is_empty()).then(|| std::env::var_os(spec.env_home_var)).flatten().map(PathBuf::from);
    own.filter(|dir| dir.is_absolute()).or_else(|| (!spec.detect_dir.is_empty()).then(|| home.join(spec.detect_dir)))
}

pub(super) fn place(home: &Path, spec: &HostSpec, rel: &str) -> PathBuf {
    let inside = rel.strip_prefix(spec.detect_dir).and_then(|rest| rest.strip_prefix('/'));
    inside.and_then(|rest| Some(client(home, spec)?.join(rest))).unwrap_or_else(|| home.join(rel))
}

pub(super) fn is_there(home: &Path, spec: &HostSpec) -> bool {
    client(home, spec).is_some_and(|dir| dir.is_dir()) || (spec.id == "antigravity" && home.join(".gemini/antigravity").is_dir())
}

/// Dotfiles are often links into another folder of the same person. What exists is followed, the rest is appended.
fn real(path: &Path) -> PathBuf {
    let known = path.ancestors().find_map(|dir| Some((dir.canonicalize().ok()?, path.strip_prefix(dir).ok()?)));
    known.map_or_else(|| path.to_owned(), |(dir, rest)| if rest.as_os_str().is_empty() { dir } else { dir.join(rest) })
}

/// Where a link points, without following it.
fn target(link: &Path) -> Option<PathBuf> {
    let to = link.parent()?.join(std::fs::read_link(link).ok()?);
    let mut plain = PathBuf::new();
    for part in to.components() {
        match part {
            Component::ParentDir => drop(plain.pop()),
            Component::CurDir => {}
            part => plain.push(part),
        }
    }
    Some(plain)
}

/// The version in the name of a copy of ours, such as `0.17.0` or `0.18.0rc1`.
fn version(home: &Path, target: &Path) -> Option<String> {
    let copies = home.join(COPIES);
    let parent = target.parent()?;
    let name = target.file_name()?.to_str()?;
    let is_version = name.starts_with(|c: char| c.is_ascii_digit())
        && name.contains('.')
        && name.split('.').all(|part| part.starts_with(|c: char| c.is_ascii_digit()) && part.bytes().all(|b| b.is_ascii_alphanumeric()));
    (is_version && (parent == copies || parent == real(&copies))).then(|| name.to_owned())
}

/// Sorts versions: `0.9` before `0.18.0rc1` before `0.18.0`.
pub(super) fn order(version: &str) -> Vec<(u64, bool, String, u64)> {
    let number = |text: &str| text.parse().unwrap_or(0);
    let part = |part: &str| {
        let (digits, rest) = part.split_at(part.find(|c: char| !c.is_ascii_digit()).unwrap_or(part.len()));
        let (word, count) = rest.split_at(rest.find(|c: char| c.is_ascii_digit()).unwrap_or(rest.len()));
        (number(digits), rest.is_empty(), word.to_owned(), number(count))
    };
    version.split('.').map(part).collect()
}

/// A place that cannot be written to is found before anything is written.
fn can_write(dir: &Path) -> FenceResult<()> {
    let there = dir.ancestors().find_map(|dir| dir.metadata().ok());
    if there.is_some_and(|dir| dir.is_dir() && !dir.permissions().readonly()) { Ok(()) } else { Err(refuse(format!("cannot write to {}", dir.display()))) }
}

/// What `goodfence doctor` says about a link, or `None` for a folder and for a link of somebody else.
pub(super) fn state(home: &Path, link: &Path) -> Option<&'static str> {
    let to = target(link)?;
    let version = version(home, &to)?;
    Some(if !to.exists() { "broken" } else if order(&version) >= order(VERSION) { "current" } else { "stale" })
}

/// The folder that the links point to.
fn copy(home: &Path, source: Option<&Path>, dry_run: bool) -> FenceResult<PathBuf> {
    if let Some(source) = source {
        let dir = source.canonicalize().map_err(|e| failed("read", source, &e))?;
        if Snapshot::read(&sys::open_profile_dir(&dir)?, SKILL_NAME)?.bytes().is_none() {
            return Err(refuse(format!("{} has no {SKILL_NAME}", dir.display())));
        }
        return Ok(dir);
    }
    let dir = real(&home.join(COPIES)).join(VERSION);
    let edited = |old: &Snapshot<'_>| match old.bytes() {
        Some(text) if text != SKILL_MD.as_bytes() => Err(refuse(format!("preserving edited managed {SKILL_NAME} in {}", dir.display()))),
        _ => Ok(()),
    };
    if dry_run {
        if dir.is_dir() {
            edited(&Snapshot::read(&sys::open_profile_dir(&dir)?, SKILL_NAME)?)?;
        } else {
            can_write(&dir)?;
        }
        return Ok(dir);
    }
    let home = home.canonicalize().map_err(|e| failed("read", home, &e))?;
    // A part of the path can be a link to another place, and everything from there on is plain.
    let (base, rest) = match dir.strip_prefix(&home) {
        Ok(rest) => (home, rest),
        Err(_) => {
            let base = dir.ancestors().find(|dir| dir.is_dir()).unwrap_or(&dir);
            (base.to_owned(), dir.strip_prefix(base).unwrap_or(&dir))
        }
    };
    let parts: Vec<_> = rest.iter().filter_map(|part| part.to_str()).collect();
    // Agents follow this text, so what is new here is private.
    let folder = parts.iter().try_fold(sys::open_profile_dir(&base)?, |at, part| at.ensure_child_dir(part).and_then(|_| at.open_profile_client(part)))?;
    let old = Snapshot::read(&folder, SKILL_NAME)?;
    edited(&old)?;
    if old.bytes().is_none() {
        sys::atomic_write_checked_with(&folder, SKILL_NAME, SKILL_MD.as_bytes(), WriteBudget::Patient, || old.recheck(&folder))?;
    }
    Ok(dir)
}

fn link(home: &Path, at: &Path, source: &Path, dry_run: bool) -> FenceResult<&'static str> {
    let make = |at: &Path| if dry_run { Ok(()) } else { symlink(source, at) };
    let folder = at.parent().unwrap_or(home);
    if at.symlink_metadata().is_err() {
        can_write(folder)?;
        if let Some(parent) = at.parent().filter(|_| !dry_run) {
            std::fs::create_dir_all(parent).map_err(|e| failed("create", parent, &e))?;
        }
        return match make(at) {
            Ok(()) => Ok("linked"),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(FOREIGN),
            Err(e) => Err(failed("link", at, &e)),
        };
    }
    let Some(to) = target(at) else { return Ok(FOREIGN) };
    if to == source {
        return Ok("already linked");
    }
    let Some(there) = version(home, &to) else { return Ok(FOREIGN) };
    // Two programs of different age can be installed, and a link without its copy helps nobody.
    if to.join(SKILL_NAME).is_file() && version(home, source).is_some_and(|ours| order(&there) > order(&ours)) {
        return Ok(NEWER);
    }
    can_write(folder)?;
    if !dry_run {
        let aside = at.with_file_name(format!(".goodfence.{}.tmp", std::process::id()));
        make(&aside).and_then(|()| std::fs::rename(&aside, at)).map_err(|e| {
            let _ = std::fs::remove_file(&aside);
            failed("link", at, &e)
        })?;
    }
    Ok("updated link")
}

/// Add the hint to the instructions of a client. One that somebody edited stays.
fn hint(file: &Path, dry_run: bool) -> FenceResult<&'static str> {
    let file = real(file);
    let (Some(parent), Some(name)) = (file.parent(), file.file_name().and_then(|name| name.to_str())) else {
        return Err(refuse(format!("cannot write {}", file.display())));
    };
    if !dry_run {
        std::fs::create_dir_all(parent).map_err(|e| failed("create", parent, &e))?;
    }
    if !parent.is_dir() {
        return can_write(parent).map(|()| "inserted");
    }
    let folder = sys::open_profile_dir(parent)?;
    let old = Snapshot::read_up_to(&folder, name, MAX_HINT_BYTES).map_err(|e| refuse(format!("cannot read {}: {}", file.display(), e.message)))?;
    let text = str::from_utf8(old.bytes().unwrap_or_default()).map_err(|_| refuse(format!("{} is not UTF-8", file.display())))?;
    let eol = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let hint = HINT.replace('\n', eol);
    if holds_hint(text) {
        return Ok(if around(text).is_some() { "unchanged" } else { "edited snippet preserved" });
    }
    if file.metadata().is_ok_and(|meta| meta.permissions().readonly()) {
        return Ok("left out, because this file is read-only:");
    }
    // Always one line end in front, also of an empty file, so that a removal knows what to take away again.
    let gap = if old.bytes().is_some() { eol } else { "" };
    can_write(parent)?;
    if !dry_run {
        // The next run finds the hint and changes nothing, so the rights must be right when the file appears.
        let new = format!("{text}{gap}{hint}{eol}").into_bytes();
        if !rewrite_as(&folder, name, |mode| Some(mode.unwrap_or(0o644)), |now| (now == old.bytes()).then_some(new))? {
            return Err(churn());
        }
    }
    Ok("inserted")
}

/// Install for every client that is here. Everything is checked before the first file is written.
pub(super) fn install(home: &Path, source: Option<&Path>, dry_run: bool) -> FenceResult<Vec<String>> {
    let mut lines = Vec::new();
    pass(home, source, true, &mut lines)?;
    if !dry_run {
        lines.clear();
        pass(home, source, false, &mut lines).map_err(|e| {
            let done = if lines.is_empty() { String::new() } else { format!(" (done before that: {})", lines.join("; ")) };
            refuse(e.message + &done)
        })?;
    }
    Ok(lines)
}

/// A client can have a second, older place for skills.
fn pass(home: &Path, source: Option<&Path>, dry_run: bool, lines: &mut Vec<String>) -> FenceResult<()> {
    let source = copy(home, source, dry_run)?;
    let prefix = if dry_run { "[dry-run] " } else { "" };
    for spec in HOSTS.iter().filter(|spec| !spec.skill_client.is_empty() && is_there(home, spec)) {
        let name = spec.skill_client;
        let older = spec.legacy_skill_rels.iter().map(|rel| place(home, spec, rel));
        let older = older.filter(|at| at.parent().and_then(Path::parent).is_some_and(Path::is_dir));
        let mut file = (!spec.snippet_rel.is_empty()).then(|| place(home, spec, spec.snippet_rel));
        for at in std::iter::once(place(home, spec, spec.skill_rel)).chain(older) {
            let status = link(home, &at, &source, dry_run)?;
            if status == FOREIGN || status == NEWER {
                lines.push(format!("[skip] {name}: {status} at {}", at.display()));
                continue;
            }
            lines.push(format!("{prefix}{name}: {status} {} -> {}", at.display(), source.display()));
            if let Some(file) = file.take() {
                lines.push(format!("{prefix}{name}: snippet {} in {}", hint(&file, dry_run)?, file.display()));
            }
        }
    }
    if lines.is_empty() {
        lines.push(format!("no client config directories found under {} (skill ready at {})", home.display(), source.display()));
    }
    Ok(())
}

/// The text without the hint, or `None` if somebody edited the hint.
fn without_hint(text: &str) -> Option<String> {
    let (before, after, eol) = around(text)?;
    let after = after.strip_prefix(eol).unwrap_or(after);
    // The line end in front came with the hint. Between two texts of the person it goes on parting them.
    // One of another kind is not ours.
    let is_ours = after.is_empty() && !(eol == "\n" && before.ends_with("\r\n"));
    let before = before.strip_suffix(eol).filter(|_| is_ours).unwrap_or(before);
    Some(before.to_owned() + after)
}

/// The links to a copy of ours, and the hint. A link to another place is somebody else's.
pub(super) fn removals(home: &Path, spec: &HostSpec) -> Vec<Removal> {
    let mut found = Vec::new();
    for rel in std::iter::once(&spec.skill_rel).chain(spec.legacy_skill_rels) {
        let path = place(home, spec, rel);
        match std::fs::read_link(&path) {
            Ok(to) if target(&path).is_some_and(|to| version(home, &to).is_some()) => {
                let before = to.as_os_str().as_encoded_bytes().to_vec();
                found.push(Removal { path, before, after: None, is_link: true, unread: None });
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => found.push(Removal::unread(path, e.to_string())),
            _ => {}
        }
    }
    if !spec.snippet_rel.is_empty() {
        let path = real(&place(home, spec, spec.snippet_rel));
        found.extend(hint_removal(home, &path).unwrap_or_else(|e| Some(Removal::unread(path, e.message))));
    }
    found
}

/// Whether the instructions of any client are a link to this file.
fn is_linked(home: &Path, file: &Path) -> bool {
    let named = HOSTS.iter().filter(|spec| !spec.snippet_rel.is_empty()).map(|spec| place(home, spec, spec.snippet_rel));
    named.into_iter().any(|named| named.is_symlink() && real(&named) == file)
}

/// `path` is the real file. If it is still a link, then nobody can follow it.
fn hint_removal(home: &Path, path: &Path) -> FenceResult<Option<Removal>> {
    if path.is_symlink() {
        return Err(refuse("a link to a file that is not there or that nobody can reach"));
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|name| name.to_str())) else {
        return Err(refuse("its name is not UTF-8"));
    };
    match parent.metadata() {
        Ok(dir) if dir.is_dir() => {}
        Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(refuse(e.to_string())),
        _ => return Ok(None),
    }
    let old = Snapshot::read_up_to(&sys::open_profile_dir(parent)?, name, MAX_HINT_BYTES)?;
    let Some(before) = old.bytes().map(<[u8]>::to_vec) else { return Ok(None) };
    let text = String::from_utf8_lossy(&before);
    if !holds_hint(&text) {
        return Ok(None);
    }
    let rest = without_hint(str::from_utf8(&before).map_err(|_| refuse("it is not UTF-8"))?).ok_or_else(|| refuse(EDITED))?;
    // A file that came with the hint goes, but no link of a person may lead to nothing then.
    let after = Some(rest.into_bytes()).filter(|rest| !rest.is_empty() || !text.starts_with(BEGIN) || is_linked(home, path));
    Ok(Some(Removal { path: path.to_owned(), before, after, is_link: false, unread: None }))
}
