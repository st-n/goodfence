#![forbid(unsafe_code)]
//! `goodfence skills install`. Linux and macOS get links, see `links`. On Windows links need privileges, so each client's
//! skills directory gets a COPY of the bundled skill and a version marker.
//!
//! Only content that matches a shipped hash is ever overwritten. A user-edited `SKILL.md`, a link, or any other
//! entry already at the destination is preserved and reported. On Windows the routing snippets in `CLAUDE.md` and
//! friends are not edited.

mod files;
#[cfg(unix)]
mod links;

pub use files::SKILL_MD;

#[cfg(test)]
use files::MAX_SKILL_BYTES;
pub(crate) use files::{EDITED, HINT, Removal, around, holds_hint};
use files::{SKILL_NAME, Snapshot, churn, refuse};
use crate::hosts::{HOSTS, HostSpec};
use crate::stop::safe_display_text;
use crate::sys::{self, SafeDirHandle};
use crate::types::{ErrorKind, FenceResult};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

pub const MARKER_NAME: &str = ".goodfence-skill-version";

/// SHA-256 of every `SKILL.md` goodfence has shipped before this build. The current text is added at run time.
const SHIPPED: [&str; 13] = [
    "177910085d78741bf223620401640bd50c2c15596ed5d96631c6458e42872d2e", // v0.3.0
    "8fd6d22b84a47381df34e6113010b2947aacfd93d9ca10f9992a3fa4b95c9f10", // v0.4.0
    "85698ff231e3b2ca301b3737ffbd42b0858c5ec1b53252e1af7b281c4631567c", // v0.5.0
    "6090b6b0ed7537f23272a3f5cd3bac11535897b75caf86e4484ec39ee50b9d32", // v0.5.2
    "8120ebffee718328a0878a5259eb28a6db3151b47e518df4318b9fa455464090", // v0.6.0
    "c40a988aaa9bdbc89652620a5f9d1a78206ff3a951612844dccea3e7dd5a19d2", // v0.11.0
    "56c24905afd9650029dd22deae5dfb3add440c7f81e7bca07ab06ff9dc426757", // v0.12.0
    "7b3831fc35b4db3e95bdd03ddd7af585971cba7055d804170e0bd28d33a91a50", // v0.13.0
    "cb8865e38a1e4f09fb397762c7155f56bf75010e34e9b63a7a7a4e58bec9339d", // v0.14.0-v0.14.2
    "c5777fee568749ff9439e41680980b6dd14d94abaf9994bb20c67d6e0158b6f6", // v0.15.x
    "11c68d7a1c42515bf7d10df95bf14c4b1db66a94d63b6d99900de156df8bdbb5", // v0.16.0
    "a12fd47f647eb1a71584b94b65f1a1a60ff47f65c07868ea8868c1099efa5ff2", // v0.17.0
    "28bb1e8964469f14126f6b0f78ebddf7f8ad4cace7ebda149172300b62f4a099", // v0.18.0
];

/// The same block `agent/next_steps.py` prints (a test compares the two sources).
pub const NEXT_STEPS: &str = "goodfence next steps\n\
\x20 Stop hook:      goodfence hook stop-config --host <claude-code|codex|antigravity>\n\
\x20 Pre-push gate:  see `goodfence attach --help` (--pre-push)\n\
\x20 Local counts:   goodfence impact --enable-local\n\
\x20                 optional, off by default, never uploaded; a person must run it in a terminal\n";

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn marker_text(hash: &str) -> String {
    format!("goodfence {}\nsha256 {hash}\n", env!("CARGO_PKG_VERSION"))
}

const UNRELATED: Outcome = Outcome::Preserved("unrelated entry preserved");

enum Outcome {
    Installed,
    Updated,
    Unchanged,
    Preserved(&'static str),
}

fn publish(dir: &SafeDirHandle, skill: &Snapshot<'_>, marker: &Snapshot<'_>, text: &[u8], expected: &[u8]) -> FenceResult<()> {
    // Publish metadata first so a marker refusal cannot leave a new skill
    // behind. Each rename is atomic, and a rerun repairs an interrupted pair.
    crate::failpoints::hit("skills_before_publish");
    let repair = marker.bytes() != Some(expected);
    if repair {
        sys::atomic_write_profile_with(dir, MARKER_NAME, expected, sys::WriteBudget::Patient, || {
            skill.recheck(dir)?;
            marker.recheck(dir)
        })?;
    }
    if skill.bytes() == Some(text) {
        return Ok(());
    }
    let result = sys::atomic_write_profile_with(dir, SKILL_NAME, text, sys::WriteBudget::Patient, || {
        if Snapshot::read(dir, MARKER_NAME)?.bytes() != Some(expected) {
            return Err(churn());
        }
        skill.recheck(dir)
    });
    if result.is_err() && repair {
        let _ = restore_marker(dir, marker, text, expected);
    }
    result
}

// Leave a concurrent successful installation intact. Never undo a changed
// marker or mask the original publication error if restoration fails.
fn restore_marker(dir: &SafeDirHandle, old: &Snapshot<'_>, text: &[u8], expected: &[u8]) -> FenceResult<()> {
    let current = Snapshot::read(dir, MARKER_NAME)?;
    let still_incomplete = || -> FenceResult<()> {
        current.recheck(dir)?;
        if Snapshot::read(dir, SKILL_NAME)?.bytes() == Some(text) {
            return Err(churn());
        }
        Ok(())
    };
    if current.bytes() != Some(expected) || Snapshot::read(dir, SKILL_NAME)?.bytes() == Some(text) {
        return Ok(());
    }
    if let Some(data) = old.bytes() {
        sys::atomic_write_profile_with(dir, MARKER_NAME, data, sys::WriteBudget::Patient, still_incomplete)
    } else {
        still_incomplete()?;
        dir.unlink_child(MARKER_NAME)
    }
}

fn install_at_dest(dest: &SafeDirHandle, text: &str, shipped: &[&str], dry_run: bool) -> FenceResult<Outcome> {
    let skill = Snapshot::read(dest, SKILL_NAME)?;
    let marker = Snapshot::read(dest, MARKER_NAME)?;
    #[cfg(windows)]
    {
        // A case-sensitive directory can contain multiple ASCII spellings.
        let entries = dest.read_dir_entries()?;
        if !skill.unambiguous(&entries) || !marker.unambiguous(&entries) {
            return Ok(UNRELATED);
        }
    }
    let current = sha256_hex(text.as_bytes());
    let expected = marker_text(&current);
    let outcome = match skill.bytes().map(sha256_hex) {
        None => Outcome::Installed,
        Some(h) if h == current && marker.bytes() == Some(expected.as_bytes()) => return Ok(Outcome::Unchanged),
        Some(h) if h == current || shipped.contains(&h.as_str()) => Outcome::Updated,
        Some(_) => return Ok(Outcome::Preserved("user-edited SKILL.md preserved")),
    };
    if !dry_run {
        publish(dest, &skill, &marker, text.as_bytes(), expected.as_bytes())?;
    }
    Ok(outcome)
}

#[cfg(test)]
fn install_one(client: &SafeDirHandle, text: &str, shipped: &[&str], dry_run: bool) -> FenceResult<Outcome> {
    let dest = if dry_run {
        match client.try_open_profile_client_rel(&["skills", "goodfence"])? {
            Some(d) => d,
            None => return Ok(Outcome::Installed),
        }
    } else {
        client.ensure_profile_client_rel(&["skills", "goodfence"])?
    };
    install_at_dest(&dest, text, shipped, dry_run)
}

fn join_rel(home: &Path, rel: &str) -> PathBuf {
    let mut path = home.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() {
            path.push(seg);
        }
    }
    path
}

fn rel_parts(rel: &str) -> Vec<&str> {
    rel.split('/').filter(|s| !s.is_empty()).collect()
}

fn legacy_entry_present(profile: &SafeDirHandle, rel: &str) -> bool {
    let parts = rel_parts(rel);
    let Some((&leaf, parents)) = parts.split_last() else {
        return false;
    };
    let parent = if parents.is_empty() {
        return profile.lookup_child(leaf).ok().flatten().is_some();
    } else {
        match profile.try_open_profile_client_rel(parents) {
            Ok(Some(dir)) => dir,
            _ => return false,
        }
    };
    parent.lookup_child(leaf).ok().flatten().is_some()
}

fn host_skill_detected(profile: &SafeDirHandle, spec: &HostSpec) -> FenceResult<Option<bool>> {
    let detect_parts = rel_parts(spec.detect_dir);
    let detected = match profile.try_open_profile_client_rel(&detect_parts) {
        Ok(Some(_)) => return Ok(Some(true)),
        Ok(None) => false,
        Err(e) if e.kind == ErrorKind::CustodyEscape => return Ok(Some(false)),
        Err(e) => return Err(e),
    };
    if !detected {
        let skill_parts = rel_parts(spec.skill_rel);
        if let Some(&root_seg) = skill_parts.first()
            && detect_parts.first() != Some(&root_seg)
        {
            match profile.try_open_profile_client_rel(&[root_seg]) {
                Ok(Some(_)) => return Ok(Some(true)),
                Ok(None) => {}
                Err(e) if e.kind == ErrorKind::CustodyEscape => return Ok(Some(false)),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(None)
}

/// Read-only status of a host's skill installation for `goodfence doctor --install`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SkillInstallStatus {
    pub client: &'static str,
    pub path: PathBuf,
    pub state: &'static str,
    pub legacy_paths: Vec<PathBuf>,
}

/// Whether `install` made this link, in this version.
fn is_ours(home: &Path, path: &Path) -> bool {
    #[cfg(unix)]
    return links::state(home, path) == Some("current");
    #[cfg(not(unix))]
    return { let _ = (home, path); false };
}

/// Inspect installed skills across all registry hosts with `skill_rel` (read-only, never follows links).
pub(crate) fn scan_installed_skills(home: &Path) -> FenceResult<Vec<SkillInstallStatus>> {
    let profile = crate::supervisor::open_settings_dir(home)?;
    let current_hash = sha256_hex(SKILL_MD.as_bytes());
    let mut out = Vec::new();
    for spec in HOSTS {
        if spec.skill_client.is_empty() || spec.skill_rel.is_empty() {
            continue;
        }
        // `install` follows the variables with which a client moves its folder.
        #[cfg(unix)]
        let (moved, at) = (links::is_there(home, spec), |rel: &str| links::place(home, spec, rel));
        #[cfg(not(unix))]
        let (moved, at) = (false, |rel: &str| join_rel(home, rel));
        let Some(detect_ok) = host_skill_detected(&profile, spec)?.or(moved.then_some(true)) else {
            continue;
        };
        let path = at(spec.skill_rel);
        let legacy_paths: Vec<PathBuf> = spec
            .legacy_skill_rels
            .iter()
            .map(|rel| at(rel))
            .filter(|path| path.symlink_metadata().is_ok() && !is_ours(home, path))
            .collect();
        #[cfg(unix)]
        let linked = links::state(home, &path);
        #[cfg(not(unix))]
        let linked = None;
        let state = if let Some(state) = linked {
            state
        } else if !detect_ok {
            "symlinked"
        } else {
            let parts = rel_parts(spec.skill_rel);
            match profile.try_open_profile_client_rel(&parts) {
                Ok(None) => "missing",
                Ok(Some(dest)) => match Snapshot::read(&dest, SKILL_NAME) {
                    Ok(snap) => match snap.bytes().map(sha256_hex) {
                        None => "missing",
                        Some(h) if h == current_hash => "current",
                        Some(h) if SHIPPED.contains(&h.as_str()) => "stale",
                        Some(_) => "custom",
                    },
                    Err(e) if e.kind == ErrorKind::CustodyEscape => "symlinked",
                    Err(_) => "unreadable",
                },
                Err(e) if e.kind == ErrorKind::CustodyEscape => "symlinked",
                Err(_) => "unreadable",
            }
        };
        out.push(SkillInstallStatus {
            client: spec.skill_client,
            path,
            state,
            legacy_paths,
        });
    }
    Ok(out)
}

/// Read-only check of whether a detected host needs `SKILL.md` installed or updated (`setup --apply` on Windows).
/// Returns `Ok(Some((skill_md_path, existing_bytes)))` only when `install_for_hosts` would write `SKILL.md`.
pub(crate) fn plan_skill_for_host(
    home: &Path,
    spec: &HostSpec,
    text: &str,
) -> FenceResult<Option<(PathBuf, Option<Vec<u8>>)>> {
    if spec.skill_client.is_empty() || spec.skill_rel.is_empty() {
        return Ok(None);
    }
    let profile = crate::supervisor::open_settings_dir(home)?;
    if host_skill_detected(&profile, spec)? != Some(true) {
        return Ok(None);
    }
    let skill_path = join_rel(home, spec.skill_rel).join(SKILL_NAME);
    let parts = rel_parts(spec.skill_rel);
    let dest = match profile.try_open_profile_client_rel(&parts) {
        Ok(Some(d)) => d,
        Ok(None) => return Ok(Some((skill_path, None))),
        Err(e) if e.kind == ErrorKind::CustodyEscape => return Ok(None),
        Err(e) => return Err(e),
    };
    let (skill, marker) = match (Snapshot::read(&dest, SKILL_NAME), Snapshot::read(&dest, MARKER_NAME)) {
        (Ok(s), Ok(m)) => (s, m),
        (Err(e), _) | (_, Err(e)) if e.kind == ErrorKind::CustodyEscape || e.code == "goodfence-read-oversize" => {
            return Ok(None);
        }
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    let current = sha256_hex(text.as_bytes());
    let expected = marker_text(&current);
    match skill.bytes().map(sha256_hex) {
        None => Ok(Some((skill_path, None))),
        Some(h) if h == current && marker.bytes() == Some(expected.as_bytes()) => Ok(None),
        Some(h) if h == current || SHIPPED.contains(&h.as_str()) => {
            Ok(Some((skill_path, skill.bytes().map(ToOwned::to_owned))))
        }
        Some(_) => Ok(None),
    }
}

/// Install into every detected client directory found under the profile (optionally filtered to `host_ids`).
pub fn install_for_hosts(
    home: &Path,
    text: &str,
    host_ids: Option<&[&str]>,
    dry_run: bool,
) -> FenceResult<Vec<String>> {
    let (prefix, mut lines) = (if dry_run { "[dry-run] " } else { "" }, Vec::new());
    let profile = crate::supervisor::open_settings_dir(home)?;
    for spec in HOSTS {
        if spec.skill_client.is_empty() || spec.skill_rel.is_empty() {
            continue;
        }
        if let Some(ids) = host_ids
            && !ids.contains(&spec.id)
        {
            continue;
        }
        let Some(detect_ok) = host_skill_detected(&profile, spec)? else {
            continue;
        };
        let dir = join_rel(home, spec.skill_rel);
        let parts = rel_parts(spec.skill_rel);
        let result = if detect_ok {
            let opened = if dry_run {
                profile.try_open_profile_client_rel(&parts)
            } else {
                profile.ensure_profile_client_rel(&parts).map(Some)
            };
            match opened {
                Ok(None) => Ok(Outcome::Installed),
                Ok(Some(dest)) => install_at_dest(&dest, text, &SHIPPED, dry_run),
                Err(e) => Err(e),
            }
        } else {
            Ok(UNRELATED)
        };
        let outcome = match result {
            Err(e) if e.kind == ErrorKind::CustodyEscape => UNRELATED,
            Err(e) if e.code == "goodfence-read-oversize" => {
                Outcome::Preserved("oversized user-edited skill or marker preserved")
            }
            other => other?,
        };
        lines.push(match outcome {
            Outcome::Preserved(why) => format!("[skip] {}: {why} at {}", spec.skill_client, dir.display()),
            done => {
                let word = match done {
                    Outcome::Installed => "installed",
                    Outcome::Updated => "updated",
                    _ => "unchanged",
                };
                format!("{prefix}{}: {word} {}", spec.skill_client, dir.display())
            }
        });
        for &legacy_rel in spec.legacy_skill_rels {
            if legacy_entry_present(&profile, legacy_rel) {
                let legacy_path = join_rel(home, legacy_rel);
                lines.push(format!(
                    "[legacy] {}: legacy skill detected at {} (canonical: {})",
                    spec.skill_client,
                    legacy_path.display(),
                    dir.display()
                ));
            }
        }
    }
    if lines.is_empty() {
        lines.push(format!("no client config directories found under {}", home.display()));
    }
    Ok(lines)
}

/// Install into every client directory found under the profile using `crate::hosts` multi-segment skill roots.
pub fn install(home: &Path, text: &str, dry_run: bool) -> FenceResult<Vec<String>> {
    install_for_hosts(home, text, None, dry_run)
}

/// What `skills install` and `setup --apply` have put there for a client, and what of it somebody changed.
pub(crate) fn removals(home: &Path, spec: &HostSpec) -> Vec<Removal> {
    if spec.skill_client.is_empty() {
        return vec![];
    }
    #[cfg(unix)]
    let found = links::removals(home, spec);
    #[cfg(not(unix))]
    let found = copied(home, spec).unwrap_or_else(|e| vec![Removal::unread(join_rel(home, spec.skill_rel), e.message)]);
    found
}

/// Checks again that nobody changed it since it was shown.
pub(crate) fn remove(path: &Path, before: &[u8], after: Option<&[u8]>, is_link: bool) -> FenceResult<()> {
    let gone = |e: std::io::Error| refuse(format!("cannot delete {}: {e}", path.display()));
    if is_link {
        let now = std::fs::read_link(path).map_err(gone)?;
        return if now.as_os_str().as_encoded_bytes() == before { std::fs::remove_file(path).map_err(gone) } else { Err(churn()) };
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|name| name.to_str())) else { return Err(churn()) };
    let folder = sys::open_profile_dir(parent)?;
    if let Some(after) = after {
        let written = crate::verbs::attach::checkout::rewrite_as(&folder, name, |mode| mode, |now| (now == Some(before)).then(|| after.to_vec()))?;
        return if written { Ok(()) } else { Err(churn()) };
    }
    let now = Snapshot::read_up_to(&folder, name, before.len() as u64)?;
    if now.bytes() != Some(before) {
        return Err(churn());
    }
    now.recheck(&folder)?;
    folder.unlink_child(name)
}

/// A copy of ours, as Windows has them. One that somebody edited stays.
#[cfg(any(windows, test))]
fn copied(home: &Path, spec: &HostSpec) -> FenceResult<Vec<Removal>> {
    let profile = crate::supervisor::open_settings_dir(home)?;
    let dest = match profile.try_open_profile_client_rel(&rel_parts(spec.skill_rel)) {
        Ok(Some(dest)) => dest,
        Ok(None) => return Ok(vec![]),
        Err(e) if e.kind == ErrorKind::CustodyEscape => return Ok(vec![]),
        Err(e) => return Err(e),
    };
    let (skill, marker) = (Snapshot::read(&dest, SKILL_NAME)?, Snapshot::read(&dest, MARKER_NAME)?);
    let (Some(text), Some(mark)) = (skill.bytes(), marker.bytes()) else { return Ok(vec![]) };
    let hash = sha256_hex(text);
    let is_ours = hash == sha256_hex(SKILL_MD.as_bytes()) || SHIPPED.contains(&hash.as_str());
    let at = |name: &str| join_rel(home, spec.skill_rel).join(name);
    let row = |name: &str, bytes: &[u8]| Removal { path: at(name), before: bytes.to_vec(), after: None, is_link: false, unread: None };
    Ok(if is_ours { vec![row(SKILL_NAME, text), row(MARKER_NAME, mark)] } else { vec![Removal::unread(at(SKILL_NAME), "somebody edited it, so it stays".into())] })
}

fn home_dir() -> FenceResult<PathBuf> {
    let home = crate::custody::home::settings_home()?;
    if home.is_dir() { Ok(home) } else { Err(refuse(format!("home folder `{}` does not exist", home.display()))) }
}

/// `goodfence skills install [--dry-run]`; `None` means the arguments are not natively supported.
pub fn run(args: &[String]) -> Option<i32> {
    let (command, options) = args.split_first()?;
    let (mut dry_run, mut source) = (false, None);
    let mut it = crate::check::split_options(options);
    while let Some(word) = it.next() {
        match word {
            "--dry-run" => dry_run = true,
            // A copy on Windows must be one that an update knows again.
            "--source" if cfg!(unix) => source = Some(it.next().filter(|dir| !dir.is_empty())?),
            _ => return None,
        }
    }
    if command != "install" {
        return None;
    }
    #[cfg(unix)]
    let install = |home: PathBuf| links::install(&home, source.map(Path::new), dry_run);
    #[cfg(not(unix))]
    let install = |home: PathBuf| {
        let _: Option<&str> = source;
        install(&home, SKILL_MD, dry_run)
    };
    Some(match home_dir().and_then(install) {
        Ok(lines) => {
            let text: String = lines.iter().map(|l| format!("{}\n", safe_display_text(l))).collect();
            let said = crate::check::render::print(text.as_bytes()).and(crate::check::render::print_beside(if dry_run { "" } else { NEXT_STEPS }));
            crate::check::render::end("skills", said, !dry_run, 0)
        }
        Err(e) => {
            eprintln!("ERROR: {}", safe_display_text(&e.message));
            2
        }
    })
}

#[cfg(test)]
mod tests;
#[cfg(all(test, unix))]
mod links_tests;
