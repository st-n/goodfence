#![forbid(unsafe_code)]
//! Native `goodfence skills install` for hosts without the Python CLI (Windows): COPY the bundled skill into
//! each client's skills directory, because symlinks need privileges there, and write a version marker.
//!
//! Only content that matches a shipped hash is ever overwritten. A user-edited `SKILL.md`, a link, or any other
//! entry already at the destination is preserved and reported. Managed routing snippets in `CLAUDE.md` and
//! friends are not edited natively.

use crate::hosts::{HOSTS, HostSpec};
use crate::stop::safe_display_text;
use crate::sys::{self, SafeDirHandle};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult, FileIdentity};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Byte-identical to `src/goodfence/_data/skills/goodfence/SKILL.md` (a unit test enforces it); a copy because the
/// reproducible native build sees only `rust/`.
pub const SKILL_MD: &str = include_str!("../assets/SKILL.md");
pub const MARKER_NAME: &str = ".goodfence-skill-version";

/// SHA-256 of every `SKILL.md` goodfence has shipped before this build. The current text is added at run time.
const SHIPPED: [&str; 12] = [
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

fn refuse(msg: impl Into<String>) -> FenceError {
    FenceError::new(ErrorKind::IoRefusal, "goodfence-skills", msg)
}

fn marker_text(hash: &str) -> String {
    format!("goodfence {}\nsha256 {hash}\n", env!("CARGO_PKG_VERSION"))
}

const MAX_SKILL_BYTES: u64 = 64 * 1024;
const SKILL_NAME: &str = "SKILL.md";
const UNRELATED: Outcome = Outcome::Preserved("unrelated entry preserved");

enum Outcome {
    Installed,
    Updated,
    Unchanged,
    Preserved(&'static str),
}

struct Snapshot {
    name: &'static str,
    existing: Option<(Vec<u8>, FileIdentity)>,
}

impl Snapshot {
    fn read(dir: &SafeDirHandle, name: &'static str) -> FenceResult<Self> {
        // Look up the actual publication name, including NTFS equivalents
        // outside ASCII case folding. Only a missing entry counts as absent.
        let existing = match dir.lookup_child(name)? {
            None => None,
            Some(entry) if entry.kind == EntryKind::File => {
                let (file, _) = dir.open_child_file(name, Some(&entry.identity))?;
                Some(file.read_all_bounded(MAX_SKILL_BYTES)?)
            }
            Some(_) => {
                return Err(FenceError::new(
                    ErrorKind::CustodyEscape,
                    "goodfence-skill-type",
                    "expected a regular file",
                ));
            }
        };
        Ok(Self { name, existing })
    }

    fn bytes(&self) -> Option<&[u8]> {
        self.existing.as_ref().map(|(data, _)| data.as_slice())
    }

    fn recheck(&self, dir: &SafeDirHandle) -> FenceResult<()> {
        let now = dir.lookup_child(self.name)?.map(|e| e.identity);
        if now != self.existing.as_ref().map(|(_, id)| *id) {
            return Err(churn());
        }
        Ok(())
    }

    #[cfg(any(windows, test))]
    fn unambiguous(&self, entries: &[crate::types::DirEntryMeta]) -> bool {
        let mut matches = entries.iter().filter(|e| e.raw_name.eq_ignore_ascii_case(self.name.as_bytes()));
        match (matches.next(), &self.existing) {
            (None, None) => true,
            (Some(entry), Some((_, id))) => matches.next().is_none() && entry.identity.file_id == id.file_id,
            _ => false,
        }
    }
}

fn churn() -> FenceError {
    FenceError::new(ErrorKind::ConcurrentChurn, "goodfence-skill-churn", "skill destination changed")
}

fn publish(dir: &SafeDirHandle, skill: &Snapshot, marker: &Snapshot, text: &[u8], expected: &[u8]) -> FenceResult<()> {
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
fn restore_marker(dir: &SafeDirHandle, old: &Snapshot, text: &[u8], expected: &[u8]) -> FenceResult<()> {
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

/// Inspect installed skills across all registry hosts with `skill_rel` (read-only, never follows links).
pub(crate) fn scan_installed_skills(home: &Path) -> FenceResult<Vec<SkillInstallStatus>> {
    let profile = sys::open_profile_dir(home)?;
    let current_hash = sha256_hex(SKILL_MD.as_bytes());
    let mut out = Vec::new();
    for spec in HOSTS {
        if spec.skill_client.is_empty() || spec.skill_rel.is_empty() {
            continue;
        }
        let Some(detect_ok) = host_skill_detected(&profile, spec)? else {
            continue;
        };
        let path = join_rel(home, spec.skill_rel);
        let legacy_paths: Vec<PathBuf> = spec
            .legacy_skill_rels
            .iter()
            .filter(|rel| legacy_entry_present(&profile, rel))
            .map(|rel| join_rel(home, rel))
            .collect();
        let state = if !detect_ok {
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
    let profile = sys::open_profile_dir(home)?;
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
    let profile = sys::open_profile_dir(home)?;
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

fn home_dir() -> FenceResult<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| refuse(format!("{var} is not set to an absolute path")))
}

/// `goodfence skills install [--dry-run]`; `None` means the arguments are not natively supported.
pub fn run(args: &[String]) -> Option<i32> {
    let dry_run = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["install"] => false,
        ["install", "--dry-run"] => true,
        _ => return None,
    };
    Some(match home_dir().and_then(|home| install(&home, SKILL_MD, dry_run)) {
        Ok(lines) => {
            lines.iter().for_each(|l| println!("{}", safe_display_text(l)));
            if !dry_run {
                eprint!("{NEXT_STEPS}");
            }
            0
        }
        Err(e) => {
            eprintln!("ERROR: {}", safe_display_text(&e.message));
            2
        }
    })
}

#[cfg(test)]
mod tests;
