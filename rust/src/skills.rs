#![forbid(unsafe_code)]
//! Native `goodfence skills install` for hosts without the Python CLI (Windows): COPY the bundled skill into
//! each client's skills directory, because symlinks need privileges there, and write a version marker.
//!
//! Only content that matches a shipped hash is ever overwritten. A user-edited `SKILL.md`, a link, or any other
//! entry already at the destination is preserved and reported. Managed routing snippets in `CLAUDE.md` and
//! friends are not edited natively.

use crate::stop::safe_display_text;
use crate::sys::{self, SafeDirHandle};
use crate::types::{EntryKind, ErrorKind, FenceError, FenceResult};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Byte-identical to `src/goodfence/_data/skills/goodfence/SKILL.md` (a unit test enforces it); a copy because the
/// reproducible native build sees only `rust/`.
pub const SKILL_MD: &str = include_str!("../assets/SKILL.md");
pub const MARKER_NAME: &str = ".goodfence-skill-version";
const CLIENTS: [&str; 3] = ["claude", "codex", "gemini"];

/// SHA-256 of every `SKILL.md` goodfence has shipped before this build. The current text is added at run time.
const SHIPPED: [&str; 8] = [
    "177910085d78741bf223620401640bd50c2c15596ed5d96631c6458e42872d2e", // v0.3.0
    "8fd6d22b84a47381df34e6113010b2947aacfd93d9ca10f9992a3fa4b95c9f10", // v0.4.0
    "85698ff231e3b2ca301b3737ffbd42b0858c5ec1b53252e1af7b281c4631567c", // v0.5.0
    "6090b6b0ed7537f23272a3f5cd3bac11535897b75caf86e4484ec39ee50b9d32", // v0.5.2
    "8120ebffee718328a0878a5259eb28a6db3151b47e518df4318b9fa455464090", // v0.6.0
    "c40a988aaa9bdbc89652620a5f9d1a78206ff3a951612844dccea3e7dd5a19d2", // v0.11.0
    "56c24905afd9650029dd22deae5dfb3add440c7f81e7bca07ab06ff9dc426757", // v0.12.0
    "7b3831fc35b4db3e95bdd03ddd7af585971cba7055d804170e0bd28d33a91a50", // v0.13.0
];

/// The same block `agent/next_steps.py` prints (a test compares the two sources).
pub const NEXT_STEPS: &str = "goodfence next steps\n\
\x20 Stop hook:      goodfence hook stop-config --host <claude-code|codex>\n\
\x20 Pre-push gate:  see `goodfence attach --help` (--pre-push)\n\
\x20 Local counts:   goodfence impact --enable-local\n\
\x20                 optional, off by default, never uploaded; a person must run it in a terminal\n";

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::with_capacity(64), |mut out, b| { let _ = write!(out, "{b:02x}"); out })
}

fn refuse(msg: impl Into<String>) -> FenceError { FenceError::new(ErrorKind::IoRefusal, "goodfence-skills", msg) }

fn marker_text(hash: &str) -> String { format!("goodfence {}\nsha256 {hash}\n", env!("CARGO_PKG_VERSION")) }

fn is_plain(path: &Path, dir: bool) -> bool {
    path.symlink_metadata().is_ok_and(|m| !m.file_type().is_symlink() && if dir { m.is_dir() } else { m.is_file() })
}

enum Outcome { Installed, Updated, Unchanged, Preserved(&'static str) }

fn install_one(dir: &Path, text: &str, shipped: &[&str], dry_run: bool) -> FenceResult<Outcome> {
    let unrelated = Outcome::Preserved("unrelated entry preserved");
    match dir.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if dry_run { return Ok(Outcome::Installed); }
        }
        Ok(_) if is_plain(dir, true) => {}
        _ => return Ok(unrelated),
    }
    let client = dir.parent().and_then(Path::parent).ok_or_else(|| refuse("missing client directory"))?;
    #[cfg(windows)]
    let client = sys::open_profile_dir(client)?;
    #[cfg(unix)]
    let client = SafeDirHandle::open_root(client)?;
    let descend = if dry_run { SafeDirHandle::open_child_dir } else { SafeDirHandle::ensure_child_dir };
    let dest = descend(&descend(&client, "skills")?, "goodfence")?;
    // Bind inspection and both publications to this same directory. Preserve
    // links, cloud placeholders and other non-file entries without reading them.
    let entries = dest.read_dir_entries()?;
    let entry = |name: &str| entries.iter().find(|e| e.raw_name == name.as_bytes()
        || (cfg!(windows) && e.raw_name.eq_ignore_ascii_case(name.as_bytes())));
    let skill = entry("SKILL.md");
    let marker = entry(MARKER_NAME);
    if [skill, marker].into_iter().flatten().any(|e| e.kind != EntryKind::File) {
        return Ok(unrelated);
    }
    let read = |name: &str, meta: &crate::types::DirEntryMeta| {
        let (file, _) = dest.open_child_file(name, Some(&meta.identity))?;
        file.read_all_bounded(meta.identity.size).map(|(bytes, _)| bytes)
    };
    let current = sha256_hex(text.as_bytes());
    let existing = skill.map(|e| read("SKILL.md", e)).transpose()?;
    let outcome = match existing.as_deref().map(sha256_hex) {
        None => Outcome::Installed,
        Some(h) if h == current => Outcome::Unchanged,
        Some(h) if shipped.contains(&h.as_str()) => Outcome::Updated,
        Some(_) => return Ok(Outcome::Preserved("user-edited SKILL.md preserved")),
    };
    if !dry_run {
        if !matches!(outcome, Outcome::Unchanged) {
            sys::atomic_write_private(&dest, "SKILL.md", text.as_bytes())?;
        }
        let expected = marker_text(&current);
        if marker.map(|e| read(MARKER_NAME, e)).transpose()?.as_deref() != Some(expected.as_bytes()) {
            sys::atomic_write_private(&dest, MARKER_NAME, expected.as_bytes())?;
        }
    }
    Ok(outcome)
}

/// Install into every client directory found under `home`; the returned lines are what the CLI prints.
pub fn install(home: &Path, text: &str, dry_run: bool) -> FenceResult<Vec<String>> {
    let (prefix, mut lines) = (if dry_run { "[dry-run] " } else { "" }, Vec::new());
    for client in CLIENTS {
        if !is_plain(&home.join(format!(".{client}")), true) { continue; }
        let skills = home.join(format!(".{client}")).join("skills");
        let dir = skills.join("goodfence");
        // `symlink_metadata` on `dir` follows a linked `skills/`, so the parent is checked on its own: a link or a
        // file there is preserved and nothing is written through it. An absent parent is created by the install.
        if !matches!(skills.symlink_metadata(), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound) && !is_plain(&skills, true) {
            lines.push(format!("[skip] {client}: unrelated entry preserved at {}", skills.display()));
            continue;
        }
        lines.push(match install_one(&dir, text, &SHIPPED, dry_run)? {
            Outcome::Preserved(why) => format!("[skip] {client}: {why} at {}", dir.display()),
            done => {
                let word = match done { Outcome::Installed => "installed", Outcome::Updated => "updated", _ => "unchanged" };
                format!("{prefix}{client}: {word} {}", dir.display())
            }
        });
    }
    if lines.is_empty() { lines.push(format!("no client config directories found under {}", home.display())); }
    Ok(lines)
}

fn home_dir() -> FenceResult<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from).filter(|p| p.is_absolute())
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
            if !dry_run { eprint!("{NEXT_STEPS}"); }
            0
        }
        Err(e) => { eprintln!("ERROR: {}", safe_display_text(&e.message)); 2 }
    })
}

#[cfg(test)]
mod tests;
