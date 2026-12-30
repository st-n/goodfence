//! Secrets in a text that is about to leave this computer.
use super::chars::{Span, trim};
use super::spans;
use super::unfold::forms;
use crate::graph::sha256;
use crate::custody::home::{Use, bind, locate};
use crate::sys;
use crate::types::{ErrorKind, FenceError, FenceResult};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::path::Path;
use std::sync::LazyLock;

/// The code of an error that means: a secret, or a text too long to search. Nothing is wrong with the program.
pub const REFUSED: &str = "goodfence-secret";
const MAX_BYTES: usize = 8 << 20;
const ALLOWLIST: &str = "review-allowlist.txt";
const MAX_ALLOWLIST: u64 = 256 << 10;
/// So many secrets of one rule are named. The answer is no after the first.
const NAMED_PER_RULE: u32 = 16;
/// Shorter values of the environment, such as `true` or a user name, stand in every text.
const MIN_VALUE: usize = 8;

/// Which text it is. The name of a file may be a key itself, so a message has the number of the file and never its name.
#[derive(Clone, Copy)]
pub enum Place {
    /// The only one of its kind.
    The(&'static str),
    Path(usize),
    /// The number of a file and which side of it.
    Side(usize, &'static str),
}

impl From<&'static str> for Place {
    fn from(name: &'static str) -> Self {
        Self::The(name)
    }
}

impl fmt::Display for Place {
    fn fmt(&self, to: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::The(name) => to.write_str(name),
            Self::Path(number) => write!(to, "path:E{number:04}"),
            Self::Side(number, side) => write!(to, "E{number:04}:{side}"),
        }
    }
}

/// `Err` names each secret by its rule, line and a keyed digest, never by its text. `allowed` holds the names that
/// `goodfence allowlist-hash` gives.
pub fn clear(data: &[u8], place: impl Into<Place>, allowed: &BTreeSet<String>) -> FenceResult<()> {
    let place = place.into();
    let spans = search(data, place)?;
    let mut counts = BTreeMap::new();
    let mut hits = Vec::new();
    for span in &spans {
        let count = counts.entry(span.rule).or_insert(0);
        if *count < NAMED_PER_RULE && !excused(data, span, allowed) {
            *count += 1;
            hits.push(span);
        }
    }
    if hits.is_empty() {
        return Ok(());
    }
    hits.sort_by_key(|span| span.start);
    let (mut line, mut at) = (1, 0);
    let mut lines: Vec<_> = hits.iter().map(|span| {
        line += breaks(&data[at..span.start]);
        at = span.start;
        (line, span.rule, digest(span.rule, &data[span.start..span.end]))
    }).collect();
    lines.sort();
    Err(detected(&lines.iter().map(|(line, rule, digest)| hit(rule, place, *line, digest)).collect::<Vec<_>>().join("; ")))
}

/// The names under which `clear` lets the secrets of `data` pass, sorted.
pub fn names(data: &[u8]) -> FenceResult<BTreeSet<String>> {
    Ok(search(data, "the text".into())?.iter().filter_map(|span| name(data, span)).collect())
}

/// `Err` if a value of the environment stands in `data`: as it is, trimmed, or wrapped in any way that `clear` knows.
pub fn check_no_env_leak(data: &[u8], values: &[Vec<u8>], place: impl Into<Place>) -> FenceResult<()> {
    let place = place.into();
    let long = |value: &&[u8]| value.len() >= MIN_VALUE;
    let values: Vec<_> = values.iter().flat_map(|value| [&value[..], trim(value)]).filter(long).collect();
    let mut leak = None;
    let all = forms(data, |view| {
        let start = |value: &[u8]| memchr::memmem::find(&view.text, value).map(|at| view.origin(at, at + value.len()).0);
        leak = leak.or_else(|| values.iter().find_map(|value| Some((start(value)?, *value))));
    });
    if let Some((at, value)) = leak {
        return Err(detected(&hit("env-leak", place, 1 + breaks(&data[..at]), &digest("env-leak", value))));
    }
    if all { Ok(()) } else { Err(too_deep(place)) }
}

/// The names in `~/.config/goodfence/review-allowlist.txt`. Without the file: none.
pub fn allowed() -> FenceResult<BTreeSet<String>> {
    locate(Use::Settings)?.map_or_else(|| Ok(BTreeSet::new()), |home| allowed_in(&home))
}

fn allowed_in(home: &Path) -> FenceResult<BTreeSet<String>> {
    // Follow links on HOME with owner and world-write checks on every traversed ancestor; below HOME, follow none.
    let (home, exists) = bind(home, Use::Settings, &format!("`~/.config/goodfence/{ALLOWLIST}`"))
        .map_err(|e| FenceError::new(e.kind, "goodfence-review-allowlist", e.message))?;
    if !exists {
        return Ok(BTreeSet::new());
    }
    let Some(config) = sys::open_judged_dir(&home, on_the_way)?.try_open_profile_client_rel(&[".config"])? else {
        return Ok(BTreeSet::new());
    };
    on_the_way(&config)?;
    let Some(dir) = config.try_open_profile_client_rel(&["goodfence"])? else {
        return Ok(BTreeSet::new());
    };
    let Some(entry) = dir.lookup_child(ALLOWLIST)? else {
        return Ok(BTreeSet::new());
    };
    // Who can write this file decides which secrets leave the computer.
    sys::verify_private_state_dir(&dir)?;
    let (file, _) = dir.open_child_file(ALLOWLIST, Some(&entry.identity))?;
    sys::verify_private_file_handle(&file)?;
    let (raw, read) = file.read_all_bounded(MAX_ALLOWLIST)?;
    if read != entry.identity {
        return Err(unusable("changed while it was read"));
    }
    parse(std::str::from_utf8(&raw).map_err(|_| unusable("is not UTF-8"))?)
}

/// Whether an open folder may lie on the way to the list.
fn on_the_way(dir: &sys::SafeDirHandle) -> FenceResult<()> {
    #[cfg(unix)]
    if !crate::custody::acl::trusted_home_ancestor(&dir.rights()?, sys::current_euid()) {
        return Err(FenceError::new(ErrorKind::UnsafeAcl, "goodfence-review-allowlist", format!("untrusted or world-writable folder `{}` on the way to `~/.config/goodfence/{ALLOWLIST}`", dir.path().display())));
    }
    #[cfg(windows)]
    let _ = dir;
    Ok(())
}

fn parse(text: &str) -> FenceResult<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or_default().trim();
        if entry.is_empty() {
            continue;
        }
        let known = entry.split_once(':').filter(|(rule, digest)| {
            spans::RULES.contains(rule) && digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
        });
        let Some((rule, digest)) = known else {
            return Err(unusable(&format!(
                "line {}: expected a known rule, a colon and 64 hex digits. Make the entry again with `goodfence allowlist-hash`",
                index + 1
            )));
        };
        names.insert(format!("{rule}:{}", digest.to_ascii_lowercase()));
    }
    Ok(names)
}

fn unusable(why: &str) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, "goodfence-review-allowlist", format!("~/.config/goodfence/{ALLOWLIST} {why}"))
}

fn refused(message: String) -> FenceError {
    FenceError::new(ErrorKind::UnsafeConfig, REFUSED, message)
}

fn detected(hits: &str) -> FenceError {
    refused(format!("secret detected: {hits}"))
}

fn too_deep(place: Place) -> FenceError {
    refused(format!("{place} is wrapped too many times to search it for secrets"))
}

fn search(data: &[u8], place: Place) -> FenceResult<Vec<Span>> {
    if data.len() > MAX_BYTES {
        return Err(refused(format!("secret scan refused: buffer exceeds {MAX_BYTES} byte limit ({} bytes)", data.len())));
    }
    spans::find(data).ok_or_else(|| too_deep(place))
}

/// The name of an exception. It holds for exactly this text under this rule.
fn name(data: &[u8], span: &Span) -> Option<String> {
    (!span.nameless).then(|| format!("{}:{}", span.rule, sha256(&data[span.start..span.end])))
}

/// Whether an exception holds for a secret, also where it goes over lines of a patch, each with its sign.
fn excused(data: &[u8], span: &Span, allowed: &BTreeSet<String>) -> bool {
    let Some(name) = name(data, span) else { return false };
    // The secret begins behind the sign of its first line.
    let mut before = 0;
    let stays = |&b: &u8| std::mem::replace(&mut before, b) != b'\n' || !b"+- ".contains(&b);
    let file: Vec<u8> = data[span.start..span.end].iter().copied().filter(stays).collect();
    allowed.contains(&name) || allowed.contains(&format!("{}:{}", span.rule, sha256(&file)))
}

fn hit(rule: &str, place: Place, line: usize, digest: &str) -> String {
    format!("{rule} in {place}:{line} (sha256={digest})")
}

/// Line ends of Unix, Windows and old Macs, also in UTF-16.
fn breaks(text: &[u8]) -> usize {
    let mut last = 0;
    let begins = |&&b: &&u8| {
        let new = b == b'\r' || (b == b'\n' && last != b'\r');
        last = b;
        new
    };
    text.iter().filter(|&&b| b != 0).filter(begins).count()
}

/// HMAC-SHA256 with a key that this process alone knows. Equal secrets show as equal within one run, and nobody can
/// try out passwords against a report that was passed on.
fn digest(rule: &str, secret: &[u8]) -> String {
    static KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
        // `RandomState` carries 128 random bits of the system. Its hash is a keyed one, so these bytes hide them.
        let system = RandomState::new();
        let mut key = [0; 32];
        key.chunks_mut(8).enumerate().for_each(|(at, part)| part.copy_from_slice(&system.hash_one(at).to_le_bytes()));
        key
    });
    hmac(&KEY, &[rule.as_bytes(), b"\0", secret])
}

fn hmac(key: &[u8; 32], message: &[&[u8]]) -> String {
    let pad = |with: u8| {
        let mut block = [with; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        block
    };
    let inner = message.iter().fold(Sha256::new().chain_update(pad(0x36)), |hash, part| hash.chain_update(part));
    sha256(&[&pad(0x5c)[..], &inner.finalize()].concat())
}

#[cfg(test)]
mod tests;
