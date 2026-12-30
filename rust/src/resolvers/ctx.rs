//! What a language may see of one side of the comparison. No resolver opens a file itself.
use super::layout::{Offsets, Resolution, Sources};
use crate::{
    authority::layers::Layers,
    cfamily::shader::letters,
    facts_types::FileFacts,
    graph::{Reference, Roles, invalid},
    types::FenceResult,
};
use std::collections::{BTreeMap, BTreeSet};

pub trait Read: Sync {
    /// One slot for each path, in this order, also for a path that is there twice. `None` means that there is no
    /// such file. A file that cannot be read is an error, never `None`.
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>>;
}

/// The text that a reader of imports gets: no byte order mark, and every line ends with `\n`. A lone `\r` ends a line
/// too, else it would hide the import behind it. The error is the cause for a [`super::LayerError`].
pub fn text(raw: &[u8]) -> Result<String, &'static str> {
    let decoded = crate::facts_types::from_utf16(raw);
    let raw = decoded.as_deref().unwrap_or(raw);
    let text = str::from_utf8(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw)).map_err(|_| "invalid-utf8")?;
    if text.contains('\0') {
        return Err("nul-byte");
    }
    Ok(text.replace("\r\n", "\n").replace('\r', "\n"))
}

/// What compilers can see in a file for which [`text`] has an error. They go over the bytes that are no text, so the
/// imports behind those count. There are two texts if compilers do not agree where a line ends. A character has the
/// same place in both.
pub fn readings(raw: &[u8]) -> Vec<String> {
    let text = letters(raw).replace('\0', " ").replace("\r\n", "\n").replace('\r', "\n");
    // The second byte of an Asian letter can be a `\`. Only some compilers join the next line to it.
    let mut last = ' ';
    let part = |ch: char| if !std::mem::replace(&mut last, ch).is_ascii() && ch == '\\' { ' ' } else { ch };
    let apart: String = text.chars().map(part).collect();
    if apart == text { vec![text] } else { vec![text, apart] }
}

/// Every path of one side, also those that the policy leaves out.
#[derive(Debug, Default)]
pub struct Listing {
    /// Regular files with their mode.
    pub files: BTreeMap<String, u32>,
    pub dirs: BTreeSet<String>,
    /// What is no regular file, with the cause.
    pub blocked: BTreeMap<String, String>,
    /// The target of each symbolic link. Always here, also if no language asks for the rest.
    pub links: Sources,
}

impl Listing {
    pub fn new<'a>(paths: impl Iterator<Item = (&'a String, u32)>) -> Self {
        let mut listing = Self::default();
        for (path, mode) in paths {
            let cause = match mode {
                0o100_644 | 0o100_755 => {
                    listing.files.insert(path.clone(), mode);
                    for (end, _) in path.rmatch_indices('/') {
                        // The folders above a known one are known too.
                        if listing.dirs.contains(&path[..end]) {
                            break;
                        }
                        listing.dirs.insert(path[..end].to_owned());
                    }
                    continue;
                }
                0o120_000 => "symlink",
                0o160_000 => "gitlink",
                _ => "unsafe-path",
            };
            listing.blocked.insert(path.clone(), cause.into());
        }
        listing
    }
}

/// The assemblies of a Unity project, as [`super::unity::index`] reads them.
#[derive(Debug, Default)]
pub struct UnityIndex {
    /// The assembly of each script.
    pub owners: BTreeMap<String, String>,
    pub roles: BTreeMap<String, Roles>,
    /// References between assemblies.
    pub refs: Vec<Reference>,
    pub notices: Vec<String>,
    /// Names of all assemblies.
    pub names: BTreeSet<String>,
}

/// A language that reads its imports itself, through [`Ctx`] alone.
pub trait Language: Sync {
    /// As in `langs` of a rule.
    fn id(&self) -> &'static str;

    /// Writes edges, errors and counts to `out`. Either it judges its requests itself and writes `layers` and
    /// `evidence` too, or it gives them to `refs`, which are judged together with those of the other languages.
    /// Runs if a rule names the language. A shader language also has its import graph from here, so it runs whenever
    /// there is a file of it.
    fn layers(&self, ctx: &Ctx<'_>, out: &mut Resolution, refs: &mut Vec<Reference>) -> FenceResult<()>;
}

#[derive(Clone, Copy)]
pub struct Ctx<'a> {
    /// The files that the policy includes. Empty before they are scanned.
    pub files: &'a [FileFacts],
    /// `[layers]` of the policy.
    pub cfg: &'a Layers,
    pub listing: &'a Listing,
    pub read: &'a dyn Read,
    /// Whether the policy includes a path. `files` has no answer for a file without a structure, such as `a.inl`.
    pub includes: &'a (dyn Fn(&str) -> bool + Sync),
    pub unity: Option<&'a UnityIndex>,
}

/// The files of a scan that has no repository behind it.
pub(super) struct Memory<'a> {
    pub sources: &'a Sources,
    pub offsets: &'a Offsets,
}

impl Read for Memory<'_> {
    fn read(&self, paths: &[&str]) -> FenceResult<Vec<Option<Vec<u8>>>> {
        let one = |path: &&str| {
            // After a cache hit `sources` holds a few lines of the file and not the file.
            if self.offsets.contains_key(*path) {
                return Err(invalid(format!("{path}: only a part of the file is in memory")));
            }
            Ok(self.sources.get(*path).cloned())
        };
        paths.iter().map(one).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_ends_every_line_the_same_way() {
        assert_eq!(text(b"\xef\xbb\xbfa\r\nb\rc\n"), Ok("a\nb\nc\n".into()));
        assert_eq!(text(b"// x\r#include \"s.hlsl\"").unwrap().lines().count(), 2);
        assert_eq!(text(b"a\0"), Err("nul-byte"));
        assert_eq!(text(b"\xff"), Err("invalid-utf8"));
        assert_eq!(text(b"a\0\xff"), Err("invalid-utf8"));
    }

    #[test]
    fn listing_keeps_files_folders_and_the_cause_of_the_rest() {
        let paths: Vec<String> = ["a/b/c.h", "a/d.h", "link.h", "sub"].map(String::from).into();
        let modes = [0o100_644, 0o100_755, 0o120_000, 0o160_000];
        let listing = Listing::new(paths.iter().zip(modes));
        assert_eq!(listing.files.len(), 2);
        assert_eq!(listing.dirs, BTreeSet::from(["a".into(), "a/b".into()]));
        assert_eq!(listing.blocked["link.h"], "symlink");
        assert_eq!(listing.blocked["sub"], "gitlink");
    }

    #[test]
    fn memory_answers_each_path_and_refuses_a_part_of_a_file() {
        let sources = Sources::from([("a".into(), b"1".to_vec()), ("part".into(), b"2".to_vec())]);
        let offsets = Offsets::from([("part".into(), vec![])]);
        let memory = Memory { sources: &sources, offsets: &offsets };
        assert_eq!(memory.read(&["a", "none", "a"]).unwrap(), [Some(b"1".to_vec()), None, Some(b"1".to_vec())]);
        assert!(memory.read(&["a", "part"]).is_err());
    }
}
