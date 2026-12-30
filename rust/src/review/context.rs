//! Unchanged files that use a name which the change defines, so that a reviewer sees who is affected.
use super::entry::{BASE, Content, Entry, HEAD, Kind, PEEK, content};
use super::{definition::defined, scope, screen::Screen, source::{File, Source}};
use crate::authority::{Config, FILES};
use crate::graph::invalid;
use crate::resolvers::Sources;
use crate::types::FenceResult;
use gix_object::Kind as Object;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BYTES: usize = 256 << 10;
pub const MAX_FILES: usize = 20;
const MAX_NAMES: usize = 40;
/// A name that more files use says nothing about who is affected.
const MAX_USERS: usize = 25;
const MAX_LOOKED_AT: usize = 128;
const MAX_PER_NAME: usize = 3;
const MAX_CONFIG: usize = 1 << 20;
/// The line breaks of Python's `splitlines`: the choice of names is part of the format.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}', '\u{2029}'])
}

/// The names that the changed files defined before the change, each with the languages it was found in.
fn names(entries: &[Entry], members: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, BTreeSet<&'static str>> {
    let mut names = BTreeMap::<String, BTreeSet<_>>::new();
    for entry in entries.iter().filter(|entry| entry.sides[BASE].kind == Kind::Text) {
        let Some(language) = scope::language(&entry.path) else { continue };
        let side = if entry.same_blob { HEAD } else { BASE };
        let Some(Ok(text)) = members.get(&entry.member(side)).map(|data| std::str::from_utf8(data)) else { continue };
        for name in lines(text).filter_map(|line| defined(line, language)) {
            names.entry(name.to_owned()).or_default().insert(language);
        }
    }
    names.into_iter().take(MAX_NAMES).collect()
}

fn uses(data: &[u8], name: &str) -> bool {
    let is_word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    memchr::memmem::find_iter(data, name)
        .any(|at| !is_word(at.checked_sub(1).and_then(|at| data.get(at))) && !is_word(data.get(at + name.len())))
}

/// The policy where the work began, and whether its folders are all that stay out. The change itself must not choose what
/// a reviewer sees.
fn policy(source: &Source, files: &BTreeMap<Vec<u8>, File>, screen: &Screen) -> FenceResult<(Config, bool)> {
    let Some(file) = files.get(FILES[0].as_bytes()) else { return Ok((Config::default(), false)) };
    if !file.is_regular() {
        return Err(invalid("merge-base config must be a regular Git blob"));
    }
    let data = source.batch().get(file.oid, Object::Blob)?;
    if data.len() > MAX_CONFIG {
        return Err(invalid("merge-base config exceeds the size limit"));
    }
    // The message may repeat a value of the file, also without its escapes.
    let secret = screen.pass(&data, "merge-base config");
    let policy = Sources::from([(FILES[0].to_owned(), data)]);
    let own = crate::law::settings(&policy).map_err(|error| {
        let why = secret.map_or_else(|_| "it is not shown, because the file has a secret in it".to_owned(), |()| error.message);
        invalid(format!("cannot parse merge-base config: {why}"))
    })?;
    // `schema = 1` had the standard folders beside those of the project.
    Ok((own, crate::law::takes(&policy)))
}

pub struct Unchanged {
    pub path: Vec<u8>,
    pub file: File,
    pub data: Vec<u8>,
}

struct User {
    path: Vec<u8>,
    file: File,
    size: usize,
    is_text: bool,
}

/// The files, sorted by path, and the names that too many files use. `room` and `places` are what the pack has left.
pub fn collect(
    source: &Source, screen: &Screen, entries: &[Entry], members: &BTreeMap<String, Vec<u8>>, room: usize, places: usize,
) -> FenceResult<(Vec<Unchanged>, Vec<String>)> {
    let names = names(entries, members);
    if names.is_empty() {
        return Ok((vec![], vec![]));
    }
    let (default, (own, alone)) = (Config::default(), policy(source, &source.files(source.base)?, screen)?);
    let included = |path: &[u8]| {
        let path = String::from_utf8_lossy(path);
        // `includes` leaves the policy files out for the checks. For a reviewer they are files like any other.
        let path = path.strip_prefix(".goodfence/").unwrap_or(&path);
        (alone || default.includes(path)) && own.includes(path)
    };
    let changed: BTreeSet<_> = entries.iter().map(|entry| &entry.path[..]).collect();
    // Files whose text is known already are judged as a whole, whatever their size.
    let known: BTreeSet<_> = entries.iter().flat_map(|entry| &entry.sides)
        .filter(|side| side.kind.is_body()).map(|side| side.oid.as_str()).collect();
    let mut batch = source.batch();
    let mut users = Vec::new();
    let mut by_name = BTreeMap::<&str, Vec<usize>>::new();
    for (path, file) in source.files(source.head)? {
        let Some(language) = scope::language(&path) else { continue };
        let wanted: Vec<_> = names.iter().filter(|(_, languages)| languages.contains(language)).map(|(name, _)| name).collect();
        if wanted.is_empty() || !file.is_regular() || changed.contains(&path[..]) || scope::private(&path) || !included(&path) {
            continue;
        }
        let data = match batch.get(file.oid, Object::Blob) {
            // Far too long for a pack, so it does not matter which names it uses.
            Err(error) if error.code == crate::git::TOO_LARGE => continue,
            data => data?,
        };
        let found: Vec<_> = wanted.into_iter().filter(|name| uses(&data, name)).collect();
        if found.is_empty() {
            continue;
        }
        let whole = data.len() <= MAX_BYTES || known.contains(file.oid.to_string().as_str());
        let seen = if whole { &data[..] } else { &data[..PEEK] };
        found.into_iter().for_each(|name| by_name.entry(name).or_default().push(users.len()));
        users.push(User { path, file, size: data.len(), is_text: content(seen, whole) == Content::Text });
    }
    let (picked, dropped) = pick(&users, &by_name, room.min(MAX_BYTES), places.min(MAX_FILES));
    let read = |at: usize| -> FenceResult<Unchanged> {
        let User { path, file, .. } = &users[at];
        Ok(Unchanged { path: path.clone(), file: *file, data: batch.get(file.oid, Object::Blob)? })
    };
    Ok((picked.into_iter().map(read).collect::<FenceResult<Vec<_>>>()?, dropped))
}

/// Takes a few users of each name, name by name, as long as there is room.
fn pick(users: &[User], by_name: &BTreeMap<&str, Vec<usize>>, mut room: usize, mut places: usize) -> (BTreeSet<usize>, Vec<String>) {
    let mut picked = BTreeSet::new();
    let mut dropped = Vec::new();
    for (name, all) in by_name {
        let texts: Vec<_> = all.iter().take(MAX_LOOKED_AT).copied().filter(|&at| users[at].is_text).collect();
        if texts.len() > MAX_USERS || all.len() > MAX_LOOKED_AT {
            dropped.push((*name).to_owned());
            continue;
        }
        let mut count = 0;
        for at in texts {
            if count == MAX_PER_NAME || places == 0 {
                break;
            }
            if !picked.contains(&at) {
                if users[at].size > room {
                    continue;
                }
                picked.insert(at);
                room -= users[at].size;
                places -= 1;
            }
            count += 1;
        }
    }
    (picked, dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_used_only_as_a_whole_word() {
        assert!(uses(b"xscale scale_a scale(", "scale") && uses(b"scale", "scale") && uses("éscale".as_bytes(), "scale"));
        assert!(!uses(b"xscale scale_a scale9", "scale"));
    }

    fn users(sizes: &[usize]) -> Vec<User> {
        let oid = gix_hash::ObjectId::null(gix_hash::Kind::Sha1);
        let file = File::regular(oid);
        sizes.iter().map(|&size| User { path: vec![], file, size, is_text: true }).collect()
    }

    #[test]
    fn at_most_three_users_of_a_name_and_none_of_a_name_with_many() {
        let users = users(&[1; 130]);
        let by_name = BTreeMap::from([("few", vec![0, 1, 2, 3]), ("limit", (0..25).collect()), ("many", (0..26).collect()), ("most", (0..129).collect())]);
        let (picked, dropped) = pick(&users, &by_name, 100, 20);
        assert_eq!(picked.into_iter().collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(dropped, ["many", "most"]);
    }

    #[test]
    fn a_user_without_room_makes_way_for_a_smaller_one() {
        let (picked, _) = pick(&users(&[60, 50, 40, 1]), &BTreeMap::from([("name", vec![0, 1, 2, 3])]), 100, 2);
        assert_eq!(picked.into_iter().collect::<Vec<_>>(), [0, 2]);
    }
}
