#![forbid(unsafe_code)]
//! Private, replaceable acceleration data. Only verified clean files can hit.
use crate::git::{self, Dir, Leaf, raw::{BareCr, Raw}};
use crate::sys;
use crate::types::{FenceResult as Result, FileIdentity};
use std::collections::BTreeMap;

struct Record {
    identity: FileIdentity,
    transform: [u8; 32],
    clean: Leaf,
    raw: Raw,
    control: Option<Vec<u8>>,
}

type Records = BTreeMap<String, Record>;

const MAGIC: &[u8; 6] = b"GFWT05";
const LIMIT: usize = 64 << 20;

fn encode(records: &Records) -> Option<Vec<u8>> {
    // Use a single fixed-width layout for the entire generation. Share the
    // volume only when every ID and timestamp round-trips in the narrow layout.
    let volume = records.values().next().map_or(0, |r| r.identity.volume_id);
    let narrow = records.values().all(|r| {
        let id = r.identity;
        id.volume_id == volume
            && u64::try_from(id.file_id).is_ok()
            && i64::try_from(id.change_time_ns).is_ok()
            && i64::try_from(id.mtime_ns).is_ok()
    });
    let mut bytes = Vec::with_capacity(59 + records.len() * 128);
    bytes.extend(MAGIC);
    bytes.extend([0; 32]);
    bytes.extend((records.len() as u32).to_le_bytes());
    bytes.push(u8::from(narrow));
    if narrow {
        bytes.extend(volume.to_le_bytes());
    }
    let mut previous = "";
    let mut transform = None;
    for (path, rec) in records {
        let prefix = previous
            .bytes()
            .zip(path.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = &path.as_bytes()[prefix..];
        bytes.extend(u16::try_from(prefix).ok()?.to_le_bytes());
        bytes.extend(u16::try_from(suffix.len()).ok()?.to_le_bytes());
        bytes.extend(suffix);
        previous = path;
        let id = rec.identity;
        if narrow {
            bytes.extend((id.file_id as u64).to_le_bytes());
            bytes.extend((id.change_time_ns as i64).to_le_bytes());
            bytes.extend((id.mtime_ns as i64).to_le_bytes());
        } else {
            bytes.extend(id.volume_id.to_le_bytes());
            bytes.extend(id.file_id.to_le_bytes());
            bytes.extend(id.change_time_ns.to_le_bytes());
            bytes.extend(id.mtime_ns.to_le_bytes());
        }
        bytes.extend(id.size.to_le_bytes());
        bytes.extend(id.mode.to_le_bytes());
        if transform.replace(rec.transform) == Some(rec.transform) {
            bytes.push(0);
        } else {
            bytes.push(1);
            bytes.extend(rec.transform);
        }
        bytes.extend(rec.raw.digest);
        // Only a verified read can be recorded, so `Unknown` has no byte.
        bytes.push(match rec.raw.bare_cr {
            BareCr::No => 0,
            BareCr::Yes => 1,
            BareCr::Binary => 2,
            BareCr::Unknown => return None,
        });
        bytes.extend(rec.clean.mode.to_le_bytes());
        let oid = gix_hash::ObjectId::from_hex(rec.clean.oid.as_bytes()).ok()?;
        bytes.push(oid.as_slice().len() as u8);
        bytes.extend(oid.as_slice());
        if let Some(control) = &rec.control {
            bytes.extend((control.len() as u32).to_le_bytes());
            bytes.extend(control);
        } else {
            bytes.extend(u32::MAX.to_le_bytes());
        }
        if bytes.len() > LIMIT {
            return None;
        }
    }
    let digest = blake3::hash(&bytes[38..]);
    bytes[6..38].copy_from_slice(digest.as_bytes());
    Some(bytes)
}

fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    Some(*data.split_off(..N)?.first_chunk()?)
}

fn decode(data: &[u8]) -> Option<(Records, [u8; 32])> {
    let mut body = data.strip_prefix(MAGIC)?;
    let digest = take(&mut body)?;
    if blake3::hash(body).as_bytes() != &digest {
        return None;
    }
    let count = u32::from_le_bytes(take(&mut body)?);
    if count > 250_000 {
        return None;
    }
    let volume = match take(&mut body)? {
        [0] => None,
        [1] => Some(u128::from_le_bytes(take(&mut body)?)),
        _ => return None,
    };
    let mut records = Records::new();
    let mut path_budget = LIMIT;
    for _ in 0..count {
        let prefix = usize::from(u16::from_le_bytes(take(&mut body)?));
        let len = usize::from(u16::from_le_bytes(take(&mut body)?));
        // Bound expansion even when malicious records share a long prefix.
        path_budget = path_budget.checked_sub(prefix + len)?;
        if len == 0 {
            return None;
        }
        let prev = records.last_key_value();
        let base = prev.map_or("", |(p, _)| p.as_str());
        let mut path = Vec::with_capacity(prefix + len);
        path.extend(base.as_bytes().get(..prefix)?);
        path.extend(body.split_off(..len)?);
        let path = String::from_utf8(path).ok()?;
        if base >= path.as_str() {
            return None;
        }
        let (volume_id, file_id, change_time_ns, mtime_ns) = if let Some(vol) = volume {
            (
                vol,
                u128::from(u64::from_le_bytes(take(&mut body)?)),
                i128::from(i64::from_le_bytes(take(&mut body)?)),
                i128::from(i64::from_le_bytes(take(&mut body)?)),
            )
        } else {
            (
                u128::from_le_bytes(take(&mut body)?),
                u128::from_le_bytes(take(&mut body)?),
                i128::from_le_bytes(take(&mut body)?),
                i128::from_le_bytes(take(&mut body)?),
            )
        };
        let identity = FileIdentity {
            volume_id,
            file_id,
            change_time_ns,
            mtime_ns,
            size: u64::from_le_bytes(take(&mut body)?),
            mode: u32::from_le_bytes(take(&mut body)?),
        };
        let transform = match take(&mut body)? {
            [0] => prev?.1.transform,
            [1] => take(&mut body)?,
            _ => return None,
        };
        let digest = take(&mut body)?;
        let bare_cr = match take(&mut body)? {
            [0] => BareCr::No,
            [1] => BareCr::Yes,
            [2] => BareCr::Binary,
            _ => return None,
        };
        let raw = Raw { digest, bare_cr };
        let mode = u32::from_le_bytes(take(&mut body)?);
        let [width] = take(&mut body)?;
        if !matches!(width, 20 | 32) || !matches!(mode, 0o100644 | 0o100755) {
            return None;
        }
        let id = gix_hash::ObjectId::try_from(body.split_off(..usize::from(width))?).ok()?;
        let clean = Leaf {
            mode,
            oid: id.to_string(),
        };
        let control = match u32::from_le_bytes(take(&mut body)?) {
            u32::MAX => None,
            n if n <= 1 << 20 => Some(body.split_off(..n as usize)?.to_vec()),
            _ => return None,
        };
        records.insert(
            path,
            Record {
                identity,
                transform,
                clean,
                raw,
                control,
            },
        );
    }
    body.is_empty().then_some((records, digest))
}

pub(crate) struct Witness {
    name: String,
    old: Records,
    initial: Option<[u8; 32]>,
    changed: bool,
    next: Records,
    pub opens: u64,
    cache: bool,
}

impl Witness {
    pub fn load(dir: &Dir, scope: &[u8], cache: bool, verify: bool) -> Self {
        let name = format!(".gf-witness-{}", blake3::hash(scope).to_hex());
        let loaded = (cache && !verify)
            .then(|| crate::custody::acl::read_private(dir, &name, LIMIT as u64).ok())
            .flatten()
            .and_then(|data| decode(&data));
        let (old, initial) = loaded.map(|(r, sum)| (r, Some(sum))).unwrap_or_default();
        Self {
            name,
            old,
            initial,
            changed: false,
            next: Records::new(),
            opens: 0,
            cache,
        }
    }

    pub fn control(&mut self, dir: &Dir, path: &str, id: FileIdentity, stable: bool) -> Result<Vec<u8>> {
        if stable
            && let Some(r) = self.old.get(path)
            && r.identity == id
            && let Some(bytes) = &r.control
            && blake3::hash(bytes).as_bytes() == &r.raw.digest
        {
            return Ok(bytes.clone());
        }
        self.open(
            dir,
            path.rsplit('/').next().ok_or_else(git::invalid)?,
            id,
            1 << 20,
        )
    }

    pub fn hit(
        &mut self,
        path: &str,
        id: FileIdentity,
        transform: [u8; 32],
        staged: &Leaf,
    ) -> Option<(Leaf, Raw)> {
        let r = self.old.remove(path)?;
        if r.identity != id || r.transform != transform || &r.clean != staged {
            self.changed = true;
            return None;
        }
        let hit = (r.clean.clone(), r.raw);
        self.next.insert(path.to_owned(), r);
        Some(hit)
    }

    pub fn open(&mut self, root: &Dir, path: &str, id: FileIdentity, limit: u64) -> Result<Vec<u8>> {
        self.opens += 1;
        let bytes = git::read(root, path, Some(&id), limit)?.0;
        crate::failpoints::hit("lease_after_read");
        Ok(bytes)
    }

    pub fn record(
        &mut self,
        path: &str,
        identity: FileIdentity,
        transform: [u8; 32],
        clean: Leaf,
        raw: Raw,
        control: Option<Vec<u8>>,
    ) {
        self.changed = true;
        self.next.insert(
            path.to_owned(),
            Record {
                identity,
                transform,
                clean,
                raw,
                control,
            },
        );
    }

    pub fn save(&self, dir: &Dir, lease_name: &str) -> Result<()> {
        if self.cache && sys::verify_private_state_dir(dir).is_ok() {
            if self.name.eq_ignore_ascii_case(lease_name) {
                return Err(git::invalid());
            }
            if !self.changed && self.old.is_empty() && self.initial.is_some() {
                return Ok(());
            }
            let Some(data) = encode(&self.next) else {
                return Ok(());
            };
            if self.initial.is_some_and(|digest| digest == data[6..38]) {
                return Ok(());
            }
            // The hashes only save time, so a folder that takes no file is fine. What is no file of ours in their place is not.
            if sys::atomic_write_private(dir, &self.name, &data).is_err() && !matches!(dir.lookup_child(&self.name), Ok(None)) {
                crate::custody::acl::read_private(dir, &self.name, LIMIT as u64)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn wide_identities_and_partial_utf8_prefixes_round_trip() {
    let mut records = Records::new();
    for (i, path) in ["é", "ê"].into_iter().enumerate() {
        let identity = FileIdentity {
            volume_id: u128::MAX - i as u128,
            file_id: u128::MAX,
            change_time_ns: i128::MIN,
            mtime_ns: i128::MAX,
            size: 0,
            mode: 0o100644,
        };
        let clean = Leaf {
            mode: identity.mode,
            oid: "ab".repeat(32),
        };
        records.insert(
            path.to_owned(),
            Record {
                identity,
                transform: [1; 32],
                clean,
                raw: Raw { digest: [2; 32], bare_cr: if i == 0 { BareCr::Yes } else { BareCr::No } },
                control: Some(vec![]),
            },
        );
    }
    let bytes = encode(&records).unwrap();
    assert_eq!(encode(&decode(&bytes).unwrap().0).unwrap(), bytes);
    for end in 38..bytes.len() {
        let mut truncated = bytes[..end].to_vec();
        let digest = blake3::hash(&truncated[38..]);
        truncated[6..38].copy_from_slice(digest.as_bytes());
        assert!(decode(&truncated).is_none());
    }
}
