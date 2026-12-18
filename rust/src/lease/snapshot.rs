#![forbid(unsafe_code)]
//! The trusted caller quiesces writers, seals once, and transports the immutable
//! image over a private inherited read end. A controller-provisioned 32-byte
//! key beside the external lease authenticates the image before deserialization.
use crate::custody;
use super::engine::{self, LeaseCheckArgs as Args, LeaseCheckOutput as Output};
use crate::git::{self, Dir, frame, status::View};
use crate::types::{ErrorKind, FenceError, FenceResult as Result};
use sha2::{Digest, Sha256};

const LIMIT: usize = 128 << 20;

pub(super) fn mismatch() -> FenceError {
    FenceError::new(
        ErrorKind::SnapshotMismatch,
        "goodfence-lease-invalid",
        "missing or mismatched frozen generation",
    )
}

/// An owned immutable generation. Construction requires a trusted, quiesced capture.
pub struct Frozen(Box<[u8]>);

fn binding(args: &Args, policy: &[u8], view: &View) -> Result<blake3::Hash> {
    let mut h = blake3::Hasher::new_derive_key("goodfence/lease/1");
    let path = std::path::absolute(&args.root).map_err(|_| mismatch())?;
    for control in [
        env!("CARGO_PKG_VERSION").as_bytes(),
        path.as_os_str().as_encoded_bytes(),
        &[u8::from(args.strict_host)],
        &Sha256::digest(policy)[..],
        view.base_id.as_bytes(),
        view.head_id.as_bytes(),
        &view.index_digest,
        &view.controls,
    ] {
        frame(&mut h, control);
    }
    for (kind, tree) in [("base", &view.base), ("index", &view.index), ("work", &view.work)] {
        frame(&mut h, kind.as_bytes());
        frame(&mut h, &(tree.len() as u64).to_be_bytes());
        for (path, item) in tree {
            frame(&mut h, path.as_bytes());
            frame(&mut h, &(item.mode >> 12).to_be_bytes());
            frame(&mut h, &item.mode.to_be_bytes());
            frame(&mut h, item.oid.as_bytes());
            if kind == "work" && item.mode != 0o160000 {
                frame(&mut h, &view.raw.get(path).ok_or_else(mismatch)?.digest);
            }
        }
    }
    Ok(h.finalize())
}

fn authenticate(args: &Args, dir: &Dir, policy: &[u8], bytes: &[u8]) -> Result<blake3::Hash> {
    const NAME: &str = ".gf-snapshot-key";
    git::admin::local(&args.root)?;
    let root = std::path::absolute(&args.root).map_err(|_| mismatch())?;
    let lease = std::path::absolute(&args.lease_file).map_err(|_| mismatch())?;
    let key_path = lease.with_file_name(NAME);
    if key_path == lease || lease.starts_with(&root) {
        return Err(mismatch());
    }
    custody::acl::check_lease_parent(dir, args.strict_host)?;
    let key = custody::acl::read_private(dir, NAME, 32)?.try_into().map_err(|_| mismatch())?;
    let mut h = blake3::Hasher::new_keyed(&key);
    frame(&mut h, b"goodfence/snapshot/1");
    for path in [&args.root, &args.lease_file] {
        git::admin::local(path)?;
        frame(&mut h, std::path::absolute(path).map_err(|_| mismatch())?.as_os_str().as_encoded_bytes());
    }
    frame(&mut h, &[u8::from(args.strict_host)]);
    frame(&mut h, env!("CARGO_PKG_VERSION").as_bytes());
    frame(&mut h, policy);
    frame(&mut h, bytes);
    Ok(h.finalize())
}

/// Seal while holding the writer exclusion. Supply a fresh nonce per generation.
/// The second return value is the 32-byte external manifest authenticator.
pub fn seal(args: &Args, nonce: [u8; 32]) -> Result<(Frozen, [u8; 32])> {
    let capture = engine::capture(args, true)?;
    let (dir, _) = engine::external(&args.lease_file)?;
    let mut bytes = nonce.to_vec();
    serde_json::to_writer(&mut bytes, &capture.view).map_err(|_| mismatch())?;
    if bytes.len() > LIMIT {
        return Err(mismatch());
    }
    let tag = authenticate(args, &dir, &capture.policy, &bytes)?;
    Ok((Frozen(bytes.into_boxed_slice()), *tag.as_bytes()))
}

impl Frozen {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn check(self, args: &Args, manifest: &[u8]) -> Result<Output> {
        let (dir, name) = engine::external(&args.lease_file)?;
        let (policy, id, warnings) = engine::read_policy(&dir, name, args.strict_host)?;
        let (view, receipt) = self.verify(args, &dir, &policy, manifest)?;
        engine::recheck(&args.lease_file, &dir, id)?;
        engine::evaluate(&engine::parse(&policy)?, &view, Some(receipt), 0, warnings)
    }

    pub(super) fn verify(self, args: &Args, dir: &Dir, policy: &[u8], tag: &[u8]) -> Result<(View, String)> {
        if authenticate(args, dir, policy, &self.0)? != blake3::Hash::from_slice(tag).map_err(|_| mismatch())? {
            return Err(mismatch());
        }
        let (_, body) = self.0.split_first_chunk::<32>().ok_or_else(mismatch)?;
        let view = serde_json::from_slice(body).map_err(|_| mismatch())?;
        let digest = binding(args, policy, &view)?;
        Ok((view, digest.to_hex().to_string()))
    }
}

#[cfg(unix)]
fn read_end() -> Result<std::fs::File> {
    use std::io::Write;
    use std::os::{fd::AsFd, unix::fs::FileTypeExt};
    let fd = std::io::stdin().as_fd().try_clone_to_owned().map_err(|_| mismatch())?;
    let mut pipe = std::fs::File::from(fd);
    if !pipe.metadata().map_err(|_| mismatch())?.file_type().is_fifo()
        || pipe.write(&[]).err().and_then(|e| e.raw_os_error()) != Some(libc::EBADF)
    {
        return Err(mismatch());
    }
    Ok(pipe)
}

#[cfg(windows)]
fn read_end() -> Result<std::fs::File> {
    use std::io::{IsTerminal, Write};
    use std::os::windows::io::AsHandle;
    let input = std::io::stdin();
    let handle = input.as_handle().try_clone_to_owned().map_err(|_| mismatch())?;
    let mut pipe = std::fs::File::from(handle);
    // Reject consoles and disk files. Require the cloned handle itself to deny writes.
    if input.is_terminal()
        || pipe.metadata().is_ok()
        || pipe.write(&[]).err().and_then(|e| e.raw_os_error()) != Some(5)
    {
        return Err(mismatch());
    }
    Ok(pipe)
}

fn inherit(handle: &str) -> Result<Frozen> {
    use std::io::Read;
    if handle != "stdin" {
        return Err(mismatch());
    }
    let pipe = read_end()?;
    let mut bytes = Vec::new();
    pipe.take(LIMIT as u64 + 1).read_to_end(&mut bytes).map_err(|_| mismatch())?;
    if bytes.len() > LIMIT {
        return Err(mismatch());
    }
    Ok(Frozen(bytes.into_boxed_slice()))
}

pub(super) fn check_inherited(args: &Args, handle: &str, path: &std::path::Path) -> Result<Output> {
    let (dir, name) = engine::external(path)?;
    let (tag, id) = git::read(&dir, name, None, 32)?;
    let image = inherit(handle)?;
    engine::recheck(path, &dir, id)?;
    image.check(args, &tag)
}
