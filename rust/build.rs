#![forbid(unsafe_code)]
//! Automatic extractor revision for local builds that share a package
//! version. The cache separately verifies record integrity with BLAKE3.
#[path = "src/supervisor/process.rs"]
mod process;

use std::{
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io,
    path::Path,
};

fn track(path: &Path, revision: &mut DefaultHasher) -> io::Result<()> {
    let metadata = path.symlink_metadata()?;
    if metadata.is_symlink() {
        return Err(io::Error::other("symlink in extractor inputs"));
    }
    if metadata.is_dir() {
        let mut children = fs::read_dir(path)?
            .map(|e| e.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()?;
        children.sort();
        for child in children {
            if child.is_dir() || child.extension().is_some_and(|ext| ext == "rs") {
                track(&child, revision)?;
            }
        }
    } else {
        path.hash(revision);
        fs::read(path)?.hash(revision);
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut revision = DefaultHasher::new();
    println!("cargo:rerun-if-env-changed=RUSTC");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let version = process::command(rustc).arg("-vV").output()?;
    if !version.status.success() {
        return Err(io::Error::other(format!(
            "rustc -vV failed with {}",
            version.status
        )));
    }
    version.stdout.hash(&mut revision);
    for input in [
        "Cargo.toml",
        "Cargo.lock",
        "src/facts_types.rs",
        "src/cfamily",
        "src/python",
        "src/resolvers",
        "src/cache",
        "src/check",
        "src/graph",
        "src/authority/test_integrity_cfamily.rs",
        "src/authority/test_integrity_scan.rs",
        "src/authority/test_integrity_expr.rs",
    ] {
        println!("cargo:rerun-if-changed={input}");
        track(Path::new(input), &mut revision)?;
    }
    println!("cargo:rustc-env=GF_EXTRACTOR_REV={:016x}", revision.finish());
    Ok(())
}
