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
        "src/packed.rs",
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
    println!("cargo:rerun-if-changed=src");
    write_error_codes()?;
    Ok(())
}

/// Collects every `goodfence-*` literal in our sources into a closed static list for `bug-report`.
fn write_error_codes() -> io::Result<()> {
    let mut codes = std::collections::BTreeSet::new();
    collect_codes(Path::new("src"), &mut codes)?;
    use std::fmt::Write as _;
    let mut out = String::from("pub(super) const CODES: &[&str] = &[\n");
    for code in &codes {
        let _ = writeln!(out, "    \"{code}\",");
    }
    out.push_str("];\n");
    let dest = Path::new(&std::env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("missing OUT_DIR"))?).join("error_codes.rs");
    if fs::read_to_string(&dest).ok().as_deref() != Some(out.as_str()) {
        fs::write(dest, out)?;
    }
    Ok(())
}

fn collect_codes(path: &Path, codes: &mut std::collections::BTreeSet<String>) -> io::Result<()> {
    if path.symlink_metadata()?.is_dir() {
        for entry in fs::read_dir(path)? {
            collect_codes(&entry?.path(), codes)?;
        }
        return Ok(());
    }
    if path.extension().is_none_or(|ext| ext != "rs") {
        return Ok(());
    }
    for tail in fs::read_to_string(path)?.split("\"goodfence-").skip(1) {
        if let Some((word, _)) = tail.split_once('"')
            && !word.is_empty()
            && !word.ends_with('-')
            && word.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            codes.insert(format!("goodfence-{word}"));
        }
    }
    Ok(())
}
