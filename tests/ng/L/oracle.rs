//! Real Git provides fixtures and independent endpoint sets. No Git calls in the engine.
use super::*;
use crate::{
    failpoints::{self, SERIAL},
    lease::{LeaseCheckArgs as Args, LeaseCheckOutput as Output, run_lease_check as run, snapshot},
};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    time::{Duration, Instant, SystemTime},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn git(root: &Path, args: &[&str]) -> String {
    #[allow(clippy::disallowed_methods)]
    let output = Command::new("git")
        .current_dir(root)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?} {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap().trim_end().into()
}

struct Repo(PathBuf, Args);
impl Drop for Repo {
    fn drop(&mut self) {
        failpoints::clear_all();
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn write(p: impl AsRef<Path>, data: impl AsRef<[u8]>) {
    fs::write(p, data).unwrap();
}
fn age(path: &Path) {
    fs::File::open(path).unwrap().set_modified(SystemTime::now() - Duration::from_secs(30)).unwrap();
}

impl Repo {
    fn new() -> Self {
        let tmp = std::env::temp_dir()
            .join(format!("fixture-{}-{}", std::process::id(), NEXT.fetch_add(1, SeqCst)));
        fs::DirBuilder::new().mode(0o700).create(&tmp).unwrap();
        let root = tmp.join("co");
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        git(&root, &["init", "-q", "-b", "main"]);
        fs::set_permissions(root.join(".git"), fs::Permissions::from_mode(0o700)).unwrap();
        git(&root, &["config", "user.name", "fixture"]);
        git(&root, &["config", "user.email", "test@example.invalid"]);
        write(tmp.join(".gf-snapshot-key"), [67; 32]);
        fs::set_permissions(tmp.join(".gf-snapshot-key"), fs::Permissions::from_mode(0o600)).unwrap();
        let lease_file = tmp.join("lease.toml");
        write(&lease_file, "schema=1\nbase='HEAD'\nallow_globs=['**']\n");
        fs::set_permissions(&lease_file, fs::Permissions::from_mode(0o600)).unwrap();
        Self(
            tmp,
            Args {
                root,
                lease_file,
                json: true,
                verify_hash: false,
                no_cache: false,
                strict_host: false,
                snapshot_handle: None,
                snapshot_manifest: None,
            },
        )
    }
    fn file(&self, p: &str) -> PathBuf {
        self.1.root.join(p)
    }
    fn put(&self, p: &str, b: impl AsRef<[u8]>) {
        let path = self.file(p);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        write(&path, b);
        age(&path);
    }
    fn git(&self, args: &[&str]) -> String {
        git(&self.1.root, args)
    }
    fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-qm", "base"]);
        self.parity();
    }
    fn check(&self) -> Output {
        run(&self.1).unwrap()
    }
    fn parity(&self) -> Output {
        let mut expected = BTreeSet::new();
        for args in [
            vec!["diff", "--name-only", "--no-renames", "HEAD"],
            vec!["diff", "--cached", "--name-only", "--no-renames", "HEAD"],
            vec!["ls-files", "--others", "--exclude-standard"],
        ] {
            expected.extend(self.git(&args).lines().map(str::to_owned));
        }
        let result = self.check();
        assert_eq!(result.touched, expected.into_iter().collect::<Vec<_>>());
        assert!(result.advisory && result.receipt_blake3.is_none());
        result
    }
}

// Keep cache-positive cases isolated from CI without mutating a multithreaded process environment.
fn reran_with_cache() -> bool {
    use crate::supervisor::{ChildSpec, run_child_with_deadline};
    if std::env::var_os("CI").is_none_or(|s| s.is_empty())
        && std::env::var_os("GOODFENCE_NO_CACHE").is_none_or(|s| s != "1")
    {
        return false;
    }
    let spec = ChildSpec {
        exe: std::env::current_exe().unwrap(),
        cwd: std::env::current_dir().unwrap(),
        args: vec!["--exact".into(), std::thread::current().name().unwrap().into()],
        env_overrides: vec![("CI".into(), String::new()), ("GOODFENCE_NO_CACHE".into(), String::new())],
        stdout_limit: 8192, stderr_limit: 8192,
    };
    let result = run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(20)).unwrap();
    let output = String::from_utf8_lossy(&result.stdout);
    assert!(result.exit_code == Some(0) && output.contains("1 passed"), "{output}");
    true
}

fn barrier(name: &str, f: impl Fn(u64) + Send + Sync + 'static) -> Arc<AtomicU64> {
    let hits = Arc::new(AtomicU64::new(0));
    let count = hits.clone();
    failpoints::install(name, Box::new(move |_| f(count.fetch_add(1, SeqCst))));
    hits
}

#[test]
fn git_union_versions_modes_renames_and_leases() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for v in ["2", "3", "4"] {
        let r = Repo::new();
        for p in ["gone", "src/revert.rs", "src/old.rs", "mode", ".gitignore"] {
            r.put(p, b"ignored/\n");
        }
        r.commit();
        r.git(&["update-index", "--index-version", v]);
        let mut index = fs::read(r.file(".git/index")).unwrap();
        // Git rewrites v3 without extended entries to v2. Pin the compatible header.
        index[7] = v.as_bytes()[0] - b'0';
        index.truncate(index.len() - 20);
        let mut hash = gix_hash::hasher(Hash::Sha1);
        hash.update(&index);
        index.extend(hash.try_finalize().unwrap().as_slice());
        write(r.file(".git/index"), index);
        assert!(r.check().touched.is_empty());
        r.git(&["mv", "src/old.rs", "src/new.rs"]);
        r.put("src/revert.rs", "staged");
        r.git(&["add", "src/revert.rs"]);
        r.put("src/revert.rs", "ignored/\n");
        fs::remove_file(r.file("gone")).unwrap();
        fs::set_permissions(r.file("mode"), fs::Permissions::from_mode(0o755)).unwrap();
        r.put("ignored/junk", "x");
        r.put("new", "x");
        assert_eq!(r.parity().touched, ["gone", "mode", "new", "src/new.rs", "src/old.rs", "src/revert.rs"]);
        write(
            &r.1.lease_file,
            "schema=1\nbase='main'\nallow_globs=['**/*.rs','mode','gone']\ndeny_globs=['SRC/**/OL?.RS']\nforbid_new_files=true\nmax_touched_files=5",
        );
        let verdict = r.check();
        assert_eq!(verdict.exit_code, 1);
        assert_eq!(verdict.denied, [".", "new", "src/new.rs", "src/old.rs"]);
    }
}

#[test]
fn hidden_staged_split_sparse_and_checksum_refuse() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    r.put("one/a", "one");
    r.put("two/b", "two");
    r.commit();
    let path = r.file(".git/index");
    let clean = fs::read(&path).unwrap();
    for flag in ["--assume-unchanged", "--skip-worktree", "--split-index"] {
        let mut args = vec!["update-index", flag];
        if flag != "--split-index" {
            args.push("one/a");
        }
        r.git(&args);
        assert_ne!(fs::read(&path).unwrap(), clean);
        assert!(run(&r.1).is_err(), "{flag}");
        write(&path, &clean);
    }
    let id = r.git(&["rev-parse", "HEAD:one/a"]);
    for stage in 1..=3 {
        #[allow(clippy::disallowed_methods)]
        let mut cmd = Command::new("git")
            .current_dir(&r.1.root)
            .args(["update-index", "--index-info"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        writeln!(cmd.stdin.take().unwrap(), "100644 {id} {stage}\tone/a").unwrap();
        assert!(cmd.wait().unwrap().success());
        assert!(r.git(&["ls-files", "-u"]).contains(&format!(" {stage}\t")));
        assert!(run(&r.1).is_err());
        write(&path, &clean);
    }
    let mut broken = clean.clone();
    broken[20] ^= 1;
    write(&path, broken);
    assert!(run(&r.1).is_err());
    write(&path, clean);
    r.git(&["sparse-checkout", "set", "--sparse-index", "one"]);
    assert!(r.git(&["ls-files", "--sparse"]).contains("two/"));
    assert!(run(&r.1).is_err());
}

#[test]
fn witness_zero_open_restored_time_racy_and_parallel() {
    if reran_with_cache() { return; }
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Repo::new();
    r.put("witness.rs", "zero");
    r.commit();
    let opens = barrier("open_file:witness.rs", |_| {});
    assert_eq!(r.check().opens_count, 0);
    assert_eq!(opens.load(SeqCst), 0);
    std::thread::scope(|s| {
        for _ in 0..16 {
            s.spawn(|| assert!(r.check().ok));
        }
    });
    let p = r.file("witness.rs");
    let time = p.metadata().unwrap().modified().unwrap();
    let alias = r.0.join("hardlink");
    fs::hard_link(&p, &alias).unwrap();
    write(alias, "ones");
    fs::File::open(&p).unwrap().set_modified(time).unwrap();
    let result = r.check();
    assert_eq!(result.opens_count, 1);
    assert_eq!(opens.load(SeqCst), 1);
    assert_eq!(result.touched, ["witness.rs"]);
    r.1.verify_hash = true;
    assert_eq!(r.check().touched, result.touched);
    write(&p, "zero");
    fs::File::open(&p).unwrap().set_modified(time).unwrap();
    assert_eq!(r.check().opens_count, 1);
    r.1.verify_hash = false;
    assert_eq!(r.check().opens_count, 0);
    fs::File::open(r.file(".git/index")).unwrap().set_modified(time).unwrap();
    assert_eq!(r.file(".git/index").metadata().unwrap().modified().unwrap(), time);
    assert_eq!(r.check().opens_count, 1);
    r.parity();
    let mut index = fs::read(r.file(".git/index")).unwrap();
    index.truncate(index.len() - 20);
    index[12..28].fill(0);
    index.extend(sum(&index).as_slice());
    write(r.file(".git/index"), index);
    assert_eq!(r.check().opens_count, 1);
}

#[test]
fn transforms_and_worktree() {
    if reran_with_cache() { return; }
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Repo::new();
    r.git(&["config", "core.autocrlf", "true"]);
    r.put(".gitattributes", "*.dat text=auto\n*.bin filter=lfs -text\n");
    r.put("text", "abc\n");
    r.put("a.dat", b"abc\0\n");
    r.put("data.bin","version https://git-lfs.github.com/spec/v1\noid sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\nsize 3\n");
    r.commit();
    assert_eq!(r.check().opens_count, 0);
    r.put("text", "abc\r\n");
    r.put("a.dat", b"abc\0\r\n");
    assert_eq!(r.parity().touched, ["a.dat"]);
    r.put("data.bin", "abc");
    assert_eq!(r.check().touched, ["a.dat"]);
    r.put("data.bin", "abd");
    assert_eq!(r.parity().touched, ["a.dat", "data.bin"]);
    r.put(".gitattributes", "*.dat text=auto\ntext -text\n*.bin filter=lfs -text\n");
    assert_eq!(r.parity().touched, [".gitattributes", "a.dat", "data.bin", "text"]);
    r.git(&["worktree", "add", "-q", "--detach", "../linked", "HEAD"]);
    r.1.root = r.0.join("linked");
    fs::set_permissions(&r.1.root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(r.file(".git"), fs::Permissions::from_mode(0o600)).unwrap();
    r.parity();
    r.put("new", "u");
    assert_eq!(r.parity().touched, ["new"]);
    write(r.0.join("co/.git/worktrees/linked/gitdir"), "/invalid/.git");
    assert!(run(&r.1).is_err());
}

#[test]
fn config_and_network_refusals() {
    if let Some(p) = std::env::var_os("GF_FIXTURE") {
        assert!(matches!(admin::Admin::open(Path::new(&p)),Err(e) if e.kind == ErrorKind::UnsafeConfig));
        return;
    }
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    r.put("main.rs", "ok");
    r.commit();
    let cfg = r.file(".git/config");
    let clean = fs::read_to_string(&cfg).unwrap();
    for extra in [
        "[include]\npath=/missing",
        "[includeIf \"gitdir:dummy\"]\npath=z",
        "[core]\nfsmonitor=trap",
        "[diff]\nexternal=trap",
        "[merge \"x\"]\ndriver=trap",
        "[extensions]\nunknown=true",
        "[core]\nsplitIndex=true",
    ] {
        write(&cfg, format!("{clean}\n{extra}\n"));
        assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::UnsafeConfig, "{extra}");
    }
    write(
        &cfg,
        format!("{clean}\n[filter \"x\"]\nclean=ignored\n[core]\npager=trap\nsshCommand=trap\nhooksPath=trap\nfsmonitor=false"),
    );
    assert!(r.check().ok);
    for attr in ["filter=trap", "working-tree-encoding=X", "merge=custom"] {
        r.put(".gitattributes", format!("*.rs {attr}"));
        assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::UnsafeConfig);
    }
    fs::remove_file(r.file(".gitattributes")).unwrap();
    r.put(".git/config.worktree", "[include]\npath=no");
    assert!(run(&r.1).is_err());
    fs::remove_file(r.file(".git/config.worktree")).unwrap();
    r.put(".git/objects/info/alternates", "/external");
    assert!(run(&r.1).is_err());
    fs::remove_file(r.file(".git/objects/info/alternates")).unwrap();
    #[allow(clippy::disallowed_methods)]
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "git::oracle::config_and_network_refusals"])
        .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/external")
        .env("GF_FIXTURE", &r.1.root)
        .output()
        .unwrap();
    assert!(child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    fs::rename(r.file(".git"), r.file("backup")).unwrap();
    for s in [r"\\host\share", r"\\.\pipe\trap", "//host/share"] {
        r.put(".git", format!("gitdir: {s}\n"));
        let roots = barrier(&format!("open_root:{s}"), |_| {});
        assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::UnsafeConfig);
        assert_eq!(roots.load(SeqCst), 0);
    }
}

#[test]
fn generation_and_snapshot_pairs() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Repo::new();
    r.put("a", "0");
    r.put("b", "0");
    r.commit();
    write(&r.1.lease_file, "schema=1\nbase='HEAD'\nallow_globs=['a','b']");
    let (a, ma) = snapshot::seal(&r.1, [1; 32]).unwrap();
    let (twin, _) = snapshot::seal(&r.1, [1; 32]).unwrap();
    r.put("outside", "forbidden");
    let (b, mb) = snapshot::seal(&r.1, [2; 32]).unwrap();
    assert_eq!(twin.check(&r.1, &mb).unwrap_err().kind, ErrorKind::SnapshotMismatch);
    fs::remove_file(r.file("outside")).unwrap();
    r.1.verify_hash = true;
    let dir = r.1.root.clone();
    let fired = barrier("lease_after_read", move |hit| {
        if hit == 0 {
            write(dir.join("a"), "1");
            write(dir.join("b"), "1");
        }
    });
    assert_eq!(r.check().touched, ["a", "b"]);
    assert!(fired.load(SeqCst) >= 3);
    failpoints::clear_all();
    let good = a.check(&r.1, &ma).unwrap();
    assert!(!good.advisory && good.touched.is_empty() && good.receipt_blake3.unwrap().len() == 64);
    assert_eq!(b.check(&r.1, &mb).unwrap().denied, ["outside"]);
    let p = r.file("a");
    let hits = barrier("lease_recheck", move |n| write(&p, vec![1; n as usize + 3]));
    assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::ConcurrentChurn);
    assert_eq!(hits.load(SeqCst), 2);
    r.1.snapshot_handle = Some("writable".into());
    assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::SnapshotMismatch);
    write(r.0.join("tag"), ma);
    r.1.snapshot_manifest = Some(r.0.join("tag"));
    assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::SnapshotMismatch);
}

use gix_pack::data::entry::Header;
fn sum(b: &[u8]) -> Id {
    let mut h = gix_hash::hasher(Hash::Sha1);
    h.update(b);
    h.try_finalize().unwrap()
}
fn compress(b: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(b).unwrap();
    z.finish().unwrap()
}
fn entry_bytes(h: Header, b: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    h.write_to(b.len() as u64, &mut v).unwrap();
    v.extend(compress(b));
    v
}
fn pinned(r: &Repo, rows: Vec<(Id, Vec<u8>)>) -> PathBuf {
    let mut pack = b"PACK\0\0\0\x02".to_vec();
    pack.extend((rows.len() as u32).to_be_bytes());
    let mut offsets = BTreeMap::new();
    for (id, data) in rows {
        let mut crc = !0u32;
        for &byte in &data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ if crc & 1 == 1 { 0xedb88320 } else { 0 };
            }
        }
        offsets.insert(id, (!crc, pack.len() as u32));
        pack.extend(data);
    }
    let digest = sum(&pack);
    pack.extend(digest.as_slice());
    let base = r.file(&format!(".git/objects/pack/pack-{digest}"));
    write(base.with_extension("pack"), pack);
    let mut idx = b"\xfftOc\0\0\0\x02".to_vec();
    for i in 0..=255 {
        idx.extend((offsets.keys().filter(|id| id.as_slice()[0] <= i).count() as u32).to_be_bytes());
    }
    for id in offsets.keys() {
        idx.extend(id.as_slice());
    }
    for (crc, _) in offsets.values() {
        idx.extend(crc.to_be_bytes());
    }
    for (_, off) in offsets.values() {
        idx.extend(off.to_be_bytes());
    }
    idx.extend(digest.as_slice());
    idx.extend(sum(&idx).as_slice());
    let name = base.with_extension("idx");
    write(&name, idx);
    name
}
fn fixture(r: &Repo) -> (Id, Id, Vec<u8>, Vec<u8>) {
    let id = Id::from_hex(r.git(&["rev-parse", "HEAD"]).as_bytes()).unwrap();
    let mut original = r.git(&["cat-file", "commit", "HEAD"]).into_bytes();
    original.push(10);
    assert!(original.len() < 256 && original.len() > 128);
    let mut base = original.clone();
    base.pop();
    let base_id = gix_object::compute_hash(Hash::Sha1, Kind::Commit, &base).unwrap();
    let n = base.len() as u8;
    let delta = vec![n, 1, n + 1, 1, 0x90, n, 1, 10];
    (id, base_id, entry_bytes(Header::Commit, &base), delta)
}

#[test]
fn pinned_ofs_ref_and_midx() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for ofs in [true, false] {
        let r = Repo::new();
        r.put("a", "good");
        r.commit();
        let (id, base_id, base, delta) = fixture(&r);
        let (header, hook) = if ofs {
            (Header::OfsDelta { base_distance: base.len() as u64 }, "pack_ofs_delta")
        } else {
            (Header::RefDelta { base_id }, "pack_repack_roll")
        };
        let idx = pinned(&r, vec![(base_id, base), (id, entry_bytes(header, &delta))]);
        assert!(r.git(&["verify-pack", "-v", idx.to_str().unwrap()]).contains("chain length = 1"));
        r.git(&["multi-pack-index", "write"]);
        let hits = barrier(hook, |_| {});
        assert!(r.parity().ok);
        assert_eq!(hits.load(SeqCst), 1);
        let p = r.file(".git/objects/pack/multi-pack-index");
        let mut data = fs::read(&p).unwrap();
        data[8] ^= 1;
        write(p, data);
        assert!(run(&r.1).is_err());
    }
}

#[test]
fn pack_generation_roll_once() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    r.put("a", "good");
    r.commit();
    let (id, base_id, base, delta) = fixture(&r);
    let idx = pinned(&r, vec![(base_id, base), (id, entry_bytes(Header::RefDelta { base_id }, &delta))]);
    r.git(&["multi-pack-index", "write"]);
    assert!(r.check().ok);
    let root = r.1.root.clone();
    let hits = barrier("pack_repack_roll", move |n| {
        if n == 0 {
            fs::remove_file(&idx).unwrap();
            fs::remove_file(idx.with_extension("pack")).unwrap();
            fs::remove_file(root.join(".git/objects/pack/multi-pack-index")).unwrap();
            git(&root, &["gc", "--quiet"]);
            git(&root, &["multi-pack-index", "write"]);
        }
    });
    assert!(r.check().ok);
    assert_eq!(hits.load(SeqCst), 1);
    let path = r.file(".git/objects/pack");
    fs::rename(&path, r.file("after")).unwrap();
    #[cfg(target_os = "linux")]
    for fd in fs::read_dir("/proc/self/fd").unwrap().flatten() {
        assert!(!fs::read_link(fd.path()).is_ok_and(|p| p.starts_with(r.file("after"))));
    }
}

/// A local `git clone` makes hard links to the object files while they are read. That is no change.
#[test]
fn hard_links_during_a_read_are_no_change() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for packed in [true, false] {
        let r = Repo::new();
        r.put("a", "good");
        r.commit();
        if packed {
            r.git(&["gc", "--quiet"]);
        }
        let objects = r.file(".git/objects");
        let mut files = Vec::new();
        for dir in fs::read_dir(&objects).unwrap().flatten().filter(|e| e.path().is_dir()) {
            files.extend(fs::read_dir(dir.path()).unwrap().flatten().map(|e| e.path()));
        }
        assert!(files.len() >= 2);
        let to = r.0.join("clone");
        fs::create_dir(&to).unwrap();
        let reads = barrier("object_read", move |n| {
            for (i, file) in files.iter().enumerate() {
                fs::hard_link(file, to.join(format!("{n}-{i}"))).unwrap();
            }
        });
        assert!(run(&r.1).unwrap().ok);
        assert!(reads.load(SeqCst) >= 2);
    }
}

fn pack_files(r: &Repo) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(r.file(".git/objects/pack")).unwrap().flatten().map(|e| e.path())
        .filter(|p| p.extension().is_none_or(|e| e == "pack" || e == "idx")).collect();
    files.sort();
    files
}

/// Git tidies its storage while a check runs: it sets dates to now, and puts equal files in the place of old ones.
#[test]
fn only_other_content_is_another_pack() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    type Act = fn(&Repo, &[PathBuf]);
    let acts: [(&str, bool, Act); 7] = [
        ("dates", true, |_, files| {
            files.iter().for_each(|f| fs::File::open(f).unwrap().set_modified(SystemTime::now()).unwrap());
        }),
        ("equal files", true, |r, files| {
            for file in files {
                let copy = r.0.join("copy");
                fs::copy(file, &copy).unwrap();
                fs::rename(copy, file).unwrap();
            }
        }),
        ("repack without a change", true, |r, _| drop(r.git(&["repack", "-adfq", "--write-midx"]))),
        ("another pack", false, |r, _| {
            r.put("b", "new");
            r.commit();
            r.git(&["repack", "-q"]);
        }),
        ("a pack less", false, |_, files| fs::remove_file(files.iter().find(|f| f.extension().is_some()).unwrap()).unwrap()),
        ("other content", false, |_, files| rewrite(files, false)),
        ("other content with the old date", false, |_, files| rewrite(files, true)),
    ];
    fn rewrite(files: &[PathBuf], keep_date: bool) {
        for file in files {
            let date = fs::metadata(file).unwrap().modified().unwrap();
            let mut bytes = fs::read(file).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
            write(file, bytes);
            if keep_date {
                fs::File::open(file).unwrap().set_modified(date).unwrap();
            }
        }
    }
    for (name, same, act) in acts {
        let r = Repo::new();
        r.put("a", "good");
        r.commit();
        r.git(&["repack", "-adfq", "--write-midx"]);
        let files = pack_files(&r);
        assert_eq!(files.len(), 3);
        files.iter().for_each(|f| age(f));
        let common = crate::git::admin::anchor(&r.file(".git")).unwrap();
        let db = crate::git::pack::Database::load(&common, Hash::Sha1).unwrap();
        act(&r, &files);
        let result = db.recheck(&common);
        assert_eq!(result.map_err(|e| e.kind), if same { Ok(()) } else { Err(ErrorKind::ConcurrentChurn) }, "{name}");
    }
}

/// `git fetch` starts a repack in the background. A check that meets it starts again with the new storage.
#[test]
fn a_repack_during_a_check_is_no_fault() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for case in ["loose object", "open pack", "two steps"] {
        let r = Repo::new();
        r.put("a.py", "only = 'here'\n");
        r.put(".goodfence/config.toml", "schema = 1\nmode = \"team\"\ntarget = \"main\"\n");
        r.put(".goodfence/baseline.toml", "schema = 1\ndetector = \"goodfence/2\"\n[suppressions]\n");
        r.commit();
        r.git(&["branch", "met-by-a-repack"]);
        if case != "loose object" {
            r.git(&["repack", "-adq"]);
        }
        let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
        let pack = pack_files(&r).pop().map(|p| p.file_name().unwrap().to_str().unwrap().to_owned());
        let args = ["check", "--ci", "--no-cache", "--target", "met-by-a-repack", "--root", r.1.root.to_str().unwrap()];
        let check = || crate::cli::dispatch(&args.map(String::from));
        // The name of a file that only this test opens, and the opens that meet a change. The new pack comes first,
        // and the old one goes later.
        let opened = barrier("open_file:met-by-a-repack", |_| {});
        assert_eq!(check(), 0);
        let per_attempt = opened.load(SeqCst) / 2; // At the start, and again at the end.
        assert!(per_attempt > 0);
        let (file, steps) = match case {
            "loose object" => (&tree[2..], vec![(0, "-adq")]),
            "open pack" => (pack.as_deref().unwrap(), vec![(1, "-adq")]),
            _ => ("met-by-a-repack", vec![(0, "-aq"), (per_attempt, "-adq")]),
        };
        let (root, changes) = (r.1.root.clone(), steps.len() as u64);
        let opened = barrier(&format!("open_file:{file}"), move |n| {
            let Some((_, how)) = steps.iter().find(|step| step.0 == n) else { return };
            write(root.join(".git/kept"), n.to_string());
            let id = git(&root, &["hash-object", "-w", ".git/kept"]);
            git(&root, &["update-ref", &format!("refs/keep/{n}"), &id]);
            git(&root, &["repack", how]);
        });
        assert_eq!(check(), 0, "{case}");
        let expected = match case {
            "loose object" => 1,
            "open pack" => 2,
            _ => (changes + 2) * per_attempt,
        };
        assert_eq!(opened.load(SeqCst), expected, "{case}");
    }
}

/// Without the ctime, the content of an object file must still answer for itself.
#[test]
fn a_replaced_object_file_is_refused() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for fault in ["loose", "pack-in-place", "index-in-place"] {
        let r = Repo::new();
        r.put("a", "good");
        r.commit();
        let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
        let file = if fault == "loose" {
            r.file(&format!(".git/objects/{}/{}", &tree[..2], &tree[2..]))
        } else {
            r.git(&["gc", "--quiet"]);
            let end = if fault == "pack-in-place" { "pack" } else { "idx" };
            fs::read_dir(r.file(".git/objects/pack")).unwrap().flatten().map(|e| e.path())
                .find(|p| p.extension().is_some_and(|e| e == end)).unwrap()
        };
        // Same name, size and mtime; in place also the same inode. Only the bytes and the ctime differ.
        let (mut bytes, time) = (fs::read(&file).unwrap(), fs::metadata(&file).unwrap().modified().unwrap());
        if fault == "loose" {
            fs::remove_file(&file).unwrap();
            bytes = compress(b"tree 2\0no");
        } else {
            let at = if fault == "pack-in-place" { 20 } else { bytes.len() / 2 }; // 20 is in the commit.
            bytes[at] ^= 0x55;
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::write(&file, bytes).unwrap();
        fs::File::options().write(true).open(&file).unwrap().set_modified(time).unwrap();
        assert!(run(&r.1).is_err(), "{fault}");
    }
}

/// Git resolves a REF_DELTA base only inside the pack that holds the delta. Git itself is the oracle here.
#[test]
fn ref_delta_base_must_be_in_the_same_pack() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for (same_pack, elsewhere) in [(true, ""), (false, "pack"), (false, "loose")] {
        let r = Repo::new();
        r.put("a", "good");
        r.commit();
        let (id, base_id, base, delta) = fixture(&r);
        let row = (id, entry_bytes(Header::RefDelta { base_id }, &delta));
        match (same_pack, elsewhere) {
            (true, _) => drop(pinned(&r, vec![(base_id, base), row])),
            (false, "pack") => {
                pinned(&r, vec![(base_id, base)]);
                pinned(&r, vec![row]);
            }
            _ => {
                let mut raw = r.git(&["cat-file", "commit", "HEAD"]).into_bytes();
                raw.truncate(raw.iter().rposition(|&b| b != 10).unwrap() + 1);
                r.put("base-commit", raw);
                let made = r.git(&["hash-object", "-w", "-t", "commit", "--literally", "base-commit"]);
                assert_eq!(made, base_id.to_string());
                fs::remove_file(r.file("base-commit")).unwrap();
                pinned(&r, vec![row]);
            }
        }
        let name = id.to_string();
        fs::remove_file(r.file(&format!(".git/objects/{}/{}", &name[..2], &name[2..]))).unwrap();
        let spec = crate::supervisor::ChildSpec {
            exe: "git".into(),
            args: ["cat-file", "commit", &name].map(String::from).into(),
            cwd: r.1.root.clone(),
            env_overrides: vec![],
            stdout_limit: 4096,
            stderr_limit: 4096,
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        let git_reads = crate::supervisor::run_child_with_deadline(&spec, deadline).unwrap().exit_code == Some(0);
        assert_eq!(git_reads, same_pack, "{elsewhere}");
        assert_eq!(run(&r.1).is_ok_and(|v| v.ok), git_reads, "{elsewhere}");
    }
}

#[test]
fn thin_cycle_and_inflate_limits() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    for fault in ["thin", "cycle", "depth", "bomb", "loose", "oid"] {
        let r = Repo::new();
        r.put("a", "good");
        r.commit();
        let (id, base_id, _, delta) = fixture(&r);
        let loose = r.file(&format!(".git/objects/{}/{}", &id.to_string()[..2], &id.to_string()[2..]));
        if matches!(fault, "loose" | "oid") {
            fs::remove_file(&loose).unwrap();
        }
        match fault {
            "thin" => {
                pinned(&r, vec![(id, entry_bytes(Header::RefDelta { base_id }, &delta))]);
            }
            "cycle" => {
                pinned(
                    &r,
                    vec![
                        (id, entry_bytes(Header::RefDelta { base_id }, &delta)),
                        (base_id, entry_bytes(Header::RefDelta { base_id: id }, &delta)),
                    ],
                );
            }
            "depth" => {
                let mut here = id;
                let mut chain = Vec::new();
                for i in 0..4097u16 {
                    let next = sum(&i.to_be_bytes());
                    chain.push((here, entry_bytes(Header::RefDelta { base_id: next }, &delta)));
                    here = next;
                }
                pinned(&r, chain);
            }
            "bomb" => {
                let mut data = vec![];
                Header::Commit.write_to(MAX as u64 + 1, &mut data).unwrap();
                data.extend(bomb(b""));
                pinned(&r, vec![(id, data)]);
            }
            "loose" => write(loose, bomb(b"commit 67108865\0")),
            _ => write(loose, compress(b"commit 3\0bad")),
        }
        let hits = barrier("pack_repack_roll", |_| {});
        let args = vec![
            "lease-check".into(),
            "--root".into(),
            r.1.root.to_str().unwrap().into(),
            "--lease".into(),
            r.1.lease_file.to_str().unwrap().into(),
        ];
        // The form for programs tells a fault from an answer by the exit code.
        let as_json = [&args[..], &["--format".into(), "json".into()]].concat();
        crate::git::pack::INFLATED.set(0);
        let code = crate::cli::dispatch(&as_json);
        let inflated = crate::git::pack::INFLATED.get();
        let hops = hits.load(SeqCst);
        assert_eq!(code, 2, "{fault}");
        // Git writes at most 4095 deltas in a chain. The next header is the last one read.
        let expected_hops = match fault {
            "thin" => 1,
            "cycle" | "depth" => 4096,
            _ => 0,
        };
        assert_eq!(hops, expected_hops, "{fault}");
        // A 64 MiB bomb must fail on its header before inflating the payload.
        assert!(inflated <= 65_536, "{fault} inflated {inflated} bytes");
        // In the form for people a lease that cannot be judged is a finding.
        assert_eq!(crate::cli::dispatch(&args), 1, "{fault}");
    }
}
fn bomb(header: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(header).unwrap();
    for _ in 0..1024 {
        z.write_all(&[0; 65536]).unwrap();
    }
    z.write_all(&[0]).unwrap();
    z.finish().unwrap()
}

#[test]
fn opaque_submodule_and_admin() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    let sub = Repo::new();
    sub.put("x", "old");
    sub.commit();
    r.git(&["-c", "protocol.file.allow=always", "submodule", "add", "-q", sub.1.root.to_str().unwrap(), "module"]);
    r.commit();
    r.put("module/x", "dirty");
    assert!(r.check().touched.is_empty());
    git(
        &r.file("module"),
        &["-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-qam", "new"],
    );
    assert_eq!(r.parity().touched, ["module"]);
    r.put(".git/modules/module/commondir", r"\\host\share");
    assert!(run(&r.1).is_err());
}

#[test]
fn sha256_packed_tags_and_unrelated_edits() {
    if reran_with_cache() { return; }
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = Repo::new();
    fs::remove_dir_all(r.file(".git")).unwrap();
    r.git(&["init", "-q", "--object-format=sha256", "-b", "main"]);
    fs::set_permissions(r.file(".git"), fs::Permissions::from_mode(0o700)).unwrap();
    r.git(&["config", "user.name", "test"]);
    r.git(&["config", "user.email", "test@example.invalid"]);
    r.put("src/a", "A");
    r.put("src/b", "B");
    r.put("src/.gitignore", "ignore\n");
    r.put("src/ignore", "ignored");
    r.commit();
    r.git(&["tag", "-am", "release", "release"]);
    r.git(&["gc", "-q"]);
    r.git(&["multi-pack-index", "write"]);
    write(&r.1.lease_file, "schema=1\nbase='release'\nallow_globs=['**']");
    assert!(r.parity().touched.is_empty());
    r.put("src/a", "changed");
    r.git(&["add", "src/a"]);
    let result = r.parity();
    assert_eq!(result.opens_count, 1);
    assert_eq!(result.touched, ["src/a"]);
    r.1.no_cache = true;
    assert_eq!(r.check().opens_count, 3);
    r.git(&["branch", "release"]);
    assert!(run(&r.1).is_err());
}

#[test]
fn ref_identity_retry_then_deny() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    r.put("one", "a");
    r.commit();
    let head = r.file(".git/HEAD");
    let hook = barrier("lease_recheck", move |_| {
        let tmp = head.with_extension("tmp");
        fs::copy(&head, &tmp).unwrap();
        fs::rename(tmp, &head).unwrap();
    });
    assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::ConcurrentChurn);
    assert_eq!(hook.load(SeqCst), 2);
}

#[test]
fn symlink_bytes_are_opaque_and_confined() {
    if reran_with_cache() { return; }
    use std::os::unix::fs::symlink;
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    r.put("a", "same");
    r.put("b", "same");
    r.put("dir/regular", "nested");
    let link = r.file("dir/link");
    symlink("../a", &link).unwrap();
    r.commit();
    assert_eq!(r.check().opens_count, 0);
    fs::remove_file(&link).unwrap();
    symlink("../b", &link).unwrap();
    assert_eq!(r.parity().touched, ["dir/link"]);
    for target in ["../../lease.toml", "/etc/passwd", r"\foo", "C:/foo", "../.git/config", "link", "missing"] {
        fs::remove_file(&link).unwrap();
        symlink(target, &link).unwrap();
        let err = run(&r.1).unwrap_err();
        if matches!(target, "/etc/passwd" | r"\foo" | "C:/foo") {
            assert_eq!((err.kind, err.code), (ErrorKind::CustodyEscape, "goodfence-abs-symlink"));
        }
    }
}

#[test]
fn private_state_rejects_shared_witnesses_and_readable_keys() {
    if reran_with_cache() { return; }
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    r.put("cached", "clean");
    r.commit();
    let witness = fs::read_dir(&r.0).unwrap().flatten().map(|e| e.path())
        .find(|p| p.file_name().unwrap().as_encoded_bytes().starts_with(b".gf-witness-")).unwrap();
    let key = r.0.join(".gf-snapshot-key");
    let chmod = |p: &Path, mode| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    assert_eq!(r.check().opens_count, 0);
    chmod(&witness, 0o644);
    assert_eq!(r.check().opens_count, 1);
    assert_eq!(r.check().opens_count, 0);
    for mode in [0o640, 0o644] {
        chmod(&key, mode);
        assert_eq!(snapshot::seal(&r.1, [1; 32]).err().unwrap().kind, ErrorKind::UnsafeAcl);
    }
    chmod(&key, 0o600);
    assert!(snapshot::seal(&r.1, [1; 32]).is_ok());
    chmod(&r.0, 0o1777);
    assert_eq!(run(&r.1).unwrap_err().code, "goodfence-lease-acl");
    assert_eq!(snapshot::seal(&r.1, [1; 32]).err().unwrap().kind, ErrorKind::UnsafeAcl);
    fs::remove_file(&witness).unwrap();
    assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::UnsafeAcl);
    assert!(!witness.exists());
    chmod(&r.0, 0o700);
    assert_eq!(r.check().opens_count, 1);
    assert_eq!(r.check().opens_count, 0);
}

#[test]
fn witness_binary_integrity_and_bounds() {
    if reran_with_cache() { return; }
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    r.put("file", "ok");
    r.commit();
    let path = fs::read_dir(&r.0).unwrap().flatten().map(|e| e.path())
        .find(|p| p.file_name().unwrap().as_encoded_bytes().starts_with(b".gf-witness-")).unwrap();
    let original = fs::read(&path).unwrap();
    assert!(original.starts_with(b"GFWT05"));
    // A v0.13.0 witness (old magic) must fail the prefix check and be rebuilt.
    let mut old_magic = original.clone();
    old_magic[..6].copy_from_slice(b"GFWT01");
    write(&path, old_magic);
    assert_eq!(r.check().opens_count, 1);
    assert_eq!(fs::read(&path).unwrap(), original);
    for i in [0, 6, 38, 42, original.len() - 1] {
        let mut corrupt = original.clone();
        corrupt[i] ^= 0x80;
        if i >= 38 {
            let hash = blake3::hash(&corrupt[38..]);
            corrupt[6..38].copy_from_slice(hash.as_bytes());
        }
        write(&path, corrupt);
        assert_eq!(r.check().opens_count, 1);
        assert_eq!(fs::read(&path).unwrap(), original);
    }
    write(&path, &original[..original.len()-1]);
    assert_eq!(r.check().opens_count, 1);
}

#[test]
fn pack_batch_reuses_handle_and_checks_fanout_even_with_valid_checksum() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    r.put("dir/file", "ok");
    r.commit();
    r.git(&["gc", "--quiet"]);
    let idx = fs::read_dir(r.file(".git/objects/pack")).unwrap().flatten().map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "idx")).unwrap();
    let pack = idx.with_extension("pack");
    let opens = barrier(&format!("open_file:{}", pack.file_name().unwrap().to_str().unwrap()), |_| {});
    assert!(r.check().ok);
    // One header/trailer validation, one batch for the commit and both trees.
    assert_eq!(opens.load(SeqCst), 2);
    let mut data = fs::read(&idx).unwrap();
    let n = data.len() - 20;
    data.truncate(n);
    data[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    data.extend(sum(&data).as_slice());
    fs::remove_file(&idx).unwrap();
    write(idx, data);
    assert_eq!(run(&r.1).unwrap_err().kind, ErrorKind::CorruptGitObject);
}

#[test]
fn shared_delta_base_is_inflated_once_per_batch() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    let blob = |data| gix_object::compute_hash(Hash::Sha1, Kind::Blob, data).unwrap();
    let a = blob(b"a");
    let ab = blob(b"ab");
    let append = |base_id, n, byte| {
        entry_bytes(Header::RefDelta { base_id }, &[n, n + 1, 0x90, n, 1, byte])
    };
    pinned(&r, vec![
        (a, entry_bytes(Header::Blob, b"a")),
        (ab, append(a, 1, b'b')),
        (blob(b"abc"), append(ab, 2, b'c')),
        (blob(b"abd"), append(ab, 2, b'd')),
    ]);
    let admin = admin::Admin::open(&r.1.root).unwrap();
    let budget = Arc::<pack::DecodeBudget>::default();
    let db = pack::Database::open(&admin.common, Hash::Sha1, false, budget.clone()).unwrap();
    let hits = barrier("pack_repack_roll", |_| {});
    for batch_number in 1..=2 {
        let mut batch = db.batch();
        for data in [b"abc", b"abd"] {
            assert_eq!(batch.get(blob(data), Kind::Blob).unwrap(), data);
        }
        // Two child deltas and their common delta base. A fresh batch must
        // read the common base again.
        assert_eq!(hits.load(SeqCst), 3 * batch_number);
    }
    // Per batch: 1 base byte + three six-byte instructions + 2+3+3 result
    // bytes + 1+2 bytes entering the base cache + 2 copied out of it.
    let per_batch = 1 + 3 * 6 + (2 + 3 + 3) + (1 + 2) + 2;
    for _ in 0..7 { budget.charge(1 << 30).unwrap(); }
    budget.charge((1 << 30) - 2 * per_batch).unwrap();
    assert_eq!(budget.charge(1).unwrap_err().code, "goodfence-decode-budget");
}

// Point HEAD at a real tree without checking out its (potentially enormous) contents.
fn blob_tree(r: &Repo, ids: &[Id], ending: &str) {
    r.git(&["read-tree", "--empty"]);
    let mut tree = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        tree.extend(format!("100644 file-{i:05}.{ending}\0").as_bytes());
        tree.extend(id.as_slice());
    }
    let root = gix_object::compute_hash(Hash::Sha1, Kind::Tree, &tree).unwrap();
    let who = "test <test@example.org> 1000000000 +0000";
    let commit = format!("tree {root}\nauthor {who}\ncommitter {who}\n\nfixture\n");
    let head = gix_object::compute_hash(Hash::Sha1, Kind::Commit, commit.as_bytes()).unwrap();
    pinned(r, vec![
        (root, entry_bytes(Header::Tree, &tree)),
        (head, entry_bytes(Header::Commit, commit.as_bytes())),
    ]);
    write(r.file(".git/refs/heads/main"), format!("{head}\n"));
}

fn tree_facts(r: &Repo) -> Vec<String> {
    ["facts", "--jsonl", "--tree", "HEAD", "--workers", "2", "--root", r.1.root.to_str().unwrap()]
        .map(String::from).to_vec()
}

#[test]
fn decode_budget_spans_batches_of_distinct_deltas() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    let base = vec![0; 30 << 20];
    let blob = |b: &[u8]| gix_object::compute_hash(Hash::Sha1, Kind::Blob, b).unwrap();
    let base_id = blob(&base);
    let mut rows = vec![(base_id, entry_bytes(Header::Blob, &base))];
    let mut ids = Vec::new();
    // Each tiny discarded result still requires a 30 MiB base or a clone of it.
    for i in 0..10_000u16 {
        let [a, b] = i.to_be_bytes();
        let delta = [0x80, 0x80, 0x80, 15, 3, 0x90, 1, 2, a, b];
        let id = blob(&[0, a, b]);
        ids.push(id);
        rows.push((id, entry_bytes(Header::RefDelta { base_id }, &delta)));
    }
    let pack = pinned(&r, rows).with_extension("pack");
    blob_tree(&r, &ids, "dat");
    // Bound work on a regression too. Removing the pack causes a different error.
    let hits = barrier("pack_repack_roll", move |n| {
        if n == 300 { fs::remove_file(&pack).unwrap(); }
    });
    let err = crate::check::dispatch(&tree_facts(&r)).unwrap_err();
    assert_eq!(err.code, "goodfence-decode-budget", "{err}");
    assert!((200..=300).contains(&hits.load(SeqCst)));
}

#[test]
fn discarded_blob_at_ten_thousand_paths_decodes_once() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let r = Repo::new();
    let bytes = vec![0; 60 << 20];
    let id = gix_object::compute_hash(Hash::Sha1, Kind::Blob, &bytes).unwrap();
    let hex = id.to_string();
    let file = r.file(&format!(".git/objects/{}/{}", &hex[..2], &hex[2..]));
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    let mut raw = format!("blob {}\0", bytes.len()).into_bytes();
    raw.extend(bytes);
    write(&file, compress(&raw));
    blob_tree(&r, &vec![id; 10_000], "dat");
    let opens = barrier(&format!("open_file:{}", &hex[2..]), move |n| {
        if n == 1 { fs::remove_file(&file).unwrap(); }
    });
    let result = crate::cli::dispatch(&tree_facts(&r));
    assert_eq!(opens.load(SeqCst), 1);
    assert_eq!(result, 0);
}

#[test]
fn sixty_five_mib_blob_exceeds_object_cap() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let bytes = vec![0; 65 << 20];
    let id = gix_object::compute_hash(Hash::Sha1, Kind::Blob, &bytes).unwrap();
    let r = Repo::new();
    pinned(&r, vec![(id, entry_bytes(Header::Blob, &bytes))]);
    // A file of a language: what no rule reads may be as large as it likes.
    blob_tree(&r, &[id], "py");
    assert_eq!(crate::cli::dispatch(&tree_facts(&r)), 2);
}
