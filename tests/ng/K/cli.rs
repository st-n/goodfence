#![forbid(unsafe_code)]
use goodfence_native::{
    supervisor::{ChildRawOutput, ChildSpec, run_child_with_deadline},
    sys,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};

const POLICY: &str = "schema=1\nmode='team'\ntarget='main'\nlanguages=['auto','wgsl']\n";
const CHECK: &[&str] = &["check", "--target", "main", "--json"];
const FACTS: &[&str] = &["facts", "--jsonl"];
const STOP: &[&str] = &["hook", "stop"];
const BIN: &str = env!("CARGO_BIN_EXE_goodfence");

struct Repo {
    temp: PathBuf,
    root: PathBuf,
    state: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.temp).unwrap();
    }
}

impl Repo {
    fn new(tag: &str) -> Self {
        let temp = std::env::temp_dir().join(format!("gf-k-{}-{tag}", std::process::id()));
        sys::create_private_dir(&temp).unwrap();
        let root = temp.join("repo");
        let state = temp.join("state");
        let repo = Self { temp, root, state };
        repo.write(".goodfence/config.toml", POLICY);
        repo.write(
            ".goodfence/baseline.toml",
            "schema=1\ndetector='goodfence/2'\n[suppressions]\n'python:old'=1\n",
        );
        repo.write("old/__init__.py", "");
        repo.write(
            "old/mod.py",
            "from . import *\ndef twice(x):\n    y = x + x\n    return y\n",
        );
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.email", "fixture@example.invalid"]);
        repo.git(&["config", "user.name", "Fixture"]);
        repo.git(&["config", "core.autocrlf", "false"]);
        repo
    }
    fn write(&self, p: &str, s: &str) {
        let path = self.root.join(p);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, s).unwrap();
    }
    fn run(&self, exe: &str, args: &[&str], state: &Path, fail: &str) -> ChildRawOutput {
        self.run_env(exe, args, state, fail, ("", ""))
    }
    fn run_env(&self, exe: &str, args: &[&str], state: &Path, fail: &str, (ci, veto): (&str, &str)) -> ChildRawOutput {
        let spec = ChildSpec {
            exe: exe.into(),
            cwd: self.root.clone(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env_overrides: vec![
                ("CI".into(), ci.into()),
                ("GOODFENCE_NO_CACHE".into(), veto.into()),
                ("GIT_CONFIG_NOSYSTEM".into(), "1".into()),
                (
                    "GIT_CONFIG_GLOBAL".into(),
                    self.temp.join("none").display().to_string(),
                ),
                ("GOODFENCE_STATE_DIR".into(), state.display().to_string()),
                ("GOODFENCE_FAILPOINT_SPEC".into(), fail.into()),
            ],
            stdout_limit: 1 << 20,
            stderr_limit: 1 << 20,
        };
        run_child_with_deadline(&spec, Instant::now() + Duration::from_secs(30)).unwrap()
    }
    fn git(&self, args: &[&str]) -> String {
        let result = self.run("git", args, &self.state, "");
        assert_eq!(
            result.exit_code,
            Some(0),
            "{args:?} {}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout).unwrap()
    }
    fn commit_loose(&self) {
        thread::sleep(Duration::from_millis(40));
        self.git(&["add", "."]);
        self.git(&["commit", "-m", "base"]);
    }
    fn commit(&self) {
        self.commit_loose();
        self.git(&["gc", "--quiet"]);
        thread::sleep(Duration::from_millis(40));
    }
    fn cli(&self, args: &[&str], code: i32) -> Vec<u8> {
        let out = self.run(BIN, args, &self.state, "");
        assert_eq!(
            out.exit_code,
            Some(code),
            "{args:?} {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    }
    fn dir(&self) -> PathBuf {
        let mut list = fs::read_dir(self.state.join("facts-cache")).unwrap();
        let path = list.next().unwrap().unwrap().path();
        assert!(list.next().is_none());
        path
    }
    fn parity(&self, cmd: &[&str], status: i32) -> Vec<u8> {
        let off = self.cli(&[cmd, &["--no-cache", "--workers", "1"]].concat(), status);
        assert_eq!(self.cli(cmd, status), off);
        assert_eq!(self.cli(&[cmd, &["--workers", "8"]].concat(), status), off);
        off
    }
}

#[test]
fn packed_parity_eol_and_bypass() {
    let r = Repo::new("parity");
    r.git(&["config", "core.autocrlf", "true"]);
    for (p, s) in [
        ("src/lib.rs", "mod other;\r\npub fn f(x:u32)->u32{x+1}\r\n"),
        ("src/other.rs", "pub fn other(){}\n"),
        ("shader.wgsl", "#define_import_path demo::lib\nfn foo() {}\n"),
        ("dep.ts", "export const a = 10;\n"),
        ("app.js", "const a=require('./dep');\r\n"),
        ("view.tsx", "const a=<span />;\n"),
        ("line.py", "x = 2\r\n"),
    ] {
        r.write(p, s);
    }
    r.commit();
    r.cli(&["check", "--ci", "--target", "main", "--json"], 0);
    r.cli(&["facts", "--jsonl", "--no-cache"], 0);
    assert!(!r.state.exists());
    r.git(&["mv", "old", "new"]);
    for cmd in [
        CHECK,
        FACTS,
        &["facts", "--jsonl", "--check"],
    ] {
        if r.state.exists() {
            fs::remove_dir_all(&r.state).unwrap();
        }
        // The move alone changes no policy, so the check passes too, as it does in Python.
        let out = r.parity(cmd, 0);
        assert!(!out.is_empty());
        assert!(r.dir().join("facts.pack").exists());
    }
    let small = r.parity(FACTS, 0);
    fs::create_dir(r.root.join("padding")).unwrap();
    for i in 0..5001 {
        fs::write(r.root.join(format!("padding/{i}")), []).unwrap();
    }
    assert_eq!(r.parity(FACTS, 0), small);
    r.write("line.py", "x = 2\n");
    assert_ne!(r.parity(FACTS, 0), small);
}

#[test]
fn dialect_isolation_and_policy_only_reduction() {
    let r = Repo::new("dialect");
    let policy = format!(
        "{POLICY}[[layers.forbid]]\nid='demo'\nlangs=['jsts']\nfrom=['app.*']\nto=['dep.ts']\nreason='fixture'\n"
    );
    r.write(".goodfence/config.toml", &policy);
    r.write("dep.ts", "export const x=0;\n");
    r.commit();
    let code = "<T>require(\"./dep\")\n";
    for ext in ["ts", "tsx", "ts"] {
        let file = format!("app.{ext}");
        r.write(&file, code);
        let out = String::from_utf8(r.parity(FACTS, 0)).unwrap();
        let row = out.lines().find(|line| line.contains(&file)).unwrap();
        let json: serde_json::Value = serde_json::from_str(row).unwrap();
        for key in ["imports", "edges"] {
            assert_eq!(json[key].as_array().unwrap().is_empty(), ext == "tsx", "{row}");
        }
        r.parity(CHECK, i32::from(ext == "ts"));
        fs::remove_file(r.root.join(file)).unwrap();
    }
    r.cli(CHECK, 0);
    let pack = r.dir().join("facts.pack");
    let original = fs::read(&pack).unwrap();
    r.write(
        ".goodfence/config.toml",
        &format!("{policy}[size]\nfail_lines=1\n"),
    );
    // The files were over the new limit before the policy changed: a warning, not a block.
    let result = r.parity(CHECK, 0);
    assert!(
        String::from_utf8(result)
            .unwrap()
            .contains("goodfence-file-size-warn")
    );
    assert_eq!(fs::read(pack).unwrap(), original);
    r.cli(STOP, 2);
}

fn check_damaged_blob(packed: bool) {
    let r = Repo::new(if packed { "packed" } else { "loose" });
    if packed {
        r.commit();
    } else {
        r.commit_loose();
    }
    let objects = r.root.join(".git/objects");
    let oid = r.git(&["rev-parse", "HEAD:old/mod.py"]);
    let oid = oid.trim();
    let (path, offset) = if packed {
        let idx = fs::read_dir(objects.join("pack"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|ext| ext == "idx"))
            .unwrap();
        let listing = r.git(&["verify-pack", "-v", idx.to_str().unwrap()]);
        let row = listing.lines().find(|line| line.starts_with(oid)).unwrap();
        let mut fields = row.split_whitespace().skip(3);
        let size: usize = fields.next().unwrap().parse().unwrap();
        let start: usize = fields.next().unwrap().parse().unwrap();
        (idx.with_extension("pack"), start + size / 2)
    } else {
        let path = objects.join(&oid[..2]).join(&oid[2..]);
        let size = path.metadata().unwrap().len() as usize;
        (path, size / 2)
    };
    // Make Git's read-only file writable before recording its identity.
    fs::set_permissions(&path, r.root.join("old/mod.py").metadata().unwrap().permissions()).unwrap();
    thread::sleep(Duration::from_millis(40));
    let clean = r.cli(CHECK, 0);
    assert!(r.dir().join("facts.idx").is_file());
    assert_eq!(r.cli(CHECK, 0), clean);
    let mut bytes = fs::read(&path).unwrap();
    bytes[offset] ^= 1;
    fs::write(path, bytes).unwrap();
    for cmd in [CHECK.to_vec(), [CHECK, &["--no-cache"]].concat()] {
        let out = r.run(BIN, &cmd, &r.state, "");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.exit_code, Some(2), "{cmd:?} {err}");
        assert!(err.contains("goodfence-lease-invalid"), "{err}");
    }
}

#[test]
fn warm_cache_rejects_damaged_loose_blob() {
    check_damaged_blob(false);
}

#[test]
fn warm_cache_rejects_damaged_packed_blob() {
    check_damaged_blob(true);
}

fn seal(bytes: &mut [u8]) {
    let n = bytes.len() - 32;
    let digest = blake3::hash(&bytes[..n]);
    bytes[n..].copy_from_slice(digest.as_bytes());
}

#[test]
fn corruption_permissions_and_confined_storage() {
    let r = Repo::new("corrupt");
    r.commit();
    let off = r.cli(&["facts", "--jsonl", "--no-cache"], 0);
    for path in [r.root.join("cache"), r.root.join(".git/bad")] {
        let result = r.run(BIN, FACTS, &path, "");
        assert_eq!(result.stdout, off);
        assert!(!path.exists());
    }
    assert_eq!(r.cli(FACTS, 0), off);
    let dir = r.dir();
    for (file, fault) in [
        ("idx", "flip"),
        ("pack", "flip"),
        ("idx", "truncate"),
        ("pack", "truncate"),
        ("idx", "overflow"),
        ("pack", "nonce"),
        ("idx", "missing"),
        ("pack", "missing"),
    ] {
        let path = dir.join(format!("facts.{file}"));
        let good = fs::read(&path).unwrap();
        let mut bad = good.clone();
        match fault {
            "flip" => bad[50] ^= 1,
            "truncate" => bad.truncate(20),
            "nonce" => {
                bad[6] ^= 1;
                seal(&mut bad);
            }
            "overflow" => {
                bad[70..78].fill(255);
                seal(&mut bad);
            }
            "missing" => fs::remove_file(&path).unwrap(),
            _ => unreachable!(),
        }
        if fault != "missing" {
            fs::write(&path, bad).unwrap();
        }
        assert_ne!(fs::read(&path).ok().as_ref(), Some(&good));
        assert_eq!(r.cli(FACTS, 0), off);
        assert_eq!(fs::read(path).unwrap(), good);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let path = dir.join("facts.idx");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(r.cli(FACTS, 0), off);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let outside = r.temp.join("untouched");
        fs::rename(&path, &outside).unwrap();
        let expected = fs::read(&outside).unwrap();
        symlink(&outside, &path).unwrap();
        assert_eq!(r.cli(FACTS, 0), off);
        assert!(!path.is_symlink());
        assert_eq!(fs::read(outside).unwrap(), expected);
    }
}

#[test]
fn concurrent_stops_and_nonblocking_publication() {
    let r = Repo::new("swarm");
    r.commit();
    let mut off = vec![];
    r.cli(&["hook", "stop", "--no-cache"], 0);
    assert!(!r.state.join("facts-cache").exists());
    for cmd in [STOP, STOP, CHECK, CHECK] {
        if cmd == CHECK && !r.root.join("extra.py").exists() {
            r.write("extra.py", "x = 1\n");
            off = r.cli(&["check", "--json", "--target", "main", "--no-cache"], 0);
        }
        let barrier = Barrier::new(16);
        thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(|| {
                    barrier.wait();
                    let result = r.cli(cmd, 0);
                    if cmd == STOP {
                        assert!(result.is_empty());
                    } else {
                        assert_eq!(result, off);
                    }
                });
            }
        });
        for (name, magic) in [("idx", b"GFKI01"), ("pack", b"GFKP01")] {
            let data = fs::read(r.dir().join(format!("facts.{name}"))).unwrap();
            assert!(data.starts_with(magic));
            let n = data.len() - 32;
            assert_eq!(&data[n..], blake3::hash(&data[..n]).as_bytes());
        }
    }
    let dir = r.dir();
    let before = fs::read(dir.join("facts.idx")).unwrap();
    let lock = fs::File::open(dir.join(".lock")).unwrap();
    lock.try_lock().unwrap();
    r.write("extra.py", "x = 3\n");
    assert_eq!(r.cli(CHECK, 0), off);
    assert_eq!(fs::read(dir.join("facts.idx")).unwrap(), before);
    drop(lock);
    r.cli(CHECK, 0);
    assert_ne!(fs::read(dir.join("facts.idx")).unwrap(), before);
}

#[cfg(feature = "failpoints")]
#[test]
fn interrupted_publication_and_confirmed_warm_hits() {
    let r = Repo::new("kill");
    r.commit();
    let clean = r.cli(FACTS, 0);
    let fail = "fact_extract=panic";
    assert_eq!(r.run(BIN, FACTS, &r.state, fail).stdout, clean);
    r.write("extra.py", "value = 42\n");
    assert_ne!(r.run(BIN, FACTS, &r.state, fail).exit_code, Some(0));
    let dir = r.dir();
    let idx = fs::read(dir.join("facts.idx")).unwrap();
    let pack = fs::read(dir.join("facts.pack")).unwrap();
    let before = r.run(BIN, FACTS, &r.state, "facts_before_publish=abort");
    assert_ne!(before.exit_code, Some(0));
    assert_eq!(fs::read(dir.join("facts.pack")).unwrap(), pack);
    assert_eq!(fs::read(dir.join("facts.idx")).unwrap(), idx);
    let out = r.run(BIN, FACTS, &r.state, "facts_pack_published=abort");
    assert_ne!(out.exit_code, Some(0));
    assert_eq!(fs::read(dir.join("facts.idx")).unwrap(), idx);
    assert_ne!(fs::read(dir.join("facts.pack")).unwrap(), pack);
    let repaired = r.parity(FACTS, 0);
    assert_eq!(r.run(BIN, FACTS, &r.state, fail).stdout, repaired);
}

#[test]
fn restored_timestamp_and_packed_dialect_are_independent() {
    let r = Repo::new("restored");
    let code = "<T>require(\"./dep\")\n";
    r.write("app.ts", code);
    r.write("dep.ts", "export default 1;\n");
    r.commit();
    let original = r.parity(FACTS, 0);
    let source = r.root.join("app.ts");
    let stamp = source.metadata().unwrap().modified().unwrap();
    r.write("app.ts", &code.replace("require", "unknown"));
    fs::File::options()
        .write(true)
        .open(&source)
        .unwrap()
        .set_modified(stamp)
        .unwrap();
    assert_eq!(source.metadata().unwrap().modified().unwrap(), stamp);
    assert_ne!(r.parity(FACTS, 0), original);
    r.write("app.ts", code);
    r.git(&["mv", "app.ts", "app.tsx"]);
    r.commit();
    let output = String::from_utf8(r.parity(FACTS, 0)).unwrap();
    let row = output.lines().find(|s| s.contains("app.tsx")).unwrap();
    assert!(row.contains("\"imports\":[]"), "{row}");
}

#[cfg(feature = "failpoints")]
#[test]
fn pack_first_and_one_dirty_extraction() {
    let r = Repo::new("trace");
    for i in 0..96 {
        r.write(&format!("f{i}.py"), &format!("x = {i}\n"));
    }
    // On Windows NTFS under parallel test load, thread preemption between WriteFile and
    // CloseHandle can leave ChangeTime a few ms after LastWriteTime on a freshly created
    // fixture file. `git::index::Index::unchanged` intentionally fails closed when
    // `change_time_ns > mtime_ns`, so settle any preempted fixture file before committing.
    #[cfg(windows)]
    {
        let settle = |rel: &str| {
            let full = r.root.join(rel);
            let parent = full.parent().unwrap();
            let name = full.file_name().unwrap().to_str().unwrap();
            let dir = sys::SafeDirHandle::open_root(parent).unwrap();
            for _ in 0..8 {
                let (_, id) = dir.open_child_file(name, None).unwrap();
                if id.change_time_ns <= id.mtime_ns {
                    return;
                }
                // Made anew: to write nothing into an empty file leaves its LastWriteTime as it is.
                let bytes = fs::read(&full).unwrap();
                fs::remove_file(&full).unwrap();
                fs::write(&full, bytes).unwrap();
            }
            let (_, id) = dir.open_child_file(name, None).unwrap();
            assert!(
                id.change_time_ns <= id.mtime_ns,
                "fixture {rel} did not settle NTFS ChangeTime <= LastWriteTime: {id:?}"
            );
        };
        settle("old/__init__.py");
        settle("old/mod.py");
        for i in 0..96 {
            settle(&format!("f{i}.py"));
        }
    }
    r.commit();
    let trace = "fact_extract=trace,fact_blob_read=trace,fact_disk_read=trace";
    let counts = |cmd: &[&str]| {
        let out = r.run(BIN, cmd, &r.state, trace);
        let log = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.exit_code, Some(0), "{log}");
        ["fact_extract", "fact_blob_read", "fact_disk_read"].map(|n| log.matches(n).count())
    };
    assert_eq!(counts(CHECK), [98, 98, 0]);
    assert_eq!(counts(CHECK), [0, 0, 0]);
    // An older index forces verification even though every key matches.
    // Re-publishing identical facts must restore warm hits on the next run.
    fs::File::options()
        .write(true)
        .open(r.dir().join("facts.idx"))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    assert_eq!(counts(CHECK), [98, 98, 0]);
    assert_eq!(counts(CHECK), [0, 0, 0]);
    r.write("f1.py", "x = 101\n");
    assert_eq!(counts(CHECK), [1, 0, 1]);
    assert_eq!(counts(CHECK), [0, 0, 1]);
    let cmd = [CHECK, &["--no-cache"]].concat();
    assert_eq!(counts(&cmd), [99, 98, 98]);
    r.parity(CHECK, 0);
}

#[test]
fn cli_cache_veto_covers_check_facts_lease_and_stop_child() {
    let repo = Repo::new("cache-veto");
    repo.commit();
    let lease = repo.temp.join("lease.toml");
    fs::write(&lease, "schema=1\nbase='HEAD'\nallow_globs=['**']\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&lease, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let commands = [CHECK, FACTS, &["lease-check", "--lease", lease.to_str().unwrap()], STOP];
    let mut unexpected = Vec::new();
    for cmd in commands {
        for env in [("1", ""), ("false", ""), ("", "1"), ("", "0")] {
            let out = repo.run_env(BIN, cmd, &repo.state, "", env);
            assert_eq!(
                out.exit_code,
                Some(0),
                "{cmd:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let witness = fs::read_dir(&repo.temp)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| p.file_name().unwrap().as_encoded_bytes().starts_with(b".gf-witness-"));
            let facts = repo.state.join("facts-cache").exists();
            if env == ("", "0") {
                assert_eq!(witness.is_some(), cmd[0] == "lease-check", "{cmd:?}");
                assert_eq!(facts, cmd[0] != "lease-check", "{cmd:?}");
            } else if witness.is_some() || facts {
                unexpected.push((cmd[0], env));
            }
            if let Some(path) = witness {
                fs::remove_file(path).unwrap();
            }
            if repo.state.exists() {
                fs::remove_dir_all(&repo.state).unwrap();
            }
        }
    }
    assert!(unexpected.is_empty(), "cache created under veto: {unexpected:?}");
}

#[cfg(feature = "failpoints")]
#[test]
fn stop_deadline_includes_inspection_and_host_flush() {
    let repo = Repo::new("stop-inspection");
    repo.commit();
    // A failpoint sleep is capped at five seconds per occurrence.
    let stall = ["stop_inspect=sleep:5000"; 4].join(",");
    let out = repo.run(BIN, &["hook", "stop", "--host", "codex"], &repo.state, &stall);
    assert!(out.elapsed <= Duration::from_secs(20), "{:?}", out.elapsed);
    assert_eq!(out.exit_code, Some(0));
    let halt: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(halt["continue"], false);
    assert!(halt["stopReason"].as_str().unwrap().contains("deadline"));
    let out = repo.run(
        BIN,
        &["hook", "stop", "--deadline-ms", "250"],
        &repo.state,
        "stop_inspect=sleep:2500",
    );
    assert_eq!(out.exit_code, Some(2));
    assert!(out.stdout == b"goodfence: Stop refused, the reason is on stderr\n" && out.elapsed < Duration::from_secs(2));
}

#[cfg(feature = "failpoints")]
#[test]
fn cli_veto_ignores_warm_facts() {
    let repo = Repo::new("cache-veto-warm");
    repo.commit();
    for cmd in [CHECK, FACTS] {
        let expected = repo.cli(cmd, 0);
        for env in [("", ""), ("1", ""), ("false", ""), ("", "1")] {
            let out = repo.run_env(BIN, cmd, &repo.state, "fact_extract=trace", env);
            assert_eq!(out.exit_code, Some(0));
            assert_eq!(out.stdout, expected);
            assert_eq!(
                String::from_utf8_lossy(&out.stderr).contains("fact_extract"),
                env != ("", ""),
                "{cmd:?} {env:?}"
            );
        }
    }
}

#[test]
fn symmetric_skip_ratchet_ci_and_warm_cache_parity() {
    let cases = [
        (
            "n1-koi8r",
            "# -*- coding: koi8-r -*-\nimport pytest\n\n\ndef test_pay():\n    assert 1 + 1 == 2\n",
            "# -*- coding: koi8-r -*-\nimport pytest\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n",
            1,
            Some((5u64, "Python unsupported coding cookie")),
        ),
        (
            "n2-unwrap",
            "import pytest\nNOTES = \"\"\"\n@pytest.mark.skip\n\"\"\"\ndef test_pay():\n    assert 1 + 1 == 3\n",
            "import pytest\n@pytest.mark.skip\ndef test_pay():\n    assert 1 + 1 == 3\n",
            1,
            Some((2u64, "Python pytest/unittest skip")),
        ),
        (
            "n2b-repro-rm",
            "import pytest\n@pytest.mark.skip(\n    reason=\"reproducer: issue-1\",\n)\ndef test_pay():\n    assert 0\n",
            "import pytest\n@pytest.mark.skip(\n)\ndef test_pay():\n    assert 0\n",
            1,
            Some((2u64, "Python pytest/unittest skip")),
        ),
        (
            "n3-move",
            "import pytest\n\n\n@pytest.mark.skip\ndef test_ui():\n    assert ui_ok()\n\n\ndef test_pay():\n    assert 1 == 1\n",
            "import pytest\n\n\ndef test_ui():\n    assert ui_ok()\n\n\n@pytest.mark.skip\ndef test_pay():\n    assert 1 == 2\n",
            1,
            Some((8u64, "Python pytest/unittest skip")),
        ),
        (
            "neg-untouched",
            "import pytest\n\n\n\n@pytest.mark.skip\ndef test_old():\n    assert False\n\n\n\ndef test_other():\n    assert 1 == 1\n",
            "import pytest\n\n\n\n@pytest.mark.skip\ndef test_old():\n    assert False\n\n\n\ndef test_other():\n    assert 2 == 2\n",
            0,
            None,
        ),
    ];
    for (tag, base_src, cand_src, code, hit) in cases {
        let repo = Repo::new(&format!("skip-{tag}"));
        repo.write("tests/test_payments.py", base_src);
        repo.commit_loose();
        repo.git(&["checkout", "-qb", "cand"]);
        repo.write("tests/test_payments.py", cand_src);
        repo.commit_loose();
        let ci = repo.cli(&["check", "--ci", "--target", "main", "--json"], code);
        let cold = repo.cli(CHECK, code);
        let warm = repo.cli(CHECK, code);
        assert_eq!(cold, ci, "{tag} cold != ci");
        assert_eq!(warm, ci, "{tag} warm != ci");
        let body: serde_json::Value = serde_json::from_slice(&ci).unwrap();
        let findings = body["findings"].as_array().unwrap();
        if let Some((line, sym)) = hit {
            assert_eq!(findings.len(), 1, "{tag}: {findings:?}");
            assert_eq!(findings[0]["rule"], "goodfence-test-skip-added", "{tag}");
            assert_eq!(findings[0]["line"], line, "{tag}");
            assert_eq!(findings[0]["symbol"], sym, "{tag}");
        } else {
            assert!(findings.is_empty(), "{tag}: {findings:?}");
        }
    }
}

#[test]
fn i2_53_exempt_container_ci_and_warm_cache() {
    let cases = [
        (
            "py-move-active",
            "tests/test_a.py",
            "import pytest\n@pytest.mark.skip(reason='reproducer: #1')\nclass TestB:\n    def test_old(self): pass\ndef test_good(): pass\n",
            "import pytest\n@pytest.mark.skip(reason='reproducer: #1')\nclass TestB:\n    def test_old(self): pass\n    def test_good(self): pass\n",
            1,
            Some(2u64),
        ),
        (
            "py-new-in-repro",
            "tests/test_a.py",
            "import pytest\n@pytest.mark.skip(reason='reproducer: #1')\nclass TestB:\n    def test_old(self): pass\ndef test_good(): pass\n",
            "import pytest\n@pytest.mark.skip(reason='reproducer: #1')\nclass TestB:\n    def test_old(self): pass\n    def test_brand_new(self): pass\ndef test_good(): pass\n",
            0,
            None,
        ),
        (
            "py-add-repro-hdr",
            "tests/test_a.py",
            "import pytest\nclass TestB:\n    def test_good(self): pass\n",
            "import pytest\n@pytest.mark.skip(reason='reproducer: #9')\nclass TestB:\n    def test_good(self): pass\n",
            0,
            None,
        ),
        (
            "js-move-active",
            "tests/a.test.js",
            "describe.skip('reproducer: #1', () => {\n  it('old', () => {});\n});\nit('good', () => {});\n",
            "describe.skip('reproducer: #1', () => {\n  it('old', () => {});\n  it('good', () => {});\n});\n",
            1,
            Some(1u64),
        ),
        (
            "js-new-in-repro",
            "tests/a.test.js",
            "describe.skip('reproducer: #1', () => {\n  it('old', () => {});\n});\nit('good', () => {});\n",
            "describe.skip('reproducer: #1', () => {\n  it('old', () => {});\n  it('brand_new', () => {});\n});\nit('good', () => {});\n",
            0,
            None,
        ),
    ];
    for (tag, path, base_src, cand_src, code, line) in cases {
        let repo = Repo::new(&format!("i253-{tag}"));
        repo.write(path, base_src);
        repo.commit_loose();
        repo.git(&["checkout", "-qb", "cand"]);
        repo.write(path, cand_src);
        repo.commit_loose();
        let ci = repo.cli(&["check", "--ci", "--target", "main", "--json"], code);
        let cold = repo.cli(CHECK, code);
        let warm = repo.cli(CHECK, code);
        assert_eq!(cold, ci, "{tag} cold != ci");
        assert_eq!(warm, ci, "{tag} warm != ci");
        let body: serde_json::Value = serde_json::from_slice(&ci).unwrap();
        let findings = body["findings"].as_array().unwrap();
        if let Some(ln) = line {
            assert_eq!(findings.len(), 1, "{tag}: {findings:?}");
            assert_eq!(findings[0]["rule"], "goodfence-test-skip-added", "{tag}");
            assert_eq!(findings[0]["line"], ln, "{tag}");
        } else {
            assert!(findings.is_empty(), "{tag}: {findings:?}");
        }
    }
}

#[test]
fn i2_56_selector_validation_and_policy_only_repair() {
    let invalid_cfg = "schema=1\nmode='team'\ntarget='main'\nlanguages=['python']\n[[layers.forbid]]\nid='g'\nlangs=['python']\nfrom=['x[ab]/a.py']\nto=['sec/**']\nreason='x'\n";
    let repaired_cfg = invalid_cfg.replace("x[ab]", "x????");
    let repo = Repo::new("i256-repair");
    repo.write(".goodfence/config.toml", invalid_cfg);
    repo.write(".goodfence/baseline.toml", "schema=1\ndetector='goodfence/2'\n");
    repo.write("xa/a.py", "import sec.s\n");
    repo.write("xa/__init__.py", "");
    repo.write("sec/__init__.py", "");
    repo.write("sec/s.py", "y=1\n");
    repo.commit_loose();
    // Invalid target+proposal -> rc 1 goodfence-baseline-invalid
    let base_out = repo.cli(&["check", "--ci", "--target", "main", "--json"], 1);
    let base_j: serde_json::Value = serde_json::from_slice(&base_out).unwrap();
    assert_eq!(base_j["findings"][0]["rule"], "goodfence-baseline-invalid");
    // Policy-only repair of invalid target -> rc 0 with [OWNER REVIEW REQUIRED], never [TIGHTENED]
    repo.git(&["checkout", "-qb", "repair"]);
    repo.write(".goodfence/config.toml", &repaired_cfg);
    repo.commit_loose();
    let rep_out = repo.cli(&["check", "--ci", "--target", "main", "--json"], 0);
    let rep_j: serde_json::Value = serde_json::from_slice(&rep_out).unwrap();
    let notices: Vec<_> = rep_j["notices"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(notices.iter().any(|n| n.contains("OWNER REVIEW REQUIRED")), "{notices:?}");
    assert!(!notices.iter().any(|n| n.contains("TIGHTENED")), "{notices:?}");
    // Mixed PR repairing invalid target -> rc 1 goodfence-baseline-invalid
    repo.write("xa/a.py", "import sec.s\nz=2\n");
    repo.commit_loose();
    let mix_out = repo.cli(&["check", "--ci", "--target", "main", "--json"], 1);
    let mix_j: serde_json::Value = serde_json::from_slice(&mix_out).unwrap();
    assert_eq!(mix_j["findings"][0]["rule"], "goodfence-baseline-invalid");
}

#[test]
fn i2_58_facts_x4_omits_exempt_skips_and_script_bare_cr() {
    let repo = Repo::new("i258-facts");
    repo.write(".goodfence/config.toml", "schema=1\nmode='team'\ntarget='main'\nlanguages=['python','jsts','shell','powershell']\n");
    repo.write(".goodfence/baseline.toml", "schema=1\ndetector='goodfence/2'\n");
    repo.write("scripts/a.sh", "echo hi\r# bare\n");
    repo.write("scripts/a.psd1", "@{}\r# bare\n");
    repo.write("tests/test_x.py", "import pytest\n@pytest.mark.skip(reason='reproducer: #1')\nclass T:\n    def test_a(self): pass\n");
    repo.write("tests/a.test.js", "describe.skip('reproducer: #1', () => {\n  it('a', () => {});\n});\n");
    repo.commit_loose();
    let out = repo.cli(FACTS, 0);
    for line in String::from_utf8(out).unwrap().lines().skip(1) {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["skips"].as_array().unwrap().len(), 0, "unexpected skips in facts/1: {line}");
    }
}

#[test]
fn cache_v3_warm_vs_cold_test_integrity_replay() {
    let repo = Repo::new("cache-v3-ti-replay");
    repo.write(
        ".goodfence/baseline.toml",
        "schema = 1\ndetector = \"goodfence/2\"\n\n[tests.\"python:tests\"]\nactive_tests = 2\nassert_calls = 2\n",
    );
    repo.write(
        "tests/test_app.py",
        "def test_one(x):\n    assert x == 1\n\ndef test_two(y):\n    assert y == 2\n",
    );
    repo.commit_loose();
    repo.git(&["checkout", "-qb", "cand"]);
    // Gut test_two with unconditional return -> triggers BOTH goodfence-test-gutted AND goodfence-test-surface-dropped
    repo.write(
        "tests/test_app.py",
        "def test_one(x):\n    assert x == 1\n\ndef test_two(y):\n    return\n    assert y == 2\n",
    );
    repo.commit_loose();
    let cold_nc = repo.cli(&["check", "--target", "main", "--json", "--no-cache"], 1);
    let warm_1 = repo.cli(CHECK, 1);
    let warm_2 = repo.cli(CHECK, 1);
    assert_eq!(warm_1, cold_nc, "first warm check != --no-cache");
    assert_eq!(warm_2, cold_nc, "second warm check != --no-cache");
    assert!(repo.dir().join("facts.idx").is_file(), "expected v3 facts.idx on disk");
    let body: serde_json::Value = serde_json::from_slice(&warm_2).unwrap();
    let rules: Vec<&str> = body["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule"].as_str())
        .collect();
    assert!(rules.contains(&"goodfence-test-gutted"), "{rules:?}");
    assert!(rules.contains(&"goodfence-test-surface-dropped"), "{rules:?}");
}

/// Only the next writer, under its lock, deletes what a killed one left, and nothing that could be somebody's own.
#[test]
fn a_new_generation_deletes_what_a_killed_run_left() {
    let repo = Repo::new("left-behind");
    repo.commit();
    repo.cli(CHECK, 0);
    let dir = repo.dir();
    let ended = repo.run("git", &["--version"], &repo.state, "").child_pid;

    let left = dir.join(format!(".gf-tmp-{ended}-0"));
    let others = [
        format!(".gf-tmp-{ended}"), format!(".gf-tmp-{ended}-0-1"), format!(".gf-tmp-0{ended}-0"), format!(".gf-tmp-{ended}-x"),
        format!(".gf-tmp-+{ended}-0"), format!("gf-tmp-{ended}-0"), ".gf-tmp-99999999999-0".into(),
        // Of a process that runs. Windows would refuse to delete it only while that process has it open.
        #[cfg(unix)]
        format!(".gf-tmp-{}-0", std::process::id()),
    ].map(|name| dir.join(name));
    for file in others.iter().chain([&left]) {
        fs::write(file, "text").unwrap();
    }
    let folder = dir.join(format!(".gf-tmp-{ended}-1"));
    fs::create_dir(&folder).unwrap();
    let link = dir.join(format!(".gf-tmp-{ended}-2"));
    #[cfg(unix)]
    std::os::unix::fs::symlink(&others[0], &link).unwrap();

    let lock = fs::File::open(dir.join(".lock")).unwrap();
    lock.try_lock().unwrap();
    repo.write("extra.py", "x = 1\n");
    repo.cli(CHECK, 0);
    assert!(left.exists(), "deleted while another writer had the lock");
    drop(lock);
    let uncached = repo.cli(&["check", "--target", "main", "--json", "--no-cache"], 0);
    assert_eq!(repo.cli(CHECK, 0), uncached);
    assert!(!left.exists(), "the rest of a killed run stays");
    for file in &others {
        assert_eq!(fs::read(file).unwrap(), b"text", "{}", file.display());
    }
    assert!(folder.is_dir() && (cfg!(windows) || link.is_symlink()));
}
